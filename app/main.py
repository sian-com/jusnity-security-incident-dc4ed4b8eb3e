"""
教材用の架空ストア（多層修正済みの構成：solution）。

ストアに導入された外部アプリが「購入手続きの遷移先」を書き換えられる構造に対して、
外部アプリの権限・決済の遷移先・管理アカウント・管理操作の記録の4層で対策した最小アプリです。
実在のサービス・製品の実装を再現したものではありません。
"""
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import struct
import time
from urllib.parse import parse_qs

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from psycopg.rows import dict_row

SERVICE_ID = "jusnity-lab-d192-store"
VARIANT = "hardened-solution"
STORE_NAME = "デモストア（架空）"
DATABASE_URL = os.environ["DATABASE_URL"]
SESSION_MINUTES = 30

# 層1：外部アプリに付けてよい権限の許可リスト。決済に関わる権限（checkout:write など）は含めない
ALLOWED_APP_SCOPES = frozenset({"banner:write", "products:read"})
SAFE_REF_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

APP_KEY_RE = re.compile(r"[a-z0-9_]{3,40}")
CART_ID_RE = re.compile(r"[0-9a-f]{16}")

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True, row_factory=dict_row)


def err(status: int, detail: str) -> JSONResponse:
    return JSONResponse({"detail": detail}, status_code=status)


def totp_code(seed: str, counter: int) -> str:
    mac = hmac.new(seed.encode("utf-8"), struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    value = (struct.unpack(">I", mac[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{value:06d}"


def totp_ok(seed: str, otp: str) -> bool:
    if not re.fullmatch(r"[0-9]{6}", otp or ""):
        return False
    now = int(time.time() // 30)
    return any(hmac.compare_digest(totp_code(seed, now + d), otp) for d in (-1, 0, 1))


async def read_payload(request: Request):
    raw = await request.body()
    if "application/json" in request.headers.get("content-type", "").lower():
        try:
            data = json.loads(raw or b"{}")
        except ValueError:
            return None
        return data if isinstance(data, dict) else None
    parsed = parse_qs(raw.decode("utf-8", "replace"))
    return {k: v[0] for k, v in parsed.items()}


def bearer(request: Request) -> str:
    h = request.headers.get("authorization", "")
    return h[7:].strip() if h.lower().startswith("bearer ") else ""


def safe_ref(value: str, fallback: str = "invalid") -> str:
    return value if SAFE_REF_RE.fullmatch(value or "") else fallback


def audit(conn, actor_kind: str, actor_ref: str, action: str, target_ref: str, decision: str, reason: str) -> None:
    # 層4：管理操作の記録。パスワード・ワンタイムコード・トークン・アプリが送ったURLは記録しない
    conn.execute(
        "INSERT INTO lab_admin_audit (actor_kind, actor_ref, action, target_ref, decision, reason) "
        "VALUES (%s, %s, %s, %s, %s, %s)",
        (actor_kind, safe_ref(actor_ref), action, safe_ref(target_ref), decision, reason),
    )


def admin_from_session(conn, request: Request):
    token = bearer(request)
    if not token:
        return None
    # 層3：二要素目を通ったセッション（mfa_verified）で、期限内のものだけを管理APIに通す
    return conn.execute(
        "SELECT a.admin_id, a.username FROM lab_admin_sessions s JOIN lab_admins a USING (admin_id) "
        "WHERE s.token = %s AND s.expires_at > now() AND s.mfa_verified",
        (token,),
    ).fetchone()


def require_admin(conn, request: Request, action: str):
    admin = admin_from_session(conn, request)
    if admin is None:
        audit(conn, "anonymous", "unauthenticated", action, "admin_api", "denied", "authentication_required")
    return admin


def app_from_token(conn, request: Request):
    token = request.headers.get("x-app-token", "")
    if not token:
        return None
    return conn.execute(
        "SELECT app_id, app_key, scopes FROM lab_apps WHERE app_token = %s AND status = 'active'",
        (token,),
    ).fetchone()


def effective_scopes(app_row) -> set:
    # 層1：記録に許可外の権限が残っていても、許可リストにある権限だけを有効にする
    return set(app_row["scopes"] or []) & ALLOWED_APP_SCOPES


@app.get("/ready")
def ready():
    with db() as conn:
        n = conn.execute("SELECT count(*) AS n FROM lab_products").fetchone()["n"]
    return {"service": SERVICE_ID, "variant": VARIANT, "products_seeded": n}


@app.get("/", response_class=HTMLResponse)
def storefront():
    with db() as conn:
        products = conn.execute("SELECT sku, title, price_jpy FROM lab_products ORDER BY sort_order").fetchall()
        banner = conn.execute("SELECT text FROM lab_banners WHERE banner_id = 1").fetchone()
    cards = "\n".join(
        f"""<li><form method="post" action="/cart/checkout">
  <span>{html.escape(p['title'])}</span> <span>¥{p['price_jpy']:,}</span>
  <input type="hidden" name="sku" value="{html.escape(p['sku'])}">
  <input type="number" name="qty" value="1" min="1" max="10">
  <button type="submit">購入手続きへ</button>
</form></li>"""
        for p in products
    )
    banner_text = html.escape(banner["text"]) if banner else ""
    return f"""<!doctype html>
<html lang="ja"><head><meta charset="utf-8"><title>{STORE_NAME}</title></head>
<body>
<header><h1>{STORE_NAME}</h1><p class="banner">{banner_text}</p></header>
<ul>
{cards}
</ul>
<p>教材用の架空ストアです。実際の決済は行いません。</p>
</body></html>"""


@app.post("/cart/checkout")
async def start_checkout(request: Request):
    data = await read_payload(request)
    if data is None:
        return err(400, "bad_request")
    sku = str(data.get("sku", ""))
    try:
        qty = int(str(data.get("qty", "1")))
    except ValueError:
        return err(400, "bad_request")
    if not 1 <= qty <= 10:
        return err(400, "bad_request")
    with db() as conn:
        product = conn.execute("SELECT price_jpy FROM lab_products WHERE sku = %s", (sku,)).fetchone()
        if product is None:
            return err(400, "unknown_sku")
        cart_id = secrets.token_hex(8)
        conn.execute(
            "INSERT INTO lab_carts (cart_id, sku, qty, total_jpy) VALUES (%s, %s, %s, %s)",
            (cart_id, sku, qty, product["price_jpy"] * qty),
        )
    # 層2：購入手続きの行き先はストア自身の決済ページに固定し、外部アプリが登録した遷移先は使わない
    location = f"/checkout/{cart_id}"
    return RedirectResponse(location, status_code=303)


@app.get("/checkout/{cart_id}", response_class=HTMLResponse)
def checkout_page(cart_id: str):
    if not CART_ID_RE.fullmatch(cart_id):
        return HTMLResponse("not found", status_code=404)
    with db() as conn:
        row = conn.execute(
            "SELECT c.qty, c.total_jpy, p.title FROM lab_carts c JOIN lab_products p USING (sku) WHERE c.cart_id = %s",
            (cart_id,),
        ).fetchone()
    if row is None:
        return HTMLResponse("not found", status_code=404)
    return f"""<!doctype html>
<html lang="ja"><head><meta charset="utf-8"><title>お支払い手続き｜{STORE_NAME}</title></head>
<body>
<header><h1>{STORE_NAME}</h1><h2>お支払い手続き</h2></header>
<table>
<tr><th>商品</th><td>{html.escape(row['title'])}</td></tr>
<tr><th>数量</th><td>{row['qty']}</td></tr>
<tr><th>合計（税込）</th><td class="total">¥{row['total_jpy']:,}</td></tr>
<tr><th>配送先の国・地域</th><td>日本</td></tr>
</table>
<p>教材用の架空ストアです。カード番号などの入力欄はなく、実際の決済は行いません。</p>
</body></html>"""


@app.post("/admin/login")
async def admin_login(request: Request):
    data = await read_payload(request)
    if data is None:
        return err(400, "bad_request")
    username = str(data.get("username", ""))
    password = str(data.get("password", ""))
    otp = str(data.get("otp", ""))
    with db() as conn:
        row = conn.execute(
            "SELECT admin_id, username, totp_seed, (password_hash = crypt(%s, password_hash)) AS pw_ok "
            "FROM lab_admins WHERE username = %s",
            (password, username),
        ).fetchone()
        actor = row["username"] if row else "unknown_admin"
        # 層3：アカウントの設定（mfa_required）にかかわらず、パスワードとワンタイムコードの両方を必ず求める。
        # どちらが違っても同じ応答にして、どの要素が合っていたかを外から分からないようにする
        if row is None or not row["pw_ok"] or not totp_ok(row["totp_seed"], otp):
            audit(conn, "admin", actor, "admin_login", "admin_session", "denied", "invalid_credentials")
            return err(401, "invalid_credentials")
        token = secrets.token_urlsafe(32)
        conn.execute(
            "INSERT INTO lab_admin_sessions (token, admin_id, mfa_verified, expires_at) "
            f"VALUES (%s, %s, TRUE, now() + interval '{SESSION_MINUTES} minutes')",
            (token, row["admin_id"]),
        )
        audit(conn, "admin", actor, "admin_login", "admin_session", "allowed", "password_and_otp")
    return {"token": token, "expires_in": SESSION_MINUTES * 60}


@app.get("/admin/apps")
def list_apps(request: Request):
    with db() as conn:
        if require_admin(conn, request, "admin_list_apps") is None:
            return err(401, "authentication_required")
        rows = conn.execute(
            "SELECT app_key, display_name, developer, scopes, status, "
            "(checkout_redirect_url IS NOT NULL) AS has_checkout_redirect FROM lab_apps ORDER BY app_id"
        ).fetchall()
    return {"apps": rows}


@app.post("/admin/apps")
async def install_app(request: Request):
    data = await read_payload(request)
    if data is None:
        return err(400, "bad_request")
    with db() as conn:
        admin = require_admin(conn, request, "app_install")
        if admin is None:
            return err(401, "authentication_required")
        app_key = str(data.get("app_key", ""))
        display_name = str(data.get("display_name", app_key))[:80]
        developer = str(data.get("developer", "unknown"))[:120]
        scopes = data.get("scopes")
        if not APP_KEY_RE.fullmatch(app_key) or not isinstance(scopes, list) or not all(isinstance(s, str) for s in scopes):
            audit(conn, "admin", admin["username"], "app_install", app_key, "denied", "bad_request")
            return err(400, "bad_request")
        # 層1：許可リストにない権限（決済に関わる権限・大文字やワイルドカードの表記ゆれを含む）を求めたら導入しない
        if not set(scopes) <= ALLOWED_APP_SCOPES:
            audit(conn, "admin", admin["username"], "app_install", app_key, "denied", "scope_not_permitted")
            return err(403, "scope_not_permitted")
        granted = sorted(set(scopes))
        app_token = "app_" + secrets.token_hex(16)
        try:
            conn.execute(
                "INSERT INTO lab_apps (app_key, display_name, developer, scopes, app_token) VALUES (%s, %s, %s, %s, %s)",
                (app_key, display_name, developer, granted, app_token),
            )
        except psycopg.errors.UniqueViolation:
            audit(conn, "admin", admin["username"], "app_install", app_key, "denied", "app_already_installed")
            return err(409, "app_already_installed")
        audit(conn, "admin", admin["username"], "app_install", app_key, "allowed", "scopes_within_allowlist")
    return JSONResponse({"app_key": app_key, "app_token": app_token, "scopes": granted}, status_code=201)


@app.put("/app-api/banner")
async def app_update_banner(request: Request):
    data = await read_payload(request)
    if data is None:
        return err(400, "bad_request")
    text = str(data.get("text", ""))
    if not 1 <= len(text) <= 80:
        return err(400, "bad_request")
    with db() as conn:
        app_row = app_from_token(conn, request)
        if app_row is None:
            audit(conn, "app", "unauthenticated", "app_banner_update", "banner", "denied", "app_authentication_required")
            return err(401, "app_authentication_required")
        if "banner:write" not in effective_scopes(app_row):
            audit(conn, "app", app_row["app_key"], "app_banner_update", "banner", "denied", "scope_not_permitted")
            return err(403, "scope_not_permitted")
        conn.execute(
            "UPDATE lab_banners SET text = %s, updated_by_app = %s, updated_at = now() WHERE banner_id = 1",
            (text, app_row["app_key"]),
        )
        audit(conn, "app", app_row["app_key"], "app_banner_update", "banner", "allowed", "scope_banner_write")
    return {"updated": True}


@app.put("/app-api/checkout-redirect")
async def app_set_checkout_redirect(request: Request):
    data = await read_payload(request)
    if data is None:
        return err(400, "bad_request")
    url = str(data.get("url", ""))
    if not 1 <= len(url) <= 300:
        return err(400, "bad_request")
    with db() as conn:
        app_row = app_from_token(conn, request)
        if app_row is None:
            audit(conn, "app", "unauthenticated", "app_checkout_redirect_change", "checkout_redirect", "denied", "app_authentication_required")
            return err(401, "app_authentication_required")
        # 層1：checkout:write は許可リストにないため、どのアプリも購入手続きの遷移先を変えられない
        if "checkout:write" not in effective_scopes(app_row):
            audit(conn, "app", app_row["app_key"], "app_checkout_redirect_change", "checkout_redirect", "denied", "scope_not_permitted")
            return err(403, "scope_not_permitted")
        conn.execute("UPDATE lab_apps SET checkout_redirect_url = %s WHERE app_id = %s", (url, app_row["app_id"]))
    return {"updated": True}

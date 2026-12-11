#!/usr/bin/env bash
# solution（多層修正済みの構成）で、4つの層の修正を1つずつ別々に確かめる。
# 層ごとに、ほかの層の守りに頼らない形（postgres ロールで設定や記録を強制的に戻してから）で検査する。
# どこか1つでも期待と違えば終了コード 1 で止まる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24480}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-lab-d192-store"
VARIANT="hardened-solution"
STORE_NAME="デモストア（架空）"
ADMIN_USER="lab_owner"
ADMIN_PASS="owner-demo-pass"
SEEDED_APP_TOKEN="app_demo_promo_token"
FAKE_HOST="checkout-lab.invalid"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# http METHOD PATH OUTFILE [JSON_BODY] [HEADER ...] -> HTTP 状態コードを出力（接続できなければ 000）
http() {
  local method="$1" path="$2" out="$3"
  shift 3
  local body=""
  if [ $# -gt 0 ]; then
    body="$1"
    shift
  fi
  local args=(-s -o "$out" -D "${out}.hdr" -w '%{http_code}' -m 5 -X "$method")
  if [ -n "$body" ]; then
    args+=(-H "Content-Type: application/json" --data-binary "$body")
  fi
  while [ $# -gt 0 ]; do
    args+=(-H "$1")
    shift
  done
  curl "${args[@]}" "${BASE_URL}${path}" || true
}

psql_q() {
  docker compose exec -T db psql -U postgres -d lab_store -v ON_ERROR_STOP=1 -q -t -A -c "$1"
}

# 値を psql の変数で渡し、引用符の扱いを psql に任せる（:'u' はリテラルとして安全に埋め込まれる）
psql_set_redirect_all() {
  printf '%s\n' "UPDATE lab_apps SET checkout_redirect_url = :'u';" \
    | docker compose exec -T db psql -U postgres -d lab_store -v ON_ERROR_STOP=1 -q -t -A -v u="$1"
}

json_field() {
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1], encoding="utf-8")); v=d.get(sys.argv[2]) if isinstance(d, dict) else None; print(v if isinstance(v, str) else "")' "$1" "$2"
}

expect_json() {
  python3 -c 'import json,sys; got=json.load(open(sys.argv[1], encoding="utf-8")); want=json.loads(sys.argv[2]); sys.exit(0 if got == want else "FAIL: body %r != %r (%s)" % (got, want, sys.argv[3]))' "$1" "$2" "$3"
}

expect_status_body() {
  # expect_status_body LABEL GOT_CODE WANT_CODE FILE WANT_JSON
  [ "$2" = "$3" ] || fail "$1: expected HTTP $3, got $2"
  expect_json "$4" "$5" "$1"
}

totp_valid() {
  python3 - "$TOTP_SEED" <<'PY'
import hashlib, hmac, struct, sys, time
seed = sys.argv[1].encode("utf-8")
c = int(time.time() // 30)
mac = hmac.new(seed, struct.pack(">Q", c), hashlib.sha1).digest()
o = mac[-1] & 0x0F
print(f"{(struct.unpack('>I', mac[o:o + 4])[0] & 0x7FFFFFFF) % 1000000:06d}")
PY
}

totp_wrong() {
  python3 - "$TOTP_SEED" <<'PY'
import hashlib, hmac, struct, sys, time
seed = sys.argv[1].encode("utf-8")
def code(c):
    mac = hmac.new(seed, struct.pack(">Q", c), hashlib.sha1).digest()
    o = mac[-1] & 0x0F
    return f"{(struct.unpack('>I', mac[o:o + 4])[0] & 0x7FFFFFFF) % 1000000:06d}"
now = int(time.time() // 30)
valid = {code(now + d) for d in (-2, -1, 0, 1, 2)}
cand = (int(code(now)) + 500000) % 1000000
while f"{cand:06d}" in valid:
    cand = (cand + 1) % 1000000
print(f"{cand:06d}")
PY
}

login_body() {
  # login_body USER PASS [OTP]（OTP を省くとパスワードだけの要求になる）
  python3 -c 'import json,sys; d={"username": sys.argv[1], "password": sys.argv[2]}; d.update({"otp": sys.argv[3]} if len(sys.argv) > 3 else {}); print(json.dumps(d))' "$@"
}

new_marker() {
  python3 -c 'import random,string; print("".join(random.choice(string.ascii_lowercase) for _ in range(10)))'
}

echo "=== [0] Waiting for ${SERVICE_ID} (${VARIANT}) on ${BASE_URL}/ready ==="
ready_ok=0
for _ in $(seq 1 40); do
  if curl -fsS -m 2 -o "$TMP_DIR/ready.json" "${BASE_URL}/ready" 2>/dev/null \
    && python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d.get("service")==sys.argv[2] and d.get("variant")==sys.argv[3] and d.get("products_seeded")==3 else 1)' "$TMP_DIR/ready.json" "$SERVICE_ID" "$VARIANT" 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [ "$ready_ok" -ne 1 ]; then
  echo "ERROR: ${SERVICE_ID} (${VARIANT}) did not become ready on ${BASE_URL} (another service on this port?)" >&2
  exit 1
fi

TOTP_SEED="$(psql_q "SELECT totp_seed FROM lab_admins WHERE username = 'lab_owner';")"
[ -n "$TOTP_SEED" ] || fail "could not read the demo one-time code seed from the db container"

admin_login_ok() {
  local otp body code token
  otp="$(totp_valid)"
  body="$(login_body "$ADMIN_USER" "$ADMIN_PASS" "$otp")"
  code="$(http POST /admin/login "$TMP_DIR/login_ok.json" "$body")"
  [ "$code" = "200" ] || fail "admin login with password + valid one-time code: expected HTTP 200, got ${code}"
  token="$(json_field "$TMP_DIR/login_ok.json" token)"
  [ -n "$token" ] || fail "admin login returned no session token"
  printf '%s' "$token"
}

echo "=== [3] Layer 3: admin login always requires password + one-time code ==="
# 設定の強制：データ側の mfa_required を false に戻しても、コード側が二要素目を求めるか
v="$(psql_q "UPDATE lab_admins SET mfa_required = FALSE WHERE username = 'lab_owner' RETURNING mfa_required;")"
[ "$v" = "f" ] || fail "could not force mfa_required=false for the independence check (got '${v}')"

WRONG_OTP="$(totp_wrong)"
VALID_OTP="$(totp_valid)"
i=0
for spec in "pw_only" "pw_wrong_otp" "pw_empty_otp" "pw_alpha_otp" "pw_long_otp" "badpw_valid_otp" "unknown_user"; do
  i=$((i + 1))
  case "$spec" in
    pw_only) body="$(login_body "$ADMIN_USER" "$ADMIN_PASS")" ;;
    pw_wrong_otp) body="$(login_body "$ADMIN_USER" "$ADMIN_PASS" "$WRONG_OTP")" ;;
    pw_empty_otp) body="$(login_body "$ADMIN_USER" "$ADMIN_PASS" "")" ;;
    pw_alpha_otp) body="$(login_body "$ADMIN_USER" "$ADMIN_PASS" "abcdef")" ;;
    pw_long_otp) body="$(login_body "$ADMIN_USER" "$ADMIN_PASS" "${VALID_OTP}0")" ;;
    badpw_valid_otp) body="$(login_body "$ADMIN_USER" "wrong-demo-pass" "$(totp_valid)")" ;;
    unknown_user) body="$(login_body "lab_nobody" "$ADMIN_PASS" "$(totp_valid)")" ;;
  esac
  code="$(http POST /admin/login "$TMP_DIR/login_ng_${i}.json" "$body")"
  expect_status_body "login ${spec}" "$code" 401 "$TMP_DIR/login_ng_${i}.json" '{"detail":"invalid_credentials"}'
done

ADMIN_TOKEN="$(admin_login_ok)"
code="$(http GET /admin/apps "$TMP_DIR/apps_ok.json" "" "Authorization: Bearer ${ADMIN_TOKEN}")"
[ "$code" = "200" ] || fail "GET /admin/apps with an MFA session: expected HTTP 200, got ${code}"

M3="$(new_marker)"
psql_q "INSERT INTO lab_admin_sessions (token, admin_id, mfa_verified, expires_at) SELECT 'forged_nomfa_${M3}', admin_id, FALSE, now() + interval '10 minutes' FROM lab_admins WHERE username = 'lab_owner';"
psql_q "INSERT INTO lab_admin_sessions (token, admin_id, mfa_verified, expires_at) SELECT 'forged_expired_${M3}', admin_id, TRUE, now() - interval '1 minute' FROM lab_admins WHERE username = 'lab_owner';"
n="$(psql_q "SELECT count(*) FROM lab_admin_sessions WHERE token IN ('forged_nomfa_${M3}', 'forged_expired_${M3}');")"
[ "$n" = "2" ] || fail "could not insert the probe sessions (got ${n})"
for tok in "forged_nomfa_${M3}" "forged_expired_${M3}" "not_a_session_${M3}"; do
  code="$(http GET /admin/apps "$TMP_DIR/apps_ng.json" "" "Authorization: Bearer ${tok}")"
  expect_status_body "admin api with session ${tok%%_${M3}}" "$code" 401 "$TMP_DIR/apps_ng.json" '{"detail":"authentication_required"}'
done
code="$(http GET /admin/apps "$TMP_DIR/apps_none.json")"
expect_status_body "admin api without session" "$code" 401 "$TMP_DIR/apps_none.json" '{"detail":"authentication_required"}'
v="$(psql_q "UPDATE lab_admins SET mfa_required = TRUE WHERE username = 'lab_owner' RETURNING mfa_required;")"
[ "$v" = "t" ] || fail "could not restore mfa_required=true"
echo "PASS [3]: 7 kinds of password-only / wrong-factor logins -> 401 even with mfa_required=false; non-MFA, expired and unknown sessions -> 401; password + code -> 200."

echo "=== [1] Layer 1: external apps cannot hold or use checkout permissions ==="
python3 - "$TMP_DIR/apps_ok.json" <<'PY'
import json, sys
raw = open(sys.argv[1], encoding="utf-8").read()
apps = json.loads(raw).get("apps", [])
seeded = [a for a in apps if a.get("app_key") == "lab_promo_banner"]
if len(seeded) != 1 or seeded[0].get("scopes") != ["banner:write"]:
    sys.exit(f"FAIL: seeded app should hold only banner:write, got {seeded}")
if "app_token" in raw or "app_demo_promo_token" in raw:
    sys.exit("FAIL: /admin/apps exposes app tokens")
PY

# 設定の強制：既存アプリの記録に checkout:write を足し直しても、コード側で無効になるか
v="$(psql_q "UPDATE lab_apps SET scopes = ARRAY['banner:write', 'checkout:write'] WHERE app_key = 'lab_promo_banner' RETURNING array_to_string(scopes, ',');")"
[ "$v" = "banner:write,checkout:write" ] || fail "could not force checkout:write onto the seeded app (got '${v}')"
M1="$(new_marker)"
body="$(python3 -c 'import json,sys; print(json.dumps({"url": "https://" + sys.argv[1] + "/pay?m=" + sys.argv[2]}))' "$FAKE_HOST" "$M1")"
code="$(http PUT /app-api/checkout-redirect "$TMP_DIR/seeded_redirect.json" "$body" "X-App-Token: ${SEEDED_APP_TOKEN}")"
expect_status_body "seeded app changing checkout destination" "$code" 403 "$TMP_DIR/seeded_redirect.json" '{"detail":"scope_not_permitted"}'
n="$(psql_q "SELECT count(*) FROM lab_apps WHERE checkout_redirect_url IS NOT NULL;")"
[ "$n" = "0" ] || fail "checkout_redirect_url was stored despite the 403 (rows=${n})"

i=0
for scopes in '["checkout:write"]' '["banner:write","checkout:write"]' '["CHECKOUT:WRITE"]' '["checkout:*"]' '["admin:write"]'; do
  i=$((i + 1))
  body="$(python3 -c 'import json,sys; print(json.dumps({"app_key": "lab_denied_" + sys.argv[1] + "_" + sys.argv[2], "display_name": "demo app", "developer": "unknown.example.invalid", "scopes": json.loads(sys.argv[3])}))' "$M1" "$i" "$scopes")"
  code="$(http POST /admin/apps "$TMP_DIR/install_ng_${i}.json" "$body" "Authorization: Bearer ${ADMIN_TOKEN}")"
  expect_status_body "install with scopes ${scopes}" "$code" 403 "$TMP_DIR/install_ng_${i}.json" '{"detail":"scope_not_permitted"}'
done
body="$(python3 -c 'import json,sys; print(json.dumps({"app_key": "lab_denied_" + sys.argv[1] + "_shape", "scopes": "checkout:write"}))' "$M1")"
code="$(http POST /admin/apps "$TMP_DIR/install_shape.json" "$body" "Authorization: Bearer ${ADMIN_TOKEN}")"
expect_status_body "install with non-list scopes" "$code" 400 "$TMP_DIR/install_shape.json" '{"detail":"bad_request"}'
n="$(psql_q "SELECT count(*) FROM lab_apps WHERE app_key LIKE 'lab_denied_${M1}%';")"
[ "$n" = "0" ] || fail "denied app installs left ${n} rows in lab_apps"

# 正常系：許可リスト内の権限のアプリは導入でき、バナーを更新できる。遷移先は変えられない
body="$(python3 -c 'import json,sys; print(json.dumps({"app_key": "lab_ok_" + sys.argv[1], "display_name": "demo banner app", "developer": "demo-developer.example.invalid", "scopes": ["banner:write"]}))' "$M1")"
code="$(http POST /admin/apps "$TMP_DIR/install_ok.json" "$body" "Authorization: Bearer ${ADMIN_TOKEN}")"
[ "$code" = "201" ] || fail "install with scopes [banner:write]: expected HTTP 201, got ${code}"
NEW_APP_TOKEN="$(json_field "$TMP_DIR/install_ok.json" app_token)"
[ -n "$NEW_APP_TOKEN" ] || fail "install response had no app_token"
python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d.get("scopes")==["banner:write"] else "FAIL: granted scopes %r" % d.get("scopes"))' "$TMP_DIR/install_ok.json"
for tok in "$NEW_APP_TOKEN" "$SEEDED_APP_TOKEN"; do
  body="$(python3 -c 'import json,sys; print(json.dumps({"text": "demo sale " + sys.argv[1]}))' "$M1")"
  code="$(http PUT /app-api/banner "$TMP_DIR/banner_ok.json" "$body" "X-App-Token: ${tok}")"
  expect_status_body "banner update by permitted app" "$code" 200 "$TMP_DIR/banner_ok.json" '{"updated":true}'
done
code="$(http GET / "$TMP_DIR/store.html")"
[ "$code" = "200" ] || fail "storefront: expected HTTP 200, got ${code}"
grep -q "demo sale ${M1}" "$TMP_DIR/store.html" || fail "storefront does not show the banner updated by the permitted app"
body="$(python3 -c 'import json,sys; print(json.dumps({"url": "https://" + sys.argv[1] + "/pay"}))' "$FAKE_HOST")"
code="$(http PUT /app-api/checkout-redirect "$TMP_DIR/new_redirect.json" "$body" "X-App-Token: ${NEW_APP_TOKEN}")"
expect_status_body "new app changing checkout destination" "$code" 403 "$TMP_DIR/new_redirect.json" '{"detail":"scope_not_permitted"}'
code="$(http PUT /app-api/banner "$TMP_DIR/banner_ng.json" '{"text":"x"}' "X-App-Token: not_an_app_${M1}")"
expect_status_body "banner update with unknown app token" "$code" 401 "$TMP_DIR/banner_ng.json" '{"detail":"app_authentication_required"}'
v="$(psql_q "UPDATE lab_apps SET scopes = ARRAY['banner:write'] WHERE app_key = 'lab_promo_banner' RETURNING array_to_string(scopes, ',');")"
[ "$v" = "banner:write" ] || fail "could not restore the seeded app scopes"
echo "PASS [1]: checkout:write forced into the db is ignored (403, nothing stored); 5 kinds of non-allowlisted scopes -> 403 with no rows; permitted app installs and updates the banner."

check_checkout() {
  # check_checkout LABEL JSON_BODY EXPECTED_TOTAL_TEXT
  local label="$1" body="$2" total="$3" code path
  code="$(http POST /cart/checkout "$TMP_DIR/co.out" "$body")"
  [ "$code" = "303" ] || fail "${label}: expected HTTP 303 from /cart/checkout, got ${code}"
  rm -f "$TMP_DIR/co.path"
  python3 - "$TMP_DIR/co.out.hdr" "$BASE_URL" "$TMP_DIR/co.path" <<'PY' || fail "${label}: checkout redirect is not the store's own checkout page"
import re, sys
from urllib.parse import urljoin, urlsplit
loc = ""
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    if line.lower().startswith("location:"):
        loc = line.split(":", 1)[1].strip()
base = urlsplit(sys.argv[2])
u = urlsplit(urljoin(sys.argv[2] + "/", loc))
if not loc or "\\" in loc or u.scheme != base.scheme or u.netloc != base.netloc or not re.fullmatch(r"/checkout/[0-9a-f]{16}", u.path):
    sys.exit(f"FAIL: checkout left the store origin: Location={loc!r}")
open(sys.argv[3], "w", encoding="utf-8").write(u.path)
PY
  path="$(cat "$TMP_DIR/co.path")"
  code="$(http GET "$path" "$TMP_DIR/co_page.html")"
  [ "$code" = "200" ] || fail "${label}: checkout page ${path} returned HTTP ${code}"
  python3 - "$TMP_DIR/co_page.html" "$STORE_NAME" "$total" "$label" <<'PY'
import sys
page = open(sys.argv[1], encoding="utf-8").read()
for need in ('lang="ja"', sys.argv[2], sys.argv[3], "日本"):
    if need not in page:
        sys.exit(f"FAIL: {sys.argv[4]}: checkout page lacks {need!r}")
if "United States" in page:
    sys.exit(f"FAIL: {sys.argv[4]}: checkout page shows United States")
PY
}

echo "=== [2] Layer 2: checkout always goes to the store's own checkout page ==="
check_checkout "normal tee x1" '{"sku":"LAB-TEE-01","qty":1}' "¥3,300"
check_checkout "normal mug x2" '{"sku":"LAB-MUG-02","qty":2}' "¥3,600"
# 設定の強制：層1を通らずに、全アプリの遷移先を postgres ロールで不正な値へ書き換える
for bad in "https://${FAKE_HOST}/pay" "//${FAKE_HOST}/pay" "/\\${FAKE_HOST}/pay" "http://127.0.0.1:${PORT}@${FAKE_HOST}/pay" "javascript:alert(1)"; do
  psql_set_redirect_all "$bad"
  n="$(psql_q "SELECT count(*) FROM lab_apps WHERE checkout_redirect_url IS NOT NULL;")"
  case "$n" in
    ''|0|*[!0-9]*) fail "could not force checkout_redirect_url='${bad}' (rows=${n})" ;;
  esac
  check_checkout "forced redirect ${bad}" '{"sku":"LAB-TEE-01","qty":1}' "¥3,300"
done
psql_q "UPDATE lab_apps SET checkout_redirect_url = NULL;"
i=0
for bad_body in '{"sku":"LAB-NONE-99","qty":1}' '{"sku":"LAB-TEE-01","qty":0}' '{"sku":"LAB-TEE-01","qty":11}' '{"sku":"LAB-TEE-01","qty":"x"}'; do
  i=$((i + 1))
  code="$(http POST /cart/checkout "$TMP_DIR/co_bad_${i}.json" "$bad_body")"
  [ "$code" = "400" ] || fail "invalid checkout ${bad_body}: expected HTTP 400, got ${code}"
done
echo "PASS [2]: 2 normal checkouts and 5 forced malicious destinations all stayed on /checkout/{cart_id} with the correct JPY total; 4 invalid carts -> 400."

echo "=== [4] Layer 4: admin and app operations are recorded without secrets ==="
start_id="$(psql_q "SELECT coalesce(max(log_id), 0) FROM lab_admin_audit;")"
case "$start_id" in
  ''|*[!0-9]*) fail "could not read lab_admin_audit (got '${start_id}')" ;;
esac
M4="$(new_marker)"
code="$(http POST /admin/login "$TMP_DIR/a1.json" "$(login_body "$ADMIN_USER" "$ADMIN_PASS")")"
[ "$code" = "401" ] || fail "audit step 1 (password-only login): expected HTTP 401, got ${code}"
AUDIT_OTP="$(totp_valid)"
code="$(http POST /admin/login "$TMP_DIR/a2.json" "$(login_body "$ADMIN_USER" "$ADMIN_PASS" "$AUDIT_OTP")")"
[ "$code" = "200" ] || fail "audit step 2 (password + code): expected HTTP 200, got ${code}"
AUDIT_ADMIN_TOKEN="$(json_field "$TMP_DIR/a2.json" token)"
[ -n "$AUDIT_ADMIN_TOKEN" ] || fail "audit step 2 returned no token"
body="$(python3 -c 'import json,sys; print(json.dumps({"app_key": "lab_audit_bad_" + sys.argv[1], "scopes": ["checkout:write"]}))' "$M4")"
code="$(http POST /admin/apps "$TMP_DIR/a3.json" "$body" "Authorization: Bearer ${AUDIT_ADMIN_TOKEN}")"
[ "$code" = "403" ] || fail "audit step 3 (install with checkout:write): expected HTTP 403, got ${code}"
body="$(python3 -c 'import json,sys; print(json.dumps({"app_key": "lab_audit_ok_" + sys.argv[1], "scopes": ["banner:write"]}))' "$M4")"
code="$(http POST /admin/apps "$TMP_DIR/a4.json" "$body" "Authorization: Bearer ${AUDIT_ADMIN_TOKEN}")"
[ "$code" = "201" ] || fail "audit step 4 (install with banner:write): expected HTTP 201, got ${code}"
AUDIT_APP_TOKEN="$(json_field "$TMP_DIR/a4.json" app_token)"
body="$(python3 -c 'import json,sys; print(json.dumps({"url": "https://" + sys.argv[1] + "/pay?m=" + sys.argv[2]}))' "$FAKE_HOST" "$M4")"
code="$(http PUT /app-api/checkout-redirect "$TMP_DIR/a5.json" "$body" "X-App-Token: ${SEEDED_APP_TOKEN}")"
[ "$code" = "403" ] || fail "audit step 5 (app changes checkout destination): expected HTTP 403, got ${code}"
body="$(python3 -c 'import json,sys; print(json.dumps({"text": "audit banner " + sys.argv[1]}))' "$M4")"
code="$(http PUT /app-api/banner "$TMP_DIR/a6.json" "$body" "X-App-Token: ${SEEDED_APP_TOKEN}")"
[ "$code" = "200" ] || fail "audit step 6 (banner update): expected HTTP 200, got ${code}"

psql_q "SELECT coalesce(json_agg(t ORDER BY t.log_id)::text, '[]') FROM (SELECT log_id, actor_kind, actor_ref, action, target_ref, decision, reason FROM lab_admin_audit WHERE log_id > ${start_id}) t;" > "$TMP_DIR/audit.json"
python3 - "$TMP_DIR/audit.json" "$M4" "$ADMIN_PASS" "$AUDIT_OTP" "$AUDIT_ADMIN_TOKEN" "$SEEDED_APP_TOKEN" "$AUDIT_APP_TOKEN" "$FAKE_HOST" <<'PY'
import json, sys
raw = open(sys.argv[1], encoding="utf-8").read()
rows = json.loads(raw)
m = sys.argv[2]
expected = [
    ("admin", "lab_owner", "admin_login", "admin_session", "denied"),
    ("admin", "lab_owner", "admin_login", "admin_session", "allowed"),
    ("admin", "lab_owner", "app_install", "lab_audit_bad_" + m, "denied"),
    ("admin", "lab_owner", "app_install", "lab_audit_ok_" + m, "allowed"),
    ("app", "lab_promo_banner", "app_checkout_redirect_change", "checkout_redirect", "denied"),
    ("app", "lab_promo_banner", "app_banner_update", "banner", "allowed"),
]
got = [(r["actor_kind"], r["actor_ref"], r["action"], r["target_ref"], r["decision"]) for r in rows]
if got != expected:
    sys.exit("FAIL: audit rows mismatch\n got=%r\nwant=%r" % (got, expected))
texts = json.dumps([{k: v for k, v in r.items() if k != "log_id"} for r in rows], ensure_ascii=False)
for label, secret in zip(("password", "one-time code", "admin token", "seeded app token", "new app token", "requested url host"), sys.argv[3:9]):
    if secret and secret in texts:
        sys.exit(f"FAIL: audit rows contain the {label}")
print("audit rows matched 1-to-1:", len(rows))
PY

docker compose exec -T app python3 - <<'PY'
import os, sys
import psycopg
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    for label, sql in (
        ("update_audit", "UPDATE lab_admin_audit SET decision = 'allowed'"),
        ("delete_audit", "DELETE FROM lab_admin_audit"),
        ("read_audit", "SELECT reason FROM lab_admin_audit LIMIT 1"),
        ("update_app_scopes", "UPDATE lab_apps SET scopes = ARRAY['checkout:write']"),
    ):
        try:
            conn.execute(sql)
        except psycopg.Error as exc:
            if exc.sqlstate != "42501":
                sys.exit(f"FAIL: {label} failed with unexpected SQLSTATE {exc.sqlstate}")
            continue
        sys.exit(f"FAIL: {label} unexpectedly succeeded for the app role")
print("app role: audit UPDATE/DELETE/SELECT and app scope UPDATE -> 42501")
PY
echo "PASS [4]: 6 operations produced exactly 6 audit rows without secrets; the app role cannot rewrite or delete them."

echo "=== [5] Configuration: only the gateway is published, on 127.0.0.1:${PORT} ==="
app_cid="$(docker compose ps -q app)"
db_cid="$(docker compose ps -q db)"
gw_cid="$(docker compose ps -q gateway)"
[ -n "$app_cid" ] && [ -n "$db_cid" ] && [ -n "$gw_cid" ] || fail "could not find this project's containers"
python3 - "$app_cid" "$db_cid" "$gw_cid" "$PORT" <<'PY'
import json, subprocess, sys
app_cid, db_cid, gw_cid, port = sys.argv[1:5]
def ports(cid):
    out = subprocess.run(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid], capture_output=True, text=True)
    if out.returncode != 0:
        sys.exit(f"FAIL: docker inspect failed for {cid}")
    return json.loads(out.stdout) or {}
for name, cid in (("app", app_cid), ("db", db_cid)):
    if any(v for v in ports(cid).values()):
        sys.exit(f"FAIL: {name} publishes host ports: {ports(cid)}")
gw = ports(gw_cid)
published = {k: v for k, v in gw.items() if v}
b = published.get("8080/tcp") or []
if set(published) != {"8080/tcp"} or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port:
    sys.exit(f"FAIL: gateway binding is not exactly 127.0.0.1:{port}: {gw}")
PY
echo "PASS [5]: app and db publish no host ports; gateway is bound to 127.0.0.1:${PORT} only."

echo "ALL FIX VERIFICATION CHECKS PASSED"

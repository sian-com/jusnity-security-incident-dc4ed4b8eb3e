-- 教材用の架空ストア（多層修正済みの構成：solution）
-- 商品・管理者・外部アプリ・バナーはすべて架空のデータです。実在のサービスの設計を写したものではありません。

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass';

CREATE TABLE lab_products (
    sku         TEXT PRIMARY KEY,
    title       TEXT NOT NULL,
    price_jpy   INTEGER NOT NULL CHECK (price_jpy > 0),
    sort_order  INTEGER NOT NULL
);

INSERT INTO lab_products (sku, title, price_jpy, sort_order) VALUES
    ('LAB-TEE-01', 'デモTシャツ（架空）', 3300, 1),
    ('LAB-MUG-02', 'デモマグカップ（架空）', 1800, 2),
    ('LAB-STK-03', 'デモステッカーセット（架空）', 600, 3);

CREATE TABLE lab_carts (
    cart_id     TEXT PRIMARY KEY,
    sku         TEXT NOT NULL REFERENCES lab_products (sku),
    qty         INTEGER NOT NULL CHECK (qty BETWEEN 1 AND 10),
    total_jpy   INTEGER NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ストアの管理アカウント。層3：二要素目（ワンタイムコード）を既定で必須にする（アプリ側もこの設定に頼らず必ず求める）
CREATE TABLE lab_admins (
    admin_id       SERIAL PRIMARY KEY,
    username       TEXT NOT NULL UNIQUE,
    display_name   TEXT NOT NULL,
    contact_email  TEXT NOT NULL,
    password_hash  TEXT NOT NULL,
    totp_seed      TEXT NOT NULL,
    mfa_required   BOOLEAN NOT NULL DEFAULT TRUE
);

INSERT INTO lab_admins (username, display_name, contact_email, password_hash, totp_seed, mfa_required) VALUES
    ('lab_owner', '山田 太郎', 'taro.yamada@example.invalid', crypt('owner-demo-pass', gen_salt('bf', 8)), 'lab-demo-totp-seed-owner', TRUE);

CREATE TABLE lab_admin_sessions (
    token         TEXT PRIMARY KEY,
    admin_id      INTEGER NOT NULL REFERENCES lab_admins (admin_id),
    mfa_verified  BOOLEAN NOT NULL DEFAULT FALSE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ NOT NULL
);

-- ストアに導入された外部アプリ。scopes はアプリが持つ権限、checkout_redirect_url はアプリが登録した「決済の遷移先」
CREATE TABLE lab_apps (
    app_id                 SERIAL PRIMARY KEY,
    app_key                TEXT NOT NULL UNIQUE,
    display_name           TEXT NOT NULL,
    developer              TEXT NOT NULL,
    scopes                 TEXT[] NOT NULL DEFAULT '{}',
    app_token              TEXT NOT NULL UNIQUE,
    checkout_redirect_url  TEXT,
    status                 TEXT NOT NULL DEFAULT 'active',
    installed_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 層1：販促バナー用のアプリには、バナーの更新に要る権限（banner:write）だけを付ける
INSERT INTO lab_apps (app_key, display_name, developer, scopes, app_token) VALUES
    ('lab_promo_banner', 'デモ販促バナー（架空）', 'demo-developer.example.invalid', ARRAY['banner:write'], 'app_demo_promo_token');

CREATE TABLE lab_banners (
    banner_id       INTEGER PRIMARY KEY,
    text            TEXT NOT NULL,
    updated_by_app  TEXT NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO lab_banners (banner_id, text, updated_by_app) VALUES
    (1, '年末セール開催中（架空）', 'lab_promo_banner');

-- 層4：管理操作の記録表。アプリ用ロールは追記だけでき、読み取り・書き換え・削除はできない
CREATE TABLE lab_admin_audit (
    log_id       BIGSERIAL PRIMARY KEY,
    occurred_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_kind   TEXT NOT NULL,
    actor_ref    TEXT NOT NULL,
    action       TEXT NOT NULL,
    target_ref   TEXT NOT NULL,
    decision     TEXT NOT NULL,
    reason       TEXT NOT NULL
);

-- アプリ用ロールの権限は、各画面・APIに要る表と操作だけにする
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
GRANT SELECT ON lab_products TO lab_app;
GRANT SELECT, INSERT ON lab_carts TO lab_app;
GRANT SELECT ON lab_admins TO lab_app;
GRANT SELECT, INSERT ON lab_admin_sessions TO lab_app;
GRANT SELECT, INSERT ON lab_apps TO lab_app;
GRANT SELECT, UPDATE ON lab_banners TO lab_app;
GRANT INSERT ON lab_admin_audit TO lab_app;
GRANT USAGE ON SEQUENCE lab_apps_app_id_seq, lab_admin_audit_log_id_seq TO lab_app;

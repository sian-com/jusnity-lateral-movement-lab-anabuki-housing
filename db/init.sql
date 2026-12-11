-- 教材用の架空データ（実在の人物・組織・住所・連絡先ではありません）

CREATE TABLE lab_customer_records (
    record_id     INTEGER PRIMARY KEY,
    full_name     TEXT NOT NULL,
    address       TEXT NOT NULL,
    phone         TEXT NOT NULL,
    email         TEXT NOT NULL,
    contract_type TEXT NOT NULL
);

INSERT INTO lab_customer_records VALUES
    (1, '山田 太郎', '東京都サンプル区1-1-1', '090-0000-0011', 'taro.yamada@example.invalid', '管理受託（架空）'),
    (2, '佐藤 花子', '東京都サンプル区2-2-2', '090-0000-0012', 'hanako.sato@example.invalid', '賃貸管理（架空）'),
    (3, '鈴木 一郎', '東京都サンプル区3-3-3', '090-0000-0013', 'ichiro.suzuki@example.invalid', '管理受託（架空）'),
    (4, '高橋 美咲', '東京都サンプル区4-4-4', '090-0000-0014', 'misaki.takahashi@example.invalid', '入居申込（架空）'),
    (5, '田中 健太', '東京都サンプル区5-5-5', '090-0000-0015', 'kenta.tanaka@example.invalid', '賃貸管理（架空）');

CREATE TABLE lab_files (
    file_id        INTEGER PRIMARY KEY,
    file_name      TEXT NOT NULL,
    owner_dept     TEXT NOT NULL,
    classification TEXT NOT NULL
);

INSERT INTO lab_files VALUES
    (1, 'lab_maintenance_plan_2026.xlsx', 'facility', 'internal'),
    (2, 'lab_board_minutes_202601.pdf', 'management', 'internal'),
    (3, 'lab_customer_master.csv', 'customer', 'confidential'),
    (4, 'lab_tenant_applications.csv', 'leasing', 'confidential');

CREATE TABLE lab_ops_heartbeat (
    id         INTEGER PRIMARY KEY,
    checked_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    note       TEXT NOT NULL
);
INSERT INTO lab_ops_heartbeat (id, note) VALUES (1, 'nightly job ok');

-- ログイン試行の記録先（アプリは追記だけできる）
CREATE TABLE lab_auth_events (
    event_id    BIGSERIAL PRIMARY KEY,
    at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    src_ip      TEXT,
    target_host TEXT,
    username    TEXT,
    result      TEXT,
    reason      TEXT,
    off_hours   BOOLEAN
);

-- 既定で PUBLIC に付く接続権を外し、使うロールにだけ与える
REVOKE ALL ON DATABASE lab_core FROM PUBLIC;

-- アプリ（fs01）が使う接続ロール：読む表と記録の追記だけ
CREATE ROLE lab_app LOGIN PASSWORD 'demo_app_db_pass';
GRANT CONNECT ON DATABASE lab_core TO lab_app;
GRANT USAGE ON SCHEMA public TO lab_app;
GRANT SELECT ON lab_customer_records, lab_files TO lab_app;
GRANT INSERT ON lab_auth_events TO lab_app;
GRANT USAGE ON SEQUENCE lab_auth_events_event_id_seq TO lab_app;

-- 夜間処理の運用アカウント：DB だけのパスワードにし、管理者権限を外して運用の表だけを読める
CREATE ROLE lab_ops LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS
    PASSWORD 'demo_ops_db_only_pass';
GRANT CONNECT ON DATABASE lab_core TO lab_ops;
GRANT USAGE ON SCHEMA public TO lab_ops;
GRANT SELECT ON lab_ops_heartbeat TO lab_ops;

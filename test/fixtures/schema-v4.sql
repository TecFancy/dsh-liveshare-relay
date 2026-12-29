-- Схема БД релея версии 4 (миграции current < 1 .. current < 4 из src/store/index.ts).
-- Нужна тестам апгрейда: собираем базу «как до v5», кладём в неё данные и
-- открываем через openStores(), чтобы проверить миграцию v4 → v5 и её откат.

CREATE TABLE owners (
  owner_id     TEXT PRIMARY KEY,
  subject_id   TEXT NOT NULL,
  display_name TEXT NOT NULL,
  provider_id  TEXT NOT NULL,
  tenant_id    TEXT NOT NULL
);

CREATE TABLE owner_credentials (
  credential_hash TEXT PRIMARY KEY,
  owner_id        TEXT NOT NULL REFERENCES owners(owner_id) ON DELETE CASCADE,
  expires_at      INTEGER NOT NULL,
  revoked         INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_owner_credentials_owner ON owner_credentials(owner_id);

CREATE TABLE owner_auth_codes (
  code_hash    TEXT PRIMARY KEY,
  owner_id     TEXT NOT NULL REFERENCES owners(owner_id) ON DELETE CASCADE,
  challenge    TEXT NOT NULL,
  instance_key TEXT NOT NULL,
  expires_at   INTEGER NOT NULL,
  used_at      INTEGER
);

CREATE TABLE web_sessions (
  session_hash TEXT PRIMARY KEY,
  user_id      TEXT NOT NULL,
  scope        TEXT NOT NULL CHECK (scope IN ('owner', 'viewer')),
  csrf_token   TEXT NOT NULL,
  expires_at   INTEGER NOT NULL
);
CREATE INDEX idx_web_sessions_user ON web_sessions(user_id);

CREATE TABLE shares (
  share_id            TEXT PRIMARY KEY,
  owner_id            TEXT NOT NULL REFERENCES owners(owner_id) ON DELETE CASCADE,
  session_id          TEXT NOT NULL,
  session_title       TEXT NOT NULL,
  access_mode         TEXT NOT NULL CHECK (access_mode IN ('open', 'selected')),
  session_mode        TEXT NOT NULL CHECK (session_mode IN ('view', 'write')),
  allows_fork         INTEGER NOT NULL DEFAULT 0,
  allowed_subject_ids TEXT NOT NULL DEFAULT '[]',
  expires_at          INTEGER,
  stopped             INTEGER NOT NULL DEFAULT 0,
  created_at          INTEGER NOT NULL,
  access_version      INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX idx_shares_owner ON shares(owner_id);

CREATE TABLE audit_events (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  at         INTEGER NOT NULL,
  event      TEXT NOT NULL,
  owner_id   TEXT,
  share_id   TEXT,
  actor_key  TEXT,
  outcome    TEXT NOT NULL,
  detail     TEXT
);
CREATE INDEX idx_audit_owner ON audit_events(owner_id, at);
CREATE INDEX idx_audit_share ON audit_events(share_id, at);

-- v2
ALTER TABLE shares ADD COLUMN owner_display_name TEXT NOT NULL DEFAULT '';
ALTER TABLE shares ADD COLUMN dsh_version TEXT;

-- v3
CREATE TABLE users (
  user_id       TEXT PRIMARY KEY,
  subject_id    TEXT NOT NULL,
  display_name  TEXT NOT NULL,
  password_hash TEXT,
  provider_id   TEXT NOT NULL DEFAULT 'local',
  tenant_id     TEXT NOT NULL DEFAULT 'default',
  disabled      INTEGER NOT NULL DEFAULT 0,
  created_at    INTEGER NOT NULL,
  updated_at    INTEGER NOT NULL
);

CREATE TABLE user_roles (
  user_id TEXT NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
  role    TEXT NOT NULL CHECK (role IN ('owner','viewer','watch-only','banned','admin')),
  PRIMARY KEY (user_id, role)
);
CREATE INDEX idx_user_roles_role ON user_roles(role);

-- v4
ALTER TABLE shares ADD COLUMN policy TEXT NOT NULL DEFAULT 'interactive'
  CHECK (policy IN ('interactive', 'watch-only'));

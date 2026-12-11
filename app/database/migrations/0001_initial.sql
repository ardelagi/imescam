-- IME Anti-Scam initial schema. All timestamps are UTC ISO-8601 strings.

CREATE TABLE IF NOT EXISTS guild_config (
    guild_id                  INTEGER PRIMARY KEY,
    alert_channel_id          INTEGER,
    scan_enabled              INTEGER NOT NULL DEFAULT 1 CHECK (scan_enabled IN (0, 1)),
    ai_enabled                INTEGER NOT NULL DEFAULT 1 CHECK (ai_enabled IN (0, 1)),
    auto_delete_verified_hash INTEGER CHECK (auto_delete_verified_hash IN (0, 1)),
    scan_edited_messages      INTEGER CHECK (scan_edited_messages IN (0, 1)),
    hash_match_threshold      INTEGER CHECK (hash_match_threshold BETWEEN 0 AND 16),
    updated_by                INTEGER,
    created_at                TEXT NOT NULL,
    updated_at                TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS case_counters (
    day        TEXT PRIMARY KEY,
    last_value INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS security_cases (
    case_id           TEXT PRIMARY KEY,
    guild_id          INTEGER NOT NULL,
    channel_id        INTEGER NOT NULL,
    message_id        INTEGER NOT NULL,
    user_id           INTEGER NOT NULL,
    username          TEXT,
    category          TEXT NOT NULL,
    result_status     TEXT NOT NULL CHECK (result_status IN
                        ('SAFE','SUSPICIOUS','SCAM','UNKNOWN','PENDING_REVIEW','FALSE_POSITIVE')),
    risk_level        TEXT NOT NULL CHECK (risk_level IN ('NONE','LOW','MEDIUM','HIGH','CRITICAL')),
    risk_score        REAL NOT NULL,
    confidence        REAL,
    priority          TEXT NOT NULL CHECK (priority IN ('LOW','NORMAL','HIGH')),
    signals_json      TEXT NOT NULL DEFAULT '[]',
    ai_summary        TEXT,
    ai_status         TEXT,
    content_excerpt   TEXT,
    urls_json         TEXT NOT NULL DEFAULT '[]',
    attachments_json  TEXT NOT NULL DEFAULT '[]',
    hash_matched      INTEGER NOT NULL DEFAULT 0 CHECK (hash_matched IN (0, 1)),
    matched_hash_id   INTEGER REFERENCES verified_hashes(id) ON DELETE SET NULL,
    auto_deleted      INTEGER NOT NULL DEFAULT 0 CHECK (auto_deleted IN (0, 1)),
    review_status     TEXT NOT NULL DEFAULT 'PENDING' CHECK (review_status IN
                        ('PENDING','IN_PROGRESS','RESOLVED','DISMISSED','FALSE_POSITIVE')),
    locked_by         INTEGER,
    locked_at         TEXT,
    resolved_by       INTEGER,
    resolved_action   TEXT,
    resolution_reason TEXT,
    resolved_at       TEXT,
    alert_channel_id  INTEGER,
    alert_message_id  INTEGER,
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL
);
-- One case per Discord message: re-scans and every analysis stage attach to it.
CREATE UNIQUE INDEX IF NOT EXISTS ux_cases_guild_message ON security_cases(guild_id, message_id);
CREATE INDEX IF NOT EXISTS ix_cases_user ON security_cases(user_id, created_at);
CREATE INDEX IF NOT EXISTS ix_cases_review ON security_cases(review_status, created_at);
CREATE INDEX IF NOT EXISTS ix_cases_created ON security_cases(created_at);

CREATE TABLE IF NOT EXISTS case_events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id     TEXT NOT NULL REFERENCES security_cases(case_id) ON DELETE CASCADE,
    event_type  TEXT NOT NULL,
    actor_id    INTEGER,
    data_json   TEXT NOT NULL DEFAULT '{}',
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_case_events_case ON case_events(case_id, created_at);

CREATE TABLE IF NOT EXISTS scan_results (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    guild_id      INTEGER NOT NULL,
    channel_id    INTEGER NOT NULL,
    message_id    INTEGER NOT NULL,
    user_id       INTEGER NOT NULL,
    revision      TEXT NOT NULL,
    trigger       TEXT NOT NULL DEFAULT 'create',
    status        TEXT NOT NULL,
    risk_level    TEXT NOT NULL,
    risk_score    REAL NOT NULL,
    category      TEXT NOT NULL,
    ai_status     TEXT,
    hash_matched  INTEGER NOT NULL DEFAULT 0,
    case_id       TEXT REFERENCES security_cases(case_id) ON DELETE SET NULL,
    duration_ms   REAL,
    created_at    TEXT NOT NULL,
    UNIQUE (message_id, revision)
);
CREATE INDEX IF NOT EXISTS ix_scan_user ON scan_results(user_id, created_at);
CREATE INDEX IF NOT EXISTS ix_scan_created ON scan_results(created_at);
CREATE INDEX IF NOT EXISTS ix_scan_status ON scan_results(status, created_at);

CREATE TABLE IF NOT EXISTS verified_hashes (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    hash_value        TEXT NOT NULL,
    algorithm         TEXT NOT NULL CHECK (algorithm IN ('phash','dhash')),
    category          TEXT NOT NULL,
    source_message_id INTEGER,
    source_case_id    TEXT,
    note              TEXT,
    verified_by       INTEGER NOT NULL,
    added_at          TEXT NOT NULL,
    removed_at        TEXT,
    removed_by        INTEGER,
    active            INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    UNIQUE (algorithm, hash_value)
);
CREATE INDEX IF NOT EXISTS ix_hashes_active ON verified_hashes(active);

CREATE TABLE IF NOT EXISTS hash_history (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    hash_id     INTEGER NOT NULL REFERENCES verified_hashes(id) ON DELETE CASCADE,
    action      TEXT NOT NULL CHECK (action IN ('ADD','REACTIVATE','REMOVE','DEACTIVATE_FALSE_POSITIVE','MATCH')),
    actor_id    INTEGER,
    case_id     TEXT,
    reason      TEXT,
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_hash_history_hash ON hash_history(hash_id, created_at);

CREATE TABLE IF NOT EXISTS allowlist (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    guild_id    INTEGER NOT NULL,
    entry_type  TEXT NOT NULL CHECK (entry_type IN ('user','role','channel','domain')),
    value       TEXT NOT NULL,
    list_type   TEXT NOT NULL DEFAULT 'allow' CHECK (list_type IN ('allow','deny')),
    note        TEXT,
    added_by    INTEGER NOT NULL,
    created_at  TEXT NOT NULL,
    UNIQUE (guild_id, entry_type, value, list_type)
);
CREATE INDEX IF NOT EXISTS ix_allowlist_guild ON allowlist(guild_id, entry_type);

CREATE TABLE IF NOT EXISTS moderation_actions (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id         TEXT REFERENCES security_cases(case_id) ON DELETE SET NULL,
    guild_id        INTEGER NOT NULL,
    target_user_id  INTEGER,
    message_id      INTEGER,
    moderator_id    INTEGER,           -- NULL = system (verified hash auto-delete)
    action          TEXT NOT NULL CHECK (action IN
                      ('AUTO_DELETE_HASH','DELETE_MESSAGE','TIMEOUT_MEMBER','BAN_MEMBER',
                       'FALSE_POSITIVE','DISMISS_REPORT')),
    reason          TEXT,
    result          TEXT NOT NULL CHECK (result IN ('SUCCESS','FAILED')),
    error           TEXT,
    details_json    TEXT NOT NULL DEFAULT '{}',
    created_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_modactions_case ON moderation_actions(case_id);
CREATE INDEX IF NOT EXISTS ix_modactions_moderator ON moderation_actions(moderator_id, created_at);
CREATE INDEX IF NOT EXISTS ix_modactions_target ON moderation_actions(target_user_id, created_at);
CREATE INDEX IF NOT EXISTS ix_modactions_created ON moderation_actions(created_at);

-- Structured mirror of all eight log categories (survives file rotation).
CREATE TABLE IF NOT EXISTS audit_logs (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    category        TEXT NOT NULL CHECK (category IN
                      ('system','detection','ai','moderation','hash','security','api','performance')),
    event           TEXT NOT NULL,
    level           TEXT NOT NULL DEFAULT 'INFO',
    case_id         TEXT,
    correlation_id  TEXT,
    guild_id        INTEGER,
    user_id         INTEGER,
    actor_id        INTEGER,
    message_id      INTEGER,
    data_json       TEXT NOT NULL DEFAULT '{}',
    created_at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_audit_category_created ON audit_logs(category, created_at);
CREATE INDEX IF NOT EXISTS ix_audit_case ON audit_logs(case_id);
CREATE INDEX IF NOT EXISTS ix_audit_correlation ON audit_logs(correlation_id);
CREATE INDEX IF NOT EXISTS ix_audit_user ON audit_logs(user_id, created_at);
CREATE INDEX IF NOT EXISTS ix_audit_actor ON audit_logs(actor_id, created_at);
CREATE INDEX IF NOT EXISTS ix_audit_message ON audit_logs(message_id);
CREATE INDEX IF NOT EXISTS ix_audit_level ON audit_logs(level, created_at);

CREATE TABLE IF NOT EXISTS security_events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    guild_id     INTEGER,
    event_type   TEXT NOT NULL,
    severity     TEXT NOT NULL DEFAULT 'INFO' CHECK (severity IN ('INFO','WARNING','CRITICAL')),
    actor_id     INTEGER,
    target       TEXT,
    case_id      TEXT,
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_secevents_created ON security_events(created_at);
CREATE INDEX IF NOT EXISTS ix_secevents_actor ON security_events(actor_id, created_at);
CREATE INDEX IF NOT EXISTS ix_secevents_case ON security_events(case_id);

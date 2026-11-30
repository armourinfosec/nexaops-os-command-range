-- NexaOps Infrastructure Manager — database schema (SQLite)
-- Timestamps are UTC text in 'YYYY-MM-DD HH:MM:SS' form.

PRAGMA foreign_keys = ON;

CREATE TABLE users (
    id              INTEGER PRIMARY KEY,
    username        TEXT NOT NULL UNIQUE COLLATE NOCASE,
    full_name       TEXT NOT NULL,
    email           TEXT NOT NULL,
    password_hash   TEXT NOT NULL DEFAULT '',
    role            TEXT NOT NULL CHECK (role IN ('Administrator', 'Operator', 'Viewer')),
    job_title       TEXT NOT NULL DEFAULT '',
    department      TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at      TEXT NOT NULL DEFAULT (datetime('now')),
    last_login_at   TEXT
);

CREATE TABLE sites (
    id          INTEGER PRIMARY KEY,
    code        TEXT NOT NULL UNIQUE,
    name        TEXT NOT NULL,
    city        TEXT NOT NULL,
    country     TEXT NOT NULL,
    site_type   TEXT NOT NULL
);

CREATE TABLE hosts (
    id               INTEGER PRIMARY KEY,
    hostname         TEXT NOT NULL UNIQUE,
    fqdn             TEXT NOT NULL UNIQUE,
    ip_address       TEXT NOT NULL,
    site_id          INTEGER NOT NULL REFERENCES sites(id),
    environment      TEXT NOT NULL,
    role             TEXT NOT NULL,
    os               TEXT NOT NULL,
    cpu_cores        INTEGER NOT NULL DEFAULT 4,
    memory_gb        INTEGER NOT NULL DEFAULT 16,
    disk_gb          INTEGER NOT NULL DEFAULT 200,
    owner_team       TEXT NOT NULL,
    criticality      TEXT NOT NULL CHECK (criticality IN ('critical', 'high', 'medium', 'low')),
    management_port  INTEGER NOT NULL DEFAULT 22,
    status           TEXT NOT NULL DEFAULT 'up' CHECK (status IN ('up', 'down', 'degraded', 'maintenance')),
    latency_ms       INTEGER,
    last_check_at    TEXT,
    uptime_30d       REAL NOT NULL DEFAULT 100.0,
    tags             TEXT NOT NULL DEFAULT '',
    serial_number    TEXT NOT NULL DEFAULT '',
    commissioned_on  TEXT NOT NULL DEFAULT '',
    notes            TEXT NOT NULL DEFAULT ''
);

CREATE TABLE host_checks (
    id          INTEGER PRIMARY KEY,
    host_id     INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    checked_at  TEXT NOT NULL,
    status      TEXT NOT NULL,
    latency_ms  INTEGER,
    source      TEXT NOT NULL DEFAULT 'poller'
);
CREATE INDEX idx_host_checks_host_time ON host_checks(host_id, checked_at);
CREATE INDEX idx_host_checks_time ON host_checks(checked_at);

CREATE TABLE alerts (
    id               INTEGER PRIMARY KEY,
    host_id          INTEGER REFERENCES hosts(id) ON DELETE SET NULL,
    severity         TEXT NOT NULL CHECK (severity IN ('critical', 'warning', 'info')),
    title            TEXT NOT NULL,
    detail           TEXT NOT NULL DEFAULT '',
    status           TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'resolved')),
    created_at       TEXT NOT NULL,
    acknowledged_by  TEXT,
    acknowledged_at  TEXT
);

CREATE TABLE diagnostic_runs (
    id           INTEGER PRIMARY KEY,
    username     TEXT NOT NULL,
    probe        TEXT NOT NULL,
    tool         TEXT NOT NULL,
    target       TEXT NOT NULL,
    count        INTEGER,
    status       TEXT NOT NULL,
    exit_code    INTEGER,
    duration_ms  INTEGER,
    output       TEXT NOT NULL DEFAULT '',
    created_at   TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE dns_queries (
    id           INTEGER PRIMARY KEY,
    username     TEXT NOT NULL,
    hostname     TEXT NOT NULL,
    record_type  TEXT NOT NULL,
    status       TEXT NOT NULL,
    duration_ms  INTEGER,
    output       TEXT NOT NULL DEFAULT '',
    created_at   TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE documents (
    id            INTEGER PRIMARY KEY,
    folder        TEXT NOT NULL,
    name          TEXT NOT NULL,
    stored_name   TEXT NOT NULL UNIQUE,
    size          INTEGER NOT NULL DEFAULT 0,
    content_type  TEXT NOT NULL DEFAULT 'application/octet-stream',
    checksum      TEXT NOT NULL DEFAULT '',
    description   TEXT NOT NULL DEFAULT '',
    uploaded_by   TEXT NOT NULL,
    uploaded_at   TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX idx_documents_folder ON documents(folder);

CREATE TABLE conversions (
    id                  INTEGER PRIMARY KEY,
    document_id         INTEGER,
    source_name         TEXT NOT NULL,
    target_format       TEXT NOT NULL,
    compression_level   INTEGER,
    save_as             TEXT NOT NULL DEFAULT '',
    output_document_id  INTEGER,
    status              TEXT NOT NULL,
    message             TEXT NOT NULL DEFAULT '',
    username            TEXT NOT NULL,
    created_at          TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE processing_jobs (
    id                  INTEGER PRIMARY KEY,
    document_id         INTEGER,
    source_name         TEXT NOT NULL,
    operation           TEXT NOT NULL,
    width               INTEGER,
    height              INTEGER,
    output_document_id  INTEGER,
    status              TEXT NOT NULL,
    message             TEXT NOT NULL DEFAULT '',
    username            TEXT NOT NULL,
    created_at          TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE backup_sets (
    id              INTEGER PRIMARY KEY,
    name            TEXT NOT NULL UNIQUE,
    folder          TEXT NOT NULL,
    schedule        TEXT NOT NULL,
    retention_days  INTEGER NOT NULL DEFAULT 14,
    compression     TEXT NOT NULL DEFAULT 'gzip',
    destination     TEXT NOT NULL DEFAULT 'backup-01.nexaops.internal:/srv/backup',
    enabled         INTEGER NOT NULL DEFAULT 1,
    last_run_at     TEXT,
    last_status     TEXT
);

CREATE TABLE backup_runs (
    id            INTEGER PRIMARY KEY,
    set_id        INTEGER NOT NULL REFERENCES backup_sets(id) ON DELETE CASCADE,
    started_at    TEXT NOT NULL,
    finished_at   TEXT,
    status        TEXT NOT NULL,
    archive_name  TEXT,
    size          INTEGER,
    file_count    INTEGER,
    triggered_by  TEXT NOT NULL,
    message       TEXT NOT NULL DEFAULT ''
);

CREATE TABLE reports (
    id            INTEGER PRIMARY KEY,
    title         TEXT NOT NULL,
    report_type   TEXT NOT NULL,
    period_from   TEXT NOT NULL,
    period_to     TEXT NOT NULL,
    format        TEXT NOT NULL DEFAULT 'txt',
    filename      TEXT,
    size          INTEGER,
    status        TEXT NOT NULL,
    message       TEXT NOT NULL DEFAULT '',
    requested_by  TEXT NOT NULL,
    created_at    TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE log_digest_rules (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL,
    source      TEXT NOT NULL CHECK (source IN ('application', 'auth', 'network', 'backup')),
    pattern     TEXT NOT NULL,
    severity    TEXT NOT NULL CHECK (severity IN ('high', 'medium', 'low')),
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_by  TEXT NOT NULL,
    created_at  TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at  TEXT
);

CREATE TABLE scheduled_jobs (
    id                INTEGER PRIMARY KEY,
    name              TEXT NOT NULL,
    job_type          TEXT NOT NULL CHECK (job_type IN ('port_audit', 'log_digest', 'backup', 'availability_poll')),
    description       TEXT NOT NULL DEFAULT '',
    targets           TEXT NOT NULL DEFAULT '',
    ports             TEXT NOT NULL DEFAULT '',
    backup_set_id     INTEGER REFERENCES backup_sets(id) ON DELETE SET NULL,
    interval_minutes  INTEGER NOT NULL DEFAULT 60,
    enabled           INTEGER NOT NULL DEFAULT 1,
    next_run_at       TEXT,
    last_run_at       TEXT,
    last_status       TEXT,
    created_by        TEXT NOT NULL,
    created_at        TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at        TEXT
);

CREATE TABLE job_runs (
    id            INTEGER PRIMARY KEY,
    job_id        INTEGER NOT NULL REFERENCES scheduled_jobs(id) ON DELETE CASCADE,
    queued_at     TEXT NOT NULL DEFAULT (datetime('now')),
    started_at    TEXT,
    finished_at   TEXT,
    status        TEXT NOT NULL CHECK (status IN ('queued', 'running', 'succeeded', 'failed')),
    duration_ms   INTEGER,
    summary       TEXT NOT NULL DEFAULT '',
    triggered_by  TEXT NOT NULL
);
CREATE INDEX idx_job_runs_status ON job_runs(status);
CREATE INDEX idx_job_runs_job ON job_runs(job_id, id);

CREATE TABLE digest_runs (
    id            INTEGER PRIMARY KEY,
    job_run_id    INTEGER,
    started_at    TEXT NOT NULL,
    finished_at   TEXT,
    status        TEXT NOT NULL,
    triggered_by  TEXT NOT NULL,
    results_json  TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE maintenance_runs (
    id              INTEGER PRIMARY KEY,
    task            TEXT NOT NULL,
    service         TEXT NOT NULL DEFAULT '',
    retention_days  INTEGER,
    status          TEXT NOT NULL,
    message         TEXT NOT NULL DEFAULT '',
    duration_ms     INTEGER,
    username        TEXT NOT NULL,
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE settings (
    key    TEXT PRIMARY KEY,
    value  TEXT NOT NULL
);

CREATE TABLE audit_log (
    id       INTEGER PRIMARY KEY,
    ts       TEXT NOT NULL DEFAULT (datetime('now')),
    actor    TEXT NOT NULL,
    action   TEXT NOT NULL,
    target   TEXT NOT NULL DEFAULT '',
    ip       TEXT NOT NULL DEFAULT '',
    details  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_audit_ts ON audit_log(ts);

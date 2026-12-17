-- Aegis SIEM :: initial schema
-- covers: identity (users, api keys, audit), ingestion (agents, partitioned
-- events), detection (rules), triage (alerts + evidence), incidents + timeline.

-- ============ identity & access ============

CREATE TABLE users (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email         TEXT UNIQUE NOT NULL,
    name          TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'viewer'
                  CHECK (role IN ('admin', 'analyst', 'viewer')),
    totp_enabled  BOOLEAN NOT NULL DEFAULT FALSE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_login    TIMESTAMPTZ
);

CREATE TABLE api_keys (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name         TEXT NOT NULL,
    key_prefix   TEXT NOT NULL,
    key_hash     TEXT NOT NULL UNIQUE,          -- sha256 of the full secret
    scopes       TEXT[] NOT NULL DEFAULT '{ingest:write}',
    created_by   UUID REFERENCES users(id),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ
);

CREATE TABLE audit_log (
    id        BIGSERIAL PRIMARY KEY,
    ts        TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor     TEXT NOT NULL DEFAULT '',
    action    TEXT NOT NULL,
    target    TEXT NOT NULL DEFAULT '',
    detail    JSONB NOT NULL DEFAULT '{}',
    source_ip TEXT NOT NULL DEFAULT '',
    result    TEXT NOT NULL DEFAULT 'ok'
);

CREATE INDEX idx_audit_ts ON audit_log (ts DESC);

-- ============ ingestion ============

CREATE TABLE agents (
    id          TEXT PRIMARY KEY,               -- agent-generated id
    hostname    TEXT NOT NULL DEFAULT '',
    platform    TEXT NOT NULL DEFAULT '',
    version     TEXT NOT NULL DEFAULT '',
    api_key_id  UUID REFERENCES api_keys(id),
    first_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Partitioned by day: every query in a SIEM is time-bounded.
CREATE TABLE events (
    id             BIGSERIAL,
    ts             TIMESTAMPTZ NOT NULL,
    received_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    source_type    TEXT NOT NULL DEFAULT 'api',   -- agent | syslog | api
    agent_id       TEXT NOT NULL DEFAULT '',
    host           TEXT NOT NULL DEFAULT '',
    event_category TEXT NOT NULL DEFAULT 'other', -- authentication | process | network | ...
    event_action   TEXT NOT NULL DEFAULT '',
    event_outcome  TEXT NOT NULL DEFAULT 'unknown',
    event_code     INTEGER,
    severity       TEXT NOT NULL DEFAULT 'info'
                   CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    user_name      TEXT NOT NULL DEFAULT '',
    user_domain    TEXT NOT NULL DEFAULT '',
    process_name   TEXT NOT NULL DEFAULT '',
    process_id     INTEGER,
    src_ip         TEXT NOT NULL DEFAULT '',
    src_port       INTEGER,
    dst_ip         TEXT NOT NULL DEFAULT '',
    dst_port       INTEGER,
    message        TEXT NOT NULL DEFAULT '',
    fields         JSONB NOT NULL DEFAULT '{}',
    raw            JSONB NOT NULL DEFAULT '{}',
    PRIMARY KEY (id, ts)
) PARTITION BY RANGE (ts);

CREATE INDEX idx_events_ts_brin      ON events USING brin (ts);
CREATE INDEX idx_events_host         ON events (host, ts);
CREATE INDEX idx_events_category     ON events (event_category, ts);
CREATE INDEX idx_events_user         ON events (user_name, ts);
CREATE INDEX idx_events_outcome      ON events (event_outcome, ts);
CREATE INDEX idx_events_fields_gin   ON events USING gin (fields);

-- ============ detection ============

CREATE TABLE rules (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name              TEXT NOT NULL,
    slug              TEXT UNIQUE NOT NULL,
    description       TEXT NOT NULL DEFAULT '',
    type              TEXT NOT NULL DEFAULT 'match'
                      CHECK (type IN ('sigma', 'match', 'threshold', 'sequence')),
    status            TEXT NOT NULL DEFAULT 'enabled'
                      CHECK (status IN ('enabled', 'disabled')),
    severity          TEXT NOT NULL DEFAULT 'medium'
                      CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    definition        JSONB NOT NULL DEFAULT '{}',
    attack_tactics    TEXT[] NOT NULL DEFAULT '{}',
    attack_techniques TEXT[] NOT NULL DEFAULT '{}',
    platform          TEXT[] NOT NULL DEFAULT '{}',
    created_by        UUID REFERENCES users(id),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ============ triage ============

CREATE TABLE incidents (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    ref               TEXT UNIQUE NOT NULL,      -- INC-2026-0041
    title             TEXT NOT NULL,
    severity          TEXT NOT NULL DEFAULT 'medium'
                      CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    status            TEXT NOT NULL DEFAULT 'open'
                      CHECK (status IN ('open', 'investigating', 'contained', 'closed')),
    summary           TEXT NOT NULL DEFAULT '',
    owner_id          UUID REFERENCES users(id),
    attack_techniques TEXT[] NOT NULL DEFAULT '{}',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    closed_at         TIMESTAMPTZ
);

CREATE TABLE alerts (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    rule_id           UUID REFERENCES rules(id),
    rule_name         TEXT NOT NULL DEFAULT '',
    severity          TEXT NOT NULL DEFAULT 'medium'
                      CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    risk_score        INTEGER NOT NULL DEFAULT 0 CHECK (risk_score BETWEEN 0 AND 100),
    status            TEXT NOT NULL DEFAULT 'new'
                      CHECK (status IN ('new', 'acknowledged', 'resolved', 'closed')),
    title             TEXT NOT NULL,
    summary           TEXT NOT NULL DEFAULT '',
    entity            JSONB NOT NULL DEFAULT '{}',
    event_count       INTEGER NOT NULL DEFAULT 1,
    attack_tactics    TEXT[] NOT NULL DEFAULT '{}',
    attack_techniques TEXT[] NOT NULL DEFAULT '{}',
    assigned_to       UUID REFERENCES users(id),
    incident_id       UUID REFERENCES incidents(id),
    first_seen        TIMESTAMPTZ NOT NULL,
    last_seen         TIMESTAMPTZ NOT NULL,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_alerts_status    ON alerts (status, severity, last_seen DESC);
CREATE INDEX idx_alerts_rule      ON alerts (rule_id, last_seen DESC);

-- evidence: which raw events back an alert
CREATE TABLE alert_events (
    alert_id UUID NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
    event_id BIGINT NOT NULL,
    event_ts TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (alert_id, event_id)
);

-- ============ incident timeline ============

CREATE TABLE incident_timeline (
    id          BIGSERIAL PRIMARY KEY,
    incident_id UUID NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    ts          TIMESTAMPTZ NOT NULL DEFAULT now(),
    kind        TEXT NOT NULL CHECK (kind IN ('alert', 'event', 'note', 'action')),
    ref_id      TEXT NOT NULL DEFAULT '',      -- alert id / event id / empty
    actor       TEXT NOT NULL DEFAULT '',      -- user email or 'system'
    body        TEXT NOT NULL DEFAULT ''
);

CREATE INDEX idx_timeline_incident ON incident_timeline (incident_id, ts);

CREATE TABLE IF NOT EXISTS apps (
    provider          TEXT NOT NULL,
    native_id         TEXT NOT NULL,
    display_name      TEXT NOT NULL DEFAULT '',
    publisher         TEXT NOT NULL DEFAULT '',
    publisher_verified BOOLEAN NOT NULL DEFAULT FALSE,
    homepage_url      TEXT NOT NULL DEFAULT '',
    first_seen_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (provider, native_id)
);

CREATE TABLE IF NOT EXISTS grants (
    id                TEXT PRIMARY KEY,
    provider          TEXT NOT NULL,
    app_native_id     TEXT NOT NULL,
    user_email        TEXT NOT NULL,
    user_id           TEXT NOT NULL DEFAULT '',
    scopes_json       JSONB NOT NULL DEFAULT '[]'::JSONB,
    granted_at        TIMESTAMPTZ,
    last_used_at      TIMESTAMPTZ,
    risk_score        INTEGER NOT NULL DEFAULT 0,
    risk_level        TEXT NOT NULL DEFAULT 'INFO',
    risk_reasons      JSONB NOT NULL DEFAULT '[]'::JSONB,
    ioc_matches       JSONB NOT NULL DEFAULT '[]'::JSONB,
    discovered_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (provider, app_native_id) REFERENCES apps(provider, native_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS grants_provider_idx ON grants(provider);
CREATE INDEX IF NOT EXISTS grants_user_email_idx ON grants(user_email);
CREATE INDEX IF NOT EXISTS grants_risk_level_idx ON grants(risk_level);
CREATE INDEX IF NOT EXISTS grants_app_native_idx ON grants(provider, app_native_id);

CREATE TABLE IF NOT EXISTS ioc_entries (
    id                TEXT PRIMARY KEY,
    provider          TEXT NOT NULL,
    native_id         TEXT NOT NULL,
    description       TEXT NOT NULL DEFAULT '',
    reference_url     TEXT NOT NULL DEFAULT '',
    severity          TEXT NOT NULL DEFAULT 'high',
    tags              JSONB NOT NULL DEFAULT '[]'::JSONB,
    source            TEXT NOT NULL DEFAULT 'vendored',
    first_seen        TIMESTAMPTZ,
    added_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS ioc_entries_provider_native_idx
    ON ioc_entries(provider, native_id);

CREATE TABLE IF NOT EXISTS audit_events (
    id                TEXT PRIMARY KEY,
    provider          TEXT NOT NULL,
    kind              TEXT NOT NULL,
    occurred_at       TIMESTAMPTZ NOT NULL,
    user_email        TEXT NOT NULL DEFAULT '',
    app_native_id     TEXT NOT NULL DEFAULT '',
    scopes_json       JSONB NOT NULL DEFAULT '[]'::JSONB,
    raw_json          JSONB NOT NULL DEFAULT '{}'::JSONB,
    ingested_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS audit_events_provider_kind_idx
    ON audit_events(provider, kind, occurred_at DESC);

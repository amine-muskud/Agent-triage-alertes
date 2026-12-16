from __future__ import annotations

import psycopg

CLIENT_TABLES_SQL = """
CREATE EXTENSION IF NOT EXISTS vector;
CREATE SCHEMA IF NOT EXISTS {schema};

CREATE TABLE IF NOT EXISTS {schema}.alerts (
    id              BIGSERIAL PRIMARY KEY,
    source_id       TEXT NOT NULL,
    client_id       TEXT NOT NULL,
    rule_name       TEXT NOT NULL,
    severity        TEXT NOT NULL,
    alert_timestamp TIMESTAMPTZ NOT NULL,
    entities        JSONB DEFAULT '{{}}',
    raw             JSONB DEFAULT '{{}}',
    fingerprint     TEXT,
    case_id         BIGINT,
    ingested_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (source_id)
);

CREATE INDEX IF NOT EXISTS idx_{schema}_alerts_fingerprint
    ON {schema}.alerts (fingerprint);
CREATE INDEX IF NOT EXISTS idx_{schema}_alerts_timestamp
    ON {schema}.alerts (alert_timestamp);

CREATE TABLE IF NOT EXISTS {schema}.cases (
    id              BIGSERIAL PRIMARY KEY,
    client_id       TEXT NOT NULL,
    fingerprint     TEXT NOT NULL,
    rule_name       TEXT NOT NULL,
    severity        TEXT NOT NULL,
    occurrence_count INT NOT NULL DEFAULT 1,
    first_seen      TIMESTAMPTZ NOT NULL,
    last_seen       TIMESTAMPTZ NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_{schema}_cases_fingerprint
    ON {schema}.cases (fingerprint);
CREATE INDEX IF NOT EXISTS idx_{schema}_cases_status
    ON {schema}.cases (status);

CREATE TABLE IF NOT EXISTS {schema}.verdicts (
    id              BIGSERIAL PRIMARY KEY,
    case_id         BIGINT NOT NULL,
    client_id       TEXT NOT NULL,
    verdict         TEXT NOT NULL,
    confidence      REAL NOT NULL,
    severity        TEXT NOT NULL,
    rationale       TEXT,
    mitre           JSONB DEFAULT '[]',
    recommendations JSONB DEFAULT '[]',
    steps           JSONB DEFAULT '[]',
    stopped_reason  TEXT,
    total_tokens    INT DEFAULT 0,
    model           TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_{schema}_verdicts_case
    ON {schema}.verdicts (case_id);

CREATE TABLE IF NOT EXISTS {schema}.audit_log (
    id              BIGSERIAL PRIMARY KEY,
    client_id       TEXT NOT NULL,
    event_type      TEXT NOT NULL,
    case_id         BIGINT,
    actor           TEXT NOT NULL,
    model           TEXT,
    prompt_version  TEXT,
    prompt_hash     TEXT,
    detail          JSONB DEFAULT '{{}}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_{schema}_audit_case
    ON {schema}.audit_log (case_id);
CREATE INDEX IF NOT EXISTS idx_{schema}_audit_event
    ON {schema}.audit_log (event_type);
CREATE INDEX IF NOT EXISTS idx_{schema}_audit_time
    ON {schema}.audit_log (created_at);

CREATE TABLE IF NOT EXISTS {schema}.case_memory (
    id              BIGSERIAL PRIMARY KEY,
    client_id       TEXT NOT NULL,
    case_id         BIGINT,
    summary         TEXT NOT NULL,
    embedding       vector(384) NOT NULL,
    verdict         TEXT NOT NULL,
    severity        TEXT,
    mitre           JSONB DEFAULT '[]',
    rationale       TEXT,
    validated_by_human BOOLEAN NOT NULL DEFAULT FALSE,
    human_verdict   TEXT,
    human_comment   TEXT,
    validated_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_{schema}_casemem_validated
    ON {schema}.case_memory (validated_by_human);
"""


def create_client_schema(conn: psycopg.Connection, db_schema: str) -> None:
    if not db_schema.replace("_", "").isalnum():
        raise ValueError(f"Nom de schéma invalide : {db_schema}")
    sql = CLIENT_TABLES_SQL.format(schema=db_schema)
    with conn.cursor() as cur:
        cur.execute(sql)
    conn.commit()

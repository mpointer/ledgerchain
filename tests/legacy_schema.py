"""The schema ledgerchain 0.3 and 0.4 created, as DDL, for upgrade tests.

Generated from the v0.4.0 models with ``CreateTable``; do not edit to match
the current models.
"""

from __future__ import annotations

from sqlalchemy import Connection, text

from ledgerchain.models import metadata

_DECISION_LEDGER = """
CREATE TABLE decision_ledger (
    seq BIGINT NOT NULL,
    hash_version SMALLINT DEFAULT 1 NOT NULL,
    tenant_id VARCHAR(255) NOT NULL,
    ts {ts} NOT NULL,
    event_type VARCHAR(64) NOT NULL,
    actor {json} NOT NULL,
    subject_uri TEXT,
    payload {json} NOT NULL,
    payload_sha256 CHAR(64) NOT NULL,
    payload_salt CHAR(64),
    prev_hash CHAR(64) NOT NULL,
    entry_hash CHAR(64) NOT NULL,
    PRIMARY KEY (seq),
    UNIQUE (entry_hash)
)
"""
_LEDGER_CHECKPOINT = """
CREATE TABLE ledger_checkpoint (
    id {serial} NOT NULL,
    ts {ts} NOT NULL,
    from_seq BIGINT NOT NULL,
    to_seq BIGINT NOT NULL,
    merkle_root CHAR(64) NOT NULL,
    prev_checkpoint_root CHAR(64),
    anchor_uri TEXT,
    anchor_status VARCHAR(16) NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT ck_ledger_checkpoint_anchor_status
        CHECK (anchor_status in ('pending','anchored','failed'))
)
"""
_LEDGER_HEAD = """
CREATE TABLE ledger_head (
    id BOOLEAN NOT NULL,
    last_seq BIGINT NOT NULL,
    last_hash CHAR(64) NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT ck_ledger_head_singleton CHECK (id = true)
)
"""
_INDEXES = (
    "CREATE INDEX ix_decision_ledger_tenant_event_ts "
    "ON decision_ledger (tenant_id, event_type, ts)",
    "CREATE INDEX ix_decision_ledger_tenant_subject_seq "
    "ON decision_ledger (tenant_id, subject_uri, seq)",
)
_TYPES = {
    "sqlite": {"ts": "DATETIME", "json": "JSON", "serial": "INTEGER"},
    "postgresql": {"ts": "TIMESTAMP WITH TIME ZONE", "json": "JSONB", "serial": "BIGSERIAL"},
}


def create_legacy_schema(conn: Connection) -> None:
    types = _TYPES[conn.dialect.name]
    for ddl in (_DECISION_LEDGER, _LEDGER_CHECKPOINT, _LEDGER_HEAD):
        conn.execute(text(ddl.format(**types)))
    for ddl in _INDEXES:
        conn.execute(text(ddl))


def copy_into_legacy(source: Connection, dest: Connection) -> None:
    """Copy a shared-chain ledger built by the current code into legacy tables.

    Nothing hashed differs between the versions, so the rows are what 0.4
    would have written.
    """
    for name in ("decision_ledger", "ledger_checkpoint", "ledger_head"):
        table = metadata.tables[name]
        legacy = [c for c in table.columns if c.name != "chain_id"]
        for row in source.execute(table.select()).mappings():
            assert row["chain_id"] == ""
            values = {c.name: row[c.name] for c in legacy}
            columns = list(values)
            if name == "ledger_head":
                columns.append("id")
                values["id"] = True
            params = ", ".join(f":{c}" for c in columns)
            statement = text(f"INSERT INTO {name} ({', '.join(columns)}) VALUES ({params})")
            types = {c.name: c.type for c in legacy}
            dest.execute(statement.bindparams(*_typed(statement, types)), values)
    if dest.dialect.name == "postgresql":
        # Rows went in with their ids: move the sequence past them.
        dest.execute(
            text(
                "SELECT setval(pg_get_serial_sequence('ledger_checkpoint', 'id'), "
                "(SELECT max(id) FROM ledger_checkpoint))"
            )
        )


def _typed(statement, types):
    from sqlalchemy import bindparam

    return [bindparam(name, type_=type_) for name, type_ in types.items()]

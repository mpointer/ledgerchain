"""Database-level immutability for ``decision_ledger`` and ``ledger_checkpoint``.

On ``decision_ledger`` a BEFORE UPDATE/DELETE trigger raises on everything
except a redaction: the payload set to JSON null with its salt erased and
every hashed column unchanged (see :meth:`ledgerchain.LedgerWriter.redact`).
On ``ledger_checkpoint`` deletes are refused and updates may only touch
``anchor_status`` and ``anchor_uri``, which anchoring has to write. This is
defense in depth against application bugs and against anyone holding only
the application's database role. It is not a defense against a superuser,
who can drop the triggers. That case is what :mod:`ledgerchain.anchor`
exists for.

Supported dialects: PostgreSQL and SQLite. Other dialects are left alone
and :func:`install_immutability` returns ``False`` so callers can decide
whether that is acceptable.
"""

from __future__ import annotations

from sqlalchemy import Connection, Engine, Table, inspect, text

from .models import metadata

PG_INSTALL_SQL = [
    """
    CREATE OR REPLACE FUNCTION decision_ledger_immutable() RETURNS trigger AS $$
    BEGIN
      -- The one permitted update is a redaction: the payload becomes JSON
      -- null, its salt is erased, and every hashed column stays as it was.
      IF TG_OP = 'UPDATE' THEN
        IF NEW.payload = 'null'::jsonb AND OLD.payload <> 'null'::jsonb
           AND NEW.payload_salt IS NULL
           -- ledgerchain's own entries are read by the verifier
           AND OLD.event_type NOT IN ('genesis', 'checkpoint', 'redaction', 'ledger.chain')
           AND (NEW.chain_id, NEW.seq, NEW.hash_version, NEW.tenant_id, NEW.ts, NEW.event_type,
                NEW.actor, NEW.subject_uri, NEW.payload_sha256, NEW.prev_hash, NEW.entry_hash)
               IS NOT DISTINCT FROM
               (OLD.chain_id, OLD.seq, OLD.hash_version, OLD.tenant_id, OLD.ts, OLD.event_type,
                OLD.actor, OLD.subject_uri, OLD.payload_sha256, OLD.prev_hash, OLD.entry_hash)
        THEN
          RETURN NEW;
        END IF;
      END IF;
      RAISE EXCEPTION 'decision_ledger is append-only: % not permitted (seq=%)', TG_OP, OLD.seq;
    END;
    $$ LANGUAGE plpgsql;
    """,
    "DROP TRIGGER IF EXISTS trg_decision_ledger_no_update ON decision_ledger;",
    """
    CREATE TRIGGER trg_decision_ledger_no_update
      BEFORE UPDATE ON decision_ledger
      FOR EACH ROW EXECUTE FUNCTION decision_ledger_immutable();
    """,
    "DROP TRIGGER IF EXISTS trg_decision_ledger_no_delete ON decision_ledger;",
    """
    CREATE TRIGGER trg_decision_ledger_no_delete
      BEFORE DELETE ON decision_ledger
      FOR EACH ROW EXECUTE FUNCTION decision_ledger_immutable();
    """,
    """
    CREATE OR REPLACE FUNCTION ledger_checkpoint_guard() RETURNS trigger AS $$
    BEGIN
      IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'ledger_checkpoint is append-only: DELETE not permitted (id=%)', OLD.id;
      END IF;
      IF (NEW.id, NEW.chain_id, NEW.ts, NEW.from_seq, NEW.to_seq, NEW.merkle_root,
          NEW.prev_checkpoint_root)
         IS DISTINCT FROM
         (OLD.id, OLD.chain_id, OLD.ts, OLD.from_seq, OLD.to_seq, OLD.merkle_root,
          OLD.prev_checkpoint_root)
      THEN
        RAISE EXCEPTION
          'ledger_checkpoint is append-only: only anchor_status and anchor_uri may change (id=%)',
          OLD.id;
      END IF;
      RETURN NEW;
    END;
    $$ LANGUAGE plpgsql;
    """,
    "DROP TRIGGER IF EXISTS trg_ledger_checkpoint_guard ON ledger_checkpoint;",
    """
    CREATE TRIGGER trg_ledger_checkpoint_guard
      BEFORE UPDATE OR DELETE ON ledger_checkpoint
      FOR EACH ROW EXECUTE FUNCTION ledger_checkpoint_guard();
    """,
]

PG_DROP_SQL = [
    "DROP TRIGGER IF EXISTS trg_decision_ledger_no_update ON decision_ledger;",
    "DROP TRIGGER IF EXISTS trg_decision_ledger_no_delete ON decision_ledger;",
    "DROP FUNCTION IF EXISTS decision_ledger_immutable() CASCADE;",
    "DROP TRIGGER IF EXISTS trg_ledger_checkpoint_guard ON ledger_checkpoint;",
    "DROP FUNCTION IF EXISTS ledger_checkpoint_guard() CASCADE;",
]

SQLITE_INSTALL_SQL = [
    "DROP TRIGGER IF EXISTS trg_decision_ledger_no_update;",
    """
    CREATE TRIGGER trg_decision_ledger_no_update
    BEFORE UPDATE ON decision_ledger
    WHEN NOT (
      -- The one permitted update is a redaction: payload to JSON null, salt
      -- erased, every hashed column unchanged.
      NEW.payload = 'null' AND OLD.payload <> 'null' AND NEW.payload_salt IS NULL
      -- ledgerchain's own entries are read by the verifier
      AND OLD.event_type NOT IN ('genesis', 'checkpoint', 'redaction', 'ledger.chain')
      AND NEW.chain_id IS OLD.chain_id
      AND NEW.seq IS OLD.seq AND NEW.hash_version IS OLD.hash_version
      AND NEW.tenant_id IS OLD.tenant_id AND NEW.ts IS OLD.ts
      AND NEW.event_type IS OLD.event_type AND NEW.actor IS OLD.actor
      AND NEW.subject_uri IS OLD.subject_uri AND NEW.payload_sha256 IS OLD.payload_sha256
      AND NEW.prev_hash IS OLD.prev_hash AND NEW.entry_hash IS OLD.entry_hash
    )
    BEGIN
      SELECT RAISE(ABORT, 'decision_ledger is append-only: UPDATE not permitted');
    END;
    """,
    "DROP TRIGGER IF EXISTS trg_decision_ledger_no_delete;",
    """
    CREATE TRIGGER trg_decision_ledger_no_delete
    BEFORE DELETE ON decision_ledger
    BEGIN
      SELECT RAISE(ABORT, 'decision_ledger is append-only: DELETE not permitted');
    END;
    """,
    "DROP TRIGGER IF EXISTS trg_ledger_checkpoint_no_delete;",
    """
    CREATE TRIGGER trg_ledger_checkpoint_no_delete
    BEFORE DELETE ON ledger_checkpoint
    BEGIN
      SELECT RAISE(ABORT, 'ledger_checkpoint is append-only: DELETE not permitted');
    END;
    """,
    "DROP TRIGGER IF EXISTS trg_ledger_checkpoint_frozen;",
    """
    CREATE TRIGGER trg_ledger_checkpoint_frozen
    BEFORE UPDATE OF id, chain_id, ts, from_seq, to_seq, merkle_root, prev_checkpoint_root
    ON ledger_checkpoint
    BEGIN
      SELECT RAISE(
        ABORT, 'ledger_checkpoint is append-only: only anchor_status and anchor_uri may change'
      );
    END;
    """,
]

SQLITE_DROP_SQL = [
    "DROP TRIGGER IF EXISTS trg_decision_ledger_no_update;",
    "DROP TRIGGER IF EXISTS trg_decision_ledger_no_delete;",
    "DROP TRIGGER IF EXISTS trg_ledger_checkpoint_no_delete;",
    "DROP TRIGGER IF EXISTS trg_ledger_checkpoint_frozen;",
]


def _statements(dialect: str, *, install: bool) -> list[str] | None:
    if dialect == "postgresql":
        return PG_INSTALL_SQL if install else PG_DROP_SQL
    if dialect == "sqlite":
        return SQLITE_INSTALL_SQL if install else SQLITE_DROP_SQL
    return None


def _run(target: Connection | Engine, statements: list[str]) -> None:
    # Each statement is its own execute() call: DBAPI drivers reject
    # multi-statement strings.
    if isinstance(target, Engine):
        with target.begin() as conn:
            for stmt in statements:
                conn.execute(text(stmt))
    else:
        for stmt in statements:
            target.execute(text(stmt))


def install_immutability(target: Connection | Engine) -> bool:
    """Install the append-only triggers. Idempotent.

    Returns ``True`` when the dialect is supported and the triggers were
    installed, ``False`` when the dialect is unsupported and nothing was
    done. Inside an Alembic migration pass ``op.get_bind()``.
    """
    statements = _statements(target.dialect.name, install=True)
    if statements is None:
        return False
    _run(target, statements)
    return True


def drop_immutability(target: Connection | Engine) -> bool:
    """Remove the triggers. Returns ``False`` on an unsupported dialect."""
    statements = _statements(target.dialect.name, install=False)
    if statements is None:
        return False
    _run(target, statements)
    return True


def create_all(engine: Engine, *, immutable: bool = True) -> None:
    """Create the three ledger tables and, by default, the triggers.

    Convenience for scripts, tests, and demo databases. Production schemas
    normally go through the host's migration tool with
    ``ledgerchain.metadata`` added to ``target_metadata`` and
    :func:`install_immutability` called from the migration.

    Raises ``ValueError`` before creating anything when ``immutable`` is set
    and the dialect has no triggers here (only PostgreSQL and SQLite do), so
    a ledger never silently comes up unprotected. Pass ``immutable=False``
    to accept that.
    """
    if immutable and _statements(engine.dialect.name, install=True) is None:
        raise ValueError(
            f"no immutability triggers for dialect {engine.dialect.name!r}; "
            "ledgerchain supports PostgreSQL and SQLite (pass immutable=False to skip them)"
        )
    metadata.create_all(engine)
    if immutable:
        install_immutability(engine)


_CHAIN_COLUMN = "chain_id VARCHAR(255) NOT NULL DEFAULT ''"
_RECORDS_INDEX = "ix_decision_ledger_chain_records"
_CHECKPOINT_INDEXES = (
    ("uq_ledger_checkpoint_chain_from", "chain_id, from_seq"),
    ("uq_ledger_checkpoint_chain_to", "chain_id, to_seq"),
)


def upgrade_schema(target: Connection | Engine) -> list[str]:
    """Bring a 0.3 or 0.4 schema up to this version's. Idempotent.

    Adds ``chain_id`` to the three tables (existing rows become the shared
    chain, ``""``), makes it part of the primary key of ``decision_ledger``
    and the whole key of ``ledger_head``, and adds the unique indexes that
    keep two checkpoints of one chain from covering the same range. No
    hashed column changes, so the chain verifies exactly as before.

    Returns the steps it took, empty when the schema is already current or
    the tables do not exist yet. Triggers that were installed are installed
    again in their current form; a schema without them stays without.
    Only PostgreSQL and SQLite are handled; on another database apply the
    changes listed in the CHANGELOG by hand.

    Raises ``RuntimeError`` before changing anything if two checkpoint rows
    start or end at the same seq: that ledger already has a forked
    checkpoint chain, which ``verify_chain`` reports, and the indexes cannot
    be built over it.

    Changing a primary key rewrites its index. On PostgreSQL that holds an
    exclusive lock on ``decision_ledger`` for as long as it takes; on SQLite
    the table is rebuilt. Stop writers and take a backup first. Inside an
    Alembic migration pass ``op.get_bind()``.
    """
    if isinstance(target, Engine):
        with target.begin() as conn:
            return upgrade_schema(conn)
    dialect = target.dialect.name
    if dialect not in ("postgresql", "sqlite"):
        raise ValueError(f"no schema upgrade for dialect {dialect!r}")
    if dialect == "sqlite":
        # The sqlite3 driver runs DDL outside a transaction unless one is
        # already open. Open one, so a failure leaves the schema as it was.
        raw = target.connection.dbapi_connection
        if raw is not None and not raw.in_transaction:
            target.exec_driver_sql("BEGIN IMMEDIATE")

    tables = set(inspect(target).get_table_names())
    leftover = sorted(t for t in tables if t in ("decision_ledger__old", "ledger_head__old"))
    if leftover:
        raise RuntimeError(
            f"table {leftover[0]} is left from an upgrade that stopped half way: "
            "restore the backup taken before it. Nothing was changed."
        )
    if not {"decision_ledger", "ledger_head", "ledger_checkpoint"} <= tables:
        return []

    def columns(table: str) -> set[str]:
        return {c["name"] for c in inspect(target).get_columns(table)}

    def primary_key(table: str) -> list[str]:
        return list(inspect(target).get_pk_constraint(table)["constrained_columns"])

    ledger_done = primary_key("decision_ledger") == ["chain_id", "seq"]
    records_index = next(
        ix for ix in metadata.tables["decision_ledger"].indexes if ix.name == _RECORDS_INDEX
    )
    records_done = _RECORDS_INDEX in {
        ix["name"] for ix in inspect(target).get_indexes("decision_ledger")
    }
    head_done = primary_key("ledger_head") == ["chain_id"]
    indexes = {ix["name"] for ix in inspect(target).get_indexes("ledger_checkpoint")}
    checkpoint_done = "chain_id" in columns("ledger_checkpoint") and all(
        name in indexes for name, _ in _CHECKPOINT_INDEXES
    )
    if ledger_done and head_done and checkpoint_done and records_done:
        return []
    quote = target.dialect.identifier_preparer.quote

    def pk_name(table: str) -> str:
        return quote(inspect(target).get_pk_constraint(table)["name"] or f"{table}_pkey")

    # Every check comes before the first change.
    for table in metadata.sorted_tables:
        have = columns(table.name)
        lacking = [c.name for c in table.columns if c.name not in have and c.name != "chain_id"]
        if lacking:
            raise RuntimeError(
                f"{table.name} has no column {lacking[0]!r}: apply the earlier releases' "
                "upgrade steps first (see CHANGELOG). Nothing was changed."
            )
    if not checkpoint_done:
        scope = "chain_id, " if "chain_id" in columns("ledger_checkpoint") else ""
        for column in ("from_seq", "to_seq"):
            duplicate = target.execute(
                text(
                    f"SELECT {column} FROM ledger_checkpoint "  # noqa: S608 - fixed names
                    f"GROUP BY {scope}{column} HAVING COUNT(*) > 1 LIMIT 1"
                )
            ).first()
            if duplicate is not None:
                raise RuntimeError(
                    f"two checkpoints share {column}={duplicate[0]}: the checkpoint chain is "
                    "forked. Nothing was changed. Run `ledgerchain verify` to see the damage."
                )

    if dialect == "postgresql":
        had_triggers = bool(
            target.execute(
                text(
                    "SELECT 1 FROM pg_trigger WHERE tgname = 'trg_decision_ledger_no_update' "
                    "AND tgrelid = 'decision_ledger'::regclass"
                )
            ).first()
        )
    else:
        had_triggers = bool(
            target.execute(
                text(
                    "SELECT 1 FROM sqlite_master WHERE type = 'trigger' "
                    "AND name = 'trg_decision_ledger_no_update'"
                )
            ).first()
        )
        # The rebuild copies rows through INSERT and drops the old table.
        drop_immutability(target)

    steps: list[str] = []

    def run(step: str, *statements: str) -> None:
        for statement in statements:
            target.execute(text(statement))
        steps.append(step)

    if not checkpoint_done:
        if "chain_id" not in columns("ledger_checkpoint"):
            run(
                "ledger_checkpoint: add chain_id",
                f"ALTER TABLE ledger_checkpoint ADD COLUMN {_CHAIN_COLUMN}",
            )
        run(
            "ledger_checkpoint: unique indexes on (chain_id, from_seq) and (chain_id, to_seq)",
            *(
                f"CREATE UNIQUE INDEX IF NOT EXISTS {name} ON ledger_checkpoint ({cols})"
                for name, cols in _CHECKPOINT_INDEXES
            ),
        )

    if dialect == "postgresql":
        if not ledger_done:
            if "chain_id" not in columns("decision_ledger"):
                run(
                    "decision_ledger: add chain_id",
                    f"ALTER TABLE decision_ledger ADD COLUMN {_CHAIN_COLUMN}",
                )
            run(
                "decision_ledger: primary key (chain_id, seq)",
                f"ALTER TABLE decision_ledger DROP CONSTRAINT {pk_name('decision_ledger')}, "
                "ADD PRIMARY KEY (chain_id, seq)",
            )
        if not head_done:
            run(
                "ledger_head: one row per chain, keyed by chain_id",
                f"ALTER TABLE ledger_head ADD COLUMN IF NOT EXISTS {_CHAIN_COLUMN}",
                "ALTER TABLE ledger_head DROP CONSTRAINT IF EXISTS ck_ledger_head_singleton",
                f"ALTER TABLE ledger_head DROP CONSTRAINT {pk_name('ledger_head')}, "
                "ADD PRIMARY KEY (chain_id)",
                "ALTER TABLE ledger_head DROP COLUMN IF EXISTS id",
                "ALTER TABLE ledger_head ALTER COLUMN chain_id DROP DEFAULT",
            )
    else:
        if not ledger_done:
            _sqlite_rebuild(target, metadata.tables["decision_ledger"], columns("decision_ledger"))
            steps.append("decision_ledger: rebuilt with primary key (chain_id, seq)")
        if not head_done:
            _sqlite_rebuild(target, metadata.tables["ledger_head"], columns("ledger_head"))
            steps.append("ledger_head: rebuilt, one row per chain, keyed by chain_id")

    # A rebuilt table comes with all its indexes.
    if _RECORDS_INDEX not in {ix["name"] for ix in inspect(target).get_indexes("decision_ledger")}:
        records_index.create(target)
        steps.append("decision_ledger: index on the records of named chains")

    if had_triggers:
        install_immutability(target)
        steps.append("immutability triggers: reinstalled")
    return steps


def _sqlite_rebuild(conn: Connection, table: Table, old_columns: set[str]) -> None:
    """SQLite cannot change a primary key in place: build the table anew and
    copy the rows across, giving ``chain_id`` the shared chain where the old
    table had no such column."""
    old = f"{table.name}__old"
    for index in inspect(conn).get_indexes(table.name):
        name = index["name"]
        assert name is not None
        conn.execute(text(f"DROP INDEX {conn.dialect.identifier_preparer.quote(name)}"))
    conn.execute(text(f"ALTER TABLE {table.name} RENAME TO {old}"))
    table.create(conn)
    names = [c.name for c in table.columns]
    values = [name if name in old_columns else "''" for name in names]
    conn.execute(
        text(
            f"INSERT INTO {table.name} ({', '.join(names)}) "  # noqa: S608 - fixed names
            f"SELECT {', '.join(values)} FROM {old}"
        )
    )
    conn.execute(text(f"DROP TABLE {old}"))

"""upgrade_schema: a 0.3/0.4 schema becomes this version's, and the ledger
in it verifies exactly as before."""

from __future__ import annotations

import json

import pytest
from conftest import seed
from legacy_schema import copy_into_legacy, create_legacy_schema
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker

from ledgerchain import (
    LedgerWriter,
    build_checkpoint,
    create_all,
    install_immutability,
    upgrade_schema,
    verify_chain,
    verify_ledger,
)
from ledgerchain.cli import main
from ledgerchain.models import DecisionLedgerEntry, LedgerCheckpoint, LedgerHead


def build_legacy(engine, scratch_engine, *, triggers: bool) -> dict:
    """A legacy-schema ledger with entries, a redaction and two checkpoints.
    Returns what a verify of it reported before the upgrade."""
    create_all(scratch_engine, immutable=False)
    with sessionmaker(bind=scratch_engine)() as session:
        seed(session, 3)
        build_checkpoint(session)
        LedgerWriter.redact(session, seq=2, actor={}, tenant_id="acme", reason="gdpr")
        session.commit()
        seed(session, 2)
        build_checkpoint(session)
        before = verify_chain(session).to_dict()
        with engine.begin() as dest:
            create_legacy_schema(dest)
            copy_into_legacy(session.connection(), dest)
    if triggers:
        _install_legacy_triggers(engine)
    return before


def _install_legacy_triggers(engine) -> None:
    """Triggers under the names 0.4 used. Their bodies are replaced by the
    upgrade; what matters is that they exist and block changes meanwhile."""
    with engine.begin() as conn:
        if conn.dialect.name == "sqlite":
            conn.execute(
                text(
                    "CREATE TRIGGER trg_decision_ledger_no_update BEFORE UPDATE ON "
                    "decision_ledger BEGIN SELECT RAISE(ABORT, 'append-only'); END"
                )
            )
            conn.execute(
                text(
                    "CREATE TRIGGER trg_decision_ledger_no_delete BEFORE DELETE ON "
                    "decision_ledger BEGIN SELECT RAISE(ABORT, 'append-only'); END"
                )
            )
        else:
            conn.execute(
                text(
                    "CREATE FUNCTION decision_ledger_immutable() RETURNS trigger AS $$ "
                    "BEGIN RAISE EXCEPTION 'append-only'; END $$ LANGUAGE plpgsql"
                )
            )
            for name, event in (("update", "UPDATE"), ("delete", "DELETE")):
                conn.execute(
                    text(
                        f"CREATE TRIGGER trg_decision_ledger_no_{name} BEFORE {event} ON "
                        "decision_ledger FOR EACH ROW EXECUTE FUNCTION decision_ledger_immutable()"
                    )
                )


def assert_upgraded(engine, before: dict, *, triggers: bool) -> None:
    inspector = inspect(engine)
    assert inspector.get_pk_constraint("decision_ledger")["constrained_columns"] == [
        "chain_id",
        "seq",
    ]
    assert inspector.get_pk_constraint("ledger_head")["constrained_columns"] == ["chain_id"]
    assert "id" not in {c["name"] for c in inspector.get_columns("ledger_head")}
    unique = {ix["name"] for ix in inspector.get_indexes("ledger_checkpoint") if ix["unique"]}
    assert unique == {"uq_ledger_checkpoint_chain_from", "uq_ledger_checkpoint_chain_to"}
    kept = {ix["name"] for ix in inspector.get_indexes("decision_ledger")}
    assert {
        "ix_decision_ledger_tenant_event_ts",
        "ix_decision_ledger_tenant_subject_seq",
        "ix_decision_ledger_chain_records",
    } <= kept

    with sessionmaker(bind=engine)() as session:
        after = verify_chain(session).to_dict()
        assert after == {**before, "chain_id": ""}
        assert after["valid"] and after["checkpoints_valid"] and after["redacted"] == [2]
        assert verify_ledger(session).valid

        # Carries on: shared appends, a named chain, checkpoints, a redaction.
        entry = seed(session, 1)[0]
        assert entry.seq == before["last_seq"] + 1
        LedgerWriter.append(
            session, event_type="e", payload={}, actor={}, tenant_id="t", chain_id="t"
        )
        session.commit()
        cp = build_checkpoint(session).checkpoint
        assert cp.from_seq == before["checkpoints"][-1]["to_seq"] + 1
        assert build_checkpoint(session, chain_id="t").checkpoint.from_seq == 1
        LedgerWriter.redact(session, seq=3, actor={}, tenant_id="acme", reason="gdpr")
        session.commit()
        assert verify_ledger(session).valid

        if triggers:
            with pytest.raises(Exception, match="append-only|immutable"):
                session.execute(text("UPDATE decision_ledger SET chain_id = 'x' WHERE seq = 2"))
                session.commit()
            session.rollback()
            with pytest.raises(Exception, match="append-only|immutable"):
                session.execute(text("DELETE FROM decision_ledger WHERE seq = 2"))
                session.commit()
            session.rollback()
            with pytest.raises(Exception, match="append-only|immutable"):
                session.execute(text("UPDATE ledger_checkpoint SET chain_id = 'x'"))
                session.commit()
            session.rollback()


@pytest.fixture
def engines(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'legacy.db'}")
    scratch = create_engine(f"sqlite:///{tmp_path / 'scratch.db'}")
    yield engine, scratch
    engine.dispose()
    scratch.dispose()


@pytest.mark.parametrize("triggers", [False, True])
def test_upgrade_keeps_the_ledger_valid(engines, triggers):
    engine, scratch = engines
    before = build_legacy(engine, scratch, triggers=triggers)

    steps = upgrade_schema(engine)
    assert steps and ("immutability triggers: reinstalled" in steps) is triggers
    assert_upgraded(engine, before, triggers=triggers)


def test_upgrade_is_idempotent(engines):
    engine, scratch = engines
    build_legacy(engine, scratch, triggers=True)
    assert upgrade_schema(engine)
    assert upgrade_schema(engine) == []
    with sessionmaker(bind=engine)() as session:
        assert verify_ledger(session).valid


def test_upgrade_does_nothing_on_a_current_or_empty_database(engines):
    engine, scratch = engines
    assert upgrade_schema(engine) == []  # no tables yet
    create_all(scratch, immutable=True)
    assert upgrade_schema(scratch) == []


def test_upgrade_adds_missing_checkpoint_indexes_to_a_current_schema(engines):
    engine, _ = engines
    create_all(engine, immutable=False)
    with engine.begin() as conn:
        conn.execute(text("DROP INDEX uq_ledger_checkpoint_chain_from"))
    steps = upgrade_schema(engine)
    assert steps == [
        "ledger_checkpoint: unique indexes on (chain_id, from_seq) and (chain_id, to_seq)"
    ]


def test_upgrade_refuses_a_forked_checkpoint_chain_and_changes_nothing(engines):
    engine, scratch = engines
    build_legacy(engine, scratch, triggers=False)
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO ledger_checkpoint (ts, from_seq, to_seq, merkle_root, anchor_status) "
                "SELECT ts, from_seq, 99, merkle_root, 'pending' FROM ledger_checkpoint "
                "WHERE from_seq = 1"
            )
        )
    with pytest.raises(RuntimeError, match="two checkpoints share from_seq=1"):
        upgrade_schema(engine)
    assert "chain_id" not in {c["name"] for c in inspect(engine).get_columns("ledger_checkpoint")}
    assert inspect(engine).get_pk_constraint("decision_ledger")["constrained_columns"] == ["seq"]


def test_cli_upgrade_db(engines, capsys):
    engine, scratch = engines
    before = build_legacy(engine, scratch, triggers=True)
    url = str(engine.url)

    assert main(["upgrade-db", "--database-url", url]) == 0
    body = json.loads(capsys.readouterr().out)
    assert body["ok"] is True and len(body["steps"]) == 5
    assert main(["upgrade-db", "--database-url", url]) == 0
    assert json.loads(capsys.readouterr().out) == {"ok": True, "steps": []}
    assert_upgraded(engine, before, triggers=True)


def test_cli_upgrade_db_reports_a_fork_without_a_traceback(engines, capsys):
    engine, scratch = engines
    build_legacy(engine, scratch, triggers=False)
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO ledger_checkpoint (ts, from_seq, to_seq, merkle_root, anchor_status) "
                "SELECT ts, 77, to_seq, merkle_root, 'pending' FROM ledger_checkpoint "
                "WHERE from_seq = 1"
            )
        )
    assert main(["upgrade-db", "--database-url", str(engine.url)]) == 1
    body = json.loads(capsys.readouterr().out)
    assert body["ok"] is False and "share to_seq=4" in body["error"]


def test_models_match_what_the_upgrade_produces(engines):
    """A fresh create_all and an upgraded legacy schema hold the same columns."""
    engine, scratch = engines
    build_legacy(engine, scratch, triggers=False)
    upgrade_schema(engine)
    for model in (DecisionLedgerEntry, LedgerHead, LedgerCheckpoint):
        name = model.__tablename__
        upgraded = {c["name"]: c["nullable"] for c in inspect(engine).get_columns(name)}
        fresh = {c["name"]: c["nullable"] for c in inspect(scratch).get_columns(name)}
        assert upgraded == fresh, name


def test_install_immutability_freezes_chain_id(engines):
    engine, _ = engines
    create_all(engine, immutable=False)
    install_immutability(engine)
    with sessionmaker(bind=engine)() as session:
        seed(session, 1)
        with pytest.raises(Exception, match="append-only|immutable"):
            session.execute(text("UPDATE decision_ledger SET chain_id = 'x'"))
            session.commit()


def test_cli_names_the_fix_on_a_legacy_schema(engines):
    engine, scratch = engines
    build_legacy(engine, scratch, triggers=False)
    for command in (["verify"], ["checkpoint"], ["anchor"]):
        with pytest.raises(SystemExit, match="ledgerchain upgrade-db"):
            main([*command, "--database-url", str(engine.url)])


@pytest.mark.parametrize("fail_on", ["decision_ledger", "ledger_head"])
def test_upgrade_that_fails_half_way_changes_nothing(engines, monkeypatch, fail_on):
    """SQLite rebuilds two tables. A failure in either must leave the old
    schema, its rows and its triggers, and a second run must finish."""
    import ledgerchain.immutability as immutability

    engine, scratch = engines
    before = build_legacy(engine, scratch, triggers=True)
    snapshot = _schema_and_counts(engine)
    real_rebuild = immutability._sqlite_rebuild

    def failing_rebuild(conn, table, old_columns):
        real_rebuild(conn, table, old_columns)  # the table is rebuilt, then it fails
        if table.name == fail_on:
            raise OSError("disk full")

    monkeypatch.setattr(immutability, "_sqlite_rebuild", failing_rebuild)
    with pytest.raises(OSError, match="disk full"):
        upgrade_schema(engine)
    assert _schema_and_counts(engine) == snapshot
    with engine.begin() as conn, pytest.raises(Exception, match="append-only"):
        conn.execute(text("DELETE FROM decision_ledger"))

    monkeypatch.undo()
    assert upgrade_schema(engine)
    assert_upgraded(engine, before, triggers=True)


def _schema_and_counts(engine) -> tuple:
    with engine.connect() as conn:
        schema = conn.execute(
            text("SELECT type, name, sql FROM sqlite_master ORDER BY type, name")
        ).all()
        counts = [
            conn.execute(text(f"SELECT count(*) FROM {t}")).scalar()
            for t in ("decision_ledger", "ledger_head", "ledger_checkpoint")
        ]
    return schema, counts


def test_upgrade_refuses_a_schema_older_than_it_knows_before_changing_anything(engines):
    engine, _ = engines
    with engine.begin() as conn:
        create_legacy_schema(conn)
        conn.execute(text("ALTER TABLE decision_ledger DROP COLUMN payload_salt"))
    _install_legacy_triggers(engine)
    snapshot = _schema_and_counts(engine)

    with pytest.raises(RuntimeError, match="no column 'payload_salt'"):
        upgrade_schema(engine)
    assert _schema_and_counts(engine) == snapshot  # triggers included


def test_upgrade_refuses_a_table_left_by_a_half_finished_upgrade(engines):
    engine, scratch = engines
    build_legacy(engine, scratch, triggers=False)
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE decision_ledger__old (seq BIGINT)"))
    with pytest.raises(RuntimeError, match="decision_ledger__old is left from an upgrade"):
        upgrade_schema(engine)


def test_upgrade_adds_the_chain_records_index_when_only_it_is_missing(engines):
    engine, _ = engines
    create_all(engine, immutable=False)
    with engine.begin() as conn:
        conn.execute(text("DROP INDEX ix_decision_ledger_chain_records"))
    assert upgrade_schema(engine) == ["decision_ledger: index on the records of named chains"]
    assert upgrade_schema(engine) == []

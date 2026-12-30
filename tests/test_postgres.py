"""PostgreSQL run of the core guarantees: JSONB columns, FOR UPDATE on the
head row, the plpgsql immutability trigger, and the verifier after a
superuser drops it.

Skipped unless ``LEDGERCHAIN_TEST_DATABASE_URL`` points at a database the
test may create and drop tables in. CI provides one.
"""

from __future__ import annotations

import os
import threading
import uuid

import pytest
from sqlalchemy import JSON, create_engine, text
from sqlalchemy.orm import sessionmaker
from test_upgrade import assert_upgraded, build_legacy

import ledgerchain.checkpoint as checkpoint_module
from ledgerchain import (
    LedgerWriter,
    build_checkpoint,
    create_all,
    drop_immutability,
    metadata,
    registered_chains,
    upgrade_schema,
    verify_chain,
    verify_ledger,
)
from ledgerchain.models import DecisionLedgerEntry, LedgerCheckpoint

_URL = os.environ.get("LEDGERCHAIN_TEST_DATABASE_URL")

pytestmark = pytest.mark.skipif(not _URL, reason="LEDGERCHAIN_TEST_DATABASE_URL not set")


@pytest.fixture
def pg_engine():
    """An engine on an empty schema of its own, so runs never collide."""
    assert _URL is not None
    schema = f"lc_{uuid.uuid4().hex[:8]}"
    admin = create_engine(_URL)
    with admin.begin() as conn:
        conn.execute(text(f'CREATE SCHEMA "{schema}"'))
    engine = create_engine(
        _URL, connect_args={"options": f"-csearch_path={schema}"}, pool_pre_ping=True
    )
    try:
        yield engine
    finally:
        engine.dispose()
        with admin.begin() as conn:
            conn.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        admin.dispose()


@pytest.fixture
def pg(pg_engine):
    create_all(pg_engine, immutable=True)
    session = sessionmaker(bind=pg_engine, autoflush=False, autocommit=False)()
    try:
        yield session
    finally:
        session.close()


def _append(session, payload):
    entry = LedgerWriter.append(
        session, event_type="hitl.approval", payload=payload, actor={"kind": "human"}, tenant_id="t"
    )
    session.commit()
    return entry


def test_tables_exist_with_jsonb(pg):
    assert set(metadata.tables) == {"decision_ledger", "ledger_head", "ledger_checkpoint"}
    row = pg.execute(
        text(
            "SELECT data_type FROM information_schema.columns "
            "WHERE table_name = 'decision_ledger' AND column_name = 'payload'"
        )
    ).scalar_one()
    assert row == "jsonb"


def test_append_verify_and_checkpoint(pg):
    for i in range(3):
        _append(pg, {"i": i, "nested": {"b": [1, 2.5, "x"], "a": None}})
    assert verify_chain(pg).valid is True
    cp = build_checkpoint(pg).checkpoint
    assert cp is not None and cp.to_seq == 4
    result = verify_chain(pg)
    assert result.valid and result.checkpoints[0]["root_valid"] is True


def test_trigger_blocks_update_and_delete(pg):
    entry = _append(pg, {"x": 1})
    with pytest.raises(Exception, match="append-only"):
        pg.execute(
            DecisionLedgerEntry.__table__.update()
            .where(DecisionLedgerEntry.seq == entry.seq)
            .values(payload={"x": 2})
        )
        pg.commit()
    pg.rollback()
    with pytest.raises(Exception, match="append-only"):
        pg.execute(
            DecisionLedgerEntry.__table__.delete().where(DecisionLedgerEntry.seq == entry.seq)
        )
        pg.commit()
    pg.rollback()
    assert pg.get(DecisionLedgerEntry, ("", entry.seq)).payload == {"x": 1}


def test_superuser_rewrite_after_dropping_trigger_is_detected(pg):
    for i in range(3):
        _append(pg, {"i": i})
    assert drop_immutability(pg.connection()) is True
    pg.commit()
    pg.execute(
        DecisionLedgerEntry.__table__.update()
        .where(DecisionLedgerEntry.seq == 2)
        .values(payload={"i": "HACKED"})
    )
    pg.commit()
    result = verify_chain(pg)
    assert result.valid is False and result.first_bad_seq == 2


def test_concurrent_checkpoint_jobs_cover_disjoint_ranges(pg, monkeypatch):
    """The second job must wait for the first and checkpoint only what came
    after it. Without the head lock both covered [1, N] and forked the
    checkpoint chain."""
    for i in range(3):
        _append(pg, {"i": i})
    Session = sessionmaker(bind=pg.get_bind())
    real_merkle_root = checkpoint_module.merkle_root
    ranges = []

    def run_job():
        with Session() as session:
            cp = build_checkpoint(session).checkpoint
            ranges.append((cp.from_seq, cp.to_seq))

    second = threading.Thread(target=run_job)

    def start_second_job_mid_build(hashes):
        checkpoint_module.merkle_root = real_merkle_root
        second.start()
        second.join(timeout=1)  # blocks on the head lock while this job holds it
        return real_merkle_root(hashes)

    monkeypatch.setattr(checkpoint_module, "merkle_root", start_second_job_mid_build)
    run_job()
    second.join(timeout=10)

    assert not second.is_alive()
    first, later = ranges
    assert first == (1, 4) and later[0] == first[1] + 1
    assert verify_chain(pg).valid


def test_checkpoint_guard_trigger(pg):
    _append(pg, {"x": 1})
    cp = build_checkpoint(pg).checkpoint
    table = LedgerCheckpoint.__table__
    for stmt in (table.delete(), table.update().values(merkle_root="f" * 64)):
        with pytest.raises(Exception, match="append-only"):
            pg.execute(stmt)
            pg.commit()
        pg.rollback()
    pg.execute(table.update().values(anchor_status="anchored", anchor_uri="s3://b/k"))
    pg.commit()
    assert pg.get(LedgerCheckpoint, cp.id).merkle_root == cp.merkle_root


def test_redaction_passes_the_trigger_and_nothing_else_does(pg):
    _append(pg, {"ssn": "123-45-6789"})
    seq = _append(pg, {"ssn": "987-65-4321"}).seq
    table = DecisionLedgerEntry.__table__
    for values in ({"payload": {"ssn": "x"}}, {"payload": JSON.NULL, "actor": {"sub": "x"}}):
        with pytest.raises(Exception, match="append-only"):
            pg.execute(table.update().where(DecisionLedgerEntry.seq == seq).values(**values))
            pg.commit()
        pg.rollback()

    LedgerWriter.redact(pg, seq, actor={"kind": "human"}, tenant_id="t", reason="erasure")
    pg.commit()
    pg.expire_all()
    assert pg.get(DecisionLedgerEntry, ("", seq)).payload is None
    result = verify_chain(pg)
    assert result.valid, result.reason
    assert result.redacted == [seq]


# -- named chains ----------------------------------------------------------


def _chain_append(session, chain_id, **payload):
    return LedgerWriter.append(
        session, event_type="e", payload=payload, actor={}, tenant_id=chain_id, chain_id=chain_id
    )


def test_appends_to_different_chains_do_not_wait_for_each_other(pg):
    """The point of named chains: an open transaction on one chain blocks
    appends to that chain only."""
    Session = sessionmaker(bind=pg.get_bind())
    for name in ("acme", "globex"):
        _chain_append(pg, name, i=0)
    _append(pg, {"shared": 0})

    holder = Session()
    _chain_append(holder, "acme", i=1)  # holds acme's head lock, uncommitted

    other = Session()
    other.execute(text("SET lock_timeout = '500ms'"))
    assert _chain_append(other, "globex", i=1).seq == 3
    LedgerWriter.append(other, event_type="e", payload={}, actor={}, tenant_id="t")
    other.commit()  # neither globex nor the shared chain waited

    with pytest.raises(Exception, match="lock timeout"):
        _chain_append(other, "acme", i=2)
    other.rollback()

    holder.commit()
    assert _chain_append(other, "acme", i=2).seq == 4
    other.commit()
    holder.close()
    other.close()
    assert verify_ledger(pg).valid


def test_concurrent_first_appends_to_a_new_chain_record_it_once(pg):
    _append(pg, {"warm": True})
    Session = sessionmaker(bind=pg.get_bind())
    barrier = threading.Barrier(4)
    errors: list[Exception] = []

    def worker(i):
        session = Session()
        try:
            barrier.wait()
            _chain_append(session, "acme", i=i)
            session.commit()
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)
            session.rollback()
        finally:
            session.close()

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    assert list(registered_chains(pg)) == ["acme"]
    result = verify_chain(pg, chain_id="acme")
    assert result.valid and result.checked_entries == 5  # genesis + four appends
    assert verify_ledger(pg).valid


def test_named_chain_checkpoints_redaction_and_triggers(pg):
    _chain_append(pg, "acme", pii="x")
    pg.commit()
    build_checkpoint(pg, chain_id="acme")
    LedgerWriter.redact(pg, seq=2, actor={}, tenant_id="acme", reason="gdpr", chain_id="acme")
    pg.commit()
    build_checkpoint(pg, chain_id="acme")
    build_checkpoint(pg)
    assert verify_ledger(pg).valid

    with pytest.raises(Exception, match="append-only"):
        pg.execute(text("UPDATE decision_ledger SET chain_id = 'other' WHERE chain_id = 'acme'"))
        pg.commit()
    pg.rollback()
    with pytest.raises(Exception, match="append-only"):
        pg.execute(text("UPDATE ledger_checkpoint SET chain_id = 'other'"))
        pg.commit()
    pg.rollback()
    for chain_id, seq in (("acme", 1), ("", 1), ("", 2)):  # genesis entries, chain record
        with pytest.raises(Exception, match="append-only"):
            pg.execute(
                text(
                    "UPDATE decision_ledger SET payload = 'null'::jsonb, payload_salt = NULL "
                    "WHERE chain_id = :c AND seq = :s"
                ),
                {"c": chain_id, "s": seq},
            )
            pg.commit()
        pg.rollback()
    with pytest.raises(Exception, match="uq_ledger_checkpoint_chain_from"):
        pg.execute(
            text(
                "INSERT INTO ledger_checkpoint (chain_id, ts, from_seq, to_seq, merkle_root, "
                "anchor_status) SELECT chain_id, ts, from_seq, 999, merkle_root, 'pending' "
                "FROM ledger_checkpoint WHERE chain_id = 'acme' AND from_seq = 1"
            )
        )
        pg.commit()
    pg.rollback()


# -- schema upgrade --------------------------------------------------------


@pytest.mark.parametrize("triggers", [False, True])
def test_upgrade_from_the_legacy_schema(pg_engine, tmp_path, triggers):
    scratch = create_engine(f"sqlite:///{tmp_path / 'scratch.db'}")
    before = build_legacy(pg_engine, scratch, triggers=triggers)
    scratch.dispose()

    steps = upgrade_schema(pg_engine)
    assert ("immutability triggers: reinstalled" in steps) is triggers
    assert_upgraded(pg_engine, before, triggers=triggers)
    assert upgrade_schema(pg_engine) == []


def test_upgrade_refuses_a_forked_checkpoint_chain(pg_engine, tmp_path):
    scratch = create_engine(f"sqlite:///{tmp_path / 'scratch.db'}")
    build_legacy(pg_engine, scratch, triggers=False)
    scratch.dispose()
    with pg_engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO ledger_checkpoint (ts, from_seq, to_seq, merkle_root, anchor_status) "
                "SELECT ts, from_seq, 99, merkle_root, 'pending' FROM ledger_checkpoint "
                "WHERE from_seq = 1"
            )
        )
    with pytest.raises(RuntimeError, match="two checkpoints share from_seq=1"):
        upgrade_schema(pg_engine)

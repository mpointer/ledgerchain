"""Named chains: per-chain seq and head, the registry in the shared chain,
and the unique indexes that stop forked checkpoints."""

from __future__ import annotations

import json

import pytest
from conftest import FakeS3, seed
from sqlalchemy import create_engine, delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

import ledgerchain.checkpoint as checkpoint_module
from ledgerchain import (
    AnchorConfig,
    CheckpointConflictError,
    LedgerWriter,
    anchor_checkpoint,
    build_checkpoint,
    create_all,
    registered_chains,
    verify_anchors,
    verify_chain,
    verify_ledger,
)
from ledgerchain.anchor import anchor_key
from ledgerchain.cli import main
from ledgerchain.models import DecisionLedgerEntry, LedgerCheckpoint, LedgerHead

CONFIG = AnchorConfig(bucket="b", object_lock_mode=None)


def _append(db, chain_id="", tenant_id="acme", **payload):
    return LedgerWriter.append(
        db, event_type="e", payload=payload, actor={}, tenant_id=tenant_id, chain_id=chain_id
    )


def _events(db, chain_id=""):
    rows = db.scalars(
        select(DecisionLedgerEntry)
        .where(DecisionLedgerEntry.chain_id == chain_id)
        .order_by(DecisionLedgerEntry.seq)
    )
    return [(r.seq, r.event_type) for r in rows]


# -- writing ---------------------------------------------------------------


def test_default_append_still_uses_the_shared_chain(db):
    entry = _append(db, i=1)
    db.commit()
    assert (entry.chain_id, entry.seq) == ("", 2)
    assert db.get(DecisionLedgerEntry, ("", 1)).payload == {}  # genesis unchanged
    assert registered_chains(db) == {}


def test_each_chain_has_its_own_seq_and_head(db):
    a1 = _append(db, "acme", i=1)
    b1 = _append(db, "globex", tenant_id="globex", i=1)
    a2 = _append(db, "acme", i=2)
    db.commit()

    assert (a1.seq, a2.seq, b1.seq) == (2, 3, 2)
    assert a2.prev_hash == a1.entry_hash
    heads = {h.chain_id: h.last_seq for h in db.scalars(select(LedgerHead))}
    assert heads == {"": 3, "acme": 3, "globex": 2}


def test_creating_a_chain_is_recorded_in_the_shared_chain(db):
    first = _append(db, "acme", i=1)
    _append(db, "acme", i=2)
    db.commit()

    assert _events(db) == [(1, "genesis"), (2, "ledger.chain")]  # recorded once
    record = db.get(DecisionLedgerEntry, ("", 2))
    genesis = db.get(DecisionLedgerEntry, ("acme", 1))
    assert record.payload == {"chain_id": "acme", "genesis_hash": genesis.entry_hash}
    assert genesis.payload == {"chain_id": "acme"}
    assert first.prev_hash == genesis.entry_hash
    assert registered_chains(db) == {"acme": [genesis.entry_hash]}


def test_a_new_chain_on_an_existing_shared_chain_appends_to_it(db):
    seed(db, 2)
    _append(db, "acme", i=1)
    db.commit()
    assert _events(db)[-1] == (4, "ledger.chain")
    assert verify_ledger(db).valid


def test_chain_is_a_reserved_event_type(db):
    with pytest.raises(ValueError, match="reserved"):
        LedgerWriter.append(db, event_type="ledger.chain", payload={}, actor={}, tenant_id="t")


def test_chain_id_must_fit_the_column(db):
    with pytest.raises(ValueError, match="255"):
        _append(db, "x" * 256)


def test_redact_works_within_a_chain(db):
    _append(db)  # shared seq 2
    target = _append(db, "acme", pii="x")
    db.commit()
    assert target.seq == 2

    LedgerWriter.redact(db, seq=2, actor={}, tenant_id="acme", reason="gdpr", chain_id="acme")
    db.commit()

    assert db.get(DecisionLedgerEntry, ("acme", 2)).payload is None
    assert db.get(DecisionLedgerEntry, ("", 2)).payload == {}  # same seq, other chain
    assert _events(db, "acme")[-1] == (3, "redaction")
    assert verify_ledger(db).valid


# -- verifying -------------------------------------------------------------


def test_verify_chain_checks_one_chain(db):
    _append(db, "acme", i=1)
    _append(db, "globex", tenant_id="globex", i=1)
    db.commit()
    db.execute(
        update(DecisionLedgerEntry)
        .where(DecisionLedgerEntry.chain_id == "globex", DecisionLedgerEntry.seq == 2)
        .values(payload={"i": 2})
    )
    db.commit()

    assert verify_chain(db).valid
    assert verify_chain(db, chain_id="acme").valid
    bad = verify_chain(db, chain_id="globex")
    assert (bad.valid, bad.first_bad_seq, bad.chain_id) == (False, 2, "globex")

    ledger = verify_ledger(db)
    assert ledger.valid is False
    assert ledger.reason.startswith("chain 'globex': ")
    assert list(ledger.chains) == ["", "acme", "globex"]


def test_verify_ledger_on_a_ledger_without_named_chains(db):
    seed(db, 3)
    ledger = verify_ledger(db)
    assert ledger.valid and list(ledger.chains) == [""]
    assert ledger.to_dict()["chains"][""]["checked_entries"] == 4


def test_deleting_a_whole_chain_is_detected(db):
    _append(db, "acme", i=1)
    db.commit()
    db.execute(delete(DecisionLedgerEntry).where(DecisionLedgerEntry.chain_id == "acme"))
    db.execute(delete(LedgerHead).where(LedgerHead.chain_id == "acme"))
    db.commit()

    assert verify_chain(db).valid  # the shared chain alone cannot tell
    ledger = verify_ledger(db)
    assert ledger.valid is False and ledger.missing == ["acme"]
    assert "has no entries" in ledger.reason


def test_replacing_a_chain_with_a_fresh_one_is_detected(db):
    _append(db, "acme", i=1)
    db.commit()
    db.execute(delete(DecisionLedgerEntry).where(DecisionLedgerEntry.chain_id == "acme"))
    db.execute(delete(LedgerHead).where(LedgerHead.chain_id == "acme"))
    db.execute(delete(DecisionLedgerEntry).where(DecisionLedgerEntry.event_type == "ledger.chain"))
    db.execute(update(LedgerHead).values(last_seq=1, last_hash=_hash_of(db, "", 1)))
    db.commit()
    _append(db, "acme", i=99)  # recreated: new salt, new genesis hash
    db.commit()
    assert verify_ledger(db).valid  # rewound and replayed whole: needs a pin or an anchor

    # With the original record still in the shared chain, the swap shows.
    db.execute(delete(DecisionLedgerEntry).where(DecisionLedgerEntry.chain_id == "acme"))
    db.execute(delete(LedgerHead).where(LedgerHead.chain_id == "acme"))
    db.commit()
    fresh = sessionmaker(bind=db.get_bind())()
    _raw_chain(fresh, "acme")
    ledger = verify_ledger(db)
    assert ledger.valid is False and ledger.missing == ["acme"]
    assert "does not start with the genesis the shared chain recorded" in ledger.reason


def _hash_of(db, chain_id, seq):
    return db.get(DecisionLedgerEntry, (chain_id, seq)).entry_hash


def _raw_chain(session, chain_id):
    """A well-formed chain written without the shared-chain record, as someone
    writing rows directly would."""
    from ledgerchain.writer import _create_genesis

    _create_genesis(session, tenant_id="t", chain_id=chain_id)
    session.commit()
    session.close()


def test_a_chain_the_shared_chain_never_recorded_is_detected(db):
    seed(db, 1)
    _raw_chain(sessionmaker(bind=db.get_bind())(), "ghost")

    ledger = verify_ledger(db)
    assert ledger.valid is False and ledger.unregistered == ["ghost"]
    assert ledger.reason == "chain 'ghost' is not recorded in the shared chain"


def test_rows_moved_from_another_chain_are_detected(db):
    """A chain's genesis names it, so one chain's rows cannot pose as another's."""
    _append(db, "acme", i=1)
    _append(db, "globex", tenant_id="globex", i=1)
    db.commit()
    db.execute(delete(DecisionLedgerEntry).where(DecisionLedgerEntry.chain_id == "globex"))
    db.execute(delete(LedgerHead).where(LedgerHead.chain_id == "globex"))
    db.execute(
        update(DecisionLedgerEntry)
        .where(DecisionLedgerEntry.chain_id == "acme")
        .values(chain_id="globex")
    )
    db.execute(update(LedgerHead).where(LedgerHead.chain_id == "acme").values(chain_id="globex"))
    db.commit()

    result = verify_chain(db, chain_id="globex")
    assert result.valid is False and result.first_bad_seq == 1
    assert "does not start with the genesis the shared chain recorded" in result.reason


def test_rows_moved_from_another_chain_are_detected_when_the_record_is_forged_too(db):
    """Even with the shared chain's record rewritten to match, the genesis
    entry still names the chain it was written for."""
    _append(db, "acme", i=1)
    db.commit()
    db.execute(
        update(DecisionLedgerEntry)
        .where(DecisionLedgerEntry.chain_id == "acme")
        .values(chain_id="globex")
    )
    db.execute(update(LedgerHead).where(LedgerHead.chain_id == "acme").values(chain_id="globex"))
    moved = db.get(DecisionLedgerEntry, ("globex", 1)).entry_hash
    db.execute(
        update(DecisionLedgerEntry)
        .where(DecisionLedgerEntry.event_type == "ledger.chain")
        .values(
            payload={"chain_id": "globex", "genesis_hash": moved},
            subject_uri="ledger://chains/globex",
        )
    )
    db.commit()

    result = verify_chain(db, chain_id="globex")
    assert result.valid is False and result.first_bad_seq == 1
    assert "does not start with its own genesis" in result.reason


def test_a_deleted_head_row_is_detected(db):
    _append(db, "acme", i=1)
    db.commit()
    db.execute(delete(LedgerHead).where(LedgerHead.chain_id == "acme"))
    db.commit()
    result = verify_chain(db, chain_id="acme")
    assert result.valid is False and "ledger_head" in result.reason


def test_pin_and_range_work_within_a_chain(db):
    _append(db, "acme", i=1)
    db.commit()
    mark = verify_chain(db, chain_id="acme")
    _append(db, "acme", i=2)
    db.commit()

    resumed = verify_chain(
        db, chain_id="acme", from_seq=mark.last_seq + 1, pin=(mark.last_seq, mark.last_hash)
    )
    assert resumed.valid and resumed.checked_entries == 1


# -- checkpoints -----------------------------------------------------------


def test_checkpoints_tile_each_chain_separately(db):
    seed(db, 2)
    _append(db, "acme", i=1)
    db.commit()

    shared = build_checkpoint(db).checkpoint
    named = build_checkpoint(db, chain_id="acme").checkpoint
    assert (shared.chain_id, shared.from_seq, shared.to_seq) == ("", 1, 4)
    assert (named.chain_id, named.from_seq, named.to_seq) == ("acme", 1, 2)
    assert named.prev_checkpoint_root is None
    assert _events(db, "acme")[-1] == (3, "checkpoint")

    _append(db, "acme", i=2)
    db.commit()
    second = build_checkpoint(db, chain_id="acme").checkpoint
    assert (second.from_seq, second.prev_checkpoint_root) == (3, named.merkle_root)
    assert verify_ledger(db).valid


def test_checkpoint_of_an_unknown_chain_is_skipped(db):
    seed(db, 1)
    result = build_checkpoint(db, chain_id="nope")
    assert result.checkpoint is None and "empty" in result.skipped_reason


def test_two_checkpoints_of_one_chain_cannot_share_a_range(db):
    seed(db, 2)
    first = build_checkpoint(db).checkpoint
    for field in ("from_seq", "to_seq"):
        clash = {"from_seq": 90, "to_seq": 91, field: getattr(first, field)}
        db.add(LedgerCheckpoint(merkle_root="a" * 64, anchor_status="pending", **clash))
        with pytest.raises(IntegrityError):
            db.commit()
        db.rollback()
    # Another chain may cover the same seq numbers.
    db.add(
        LedgerCheckpoint(
            chain_id="other",
            from_seq=first.from_seq,
            to_seq=first.to_seq,
            merkle_root="a" * 64,
            anchor_status="pending",
        )
    )
    db.commit()


@pytest.fixture
def racing(tmp_path, monkeypatch):
    """A file-backed SQLite ledger where a second checkpoint job runs and
    commits while the first is mid-build. SQLite has no row lock to stop it."""
    engine = create_engine(f"sqlite:///{tmp_path / 'race.db'}")
    create_all(engine, immutable=False)
    Session = sessionmaker(bind=engine)
    with Session() as session:
        seed(session, 2)

    real_merkle_root = checkpoint_module.merkle_root
    state = {"raced": False, "winner": None}

    def checkpoint_concurrently(hashes):
        if not state["raced"]:
            state["raced"] = True
            with Session() as other:
                state["winner"] = build_checkpoint(other).checkpoint.to_dict()
        return real_merkle_root(hashes)

    monkeypatch.setattr(checkpoint_module, "merkle_root", checkpoint_concurrently)
    yield Session, state
    engine.dispose()


def _assert_one_checkpoint(Session, state):
    with Session() as session:
        rows = session.scalars(select(LedgerCheckpoint)).all()
        assert [r.id for r in rows] == [state["winner"]["id"]]
        entries = session.scalars(
            select(DecisionLedgerEntry).where(DecisionLedgerEntry.event_type == "checkpoint")
        ).all()
        assert len(entries) == 1
        assert verify_chain(session).valid


def test_losing_checkpoint_job_leaves_nothing_behind(racing):
    Session, state = racing
    with Session() as session:
        result = build_checkpoint(session)
    assert result.checkpoint is None
    assert result.skipped_reason == "another job already checkpointed seq 1-3"
    _assert_one_checkpoint(Session, state)

    with Session() as session:  # the next run carries on from the winner
        seed(session, 1)
        cp = build_checkpoint(session).checkpoint
        assert cp.from_seq == 4 and cp.prev_checkpoint_root == state["winner"]["merkle_root"]
        assert verify_chain(session).valid


def test_losing_checkpoint_job_raises_when_the_caller_commits(racing):
    Session, state = racing
    with Session() as session:
        with pytest.raises(CheckpointConflictError, match="seq 1-3"):
            build_checkpoint(session, commit=False)
        session.rollback()
    _assert_one_checkpoint(Session, state)


def test_cli_checkpoint_reports_a_lost_race_as_skipped(racing, capsys):
    Session, state = racing
    url = str(Session.kw["bind"].url)
    assert main(["checkpoint", "--database-url", url]) == 0
    body = json.loads(capsys.readouterr().out)
    assert body == {
        "checkpoint": None,
        "skipped_reason": "another job already checkpointed seq 1-3",
    }
    _assert_one_checkpoint(Session, state)


# -- anchors ---------------------------------------------------------------


def test_anchor_keys_keep_the_shared_layout_and_nest_named_chains(db):
    seed(db, 1)
    _append(db, "acme/eu", i=1)
    db.commit()
    shared = build_checkpoint(db).checkpoint
    named = build_checkpoint(db, chain_id="acme/eu").checkpoint

    assert anchor_key(CONFIG, shared) == (
        "ledger-checkpoints/00000000000000000001-00000000000000000003.json"
    )
    assert anchor_key(CONFIG, named) == (
        "ledger-checkpoints/chains/acme%2Feu/00000000000000000001-00000000000000000002.json"
    )


def test_anchors_are_verified_per_chain(db):
    s3 = FakeS3()
    seed(db, 1)
    _append(db, "acme", i=1)
    db.commit()
    shared = build_checkpoint(db).checkpoint
    named = build_checkpoint(db, chain_id="acme").checkpoint
    for cp in (shared, named):
        assert anchor_checkpoint(db, cp, config=CONFIG, client=s3).ok

    assert verify_anchors([shared], config=CONFIG, client=s3)[0]
    assert verify_anchors([named], config=CONFIG, client=s3, chain_id="acme")[0]

    # A named chain's row deleted from the database: its anchor has no row.
    ok, reports = verify_anchors([], config=CONFIG, client=s3, chain_id="acme")
    assert ok is False and "no checkpoint row" in json.dumps(reports)

    # A row passed for the wrong chain is refused, not compared.
    ok, reports = verify_anchors([named], config=CONFIG, client=s3)
    assert ok is False and "belongs to chain 'acme'" in reports[0]["error"]


def test_named_chain_anchor_payload_names_the_chain(db):
    s3 = FakeS3()
    _append(db, "acme", i=1)
    db.commit()
    named = build_checkpoint(db, chain_id="acme").checkpoint
    shared = build_checkpoint(db).checkpoint
    anchor_checkpoint(db, named, config=CONFIG, client=s3)
    anchor_checkpoint(db, shared, config=CONFIG, client=s3)

    bodies = {key: json.loads(body) for key, body in _objects(s3).items()}
    by_chain = {body.get("chain_id"): body for body in bodies.values()}
    assert set(by_chain) == {"acme", None}  # the shared payload keeps its 0.4 shape


def _objects(s3) -> dict:
    listing = s3.list_object_versions(Bucket="b", Prefix="")
    return {
        v["Key"]: s3.get_object(Bucket="b", Key=v["Key"])["Body"].read()
        for v in listing["Versions"]
    }


# -- CLI -------------------------------------------------------------------


@pytest.fixture
def url(tmp_path):
    url = f"sqlite:///{tmp_path / 'cli.db'}"
    engine = create_engine(url)
    create_all(engine, immutable=False)
    with sessionmaker(bind=engine)() as session:
        seed(session, 1)
        _append(session, "acme", i=1)
        _append(session, "globex", tenant_id="globex", i=1)
        session.commit()
    engine.dispose()
    return url


def _run(capsys, *argv):
    code = main(list(argv))
    return code, json.loads(capsys.readouterr().out)


def test_cli_verify_names_the_chains_it_did_not_check(url, capsys):
    code, body = _run(capsys, "verify", "--database-url", url)
    assert code == 0 and body["chain_id"] == ""
    assert body["other_chains"] == ["acme", "globex"]

    code, body = _run(capsys, "verify", "--database-url", url, "--chain-id", "acme")
    assert code == 0 and body["checked_entries"] == 2 and "other_chains" not in body


def test_cli_verify_all_chains(url, capsys):
    code, body = _run(capsys, "verify", "--database-url", url, "--all-chains")
    assert code == 0 and body["valid"] is True
    assert list(body["chains"]) == ["", "acme", "globex"]

    engine = create_engine(url)
    with engine.begin() as conn:
        conn.execute(delete(DecisionLedgerEntry).where(DecisionLedgerEntry.chain_id == "globex"))
        conn.execute(delete(LedgerHead).where(LedgerHead.chain_id == "globex"))
    engine.dispose()
    code, body = _run(capsys, "verify", "--database-url", url, "--all-chains")
    assert code == 1 and body["missing"] == ["globex"]


def test_cli_all_chains_refuses_a_range(url):
    with pytest.raises(SystemExit, match="--all-chains verifies every chain in full"):
        main(["verify", "--database-url", url, "--all-chains", "--from-seq", "2"])
    with pytest.raises(SystemExit, match="cannot be combined"):
        main(["verify", "--database-url", url, "--all-chains", "--chain-id", "acme"])


def test_cli_checkpoint_all_chains(url, capsys):
    code, body = _run(capsys, "checkpoint", "--database-url", url, "--all-chains")
    assert code == 0
    ranges = {
        name: (r["checkpoint"]["from_seq"], r["checkpoint"]["to_seq"])
        for name, r in body["chains"].items()
    }
    assert ranges == {"": (1, 4), "acme": (1, 2), "globex": (1, 2)}
    assert _run(capsys, "verify", "--database-url", url, "--all-chains")[0] == 0


def test_cli_state_file_belongs_to_one_chain(url, tmp_path, capsys):
    state = tmp_path / "acme.json"
    args = ("verify", "--database-url", url, "--state-file", str(state))
    code, body = _run(capsys, *args, "--chain-id", "acme")
    assert code == 0 and body["state"]["saved"] is True
    assert json.loads(state.read_text())["chain_id"] == "acme"

    code, body = _run(capsys, *args, "--chain-id", "acme")
    assert code == 0 and body["state"]["resumed_from"] == 2 and body["checked_entries"] == 0

    with pytest.raises(SystemExit, match="belongs to chain 'acme'"):
        main(list(args))


# -- failing closed --------------------------------------------------------


def test_a_chain_name_that_does_not_exist_is_invalid(db, url, capsys):
    seed(db, 1)
    result = verify_chain(db, chain_id="typo")
    assert result.valid is False
    assert result.reason == "chain 'typo' is not recorded in the shared chain"

    code, body = _run(capsys, "verify", "--database-url", url, "--chain-id", "acmee")
    assert code == 1 and "not recorded" in body["reason"]


def test_chain_id_too_long_for_an_anchor_key_is_refused(db):
    with pytest.raises(ValueError, match="percent-encoded"):
        _append(db, "é" * 200)  # 200 characters, 1200 bytes encoded
    _append(db, "é" * 80)


def test_ledgerchain_entries_cannot_be_redacted(db):
    _append(db, "acme", i=1)
    db.commit()
    for chain_id, seq in (("acme", 1), ("", 1), ("", 2)):
        with pytest.raises(ValueError, match="cannot be redacted"):
            LedgerWriter.redact(
                db, seq=seq, actor={}, tenant_id="acme", reason="x", chain_id=chain_id
            )


def test_triggers_refuse_redacting_ledgerchain_entries(immutable_db):
    db = immutable_db
    _append(db, "acme", pii="x")
    db.commit()
    for chain_id, seq in (("acme", 1), ("", 1), ("", 2)):
        with pytest.raises(Exception, match="append-only"):
            db.execute(
                update(DecisionLedgerEntry)
                .where(DecisionLedgerEntry.chain_id == chain_id, DecisionLedgerEntry.seq == seq)
                .values(payload=None, payload_salt=None)
            )
            db.commit()
        db.rollback()
    LedgerWriter.redact(db, seq=2, actor={}, tenant_id="acme", reason="gdpr", chain_id="acme")
    db.commit()
    assert verify_ledger(db).valid


def test_a_chain_record_erased_behind_a_forged_redaction_is_detected(db):
    """Someone who can write rows could null a chain record and add a
    redaction entry for it. The verifier does not accept that."""
    from ledgerchain.writer import _append as raw_append

    _append(db, "acme", i=1)
    db.commit()
    db.execute(
        update(DecisionLedgerEntry)
        .where(DecisionLedgerEntry.chain_id == "", DecisionLedgerEntry.seq == 2)
        .values(payload=None, payload_salt=None)
    )
    raw_append(
        db, event_type="redaction", payload={"seq": 2, "reason": "x"}, actor={}, tenant_id="acme"
    )
    db.commit()

    result = verify_chain(db)
    assert result.valid is False and result.first_bad_seq == 2
    assert "ledgerchain's own entries cannot be redacted" in result.reason
    assert verify_ledger(db).valid is False


def test_all_chains_anchor_check_finds_a_chain_only_the_bucket_remembers(
    tmp_path, monkeypatch, capsys
):
    s3 = FakeS3()
    monkeypatch.setenv("LEDGER_ANCHOR_BUCKET", "b")
    monkeypatch.setenv("LEDGER_ANCHOR_OBJECT_LOCK_MODE", "")
    monkeypatch.setattr("ledgerchain.anchor.default_client", lambda cfg: s3)
    monkeypatch.setattr("ledgerchain.cli.default_client", lambda cfg: s3)
    url = f"sqlite:///{tmp_path / 'cli.db'}"
    engine = create_engine(url)
    create_all(engine, immutable=False)
    args = ("verify", "--database-url", url, "--all-chains", "--check-anchors")

    with sessionmaker(bind=engine)() as session:
        _append(session, "acme/eu", i=1)
        session.commit()
        cp = build_checkpoint(session, chain_id="acme/eu").checkpoint
        assert anchor_checkpoint(session, cp).ok
    code, body = _run(capsys, *args)
    assert code == 0 and body["anchored_chains_not_in_ledger"] == []

    # The chain, its checkpoint and its record are all removed, and the
    # shared chain is rewound to before the record.
    with engine.begin() as conn:
        conn.execute(delete(DecisionLedgerEntry).where(DecisionLedgerEntry.chain_id == "acme/eu"))
        conn.execute(delete(LedgerHead).where(LedgerHead.chain_id == "acme/eu"))
        conn.execute(delete(LedgerCheckpoint))
        conn.execute(delete(DecisionLedgerEntry).where(DecisionLedgerEntry.seq > 1))
        genesis = conn.execute(select(DecisionLedgerEntry.entry_hash)).scalar_one()
        conn.execute(update(LedgerHead).values(last_seq=1, last_hash=genesis))
    engine.dispose()

    assert _run(capsys, "verify", "--database-url", url, "--all-chains")[0] == 0  # nothing left
    code, body = _run(capsys, *args)
    assert code == 1 and body["anchors_valid"] is False
    assert body["anchored_chains_not_in_ledger"] == ["acme/eu"]


def test_cli_checkpoint_of_a_chain_that_does_not_exist_fails(url, capsys):
    code, body = _run(capsys, "checkpoint", "--database-url", url, "--chain-id", "acmee")
    assert code == 1 and body == {"ok": False, "error": "chain 'acmee' does not exist"}
    code, body = _run(capsys, "checkpoint", "--database-url", url, "--chain-id", "acme")
    assert code == 0 and body["checkpoint"]["chain_id"] == "acme"


def test_registered_chains_can_look_up_one_chain(db):
    _append(db, "acme", i=1)
    _append(db, "acme/eu", i=1)
    db.commit()
    assert list(registered_chains(db)) == ["acme", "acme/eu"]
    assert list(registered_chains(db, "acme/eu")) == ["acme/eu"]
    assert registered_chains(db, "nope") == {}


def test_a_chain_record_under_another_chains_uri_is_not_counted(db):
    """A hand-written record whose payload names one chain and whose
    subject_uri names another registers neither."""
    from ledgerchain.writer import _append as raw_append

    seed(db, 1)
    raw_append(
        db,
        event_type="ledger.chain",
        payload={"chain_id": "ghost", "genesis_hash": "a" * 64},
        actor={},
        tenant_id="t",
        subject_uri="ledger://chains/other",
    )
    db.commit()
    assert registered_chains(db) == {}
    assert registered_chains(db, "ghost") == {} and registered_chains(db, "other") == {}


def test_cli_verify_lists_recorded_chains_even_when_their_head_rows_are_gone(url, capsys):
    engine = create_engine(url)
    with engine.begin() as conn:
        conn.execute(delete(LedgerHead).where(LedgerHead.chain_id == "globex"))
    engine.dispose()

    code, body = _run(capsys, "verify", "--database-url", url)
    assert body["other_chains"] == ["acme", "globex"]
    assert body["other_chains_mismatch"] == {
        "recorded_without_head": ["globex"],
        "head_without_record": [],
    }

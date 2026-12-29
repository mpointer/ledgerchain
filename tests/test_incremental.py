"""Incremental verification: resume from a watermark held outside the database.

A watermark is ``(seq, entry_hash)`` of the last entry a previous run
verified. The resumed run starts right after it and requires the row at
that seq to still carry that hash, so history rewritten behind the
watermark cannot slip past by re-chaining forward.
"""

from __future__ import annotations

import json

import pytest
from conftest import seed
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from ledgerchain import LedgerWriter, build_checkpoint, create_all, verify_chain
from ledgerchain.cli import main
from ledgerchain.models import DecisionLedgerEntry, LedgerCheckpoint, LedgerHead


def _resume(db, mark):
    return verify_chain(db, from_seq=mark.last_seq + 1, expect_prev_hash=mark.last_hash)


def _set(db, table, where, **values):
    db.execute(table.__table__.update().where(where).values(**values))
    db.commit()
    db.expire_all()


# --- library ---------------------------------------------------------------


def test_result_reports_the_range_it_checked(db):
    entries = seed(db, 3)
    result = verify_chain(db)
    assert result.valid is True
    assert (result.from_seq, result.last_seq) == (1, entries[-1].seq)
    assert result.last_hash == entries[-1].entry_hash
    body = result.to_dict()
    assert body["from_seq"] == 1 and body["last_seq"] == entries[-1].seq
    assert body["last_hash"] == entries[-1].entry_hash


def test_empty_ledger_has_no_watermark(db):
    result = verify_chain(db)
    assert result.valid is True
    assert result.last_seq == 0 and result.last_hash is None


def test_resume_checks_only_the_new_entries(db):
    seed(db, 3)
    mark = verify_chain(db)
    new = seed(db, 2)

    result = _resume(db, mark)
    assert result.valid is True
    assert result.checked_entries == 2
    assert result.from_seq == mark.last_seq + 1
    assert (result.last_seq, result.last_hash) == (new[-1].seq, new[-1].entry_hash)


def test_resume_with_nothing_new_is_valid_and_keeps_the_watermark(db):
    seed(db, 3)
    mark = verify_chain(db)

    for _ in range(2):  # twice back to back
        result = _resume(db, mark)
        assert result.valid is True and result.head_valid is True
        assert result.checked_entries == 0
        assert (result.last_seq, result.last_hash) == (mark.last_seq, mark.last_hash)


def test_resume_with_nothing_new_still_catches_a_forged_head(db):
    seed(db, 3)
    mark = verify_chain(db)
    _set(db, LedgerHead, LedgerHead.id.is_(True), last_hash="f" * 64)

    result = _resume(db, mark)
    assert result.valid is False and result.head_valid is False


def test_rewritten_history_behind_the_watermark_is_detected(db):
    """The row at the watermark and the head are both rewritten to agree. The
    database alone looks consistent; only the remembered hash gives it away."""
    seed(db, 3)
    mark = verify_chain(db)
    _set(db, DecisionLedgerEntry, DecisionLedgerEntry.seq == mark.last_seq, entry_hash="e" * 64)
    _set(db, LedgerHead, LedgerHead.id.is_(True), last_hash="e" * 64)

    assert verify_chain(db, from_seq=mark.last_seq + 1).valid is True  # blind without the pin

    result = _resume(db, mark)
    assert result.valid is False
    assert result.first_bad_seq == mark.last_seq
    assert "rewritten" in result.reason
    assert result.checked_entries == 0


def test_ledger_truncated_below_the_watermark_is_detected(db):
    entries = seed(db, 4)
    mark = verify_chain(db)
    keep = entries[1]
    db.execute(DecisionLedgerEntry.__table__.delete().where(DecisionLedgerEntry.seq > keep.seq))
    db.commit()
    _set(db, LedgerHead, LedgerHead.id.is_(True), last_seq=keep.seq, last_hash=keep.entry_hash)

    assert verify_chain(db).valid is True  # a full verify cannot know entries are gone
    result = _resume(db, mark)
    assert result.valid is False
    assert "anchor" in result.reason


def test_expect_prev_hash_needs_a_range_start(db):
    seed(db, 1)
    with pytest.raises(ValueError, match="from_seq"):
        verify_chain(db, expect_prev_hash="a" * 64)


def test_tamper_after_the_watermark_is_detected(db):
    seed(db, 2)
    mark = verify_chain(db)
    new = seed(db, 2)
    _set(db, DecisionLedgerEntry, DecisionLedgerEntry.seq == new[0].seq, payload={"i": "HACKED"})

    result = _resume(db, mark)
    assert result.valid is False and result.first_bad_seq == new[0].seq


# --- checkpoints in a resumed run -------------------------------------------


def test_checkpoint_built_after_the_watermark_is_checked_against_its_entries(db):
    """The checkpoint covers only entries behind the watermark; its ledger
    entry is new. The resumed run must still recompute its root."""
    entries = seed(db, 3)
    mark = verify_chain(db)
    build_checkpoint(db)
    assert _resume(db, mark).valid is True

    _set(db, DecisionLedgerEntry, DecisionLedgerEntry.seq == entries[0].seq, entry_hash="d" * 64)
    result = _resume(db, mark)
    assert result.valid is False
    assert result.checkpoints and result.checkpoints[0]["root_valid"] is False


def test_first_checkpoint_in_a_resumed_run_must_chain_from_its_predecessor(db):
    seed(db, 2)
    first = build_checkpoint(db).checkpoint
    mark = verify_chain(db)
    seed(db, 2)
    second = build_checkpoint(db).checkpoint
    assert second.prev_checkpoint_root == first.merkle_root
    assert _resume(db, mark).valid is True

    _set(db, LedgerCheckpoint, LedgerCheckpoint.id == first.id, merkle_root="b" * 64)
    result = _resume(db, mark)
    assert result.valid is False
    assert "chain" in result.reason


def test_first_checkpoint_in_a_resumed_run_fails_when_its_predecessor_is_gone(db):
    seed(db, 2)
    first = build_checkpoint(db).checkpoint
    mark = verify_chain(db)
    seed(db, 2)
    build_checkpoint(db)

    db.execute(LedgerCheckpoint.__table__.delete().where(LedgerCheckpoint.id == first.id))
    db.commit()
    db.expire_all()
    result = _resume(db, mark)
    assert result.valid is False
    assert "chain" in result.reason


def _mark_past_one_checkpoint(db):
    seed(db, 2)
    cp = build_checkpoint(db).checkpoint
    return cp, verify_chain(db)


def test_checkpoints_from_rechecks_a_checkpoint_behind_the_range(db):
    cp, mark = _mark_past_one_checkpoint(db)
    resume = dict(from_seq=mark.last_seq + 1, expect_prev_hash=mark.last_hash)
    assert verify_chain(db, **resume).checkpoints == []
    wide = verify_chain(db, **resume, checkpoints_from=1)
    assert wide.valid is True and [c["id"] for c in wide.checkpoints] == [cp.id]

    _set(db, LedgerCheckpoint, LedgerCheckpoint.id == cp.id, merkle_root="b" * 64)
    assert verify_chain(db, **resume).valid is True  # out of scope without it
    wide = verify_chain(db, **resume, checkpoints_from=1)
    assert wide.valid is False and wide.checkpoints[0]["root_valid"] is False


def test_checkpoints_from_needs_each_row_to_match_its_entry_behind_the_range(db):
    cp, mark = _mark_past_one_checkpoint(db)
    resume = dict(from_seq=mark.last_seq + 1, expect_prev_hash=mark.last_hash)

    # A row that still tiles and has a correct root, but is not the row the
    # chain recorded.
    db.execute(LedgerCheckpoint.__table__.delete().where(LedgerCheckpoint.id == cp.id))
    db.add(
        LedgerCheckpoint(
            id=cp.id + 100,
            from_seq=cp.from_seq,
            to_seq=cp.to_seq,
            merkle_root=cp.merkle_root,
            anchor_status="pending",
        )
    )
    db.commit()
    db.expire_all()

    wide = verify_chain(db, **resume, checkpoints_from=1)
    assert wide.valid is False
    assert "checkpoint" in wide.reason


def test_second_checkpoint_row_starting_at_seq_one_is_detected(db):
    """Two rows that both start at seq 1 are a fork, not a first checkpoint."""
    seed(db, 2)
    first = build_checkpoint(db).checkpoint
    fork = LedgerCheckpoint(
        from_seq=1, to_seq=first.to_seq, merkle_root=first.merkle_root, anchor_status="pending"
    )
    db.add(fork)
    db.commit()

    result = verify_chain(db)
    assert result.valid is False
    assert "chain" in result.reason


def test_forked_predecessor_outside_the_range_is_detected(db):
    seed(db, 2)
    first = build_checkpoint(db).checkpoint
    mark = verify_chain(db)
    seed(db, 2)
    build_checkpoint(db)
    db.add(
        LedgerCheckpoint(
            from_seq=1, to_seq=first.to_seq, merkle_root=first.merkle_root, anchor_status="pending"
        )
    )
    db.commit()

    result = _resume(db, mark)
    assert result.valid is False
    assert "more than one" in result.reason


# --- CLI --state-file --------------------------------------------------------


@pytest.fixture
def url(tmp_path):
    return f"sqlite:///{tmp_path / 'cli.db'}"


def _append(url, n=3, *, init=False):
    engine = create_engine(url)
    if init:
        create_all(engine, immutable=False)
    with sessionmaker(bind=engine)() as session:
        for i in range(n):
            LedgerWriter.append(
                session, event_type="e", payload={"i": i}, actor={}, tenant_id="acme"
            )
        session.commit()
    engine.dispose()


def _tamper(url, seq, **values):
    engine = create_engine(url)
    with engine.begin() as conn:
        conn.execute(
            DecisionLedgerEntry.__table__.update()
            .where(DecisionLedgerEntry.seq == seq)
            .values(**values)
        )
    engine.dispose()


def _verify(url, state, capsys, *extra):
    code = main(["verify", "--database-url", url, "--state-file", str(state), *extra])
    return code, json.loads(capsys.readouterr().out)


def test_state_file_first_run_is_full_and_saves_the_watermark(url, tmp_path, capsys):
    _append(url, init=True)
    state = tmp_path / "state" / "verify.json"  # parent directory does not exist yet

    code, body = _verify(url, state, capsys)
    assert code == 0 and body["checked_entries"] == 4
    assert body["state"] == {"resumed_from": None, "saved": True}
    saved = json.loads(state.read_text())
    assert saved == {"seq": 4, "entry_hash": body["last_hash"], "anchors_through": 0}


def test_state_file_resumes_and_advances(url, tmp_path, capsys):
    _append(url, init=True)
    state = tmp_path / "verify.json"
    _verify(url, state, capsys)

    code, body = _verify(url, state, capsys)  # nothing new
    assert code == 0 and body["checked_entries"] == 0
    assert body["state"] == {"resumed_from": 4, "saved": True}
    assert json.loads(state.read_text())["seq"] == 4

    _append(url, 2)
    code, body = _verify(url, state, capsys)
    assert code == 0 and body["checked_entries"] == 2
    assert (body["from_seq"], body["last_seq"]) == (5, 6)
    assert json.loads(state.read_text())["seq"] == 6


def test_state_file_does_not_advance_on_a_failed_run(url, tmp_path, capsys):
    _append(url, init=True)
    state = tmp_path / "verify.json"
    _verify(url, state, capsys)
    before = state.read_text()

    _append(url, 2)
    _tamper(url, 5, payload={"i": "HACKED"})
    code, body = _verify(url, state, capsys)
    assert code == 1 and body["first_bad_seq"] == 5
    assert body["state"] == {"resumed_from": 4, "saved": False}
    assert state.read_text() == before


def test_state_file_catches_history_rewritten_behind_it(url, tmp_path, capsys):
    _append(url, init=True)
    state = tmp_path / "verify.json"
    _verify(url, state, capsys)

    _tamper(url, 4, entry_hash="e" * 64)
    code, body = _verify(url, state, capsys)
    assert code == 1 and body["first_bad_seq"] == 4 and "rewritten" in body["reason"]


def test_state_file_excludes_an_explicit_range(url, tmp_path):
    _append(url, init=True)
    for flag in ("--from-seq", "--to-seq"):
        with pytest.raises(SystemExit, match="state-file"):
            main(["verify", "--database-url", url, "--state-file", str(tmp_path / "s"), flag, "2"])


@pytest.mark.parametrize(
    "content",
    [
        "",
        "not json",
        "[]",
        '{"seq": 4}',
        '{"seq": "4", "entry_hash": "ab"}',
        '{"seq": 0, "entry_hash": "ab"}',
        '{"seq": 4, "entry_hash": "ab", "anchors_through": -1}',
        '{"seq": 4, "entry_hash": "ab", "anchors_through": "3"}',
    ],
)
def test_unreadable_state_file_is_an_error_not_a_fresh_start(url, tmp_path, content):
    """Starting over on a bad file would quietly forget the watermark."""
    _append(url, init=True)
    state = tmp_path / "verify.json"
    state.write_text(content)
    with pytest.raises(SystemExit, match="state file"):
        main(["verify", "--database-url", url, "--state-file", str(state)])
    assert state.read_text() == content

"""The anchoring code against the real boto3 client and moto's S3.

FakeS3 checks the logic; this checks the wire shapes it assumes: the 412
error from IfNoneMatch, Object Lock on a versioned bucket, version listing
and its pagination, delete markers, and default_client itself.
"""

from __future__ import annotations

import json

import pytest
from conftest import seed

moto = pytest.importorskip("moto")
boto3 = pytest.importorskip("boto3")

from ledgerchain import (  # noqa: E402
    AnchorConfig,
    anchor_checkpoint,
    build_checkpoint,
    create_all,
    verify_anchors,
)
from ledgerchain.anchor import anchor_key, anchor_versions  # noqa: E402
from ledgerchain.cli import main  # noqa: E402

BUCKET = "ledger-anchors"
CONFIG = AnchorConfig(bucket=BUCKET)  # COMPLIANCE lock, client from default_client


@pytest.fixture
def s3(monkeypatch):
    for name, value in {
        "AWS_DEFAULT_REGION": "us-east-1",
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
    }.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    with moto.mock_aws():
        client = boto3.client("s3")
        client.create_bucket(Bucket=BUCKET, ObjectLockEnabledForBucket=True)
        yield client


def _anchored(db, n=1):
    checkpoints = []
    for _ in range(n):
        seed(db, 2)
        cp = build_checkpoint(db).checkpoint
        assert anchor_checkpoint(db, cp, config=CONFIG).ok
        checkpoints.append(cp)
    return checkpoints


def test_anchor_is_write_once_and_idempotent(db, s3):
    (cp,) = _anchored(db)
    assert verify_anchors([cp], config=CONFIG)[0]

    # A lost status commit: the retry hits a real 412 and accepts the match.
    cp.anchor_status = "failed"
    db.commit()
    assert anchor_checkpoint(db, cp, config=CONFIG).ok

    # A forged checkpoint gets the same 412 and is refused.
    cp.merkle_root = "f" * 64
    db.commit()
    result = anchor_checkpoint(db, cp, config=CONFIG)
    assert result.ok is False and "already holds a different anchor" in result.error
    versions = s3.list_object_versions(Bucket=BUCKET, Prefix=CONFIG.prefix)["Versions"]
    assert len(versions) == 1


def test_shadowing_version_is_caught_against_the_original(db, s3):
    first, second = _anchored(db, 2)
    key = anchor_key(CONFIG, second)
    original = json.loads(s3.get_object(Bucket=BUCKET, Key=key)["Body"].read())
    s3.put_object(Bucket=BUCKET, Key=key, Body=json.dumps(dict(original, merkle_root="f" * 64)))
    second.merkle_root = "f" * 64
    db.commit()

    ok, reports = verify_anchors([first, second], config=CONFIG)
    assert ok is False
    assert {
        "range": [second.from_seq, second.to_seq],
        "ok": False,
        "error": "anchor was overwritten or deleted after writing",
    } in reports
    row = next(r for r in reports if r.get("id") == second.id)
    assert row["matched"] is False


def test_delete_marker_hides_from_the_object_listing_but_not_from_verification(db, s3):
    (cp,) = _anchored(db)
    s3.delete_object(Bucket=BUCKET, Key=anchor_key(CONFIG, cp))
    cp.anchor_status = "pending"
    db.commit()

    assert "Contents" not in s3.list_objects_v2(Bucket=BUCKET, Prefix=CONFIG.prefix)
    ok, reports = verify_anchors([cp], config=CONFIG)
    assert ok is False
    assert any(r.get("error") == "anchor was overwritten or deleted after writing" for r in reports)


def test_version_listing_pages_past_one_thousand(s3):
    for i in range(1, 1006):
        s3.put_object(Bucket=BUCKET, Key=f"{CONFIG.prefix}{i:020d}-{i:020d}.json", Body=b"{}")
    s3.put_object(Bucket=BUCKET, Key=f"{CONFIG.prefix}notes.txt", Body=b"not an anchor")
    found = anchor_versions(CONFIG, s3)
    assert len(found) == 1005 and not any(v["rewritten"] for v in found.values())


def test_cli_check_anchors_end_to_end(tmp_path, s3, monkeypatch, capsys):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    url = f"sqlite:///{tmp_path / 'cli.db'}"
    engine = create_engine(url)
    create_all(engine)
    with sessionmaker(bind=engine)() as db:
        (cp,) = _anchored(db)
        key = anchor_key(CONFIG, cp)
    engine.dispose()
    monkeypatch.setenv("LEDGER_ANCHOR_BUCKET", BUCKET)

    assert main(["verify", "--database-url", url, "--check-anchors"]) == 0
    assert json.loads(capsys.readouterr().out)["anchors_valid"] is True

    s3.put_object(Bucket=BUCKET, Key=key, Body=b"{}")
    assert main(["verify", "--database-url", url, "--check-anchors"]) == 1
    assert json.loads(capsys.readouterr().out)["anchors_valid"] is False


def test_cli_check_anchors_on_a_resumed_run(tmp_path, s3, monkeypatch, capsys):
    """A checkpoint anchored after the watermark covers only entries behind
    it. The resumed run must still find and check its anchor, and a bad
    anchor must not move the watermark."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    url = f"sqlite:///{tmp_path / 'cli.db'}"
    state = tmp_path / "verify.json"
    engine = create_engine(url)
    create_all(engine)
    Session = sessionmaker(bind=engine)
    with Session() as db:
        seed(db, 2)
    monkeypatch.setenv("LEDGER_ANCHOR_BUCKET", BUCKET)
    args = ["verify", "--database-url", url, "--check-anchors", "--state-file", str(state)]

    assert main(args) == 0
    capsys.readouterr()
    mark = state.read_text()

    with Session() as db:
        cp = build_checkpoint(db).checkpoint
        assert anchor_checkpoint(db, cp, config=CONFIG).ok
        key = anchor_key(CONFIG, cp)
    engine.dispose()

    clean = tmp_path / "clean.json"  # a second watermark at the same point
    clean.write_text(mark)
    assert main([*args[:-1], str(clean)]) == 0
    body = json.loads(capsys.readouterr().out)
    assert body["anchors_valid"] is True and body["state"]["saved"] is True
    assert [r["range"] for r in body["anchors"]] == [[1, 3]]

    s3.put_object(Bucket=BUCKET, Key=key, Body=b"{}")  # overwrite the anchor
    assert main(args) == 1
    body = json.loads(capsys.readouterr().out)
    assert body["valid"] is True and body["anchors_valid"] is False
    assert [r["range"] for r in body["anchors"] if "id" in r] == [[1, 3]]
    assert body["state"]["saved"] is False and state.read_text() == mark


def test_resumed_runs_recheck_a_checkpoint_until_its_anchor_verifies(
    tmp_path, s3, monkeypatch, capsys
):
    """The watermark passes a checkpoint that is not anchored yet. Its anchor
    must still be checked on a later run, once there is one."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    url = f"sqlite:///{tmp_path / 'cli.db'}"
    state = tmp_path / "verify.json"
    engine = create_engine(url)
    create_all(engine)
    Session = sessionmaker(bind=engine)
    with Session() as db:
        seed(db, 2)
        cp = build_checkpoint(db).checkpoint  # pending: not anchored
        cp_range, key = [cp.from_seq, cp.to_seq], anchor_key(CONFIG, cp)
    monkeypatch.setenv("LEDGER_ANCHOR_BUCKET", BUCKET)
    args = ["verify", "--database-url", url, "--check-anchors", "--state-file", str(state)]

    def run():
        code = main(args)
        return code, json.loads(capsys.readouterr().out), json.loads(state.read_text())

    code, body, saved = run()
    assert code == 0 and body["anchors"][0]["unanchored"] is True
    assert saved["seq"] == 4 and saved["anchors_through"] == 0  # entries done, anchor owed

    code, body, saved = run()  # nothing new, still owed: walked again from its start
    assert code == 0 and body["from_seq"] == 1 and body["checked_entries"] == 4
    assert [r["range"] for r in body["anchors"]] == [cp_range]
    assert saved["anchors_through"] == 0

    # Without --check-anchors the debt is carried, not forgotten.
    assert main(args[:3] + args[4:]) == 0
    capsys.readouterr()
    assert json.loads(state.read_text())["anchors_through"] == 0

    forged = tmp_path / "forged.json"  # same point, but the anchor that turns up is wrong
    forged.write_text(state.read_text())
    s3.put_object(Bucket=BUCKET, Key=key, Body=b'{"merkle_root": "forged"}')
    assert main([*args[:-1], str(forged)]) == 1
    body = json.loads(capsys.readouterr().out)
    assert body["valid"] is True and body["anchors_valid"] is False
    assert json.loads(forged.read_text())["anchors_through"] == 0
    engine.dispose()


def test_anchor_progress_advances_once_the_anchor_verifies(tmp_path, s3, monkeypatch, capsys):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    url = f"sqlite:///{tmp_path / 'cli.db'}"
    state = tmp_path / "verify.json"
    engine = create_engine(url)
    create_all(engine)
    Session = sessionmaker(bind=engine)
    with Session() as db:
        seed(db, 2)
        build_checkpoint(db)
    monkeypatch.setenv("LEDGER_ANCHOR_BUCKET", BUCKET)
    args = ["verify", "--database-url", url, "--check-anchors", "--state-file", str(state)]

    assert main(args) == 0
    assert json.loads(state.read_text())["anchors_through"] == 0

    with Session() as db:
        from ledgerchain.models import LedgerCheckpoint

        cp = db.query(LedgerCheckpoint).one()
        assert anchor_checkpoint(db, cp, config=CONFIG).ok
        to_seq = cp.to_seq
    engine.dispose()

    assert main(args) == 0
    capsys.readouterr()
    assert json.loads(state.read_text())["anchors_through"] == to_seq

    # Settled. The walk restarts after the last verified anchor, which takes
    # in that checkpoint's own entry, so only it is read again.
    assert main(args) == 0
    body = json.loads(capsys.readouterr().out)
    assert body["from_seq"] == to_seq + 1
    assert [r["range"] for r in body["anchors"]] == [[1, to_seq]]


def test_from_seq_check_anchors_covers_a_checkpoint_behind_the_range(
    tmp_path, s3, monkeypatch, capsys
):
    """The checkpoint's entry is in the range; the entries it covers are not."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    url = f"sqlite:///{tmp_path / 'cli.db'}"
    engine = create_engine(url)
    create_all(engine)
    with sessionmaker(bind=engine)() as db:
        (cp,) = _anchored(db)
        cp_range, entry_seq = [cp.from_seq, cp.to_seq], cp.to_seq + 1
    engine.dispose()
    monkeypatch.setenv("LEDGER_ANCHOR_BUCKET", BUCKET)

    args = ["verify", "--database-url", url, "--check-anchors", "--from-seq", str(entry_seq)]
    assert main(args) == 0
    body = json.loads(capsys.readouterr().out)
    assert body["anchors_valid"] is True
    assert [r["range"] for r in body["anchors"]] == [cp_range]


def test_owed_anchor_is_not_settled_for_a_row_that_no_longer_matches_the_entries(
    tmp_path, s3, monkeypatch, capsys
):
    """Behind the watermark, the row is rewritten and an anchor is written
    to match it. Row and anchor agree; the entries do not."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from ledgerchain.models import LedgerCheckpoint

    url = f"sqlite:///{tmp_path / 'cli.db'}"
    state = tmp_path / "verify.json"
    engine = create_engine(url)
    create_all(engine, immutable=False)
    Session = sessionmaker(bind=engine)
    with Session() as db:
        seed(db, 2)
        build_checkpoint(db)  # pending
    monkeypatch.setenv("LEDGER_ANCHOR_BUCKET", BUCKET)
    args = ["verify", "--database-url", url, "--check-anchors", "--state-file", str(state)]
    assert main(args) == 0
    capsys.readouterr()
    before = state.read_text()

    with Session() as db:
        cp = db.query(LedgerCheckpoint).one()
        cp.merkle_root = "f" * 64
        db.commit()
        assert anchor_checkpoint(db, cp, config=CONFIG).ok
    engine.dispose()

    assert main(args) == 1
    body = json.loads(capsys.readouterr().out)
    assert body["valid"] is False and body["anchors_valid"] is True
    assert state.read_text() == before


def test_anchor_whose_owed_checkpoint_row_was_deleted_fails(tmp_path, s3, monkeypatch, capsys):
    """Behind the watermark, an anchored checkpoint's row is deleted and its
    entry relabelled, so the database shows nothing owed. The bucket still
    holds the anchor, and the saved bound still reaches it."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from ledgerchain.models import DecisionLedgerEntry, LedgerCheckpoint

    url = f"sqlite:///{tmp_path / 'cli.db'}"
    state = tmp_path / "verify.json"
    engine = create_engine(url)
    create_all(engine, immutable=False)
    Session = sessionmaker(bind=engine)
    with Session() as db:
        seed(db, 2)
        build_checkpoint(db)  # pending
    monkeypatch.setenv("LEDGER_ANCHOR_BUCKET", BUCKET)
    args = ["verify", "--database-url", url, "--check-anchors", "--state-file", str(state)]
    assert main(args) == 0
    capsys.readouterr()
    before = state.read_text()

    with Session() as db:
        cp = db.query(LedgerCheckpoint).one()
        assert anchor_checkpoint(db, cp, config=CONFIG).ok
        db.execute(LedgerCheckpoint.__table__.delete())
        db.execute(
            DecisionLedgerEntry.__table__.update()
            .where(DecisionLedgerEntry.event_type == "checkpoint")
            .values(event_type="note")
        )
        db.commit()
    engine.dispose()

    assert main(args) == 1
    body = json.loads(capsys.readouterr().out)
    assert body["anchors_valid"] is False
    assert body["anchors"][0]["error"] == "anchor has no checkpoint row with this range"
    assert state.read_text() == before


def test_deleted_unanchored_checkpoint_row_behind_the_watermark_fails(
    tmp_path, s3, monkeypatch, capsys
):
    """Nothing in the database or the bucket says a checkpoint is owed an
    anchor any more. Its ledger entry still does."""
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from ledgerchain.models import LedgerCheckpoint

    url = f"sqlite:///{tmp_path / 'cli.db'}"
    state = tmp_path / "verify.json"
    engine = create_engine(url)
    create_all(engine, immutable=False)
    with sessionmaker(bind=engine)() as db:
        seed(db, 2)
        build_checkpoint(db)  # pending, never anchored
    monkeypatch.setenv("LEDGER_ANCHOR_BUCKET", BUCKET)
    args = ["verify", "--database-url", url, "--check-anchors", "--state-file", str(state)]
    assert main(args) == 0
    capsys.readouterr()
    before = state.read_text()

    with engine.begin() as conn:
        conn.execute(LedgerCheckpoint.__table__.delete())
    engine.dispose()

    assert main(args) == 1
    body = json.loads(capsys.readouterr().out)
    assert body["valid"] is False and "no checkpoint row" in body["reason"]
    assert state.read_text() == before

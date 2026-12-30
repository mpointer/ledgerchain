"""``ledgerchain`` command line.

Built for auditors and operators, not for the application: every
subcommand opens its own engine from ``--database-url`` (or
``LEDGER_DATABASE_URL``, then ``DATABASE_URL``), does one thing, prints
JSON, and exits non-zero on a failed verification so it composes in
scripts and CI.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from sqlalchemy import create_engine, inspect, select
from sqlalchemy.orm import Session, sessionmaker

from .anchor import (
    AnchorConfig,
    anchor_checkpoint,
    anchored_chains,
    default_client,
    retry_failed_anchors,
    verify_anchors,
)
from .checkpoint import build_checkpoint
from .immutability import create_all, upgrade_schema
from .models import LedgerCheckpoint, LedgerHead
from .verify import VerifyResult, registered_chains, verify_chain, verify_ledger


def resolve_database_url(explicit: str | None) -> str:
    url = explicit or os.environ.get("LEDGER_DATABASE_URL") or os.environ.get("DATABASE_URL")
    if not url:
        raise SystemExit(
            "no database URL: pass --database-url or set LEDGER_DATABASE_URL / DATABASE_URL"
        )
    return url


def _session(url: str) -> tuple[Any, Session]:
    engine = create_engine(url)
    inspector = inspect(engine)
    if inspector.has_table("decision_ledger") and "chain_id" not in {
        c["name"] for c in inspector.get_columns("decision_ledger")
    }:
        engine.dispose()
        raise SystemExit(
            "this database has the schema of an earlier ledgerchain: "
            "stop writers, back it up, then run `ledgerchain upgrade-db`"
        )
    return engine, sessionmaker(bind=engine)()


def _emit(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, indent=2, default=str))


def cmd_init_db(args: argparse.Namespace) -> int:
    engine = create_engine(resolve_database_url(args.database_url))
    try:
        create_all(engine, immutable=not args.no_triggers)
    finally:
        engine.dispose()
    _emit({"ok": True, "triggers": not args.no_triggers})
    return 0


@dataclass(frozen=True)
class Watermark:
    """What ``verify --state-file`` remembers between runs.

    ``seq`` and ``entry_hash`` are the last entry that verified.
    ``anchors_through`` is the ``to_seq`` up to which every checkpoint's
    anchor has been read back and matched; a checkpoint past it is checked
    again on every ``--check-anchors`` run until its anchor verifies.
    """

    seq: int
    entry_hash: str
    anchors_through: int = 0
    chain_id: str = ""


def read_watermark(path: Path) -> Watermark | None:
    """The watermark a previous ``verify --state-file`` saved.

    ``None`` when the file does not exist yet. A file that exists but cannot
    be read as a watermark is an error: starting over would quietly forget
    what the last run pinned.
    """
    try:
        text = path.read_text()
    except FileNotFoundError:
        return None
    try:
        state = json.loads(text)
        seq, entry_hash = state["seq"], state["entry_hash"]
        anchors_through = state.get("anchors_through", 0)
        if type(seq) is not int or seq < 1 or not isinstance(entry_hash, str):
            raise ValueError("seq must be a positive integer and entry_hash a string")
        if type(anchors_through) is not int or anchors_through < 0:
            raise ValueError("anchors_through must be a non-negative integer")
        chain_id = state.get("chain_id", "")
        if not isinstance(chain_id, str):
            raise ValueError("chain_id must be a string")
    except (ValueError, KeyError, TypeError) as exc:
        raise SystemExit(
            f"state file {path} is not a verify watermark ({type(exc).__name__}: {exc}). "
            "Fix it, or delete it to run a full verify and start again."
        ) from exc
    return Watermark(seq, entry_hash, anchors_through, chain_id)


def write_watermark(path: Path, watermark: Watermark) -> None:
    """Replace the file in one step, so a crash leaves the old watermark."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    state = asdict(watermark)
    if not watermark.chain_id:
        del state["chain_id"]  # the shared chain's file keeps its 0.4 shape
    tmp.write_text(json.dumps(state) + "\n")
    os.replace(tmp, path)


def _anchors_settled(
    rows: Sequence[LedgerCheckpoint], reports: Sequence[dict[str, Any]], through: int
) -> int:
    """How far anchors are verified after a passing check: up to the first
    checkpoint that has no anchor yet, or the first gap between rows."""
    by_id = {r["id"]: r for r in reports if "id" in r}
    for cp in sorted(rows, key=lambda cp: cp.from_seq):
        if cp.to_seq <= through:
            continue
        if cp.from_seq != through + 1 or by_id[cp.id].get("unanchored"):
            break
        through = cp.to_seq
    return through


def _check_anchors(
    session: Session,
    result: VerifyResult,
    *,
    from_seq: int,
    to_seq: int | None,
) -> tuple[bool, list[dict[str, Any]], list[LedgerCheckpoint]]:
    rows = [session.get(LedgerCheckpoint, s["id"]) for s in result.checkpoints]
    checked = [cp for cp in rows if cp is not None]
    ok, reports = verify_anchors(
        checked,
        from_seq=from_seq,
        to_seq=to_seq,
        config=AnchorConfig.from_env(),
        chain_id=result.chain_id,
    )
    return ok, reports, checked


def _verify_all_chains(args: argparse.Namespace) -> int:
    if args.from_seq is not None or args.to_seq is not None or args.state_file is not None:
        raise SystemExit(
            "--all-chains verifies every chain in full: drop --from-seq, --to-seq and --state-file"
        )
    if args.chain_id:
        raise SystemExit("--all-chains and --chain-id cannot be combined")
    engine, session = _session(resolve_database_url(args.database_url))
    try:
        ledger = verify_ledger(session)
        body = ledger.to_dict()
        anchors_ok = True
        if args.check_anchors:
            for name, result in ledger.chains.items():
                ok, reports, _ = _check_anchors(session, result, from_seq=1, to_seq=None)
                body["chains"][name]["anchors"] = reports
                body["chains"][name]["anchors_valid"] = ok
                anchors_ok = anchors_ok and ok
            # The database lists the chains above. The bucket may know of
            # one whose every row, and its record, are gone.
            config = AnchorConfig.from_env()
            try:
                if config.bucket is None:
                    raise RuntimeError("LEDGER_ANCHOR_BUCKET not configured")
                anchored = anchored_chains(config, default_client(config))
                unknown = sorted(anchored - set(ledger.chains))
                body["anchored_chains_not_in_ledger"] = unknown
            except Exception as exc:  # noqa: BLE001 - report, never raise
                unknown = []
                anchors_ok = False
                body["anchored_chains_error"] = f"{type(exc).__name__}: {exc}"
            anchors_ok = anchors_ok and not unknown
            body["anchors_valid"] = anchors_ok
    finally:
        session.close()
        engine.dispose()
    _emit(body)
    return 0 if ledger.valid and anchors_ok else 1


def cmd_upgrade_db(args: argparse.Namespace) -> int:
    engine = create_engine(resolve_database_url(args.database_url))
    try:
        steps = upgrade_schema(engine)
    except RuntimeError as exc:
        _emit({"ok": False, "error": str(exc)})
        return 1
    finally:
        engine.dispose()
    _emit({"ok": True, "steps": steps})
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    if args.all_chains:
        return _verify_all_chains(args)
    chain_id: str = args.chain_id
    state_file: Path | None = args.state_file
    if state_file is not None and (args.from_seq is not None or args.to_seq is not None):
        raise SystemExit("--state-file chooses the range itself: drop --from-seq and --to-seq")
    watermark = read_watermark(state_file) if state_file is not None else None
    if watermark is not None and watermark.chain_id != chain_id:
        raise SystemExit(
            f"state file {state_file} belongs to chain {watermark.chain_id!r}, "
            f"not {chain_id!r}: use one state file per chain"
        )
    from_seq: int | None = args.from_seq
    anchors_through = watermark.anchors_through if watermark is not None else 0

    engine, session = _session(resolve_database_url(args.database_url))
    try:
        if watermark is not None:
            from_seq = watermark.seq + 1
            if args.check_anchors:
                # Everything past the last verified anchor has no outside
                # witness yet, so it is walked again, however far behind the
                # watermark that is. The scope comes from the state file, not
                # from rows that could be deleted: every checkpoint entry in
                # it must have a row, and a row is compared with an anchor
                # only after it is checked against rehashed entries.
                from_seq = min(from_seq, anchors_through + 1)
        result = verify_chain(
            session,
            from_seq=from_seq,
            to_seq=args.to_seq,
            pin=(watermark.seq, watermark.entry_hash) if watermark is not None else None,
            chain_id=chain_id,
        )
        body = result.to_dict()
        if chain_id == "":
            # Say what was not checked: a run on the shared chain reads
            # nothing of the chains it recorded.
            # The records in the shared chain are the list to trust; head rows
            # are not hash-chained. Show both, and where they disagree.
            recorded = set(registered_chains(session))
            heads = set(
                session.scalars(select(LedgerHead.chain_id).where(LedgerHead.chain_id != ""))
            )
            body["other_chains"] = sorted(recorded | heads)
            if recorded != heads:
                body["other_chains_mismatch"] = {
                    "recorded_without_head": sorted(recorded - heads),
                    "head_without_record": sorted(heads - recorded),
                }
        anchors_ok = True
        if args.check_anchors:
            # The listed checkpoints can start before the range: one whose
            # entry is in range is checked even if its entries are not.
            anchors_from = min([result.from_seq, *(s["from_seq"] for s in result.checkpoints)])
            if state_file is not None:
                # The bucket is listed from the saved bound whatever rows the
                # database still has: an anchor whose row is gone must fail.
                anchors_from = min(anchors_from, anchors_through + 1)
            anchors_ok, anchor_reports, checked = _check_anchors(
                session, result, from_seq=anchors_from, to_seq=args.to_seq
            )
            body["anchors"] = anchor_reports
            body["anchors_valid"] = anchors_ok
            if anchors_ok:
                anchors_through = _anchors_settled(checked, anchor_reports, anchors_through)
    finally:
        session.close()
        engine.dispose()
    ok = result.valid and anchors_ok
    if state_file is not None:
        # Only a run that passed everything it was asked to check moves the
        # watermark. An empty ledger has nothing to pin yet.
        saved = ok and result.last_hash is not None
        if saved and result.last_hash is not None:
            write_watermark(
                state_file,
                Watermark(result.last_seq, result.last_hash, anchors_through, chain_id),
            )
        body["state"] = {"resumed_from": watermark.seq if watermark else None, "saved": saved}
    _emit(body)
    return 0 if ok else 1


def cmd_checkpoint(args: argparse.Namespace) -> int:
    if args.all_chains and args.chain_id:
        raise SystemExit("--all-chains and --chain-id cannot be combined")
    engine, session = _session(resolve_database_url(args.database_url))
    reports: list[dict[str, Any]] = []
    try:
        chains = ["", *registered_chains(session)] if args.all_chains else [args.chain_id]
        if args.chain_id and not registered_chains(session, args.chain_id):
            # A mistyped name must not look like "nothing new to checkpoint".
            _emit({"ok": False, "error": f"chain {args.chain_id!r} does not exist"})
            return 1
        for chain_id in chains:
            result = build_checkpoint(session, tenant_id=args.tenant_id, chain_id=chain_id)
            report: dict[str, Any] = {
                "checkpoint": result.checkpoint.to_dict() if result.checkpoint else None,
                "skipped_reason": result.skipped_reason,
            }
            if args.anchor and result.checkpoint is not None:
                anchored = anchor_checkpoint(
                    session, result.checkpoint, config=AnchorConfig.from_env()
                )
                report["anchor"] = anchored.__dict__
            reports.append(report)
    finally:
        session.close()
        engine.dispose()
    if args.all_chains:
        _emit({"chains": dict(zip(chains, reports, strict=True))})
    else:
        _emit(reports[0])
    # Asking for --anchor and not getting one (failed or unconfigured) is a failure.
    return 0 if all("anchor" not in r or r["anchor"]["ok"] for r in reports) else 1


def cmd_anchor(args: argparse.Namespace) -> int:
    engine, session = _session(resolve_database_url(args.database_url))
    try:
        results = retry_failed_anchors(session, limit=args.limit, config=AnchorConfig.from_env())
    finally:
        session.close()
        engine.dispose()
    _emit({"attempted": len(results), "results": [r.__dict__ for r in results]})
    return 0 if all(r.ok or r.skipped for r in results) else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ledgerchain", description="Tamper-evident decision ledger tools."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def add_db(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "--database-url",
            default=None,
            help="SQLAlchemy URL. Overrides LEDGER_DATABASE_URL and DATABASE_URL.",
        )

    def add_chain(p: argparse.ArgumentParser) -> None:
        p.add_argument(
            "--chain-id",
            default="",
            help="The chain to work on. Default: the shared chain.",
        )

    p = sub.add_parser(
        "upgrade-db",
        help="Bring an older schema up to this version's. Stop writers and back up first.",
    )
    add_db(p)
    p.set_defaults(func=cmd_upgrade_db)

    p = sub.add_parser("init-db", help="Create the ledger tables and immutability triggers.")
    add_db(p)
    p.add_argument("--no-triggers", action="store_true", help="Create tables only.")
    p.set_defaults(func=cmd_init_db)

    p = sub.add_parser("verify", help="Recompute the chain and report the first bad seq.")
    add_db(p)
    add_chain(p)
    p.add_argument(
        "--all-chains",
        action="store_true",
        help=(
            "Verify the shared chain and every chain it recorded, in full, and that no "
            "chain is missing or unrecorded."
        ),
    )
    p.add_argument("--from-seq", type=int, default=None)
    p.add_argument("--to-seq", type=int, default=None)
    p.add_argument(
        "--state-file",
        type=Path,
        default=None,
        help=(
            "Verify only what is new since the last run. Keeps the last verified seq "
            "and its hash in this file; keep it where the database's writers cannot reach."
        ),
    )
    p.add_argument(
        "--check-anchors",
        action="store_true",
        help="Also read each anchored checkpoint back from object storage and compare.",
    )
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("checkpoint", help="Build a Merkle checkpoint over new entries.")
    add_db(p)
    add_chain(p)
    p.add_argument(
        "--all-chains",
        action="store_true",
        help="Checkpoint the shared chain and every chain it recorded.",
    )
    p.add_argument("--tenant-id", default="default")
    p.add_argument("--anchor", action="store_true", help="Anchor it immediately.")
    p.set_defaults(func=cmd_checkpoint)

    p = sub.add_parser("anchor", help="Retry pending and failed anchors.")
    add_db(p)
    p.add_argument("--limit", type=int, default=20)
    p.set_defaults(func=cmd_anchor)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    code: int = args.func(args)
    return code


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())

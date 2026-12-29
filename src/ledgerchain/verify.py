"""Recompute-and-compare verification.

One implementation shared by the CLI, by any HTTP endpoint a host app
exposes, and by the tamper tests, so "the API says valid" and "the CLI says
valid" can never drift apart.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from .checkpoint import merkle_root
from .models import DecisionLedgerEntry, LedgerCheckpoint, LedgerHead
from .writer import (
    CHECKPOINT_EVENT_TYPE,
    GENESIS_PREV_HASH,
    REDACTION_EVENT_TYPE,
    compute_entry_hash,
    payload_digest,
)


@dataclass
class VerifyResult:
    """Outcome of :func:`verify_chain`.

    ``valid`` is the single answer. When it is ``False``, exactly one of
    these explains why: ``first_bad_seq`` and ``reason`` point at a chain
    break, ``head_valid=False`` means the entries check out but the head
    row disagrees, and a checkpoint with ``root_valid=False`` means a
    checkpoint row no longer matches the entries it covers.

    ``redacted`` lists the seqs whose payload was erased through
    :meth:`ledgerchain.LedgerWriter.redact`. That is not a failure.

    ``from_seq`` is where the walk started. ``last_seq`` and ``last_hash``
    are the last entry that checked out: on a valid run, the watermark to
    hand back as ``from_seq=last_seq + 1, expect_prev_hash=last_hash`` next
    time. An empty ledger has ``last_seq=0`` and no ``last_hash``. Entries
    before ``from_seq`` were not read.
    """

    valid: bool
    checked_entries: int
    first_bad_seq: int | None = None
    reason: str | None = None
    head_valid: bool = True
    checkpoints: list[dict[str, Any]] = field(default_factory=list)
    redacted: list[int] = field(default_factory=list)
    from_seq: int = 1
    last_seq: int = 0
    last_hash: str | None = None

    @property
    def checkpoints_valid(self) -> bool:
        return all(cp.get("root_valid") is not False for cp in self.checkpoints)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "checked_entries": self.checked_entries,
            "first_bad_seq": self.first_bad_seq,
            "reason": self.reason,
            "head_valid": self.head_valid,
            "checkpoints_valid": self.checkpoints_valid,
            "checkpoints": self.checkpoints,
            "redacted": self.redacted,
            "from_seq": self.from_seq,
            "last_seq": self.last_seq,
            "last_hash": self.last_hash,
        }


def verify_chain(
    session: Session,
    *,
    from_seq: int | None = None,
    to_seq: int | None = None,
    check_checkpoints: bool = True,
    expect_prev_hash: str | None = None,
    checkpoints_from: int | None = None,
) -> VerifyResult:
    """Recompute every hash in ``[from_seq, to_seq]`` and compare to storage.

    Walks entries in ``seq`` order recomputing ``payload_sha256`` and
    ``entry_hash`` from the stored row content, checking each against the
    previous entry's hash and against a strictly contiguous ``seq``. Stops
    at the first mismatch; that is the tamper site. When the walk reaches
    the current head, also checks the final hash against ``ledger_head`` to
    catch a forged head row even when every entry still checks out.

    With ``check_checkpoints=True`` every checkpoint overlapping the range
    is listed and its Merkle root is recomputed from the stored entry
    hashes it covers, and must start right after the previous checkpoint and
    carry its root. A checkpoint row whose root, range, or link no longer
    matches reports ``root_valid=False`` and makes the whole result invalid.
    Every ``checkpoint`` entry walked must also have a row that agrees with
    it, so deleting or editing checkpoint rows is caught.

    A range that starts after seq 1 trusts the row at ``from_seq - 1`` as it
    is stored now. Pass ``expect_prev_hash``, the ``last_hash`` of an earlier
    valid result kept outside the database, to pin that row: if its hash
    has changed, or the row is gone, the result is invalid. That makes
    verifying only what is new safe against history that was rewritten and
    re-chained behind the starting point. It does not re-read entries before
    ``from_seq``, so an edit there that leaves ``entry_hash`` alone needs a
    full verify to find.

    ``checkpoints_from`` widens the checkpoint check, and only that, to every
    checkpoint ending at or after that seq, even behind ``from_seq``: its
    root is recomputed, it must chain, and its row must agree with its
    ledger entry. Use it before trusting such a row for anything else, such
    as comparing it with an anchor that arrived late.
    """
    start_seq = 1 if from_seq is None or from_seq <= 1 else from_seq
    if expect_prev_hash is not None and start_seq == 1:
        raise ValueError("expect_prev_hash needs from_seq > 1: it pins the entry at from_seq - 1")
    expected_prev = GENESIS_PREV_HASH
    # Versions never go backwards: rewriting a v2 row as v1 would drop actor
    # and subject_uri from the hash.
    min_version = 1

    if start_seq > 1:
        anchor = session.get(DecisionLedgerEntry, start_seq - 1)
        if anchor is None:
            return VerifyResult(
                valid=False,
                checked_entries=0,
                first_bad_seq=start_seq,
                reason=f"no entry at seq={start_seq - 1} to anchor the range start",
                from_seq=start_seq,
            )
        if expect_prev_hash is not None and anchor.entry_hash != expect_prev_hash:
            return VerifyResult(
                valid=False,
                checked_entries=0,
                first_bad_seq=anchor.seq,
                reason=(
                    f"entry at seq={anchor.seq} does not have the hash recorded by the "
                    "earlier verify: history was rewritten"
                ),
                from_seq=start_seq,
            )
        expected_prev = anchor.entry_hash
        min_version = anchor.hash_version

    query = select(DecisionLedgerEntry).where(DecisionLedgerEntry.seq >= start_seq)
    if to_seq is not None:
        query = query.where(DecisionLedgerEntry.seq <= to_seq)
    query = query.order_by(DecisionLedgerEntry.seq.asc())
    # Streamed in batches: memory stays flat however long the ledger is.
    entries = session.execute(query.execution_options(yield_per=1000)).scalars()

    expected_seq = start_seq
    checked = 0
    last_entry: DecisionLedgerEntry | None = None
    checkpoint_entries: list[DecisionLedgerEntry] = []
    redacted: dict[int, str] = {}  # redacted seq -> its tenant
    # (redacted seq, tenant) -> latest redaction entry naming it from that tenant
    explained: dict[tuple[int, str], int] = {}

    def result(*, valid: bool, **fields: Any) -> VerifyResult:
        # expected_seq / expected_prev trail the last entry that checked out.
        return VerifyResult(
            valid=valid,
            checked_entries=checked,
            from_seq=start_seq,
            last_seq=expected_seq - 1,
            last_hash=expected_prev if expected_seq > 1 else None,
            **fields,
        )

    try:
        for entry in entries:
            checked += 1
            if entry.seq != expected_seq:
                return result(
                    valid=False,
                    first_bad_seq=entry.seq,
                    reason=(
                        f"seq gap: expected {expected_seq}, found {entry.seq} "
                        "(row deleted or reordered)"
                    ),
                )
            if entry.hash_version not in (1, 2) or entry.hash_version < min_version:
                return result(
                    valid=False,
                    first_bad_seq=entry.seq,
                    reason=(
                        f"hash_version {entry.hash_version} is unknown or older than {min_version}"
                    ),
                )
            min_version = entry.hash_version
            # A redacted payload cannot be rehashed; entry_hash still covers
            # payload_sha256, and the redaction record is checked below.
            salt = entry.payload_salt if entry.hash_version >= 2 else None
            if entry.payload is None:
                redacted[entry.seq] = entry.tenant_id
            elif payload_digest(entry.payload, salt) != entry.payload_sha256:
                return result(
                    valid=False,
                    first_bad_seq=entry.seq,
                    reason="payload_sha256 mismatch: payload was modified",
                )
            if entry.prev_hash != expected_prev:
                return result(
                    valid=False,
                    first_bad_seq=entry.seq,
                    reason="prev_hash does not chain from the prior entry",
                )
            recomputed = compute_entry_hash(
                prev_hash=entry.prev_hash,
                payload_sha256=entry.payload_sha256,
                seq=entry.seq,
                event_type=entry.event_type,
                ts=entry.ts,
                tenant_id=entry.tenant_id,
                actor=entry.actor,
                subject_uri=entry.subject_uri,
                hash_version=entry.hash_version,
            )
            if recomputed != entry.entry_hash:
                return result(
                    valid=False,
                    first_bad_seq=entry.seq,
                    reason="entry_hash does not match recomputed hash: row was tampered",
                )
            expected_prev = entry.entry_hash
            expected_seq += 1
            last_entry = entry
            if entry.event_type == CHECKPOINT_EVENT_TYPE:
                checkpoint_entries.append(entry)
            elif entry.event_type == REDACTION_EVENT_TYPE:
                _note_redaction(explained, entry)
    finally:
        entries.close()

    unexplained = _unexplained_redactions(session, redacted, explained, last_entry)
    if unexplained is not None:
        return result(
            valid=False,
            first_bad_seq=unexplained,
            reason="payload removed without a redaction entry",
            redacted=list(redacted),
        )

    head_valid = True
    head = session.execute(select(LedgerHead)).scalar_one_or_none()
    reached_current_head = head is not None and (to_seq is None or to_seq >= head.last_seq)
    if reached_current_head and head is not None:
        if expected_seq > 1:
            # The last entry walked, or, when nothing new was found, the
            # entry the range starts from.
            head_valid = head.last_hash == expected_prev and head.last_seq == expected_seq - 1
        else:
            # No entries at all but a head row exists: it points somewhere
            # this walk never reached.
            head_valid = head.last_seq == 0

    reason = (
        None
        if head_valid
        else "ledger_head does not match the last verified entry: forged or corrupt head"
    )

    checkpoints: list[dict[str, Any]] = []
    checkpoints_start = start_seq
    if check_checkpoints:
        # A checkpoint whose entry was walked is in scope even when every
        # entry it covers lies before the range.
        covered = [
            e.payload["from_seq"]
            for e in checkpoint_entries
            if e.payload is not None and isinstance(e.payload.get("from_seq"), int)
        ]
        if checkpoints_from is not None:
            covered.append(max(checkpoints_from, 1))
        checkpoints_start = min([start_seq, *covered])
        checkpoints = _checkpoint_summaries(session, start_seq=checkpoints_start, to_seq=to_seq)

    checkpoints_valid = all(cp["root_valid"] is not False for cp in checkpoints)
    if head_valid and not checkpoints_valid and reason is None:
        bad = next(cp for cp in checkpoints if cp["root_valid"] is False)
        reason = f"checkpoint {bad['id']}: {bad['root_reason']}"

    if check_checkpoints and head_valid and checkpoints_valid:
        earlier: Sequence[DecisionLedgerEntry] = []
        if checkpoints_from is not None and checkpoints_start < start_seq:
            # Checkpoint entries behind the range were not walked. Their
            # hashes are trusted as everything behind the range is; their
            # rows must still agree with them.
            earlier = session.scalars(
                select(DecisionLedgerEntry)
                .where(
                    DecisionLedgerEntry.event_type == CHECKPOINT_EVENT_TYPE,
                    DecisionLedgerEntry.seq > checkpoints_start,
                    DecisionLedgerEntry.seq < start_seq,
                )
                .order_by(DecisionLedgerEntry.seq.asc())
            ).all()
        mismatch = _checkpoint_entry_mismatch(session, [*earlier, *checkpoint_entries])
        if mismatch is not None:
            return result(
                valid=False,
                first_bad_seq=mismatch[0],
                reason=mismatch[1],
                checkpoints=checkpoints,
                redacted=list(redacted),
            )

    return result(
        valid=head_valid and checkpoints_valid,
        head_valid=head_valid,
        reason=reason,
        checkpoints=checkpoints,
        redacted=list(redacted),
    )


def _checkpoint_summaries(
    session: Session, *, start_seq: int, to_seq: int | None
) -> list[dict[str, Any]]:
    query = select(LedgerCheckpoint).where(LedgerCheckpoint.to_seq >= start_seq)
    if to_seq is not None:
        query = query.where(LedgerCheckpoint.from_seq <= to_seq)
    query = query.order_by(LedgerCheckpoint.from_seq.asc())

    summaries: list[dict[str, Any]] = []
    prev: LedgerCheckpoint | None = None
    for cp in session.execute(query).scalars().all():
        hashes = (
            session.execute(
                select(DecisionLedgerEntry.entry_hash)
                .where(
                    DecisionLedgerEntry.seq >= cp.from_seq,
                    DecisionLedgerEntry.seq <= cp.to_seq,
                )
                .order_by(DecisionLedgerEntry.seq.asc())
            )
            .scalars()
            .all()
        )
        expected_count = cp.to_seq - cp.from_seq + 1
        if len(hashes) != expected_count:
            root_valid: bool | None = False
            root_reason: str | None = (
                f"checkpoint covers {expected_count} entries but {len(hashes)} exist"
            )
        elif merkle_root(hashes) != cp.merkle_root:
            root_valid = False
            root_reason = "stored merkle_root does not match recomputed root"
        else:
            root_valid = True
            root_reason = None
        # Checkpoints tile the ledger: each starts right after the previous
        # one and carries its root. In a partial range the first one listed
        # has its predecessor outside the range, so that row is looked up.
        forked = False
        if root_valid and prev is None and cp.from_seq > 1:
            before = (
                session.execute(
                    select(LedgerCheckpoint).where(LedgerCheckpoint.to_seq == cp.from_seq - 1)
                )
                .scalars()
                .all()
            )
            forked = len(before) > 1
            prev = before[0] if len(before) == 1 else None
        if not root_valid:
            pass
        elif forked:
            root_valid = False
            root_reason = f"more than one checkpoint ends at seq={cp.from_seq - 1}"
        elif prev is None and cp.from_seq == 1:
            # Only the first row listed can be the first checkpoint: a second
            # row starting at seq 1 falls through to the chaining check.
            if cp.prev_checkpoint_root is not None:
                root_valid = False
                root_reason = "first checkpoint must have no prev_checkpoint_root"
        else:
            if prev is None:
                root_valid = False
                root_reason = f"does not chain from a checkpoint ending at seq={cp.from_seq - 1}"
            elif cp.from_seq != prev.to_seq + 1 or cp.prev_checkpoint_root != prev.merkle_root:
                root_valid = False
                root_reason = f"does not chain from checkpoint {prev.id}"
        prev = cp
        summary = cp.to_dict()
        summary["root_valid"] = root_valid
        summary["root_reason"] = root_reason
        summaries.append(summary)
    return summaries


_CHECKPOINT_FIELDS = ("from_seq", "to_seq", "merkle_root", "prev_checkpoint_root")


def _checkpoint_entry_mismatch(
    session: Session, entries: list[DecisionLedgerEntry]
) -> tuple[int, str] | None:
    """Every checkpoint entry in the chain must have a row that agrees with it.

    The entries are hash-chained and trigger-protected; the
    ``ledger_checkpoint`` table is neither, so the entries are the authority.
    Returns ``(seq, reason)`` for the first disagreement.
    """
    for entry in entries:
        if entry.payload is None:
            return entry.seq, f"checkpoint entry at seq={entry.seq} had its payload removed"
        cp_id = entry.payload.get("checkpoint_id")
        row = session.get(LedgerCheckpoint, cp_id) if isinstance(cp_id, int) else None
        if row is None:
            return entry.seq, f"checkpoint entry at seq={entry.seq} has no checkpoint row {cp_id}"
        if any(getattr(row, f) != entry.payload.get(f) for f in _CHECKPOINT_FIELDS):
            return entry.seq, f"checkpoint {row.id} row disagrees with its entry at seq={entry.seq}"
    return None


def _note_redaction(explained: dict[tuple[int, str], int], record: DecisionLedgerEntry) -> None:
    target = record.payload.get("seq") if record.payload is not None else None
    if isinstance(target, int):
        key = (target, record.tenant_id)
        explained[key] = max(explained.get(key, 0), record.seq)


def _unexplained_redactions(
    session: Session,
    redacted: dict[int, str],
    explained: dict[tuple[int, str], int],
    last_entry: DecisionLedgerEntry | None,
) -> int | None:
    """First redacted seq with no later ``redaction`` entry naming it from
    the same tenant.

    Records come from the walk. Only when one is still missing, and the
    walk stopped short of the end of the ledger, are later entries looked up
    by seq range; a full verify also checks those entries' own hashes.
    """

    def unexplained(seqs: list[int]) -> list[int]:
        return [seq for seq in seqs if explained.get((seq, redacted[seq]), 0) <= seq]

    missing = unexplained(list(redacted))
    if missing and last_entry is not None:
        beyond = select(DecisionLedgerEntry).where(
            DecisionLedgerEntry.seq > last_entry.seq,
            DecisionLedgerEntry.event_type == REDACTION_EVENT_TYPE,
        )
        for record in session.scalars(beyond):
            _note_redaction(explained, record)
        missing = unexplained(missing)
    return missing[0] if missing else None

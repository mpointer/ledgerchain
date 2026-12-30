"""Recompute-and-compare verification.

One implementation shared by the CLI, by any HTTP endpoint a host app
exposes, and by the tamper tests, so "the API says valid" and "the CLI says
valid" can never drift apart.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from .checkpoint import merkle_root
from .models import DecisionLedgerEntry, LedgerCheckpoint, LedgerHead
from .writer import (
    CHAIN_EVENT_TYPE,
    CHECKPOINT_EVENT_TYPE,
    GENESIS_EVENT_TYPE,
    GENESIS_PREV_HASH,
    REDACTION_EVENT_TYPE,
    RESERVED_EVENT_TYPES,
    SHARED_CHAIN,
    chain_subject_uri,
    compute_entry_hash,
    payload_digest,
)

_PIN_MISMATCH = (
    "entry at seq={seq} does not have the hash recorded by the earlier verify: "
    "history was rewritten"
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
    hand back as ``from_seq=last_seq + 1, pin=(last_seq, last_hash)`` next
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
    chain_id: str = SHARED_CHAIN

    @property
    def checkpoints_valid(self) -> bool:
        return all(cp.get("root_valid") is not False for cp in self.checkpoints)

    def to_dict(self) -> dict[str, Any]:
        return {
            "chain_id": self.chain_id,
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
    pin: tuple[int, str] | None = None,
    chain_id: str = SHARED_CHAIN,
    _registry: dict[str, list[str]] | None = None,
) -> VerifyResult:
    """Recompute every hash in ``[from_seq, to_seq]`` of one chain and
    compare to storage.

    ``chain_id`` picks the chain; the default is the shared chain. This
    checks that chain only. :func:`verify_ledger` checks every chain and
    that none is missing.

    A named chain must be the one the shared chain recorded: a name with no
    ``ledger.chain`` record there, no entries, or a different genesis is invalid,
    so a mistyped name never passes. The record is read as stored; verify
    the shared chain as well.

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
    is stored now. Pass ``pin=(seq, entry_hash)``, the ``last_seq`` and
    ``last_hash`` of an earlier valid result kept outside the database, to
    hold the chain to it: if the entry at that seq has a different hash, or
    is gone, the result is invalid. That makes verifying only what is new
    safe against history that was rewritten and re-chained behind the
    starting point. The pinned entry is usually ``from_seq - 1``; it may be
    later, when the range reaches back behind it. It does not re-read
    entries before ``from_seq``, so an edit there that leaves ``entry_hash``
    alone needs a full verify to find.
    """
    start_seq = 1 if from_seq is None or from_seq <= 1 else from_seq
    if pin is not None and not (max(start_seq - 1, 1) <= pin[0] <= (to_seq or pin[0])):
        raise ValueError(
            f"pin must name an entry from from_seq - 1 to to_seq: seq={pin[0]} is outside the range"
        )
    if chain_id != SHARED_CHAIN:
        registry = _registry if _registry is not None else registered_chains(session, chain_id)
        problem = _registry_problem(session, chain_id, registry)
        if problem is not None:
            return VerifyResult(
                valid=False,
                checked_entries=0,
                first_bad_seq=1,
                reason=problem[1],
                from_seq=start_seq,
                chain_id=chain_id,
            )
    expected_prev = GENESIS_PREV_HASH
    # Versions never go backwards: rewriting a v2 row as v1 would drop actor
    # and subject_uri from the hash.
    min_version = 1

    if start_seq > 1:
        anchor = session.get(DecisionLedgerEntry, {"chain_id": chain_id, "seq": start_seq - 1})
        if anchor is None:
            return VerifyResult(
                valid=False,
                checked_entries=0,
                first_bad_seq=start_seq,
                reason=f"no entry at seq={start_seq - 1} to anchor the range start",
                from_seq=start_seq,
                chain_id=chain_id,
            )
        if pin is not None and pin[0] == anchor.seq and anchor.entry_hash != pin[1]:
            return VerifyResult(
                valid=False,
                checked_entries=0,
                first_bad_seq=anchor.seq,
                reason=_PIN_MISMATCH.format(seq=anchor.seq),
                from_seq=start_seq,
                chain_id=chain_id,
            )
        expected_prev = anchor.entry_hash
        min_version = anchor.hash_version

    query = select(DecisionLedgerEntry).where(
        DecisionLedgerEntry.chain_id == chain_id, DecisionLedgerEntry.seq >= start_seq
    )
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
            chain_id=chain_id,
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
            if entry.seq == 1 and chain_id != SHARED_CHAIN and not _is_genesis_of(entry, chain_id):
                # Every later entry hashes back to this one, so it is what
                # ties these rows to this chain and no other.
                return result(
                    valid=False,
                    first_bad_seq=1,
                    reason=f"chain {chain_id!r} does not start with its own genesis entry",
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
            if entry.payload is None and entry.event_type in RESERVED_EVENT_TYPES:
                # The writer never redacts these, and the verifier reads
                # them: a recorded redaction does not make this one valid.
                return result(
                    valid=False,
                    first_bad_seq=entry.seq,
                    reason=(
                        f"payload of the {entry.event_type} entry at seq={entry.seq} was "
                        "removed: ledgerchain's own entries cannot be redacted"
                    ),
                )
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
            if pin is not None and pin[0] == entry.seq and entry.entry_hash != pin[1]:
                return result(
                    valid=False,
                    first_bad_seq=entry.seq,
                    reason=_PIN_MISMATCH.format(seq=entry.seq),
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

    if pin is not None and pin[0] >= expected_seq:
        return result(
            valid=False,
            first_bad_seq=expected_seq,
            reason=(
                f"no entry at seq={pin[0]}, which the earlier verify recorded: "
                "the ledger was truncated"
            ),
        )

    unexplained = _unexplained_redactions(session, chain_id, redacted, explained, last_entry)
    if unexplained is not None:
        return result(
            valid=False,
            first_bad_seq=unexplained,
            reason="payload removed without a redaction entry",
            redacted=list(redacted),
        )

    head_valid = True
    head = session.execute(
        select(LedgerHead).where(LedgerHead.chain_id == chain_id)
    ).scalar_one_or_none()
    reached_current_head = head is not None and (to_seq is None or to_seq >= head.last_seq)
    if head is None:
        # Entries with no head row: the row was deleted.
        head_valid = expected_seq == 1
    elif reached_current_head:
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
        checkpoints_start = min([start_seq, *covered])
        checkpoints = _checkpoint_summaries(
            session, chain_id=chain_id, start_seq=checkpoints_start, to_seq=to_seq
        )

    checkpoints_valid = all(cp["root_valid"] is not False for cp in checkpoints)
    if head_valid and not checkpoints_valid and reason is None:
        bad = next(cp for cp in checkpoints if cp["root_valid"] is False)
        reason = f"checkpoint {bad['id']}: {bad['root_reason']}"

    if check_checkpoints and head_valid and checkpoints_valid:
        mismatch = _checkpoint_entry_mismatch(session, chain_id, checkpoint_entries)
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


def _registry_problem(
    session: Session, chain_id: str, registry: dict[str, list[str]]
) -> tuple[str, str] | None:
    """Why a named chain is not the one the shared chain recorded, as
    ``(kind, reason)`` with kind ``unregistered`` or ``missing``."""
    hashes = registry.get(chain_id)
    if hashes is None:
        return "unregistered", f"chain {chain_id!r} is not recorded in the shared chain"
    if len(hashes) != 1:
        return "missing", (
            f"chain {chain_id!r} is recorded {len(hashes)} times in the shared chain"
        )
    genesis = session.get(DecisionLedgerEntry, {"chain_id": chain_id, "seq": 1})
    if genesis is None:
        return "missing", f"chain {chain_id!r} is recorded in the shared chain but has no entries"
    if genesis.entry_hash != hashes[0]:
        return "missing", (
            f"chain {chain_id!r} does not start with the genesis the shared chain recorded"
        )
    return None


def _is_genesis_of(entry: DecisionLedgerEntry, chain_id: str) -> bool:
    return entry.event_type == GENESIS_EVENT_TYPE and entry.payload == {"chain_id": chain_id}


def _checkpoint_summaries(
    session: Session, *, chain_id: str, start_seq: int, to_seq: int | None
) -> list[dict[str, Any]]:
    query = select(LedgerCheckpoint).where(
        LedgerCheckpoint.chain_id == chain_id, LedgerCheckpoint.to_seq >= start_seq
    )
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
                    DecisionLedgerEntry.chain_id == chain_id,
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
                    select(LedgerCheckpoint).where(
                        LedgerCheckpoint.chain_id == chain_id,
                        LedgerCheckpoint.to_seq == cp.from_seq - 1,
                    )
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
    session: Session, chain_id: str, entries: list[DecisionLedgerEntry]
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
        if row is None or row.chain_id != chain_id:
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
    chain_id: str,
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
            DecisionLedgerEntry.chain_id == chain_id,
            DecisionLedgerEntry.seq > last_entry.seq,
            DecisionLedgerEntry.event_type == REDACTION_EVENT_TYPE,
        )
        for record in session.scalars(beyond):
            _note_redaction(explained, record)
        missing = unexplained(missing)
    return missing[0] if missing else None


@dataclass
class LedgerVerifyResult:
    """Outcome of :func:`verify_ledger`: every chain, and the set of chains.

    ``chains`` maps each chain to its :class:`VerifyResult`, the shared
    chain first. ``reason`` names the first thing that failed. ``missing``
    lists chains the shared chain recorded that are gone or no longer start
    with the genesis it recorded; ``unregistered`` lists chains found in the
    tables that it never recorded.
    """

    valid: bool
    chains: dict[str, VerifyResult]
    reason: str | None = None
    missing: list[str] = field(default_factory=list)
    unregistered: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "reason": self.reason,
            "missing": self.missing,
            "unregistered": self.unregistered,
            "chains": {name: result.to_dict() for name, result in self.chains.items()},
        }


def registered_chains(session: Session, chain_id: str | None = None) -> dict[str, list[str]]:
    """Named chains the shared chain has recorded: ``{chain_id: [genesis
    hashes]}``, in the order they were created. With ``chain_id``, only that
    chain's record.

    Read from the ``ledger.chain`` entries, which :func:`verify_chain` covers when
    it walks the shared chain. More than one hash for a name means it was
    recorded twice, which the writer never does.
    """
    found: dict[str, list[str]] = {}
    query = select(DecisionLedgerEntry).where(
        DecisionLedgerEntry.chain_id == SHARED_CHAIN,
        DecisionLedgerEntry.event_type == CHAIN_EVENT_TYPE,
    )
    if chain_id is not None:
        query = query.where(DecisionLedgerEntry.subject_uri == chain_subject_uri(chain_id))
    for record in session.scalars(query.order_by(DecisionLedgerEntry.seq.asc())):
        payload = record.payload or {}
        name, genesis_hash = payload.get("chain_id"), payload.get("genesis_hash")
        if (
            isinstance(name, str)
            and isinstance(genesis_hash, str)
            and chain_id in (None, name)
            and record.subject_uri == chain_subject_uri(name)
        ):
            found.setdefault(name, []).append(genesis_hash)
    return found


def verify_ledger(session: Session, *, check_checkpoints: bool = True) -> LedgerVerifyResult:
    """Verify every chain in full, and that the set of chains is intact.

    Runs :func:`verify_chain` on the shared chain and on every named chain
    it recorded. A recorded chain must still exist and start with the
    genesis hash that was recorded, so a chain deleted whole, or replaced by
    a fresh one of the same name, fails. A chain found in the tables that
    the shared chain never recorded fails too.

    A ledger with no named chains has one entry in ``chains`` and the same
    verdict as ``verify_chain(session)``.
    """
    chains = {SHARED_CHAIN: verify_chain(session, check_checkpoints=check_checkpoints)}
    reasons: list[str] = []
    if not chains[SHARED_CHAIN].valid:
        reasons.append(f"shared chain: {chains[SHARED_CHAIN].reason}")

    registry = registered_chains(session)
    present: set[str] = set()
    for column in (
        DecisionLedgerEntry.chain_id,
        LedgerHead.chain_id,
        LedgerCheckpoint.chain_id,
    ):
        present.update(session.scalars(select(column).distinct()))
    present.discard(SHARED_CHAIN)

    missing: list[str] = []
    unregistered: list[str] = []
    for name in [*registry, *sorted(present - set(registry))]:
        chains[name] = verify_chain(
            session, chain_id=name, check_checkpoints=check_checkpoints, _registry=registry
        )
        problem = _registry_problem(session, name, registry)
        if problem is not None:
            (unregistered if problem[0] == "unregistered" else missing).append(name)
            reasons.append(problem[1])
        elif not chains[name].valid:
            reasons.append(f"chain {name!r}: {chains[name].reason}")

    return LedgerVerifyResult(
        valid=not reasons,
        chains=chains,
        reason=reasons[0] if reasons else None,
        missing=missing,
        unregistered=unregistered,
    )

"""The one code path that appends to the ledger.

``LedgerWriter.append`` runs inside the caller's SQLAlchemy transaction and
never calls ``session.commit()``. The caller's commit or rollback decides
whether the ledger entry and the state change it documents land together.
That is the atomicity guarantee: there is no fire-and-forget mode, and a
write failure propagates to the caller's transaction.
"""

from __future__ import annotations

import hashlib
import secrets
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

from sqlalchemy import JSON, select, update
from sqlalchemy.orm import Session

from .canonical import canonicalize, sha256_hex
from .models import DecisionLedgerEntry, LedgerHead

GENESIS_PREV_HASH = "0" * 64
"""The genesis entry chains from this sentinel: 64 zero hex digits, never a
real SHA-256 output."""

GENESIS_EVENT_TYPE = "genesis"
"""Reserved. The writer creates exactly one genesis entry per ledger."""

CHECKPOINT_EVENT_TYPE = "checkpoint"
"""Reserved for entries written by :func:`ledgerchain.build_checkpoint`."""

REDACTION_EVENT_TYPE = "redaction"
"""Reserved for entries written by :meth:`LedgerWriter.redact`."""

CHAIN_EVENT_TYPE = "ledger.chain"
"""Reserved. Written to the shared chain when a named chain is created."""

RESERVED_EVENT_TYPES = (
    GENESIS_EVENT_TYPE,
    CHECKPOINT_EVENT_TYPE,
    REDACTION_EVENT_TYPE,
    CHAIN_EVENT_TYPE,
)

MAX_ENCODED_CHAIN_ID = 512
"""An object key holds 1024 bytes; this leaves room for the prefix."""

SHARED_CHAIN = ""
"""``chain_id`` of the shared chain: the only chain unless a caller names
another, and the one that records every other chain's creation."""

GENESIS_ACTOR: dict[str, Any] = {"kind": "system", "sub": "ledger-writer"}

HASH_VERSION = 2
"""Entry hash layout the writer stamps on new rows. Version 1 rows still verify."""


def rfc3339_utc(ts: datetime) -> str:
    """``2026-10-18T12:00:00.123456Z`` form used inside the entry hash."""
    return ts.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def payload_digest(payload: Mapping[str, Any], salt: str | None) -> str:
    """``payload_sha256`` for a payload.

    With a salt (hash version 2) it is ``sha256(RFC8785({"payload": payload,
    "salt": salt}))``. Without one (version 1 rows) it is
    ``sha256(RFC8785(payload))``.
    """
    if salt is None:
        return sha256_hex(dict(payload))
    return sha256_hex({"payload": dict(payload), "salt": salt})


def compute_entry_hash(
    *,
    prev_hash: str,
    payload_sha256: str,
    seq: int,
    event_type: str,
    ts: datetime,
    tenant_id: str,
    actor: Mapping[str, Any] | None = None,
    subject_uri: str | None = None,
    hash_version: int = 1,
) -> str:
    """The entry hash for ``hash_version``. Timestamps are RFC 3339 in UTC and
    every digest is a full 64-hex string; nothing is truncated.

    Version 2 (what the writer stamps today) is ``sha256(RFC8785([...]))`` over
    ``["ledgerchain/v2", prev_hash, payload_sha256, seq, event_type, ts,
    tenant_id, actor, subject_uri]``. It covers who acted and on what, and a
    JSON array cannot be re-split the way joined strings can.

    Version 1 is ``sha256(prev_hash \\n payload_sha256 \\n seq \\n event_type
    \\n ts \\n tenant_id)``. It leaves ``actor`` and ``subject_uri``
    unprotected and lets a newline inside a field shift content into its
    neighbour. Only verify old rows with it.
    """
    if hash_version == 1:
        material = "\n".join(
            [prev_hash, payload_sha256, str(seq), event_type, rfc3339_utc(ts), tenant_id]
        )
        return hashlib.sha256(material.encode("utf-8")).hexdigest()
    if hash_version == 2:
        if actor is None:
            raise ValueError("hash_version 2 covers the actor; pass actor=")
        fields = [
            "ledgerchain/v2",
            prev_hash,
            payload_sha256,
            seq,
            event_type,
            rfc3339_utc(ts),
            tenant_id,
            dict(actor),
            subject_uri,
        ]
        return hashlib.sha256(canonicalize(fields)).hexdigest()
    raise ValueError(f"unknown hash_version {hash_version}")


class LedgerWriter:
    """Namespace for the single append entry point."""

    @staticmethod
    def append(
        session: Session,
        *,
        event_type: str,
        payload: Mapping[str, Any],
        actor: Mapping[str, Any],
        tenant_id: str,
        subject_uri: str | None = None,
        ts: datetime | None = None,
        chain_id: str = SHARED_CHAIN,
    ) -> DecisionLedgerEntry:
        """Append one entry to a hash chain.

        Locks the chain's ``ledger_head`` row (``SELECT ... FOR UPDATE``; on
        SQLite this degrades to the file writer lock), lazily creates the
        genesis entry on a cold chain, then inserts the requested entry
        chained onto the current head.

        ``chain_id`` picks the chain. The default is the shared chain, where
        every append waits for the one before it to commit. Pass a name,
        such as the tenant id, to give those entries their own chain with
        their own ``seq`` and head lock: appends to different chains do not
        wait for each other. The price is order: entries on different
        chains have no provable order between them. The first append to a
        new chain also writes a ``ledger.chain`` entry to the shared chain, so a
        chain cannot be deleted whole without leaving a record; that one
        append does take the shared lock.

        A transaction that appends to more than one chain holds each
        chain's lock until it commits. Append to them in the same order
        everywhere, or two such transactions can deadlock.

        ``event_type`` is caller-defined, except ``"genesis"``,
        ``"checkpoint"``, ``"redaction"`` and ``"ledger.chain"``, which are
        reserved: the
        verifier trusts those entries as records of what ledgerchain did.
        ``payload`` and ``actor`` must be JSON-serializable per
        RFC 8785; a ``set`` or a non-string key raises
        :class:`ledgerchain.CanonicalizationError` before anything is
        written. ``ts`` defaults to now and must be timezone-aware if given.

        Returns the flushed, not committed, entry so callers can read the
        assigned ``seq`` and ``entry_hash`` immediately.
        """
        if event_type in RESERVED_EVENT_TYPES:
            raise ValueError(f"event_type {event_type!r} is reserved for ledgerchain")
        return _append(
            session,
            event_type=event_type,
            payload=payload,
            actor=actor,
            tenant_id=tenant_id,
            subject_uri=subject_uri,
            ts=ts,
            chain_id=chain_id,
        )

    @staticmethod
    def redact(
        session: Session,
        seq: int,
        *,
        actor: Mapping[str, Any],
        tenant_id: str,
        reason: str,
        chain_id: str = SHARED_CHAIN,
    ) -> DecisionLedgerEntry:
        """Erase entry ``seq``'s payload for good, keeping the chain intact.

        ``seq`` counts within ``chain_id``; the redaction entry goes on the
        same chain.

        Sets the payload to JSON null and deletes its salt; every hashed
        column stays as it was, so ``entry_hash``, checkpoints and anchors
        still verify. Then appends a ``redaction`` entry recording ``seq``,
        ``reason`` and ``actor``, so the erasure is itself on the record.
        ``tenant_id`` must be the entry's own tenant.
        ``verify_chain`` reports redacted seqs and fails on a payload that
        was removed without such an entry.

        Only the payload is erased. ``actor``, ``subject_uri``,
        ``event_type``, ``tenant_id`` and this call's ``reason`` are hashed
        and permanent, and the redaction entry itself cannot be redacted, so
        keep personal data out of all of them.

        Runs inside the caller's transaction and never commits, like
        :meth:`append`. Deciding who may redact is the caller's job.
        Version 1 rows have no salt: their remaining ``payload_sha256`` is a
        plain hash and a guessable payload could be recovered from it.
        """
        # Locked and re-read: a copy cached in this session could miss a
        # redaction another session just committed.
        entry = session.get(
            DecisionLedgerEntry,
            {"chain_id": chain_id, "seq": seq},
            populate_existing=True,
            with_for_update=True,
        )
        if entry is None:
            raise LookupError(f"no ledger entry at seq={seq}")
        # A chain can hold several tenants: a caller authorized for one
        # must not erase another's entry by its seq.
        if entry.tenant_id != tenant_id:
            raise PermissionError(f"entry seq={seq} does not belong to tenant {tenant_id!r}")
        if entry.event_type in RESERVED_EVENT_TYPES:
            raise ValueError(f"{entry.event_type!r} entries cannot be redacted")
        if entry.payload is None:
            raise ValueError(f"entry seq={seq} is already redacted")
        session.execute(
            update(DecisionLedgerEntry)
            .where(DecisionLedgerEntry.chain_id == chain_id, DecisionLedgerEntry.seq == seq)
            .values(payload=JSON.NULL, payload_salt=None)
        )
        session.expire(entry, ["payload", "payload_salt"])
        return _append(
            session,
            event_type=REDACTION_EVENT_TYPE,
            payload={"seq": seq, "reason": reason},
            actor=actor,
            tenant_id=tenant_id,
            chain_id=chain_id,
        )


def _append(
    session: Session,
    *,
    event_type: str,
    payload: Mapping[str, Any],
    actor: Mapping[str, Any],
    tenant_id: str,
    subject_uri: str | None = None,
    ts: datetime | None = None,
    chain_id: str = SHARED_CHAIN,
) -> DecisionLedgerEntry:
    """``LedgerWriter.append`` without the reserved-type check, for this package."""
    if ts is not None and ts.tzinfo is None:
        raise ValueError("ts must be timezone-aware")
    if not isinstance(chain_id, str) or len(chain_id) > 255:
        raise ValueError("chain_id must be a string of at most 255 characters")
    if len(quote(chain_id, safe="")) > MAX_ENCODED_CHAIN_ID:
        # The name is part of the chain's anchor keys, percent-encoded.
        raise ValueError(
            f"chain_id is longer than {MAX_ENCODED_CHAIN_ID} bytes once percent-encoded"
        )

    head = lock_head(session, chain_id)
    if head is None and chain_id != SHARED_CHAIN:
        head = _create_chain(session, chain_id=chain_id, tenant_id=tenant_id)
    elif head is None:
        head = _create_genesis(session, tenant_id=tenant_id, chain_id=SHARED_CHAIN)

    entry = _build_entry(
        chain_id=chain_id,
        seq=head.last_seq + 1,
        prev_hash=head.last_hash,
        event_type=event_type,
        payload=payload,
        actor=actor,
        tenant_id=tenant_id,
        subject_uri=subject_uri,
        ts=ts,
    )
    session.add(entry)
    head.last_seq = entry.seq
    head.last_hash = entry.entry_hash
    session.flush()
    return entry


def lock_head(session: Session, chain_id: str) -> LedgerHead | None:
    """The chain's head row, locked for this transaction and freshly read."""
    # populate_existing: a head already in the identity map (e.g. read
    # unlocked earlier in this session) would otherwise keep its stale
    # last_seq even though FOR UPDATE just returned the current row.
    return session.execute(
        select(LedgerHead)
        .where(LedgerHead.chain_id == chain_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()


def _build_entry(
    *,
    chain_id: str,
    seq: int,
    prev_hash: str,
    event_type: str,
    payload: Mapping[str, Any],
    actor: Mapping[str, Any],
    tenant_id: str,
    subject_uri: str | None,
    ts: datetime | None = None,
) -> DecisionLedgerEntry:
    when = ts if ts is not None else datetime.now(timezone.utc)
    if not isinstance(payload, Mapping):
        raise TypeError("payload must be a JSON object (mapping), got " + type(payload).__name__)
    if not isinstance(actor, Mapping):
        raise TypeError("actor must be a JSON object (mapping), got " + type(actor).__name__)
    payload_dict = dict(payload)
    actor_dict = dict(actor)
    salt = secrets.token_hex(32)
    payload_sha256 = payload_digest(payload_dict, salt)
    entry_hash = compute_entry_hash(
        prev_hash=prev_hash,
        payload_sha256=payload_sha256,
        seq=seq,
        event_type=event_type,
        ts=when,
        tenant_id=tenant_id,
        actor=actor_dict,
        subject_uri=subject_uri,
        hash_version=HASH_VERSION,
    )
    return DecisionLedgerEntry(
        chain_id=chain_id,
        seq=seq,
        hash_version=HASH_VERSION,
        tenant_id=tenant_id,
        ts=when,
        event_type=event_type,
        actor=actor_dict,
        subject_uri=subject_uri,
        payload=payload_dict,
        payload_salt=salt,
        payload_sha256=payload_sha256,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )


def _create_genesis(session: Session, *, tenant_id: str, chain_id: str) -> LedgerHead:
    """First append to a chain: seed its ``seq=1`` genesis entry and head row.

    There is no head row to lock yet, so two processes racing their very
    first append could both reach this. The primary keys on ``ledger_head``
    and ``decision_ledger`` turn that race into an ``IntegrityError`` for
    the loser rather than a silent double genesis.

    A named chain's genesis payload carries its name. Every later entry
    hashes back to it, so rows cannot be passed off as another chain's.
    """
    genesis = _build_entry(
        chain_id=chain_id,
        seq=1,
        prev_hash=GENESIS_PREV_HASH,
        event_type=GENESIS_EVENT_TYPE,
        payload={} if chain_id == SHARED_CHAIN else {"chain_id": chain_id},
        actor=GENESIS_ACTOR,
        tenant_id=tenant_id,
        subject_uri=None,
    )
    session.add(genesis)
    head = LedgerHead(chain_id=chain_id, last_seq=genesis.seq, last_hash=genesis.entry_hash)
    session.add(head)
    session.flush()
    return head


def chain_subject_uri(chain_id: str) -> str:
    return "ledger://chains/" + quote(chain_id, safe="")


def _create_chain(session: Session, *, chain_id: str, tenant_id: str) -> LedgerHead:
    """Create a named chain and record it in the shared chain.

    The shared head is locked first, then the new head is inserted. A
    transaction that already holds the shared lock can therefore create a
    chain without deadlocking against another creator of the same chain.

    The ``ledger.chain`` entry names the new chain and its genesis hash. It is the
    registry a full verify reads: a chain that was deleted whole, or
    swapped for a fresh one, no longer matches it.
    """
    if lock_head(session, SHARED_CHAIN) is None:
        _create_genesis(session, tenant_id=tenant_id, chain_id=SHARED_CHAIN)
    # Another transaction may have created the chain while this one waited
    # for the shared lock.
    existing = lock_head(session, chain_id)
    if existing is not None:
        return existing
    head = _create_genesis(session, tenant_id=tenant_id, chain_id=chain_id)
    _append(
        session,
        event_type=CHAIN_EVENT_TYPE,
        payload={"chain_id": chain_id, "genesis_hash": head.last_hash},
        actor=GENESIS_ACTOR,
        tenant_id=tenant_id,
        subject_uri=chain_subject_uri(chain_id),
        chain_id=SHARED_CHAIN,
    )
    return head

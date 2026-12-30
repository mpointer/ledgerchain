"""ledgerchain: a hash-chained, tamper-evident decision ledger on SQLAlchemy.

Append events inside your own transaction, verify the whole chain by
recomputation, checkpoint it with Merkle roots, and anchor those roots to
object storage as an independent witness.
"""

from importlib.metadata import version as _dist_version

from .anchor import (
    AnchorConfig,
    AnchorResult,
    AnchorVerifyResult,
    anchor_checkpoint,
    anchor_payload,
    retry_failed_anchors,
    verify_anchor,
    verify_anchors,
)
from .canonical import CanonicalizationError, canonicalize, sha256_hex
from .checkpoint import (
    CheckpointConflictError,
    CheckpointResult,
    build_checkpoint,
    merkle_root,
)
from .immutability import create_all, drop_immutability, install_immutability, upgrade_schema
from .models import Base, DecisionLedgerEntry, LedgerCheckpoint, LedgerHead, metadata
from .verify import (
    LedgerVerifyResult,
    VerifyResult,
    registered_chains,
    verify_chain,
    verify_ledger,
)
from .writer import (
    CHAIN_EVENT_TYPE,
    CHECKPOINT_EVENT_TYPE,
    GENESIS_EVENT_TYPE,
    GENESIS_PREV_HASH,
    HASH_VERSION,
    REDACTION_EVENT_TYPE,
    SHARED_CHAIN,
    LedgerWriter,
    compute_entry_hash,
    payload_digest,
)

__version__ = _dist_version("ledgerchain")  # single source: pyproject.toml

__all__ = [
    "AnchorConfig",
    "AnchorResult",
    "AnchorVerifyResult",
    "Base",
    "CHAIN_EVENT_TYPE",
    "CHECKPOINT_EVENT_TYPE",
    "CanonicalizationError",
    "CheckpointConflictError",
    "CheckpointResult",
    "DecisionLedgerEntry",
    "GENESIS_EVENT_TYPE",
    "GENESIS_PREV_HASH",
    "HASH_VERSION",
    "REDACTION_EVENT_TYPE",
    "SHARED_CHAIN",
    "LedgerCheckpoint",
    "LedgerHead",
    "LedgerVerifyResult",
    "LedgerWriter",
    "VerifyResult",
    "anchor_checkpoint",
    "anchor_payload",
    "build_checkpoint",
    "canonicalize",
    "compute_entry_hash",
    "create_all",
    "drop_immutability",
    "install_immutability",
    "merkle_root",
    "payload_digest",
    "metadata",
    "registered_chains",
    "retry_failed_anchors",
    "sha256_hex",
    "verify_anchor",
    "verify_anchors",
    "upgrade_schema",
    "verify_chain",
    "verify_ledger",
    "__version__",
]

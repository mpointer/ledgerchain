# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.5.0] - 2026-12-29

Named chains, and checkpoints that cannot fork. **This release changes the
schema.** Read Upgrading before you install it.

### Upgrading

The library and the schema must change together: 0.5 does not run on the
0.4 schema, and 0.4 does not run on the 0.5 schema.

1. Stop everything that writes to the ledger and take a backup.
2. Install 0.5.0.
3. Run `ledgerchain upgrade-db --database-url ...`, or call
   `upgrade_schema(op.get_bind())` from an Alembic migration. Autogenerate
   does not produce the primary-key changes. The upgrade is idempotent and
   prints the steps it took. It:
   - adds `chain_id` (`VARCHAR(255) NOT NULL DEFAULT ''`) to
     `decision_ledger`, `ledger_head` and `ledger_checkpoint`; existing rows
     become the shared chain, `''`;
   - changes the primary key of `decision_ledger` from `(seq)` to
     `(chain_id, seq)`, and of `ledger_head` from the boolean `id` to
     `chain_id`, dropping `id` and its CHECK constraint;
   - adds unique indexes on `ledger_checkpoint (chain_id, from_seq)` and
     `(chain_id, to_seq)`;
   - adds the partial index `ix_decision_ledger_chain_records` on
     `decision_ledger (subject_uri) WHERE event_type = 'ledger.chain'`;
   - reinstalls the immutability triggers if they were installed.

   On PostgreSQL the key change rebuilds the primary-key index under an
   exclusive lock on `decision_ledger`; allow time for a large ledger. On
   SQLite the two tables are rebuilt in one transaction, and a failure
   leaves the schema as it was. `upgrade_schema` handles PostgreSQL and
   SQLite only; on another database make the changes above by hand.
4. Run `ledgerchain verify`. No hashed column changes, so the chain, its
   checkpoints, its anchors and an existing `--state-file` verify as
   before, and anchor keys for the shared chain are unchanged.

The upgrade refuses to start, and changes nothing, if two checkpoint rows
share a `from_seq` or a `to_seq`. That ledger already has a forked
checkpoint chain, which 0.4's `verify` also reports. Check first with:

```sql
SELECT from_seq, count(*) FROM ledger_checkpoint GROUP BY from_seq HAVING count(*) > 1;
SELECT to_seq, count(*) FROM ledger_checkpoint GROUP BY to_seq HAVING count(*) > 1;
```

Code changes you may need:

- `session.get(DecisionLedgerEntry, seq)` no longer works: the key is
  `(chain_id, seq)`. Use `session.get(DecisionLedgerEntry, ("", seq))` for
  the shared chain. Queries that filter on `seq` alone should filter on
  `chain_id` too once you use named chains.
- `LedgerHead.id` is gone. `LedgerHead` has one row per chain, keyed by
  `chain_id`.
- `"ledger.chain"` is now a reserved `event_type`, and
  `LedgerWriter.append` refuses it. Entries of yours that already use it
  stay valid, unless one was redacted.
- `build_checkpoint(commit=True)` that loses a race to another checkpoint
  job now rolls the session back and returns `skipped_reason`. It used to
  record a second checkpoint for the same range.
- `VerifyResult.to_dict()`, `LedgerCheckpoint.to_dict()`,
  `DecisionLedgerEntry.to_dict()` and the CLI output have a new `chain_id`
  key. `verify` on the shared chain also prints `other_chains`.

### Added

- Named chains. `LedgerWriter.append(..., chain_id="acme")` puts the entry
  on a chain of its own, with its own `seq`, head lock, checkpoints and
  anchors, so one tenant's appends no longer wait for another's. The
  default, `chain_id=""`, is the shared chain and behaves as before.
  `redact`, `build_checkpoint`, `verify_chain` and `verify_anchors` take
  `chain_id`. See "Chains" in the README for what a named chain gives up:
  entries on different chains have no provable order between them.
- A registry of chains. The first append to a new chain writes a
  `ledger.chain` entry to the shared chain with the new chain's name and genesis hash.
  `verify_ledger(session)` verifies every chain and fails if a recorded
  chain is missing or starts with a different genesis, or if a chain
  exists that was never recorded. `registered_chains(session)` lists them.
  `verify_chain(chain_id=...)` fails for a name that is not recorded, so a
  mistyped chain never passes.
- CLI: `--chain-id` on `verify` and `checkpoint`; `verify --all-chains`
  and `checkpoint --all-chains`; `upgrade-db`. A `--state-file` belongs to
  one chain and is refused for another. `verify --all-chains
  --check-anchors` also fails if the bucket holds anchors for a chain the
  database does not have. `checkpoint --chain-id` exits 1 for a chain that
  does not exist.
- `upgrade_schema(connection_or_engine)` brings a 0.3 or 0.4 schema up to
  date.
- `CheckpointConflictError`, raised by `build_checkpoint(commit=False)`
  when another job checkpointed the same range first.

### Changed

- Anchors of a named chain are written under
  `<prefix>chains/<percent-encoded chain_id>/` and their payload carries
  `chain_id`. The shared chain's keys and payloads are unchanged.
- The immutability triggers also freeze `chain_id`, and no longer allow a
  redaction of a `genesis`, `ledger.chain`, `checkpoint` or `redaction` entry.
  `LedgerWriter.redact` already refused those. `verify_chain` now fails on
  such an entry whose payload was removed, even if a `redaction` entry
  claims it.
- `verify_chain` fails when a chain has entries but no `ledger_head` row.
- The CLI exits with a message naming `upgrade-db` when it meets the
  schema of an earlier release.

### Fixed

- Concurrent checkpoint jobs on SQLite could each record a checkpoint over
  the same range, forking the checkpoint chain. `verify` reported it but
  nothing prevented it. The unique indexes now make the second job fail
  cleanly: no row, no checkpoint entry, and the CLI prints
  `skipped_reason` and exits 0. PostgreSQL was not affected; its head-row
  lock already made the second job wait.

## [0.4.0] - 2026-12-29

Incremental verification. No schema change. Read Upgrading if you run
`verify` with `--from-seq`.

### Upgrading

- Partial-range verifies check more checkpoints (see Changed). A
  `--from-seq` run that passed on 0.3 can fail on 0.4 if checkpoint rows
  were already inconsistent. Run a full `ledgerchain verify` first; if that
  passes, partial ranges pass too.
- `VerifyResult.to_dict()` and the CLI output have three new keys:
  `from_seq`, `last_seq` and `last_hash`.

### Added

- Incremental verification. `ledgerchain verify --state-file PATH` verifies
  only the entries added since the last run. The file holds the seq and
  hash of the last verified entry. The first run is a full verify, a failed
  run leaves the file as it was, and an unreadable file is an error.
  `--state-file` cannot be combined with `--from-seq` or `--to-seq`.
  With `--check-anchors` the file also records how far anchors have
  verified, and each `--check-anchors` run starts right after the last
  verified anchor, so a checkpoint with no anchor yet is checked again
  until it has one.
- `verify_chain(..., pin=(seq, entry_hash))` holds the chain to a hash
  kept outside the database. The result is invalid if the entry at that
  seq was rewritten or is gone. Without it, a partial range trusts the row
  at `from_seq - 1` as stored.
- `VerifyResult` has `from_seq`, `last_seq` and `last_hash`, also in
  `to_dict()` and the CLI output: the range that was checked, and the
  watermark for the next run.

### Changed

- Partial ranges check more checkpoints. The first checkpoint in a range
  must chain from its predecessor, which is looked up outside the range; a
  missing or disagreeing predecessor row now fails. A checkpoint whose
  ledger entry is in the range has its root recomputed even when every
  entry it covers is before the range. A range that passed before can fail
  now if its checkpoint rows were already inconsistent. Two checkpoint rows
  ending at the same seq just before the range also fail. Full verifies
  are unchanged.

### Fixed

- `verify_chain(from_seq=head + 1)`, a range with nothing new in it,
  reported a forged head. The head is now compared with the entry the range
  starts from.

## [0.3.1] - 2026-12-29

No schema or API change. Upgrade in place from 0.3.0.

### Fixed

- `verify_anchors` could check a row against the wrong version of its
  anchor. It picked the "oldest" by `LastModified`, and versions written in
  the same second tie, so the tie could fall to an overwriting (forged)
  version. The verdict was still correct, because a key with more than one
  version always fails, but the row was reported as matching the forgery.
  Ties are now broken by S3's newest-first listing order.

### Changed

- The test suite drives the real boto3 client against moto's S3: Object
  Lock, the 412 from conditional puts, version listing past 1,000 entries,
  delete markers, and `verify --check-anchors` end to end. `boto3` and
  `moto[s3]` are dev dependencies, so CI and the release workflow run these
  tests. `FakeS3` now lists versions newest-first with tied timestamps, as
  S3 does.

## [0.3.0] - 2026-10-29

Security release with a schema change. The actor and subject of every new entry are
now hashed, anchors are checked against their original version, and payloads can be
redacted for erasure requests. Read Upgrading before deploying.

### Upgrading

- Add two columns before deploying. Existing rows become version 1, and
  neither statement fires row triggers:
  `ALTER TABLE decision_ledger ADD COLUMN hash_version SMALLINT NOT NULL DEFAULT 1;`
  `ALTER TABLE decision_ledger ADD COLUMN payload_salt CHAR(64);`
  In Alembic, give `hash_version` a `server_default="1"`. Then re-run
  `install_immutability`, which is idempotent. The new triggers reference
  both columns and allow redaction.
- `"redaction"` is a reserved event type, like `"genesis"` and
  `"checkpoint"`. `LedgerWriter.append` rejects it.
- `payload_digest(payload, salt)` is exported for auditors who recompute
  `payload_sha256` outside the library.
- `compute_entry_hash` takes `actor`, `subject_uri` and `hash_version`.
  Its default is still `hash_version=1`. An auditor recomputing new rows
  outside the library must pass the row's `hash_version` and use the v2
  layout from the README.
- `HASH_VERSION` is exported. `DecisionLedgerEntry.to_dict()` includes
  `hash_version`.
- Anchor verification lists object versions. The S3 client needs
  `list_object_versions` and `get_object(VersionId=...)` instead of
  `list_objects_v2`. On AWS, the verifying role needs
  `s3:ListBucketVersions` and `s3:GetObjectVersion`.

### Added

- `LedgerWriter.redact(session, seq, actor=, tenant_id=, reason=)` erases an
  entry's payload for good, for GDPR and CCPA erasure requests. Every hashed
  column stays as it was, so the chain, checkpoints and anchors keep
  verifying. A reserved `redaction` entry records the seq, the reason and the
  actor. `VerifyResult.redacted` lists erased seqs, and verification fails
  on a payload removed without a redaction entry. The immutability trigger
  allows that one update and nothing else. Only the payload is erasable:
  `actor`, `subject_uri`, `event_type`, `tenant_id` and the reason are
  permanent, so keep personal data out of them.

### Security

- Entry hash version 2 covers `actor` and `subject_uri`. Version 1 hashed
  neither, so whoever could write the database could change who made a
  decision, or what it was about, without breaking any hash, checkpoint, or
  anchor. Version 2 hashes the fields as an RFC 8785 JSON array. The old
  newline-joined form was also ambiguous: a newline inside `event_type` or
  `tenant_id` could shift content between fields without changing the hash.
- Hash version 2 commits to each payload with a random 32-byte salt:
  `payload_sha256 = sha256(RFC8785({"payload": ..., "salt": ...}))`. The
  salt lives in `payload_salt`, and redaction erases it along with the
  payload. Otherwise the hash left behind could be brute-forced back to a
  low-entropy payload. Version 1 rows are unsalted.
- Each row records `hash_version`. The writer stamps 2. Version 1 rows keep
  verifying, and `verify_chain` rejects a version lower than the one before
  it, so a v2 row cannot be quietly rewritten as v1.
- `verify_anchors` reads the bucket's version listing and checks each row
  against the oldest version of its anchor, the original witness. It also
  fails if an anchor key has a second version or a delete marker. Object
  Lock keeps old versions but does not stop either one, so someone holding
  the application's S3 credentials could previously shadow an anchor with a
  forged version, or hide it from the object listing behind a delete marker.
- `ledger_checkpoint` gets an immutability trigger. Rows cannot be deleted,
  and only `anchor_status` and `anchor_uri` may change.

### Fixed

- `anchor_checkpoint(..., commit=False)` leaves committing to the caller.
  The default (`commit=True`) still commits the whole session, as before,
  and its docstring now says so.
- `ledgerchain checkpoint --anchor` exits 1 when anchoring fails or is not
  configured. It used to exit 0.
- `verify_chain` streams rows instead of loading the whole ledger. Peak
  memory for 100k entries went from 295 MB to 6 MB; time is unchanged.
- `create_all` raises `ValueError` on a dialect with no immutability
  triggers (anything other than PostgreSQL and SQLite) instead of quietly
  creating an unprotected ledger. Pass `immutable=False` to accept that.
- `__version__` is read from the installed package metadata, so
  `pyproject.toml` is the only place the version is set.

### Changed

- `rfc8785` is capped below 0.2. Every stored hash depends on its exact
  output, so a new minor version should be adopted deliberately.
- CI and release workflows run with read-only `contents` permission, and
  every action is pinned to a commit SHA. Dependabot keeps the pins and
  dependencies current. The release workflow also checks formatting and
  runs the PostgreSQL tests against a service container.

## [0.2.0] - 2026-10-29

Security release. Upgrade if you rely on anchoring or checkpoints.

### Upgrading

- Verification is stricter, so a ledger that passed under 0.1.0 can now
  report invalid. This happens if its checkpoint chain forked through
  concurrent checkpoint jobs, if checkpoint rows were edited or deleted, or
  if the application appended its own `"checkpoint"` events. Those are real
  problems that 0.1.0 missed.
- Run `verify --check-anchors` and `verify_anchors` with the same bucket
  and prefix the anchors were written with. A missing bucket configuration
  now fails instead of passing.
- The `s3` extra needs `boto3>=1.35.2`. Injected clients need
  `list_objects_v2` as well as `put_object` and `get_object`.
- `LedgerWriter.append(event_type="checkpoint")` now raises.

### Security

- `verify_anchor` now locates the anchored object from its `AnchorConfig`
  (bucket, prefix) and the checkpoint range, and ignores the row's
  `anchor_uri`. A database superuser could previously repoint `anchor_uri`
  at a bucket they control and pass the check. Verify with the same bucket
  and prefix the anchors were written with.
- Anchors are write-once (`IfNoneMatch="*"`). Previously a forged checkpoint
  flipped back to `failed` would be re-anchored to the same key, and in a
  versioned Object Lock bucket the forged copy became the version
  `get_object` returns. Re-anchoring an unchanged checkpoint still succeeds.
  The `s3` extra now requires `boto3>=1.35.2`.
- `ledgerchain verify --check-anchors` (now `verify_anchors`) starts from a
  listing of the bucket instead of trusting `anchor_status`, which a
  superuser could flip to skip checkpoints. Every anchor must match a
  checkpoint row of exactly its range, so deleting, merging, or re-ranging
  anchored checkpoints is detected. Rows with no anchor are reported as
  `unanchored`; `anchor_status` can only make the check stricter. A missing
  bucket configuration now fails instead of passing. The S3 client needs
  `list_objects_v2` in addition to `put_object` and `get_object`.

- `verify_chain` now checks that checkpoints tile the ledger: each starts
  right after the previous one and carries its root in
  `prev_checkpoint_root`. Every `checkpoint` entry in the chain must also
  have a `ledger_checkpoint` row that agrees with it. The table has no
  immutability triggers, so the application role could previously delete or
  edit checkpoint rows undetected. A ledger whose checkpoint chain already
  forked (see the next item) now reports invalid, which is accurate.
- `LedgerWriter.append` rejects `event_type="checkpoint"`, which was
  documented as reserved but not enforced. The verifier now trusts every
  `checkpoint` entry as the record of a checkpoint row, so an application
  event of that type would make verification fail. Ledgers that already
  contain such application events will report invalid.

### Fixed

- `build_checkpoint` locks the head row for the whole build. Two concurrent
  checkpoint jobs could both cover the same range and fork the checkpoint
  chain. On SQLite, where `FOR UPDATE` is a no-op, the verifier now reports
  such a fork.
- `LedgerWriter.append` refreshes the locked head row instead of reusing a
  stale copy from the session's identity map. `build_checkpoint` failed with
  `IntegrityError` when another writer committed while it ran.

## [0.1.0] - 2026-10-18

First standalone release, extracted from a production decision-integrity
platform where the same code records HITL approvals, signed attestations,
guardrail verdicts, and correction dispatches.

### Added

- `LedgerWriter.append`: the single append path. Runs inside the caller's
  SQLAlchemy transaction, locks the head row, chains the entry, never commits.
- `verify_chain`: recomputes every payload hash and entry hash in a range,
  checks contiguity, checks the head row, and recomputes every checkpoint's
  Merkle root against the entries it covers.
- `build_checkpoint` and `merkle_root`: Merkle checkpoints over contiguous
  ranges, chained by `prev_checkpoint_root`, each also recorded as a ledger
  entry.
- `anchor_checkpoint`, `retry_failed_anchors`, `verify_anchor`: write a
  checkpoint's root to S3-compatible storage with Object Lock, retry failures,
  and read the anchored copy back as an independent witness.
- `install_immutability`: BEFORE UPDATE/DELETE triggers for PostgreSQL and
  SQLite so the application role cannot rewrite history even through a bug.
- `ledgerchain` CLI: `init-db`, `verify`, `checkpoint`, `anchor`.
- Canonical JSON (RFC 8785) via the `rfc8785` package; every hash in the
  system is computed over that exact byte form.

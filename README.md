# ledgerchain

A hash-chained, tamper-evident decision ledger on SQLAlchemy. Append-only
rows, a verifier that recomputes everything, Merkle checkpoints, and
external anchoring to object storage as an independent witness.

Built for one job: recording the determinations an AI-assisted system makes,
and the human approvals, verdicts, and corrections around them, in a form an
auditor can check without trusting the application. Extracted from a
production decision-integrity platform where this code records HITL
approvals, signed attestations, guardrail verdicts, and correction
dispatches.

No blockchain, no ledger database, no sidecar. Three tables in the
PostgreSQL or SQLite you already run, and about 1,300 lines of Python you
can read in an afternoon.

```
pip install ledgerchain          # core: sqlalchemy + rfc8785
pip install "ledgerchain[s3]"    # adds boto3 for checkpoint anchoring
```

The short background on why this exists and what it deliberately does not
do is in [docs/why-ledgerchain.md](docs/why-ledgerchain.md).

## What it guarantees

| Threat | Mechanism | Detected by |
|---|---|---|
| A payload is edited in place | `payload_sha256` over RFC 8785 canonical JSON | `verify_chain` names the seq |
| The actor or subject is rewritten | both are inside `entry_hash` (hash version 2) | `verify_chain` names the seq |
| A payload is quietly deleted | the only permitted update is a redaction, which must be recorded | `verify_chain` names the seq |
| A row is deleted or reordered | strictly contiguous `seq` within its chain, each `entry_hash` includes `str(seq)` | `verify_chain` names the seq after the gap |
| A whole named chain is deleted, or swapped for a new one | its creation and genesis hash are recorded in the shared chain | `verify_ledger`, or `verify_chain` on that chain |
| The head pointer is forged | `ledger_head` compared against the last recomputed hash | `verify_chain(head_valid=False)` |
| A checkpoint row is rewritten | Merkle root recomputed over the entries it covers | `verify_chain` marks `root_valid=False` |
| Two checkpoints cover the same range | unique indexes on each chain's `from_seq` and `to_seq` | the second insert fails; `verify_chain` also catches it if the indexes are dropped |
| The app role updates or deletes | BEFORE UPDATE/DELETE triggers raise, except for a payload redaction (and, on checkpoints, the anchor status) | the write fails |
| An anchor is overwritten or hidden in the bucket | verification lists object versions and reads the oldest | `verify_anchors` fails |
| A superuser rewrites the whole chain consistently | checkpoint roots anchored under Object Lock | `verify_anchor` compares the live row to the anchored copy |

What it does not do: sign entries (the chain proves integrity and order, not
authorship; sign payloads before appending if you need that), trust the
clock (timestamps are hashed as given), or order entries that sit on
different [chains](#chains). See `SECURITY.md`.

## Quickstart

```python
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import ledgerchain
from ledgerchain import LedgerWriter, verify_chain

engine = create_engine("sqlite:///ledger.db")
ledgerchain.create_all(engine)  # tables + append-only triggers
Session = sessionmaker(bind=engine)

with Session() as session:
    # Append inside the transaction that holds the state change the entry
    # documents. The writer flushes but never commits.
    entry = LedgerWriter.append(
        session,
        event_type="hitl.approval",
        payload={"claim_id": "c-17", "decision": "approve", "model_score": 0.91},
        actor={"kind": "human", "sub": "reviewer-42", "roles": ["approver"]},
        tenant_id="acme",
        subject_uri="/claims/c-17/decision",
    )
    session.commit()
    print(entry.seq, entry.entry_hash)  # 2 <64 hex chars>; seq 1 is genesis

with Session() as session:
    result = verify_chain(session)
    assert result.valid, result.reason
```

Tamper with it and the verifier tells you where:

```
$ sqlite3 ledger.db "DROP TRIGGER trg_decision_ledger_no_update;
                     UPDATE decision_ledger SET payload='{\"x\":1}' WHERE seq=2"
$ ledgerchain verify --database-url sqlite:///ledger.db
{
  "valid": false,
  "checked_entries": 2,
  "first_bad_seq": 2,
  "reason": "payload_sha256 mismatch: payload was modified",
  ...
}
$ echo $?
1
```

## How the chain is built

```
payload_sha256 = sha256( RFC8785({ "payload": payload, "salt": payload_salt }) )   # 32 random bytes per entry
entry_hash     = sha256( RFC8785([ "ledgerchain/v2", prev_hash, payload_sha256, seq,
                                   event_type, ts_rfc3339_utc, tenant_id, actor, subject_uri ]) )
```

- `seq` is assigned by the writer under a `SELECT ... FOR UPDATE` on the
  single `ledger_head` row, so it is known before insert and concurrent
  appends serialize. On SQLite this degrades to the file writer lock.
- The genesis entry (`seq=1`, `event_type="genesis"`) chains from
  `"0" * 64`. The writer creates it lazily on the first append.
- Every digest is a full 64-hex string. Nothing is truncated anywhere.
- Each row records its `hash_version`. Rows written by 0.1 and 0.2 are
  version 1, which joined fields with newlines and did not cover `actor`
  or `subject_uri`. They still verify, and the version can only move
  forward along the chain, so a row cannot be rewritten back to version 1.
- `event_type` is yours to define. Only `"genesis"` is reserved;
  `"checkpoint"` is what `build_checkpoint` writes.

## Chains

By default every entry goes on one shared chain. Each append locks that
chain's head until the caller's transaction commits, so appends run one at
a time across all tenants. That is the strongest record, one total order,
and it is fine at back-office volumes.

When one tenant's slow transaction must not hold up another's, give
entries a chain of their own:

```python
LedgerWriter.append(session, ..., tenant_id="acme", chain_id="acme")
```

A named chain has its own `seq` starting at 1, its own head lock, and its
own checkpoints and anchors. Appends to different chains do not wait for
each other. `chain_id` is any string you choose, up to 255 characters; the
tenant id is the usual choice. The shared chain is `chain_id=""`.

What you give up, and what covers it:

- **Order across chains.** Entries on different chains have no provable
  order between them; only their timestamps relate them, and those are not
  trusted. Keep events whose relative order matters on one chain.
- **A chain can disappear without leaving a gap in another.** So the first
  append to a new chain also writes a `ledger.chain` entry to the shared chain,
  naming it and its genesis hash. `verify_ledger` checks every chain and
  fails if a recorded chain is gone or starts with a different genesis, or
  if a chain exists that was never recorded.
- **Each chain's tail needs its own witness.** Truncating one chain's
  latest entries touches no other chain. As with the shared chain, an
  anchor or a `--state-file` watermark is what catches that, so checkpoint
  and anchor every chain (`ledgerchain checkpoint --all-chains --anchor`).

```python
from ledgerchain import verify_chain, verify_ledger

verify_chain(session)  # the shared chain only
verify_chain(session, chain_id="acme")  # one named chain; an unknown name is invalid
verify_ledger(session)  # every chain, and that none is missing or unrecorded
```

`redact`, `build_checkpoint` and `verify_anchors` take `chain_id` too, and
`seq` always counts within a chain. The first append to a new chain takes
the shared lock once, to write its record. A transaction that appends to
several chains holds each one's lock until it commits: append to them in
the same order everywhere, or two such transactions can deadlock.

## Erasing personal data

Payloads are permanent unless redacted. When a data-subject request
requires erasing one:

```python
LedgerWriter.redact(
    session,
    seq,
    actor={"kind": "human", "sub": "dpo-1"},
    tenant_id="acme",
    reason="GDPR art. 17 request #42",
)
session.commit()
```

This sets the payload to JSON null and deletes its salt. Every hashed
column is untouched, so the chain, checkpoints and anchors keep verifying.
A `redaction` entry records the seq, the reason and who asked.
`verify_chain(...).redacted` lists erased seqs, and verification fails on
any payload that was removed without that record. Deciding who may redact
is your application's job.

Only the payload can be erased. `actor`, `subject_uri`, `event_type`,
`tenant_id` and the `reason` you pass are hashed into the chain and
permanent, and a redaction entry cannot itself be redacted. Keep personal
data out of all of them: use pseudonymous IDs for actors and subjects
(`/claims/c-17`, not `/users/jane@example.com`) and a ticket number, not a
name, as the reason. Personal data belongs in the payload, or behind an ID
that resolves to a table you can delete from.

The per-entry salt is what makes the erasure real. Without it, the
`payload_sha256` left behind could be brute-forced back to a
low-entropy payload such as a national ID number. Rows written before 0.3
have no salt; a guessable payload in one of them may still be recoverable
from its hash after redaction.

## Checkpoints and anchoring

```python
from ledgerchain import AnchorConfig, anchor_checkpoint, build_checkpoint, verify_anchor

with Session() as session:
    result = build_checkpoint(session)  # Merkle root over new entries
    cp = result.checkpoint  # None if nothing new; see skipped_reason

    config = AnchorConfig(bucket="ledger-anchors", endpoint_url="http://minio:9000")
    anchor_checkpoint(session, cp, config=config)  # never raises; failed => retried later
    assert cp.anchor_status == "anchored"

    report = verify_anchor(cp, config=config)  # reads the object back and compares
    assert report.ok
```

A checkpoint covers `(last_checkpoint.to_seq, head.last_seq]` of one chain,
is chained to that chain's previous checkpoint via `prev_checkpoint_root`,
and is itself appended to the chain. Anchoring writes
`{from_seq, to_seq, merkle_root, ts, prev_checkpoint_root}` to
`s3://<bucket>/<prefix><from>-<to>.json` with Object Lock in COMPLIANCE mode
by default. A named chain's anchors go under
`<prefix>chains/<percent-encoded chain_id>/` and carry `chain_id` in the
payload; pass `chain_id=` to `build_checkpoint`. Run `retry_failed_anchors`
from a periodic job; storage outages self-heal.

Two jobs cannot checkpoint the same range. On PostgreSQL the second waits
for the head lock and then finds nothing new. On SQLite, which has no row
lock, a unique index rejects the second row: that job is rolled back and
returns `skipped_reason` (or raises `CheckpointConflictError` when called
with `commit=False`).

Configuration can also come from the environment via `AnchorConfig.from_env()`:
`LEDGER_ANCHOR_BUCKET`, `LEDGER_ANCHOR_PREFIX`, `LEDGER_ANCHOR_ENDPOINT_URL`,
`LEDGER_ANCHOR_OBJECT_LOCK_MODE` (set to an empty string to disable Object
Lock on buckets without it).

The S3 client is injectable: anything with `put_object(**kw)`,
`get_object(Bucket=, Key=, VersionId=)` and `list_object_versions(**kw)`.
Verification checks each checkpoint against the oldest version of its
anchor. It fails if an anchor key was overwritten or hidden behind a delete
marker, which Object Lock does not prevent. On AWS, give the verifying role
`s3:ListBucketVersions` and `s3:GetObjectVersion`. The test suite uses an in-memory fake and never
touches the network.

## CLI

```
ledgerchain init-db    --database-url postgresql://...   # tables + triggers
ledgerchain upgrade-db --database-url ...                # schema of an earlier release -> this one
ledgerchain verify     --database-url ... [--chain-id NAME] [--from-seq N --to-seq M] [--check-anchors]
ledgerchain verify     --database-url ... [--chain-id NAME] --state-file PATH [--check-anchors]   # only what is new
ledgerchain verify     --database-url ... --all-chains [--check-anchors]   # every chain, in full
ledgerchain checkpoint --database-url ... [--chain-id NAME | --all-chains] [--anchor]
ledgerchain anchor     --database-url ... [--limit 20]   # retry pending/failed, all chains
```

`verify` prints JSON and exits 1 on any failure, so it drops into cron or
CI. `--database-url` falls back to `LEDGER_DATABASE_URL`, then
`DATABASE_URL`. `python -m ledgerchain` works too.

Without `--chain-id`, `verify` and `checkpoint` work on the shared chain
only. If you use named chains, a plain `verify` passing says nothing about
them; its output lists them under `other_chains` as a reminder. Run
`verify --all-chains` to check everything. With `--check-anchors` it also
lists the bucket for anchors of chains the database no longer knows.

### Verifying only what is new

A full verify reads every entry. For a frequent job, `--state-file` keeps a
watermark, the seq and hash of the last entry that verified, and the next
run starts right after it. A state file belongs to one chain: use one file
per `--chain-id`. `--all-chains` is always a full verify.

```
$ ledgerchain verify --database-url ... --state-file /var/lib/audit/ledger.json
{ "valid": true, "checked_entries": 12, "from_seq": 4088, "last_seq": 4099, ... }
```

The first run, with no file yet, is a full verify. A run that fails leaves
the file as it was, so the next run fails too, and so does a file that
cannot be read. Nothing is skipped silently. A resumed run fails if:

- the entry at the watermark no longer has the saved hash: history was
  rewritten and re-chained behind it;
- that entry is gone: the ledger was truncated, or restored from an older
  backup;
- anything from the watermark to the head fails the usual checks, including
  a checkpoint whose entry is new even when the entries it covers are not.

Keep the file where the database's writers cannot reach it. It is the one
thing a resumed run trusts that the database cannot rewrite.

With `--check-anchors`, the file also records how far anchors have been
read back and matched (`anchors_through`). A checkpoint that had no anchor
yet when the watermark passed it is checked again on every run until its
anchor verifies. A `--check-anchors` run starts right after the last
verified anchor, not at the watermark: everything past that point has no
outside witness yet, so it is walked again, and a checkpoint row is
checked against rehashed entries before it is compared with its anchor. A
late or forged anchor is not missed. The run is as long as the stretch of
ledger without a verified anchor, so keep anchoring healthy: `anchors` in
the output shows which checkpoints are `unanchored`.

A resumed run does not read entries before the watermark again. A payload
edited or nulled there, with its `entry_hash` left alone, goes unseen until
a full verify. Anchors before the last verified one are not read again
either, so one overwritten afterwards also waits for a full verify. Run a full
`ledgerchain verify --check-anchors` on a slower schedule as well.

In the library, the same thing is two arguments and two result fields:

```python
first = verify_chain(session)  # store first.last_seq and first.last_hash outside the database
later = verify_chain(session, from_seq=first.last_seq + 1, pin=(first.last_seq, first.last_hash))
```

## Fitting it into an existing app

**Schema.** The models live on their own declarative base. In Alembic:

```python
# env.py
import ledgerchain

target_metadata = [app_metadata, ledgerchain.metadata]

# in the migration that creates the tables
from ledgerchain import install_immutability


def upgrade():
    ...  # autogenerated create_table calls
    install_immutability(op.get_bind())
```

Table names are `decision_ledger`, `ledger_head`, `ledger_checkpoint`.

Upgrading from 0.3 or 0.4 to 0.5 changes two primary keys, which
autogenerate will not write for you. Call `upgrade_schema` from a
migration, or run `ledgerchain upgrade-db`. Stop writers and take a backup
first; see the 0.5.0 entry in `CHANGELOG.md`.

```python
from ledgerchain import upgrade_schema


def upgrade():
    upgrade_schema(op.get_bind())  # idempotent; reinstalls the triggers if they were there
```

Upgrading from 0.2.x adds two columns. Existing rows default to hash
version 1, and neither statement fires row triggers. Then re-run
`install_immutability`, which is idempotent, to replace the triggers:

```sql
ALTER TABLE decision_ledger ADD COLUMN hash_version SMALLINT NOT NULL DEFAULT 1;
ALTER TABLE decision_ledger ADD COLUMN payload_salt CHAR(64);
```

**Writes.** Call `LedgerWriter.append` inside the same session and
transaction as the state change you are recording, then commit once. If
the state lives in a different database, use a transactional outbox on that
side and relay into the ledger; the outbox row is the evidence that a relay
is pending.

**Reads.** Expose `verify_chain(...).to_dict()` behind whatever auth your
auditors use, and page `DecisionLedgerEntry` by `subject_uri` or
`event_type` for receipts. There is no write endpoint to expose.

**Workers.** Schedule `build_checkpoint` hourly and `retry_failed_anchors`
every few minutes, or run the CLI from cron.

## Design notes

- Canonical JSON is delegated to the [`rfc8785`](https://pypi.org/project/rfc8785/)
  package. Number formatting and key ordering are easy to get subtly wrong
  and every hash depends on them.
- The Merkle tree promotes an odd node unchanged rather than duplicating it,
  which avoids the second-preimage weakness of the duplicate-last-node
  variant.
- `anchor_checkpoint` and `verify_anchor` never raise. Anchoring is
  eventually consistent on purpose; the chain is already tamper-evident
  without it.
- Hashing cost is microseconds per entry. The head-row lock serializes
  appends to a chain, which is fine at back-office determination volumes.
  If you need more, give each tenant its own [chain](#chains).

## Development

```
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
ruff check . && mypy && pytest
```

The suite runs on in-memory and file-backed SQLite and needs no services.
The PostgreSQL tests run when `LEDGERCHAIN_TEST_DATABASE_URL` points at a
database they may create schemas in; CI and the release workflow both
provide one.

Supported databases are PostgreSQL and SQLite. `create_all` refuses other
dialects rather than create a ledger without its immutability triggers;
MySQL does not accept the schema as is.

## Releasing

1. Bump `version` in `pyproject.toml` and add a `CHANGELOG.md` entry.
2. Commit, then publish a GitHub release whose tag is `vX.Y.Z` (a bare
   `X.Y.Z` also works) targeting `main`, or push such a tag by hand. The
   release workflow checks the tag against the version, re-runs the suite,
   builds, and publishes to PyPI through trusted publishing (no stored
   token). A release saved as a draft creates no tag and runs nothing.

## Provenance

Extracted from `mpointer/rmfx-v2` (`packages/ledgerchain`), where the same
code is consumed by the application that produced it. The history here is
the `git subtree split` of that directory.

## License

MIT.

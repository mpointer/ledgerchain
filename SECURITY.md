# Security policy

## What this library does and does not defend against

`ledgerchain` makes a ledger tamper-evident, not tamper-proof.

- A row edited, deleted, or reordered by anyone who lacks the ability to
  rewrite the entire chain is detected by `verify_chain`, which names the
  first bad sequence number.
- The immutability triggers stop the application database role from
  updating or deleting ledger rows, including through application bugs.
  The one exception is a redaction, which erases a payload and must be
  recorded by a `redaction` entry, or `verify_chain` fails. The entries
  ledgerchain writes itself (`genesis`, `ledger.chain`, `checkpoint`, `redaction`)
  cannot be redacted at all. That entry
  names the actor who asked. Deciding who may redact is the application's
  job. Only payload content can be erased: `actor`, `subject_uri`,
  `event_type`, `tenant_id` and the redaction reason are permanent, so keep
  personal data out of them.
- A fully privileged database administrator can drop the triggers and
  rewrite the whole chain consistently. That is what checkpoint anchoring
  is for: a Merkle root written to object storage under Object Lock is an
  independent witness, and `verify_anchor` compares the live chain against
  it. Anchoring is eventually consistent by design, so the window between a
  checkpoint and its anchor is not covered.
- Incremental verification (`verify --state-file`, or `verify_chain` with
  `pin`) checks only entries after its watermark, and pins
  the watermark entry's hash so a re-chained history is caught. It does
  not read earlier entries again, or anchors before the last verified one. A full
  verify is still needed on a schedule.
- Named chains (`chain_id`) trade order for concurrency. Entries on
  different chains have no provable order between them. Each chain's
  creation and genesis hash are recorded in the shared chain, so
  `verify_ledger` (`verify --all-chains`) detects a chain that was deleted
  whole, swapped for a new one, or never recorded. `verify_chain` and a
  plain `verify` check one chain and say nothing about the others. The
  latest entries of a chain can be truncated without touching any other
  chain; as on the shared chain, only an anchor or a watermark kept outside
  the database catches that, so anchor every chain.
  `verify --all-chains --check-anchors` also fails when the bucket holds
  anchors for a chain the database no longer has.
- The unique indexes on `ledger_checkpoint` stop two jobs from recording
  the same range. Someone who can drop them can still insert a forked row,
  which `verify_chain` reports.
- Entries are not signed. The chain proves integrity and order, not
  authorship. Sign the payloads you care about before appending them.
- Timestamps come from the application clock and are hashed as given. A
  hostile application clock can backdate an entry at write time; the chain
  still fixes its order relative to every other entry on the same chain.

## Supported versions

Only the latest minor release receives fixes.

## Reporting a vulnerability

Email mpointer@gmail.com with "ledgerchain security" in the subject. Do not
open a public issue for an unpatched vulnerability. You will get an
acknowledgement within five business days. Coordinated disclosure is
preferred: a fix and a release first, then a public advisory crediting the
reporter.

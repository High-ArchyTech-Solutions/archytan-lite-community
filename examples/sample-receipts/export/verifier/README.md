# verify-receipt-chain

A standalone checker for exports made by `archytan-lite --export-chain`: an
Archytan Lite gate's decision log, with a manifest the gate signed when the
export was made.

This directory depends on nothing else in the Archytan Lite repository and
nothing outside the Go standard library. If you were handed an export folder
and the gate's public key, this is everything you need to check it. You do
not need Archytan Lite, SQLite, or access to the gate.

## Build

Go 1.27 or newer, which has ML-DSA in its standard library:

```sh
go build -o verify-receipt-chain .
```

`go.mod` names go1.27.5 as its toolchain, so a go command older than that
fetches go1.27.5 first and builds with it (Go's normal toolchain switching),
which keeps the standard library's security fixes in the verifier you run.
Without network access, `GOTOOLCHAIN=local go build -o verify-receipt-chain .`
builds with the Go you have.

## Run

```sh
./verify-receipt-chain --export <export folder> --trusted-keys <hex,hex,...>
```

`--trusted-keys` takes the gate's public key, plus every retired key that
signed receipts before a key rotation. Get them from the gate's operator
through a channel you trust. The manifest lists the keys its operator used,
as a convenience for comparison, but a check that trusted keys shipped
alongside the data it checks would prove nothing.

If the gate mints version 3 receipts, it also signs with an ML-DSA-87 key
(post-quantum). Add `--trusted-pq-keys <file>` with that key's public half
as a PEM file, from the operator, plus any retired ML-DSA keys:

```sh
./verify-receipt-chain --export <export folder> --trusted-keys <hex> --trusted-pq-keys gate-pq.pub.pem
```

Without it, an export holding version 3 receipts is refused rather than
half checked.

Exit code `0` means all of this held:

- `manifest.json` was signed, byte for byte, by one of your trusted keys,
  and names that key as the gate's; for a version 3 manifest, it was also
  signed by one of your trusted ML-DSA keys (`manifest.pq.sig`), and names
  that key as the gate's ML-DSA key;
- `receipts.json` is exactly the file the manifest describes (its SHA-256
  matches);
- every receipt's fields hash to its signed `intent_hash`, every signature
  verifies under a trusted key (both signatures, for a version 3 receipt),
  and every chain link recomputes from the first receipt forward with no
  gaps;
- the number of receipts and the final chain hash match the manifest;
- `checkpoints.json` is exactly the file the manifest describes, and with
  `--checkpoint-keys` every checkpoint in it, and in any file you pass with
  `--checkpoints`, verifies and agrees with the log (see
  [Checkpoints](#checkpoints)).

It also reports the decisions, and for version 2 receipts the policy file
each one was decided under (by SHA-256) and how many refusals observe mode
let through.

Otherwise it exits non-zero and says what failed and where: which file, or
which receipt (`chain BROKEN at seq N`) and why. When `receipts.json` matches
the manifest but the chain is broken, the damage was already in the gate's
database when the export was made, and the message says so.

## Checking that nothing was cut from the end

A hash chain proves nothing was altered among the receipts present, but a
log cut short before an export was made looks like a shorter valid log.
Keep `manifest.json` and `manifest.sig` from every export you receive. When
the next one arrives, pass the folder holding the earlier pair:

```sh
./verify-receipt-chain --export <new export> --trusted-keys <keys> --previous <earlier export>
```

The new log must then contain the earlier one unchanged: the receipt at the
earlier count must carry the earlier chain tip. Each chain hash commits to
every receipt before it, so that single comparison covers all of them.

## Checkpoints

An operator can have the gate sign its chain's tip, every so many receipts
or minutes, with a key held in a KMS or HSM that the gate host can't copy.
Each of these checkpoints says "the chain reached this chain hash at this
seq". `checkpoints.json` holds the log's checkpoints, and the manifest
records its SHA-256.

To check them, get the checkpoint public key as a PEM file from the
operator, or better, straight from the KMS (`aws kms get-public-key`, for
example), and pass it:

```sh
./verify-receipt-chain --export <export folder> --trusted-keys <keys> --checkpoint-keys checkpoint.pub.pem
```

After a key rotation, pass every checkpoint key, comma-separated or with the
flag repeated. Each checkpoint must verify, over its exact statement bytes,
under the key it names, name one of your trusted gate keys, and cover a
receipt in this log with the chain hash it signed. Without
`--checkpoint-keys` the verifier only counts them.

Checkpoints in the gate's own database can be deleted or replaced by
whoever controls the gate host. The copies that settle a dispute are the
ones kept elsewhere: the gate logs one line for every checkpoint it makes,
so your log pipeline holds copies the gate host can't take back. Pass that
log, or an earlier export's `checkpoints.json`, with `--checkpoints`
(repeatable):

```sh
./verify-receipt-chain --export <export folder> --trusted-keys <keys> \
  --checkpoint-keys checkpoint.pub.pem --checkpoints gate.log
```

Every checkpoint in those files is checked the same way, and then against
this log:

- one that covers a receipt in this log must carry that receipt's chain
  hash; if it doesn't, the log was rewritten after the checkpoint was made;
- one that covers a receipt beyond this log's end and was made before the
  export read the log (the manifest's `receipts_read_at`) means receipts
  were removed from the end, or that the export was made from a copy of the
  database older than the checkpoint, which an export of the live gate
  never is;
- one made after that is reported as beyond this export.

The log can be in any form Go's `log/slog` writes (the default logger the
gate uses, text or JSON), with other lines mixed in. Lines are read as
logged; a checkpoint line cut short fails the check rather than being
skipped.

What this establishes: the checkpoint key can't leave the KMS, so rewriting
the log behind a checkpoint takes live use of that key during a compromise.
Every such use lands in the KMS's own audit log, and checkpoints made before
the rewrite and kept off the gate host contradict it.

## Countersigning with a security key

A KMS checkpoint is signed by a key the gate host can't copy, but it is
signed automatically. Whoever can make the KMS sign something can have it
sign anything. A countersignature adds a person. The witness plugs a FIDO2
security key into their own machine, the verifier checks the whole export
first, and then the key signs the same statement a KMS checkpoint carries:
"this gate's chain reached this chain hash at this seq". The key signs only
when someone touches it and its holder has entered the PIN or used the
fingerprint, and both facts are inside the signature. Malware on the gate
host has no such key to touch and can't produce those facts, and this
verifier refuses a countersignature that lacks either.

There are three commands.

**Enroll the key, once.**

```sh
./verify-receipt-chain --witness-enroll alice.witness-key.json --witness-name "Alice Example"
```

This serves one page on `127.0.0.1` and opens it in the default browser.
Press the button and touch the key twice: once to make a new credential on
it, once to prove it signs. With `--witness-no-browser` the verifier prints
the page's address instead of opening it. The file it writes holds the
public half of the credential and nothing secret. The private key never
leaves the security key. An existing file is never overwritten.

**Countersign a log.**

```sh
./verify-receipt-chain --export <export folder> --trusted-keys <keys> \
  --witness-sign alice.witness-key.json --witness-log alice-countersignatures.log
```

The verifier runs every check on the export and stops at the first failure,
before the key is asked for anything. When they all pass it prints the gate,
the last seq and its chain hash, and shows the same facts on the page.
Compare them, press the button and touch the key. The signed checkpoint is
appended to the witness log as one line, in the form the gate logs its own
checkpoints. If that file already exists, its earlier countersignatures are
checked against this log first, so a log rewritten behind something you
already signed stops there and the key is never touched.

**Check countersignatures.**

```sh
./verify-receipt-chain --export <export folder> --trusted-keys <keys> \
  --witness-keys alice.witness-key.json --checkpoints alice-countersignatures.log
```

Each line must verify under the witness key, name one of your trusted gate
keys and agree with the log, by the same rules as any checkpoint kept
elsewhere. The report names the witness and the key id. With only
`--witness-keys`, the KMS checkpoints inside the export are counted and not
checked; add `--checkpoint-keys` to check both kinds. A key is a witness key
or a checkpoint key, never both, and the verifier stops if one file of each
holds the same key. That rule is what keeps a KMS key from standing in for a
person's touch.

**Where the witness's file lives.** Keep it with the witness, off the gate
host and out of reach of the gate's operator. It is the copy that settles a
dispute: whoever controls the gate can delete the checkpoints in its
database, and can't delete a file they don't hold. Give the auditor a copy
of the witness key file, obtained from the witness. A key file that came
from the gate host proves nothing.

**The use counter.** A security key counts its signatures, and the count is
inside what it signs. Down one file, in the order written, a key's counter
must rise. A line whose counter repeats or falls means the key was copied or
the file's lines were reordered, and the check fails. Signing refuses a
counter that isn't above the last one in your file. Some keys always report
0 and keep no counter. For those the rule has nothing to compare, and the
touch and holder check still hold.

**Building without it.** `go build -tags nowitness -o verify-receipt-chain .`
leaves out the ceremonies. That build never opens a socket or starts a
browser, has no `--witness-enroll`, `--witness-sign`, `--witness-log`,
`--witness-name` or `--witness-no-browser`, and still checks
countersignatures with `--witness-keys`, since that only reads files.

What this establishes and what it doesn't:

- The witness signs what their own machine verified. The countersignature
  is as good as that machine and the verifier build running on it.
- Enrollment trusts the browser on the witness's machine to report the
  new public key. The verifier checks that the key then signs a fresh
  message correctly, with a touch and a holder check. The key's attestation
  is kept in the key file as it came and this verifier doesn't check it, so
  the file doesn't prove the make or model of the key.
- The relying party is `localhost`, so another program on the witness's
  machine can ask the key for a signature too. Each request still takes a
  touch and the holder's PIN or fingerprint, and a signature counts as a
  checkpoint only if it is over a checkpoint statement for a trusted gate.
  Touch the key only for a ceremony you started.
- The time in a countersignature comes from the witness's machine, and the
  check for a log cut short compares that time with the time an export was
  read. Keep that machine's clock right. The verifier refuses to
  countersign with a clock that reads earlier than the export it covers; it
  can't tell when a clock runs ahead.
- It can't run unattended. It adds to the automatic checkpoint and can't
  replace it: between two countersignatures, the KMS checkpoint is the only
  one.

## Receipt versions

Gates since Archytan Lite 2.4 mint version 2 receipts. Besides the decision
and what it was about, a v2 receipt signs what it was decided under: the
SHA-256 of the policy file and of the callers file in force, the credential
that asked, the resource's tenant, the gate's mode and whether observe mode
turned a refusal into an ALLOW, the caller's W3C trace id, and the receipt's
own id, instance, trace id and time. A log written across an upgrade holds v1
receipts followed by v2 ones, and each is checked by its own rules under its
own signature tag. A v1 receipt that carries any v2 field is reported as
damaged, since its signature covers none of them.

Gates set to `ARCHYTAN_LITE_RECEIPT_VERSION=3` (Archytan Lite 2.11 and
later) mint version 3 receipts: the v2 payload with `pq_algorithm` added,
signed under a new tag by the gate's Ed25519 key and by its ML-DSA-87 key
(FIPS 204). Both must verify. A v3 receipt's chain link covers both
signatures, so a checkpoint over the tip covers them too. A v3 receipt
relabelled as v2, or a v2 receipt that gained an ML-DSA signature, is
reported as damaged. A v3 receipt in an export whose manifest isn't
version 3 is refused.

This verifier reads both `receipts.json` layouts: `archytan-lite-receipts-v2`
(every stored column, `receipt_version` included) and the earlier
`archytan-lite-receipts-v1`, so an older export can still be checked or
passed as `--previous`.

## What the receipts do not show

- **The mode and identity model of a v1 receipt.** In observe mode a request
  the policy would block is recorded as ALLOW, and with a shared secret the
  role comes from the request, unverified. A v2 receipt records both; for v1
  receipts, the manifest's `declared_mode` and `declared_auth_mode` are what
  the exporting environment was configured with, which the receipts can't
  confirm.
- **What happened next.** A receipt records a decision. It does not show
  whether the caller then acted on it.

## Why this is a separate module

It deliberately repeats a few things that also live in Archytan Lite's
`internal/crypto`, `internal/receipt` and `internal/checkpoint` packages: the
domain-separation tags, the shape of the signed intent payloads and of a
checkpoint statement, the chain-hash formula, and checkpoint signature
verification. A verifier that imported the product it checks would only
show that the product agrees with itself. Lite's own tests keep the two in
step by building this verifier from a real export and running it against
that export, and `go test ./...` here checks the intent payloads and the
checkpoint signatures against the test vectors Lite publishes.

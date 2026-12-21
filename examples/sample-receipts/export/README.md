# Archytan Lite decision log export

Exported 2026-12-21T22:34:49Z from urn:archytan-lite:instance:sample: 4 receipt(s).

This folder is a copy of an Archytan Lite gate's receipts log: every
authorization decision the gate made, ALLOW and BLOCK, exactly as it stored
them. You can check it yourself without Archytan Lite, without SQLite and
without access to the gate.

| File | What it is |
|---|---|
| `receipts.json` | Every receipt in the log, in order. |
| `checkpoints.json` | The log's checkpoints: statements that the chain reached a given receipt, each signed with the operator's checkpoint key, a KMS or HSM key the gate host can't copy. |
| `manifest.json` | The gate's statement about this export: its public key, the receipt count, the final chain hash, the SHA-256 of `receipts.json`, of `checkpoints.json` and of its policy file, and the mode and caller-identity model it was configured with. |
| `manifest.sig` | The gate's Ed25519 signature over `manifest.json` exactly as written. Any edit to that file, line endings included, breaks it. |
| `manifest.pq.sig` | When the gate has an ML-DSA-87 key: its post-quantum signature over the same bytes. |
| `verifier/` | Source of `verify-receipt-chain`, a standalone checker that uses only Go's standard library. |

## Check it

Get the gate's public key from its operator through a channel you trust.
This export was signed with:

    7b1f563ca36669ef192b065b8971639db67f1d082f12a5004ad8fb1b5d5f11d4

Confirm that matches what the operator gave you, then, with Go 1.27 or newer:

    cd verifier
    go build -o verify-receipt-chain .
    ./verify-receipt-chain --export .. --trusted-keys <the key you obtained>

If the gate's key was ever rotated, pass every key that signed receipts in
this log, comma-separated. `manifest.json` lists the keys the operator
used, for comparison only: take them from the operator, not from this folder.
See `verifier/README.md` for exactly what a passing check establishes,
and for `--previous`, which checks that a later export extends this one.

## Keep the manifest

Keep `manifest.json` and `manifest.sig` after you are done with the rest.
A log cut short before a later export would look like a shorter, valid log;
checking the later export with `--previous` pointed at this folder
catches that.

## Handle with care

`receipts.json` holds resource ids, actor ids, roles and idempotency
keys exactly as the gate recorded them. They cannot be removed or masked
without breaking the hashes that make the log verifiable. Share this export
only with people entitled to see that data.

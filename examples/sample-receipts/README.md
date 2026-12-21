# Sample receipts: a credit line and an auto claim

[Leer en español](README.es.md)

These are real receipts from the published Archytan Lite 2.11.0 image
(`ghcr.io/high-archytech-solutions/archytan-lite@sha256:edfde8d6457da01f0ed7f8fbc1b1be6e4fd537759234df6149a3c1950449752b`),
made by [make-sample.sh](make-sample.sh) on 21 December 2026. The agents,
the customer, the claim and the supervisor are made up. You can check every
signature yourself, without talking to us and without running the gate.

## What happened

| # | Who asked | What | Decision |
|---|---|---|---|
| 1 | `credit-agent`, an AI agent | Set the initial credit line for `customer-48213` | **ALLOW** |
| 2 | The same agent | Raise that credit line, which its role may not do | **BLOCK** |
| 3 | `claims-agent`, an AI agent | Pay auto claim `AUTO-2026-1187` | **HOLD**: the policy makes this action wait for a claims supervisor |
| 4 | `claims-supervisor`, on her own credential | Approve the payment | **ALLOW**, naming `laura.mendez@insurer.example` |

The policy behind these decisions is [policy.json](policy.json), three rules
long. Each agent's role comes from its credential
([callers.json](callers.json) holds only hashes of the credentials), so an
agent can't claim a role it doesn't hold. The refusal in row 2 is signed and
chained like every other decision. Nothing can act on the HOLD in row 3:
the payment gets its single-use capability only after the approval in row 4.

## What a receipt says

Receipt 4, the approval, from [export/receipts.json](export/receipts.json):

```json
{
  "seq": 4,
  "action": "claim.pay",
  "resource_type": "claim",
  "resource_id": "AUTO-2026-1187",
  "actor_uid": "laura.mendez@insurer.example",
  "actor_role": "claims_supervisor",
  "caller_id": "claims-supervisor",
  "decision": "ALLOW",
  "idempotency_key": "hold:rcpt_205f0eaa30daf5dcd05e17b4945cdb44",
  "mode": "enforce",
  "policy_sha256": "166075c3b16543e3bf092c2a1523bbf68c41f7c08c8c4f656f0e52b0b18af10c",
  "created_at": "2026-12-21T22:34:48.53760076Z",
  "signature": "9f458aa6164b69a1...",
  "chain_hash": "95728da71100a742..."
}
```

| Field | What it tells you |
|---|---|
| `action`, `resource_id` | What was decided, and on what |
| `actor_uid`, `actor_role`, `caller_id` | Who approved, in which role, with which credential |
| `decision`, `mode` | The answer, and the gate's mode: `enforce` means the policy was applied |
| `idempotency_key` | `hold:` and the id of receipt 3, the HOLD this approval resolves |
| `policy_sha256` | The SHA-256 of the policy file the decision was made under |
| `signature` | The gate's Ed25519 signature over all of the above |
| `chain_hash` | Links this receipt to the one before it, so removing or reordering a receipt breaks every link after it |

## Check it yourself

You need Docker. This builds the verifier that comes with the export from
its source and runs it in a throwaway Go container:

```sh
git clone https://github.com/High-ArchyTech-Solutions/archytan-lite-community.git
cd archytan-lite-community/examples/sample-receipts
docker run --rm -v "$PWD/export:/x" -w /x/verifier golang:1.27.5-alpine \
  go run . --export .. --trusted-keys "$(cat public-key.txt)"
```

In Windows PowerShell, from the same folder:

```powershell
docker run --rm -v "${PWD}\export:/x" -w /x/verifier golang:1.27.5-alpine go run . --export .. --trusted-keys (Get-Content public-key.txt)
```

With Go 1.27 or newer installed, `cd export/verifier` and run
`go run . --export .. --trusted-keys <the key in public-key.txt>`.

You should see:

```text
manifest OK: signed by trusted key 7b1f563ca36669ef192b065b8971639db67f1d082f12a5004ad8fb1b5d5f11d4
  exported 2026-12-21T22:34:49Z from urn:archytan-lite:instance:sample
  declared mode: enforce; declared caller identity: bound
  policy file SHA-256 at export: 166075c3b16543e3bf092c2a1523bbf68c41f7c08c8c4f656f0e52b0b18af10c
receipts OK: receipts.json is the file the manifest describes
chain OK: 4 receipt(s) verified, unbroken from genesis; count and chain tip match the manifest
  decisions: ALLOW 2, BLOCK 1, HOLD 1
  receipt versions: v1 0, v2 4
  decided under policy 166075c3b16543e3bf092c2a1523bbf68c41f7c08c8c4f656f0e52b0b18af10c: ALLOW 2, BLOCK 1, HOLD 1
checkpoints: none in this export
```

The policy file's own hash matches the one every receipt names:
`sha256sum policy.json`, or `(Get-FileHash policy.json).Hash.ToLower()` in
PowerShell, prints `166075c3...`.

## Now change one

Open `export/receipts.json`, change receipt 2's `"decision":"BLOCK"` to
`"decision":"ALLOW"`, save, and run the check again. It stops:

```text
verify-receipt-chain: receipts.json does not match the SHA-256 in the signed manifest: the file was altered or replaced after it was exported
```

Rewriting the manifest to match takes the gate's private key, which isn't
here. Each receipt's own signature also covers its decision, so the edited
receipt would fail its signature check too. Undo the edit with
`git checkout -- export`.

## What this sample doesn't show

- **The key is published next to the receipts.** That shows the receipts
  haven't changed since this demo gate signed them. In your own deployment
  the signing key is yours, and an auditor takes the public key from you
  directly, never from the folder they're checking.
- **A receipt records the gate's decision.** It doesn't prove the agent then
  acted. That's the job of the single-use capability an ALLOW carries: the
  system that pays the claim redeems it right before paying, and a second
  redemption is refused.
- **The approver's name is what the approving system sends.** The gate
  authenticates the credential (`claims-supervisor`), not the person. Give
  each approver their own credential when the record has to name someone
  you can hold to it.
- **One export can't show receipts cut off the end.** Keep each export's
  `manifest.json` and `manifest.sig` and check the next one with
  `--previous` ([verifier README](export/verifier/README.md)), or have the
  gate sign [checkpoints](../../README.md#checkpoints) with a key it can't
  copy.
- **These are version 2 receipts, signed with Ed25519.** Archytan Lite
  2.11.0 can also sign every receipt with ML-DSA-87, a post-quantum
  signature, when it's given an ML-DSA key. This sample doesn't use one.

## Make your own

`bash make-sample.sh` repeats all of this with a new signing key and writes
the result to `out/`. It needs Docker, curl and Python 3.

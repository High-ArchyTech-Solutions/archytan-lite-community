# Archytan Lite

[![Quickstart](https://github.com/High-ArchyTech-Solutions/archytan-lite-community/actions/workflows/quickstart.yml/badge.svg)](https://github.com/High-ArchyTech-Solutions/archytan-lite-community/actions/workflows/quickstart.yml)

A fail-closed authorization gate for AI agents and the backends they act
through. Your code asks the gate before a sensitive action: deleting a
tenant, refunding a customer, unlocking a device. The gate answers with an
Ed25519-signed, hash-chained receipt, and an ALLOW carries a single-use
capability the actuator has to redeem before it acts. Redeeming re-checks
the grant against the policy in force, so revoking access also cuts off
capabilities already issued. One binary and one SQLite file, running on
your own infrastructure, with no telemetry.

This repository is Archytan Lite's public home: the quickstart, examples, JSON
Schemas, release notes and issue tracker. The gate is free to run under
the Community license, and the
[Node](https://www.npmjs.com/package/@high-archytech-solutions/archytan-lite)
and [Python](https://pypi.org/project/archytan-lite/) clients are MIT.
Product overview: [high-archy.tech/lite](https://high-archy.tech/lite).

## Start here: what did your agent do last week?

If you use Claude Code, this counts what it has already deleted, pushed,
sent and installed on your machine. It reads the session files Claude Code
keeps, makes no network connection and has no dependencies. It needs Node
20.12 or newer:

```sh
git clone --depth 1 https://github.com/High-ArchyTech-Solutions/archytan-lite-community.git
node archytan-lite-community/lookback/cli.mjs
```

[lookback/](lookback/README.md) says what it counts and what it misses. You
can also [try it in the browser](https://high-archy.tech/lookback), where the
file isn't uploaded.

## The MCP challenge: try to get past it

One command starts a gate, puts the reference MCP filesystem server behind
the MCP gate, runs an agent session through it, and then makes the attacks
we want you to try against the gate's API, checking every refusal. It needs
only Docker:

```sh
curl -fsSLO https://raw.githubusercontent.com/High-ArchyTech-Solutions/archytan-lite-community/main/challenge/try-mcp.sh
bash try-mcp.sh
```

The PowerShell version, what each step does, and where to start your own
attempts are in [challenge/](challenge/README.md). If something gets through,
report it privately; whatever happens, the
[challenge report](https://github.com/High-ArchyTech-Solutions/archytan-lite-community/issues/new?template=challenge-report.yml)
tells us how it went.

## Quickstart

Needs Docker and curl. It takes a few seconds once the image is
downloaded; the first run adds the image pull:

```sh
curl -fsSLO https://raw.githubusercontent.com/High-ArchyTech-Solutions/archytan-lite-community/main/quickstart/quickstart.sh
bash quickstart.sh
```

In Windows PowerShell:

```powershell
Invoke-WebRequest https://raw.githubusercontent.com/High-ArchyTech-Solutions/archytan-lite-community/main/quickstart/quickstart.ps1 -OutFile quickstart.ps1 -UseBasicParsing
powershell -ExecutionPolicy Bypass -File quickstart.ps1
```

The script:

1. creates a Docker volume for the signing key and the decision log;
2. generates the gate's signing key, whose public half verifies every receipt;
3. starts the gate on 127.0.0.1:8421 with the
   [example policy](examples/policy.json) and single-use capabilities on;
4. asks, as an `admin`, to delete business `biz_42`: **ALLOW**, with a
   signed receipt and a capability;
5. asks for the same thing as an `owner`: **BLOCK**, since the policy allows
   only admins, and the refusal is logged too;
6. redeems the capability twice: the first redeem succeeds and the second
   is refused;
7. verifies the decision log with `--verify-chain`: every receipt signed,
   none edited, reordered or removed.

It checks each answer as it arrives and stops at the first one that
differs. This repository runs both scripts against the published image on
every change and once a week; the badge above shows the latest run.

The core of it, if you'd rather type the commands yourself:

```sh
docker volume create archytan-quickstart
docker run --rm -v archytan-quickstart:/data --entrypoint keygen \
  ghcr.io/high-archytech-solutions/archytan-lite:2.11.0 -out /data/signing_key.pem
docker run -d --name archytan-quickstart -p 127.0.0.1:8421:8421 -v archytan-quickstart:/data \
  -e ARCHYTAN_LITE_CALLER_TOKEN=quickstart-token \
  -e ARCHYTAN_LITE_DB_PATH=/data/archytan.db \
  -e ARCHYTAN_LITE_SIGNING_KEY_PATH=/data/signing_key.pem \
  -e ARCHYTAN_LITE_POLICY_PATH=/usr/local/share/archytan-lite/examples/policy.json \
  -e ARCHYTAN_LITE_INSTANCE_URN=urn:archytan-lite:instance:quickstart \
  -e ARCHYTAN_LITE_CAPABILITIES=on \
  ghcr.io/high-archytech-solutions/archytan-lite:2.11.0

curl -s http://127.0.0.1:8421/v1/authorize \
  -H "Authorization: Bearer quickstart-token" -H "Content-Type: application/json" \
  -d '{"action":"business.delete","actor":{"uid":"u1","role":"admin"},"resource":{"type":"business","id":"biz_42"},"idempotency_key":"try-1"}'
```

Clean up with `docker rm -f archytan-quickstart && docker volume rm archytan-quickstart`.

## Make it yours

### Your own policy

`policy.json` names the actions you gate and the roles allowed to perform
each one. Start from [examples/policy.json](examples/policy.json); editors
that read `$schema` autocomplete and validate it from
[schemas/](schemas). Keep it in a folder and mount the folder read-only, so
an editor that saves by replacing the file is still seen by the gate:

```sh
  -v "$PWD/config:/etc/archytan-lite:ro" \
  -e ARCHYTAN_LITE_POLICY_PATH=/etc/archytan-lite/policy.json \
```

Policy changes apply live. Edit the file and send the gate a SIGHUP:

```sh
docker kill -s HUP archytan-quickstart
```

The gate validates the new file before swapping it in. A file that fails
validation is refused and logged, and the previous policy keeps serving.

### Hold an action for a person's approval

From 2.9.0, a rule can make an action wait for a person:

```json
{ "action": "payment.refund", "allowed_roles": ["support_agent"],
  "hold": { "approver_roles": ["supervisor"], "ttl_seconds": 900 } }
```

A request that passes every other check gets `202` with `"decision": "HOLD"`,
a signed HOLD receipt and no capability. A caller with an approver role
answers it on its own credential with `POST /v1/holds/{hold_id}/approve` or
`/deny`, and `GET /v1/holds` lists what it may answer. The agent collects an
approval by repeating its request with the same `idempotency_key`, and only
then is its single-use capability minted. A hold nobody answers within
`ttl_seconds` becomes a BLOCK. Each answer is one signed receipt that names
the approver, so the chain shows who approved what and when. Nobody answers
their own request, and a policy that lets a role both take an action and
approve it is refused at load. Holds need bound callers (next section),
capabilities on and version 2 receipts. The gate sends no notifications, so
approvers check for open holds.

### Bind roles to credentials before an agent calls the gate

The quickstart uses one shared token, so the gate takes the role from the
request body. That suits trusted backend code, which derives the role from
a session it already authenticated. It is unsafe for an AI agent, which
could simply claim `admin`. Give each caller its own credential instead:

```sh
docker run --rm --entrypoint callergen ghcr.io/high-archytech-solutions/archytan-lite:2.11.0 \
  -caller-id agent-invoices -role support_agent
```

It prints a token, shown once, for that caller alone, and a record for the
`callers` array of a callers file ([template](examples/callers.json)). Put
the file next to your policy and use `ARCHYTAN_LITE_CALLERS_PATH` in place
of `ARCHYTAN_LITE_CALLER_TOKEN`:

```sh
  -e ARCHYTAN_LITE_CALLERS_PATH=/etc/archytan-lite/callers.json \
```

Now each caller's role comes from its credential. An agent holding the
`support_agent` token that claims `admin` is refused, and the gate logs it:

```
WARN authorize: role escalation attempt refused trace_id=trc_… caller_id=agent-invoices credential_role=support_agent claimed_role=admin action=business.delete
```

Two tools in the image check a policy and callers file before you roll
them out: `policylint` finds what neither file shows on its own (a role
nobody holds, a caller whose role permits nothing), and `policytest` runs
ALLOW and BLOCK scenarios you write against the gate's own decision logic.
Both exit nonzero on a finding, so either can gate a CI pipeline:

```sh
docker run --rm -v "$PWD/config:/etc/archytan-lite:ro" --entrypoint policylint \
  ghcr.io/high-archytech-solutions/archytan-lite:2.11.0 \
  -policy /etc/archytan-lite/policy.json -callers /etc/archytan-lite/callers.json
```

### Call it from your code

```sh
npm install @high-archytech-solutions/archytan-lite
pip install archytan-lite
```

The clients treat anything other than a verified ALLOW that matches the
request as a denial: a timeout, a refused connection, a bad signature, a
receipt for some other action. Their READMEs on
[npm](https://www.npmjs.com/package/@high-archytech-solutions/archytan-lite)
and [PyPI](https://pypi.org/project/archytan-lite/) show the calls.

Gates from 2.4 return version 2 receipts, which also sign the policy file,
credential, tenant and mode each decision was made under. Clients from
2.1.0 verify both versions and can deny an ALLOW made under a policy you
didn't expect. A client before 2.1.0 can't verify a version 2 receipt and
denies, so upgrade the clients before the gate, or keep the gate on version
1 receipts with `ARCHYTAN_LITE_RECEIPT_VERSION=1` until they're upgraded.

The 2.2 clients wait for a hold: `waitForHold` in Node and `wait_for_hold`
in Python check on it until someone answers, then collect the approval and
verify that its receipt was signed for that hold. They also take a `200`'s
decision from the signed receipt, where 2.1 read the response's unsigned
`decision` field, so upgrade the clients before you add a hold.

From 2.7.3, the gate refuses a request body unless every JSON reader would
read it the same way. The body must be one JSON object that uses only the
documented keys, each once and in lowercase. Duplicate keys, keys in
another case, unknown keys, anything after the object, and invalid text get
the same BLOCK as any malformed request. The clients send exactly that
shape. If your own code adds extra fields inside `actor` or `resource`,
remove them before upgrading.

### Follow a decision into your traces

Send your trace's W3C `traceparent` header with a request (both clients
take a `traceparent` option) and every line the gate logs for it carries
`otel_trace_id` and `otel_parent_id`, and a version 2 receipt signs the
trace id. Point your log pipeline's trace id field at `otel_trace_id` and
the gate's decision sits beside your agent's own spans. The gate only
reads the header: it starts no spans and sends nothing anywhere, and a
malformed header is ignored.

An agent behind `archytan-mcp-gate` gets the same without sending a
header itself: since 2.5.0 the MCP gate passes on a `traceparent` that the
MCP host or client puts in a tool call's `params._meta`. See
[What the agent sees](#what-the-agent-sees).

### Keep the log honest

`--verify-chain` checks every receipt's signature and the hash chain
linking it to the one before, and names the exact receipt where anything
stops matching. The chain proves nothing was altered among the receipts
present; it can't show receipts deleted from the end. Record the latest
`chain_hash` (it's in every receipt) somewhere off the gate's disk now and
then, so a truncated tail shows up as a gap, or turn on checkpoints (below),
which do that on a schedule with a key the gate host can't copy.

To hand the log to an auditor, `--export-chain <dir>` writes it into a new
or empty folder: `receipts.json` with every receipt exactly as stored,
`checkpoints.json`, a manifest signed with the gate's key, and the source of
a standalone verifier, so the auditor can check the log without this binary
and without access to the gate. It reads `ARCHYTAN_LITE_DB_PATH` and
`ARCHYTAN_LITE_SIGNING_KEY_PATH`. Resource ids, actor ids, roles and
idempotency keys are exported as recorded, because the signatures cover
them, so treat an export as personal data.

The receipt formats have JSON Schemas.
[schemas/receipt.v2.json](schemas/receipt.v2.json) is the receipt an ALLOW
returns from a 2.4 gate, and
[schemas/receipts-export.v2.json](schemas/receipts-export.v2.json) is the
`receipts.json` 2.4 writes, version 1 and version 2 rows alike.
[schemas/receipt.v1.json](schemas/receipt.v1.json) covers earlier gates and
a 2.4 gate set to `ARCHYTAN_LITE_RECEIPT_VERSION=1`, and
[schemas/receipts-export.v1.json](schemas/receipts-export.v1.json) the
exports earlier releases wrote.
[schemas/receipt.v3.json](schemas/receipt.v3.json) and
[schemas/receipts-export.v3.json](schemas/receipts-export.v3.json) cover a
gate that mints version 3 receipts (below). An exported receipt carries the idempotency
key that recomputing its `intent_hash` needs, which a returned one never
does. A schema checks shape only; a receipt is genuine when its signature
and its chain verify.

### Checkpoints

Every receipt is signed with the gate's own key, a file on the gate host.
Checkpoints add a key that can't leave a KMS or HSM. Every 1000 receipts or
5 minutes, whichever comes first and only when there are new receipts, the
gate has a signer command you configure sign the chain's latest
`chain_hash`, checks the signature, stores the checkpoint and logs it as
one line. Ship that log off the host: a rewrite of the receipts behind any
checkpoint then contradicts a copy the gate host can't take back, and a
fresh checkpoint over a rewritten log takes live use of the KMS key, which
the KMS's own audit log records.

```sh
  -e ARCHYTAN_LITE_CHECKPOINT_SIGNER='["/usr/local/bin/vault-transit.sh"]' \
  -e ARCHYTAN_LITE_CHECKPOINT_PUBLIC_KEY_PATH=/etc/archytan-lite/checkpoint.pub.pem \
  -e ARCHYTAN_LITE_CHECKPOINT_ALGORITHM=ecdsa-p256-sha256 \
```

The signer reads the message on stdin and prints the signature in base64.
The gate runs it directly, with no shell, kills it along with everything it
started if it runs too long, and checks its signature before storing
anything. [checkpoints/](checkpoints/) has signer scripts for HashiCorp
Vault Transit, tested against a Vault dev server with a sign-only token;
for PKCS #11 HSMs, tested against a SoftHSM2 software token; for AWS KMS,
tested against moto's KMS emulation; and for Google Cloud KMS and Azure
Key Vault, written from each provider's documentation and not yet tested.
The published image has no shell or cloud CLI, so build an image from it
that adds what your signer needs.

From 2.10.0 a checkpoint can be post-quantum: set
`ARCHYTAN_LITE_CHECKPOINT_ALGORITHM` to `ml-dsa-87` or `ml-dsa-65` (FIPS 204
ML-DSA). Every receipt's signature is part of the chain hash, so one ML-DSA
checkpoint over the chain's tip covers every receipt before it, with
nothing re-signed. `checkpoints/openssl-mldsa.sh` signs with OpenSSL 3.5 or
later and a key file, and it's tested: the gate, `--verify-chain` and the
export's verifier check what OpenSSL signed. The key file lives wherever
the script runs, so use it to try ML-DSA, and keep a production key in a
KMS or HSM that signs ML-DSA. If yours signs ECDSA but not ML-DSA yet,
`ecdsa-p384-sha384` is the curve the NSA's CNSA guidance keeps. It isn't
post-quantum.

If the signer can't sign when the gate starts, the gate doesn't start. Once
it's running, a failing signer never holds up a decision: `/v1/healthz`
keeps answering 200 and reports `"checkpoints": {"status": "degraded"}` for
your monitoring to alert on. `--verify-chain` checks checkpoints with only
the public key, and the auditor's verifier takes `--checkpoint-keys` and,
for the lines your log pipeline kept, `--checkpoints <gate log>`.

### Version 3 receipts: Ed25519 and ML-DSA

From 2.11.0 the gate can sign every receipt twice, with its Ed25519 key and
with an ML-DSA-87 key (FIPS 204), a signature scheme designed to resist
quantum computers. A verifier accepts a version 3 receipt only when both
signatures verify, so a forger would have to break both schemes, and the
chain hash covers both. It's opt-in. Make the second key and start the gate
with it:

```sh
docker run --rm -v archytan-quickstart:/data --entrypoint keygen \
  ghcr.io/high-archytech-solutions/archytan-lite:2.11.0 \
  -algorithm ml-dsa-87 -out /data/pq.pem
docker run --rm -v archytan-quickstart:/data --entrypoint keygen \
  ghcr.io/high-archytech-solutions/archytan-lite:2.11.0 \
  -public-of /data/pq.pem > pq.pub.pem
```

```sh
  -e ARCHYTAN_LITE_RECEIPT_VERSION=3 \
  -e ARCHYTAN_LITE_PQ_SIGNING_KEY_PATH=/data/pq.pem \
```

Everything that checks receipts then needs `pq.pub.pem` as well as the
Ed25519 key: the 2.3 clients (`pqPublicKey` in Node, `pq_public_key` in
Python), the MCP gate from 2.10.0 (`ARCHYTAN_MCP_GATE_PQ_PUBLIC_KEY_PATH`),
and `--verify-chain` and `--export-chain`
(`ARCHYTAN_LITE_TRUSTED_PQ_PUBLIC_KEY_PATHS`). Without it they refuse a
version 3 receipt; none of them falls back to checking the Ed25519
signature alone. The Node client also needs a runtime whose OpenSSL has
ML-DSA, as in Node 24. Upgrade those first, then switch the gate. An export
from a gate with an ML-DSA key has a manifest signed by both keys, and the
auditor's verifier checks it with `--trusted-pq-keys pq.pub.pem`. A version
3 signature is 4,627 bytes against Ed25519's 64, so the receipt log grows
faster.

A person can countersign as well. The verifier in every export lets a
witness, such as your CISO or an outside auditor, sign the same chain tip
with a FIDO2 security key. It checks the whole export first, and the key
signs only after a touch and the holder's PIN or fingerprint, with both
facts inside the signature. The verifier refuses a countersignature that
lacks either, and one from a synced passkey. `--witness-enroll`,
`--witness-sign` and `--witness-keys` are described in the verifier's
README inside the export. A countersignature can't be made unattended, so
it adds to a KMS checkpoint and doesn't replace one.

## Gate an agent's MCP tools

`archytan-mcp-gate` sits between an agent host (Claude Desktop, Claude
Code, an IDE agent) and an MCP tool server. The host launches the MCP gate
in place of the server, and the MCP gate launches the server itself, so it
becomes the only path to the tools. For every tool call it asks the gate,
verifies the signed answer, spends the single-use capability, and only then
forwards the call. Tools you have not mapped are hidden from the agent and
refused.

The MCP gate is open source under the Apache License 2.0. Its code and its
releases from 2.6.2 on are in
[archytan-mcp-gate](https://github.com/High-ArchyTech-Solutions/archytan-mcp-gate).

To see the steps below run end to end in one command, with the attacks,
run [the MCP challenge](challenge/README.md) first.

### 1. Download it

Pick your platform: `darwin-arm64`, `darwin-amd64`, `linux-amd64`,
`linux-arm64`, `windows-amd64.exe` or `windows-arm64.exe`.

```sh
base=https://github.com/High-ArchyTech-Solutions/archytan-mcp-gate/releases/latest/download
curl -fsSLO "$base/archytan-mcp-gate-darwin-arm64"
curl -fsSLO "$base/SHA256SUMS"
grep darwin-arm64 SHA256SUMS | shasum -a 256 -c   # on Linux: sha256sum -c
mv archytan-mcp-gate-darwin-arm64 archytan-mcp-gate && chmod +x archytan-mcp-gate
```

In Windows PowerShell:

```powershell
$base = 'https://github.com/High-ArchyTech-Solutions/archytan-mcp-gate/releases/latest/download'
Invoke-WebRequest "$base/archytan-mcp-gate-windows-amd64.exe" -OutFile archytan-mcp-gate.exe -UseBasicParsing
Invoke-WebRequest "$base/SHA256SUMS" -OutFile SHA256SUMS -UseBasicParsing
$expected = ((Select-String windows-amd64 SHA256SUMS).Line -split '\s+')[0]
if ((Get-FileHash archytan-mcp-gate.exe).Hash -eq $expected) { 'OK' } else { 'MISMATCH: do not run it' }
```

The checksum file is signed by the release workflow, so you can also check
that the binaries came from it:

```sh
curl -fsSLO "$base/SHA256SUMS.cosign.bundle"
cosign verify-blob SHA256SUMS --bundle SHA256SUMS.cosign.bundle \
  --certificate-identity-regexp '^https://github.com/High-ArchyTech-Solutions/archytan-mcp-gate/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

MCP gates up to 2.6.0 were released on this repository. To check one of
those, use
`'^https://github.com/High-ArchyTech-Solutions/archytan-lite/\.github/workflows/mcp-gate-binaries\.yml@refs/'`
as the identity.

Or build it from source with Go:

```sh
go install github.com/high-archytech-solutions/archytan-mcp-gate/v2/cmd/archytan-mcp-gate@latest
```

Hosts that install MCP bundles can take `archytan-mcp-gate.mcpb` from the
same releases, or find it in the
[MCP Registry](https://registry.modelcontextprotocol.io) as
`io.github.High-ArchyTech-Solutions/archytan-mcp-gate`. The host then asks
for the `mcp-gate.json` below, with the tool server named in its `server`
field, and for the gate's URL, the agent's token file and the gate's
public key.

A macOS binary downloaded through a browser, rather than curl, is
quarantined until you run `xattr -d com.apple.quarantine archytan-mcp-gate`.

### 2. Run a gate the agent cannot talk its way past

The MCP gate needs single-use capabilities on and a credential for the
agent, so the agent's role comes from its credential. This policy lets an
agent read and list the files in one folder and keeps writing there for an
`editor`. Anything outside the folder is refused, including a path that
climbs out of it with `..`:

```json
{
  "version": 1,
  "actions": [
    { "action": "file.read",  "grants": [{ "roles": ["files_agent", "editor"], "resource_ids": ["/home/you/projects/demo/**"] }] },
    { "action": "file.list",  "grants": [{ "roles": ["files_agent", "editor"], "resource_ids": ["/home/you/projects/demo/**"] }] },
    { "action": "file.write", "grants": [{ "roles": ["editor"],                "resource_ids": ["/home/you/projects/demo/**"] }] }
  ]
}
```

Replace `/home/you/projects/demo` with the folder your filesystem server
serves, written the way the agent sends paths. A pattern written with `/`
only matches paths written with `/`, and agents on Windows often send
backslashes, so there you'd add `"C:\\Users\\you\\projects\\demo\\**"`
as well. Grants need Archytan Lite 2.7.0 or later.

Save it as `config/policy.json`, create the agent's credential with
`callergen -caller-id claude-files -role files_agent` (see
[Bind roles to credentials](#bind-roles-to-credentials-before-an-agent-calls-the-gate)),
put its record in `config/callers.json`, and save the token alone in a
file only you can read, such as `~/.archytan/claude-files.token`. Then
generate the gate's signing key, keeping the public key it prints for step
4, and start the gate:

```sh
docker volume create archytan-lite
docker run --rm -v archytan-lite:/data --entrypoint keygen \
  ghcr.io/high-archytech-solutions/archytan-lite:2.11.0 -out /data/signing_key.pem
docker run -d --name archytan-lite -p 127.0.0.1:8421:8421 \
  -v archytan-lite:/data -v "$PWD/config:/etc/archytan-lite:ro" \
  -e ARCHYTAN_LITE_CALLERS_PATH=/etc/archytan-lite/callers.json \
  -e ARCHYTAN_LITE_POLICY_PATH=/etc/archytan-lite/policy.json \
  -e ARCHYTAN_LITE_DB_PATH=/data/archytan.db \
  -e ARCHYTAN_LITE_SIGNING_KEY_PATH=/data/signing_key.pem \
  -e ARCHYTAN_LITE_INSTANCE_URN=urn:archytan-lite:instance:agents \
  -e ARCHYTAN_LITE_CAPABILITIES=on \
  ghcr.io/high-archytech-solutions/archytan-lite:2.11.0
```

### 3. Map the tools you want the agent to have

`mcp-gate.json` maps each tool to a policy action and names the argument
that identifies the resource. Every other tool the server offers stays
hidden:

```json
{
  "version": 1,
  "agent_uid": "claude-files",
  "tools": {
    "read_text_file": { "action": "file.read",  "resource_type": "file",      "resource_id_arg": "path" },
    "list_directory": { "action": "file.list",  "resource_type": "directory", "resource_id_arg": "path" },
    "write_file":     { "action": "file.write", "resource_type": "file",      "resource_id_arg": "path" }
  }
}
```

A tool that names its resource with several arguments, like a code
host's `owner` and `repo`, takes `"resource_id_args": ["owner", "repo"]`
instead (MCP gate 2.8.0 and later), which joins the values with `/`. The
[MCP gate's README](https://github.com/High-ArchyTech-Solutions/archytan-mcp-gate#a-resource-named-by-several-arguments)
shows how to scope each tool.

### 4. Point the host at the MCP gate

The same entry works in a Claude Code project's `.mcp.json` and in Claude
Desktop's `claude_desktop_config.json`. Here it wraps the reference
filesystem server:

```json
{
  "mcpServers": {
    "files": {
      "command": "/path/to/archytan-mcp-gate",
      "args": ["--config", "/path/to/mcp-gate.json", "--",
               "npx", "-y", "@modelcontextprotocol/server-filesystem", "/path/to/files"],
      "env": {
        "ARCHYTAN_MCP_GATE_URL": "http://127.0.0.1:8421",
        "ARCHYTAN_MCP_GATE_CALLER_TOKEN_PATH": "/path/to/claude-files.token",
        "ARCHYTAN_MCP_GATE_PUBLIC_KEY_HEX": "<the public key keygen printed>"
      }
    }
  }
}
```

Plain `http` is accepted only to a gate on the same machine, because every
request carries the agent's credential.

### What the agent sees

With the setup above, the filesystem server offers 14 tools and the agent
is shown 3. Reading a file and listing the folder go through, each with a
signed ALLOW and a spent capability. A `write_file` call comes back to the
agent as a tool error it can read, `Refused by Archytan Lite: the gate did
not allow this action`, and the file is untouched. A call to an unmapped
tool such as `move_file` is refused before it reaches the gate. All three
decisions, the refusal included, are in the signed log that
`--verify-chain` checks.

The server only ever serves `/path/to/files`, the folder in its command.
Claude Code tells MCP servers about its workspace through MCP roots, and
the filesystem server would otherwise swap its folder for that workspace.
Since 2.3.1 the MCP gate keeps roots away from the server, so a host
cannot widen what the operator configured; download 2.3.1 or later if you
use an earlier MCP gate. Since 2.5.1 it also refuses a message that it
and the server could read differently, such as one whose keys repeat or
differ only in case. Earlier MCP gates, from 2.2.0 to 2.5.0, could be led
to authorize one action while the server ran another; the
[security advisory](https://github.com/High-ArchyTech-Solutions/archytan-lite-community/security/advisories/GHSA-9ff5-c4g4-rx92) says who is affected. Upgrade the
MCP gate to 2.5.1 or later. Since 2.6.0 the roots protection holds under
MCP 2026-07-28 as well, where a host restates its capabilities on every
request and a server asks for roots by answering a call with
`input_required`: the MCP gate removes roots from those capabilities and
refuses a call the server answers with a roots request. The policy decides which actions the agent may
take, and each receipt records the path, but the policy does not match
paths: the server's own arguments set its reach.

Since 2.5.0 the MCP gate also passes on the agent's trace. MCP carries
trace context in a request's `params._meta` (SEP-414), and
OpenTelemetry-instrumented MCP clients put a W3C `traceparent` there. The
MCP gate sends it with that call's authorize and redeem, so the receipt
signs the agent's trace id, and the MCP gate's own ALLOWED and REFUSED
lines name it too. The call reaches the server with its `_meta`, less
the capabilities above, and a malformed value is ignored without
changing the decision.

Since 2.6.0 the MCP gate relays MCP 2026-07-28 as well as the
`initialize` handshake, so a client that probes with `server/discover`
reaches a server's 2026-07-28 support through it and falls back to
`initialize` when the server predates it. Each round of a call that stops
to ask the user something is authorized on its own, so it leaves a
receipt per round.

Since 2.7.0 the tool server can be named in `mcp-gate.json`, as
`"server": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/path/to/files"]}`,
in place of the command after `--`. Name it in one place: with both, or
neither, the MCP gate refuses to start. `mcp-gate.json` is now read as
strictly as host messages are, so a key that repeats or differs only in
case stops it at startup too.

The MCP gate protects what the agent reaches through it. Make it the only
path: list the server only through the MCP gate's entry, and give the
server's own credentials to that entry alone. An agent with a
general-purpose shell can still start the server by hand.

Claude Code and Claude Desktop give Claude a shell and file tools of their
own, which never pass through the MCP gate. The MCP gate's
[locked-workspace kit](https://github.com/High-ArchyTech-Solutions/archytan-mcp-gate/tree/main/locked-workspace)
makes a workspace folder where those tools are switched off and a hook
refuses every tool it doesn't name, so the MCP gate's tools are the only way
to the paths you protect. It covers sessions that run on your own machine,
started in that folder; a cloud session isn't covered.

## A worked example: a compromised management platform

[examples/cold-chain](examples/cold-chain) runs one attack twice against a
simulated estate of 12 supermarkets and 36 refrigerated cabinets. The
attacker holds the remote management platform's credentials and tries to
set every cabinet to +50°C and force a defrost on each. With the
controllers trusting the platform, all 36 break the cold chain. With
Archytan Lite in the command path, each controller acts only after spending
a single-use capability for the exact command it's about to run, and none
of them does. The controllers are simulated. The gate is the published
2.7.1 image, and every run checks its 146 signed decisions with the
standalone verifier. It needs Docker and Python, takes about 15 seconds,
and its README says what it doesn't cover.

## What a thief gets with your agent's credential

[examples/stolen-agent](examples/stolen-agent) steals a support agent's
credential and goes after a made-up database of 10,000 customers. With the
database password, one query takes all of them. With Archytan Lite deciding
each record, the same credential takes 20, the policy's hourly limit, and an
export waits for a supervisor the thief can't be. It needs Docker and
Python, takes about 30 seconds, and its README says what it doesn't cover.
It's also [in Spanish](examples/stolen-agent/README.es.md).

## Run an agent's commands only through the gate

The gate can only govern an actuator that asks it first. For commands and
files, the image includes one from 2.8.0: `archytan-lite-runner`. An agent
sends it a command. The runner works out from the command itself which
action it is and which paths it names, redeems a capability for every one
of them with its own credential, and only then runs the command in a
sandbox. A capability for reading one file can't be spent on deleting
another, and a command the runner can't read is `exec.unknown`.

[examples/gated-runner](examples/gated-runner) runs it as four containers:
the gate, the runner, a sandbox with no network, and an agent whose only
credential is for the gate. Its `test-attacks.sh` starts a separate copy and
attacks it from the agent's side: no capability, a replayed or forged one,
one for another path or action, the gate stopped between asking and acting,
a symbolic link, a process left behind, and code in the sandbox reaching for
the network or the executor. Then it checks the workspace from inside the
sandbox. It needs Docker and bash. Commands that run code (python, sh, bash,
perl, sed, awk and git) can change anything in the workspace once their
capabilities are spent, and anyone who can run Docker on the host can reach
the sandbox directly. The example's README says what else it doesn't cover
and what a deployment of your own needs.

## Sample receipts you can check

[examples/sample-receipts](examples/sample-receipts) holds four real
receipts from the 2.11.0 image. An AI agent sets an initial credit line
(ALLOW) and tries to raise it without the role for that (BLOCK). Another
asks to pay an auto claim, which waits for a claims supervisor (HOLD) until
she approves it on her own credential (ALLOW, naming her). One Docker
command checks every signature and the chain with the verifier that comes
with the export, and the README shows what happens when a receipt is
edited. It's also [in Spanish](examples/sample-receipts/README.es.md).

## Configuration

Set by environment variable. A missing required one stops the gate at
startup rather than falling back to a default.

| Variable | Purpose |
|---|---|
| `ARCHYTAN_LITE_DB_PATH` | Required. The SQLite file for receipts and idempotency locks. |
| `ARCHYTAN_LITE_SIGNING_KEY_PATH` | Required. The Ed25519 signing key that `keygen` wrote. |
| `ARCHYTAN_LITE_POLICY_PATH` | Required. Your `policy.json`. |
| `ARCHYTAN_LITE_INSTANCE_URN` | Required. Stamped into every receipt as `operator_urn`. |
| `ARCHYTAN_LITE_CALLERS_PATH` | One of these two. The callers file binding each credential to one role. Recommended. |
| `ARCHYTAN_LITE_CALLER_TOKEN` | One of these two. A single shared token; the role then comes from the request body, unverified. |
| `ARCHYTAN_LITE_ADDR` | Listen address. Default `:8421`. |
| `ARCHYTAN_LITE_CAPABILITIES` | `on` to attach a single-use capability to every ALLOW. Default `off`. |
| `ARCHYTAN_LITE_CAPABILITY_TTL` | How long a capability stays redeemable. Default `30s`. |
| `ARCHYTAN_LITE_RATE_LIMIT_RPS`, `ARCHYTAN_LITE_RATE_LIMIT_BURST` | Per-client request limits before a `429`. Defaults `20` and `40`. |
| `ARCHYTAN_LITE_TRUST_PROXY_HEADERS` | `true` only behind a reverse proxy that sets `X-Forwarded-For` itself. Default `false`. |
| `ARCHYTAN_LITE_MODE` | `observe` logs a would-be BLOCK and allows it, for rolling out a new policy against real traffic. Also needs `ARCHYTAN_LITE_OBSERVE_MODE_CONFIRM` set to the exact phrase the startup error names. Default `enforce`. |
| `ARCHYTAN_LITE_LICENSE_PATH` | A paid plan's license file. A missing or expired license never affects authorization. |
| `ARCHYTAN_LITE_RECEIPT_VERSION` | `1` keeps minting version 1 receipts while clients older than 2.1.0 are upgraded. From 2.11.0, `3` mints version 3 receipts, signed with Ed25519 and ML-DSA-87. Default `2`. |
| `ARCHYTAN_LITE_PQ_SIGNING_KEY_PATH` | With `ARCHYTAN_LITE_RECEIPT_VERSION=3` only: the gate's ML-DSA-87 key, from `keygen -algorithm ml-dsa-87`. Either without the other stops the gate at startup. `--export-chain` reads it to sign the manifest with both keys. |
| `ARCHYTAN_LITE_CHECKPOINT_SIGNER`, `ARCHYTAN_LITE_CHECKPOINT_PUBLIC_KEY_PATH`, `ARCHYTAN_LITE_CHECKPOINT_ALGORITHM` | Turn on checkpoints, all three together: the signer command as a JSON array, the checkpoint key's public half as a PEM file, and its algorithm (`ed25519`, `ecdsa-p256-sha256`, `ecdsa-p384-sha384`, `rsa-pss-sha256`, `rsa-pkcs1v15-sha256`, or from 2.10.0 the post-quantum `ml-dsa-65` and `ml-dsa-87`). Setting only some stops the gate at startup. |
| `ARCHYTAN_LITE_CHECKPOINT_EVERY`, `ARCHYTAN_LITE_CHECKPOINT_INTERVAL`, `ARCHYTAN_LITE_CHECKPOINT_TIMEOUT` | When to make a checkpoint and how long a signer may run. Defaults `1000` receipts, `5m` and `30s`. |
| `ARCHYTAN_LITE_TRUSTED_PUBLIC_KEYS_HEX` | For `--verify-chain` and `--export-chain`: every public key that ever signed a receipt in this database, comma-separated. `--export-chain` adds the current key itself. |
| `ARCHYTAN_LITE_CHECKPOINT_RETIRED_PUBLIC_KEY_PATHS` | For `--verify-chain` and `--export-chain`: earlier checkpoint public keys, separated like `PATH`. |
| `ARCHYTAN_LITE_TRUSTED_PQ_PUBLIC_KEY_PATHS` | For `--verify-chain` and `--export-chain`: the ML-DSA-87 public keys, current and retired, that version 3 receipts are checked against, as PEM files separated like `PATH`. A version 3 receipt with none given breaks the chain. |

## Verify the image you pulled

Every release image is signed keyless by the release workflow, and the
signature is logged in Sigstore's public transparency log:

```sh
COSIGN_REPOSITORY=ghcr.io/high-archytech-solutions/archytan-lite-signatures \
cosign verify ghcr.io/high-archytech-solutions/archytan-lite:latest \
  --certificate-identity-regexp '^https://github.com/High-ArchyTech-Solutions/archytan-lite/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Images up to 2.2.0 keep their signature in the image's own package: leave
`COSIGN_REPOSITORY` unset to verify those.

## Releases, questions and security reports

- **New versions and security fixes:** watch this repository and choose
  *Custom → Releases* to be notified. Release notes live under
  [Releases](https://github.com/High-ArchyTech-Solutions/archytan-lite-community/releases).
  The MCP gate's releases are on
  [archytan-mcp-gate](https://github.com/High-ArchyTech-Solutions/archytan-mcp-gate/releases);
  watch it the same way.
- **Questions and bugs:** [open an issue](https://github.com/High-ArchyTech-Solutions/archytan-lite-community/issues/new/choose).
- **Vulnerabilities:** report them privately, as [SECURITY.md](SECURITY.md) describes.
- **Adoption numbers:** image pulls, npm and PyPI downloads, and this
  repository's stars and traffic, recorded daily in
  [adoption.csv](https://github.com/High-ArchyTech-Solutions/archytan-lite-community/blob/metrics/adoption.csv)
  on the `metrics` branch.

## License

The contents of this repository (documentation, examples, schemas and
scripts) are MIT-licensed; see [LICENSE](LICENSE). The gate itself, its
container images and binaries, is licensed under the
[Archytan Lite license](ARCHYTAN-LITE-LICENSE.txt): free to run on any
number of self-hosted instances for your own internal business purposes,
with paid plans for support and more at
[high-archy.tech/lite](https://high-archy.tech/lite#pricing).

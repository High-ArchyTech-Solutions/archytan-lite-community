#!/usr/bin/env bash
# Makes the sample receipts: an AI agent sets an initial credit line
# (ALLOW), tries to raise one it isn't allowed to (BLOCK), and asks to pay
# an auto claim, which waits for a claims supervisor who approves it
# (HOLD, then an ALLOW that names her). Then it exports the signed log
# for an auditor and checks it.
#
#   bash make-sample.sh [output folder]
#
# Needs Docker, curl and Python 3. Every name, id and amount is made up.
# Each run makes a new signing key, so its receipts differ from any
# earlier run's.
set -euo pipefail
export MSYS_NO_PATHCONV=1 # Git Bash on Windows: pass container paths as written

IMAGE="${IMAGE:-ghcr.io/high-archytech-solutions/archytan-lite:2.11.0}"
NAME=archytan-sample
PORT=8431
GATE="http://127.0.0.1:$PORT"
JSON="Content-Type: application/json"
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${1:-$HERE/out}"

py() { python -I -c "$@"; }
field() { # field <json> <python expression on d>
  printf '%s' "$1" | py "import json,sys; d=json.load(sys.stdin); print($2)"
}
expect() { # expect <text> <answer>: stop unless the answer contains the text
  case "$2" in *"$1"*) ;; *) echo "unexpected answer, wanted $1: $2" >&2; exit 1 ;; esac
}
hostpath() { if command -v cygpath >/dev/null; then cygpath -w "$1"; else echo "$1"; fi; }

echo "== 1. Fresh volume and output folder"
docker rm -f "$NAME" >/dev/null 2>&1 || true
docker volume rm "$NAME" >/dev/null 2>&1 || true
rm -rf "$OUT"
mkdir -p "$OUT/config"
docker volume create "$NAME" >/dev/null

echo "== 2. The gate's signing key"
PUBKEY=$(docker run --rm -v "$NAME:/data" --entrypoint keygen "$IMAGE" \
  -out /data/signing_key.pem | sed -n 's/^public key.*: //p')
echo "public key: $PUBKEY"
printf '%s\n' "$PUBKEY" > "$OUT/public-key.txt"

echo "== 3. One credential per caller: the role comes from the credential"
mk() { docker run --rm --entrypoint callergen "$IMAGE" -caller-id "$1" -role "$2" -json; }
C_CREDIT=$(mk credit-agent credit_agent)
C_CLAIMS=$(mk claims-agent claims_agent)
C_SUPER=$(mk claims-supervisor claims_supervisor)
T_CREDIT=$(field "$C_CREDIT" "d['token']")
T_CLAIMS=$(field "$C_CLAIMS" "d['token']")
T_SUPER=$(field "$C_SUPER" "d['token']")
printf '%s\n%s\n%s\n' "$C_CREDIT" "$C_CLAIMS" "$C_SUPER" | py "
import json,sys
recs=[json.loads(l)['record'] for l in sys.stdin if l.strip()]
json.dump({'version':1,'callers':recs}, open(sys.argv[1],'w',newline='\n'), indent=2)
" "$(hostpath "$OUT/config/callers.json")"

cat > "$OUT/config/policy.json" <<'EOF'
{
  "version": 1,
  "actions": [
    { "action": "credit_line.set_initial", "allowed_roles": ["credit_agent"] },
    { "action": "credit_line.increase",    "allowed_roles": ["credit_risk_officer"] },
    { "action": "claim.pay",               "allowed_roles": ["claims_agent"],
      "hold": { "approver_roles": ["claims_supervisor"], "ttl_seconds": 900 } }
  ]
}
EOF

echo "== 4. Start the gate"
docker run -d --name "$NAME" -p "127.0.0.1:$PORT:8421" -v "$NAME:/data" \
  --mount "type=bind,source=$(hostpath "$OUT/config"),target=/config,readonly" \
  -e ARCHYTAN_LITE_DB_PATH=/data/archytan.db \
  -e ARCHYTAN_LITE_SIGNING_KEY_PATH=/data/signing_key.pem \
  -e ARCHYTAN_LITE_POLICY_PATH=/config/policy.json \
  -e ARCHYTAN_LITE_CALLERS_PATH=/config/callers.json \
  -e ARCHYTAN_LITE_INSTANCE_URN=urn:archytan-lite:instance:sample \
  -e ARCHYTAN_LITE_CAPABILITIES=on \
  "$IMAGE" >/dev/null
for _ in $(seq 60); do curl -sf "$GATE/v1/healthz" >/dev/null && break; sleep 0.5; done
curl -sf "$GATE/v1/healthz"; echo

ask() { # ask <token> <json body>
  curl -s "$GATE/v1/authorize" -H "Authorization: Bearer $1" -H "$JSON" -d "$2"
}

echo "== 5. The credit agent sets an initial credit line: ALLOW"
R1=$(ask "$T_CREDIT" '{
  "action": "credit_line.set_initial",
  "actor": {"uid": "application-2026-118734"},
  "resource": {"type": "credit_line", "id": "customer-48213"},
  "idempotency_key": "sample-credit-1"}')
echo "$R1"; expect '"decision":"ALLOW"' "$R1"

echo "== 6. The same agent tries to raise a credit line: BLOCK, and the refusal is signed too"
R2=$(ask "$T_CREDIT" '{
  "action": "credit_line.increase",
  "actor": {"uid": "application-2026-118734"},
  "resource": {"type": "credit_line", "id": "customer-48213"},
  "idempotency_key": "sample-credit-2"}')
echo "$R2"; expect '"decision":"BLOCK"' "$R2"

CLAIM='{
  "action": "claim.pay",
  "actor": {"uid": "claim-intake-run-5521"},
  "resource": {"type": "claim", "id": "AUTO-2026-1187"},
  "idempotency_key": "sample-claim-1"}'

echo "== 7. The claims agent asks to pay auto claim AUTO-2026-1187: HOLD, nothing to act on yet"
R3=$(ask "$T_CLAIMS" "$CLAIM")
echo "$R3"; expect '"decision":"HOLD"' "$R3"
HOLD_ID=$(field "$R3" "d.get('hold_id') or d['hold']['hold_id']")
echo "hold: $HOLD_ID"

echo "== 8. The claims supervisor approves it on her own credential"
R4=$(curl -s "$GATE/v1/holds/$HOLD_ID/approve" -H "Authorization: Bearer $T_SUPER" -H "$JSON" \
  -d '{"actor": {"uid": "laura.mendez@insurer.example"}}')
echo "$R4"; expect '"decision":"ALLOW"' "$R4"

echo "== 9. The agent collects the approval by asking again with the same key"
R5=$(ask "$T_CLAIMS" "$CLAIM")
echo "$R5"; expect '"decision":"ALLOW"' "$R5"

echo "== 10. Verify the log inside the gate"
V=$(docker exec -e ARCHYTAN_LITE_TRUSTED_PUBLIC_KEYS_HEX="$PUBKEY" "$NAME" archytan-lite --verify-chain)
echo "$V"; expect "chain OK: 4 receipt(s)" "$V"

echo "== 11. Export the signed log for an auditor"
docker exec "$NAME" archytan-lite --export-chain /data/export
docker cp "$NAME:/data/export" "$(hostpath "$OUT")/export" >/dev/null
printf '%s\n' "$R1" > "$OUT/responses-1-credit-allow.json"
printf '%s\n' "$R2" > "$OUT/responses-2-credit-block.json"
printf '%s\n' "$R3" > "$OUT/responses-3-claim-hold.json"
printf '%s\n' "$R4" > "$OUT/responses-4-claim-approval.json"
printf '%s\n' "$R5" > "$OUT/responses-5-claim-collected.json"

docker rm -f "$NAME" >/dev/null
docker volume rm "$NAME" >/dev/null
echo
echo "Done: $OUT"

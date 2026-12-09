#!/bin/sh
# Archytan Lite checkpoint signer: ML-DSA (FIPS 204, post-quantum) with
# OpenSSL 3.5 or later and a private key file.
# Tested with OpenSSL 3.5.7: testing/checkpoints (TestCheckpoints_OpenSSLMLDSA)
# runs it unchanged as a gate's signer.
#
# The key file sits wherever this script runs, which is usually the gate
# host, and a checkpoint is only worth as much as the distance between its
# key and that host. Use this recipe to try ML-DSA checkpoints, or with a
# key on a machine the gate host can't reach into. For production, prefer a
# KMS or HSM that signs ML-DSA and keeps the key to itself.
#
# Reads the message on stdin, signs it with pure ML-DSA and the empty
# context string (what `openssl pkeyutl -sign -rawin` does), and prints the
# signature, base64, for the gate.
#
# Gate settings:
#   ARCHYTAN_LITE_CHECKPOINT_SIGNER=["/usr/local/bin/openssl-mldsa.sh"]
#   ARCHYTAN_LITE_CHECKPOINT_ALGORITHM=ml-dsa-87   (or ml-dsa-65)
#   ARCHYTAN_LITE_CHECKPOINT_PUBLIC_KEY_PATH=/etc/archytan/checkpoint.pub.pem
# and in the gate's environment, which the signer inherits:
#   MLDSA_KEY_PATH, the private key file.
#
# Make the key pair once:
#   openssl genpkey -algorithm ML-DSA-87 -out checkpoint.key.pem
#   openssl pkey -in checkpoint.key.pem -pubout -out checkpoint.pub.pem
set -eu
: "${MLDSA_KEY_PATH:?MLDSA_KEY_PATH is not set}"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cat > "$work/message"
openssl pkeyutl -sign -rawin -inkey "$MLDSA_KEY_PATH" \
  -in "$work/message" -out "$work/signature" >&2
openssl base64 -A -in "$work/signature"
echo

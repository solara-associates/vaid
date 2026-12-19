#!/usr/bin/env bash
# Builds the proof image from this tree's vaid-pop/vaid-mint/vaid-jwt-bridge/
# vaid-entra and runs live_entra_proof.py against a REAL Entra tenant.
#
# Unlike spire-proof/run.sh, this script stands up no local server - Entra
# itself is the live server, reached over the real network. It only builds
# and runs one container, passing through whichever ENTRA_*/BRIDGE_* env
# vars are already set in the calling shell.
#
# Required (inbound leg - see SETUP.md):
#   ENTRA_TENANT_ID, ENTRA_CLIENT_ID
#   and either ENTRA_ID_TOKEN, or ENTRA_CLIENT_SECRET (to fetch one)
#
# Optional (outbound leg - only runs when both are set; see README.md
# "What outbound needs" and SETUP.md):
#   BRIDGE_ISSUER_URL, BRIDGE_SIGNING_KEY_PEM
#
# Pass --mint-fixed-identity to run the one-time outbound setup step
# instead of the proof (see README.md "Why a fixed identity"); its output
# is written to fixed-proof-identity.json, mounted into the container so it
# persists on the host.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"

: "${ENTRA_TENANT_ID:?ENTRA_TENANT_ID must be set - see SETUP.md}"
: "${ENTRA_CLIENT_ID:?ENTRA_CLIENT_ID must be set - see SETUP.md}"

echo "== building entra-proof image =="
docker build -q -f "$SCRIPT_DIR/Dockerfile.proof" -t vaid-entra-live-proof "$REPO_ROOT" >/dev/null

# Only pass through env vars that are actually set, so an unset optional
# var (e.g. BRIDGE_ISSUER_URL) reaches the container as genuinely absent,
# not as an empty string - live_entra_proof.py's outbound leg tells the two
# apart (module docstring: a skip is not a failure, a bad value is).
ENV_ARGS=()
for var in ENTRA_TENANT_ID ENTRA_CLIENT_ID ENTRA_ID_TOKEN ENTRA_CLIENT_SECRET \
           ENTRA_TOKEN_SCOPE ENTRA_OUTBOUND_SCOPE BRIDGE_ISSUER_URL BRIDGE_SIGNING_KEY_PEM; do
    if [ -n "${!var:-}" ]; then
        ENV_ARGS+=(-e "$var=${!var}")
    fi
done

echo "== running live_entra_proof.py against the real Entra tenant =="
# Docker bind-mounts a non-existent file source as a directory, which would
# break `--mint-fixed-identity`'s write (and every later run) - make sure a
# file already exists on the host before the first run.
touch "$SCRIPT_DIR/fixed-proof-identity.json"
docker run --rm \
    "${ENV_ARGS[@]}" \
    -v "$SCRIPT_DIR/fixed-proof-identity.json:/opt/vaid/python/vaid-entra/entra-proof/fixed-proof-identity.json" \
    vaid-entra-live-proof "$@"

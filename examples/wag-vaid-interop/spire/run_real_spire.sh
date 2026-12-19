#!/usr/bin/env bash
# Stands up a real SPIRE server in Docker, registers a workload entry for
# Agent A (spiffe://wag-vaid-interop-live.test/agent/a), fetches a real
# SPIRE-issued X.509-SVID for it, and dumps the DER/PEM bytes to
# spire/out/ so demo.py and the real-SPIRE test can load them without
# themselves needing a live Workload API connection.
#
# Adapted (read-only reuse of the pattern, not an edit) from
# python/vaid-spiffe/spire-proof/run.sh. Tears down the SPIRE server
# container each run so the fetch is not reusing state from a previous
# invocation; the fetched files in spire/out/ persist after teardown for
# the host-side harness to read.
set -euo pipefail

SPIRE_VERSION="1.9.6"
TRUST_DOMAIN="wag-vaid-interop-live.test"
NETWORK="wag-vaid-interop-spire-net"
SERVER_NAME="wag-vaid-interop-spire-server"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BUILD_CONTEXT="$REPO_ROOT"   # this example's own directory
OUT_DIR="$SCRIPT_DIR/out"
WORK_DIR="$(mktemp -d)"

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"
mkdir -p "$WORK_DIR/server-conf" "$WORK_DIR/server-data" "$WORK_DIR/agent-conf"

cat > "$WORK_DIR/server-conf/server.conf" <<EOF
server {
    bind_address = "0.0.0.0"
    bind_port = "8081"
    trust_domain = "$TRUST_DOMAIN"
    data_dir = "/opt/spire/data"
    log_level = "INFO"
    ca_subject = {
        country = ["US"]
        organization = ["wag-vaid-interop live proof"]
        common_name = ""
    }
}

plugins {
    DataStore "sql" {
        plugin_data {
            database_type = "sqlite3"
            connection_string = "/opt/spire/data/datastore.sqlite3"
        }
    }

    NodeAttestor "join_token" {
        plugin_data {
        }
    }

    KeyManager "disk" {
        plugin_data {
            keys_path = "/opt/spire/data/keys.json"
        }
    }
}
EOF

cat > "$WORK_DIR/agent-conf/agent.conf" <<EOF
agent {
    data_dir = "/opt/spire/data"
    log_level = "INFO"
    server_address = "$SERVER_NAME"
    server_port = "8081"
    socket_path = "/tmp/spire-agent/public/api.sock"
    trust_domain = "$TRUST_DOMAIN"
    insecure_bootstrap = true
}

plugins {
    NodeAttestor "join_token" {
        plugin_data {
        }
    }

    KeyManager "memory" {
        plugin_data {}
    }

    WorkloadAttestor "unix" {
        plugin_data {}
    }
}
EOF

cleanup_containers() {
    docker rm -f "$SERVER_NAME" >/dev/null 2>&1 || true
}
cleanup_all() {
    cleanup_containers
    rm -rf "$WORK_DIR"
}
trap cleanup_all EXIT

cleanup_containers
docker network create "$NETWORK" >/dev/null 2>&1 || true

echo "== starting SPIRE server $SPIRE_VERSION (trust domain $TRUST_DOMAIN) =="
docker run -d --name "$SERVER_NAME" --network "$NETWORK" \
    -v "$WORK_DIR/server-conf:/opt/spire/conf/server" \
    -v "$WORK_DIR/server-data:/opt/spire/data" \
    "ghcr.io/spiffe/spire-server:$SPIRE_VERSION" \
    run -config /opt/spire/conf/server/server.conf >/dev/null

server_healthy=false
for i in $(seq 1 30); do
    if docker exec "$SERVER_NAME" /opt/spire/bin/spire-server healthcheck \
        -socketPath /tmp/spire-server/private/api.sock >/dev/null 2>&1; then
        server_healthy=true
        break
    fi
    sleep 1
done
if [ "$server_healthy" != "true" ]; then
    echo "SPIRE server did not become healthy in time" >&2
    docker logs "$SERVER_NAME" >&2
    exit 1
fi

echo "== generating join token and registering Agent A's workload entry =="
JOIN_TOKEN=$(docker exec "$SERVER_NAME" /opt/spire/bin/spire-server token generate \
    -spiffeID "spiffe://$TRUST_DOMAIN/agent/docker-host" \
    -socketPath /tmp/spire-server/private/api.sock | awk -F': ' '{print $2}')

docker exec "$SERVER_NAME" /opt/spire/bin/spire-server entry create \
    -parentID "spiffe://$TRUST_DOMAIN/agent/docker-host" \
    -spiffeID "spiffe://$TRUST_DOMAIN/agent/a" \
    -selector unix:uid:0 \
    -socketPath /tmp/spire-server/private/api.sock >/dev/null

echo "== building spire-agent + fetch image =="
docker build -q -f "$SCRIPT_DIR/Dockerfile" -t wag-vaid-interop-spire-fetch "$BUILD_CONTEXT" >/dev/null

echo "== running spire-agent + fetch_svid.py against the live SPIRE server =="
docker run --rm --network "$NETWORK" \
    -v "$WORK_DIR/agent-conf:/opt/spire/conf/agent:ro" \
    -v "$OUT_DIR:/out" \
    -e "SPIRE_JOIN_TOKEN=$JOIN_TOKEN" \
    -e "OUT_DIR=/out" \
    wag-vaid-interop-spire-fetch

echo "== done: real SVID written to $OUT_DIR =="
ls -la "$OUT_DIR"

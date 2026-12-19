# Combines the real spire-agent binary with the SVID-fetch script in one
# container (agent and workload must share a mount/user namespace for the
# agent's "unix" WorkloadAttestor to resolve peer credentials - same
# constraint python/vaid-spiffe/spire-proof/Dockerfile.proof documents).
# Build context: this example's own directory (examples/wag-vaid-interop) -
# see run_real_spire.sh.
FROM ghcr.io/spiffe/spire-agent:1.9.6 AS spire-agent

FROM python:3.12-slim

COPY --from=spire-agent /opt/spire/bin/spire-agent /opt/spire/bin/spire-agent

RUN pip install --no-cache-dir "spiffe>=0.3,<0.4" "cryptography>=42.0"

ENV SPIFFE_ENDPOINT_SOCKET=unix:///tmp/spire-agent/public/api.sock

COPY spire/fetch_svid.py /opt/fetch_svid.py
COPY spire/entrypoint.sh /opt/entrypoint.sh
RUN chmod +x /opt/entrypoint.sh

ENTRYPOINT ["/opt/entrypoint.sh"]

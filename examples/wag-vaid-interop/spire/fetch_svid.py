"""Runs inside the combined spire-agent+fetch container (see entrypoint.sh).

Fetches a real, SPIRE-issued X.509-SVID and trust bundle through the real
SPIFFE Workload API (``spiffe.workloadapi.WorkloadApiClient`` -
``SPIFFE_ENDPOINT_SOCKET`` set by the Dockerfile) and dumps the DER/PEM bytes
to ``$OUT_DIR`` (default ``/out``, bind-mounted to the host by
``run_real_spire.sh``) so the host-side harness can load them without itself
needing a live Workload API connection. No cryptography-generated stand-in
certificate anywhere in this step - this is the same fetch
``vaid-spiffe/spire-proof/live_spire_proof.py`` does, reused read-only
(nothing in the ``vaid`` repo is edited by this script).
"""

from __future__ import annotations

import os
import time

from cryptography.hazmat.primitives import serialization
from spiffe.workloadapi.errors import FetchX509SvidError
from spiffe.workloadapi.workload_api_client import WorkloadApiClient


def _fetch_context(client: WorkloadApiClient):
    last_exc: Exception | None = None
    for _ in range(30):
        try:
            return client.fetch_x509_context(timeout=10)
        except FetchX509SvidError as exc:
            last_exc = exc
            time.sleep(1)
    raise RuntimeError(f"could not fetch an X.509 context from the Workload API: {last_exc}")


def main() -> None:
    out_dir = os.environ.get("OUT_DIR", "/out")
    os.makedirs(out_dir, exist_ok=True)

    client = WorkloadApiClient()
    try:
        ctx = _fetch_context(client)
        svid = ctx.default_svid
        chain = svid.cert_chain
        leaf = chain[0]

        bundle = ctx.x509_bundle_set.get_bundle_for_trust_domain(svid.spiffe_id.trust_domain)

        with open(os.path.join(out_dir, "leaf.der"), "wb") as f:
            f.write(leaf.public_bytes(serialization.Encoding.DER))

        for i, authority in enumerate(bundle.x509_authorities):
            with open(os.path.join(out_dir, f"authority_{i}.der"), "wb") as f:
                f.write(authority.public_bytes(serialization.Encoding.DER))

        with open(os.path.join(out_dir, "key.pem"), "wb") as f:
            f.write(
                svid.private_key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
            )

        with open(os.path.join(out_dir, "spiffe_id.txt"), "w") as f:
            f.write(str(svid.spiffe_id))
        with open(os.path.join(out_dir, "trust_domain.txt"), "w") as f:
            f.write(str(svid.spiffe_id.trust_domain))
        with open(os.path.join(out_dir, "not_valid_after.txt"), "w") as f:
            f.write(leaf.not_valid_after_utc.isoformat())

        print(f"fetched real SVID from SPIRE: spiffe_id={svid.spiffe_id}")
        print(f"leaf not_valid_after: {leaf.not_valid_after_utc.isoformat()}")
        print(f"trust bundle authorities: {len(bundle.x509_authorities)}")
    finally:
        client.close()


if __name__ == "__main__":
    main()

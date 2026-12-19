"""Load a real, SPIRE-issued X.509-SVID for Agent A, fetched out-of-process
by ``spire/run_real_spire.sh`` (real spire-server + spire-agent in Docker,
via the real SPIFFE Workload API) and dumped to ``spire/out/`` as DER/PEM
files - see that script and ``spire/fetch_svid.py``.

This module does the host-side half: read those files back into the same
shape :mod:`wag_vaid_interop.devpki` already hands the rest of this harness
(``DevSvid``), so ``compose.py``/``holder.py``/``demo.py`` need no SPIRE-
specific branching past the point where the SVID is obtained. The only
difference from ``devpki.issue_dev_svid`` is where the bytes came from: a
real SPIRE deployment, not an in-process CA.
"""

from __future__ import annotations

import glob
import os

from cryptography.hazmat.primitives import serialization

from wag_vaid_interop.devpki import DevSvid


def real_svid_available(out_dir: str) -> bool:
    return os.path.isfile(os.path.join(out_dir, "leaf.der")) and os.path.isfile(
        os.path.join(out_dir, "key.pem")
    )


def load_real_svid(out_dir: str) -> DevSvid:
    """Read the files ``spire/run_real_spire.sh`` wrote to ``out_dir`` and
    return them as a :class:`DevSvid`. Raises ``FileNotFoundError`` with a
    clear message if the real-SPIRE fetch hasn't been run."""
    if not real_svid_available(out_dir):
        raise FileNotFoundError(
            f"no real SVID found in {out_dir!r} - run spire/run_real_spire.sh first "
            "(requires Docker; stands up a real SPIRE server + agent and fetches a "
            "real X.509-SVID through the Workload API)"
        )

    with open(os.path.join(out_dir, "leaf.der"), "rb") as f:
        leaf_der = f.read()
    with open(os.path.join(out_dir, "key.pem"), "rb") as f:
        leaf_key = serialization.load_pem_private_key(f.read(), password=None)
    with open(os.path.join(out_dir, "trust_domain.txt"), "r") as f:
        trust_domain = f.read().strip()
    with open(os.path.join(out_dir, "spiffe_id.txt"), "r") as f:
        spiffe_id = f.read().strip()

    authority_paths = sorted(glob.glob(os.path.join(out_dir, "authority_*.der")))
    trust_bundle_der = []
    for path in authority_paths:
        with open(path, "rb") as f:
            trust_bundle_der.append(f.read())

    return DevSvid(
        trust_domain=trust_domain,
        spiffe_id=spiffe_id,
        leaf_key=leaf_key,
        leaf_der=leaf_der,
        trust_bundle_der=trust_bundle_der,
    )

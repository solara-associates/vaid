"""vaid-pop — canonical Python proof-of-possession request signer.

The single Python definition of the VAID PoP signing contract. Import this
package directly to sign a VAID-bound request without pulling in a framework
(language-specific agent integrations depend on this package and re-export the
signer). Byte-identity with the Rust client (`vaid-client`) and the verifier
(`vaid_pop`) is locked by the vendored cross-language vectors
``vaid_pop/vectors/operator_pop_v1.json`` and
``vaid_pop/vectors/request_sig_rfc9421_v1.json``.

As of 0.3.0 the PER-REQUEST scheme is RFC 9421 HTTP Message Signatures with
RFC 9530 ``Content-Digest`` — see :mod:`vaid_pop.rfc9421`. The custom
JCS->SHA-256->Ed25519 payload in :mod:`vaid_pop.signer` is RETAINED for VAID
minting and completion records, which are separate schemes, and is no longer
the per-request scheme.

Usage::

    from vaid_pop import RequestSigner

    signer = RequestSigner(vaid=vaid_doc, private_key=agent_key)
    headers = signer.sign_headers("POST", "/vaid/mint", body_bytes)
"""

from vaid_pop import rfc9421
from vaid_pop.completion import AssuranceTier, build_completion_record
from vaid_pop.signer import (
    HEADER_NONCE,
    HEADER_SIGNATURE,
    HEADER_TIMESTAMP,
    HEADER_VAID,
    RequestSigner,
    build_request_auth_payload,
    canonical_request_signing_bytes,
    utc_whole_second_rfc3339,
    verify_signed_payload,
)

__all__ = [
    "rfc9421",
    "RequestSigner",
    "canonical_request_signing_bytes",
    "verify_signed_payload",
    "build_request_auth_payload",
    "utc_whole_second_rfc3339",
    "AssuranceTier",
    "build_completion_record",
    "HEADER_VAID",
    "HEADER_TIMESTAMP",
    "HEADER_NONCE",
    "HEADER_SIGNATURE",
]

__version__ = "0.3.0"

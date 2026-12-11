"""Independent verifier for this VAID interop vector pack.

Deliberately does NOT import vaid_mint or vaid_pop. Uses only `cryptography`
and `rfc8785` to recompute canonical bytes and check every Ed25519 signature,
so this checks the fixtures against the published VAID signing contract
rather than against the library that produced them.

Also demonstrates how a verifier consumes revocation-list.json through the
RevocationCheck seam (docs/spec/revocation.md R.4): it assembles each
fixture's lineage using only the documents present in this pack (root first,
leaf last), then reports NotRevoked, Revoked, or Unavailable per R.4.3,
failing closed on an incomplete lineage per R.4.2/R.4.5.

Usage: python3 verify_fixtures.py <fixtures-dir>
"""
import base64
import hashlib
import json
import sys
from pathlib import Path


def verify_badge(doc: dict, kernel_pub_hex: str) -> None:
    import rfc8785
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(kernel_pub_hex))
    sig = bytes(doc["kernel_signature"])
    signing_view = dict(doc)
    signing_view["kernel_signature"] = None
    canonical = rfc8785.dumps(signing_view)
    digest = hashlib.sha256(canonical).digest()
    pub.verify(sig, digest)  # raises InvalidSignature on failure


def verify_request(req: dict, holder_pub_hex: str, vaid_id: str, tenant_id: str) -> bool:
    """Returns True iff the x-synthera-signature verifies over the headers'
    own timestamp/nonce and body; mirrors the camelCase RequestAuthPayload
    the signer actually used."""
    import rfc8785
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    headers = req["headers"]
    pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(holder_pub_hex))
    body = bytes.fromhex(req["body_hex"])
    payload = {
        "vaidId": vaid_id,
        "method": req["method"],
        "path": req["path"],
        "bodySha256": hashlib.sha256(body).hexdigest(),
        "tenantId": tenant_id,
        "timestamp": headers["x-synthera-timestamp"],
        "clientNonce": headers["x-synthera-nonce"],
    }
    canonical = rfc8785.dumps(payload)
    digest = hashlib.sha256(canonical).digest()
    sig = base64.b64decode(headers["x-synthera-signature"])
    try:
        pub.verify(sig, digest)
        return True
    except InvalidSignature:
        return False


# ---------------------------------------------------------------------------
# RevocationCheck seam, consuming only what this pack ships (docs plus
# revocation-list.json) -- see docs/spec/revocation.md R.4.
# ---------------------------------------------------------------------------


def assemble_lineage(leaf: dict, known_docs: dict) -> list[str] | None:
    """Root first, leaf last. None means Incomplete (R.4.2) -> Unavailable."""
    chain = [leaf["vaid_id"]]
    next_parent = leaf.get("parent_vaid")
    while next_parent is not None:
        if next_parent in chain:
            return None  # cycle
        chain.append(next_parent)
        parent_doc = known_docs.get(next_parent)
        if parent_doc is None:
            return None  # unresolvable: Incomplete
        next_parent = parent_doc.get("parent_vaid")
    chain.reverse()
    return chain


def check_lineage(lineage: list[str] | None, revoked_ids: set[str]) -> str:
    if lineage is None:
        return "Unavailable"
    if any(v in revoked_ids for v in lineage):
        return "Revoked"
    return "NotRevoked"


def revocation_demo(fixtures_dir: Path, revoked_ids: set[str], results: list[str]) -> None:
    known_docs: dict[str, dict] = {}
    for path in sorted(fixtures_dir.glob("*.json")):
        if path.name == "revocation-list.json":
            continue
        data = json.loads(path.read_text())
        for key in ("vaid_document", "root_vaid_document", "child_vaid_document"):
            doc = data.get(key)
            if doc is not None:
                known_docs[doc["vaid_id"]] = doc

    checks = [
        ("valid_single_hop.json", "vaid_document"),
        ("valid_one_hop_delegation.json", "child_vaid_document"),
        ("revoked_before_action.json", "vaid_document"),
        ("incomplete_chain.json", "child_vaid_document"),
    ]
    for fname, key in checks:
        data = json.loads((fixtures_dir / fname).read_text())
        leaf = data[key]
        lineage = assemble_lineage(leaf, known_docs)
        status = check_lineage(lineage, revoked_ids)
        results.append(f"REVOCATION  {fname}:{key}  lineage={lineage}  status={status}")


def main():
    fixtures_dir = Path(sys.argv[1] if len(sys.argv) > 1 else "fixtures-out")
    results = []
    for path in sorted(fixtures_dir.glob("*.json")):
        if path.name == "revocation-list.json":
            continue
        data = json.loads(path.read_text())
        case = data["case"]
        kernel_pub = data["kernel_public_key_hex"]

        docs = []
        for key in ("vaid_document", "root_vaid_document", "child_vaid_document"):
            if data.get(key) is not None:
                docs.append((key, data[key]))

        for key, doc in docs:
            verify_badge(doc, kernel_pub)
            results.append(f"OK  {case}: {key} kernel_signature verifies (RFC 8785 + SHA-256 + Ed25519)")

        # v4: valid_one_hop_delegation now ships a request too, signed by
        # the CHILD (its own badge, not the root's) -- added alongside
        # valid_single_hop's pre-existing root-signed request.
        request_doc_key = {
            "valid_single_hop": "vaid_document",
            "valid_one_hop_delegation": "child_vaid_document",
            "expired_badge": "vaid_document",
            "revoked_before_action": "vaid_document",
        }.get(case)
        if request_doc_key is not None:
            doc = data[request_doc_key]
            ok = verify_request(
                data["request"], data["request"]["holder_public_key_hex"],
                doc["vaid_id"], doc["tenant_id"],
            )
            assert ok, f"{case} request PoP must verify"
            results.append(f"OK  {case}: request PoP signature verifies")

    revocation_list = json.loads((fixtures_dir / "revocation-list.json").read_text())
    revoked_ids = set(revocation_list["revoked_vaid_ids"])
    revocation_demo(fixtures_dir, revoked_ids, results)

    print("\n".join(results))
    print(f"\n{len(results)} independent checks, all OK (0 failures)")


if __name__ == "__main__":
    main()

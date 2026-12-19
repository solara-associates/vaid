"""Local, hermetic stand-in for a SPIRE trust domain: a self-signed CA plus one
SVID leaf, generated in-process with ``cryptography``.

**Stubbed.** This is not a running SPIRE Server/Agent — there is no SPIFFE
Workload API socket, no node attestation, and no rotation. It supplies exactly
what :mod:`vaid_spiffe` needs to verify an SVID chain (a trust bundle and a
leaf certificate carrying a ``spiffe://`` URI SAN) and nothing else. A real
deployment points :func:`vaid_spiffe.svid.verify_svid_chain` at a SPIRE
Server's actual trust bundle and takes the leaf from the Workload API instead
of from this module. Allan would need to supply or stand up that SPIRE
instance to replace this stub; nothing here reaches any network.
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def make_root_ca(common_name: str):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now() - datetime.timedelta(hours=1))
        .not_valid_after(_now() + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    return key, cert


def make_svid_leaf(ca_key, ca_cert, *, spiffe_id: str):
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "dev svid")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(_now() - datetime.timedelta(hours=1))
        .not_valid_after(_now() + datetime.timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(spiffe_id)]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    return leaf_key, cert


@dataclass(frozen=True)
class DevSvid:
    trust_domain: str
    spiffe_id: str
    leaf_key: object
    leaf_der: bytes
    trust_bundle_der: list[bytes]


def issue_dev_svid(trust_domain: str, workload_path: str) -> DevSvid:
    """Mint one dev SVID under a fresh dev trust domain. ``workload_path`` is
    the SPIFFE ID path, e.g. ``"agent/a"`` -> ``spiffe://<trust_domain>/agent/a``."""
    ca_key, ca_cert = make_root_ca(f"dev CA for {trust_domain}")
    spiffe_id = f"spiffe://{trust_domain}/{workload_path}"
    leaf_key, leaf_cert = make_svid_leaf(ca_key, ca_cert, spiffe_id=spiffe_id)
    return DevSvid(
        trust_domain=trust_domain,
        spiffe_id=spiffe_id,
        leaf_key=leaf_key,
        leaf_der=leaf_cert.public_bytes(serialization.Encoding.DER),
        trust_bundle_der=[ca_cert.public_bytes(serialization.Encoding.DER)],
    )

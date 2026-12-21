"""An ATIF v2.0 extension carrying a reference to a signed delegation record.

Prototype for the companion RFC. Two halves:

- ``extension``: the payload shape and the ``get``/``set`` helpers a producer and
  a reader use, on plain ATIF dicts, with no optional extras required.
- ``verify``: resolving a reference to the VAID document it names and verifying
  that document's chain offline, then comparing the ATIF claim to the signed one.
"""

from .extension import (
    NAMESPACE,
    RECORD_TYPE_VAID,
    DelegationRef,
    DelegationVerification,
    get_delegation,
    record_digest,
    resolve_delegation,
    set_delegation,
)
from .verify import (
    BUNDLE_NAMESPACE,
    Finding,
    ReferenceCheck,
    check_document,
    check_reference,
    iter_references,
    load_records,
)

__all__ = [
    "BUNDLE_NAMESPACE",
    "NAMESPACE",
    "RECORD_TYPE_VAID",
    "DelegationRef",
    "DelegationVerification",
    "Finding",
    "ReferenceCheck",
    "check_document",
    "check_reference",
    "get_delegation",
    "iter_references",
    "load_records",
    "record_digest",
    "resolve_delegation",
    "set_delegation",
]

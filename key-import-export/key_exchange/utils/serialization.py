"""
Helpers for passing RSA key-cryptogram exchange state between environments.

When the KDH (HSM) and KRD (AWS Payment Cryptography) run in separate
environments, the interim results of each phase are handed off as a JSON file.
x509 certificates cannot be JSON serialized directly, so they are encoded here
as base64 of the PEM text (headers included), the same encoding AWS Payment
Cryptography uses for certificates, and reconstructed on the other side.
"""

import base64
import json

from cryptography import x509
from cryptography.hazmat.primitives import serialization


def certificate_to_base64(certificate: x509.Certificate) -> str:
    """Serialize an x509 certificate to base64 of its PEM text (the APC format)."""
    return base64.b64encode(certificate.public_bytes(encoding=serialization.Encoding.PEM)).decode("UTF-8")


def certificate_from_base64(certificate_base64: str) -> x509.Certificate:
    """
    Reconstruct an x509 certificate from base64 of its PEM text. Raw PEM text
    (starting with -----BEGIN), as written by earlier versions, is also accepted.
    """
    if certificate_base64.lstrip().startswith("-----BEGIN"):
        return x509.load_pem_x509_certificate(certificate_base64.encode("UTF-8"))
    return x509.load_pem_x509_certificate(base64.b64decode(certificate_base64))


def write_state(path: str, state: dict) -> None:
    """Write interim exchange state to a JSON file."""
    with open(path, "w") as f:
        json.dump(state, f, indent=4, sort_keys=True)


def read_state(path: str) -> dict:
    """Read interim exchange state from a JSON file."""
    with open(path, "r") as f:
        return json.load(f)

# -*- coding: utf-8 -*-
"""
Cyber Hashira — Local Inspection Proxy Root CA & Leaf Certificate Generator (Item 3)
Generates a local Root CA for authorized HTTPS debugging/inspection in the user's browser
and issues per-host leaf certificates signed by that CA.
"""

import datetime
import ipaddress
import threading
from pathlib import Path
from typing import Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CA_DIR = REPO_ROOT / "evidence_vault" / "ca"
_CA_LOCK = threading.Lock()


def ensure_root_ca(ca_dir: Path = DEFAULT_CA_DIR) -> Tuple[Path, Path]:
    """Ensure local Cyber Hashira Root CA keypair & certificate exist."""
    ca_dir = Path(ca_dir)
    ca_dir.mkdir(parents=True, exist_ok=True)
    cert_path = ca_dir / "hashira-ca.crt"
    key_path = ca_dir / "hashira-ca.key"

    with _CA_LOCK:
        if cert_path.is_file() and key_path.is_file():
            return cert_path, key_path

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Cyber Hashira Local Inspection CA"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Cyber Hashira Root CA"),
        ])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_encipherment=False,
                    content_commitment=False,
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

        key_path.write_bytes(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        return cert_path, key_path


def get_host_cert_paths(hostname: str, ca_dir: Path = DEFAULT_CA_DIR) -> Tuple[Path, Path]:
    """Generate or return cached leaf TLS cert & key for hostname signed by Root CA."""
    ca_cert_path, ca_key_path = ensure_root_ca(ca_dir)
    hosts_dir = Path(ca_dir) / "hosts"
    hosts_dir.mkdir(parents=True, exist_ok=True)

    safe_name = "".join(c if c.isalnum() or c in ".-_" else "_" for c in hostname.lower())
    leaf_cert_path = hosts_dir / f"{safe_name}.crt"
    leaf_key_path = hosts_dir / f"{safe_name}.key"

    with _CA_LOCK:
        if leaf_cert_path.is_file() and leaf_key_path.is_file():
            return leaf_cert_path, leaf_key_path

        ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
        ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=None)

        leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Cyber Hashira Inspection Leaf"),
            x509.NameAttribute(NameOID.COMMON_NAME, hostname[:64]),
        ])

        san_entries = []
        try:
            ip_obj = ipaddress.ip_address(hostname)
            san_entries.append(x509.IPAddress(ip_obj))
        except ValueError:
            san_entries.append(x509.DNSName(hostname))

        now = datetime.datetime.now(datetime.timezone.utc)
        leaf_cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_cert.subject)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(ca_key, hashes.SHA256())
        )

        leaf_key_path.write_bytes(
            leaf_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        leaf_cert_path.write_bytes(leaf_cert.public_bytes(serialization.Encoding.PEM))
        return leaf_cert_path, leaf_key_path

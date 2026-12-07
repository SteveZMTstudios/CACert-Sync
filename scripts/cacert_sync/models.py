"""Immutable certificate identity and result models."""

from __future__ import annotations

import base64
import datetime
import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, padding, rsa
from cryptography.x509.oid import NameOID


def _utc_from_cert_time(dt: datetime.datetime) -> datetime.datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)


def _format_gmt_time(dt: datetime.datetime) -> str:
    utc_dt = _utc_from_cert_time(dt)
    return utc_dt.strftime("%b %d %H:%M:%S %Y GMT")


def _extract_name_attr(name: x509.Name, oid: x509.ObjectIdentifier) -> str:
    attrs = name.get_attributes_for_oid(oid)
    if not attrs:
        return ""
    # Take the last (most specific / leaf-most) RDN value for ADCS-style multi-CN DNs.
    val = attrs[-1].value
    return val if isinstance(val, str) else str(val)


def _format_name(name: x509.Name) -> str:
    try:
        return name.rfc4514_string()
    except Exception:
        parts = []
        for attr in name:
            parts.append(f"{attr.oid._name}={attr.value}")
        return ", ".join(parts)


def _verify_self_signed(cert: x509.Certificate) -> bool:
    if cert.issuer != cert.subject:
        return False
    try:
        pub = cert.public_key()
        if isinstance(pub, rsa.RSAPublicKey):
            sig_params = cert.signature_algorithm_parameters
            if isinstance(sig_params, padding.PSS):
                pub.verify(
                    cert.signature,
                    cert.tbs_certificate_bytes,
                    sig_params,
                    cert.signature_hash_algorithm,
                )
            else:
                pub.verify(
                    cert.signature,
                    cert.tbs_certificate_bytes,
                    padding.PKCS1v15(),
                    cert.signature_hash_algorithm,
                )
            return True
        if isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                ec.ECDSA(cert.signature_hash_algorithm),
            )
            return True
        if isinstance(pub, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
            pub.verify(cert.signature, cert.tbs_certificate_bytes)
            return True
        if isinstance(pub, dsa.DSAPublicKey):
            pub.verify(
                cert.signature,
                cert.tbs_certificate_bytes,
                cert.signature_hash_algorithm,
            )
            return True
    except (InvalidSignature, ValueError, TypeError):
        return False
    except Exception:
        return False
    return False


def _extract_public_key_info(cert: x509.Certificate) -> Tuple[str, str]:
    try:
        pub = cert.public_key()
        if isinstance(pub, rsa.RSAPublicKey):
            return "RSA", f"{pub.key_size} bit"
        if isinstance(pub, ec.EllipticCurvePublicKey):
            return "EC", f"{pub.curve.name} ({pub.key_size} bit)"
        if isinstance(pub, ed25519.Ed25519PublicKey):
            return "Ed25519", "256 bit"
        if isinstance(pub, ed448.Ed448PublicKey):
            return "Ed448", "456 bit"
        if isinstance(pub, dsa.DSAPublicKey):
            return "DSA", f"{pub.key_size} bit"
        return type(pub).__name__, ""
    except Exception:
        return "未知", ""


def _extract_key_usage(cert: x509.Certificate) -> str:
    try:
        ext = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound:
        return "无"
    except Exception:
        return "未知"

    flags = [
        ("Digital Signature", ext.digital_signature),
        ("Non Repudiation", ext.content_commitment),
        ("Key Encipherment", ext.key_encipherment),
        ("Data Encipherment", ext.data_encipherment),
        ("Key Agreement", ext.key_agreement),
        ("Certificate Sign", ext.key_cert_sign),
        ("CRL Sign", ext.crl_sign),
    ]
    enabled = [label for label, active in flags if active]
    return ", ".join(enabled) if enabled else "无"


def _extract_basic_constraints(cert: x509.Certificate) -> str:
    try:
        ext = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        parts = [f"CA:{'TRUE' if ext.ca else 'FALSE'}"]
        if ext.path_length is not None:
            parts.append(f"pathlen:{ext.path_length}")
        return ", ".join(parts)
    except x509.ExtensionNotFound:
        return "无"
    except Exception:
        return "未知"


@dataclass(frozen=True)
class CertificateIdentity:
    """Immutable X.509 certificate identity and display metadata.

    Separates cryptographic identity (sha1, sha256, spki_sha256, issuer_der,
    serial_hex) from display fields so callers never confuse certificate hashes
    with SPKI hashes or subject+SPKI hashes.
    """

    der: bytes
    pem: str
    sha1: str
    sha256: str
    md5: str
    spki_sha256: str
    subject_spki_sha256: str
    issuer_der: bytes
    issuer_der_b64: str
    serial_hex: str
    subject_cn: str
    subject_o: str
    subject_ou: str
    issuer_cn: str
    issuer_o: str
    full_subject: str
    full_issuer: str
    not_before_dt: datetime.datetime
    not_after_dt: datetime.datetime
    not_before: str
    not_after: str
    version: str
    signature_algorithm: str
    public_key_algorithm: str
    public_key_size: str
    key_usage: str
    basic_constraints: str
    is_self_signed: bool

    @classmethod
    def from_der(cls, der_bytes: bytes) -> "CertificateIdentity":
        cert = x509.load_der_x509_certificate(der_bytes)
        return cls._from_x509(cert, der_bytes)

    @classmethod
    def from_pem(cls, pem_data: bytes | str) -> "CertificateIdentity":
        raw = pem_data.encode("utf-8") if isinstance(pem_data, str) else pem_data
        cert = x509.load_pem_x509_certificate(raw)
        der_bytes = cert.public_bytes(serialization.Encoding.DER)
        return cls._from_x509(cert, der_bytes)

    @classmethod
    def _from_x509(cls, cert: x509.Certificate, der_bytes: bytes) -> "CertificateIdentity":
        pem_str = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
        sha1 = hashlib.sha1(der_bytes).hexdigest().lower()
        sha256 = hashlib.sha256(der_bytes).hexdigest().lower()
        md5 = hashlib.md5(der_bytes).hexdigest().lower()

        spki_der = cert.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        subject_der = cert.subject.public_bytes()
        spki_sha256 = hashlib.sha256(spki_der).hexdigest().lower()
        subject_spki_sha256 = hashlib.sha256(subject_der + spki_der).hexdigest().lower()

        issuer_der = cert.issuer.public_bytes()
        issuer_der_b64 = base64.b64encode(issuer_der).decode("ascii")
        serial_hex = format(cert.serial_number, "x").lower()

        not_before_dt = _utc_from_cert_time(
            cert.not_valid_before_utc if hasattr(cert, "not_valid_before_utc") else cert.not_valid_before
        )
        not_after_dt = _utc_from_cert_time(
            cert.not_valid_after_utc if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after
        )

        pub_alg, pub_size = _extract_public_key_info(cert)
        try:
            sig_alg = cert.signature_algorithm_oid._name or str(cert.signature_algorithm_oid.dotted_string)
        except Exception:
            sig_alg = "未知"

        version_num = cert.version.value + 1 if hasattr(cert.version, "value") else 3

        return cls(
            der=der_bytes,
            pem=pem_str,
            sha1=sha1,
            sha256=sha256,
            md5=md5,
            spki_sha256=spki_sha256,
            subject_spki_sha256=subject_spki_sha256,
            issuer_der=issuer_der,
            issuer_der_b64=issuer_der_b64,
            serial_hex=serial_hex,
            subject_cn=_extract_name_attr(cert.subject, NameOID.COMMON_NAME),
            subject_o=_extract_name_attr(cert.subject, NameOID.ORGANIZATION_NAME),
            subject_ou=_extract_name_attr(cert.subject, NameOID.ORGANIZATIONAL_UNIT_NAME),
            issuer_cn=_extract_name_attr(cert.issuer, NameOID.COMMON_NAME),
            issuer_o=_extract_name_attr(cert.issuer, NameOID.ORGANIZATION_NAME),
            full_subject=_format_name(cert.subject),
            full_issuer=_format_name(cert.issuer),
            not_before_dt=not_before_dt,
            not_after_dt=not_after_dt,
            not_before=_format_gmt_time(not_before_dt),
            not_after=_format_gmt_time(not_after_dt),
            version=str(version_num),
            signature_algorithm=sig_alg,
            public_key_algorithm=pub_alg,
            public_key_size=pub_size,
            key_usage=_extract_key_usage(cert),
            basic_constraints=_extract_basic_constraints(cert),
            is_self_signed=_verify_self_signed(cert),
        )

    @property
    def display_name(self) -> str:
        return self.subject_cn or self.subject_ou or self.subject_o or f"CA_{self.sha1[:8]}"

    @property
    def issuer_display(self) -> str:
        return self.subject_o or self.subject_cn or self.issuer_o or self.issuer_cn or "未知"

    def normalized_filename(self) -> Path:
        base = self.subject_cn or self.subject_ou or self.subject_o or f"ca_{self.sha1[:8]}"
        safe_name = re.sub(r"[^a-zA-Z0-9_-]", "_", base)
        safe_name = re.sub(r"_+", "_", safe_name).strip("_")
        if len(safe_name) > 50:
            safe_name = safe_name[:50].rstrip("_")
        if not safe_name:
            safe_name = f"ca_{self.sha1[:8]}"
        return Path(f"{safe_name}_{self.sha1[:8]}.crt")

    def is_valid_at(self, now: datetime.datetime) -> bool:
        utc_now = _utc_from_cert_time(now)
        return self.not_before_dt <= utc_now <= self.not_after_dt


@dataclass
class SourceResult:
    """Explicit result from a trust or certificate source."""

    source: str
    certs: List[CertificateIdentity]
    ok: bool
    error: Optional[str] = None
    metadata: Dict[str, object] = field(default_factory=dict)


@dataclass(frozen=True)
class TrustDecision:
    """Outcome of TrustPolicy evaluation."""

    trusted: bool
    reason: str
    sources: Tuple[str, ...] = ()
    purposes: Tuple[str, ...] = ()

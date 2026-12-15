"""Multi-source certificate revocation store (deep module)."""

from __future__ import annotations

import base64
import csv
import datetime
import hashlib
import io
import json
import logging
import os
import platform
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from asn1crypto import cms, core
from asn1crypto.parser import parse as asn1_parse
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID

from . import ccadb
from .models import CertificateIdentity
from .provenance import EVIDENCE, utc_now_iso
from .sources import http_get_bytes

logger = logging.getLogger("ca-cert-sync")


def _normalize_hex(value: str) -> str:
    return re.sub(r"[^0-9a-fA-F]", "", value).lower()


def _normalize_serial_b64(serial_b64: str) -> Optional[str]:
    try:
        raw = base64.b64decode(serial_b64, validate=True)
        if not raw:
            return None
        return format(int.from_bytes(raw, "big"), "x").lower()
    except Exception:
        return None


# Pinned Microsoft Root Certificate Authority 2010 (SHA-1: 3b1efd3a66ea28b16697394703a72ca340a05bd5)
MICROSOFT_ROOT_CA_2010_B64 = (
    "MIIF7TCCA9WgAwIBAgIQKMw6Jb+6RKxEmptYa0M5qjANBgkqhkiG9w0BAQsFADCB"
    "iDELMAkGA1UEBhMCVVMxEzARBgNVBAgTCldhc2hpbmd0b24xEDAOBgNVBAcTB1Jl"
    "ZG1vbmQxHjAcBgNVBAoTFU1pY3Jvc29mdCBDb3Jwb3JhdGlvbjEyMDAGA1UEAxMp"
    "TWljcm9zb2Z0IFJvb3QgQ2VydGlmaWNhdGUgQXV0aG9yaXR5IDIwMTAwHhcNMTAw"
    "NjIzMjE1NzI0WhcNMzUwNjIzMjIwNDAxWjCBiDELMAkGA1UEBhMCVVMxEzARBgNV"
    "BAgTCldhc2hpbmd0b24xEDAOBgNVBAcTB1JlZG1vbmQxHjAcBgNVBAoTFU1pY3Jv"
    "c29mdCBDb3Jwb3JhdGlvbjEyMDAGA1UEAxMpTWljcm9zb2Z0IFJvb3QgQ2VydGlm"
    "aWNhdGUgQXV0aG9yaXR5IDIwMTAwggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIK"
    "AoICAQC5CJ4o5OTsBk5QaLNBxXvrrraOr4G6IkQfZTRpTL5wQBfyFnvief2G7Q05"
    "9BuorZKQHss9do9a2bWREC48BY2KbSRU5x/tVq2DtFCcFaUXdIhZIPwIxYR202j"
    "Ubyh4zly481CQRP/jY1++oZoslhUE1gf+HoQh4EIxEcQoNpTPUKRinsnWq3EAsls"
    "M5pbUCiSW9f/G1bcb18u3IWKvEtyhXTfjGvsaRpjAm8DnYx8qCJMCfh5qjvKfGI"
    "nkIoWisYRXQP/1DthvnO3iRTEBzRfpf7CBReOqIUAmoXKqp088AQV+7oNYsV4GY5"
    "likXiCtw2TDCRqtBvbJ+xflQQ/k0ow9ZcYs6f5GaeTMx0ByNsiUlzXJclG+aL7h"
    "1lDvptisY0thkQaRqx4YX4wCfquicRBKiJmA5E5RZzHiwyoyg0v+1LqDPdjMyOd/"
    "rAfrWfWp1ADxgRwY7UssYZaQ7f7rvluKW4hIUEmBozJw+6wwoWTobmF2eYybEtMP"
    "9Zdo+W1nXfDnMBVt3QA47g4q4OXUOGaQiQdxsCjMNEaWshSNPdz8ccYHzOteuzLQ"
    "WDzI5QgwkhFrFxRxi6AwuJ3Fb2Fh+02nZaR7gC1o3Dsn+ONgGiDdrqvXXBSIhbiZ"
    "vu6s8XC9z4vd6bK3sGmxkhMwzdRI9Mn17hOcJbwoUR2r3jPmuFmEwIDAQABo1Ew"
    "TzALBgNVHQ8EBAMCAYYwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4EFgQU1fZWy4/o"
    "olxiaNE9lJBb186aGMQwEAYJKwYBBAGCNxUBBAMCAQAwDQYJKoZIhvcNAQELBQAD"
    "ggIBAKylloy/u66m9tdxh0MxVoj9HDJxWzW31PCR8q834hTx8wImBT4WFH8UurhP"
    "+4mysufUCcxtuVs7ZGVwZrfysVrfGgLz9VG4Z215879We+SEuSsem0CcJjT5RxiY"
    "adgc17bRv49hwmfEte9gQ44QGzZJ5CDKrafBsSdlCfjN9Vsq0IQz8+8f8vWcC1iT"
    "N6B1oN5y3mx1KmYi9YwGMFafQLkwqkB3FYLXi+zA07K9g8V3DB6urxlToE15cZ8P"
    "rzDOZ/nWLMwiQXoH8pdCGM5ZeRBV3m8Q5Ljag2ZAFgloI1uXLiaaArtXjMW4umli"
    "MoCJnqH9wJJ8eyszGYQqY8UAaGL6n0eNmXpFOqfp7e5pQrXzgZtHVhB7/HA2hBh"
    "z6u/5l02eMyPdJgu6Krc/RNyDJ/+9YVkrEbfKT9vFiwwcMa4y+Pi5Qvd/3GGadrF"
    "aBOERPWZFtxhxvskkhdbz1LpBNF0SLSW5jaYTSG1LsAd9mZMJYYF0VyaKq2nj5Nn"
    "HiMwk2OxSJFwevJEU4pbe6wrant1fs1vb1ILsxiBQhyVAOvvH7s3+M+Vuw4QJVQM"
    "lOcDpNV1lMaj2v6AJzSnHszYyLtyV84PBWs+LjfbqsyH4pO0eMQ62TBGrYAukEiM"
    "iF6M2ZIKRBBLgq28ey1AFYbRA/1mGcdHVM2l8qXOKONdkDPFp"
)


def _builtin_microsoft_roots() -> List[x509.Certificate]:
    return [x509.load_der_x509_certificate(base64.b64decode(MICROSOFT_ROOT_CA_2010_B64))]


def _verify_cert_sig(cert: x509.Certificate, issuer_cert: x509.Certificate) -> None:
    pub = issuer_cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        pub.verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), cert.signature_hash_algorithm)
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        pub.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(cert.signature_hash_algorithm))
    else:
        raise ValueError(f"Unsupported issuer public key type: {type(pub).__name__}")


def _cert_time_utc(cert: x509.Certificate, attr: str) -> str:
    value = getattr(cert, f"{attr}_utc", None)
    if value is None:
        value = getattr(cert, attr)
    if value.tzinfo is None:
        value = value.replace(tzinfo=datetime.timezone.utc)
    return value.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _describe_x509(cert: x509.Certificate) -> Dict[str, Any]:
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial": format(cert.serial_number, "x").lower(),
        "not_before": _cert_time_utc(cert, "not_valid_before"),
        "not_after": _cert_time_utc(cert, "not_valid_after"),
        "sha256": hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest(),
    }


def _verify_pkcs7_signature(
    stl_bytes: bytes,
    trusted_root_certs: Optional[Sequence[CertificateIdentity]] = None,
) -> Dict[str, Any]:
    """Cryptographically verify PKCS#7 SignedData message_digest, signature, and Microsoft signer chain."""
    content_info = cms.ContentInfo.load(stl_bytes)
    if content_info["content_type"].native != "signed_data":
        raise ValueError("STL file is not PKCS#7 SignedData")

    signed_data = content_info["content"]
    signer_infos = signed_data["signer_infos"]
    if len(signer_infos) < 1:
        raise ValueError("STL SignedData has no signer_infos")

    ec_content = signed_data["encap_content_info"]["content"]
    raw_content = ec_content.contents if hasattr(ec_content, "contents") else bytes(ec_content)
    details: Dict[str, Any] = {
        "standard": "PKCS#7 / RFC 5652 SignedData",
        "signed_content_sha256": hashlib.sha256(raw_content).hexdigest(),
        "signed_content_bytes": len(raw_content),
        "message_digest_verified": False,
        "signature_verified": False,
        "microsoft_organization_verified": False,
        "chain_verified": False,
        "anchor_verified": False,
    }

    certs_x509: List[x509.Certificate] = []
    for c in signed_data["certificates"]:
        certs_x509.append(x509.load_der_x509_certificate(c.chosen.dump()))

    si = signer_infos[0]
    alg_name = str(si["digest_algorithm"]["algorithm"].native).lower()
    hash_map = {
        "sha256": (hashlib.sha256, hashes.SHA256),
        "sha384": (hashlib.sha384, hashes.SHA384),
        "sha512": (hashlib.sha512, hashes.SHA512),
        "sha1": (hashlib.sha1, hashes.SHA1),
    }
    if alg_name not in hash_map:
        raise ValueError(f"Unsupported STL digest algorithm: {alg_name}")
    py_hash, crypto_hash_cls = hash_map[alg_name]
    details["digest_algorithm"] = alg_name

    signed_attrs = si["signed_attrs"]
    msg_digest = None
    for attr in signed_attrs:
        if attr["type"].native == "message_digest":
            msg_digest = attr["values"][0].native
            break
    if not isinstance(msg_digest, bytes) or py_hash(raw_content).digest() != msg_digest:
        raise ValueError("STL PKCS#7 message_digest mismatch")
    details["message_digest_verified"] = True

    sid = si["sid"].chosen
    signer_serial = sid["serial_number"].native
    signer_cert = next((c for c in certs_x509 if c.serial_number == signer_serial), None)
    if signer_cert is None:
        raise ValueError("STL signer certificate not found in SignedData certificates")

    # Verify signer is Microsoft Corporation and NOT self-signed
    if signer_cert.issuer == signer_cert.subject:
        raise ValueError("Self-signed STL signer certificate is forbidden")
    org_attrs = signer_cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    if not any(a.value == "Microsoft Corporation" for a in org_attrs):
        raise ValueError(f"Unexpected STL signer organization: {signer_cert.subject.rfc4514_string()}")
    details["microsoft_organization_verified"] = True
    details["signer"] = _describe_x509(signer_cert)

    # RFC 5652 §5.4: signedAttrs are hashed/signed as EXPLICIT SET OF (tag 0x31)
    sa_der = bytearray(signed_attrs.dump())
    sa_der[0] = 0x31
    pub = signer_cert.public_key()
    sig_bytes = si["signature"].native
    if isinstance(pub, rsa.RSAPublicKey):
        pub.verify(sig_bytes, bytes(sa_der), padding.PKCS1v15(), crypto_hash_cls())
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        pub.verify(sig_bytes, bytes(sa_der), ec.ECDSA(crypto_hash_cls()))
    else:
        raise ValueError(f"Unsupported STL signer public key: {type(pub).__name__}")
    details["signature_verified"] = True

    # Verify signer -> intermediate chain within embedded certificates
    chain: List[Dict[str, Any]] = [_describe_x509(signer_cert)]
    current = signer_cert
    visited = {signer_cert.serial_number}
    while current.issuer != current.subject:
        parent = next(
            (
                c
                for c in certs_x509
                if c.subject == current.issuer and c.serial_number not in visited
            ),
            None,
        )
        if parent is None:
            break
        _verify_cert_sig(current, parent)
        visited.add(parent.serial_number)
        chain.append(_describe_x509(parent))
        current = parent
    details["chain_verified"] = len(chain) >= 1
    details["chain"] = chain

    # Always anchor the top-level certificate to pinned Microsoft Root CA(s)
    ms_roots = _builtin_microsoft_roots()
    pinned_root_sha256 = {
        hashlib.sha256(r.public_bytes(serialization.Encoding.DER)).hexdigest() for r in ms_roots
    }
    if trusted_root_certs:
        for rc in trusted_root_certs:
            if "Microsoft" in rc.full_subject:
                ms_roots.append(x509.load_der_x509_certificate(rc.der))

    root_match = next((r for r in ms_roots if r.subject == current.issuer), None)
    if root_match is None:
        raise ValueError(f"STL issuer not chained to pinned Microsoft root: {current.issuer.rfc4514_string()}")
    _verify_cert_sig(current, root_match)
    details["anchor_verified"] = True
    details["anchor"] = _describe_x509(root_match)
    details["anchor_pinned_by_cacert_sync"] = (
        hashlib.sha256(root_match.public_bytes(serialization.Encoding.DER)).hexdigest()
        in pinned_root_sha256
    )
    return details


def verify_and_extract_cab_stl_details(
    cab_bytes: bytes,
    trusted_root_certs: Optional[Sequence[CertificateIdentity]] = None,
) -> Tuple[bytes, Dict[str, Any]]:
    """Verify a Windows CAB and return the extracted STL plus signature evidence."""
    if len(cab_bytes) < 32 or cab_bytes[:4] != b"MSCF":
        raise ValueError("Invalid CAB file: missing MSCF magic header")

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        cab_path = tmp_path / "bundle.cab"
        out_dir = tmp_path / "extracted"
        out_dir.mkdir(parents=True, exist_ok=True)
        cab_path.write_bytes(cab_bytes)

        if platform.system().lower() == "windows":
            out_stl = out_dir / "extracted.stl"
            subprocess.run(
                ["expand", str(cab_path), str(out_stl)],
                check=True,
                capture_output=True,
                text=True,
            )
            stl_files = [out_stl] if out_stl.exists() else []
        else:
            subprocess.run(
                ["cabextract", "-q", "-d", str(out_dir), str(cab_path)],
                check=True,
                capture_output=True,
                text=True,
            )
            stl_files = list(out_dir.glob("*.stl"))
        if not stl_files:
            raise ValueError("CAB archive did not contain any .stl file")

        stl_bytes = stl_files[0].read_bytes()
        details = _verify_pkcs7_signature(stl_bytes, trusted_root_certs=trusted_root_certs)
        details["cab_sha256"] = hashlib.sha256(cab_bytes).hexdigest()
        details["cab_bytes"] = len(cab_bytes)
        details["stl_sha256"] = hashlib.sha256(stl_bytes).hexdigest()
        details["stl_bytes"] = len(stl_bytes)
        return stl_bytes, details


def verify_and_extract_cab_stl(
    cab_bytes: bytes,
    trusted_root_certs: Optional[Sequence[CertificateIdentity]] = None,
) -> bytes:
    """Verify MSCF header, extract .stl from CAB, and cryptographically verify PKCS#7 SignedData."""
    stl_bytes, _details = verify_and_extract_cab_stl_details(
        cab_bytes, trusted_root_certs=trusted_root_certs
    )
    return stl_bytes


def parse_windows_stl_hashes(stl_bytes: bytes) -> Tuple[Set[str], Set[str], Set[str]]:
    """Extract MD5, SHA-1, and SHA-256 subject identifiers from a verified Windows STL."""
    md5_set: Set[str] = set()
    sha1_set: Set[str] = set()
    sha256_set: Set[str] = set()

    content_info = cms.ContentInfo.load(stl_bytes)
    signed_data = content_info["content"]
    ec_content = signed_data["encap_content_info"]["content"]
    ctl_bytes = ec_content.contents if hasattr(ec_content, "contents") else bytes(ec_content)
    if not isinstance(ctl_bytes, bytes) or not ctl_bytes:
        return md5_set, sha1_set, sha256_set

    pos = 0
    while pos < len(ctl_bytes):
        cls, method, tag, header, val, trailer = asn1_parse(ctl_bytes[pos:])
        pos += len(header) + len(val) + len(trailer)
        if cls == 0 and method == 1 and tag == 16:
            ipos = 0
            while ipos < len(val):
                e_cls, e_meth, e_tag, e_hdr, e_val, e_tr = asn1_parse(val[ipos:])
                ipos += len(e_hdr) + len(e_val) + len(e_tr)
                if e_cls == 0 and e_meth == 1 and e_tag == 16 and e_val:
                    s_cls, s_meth, s_tag, _, s_val, _ = asn1_parse(e_val)
                    if s_cls == 0 and s_meth == 0 and s_tag == 4:
                        if len(s_val) == 16:
                            md5_set.add(s_val.hex().lower())
                        elif len(s_val) == 20:
                            sha1_set.add(s_val.hex().lower())
                        elif len(s_val) == 32:
                            sha256_set.add(s_val.hex().lower())
    return md5_set, sha1_set, sha256_set


def _iter_tlv(content: bytes):
    pos = 0
    while pos < len(content):
        cls, method, tag, header, value, trailer = asn1_parse(content[pos:])
        step = len(header) + len(value) + len(trailer)
        if step <= 0:
            break
        yield cls, method, tag, header, value, trailer
        pos += step


def _first_primitive(content: bytes, tag_wanted: int = 4, length: Optional[int] = None) -> Optional[bytes]:
    for cls, method, tag, _header, value, _trailer in _iter_tlv(content):
        if cls == 0 and method == 0 and tag == tag_wanted and (length is None or len(value) == length):
            return value
        if method == 1:
            found = _first_primitive(value, tag_wanted, length)
            if found is not None:
                return found
    return None


def _windows_filetime(raw: bytes) -> datetime.datetime:
    ticks = int.from_bytes(raw, "little")
    return datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc) + datetime.timedelta(
        microseconds=ticks // 10
    )


def parse_windows_authroot_disabled_hashes(
    stl_bytes: bytes,
    now: Optional[datetime.datetime] = None,
) -> Set[str]:
    """Return SHA-1 certificate hashes disabled by AuthRoot CERT_DISALLOWED_FILETIME.

    Microsoft keeps disabled roots in the AuthRoot CTL and adds the
    ``CERT_DISALLOWED_FILETIME_PROP_ID`` (1.3.6.1.4.1.311.10.11.104) attribute.
    After that FILETIME (UTC), the root must no longer be used as a trust anchor.
    The CTL subject identifier is the SHA-1 of the certificate DER, so it can be
    matched directly against ``CertificateIdentity.sha1``.
    """
    utc_now = now or datetime.datetime.now(datetime.timezone.utc)
    if utc_now.tzinfo is None:
        utc_now = utc_now.replace(tzinfo=datetime.timezone.utc)

    content_info = cms.ContentInfo.load(stl_bytes)
    signed_data = content_info["content"]
    ec_content = signed_data["encap_content_info"]["content"]
    ctl_bytes = ec_content.contents if hasattr(ec_content, "contents") else bytes(ec_content)
    if not isinstance(ctl_bytes, bytes) or not ctl_bytes:
        return set()

    disabled: Set[str] = set()
    filetime_oid = "1.3.6.1.4.1.311.10.11.104"

    def parse_attributes(content: bytes) -> Dict[str, bytes]:
        attrs: Dict[str, bytes] = {}
        for cls, method, tag, _header, value, _trailer in _iter_tlv(content):
            if not (cls == 0 and method == 1 and tag == 16):
                continue
            parts = list(_iter_tlv(value))
            if len(parts) < 2:
                continue
            oid_part, value_part = parts[0], parts[1]
            if not (oid_part[0] == 0 and oid_part[2] == 6):
                continue
            oid = core.ObjectIdentifier.load(oid_part[3] + oid_part[4] + oid_part[5]).native
            attrs[oid] = value_part[4] if value_part[1] == 1 else b""
        return attrs

    def walk(content: bytes) -> None:
        for cls, method, tag, _header, value, _trailer in _iter_tlv(content):
            if method != 1:
                continue
            parts = list(_iter_tlv(value))
            if (
                len(parts) == 2
                and parts[0][0] == 0
                and parts[0][2] == 4
                and len(parts[0][4]) == 20
                and parts[1][1] == 1
                and parts[1][2] == 17
            ):
                identifier = parts[0][4].hex().lower()
                attrs = parse_attributes(parts[1][4])
                raw_value = attrs.get(filetime_oid)
                if raw_value:
                    raw_filetime = _first_primitive(raw_value, 4, 8)
                    if raw_filetime is not None:
                        raw_int = int.from_bytes(raw_filetime, "little")
                        # 0x7FFF.../0xFFFF... are "never" sentinels, not corruption.
                        if raw_int in (0x7FFFFFFFFFFFFFFF, 0xFFFFFFFFFFFFFFFF):
                            continue
                        try:
                            disabled_at = _windows_filetime(raw_filetime)
                        except (OverflowError, ValueError) as exc:
                            raise ValueError(
                                f"invalid AuthRoot FILETIME {raw_int:#x} for {identifier}"
                            ) from exc
                        if disabled_at <= utc_now:
                            disabled.add(identifier)
                continue
            walk(value)

    walk(ctl_bytes)
    return disabled


class RevocationStore:
    """Deep module encapsulating all revocation sources, persistence, and matching."""

    def __init__(self) -> None:
        self.sha256: Set[str] = set()
        self.sha1: Set[str] = set()
        self.md5: Set[str] = set()
        self.spki_sha256: Set[str] = set()
        self.subject_spki_sha256: Set[str] = set()
        self.onecrl_issuer_serial: Set[Tuple[str, str]] = set()
        self.mozilla_removed_sha256: Set[str] = set()
        self.ccadb_purposes_by_sha256: Dict[str, Set[str]] = {}
        # Raw CCADB rows kept for traceability (removal date, bug ids, CRL URLs).
        self.ccadb_removed_rows: List[ccadb.RemovedRecord] = []
        self.ccadb_all_records: List[ccadb.AllRecord] = []
        self.last_counts: Dict[str, Dict[str, object]] = {}
        # AuthRoot FILETIME disables are a trust-source condition, not a CRL
        # revocation. Keep them out of blacklist.txt, but still reject them
        # while evaluating candidate roots.
        self.windows_authroot_disabled_sha1: Set[str] = set()
        # Signer-chain evidence for the CAB files verified during this run.
        self.last_verifications: Dict[str, Dict[str, Any]] = {}

    @property
    def total_entries(self) -> int:
        return (
            len(self.sha256)
            + len(self.sha1)
            + len(self.md5)
            + len(self.spki_sha256)
            + len(self.subject_spki_sha256)
            + len(self.onecrl_issuer_serial)
            + len(self.mozilla_removed_sha256)
        )

    def load_file(self, path: Path, strict: bool = False) -> int:
        """Load typed or legacy bare-hex revocation entries from a text file.

        With ``strict`` an entry that cannot be parsed is an error rather than
        being skipped, so a truncated override line cannot silently disable an
        emergency revocation.
        """
        if not path.exists():
            return 0
        loaded = 0
        invalid: List[str] = []
        for raw_line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            line = raw_line.split("#", 1)[0].strip()
            if not line:
                continue
            if self._add_entry_line(line):
                loaded += 1
            else:
                invalid.append(line)
        if strict and invalid:
            raise ValueError(
                f"{path.name}: {len(invalid)} unparseable revocation lines, first: {invalid[0][:60]}"
            )
        return loaded

    def _add_entry_line(self, line: str) -> bool:

        def _hex_field(raw: str, length: int) -> Optional[str]:
            if not raw or not re.fullmatch(r"[0-9a-fA-F:\s]+", raw):
                return None
            h = _normalize_hex(raw)
            return h if len(h) == length else None

        if ":" in line:
            prefix, _sep, rest = line.partition(":")
            prefix = prefix.strip().lower()
            if prefix == "sha256":
                h = _hex_field(rest, 64)
                if h:
                    self.sha256.add(h)
                    return True
            elif prefix == "sha1":
                h = _hex_field(rest, 40)
                if h:
                    self.sha1.add(h)
                    return True
            elif prefix == "md5":
                h = _hex_field(rest, 32)
                if h:
                    self.md5.add(h)
                    return True
            elif prefix == "spki_sha256":
                h = _hex_field(rest, 64)
                if h:
                    self.spki_sha256.add(h)
                    return True
            elif prefix == "subject_spki_sha256":
                h = _hex_field(rest, 64)
                if h:
                    self.subject_spki_sha256.add(h)
                    return True
            elif prefix == "mozilla_removed":
                h = _hex_field(rest, 64)
                if h:
                    self.mozilla_removed_sha256.add(h)
                    return True
            elif prefix == "onecrl":
                parts = line.split(":", 2)
                if len(parts) == 3 and parts[1].strip() and parts[2].strip():
                    issuer_b64 = parts[1].strip()
                    serial_raw = parts[2].strip()
                    try:
                        base64.b64decode(issuer_b64, validate=True)
                    except Exception:
                        return False
                    if not re.fullmatch(r"[0-9a-fA-F:\s]+", serial_raw):
                        return False
                    serial_norm = _normalize_hex(serial_raw)
                    if not serial_norm:
                        return False
                    serial_hex = serial_norm.lstrip("0") or "0"
                    self.onecrl_issuer_serial.add((issuer_b64, serial_hex))
                    return True
            return False
        for length, target in ((64, self.sha256), (40, self.sha1), (32, self.md5)):
            h = _hex_field(line, length)
            if h:
                target.add(h)
                return True
        return False

    def load_ccadb_removed_csv(self, csv_text: str, expected_total: Optional[int] = None) -> int:
        """Parse CCADB RemovedCACertificateReport CSV using header names.

        ``expected_total`` is deliberately ignored here: the upstream
        ``TotalRecords`` counter describes AllRecords, not this report.  The
        only invariants that apply to this file are non-empty rows and unique
        fingerprints.
        """
        rows, dropped = ccadb.parse_removed_csv_report(csv_text)
        report = ccadb.count_report(
            "ccadb_removed",
            rows,
            dropped_rows=dropped,
            duplicates_forbidden=True,
        )
        self.last_counts["ccadb_removed"] = report.as_dict()
        # Validate before mutating: a snapshot that fails its own invariants must
        # not leave half of its entries applied to the revocation store.
        ccadb.require_counts(report)

        self.ccadb_removed_rows = list(rows)
        added = 0
        for row in rows:
            if len(row.sha256) == 64:
                self.mozilla_removed_sha256.add(row.sha256.lower())
                added += 1
            if len(row.subject_spki_sha256) == 64:
                self.subject_spki_sha256.add(row.subject_spki_sha256.lower())
                added += 1
        return added

    def load_ccadb_all_records_v4(
        self, csv_text: str, expected_total: Optional[int] = None
    ) -> Tuple[int, int]:
        """Parse CCADB AllRecords for revocations and capability tags."""
        rows, dropped = ccadb.parse_all_records_csv_report(csv_text)
        report = ccadb.count_report(
            "ccadb_all_records",
            rows,
            id_getter=lambda record: record.unique_id,
            expected_total=expected_total,
            dropped_rows=dropped,
            ids_required=True,
        )
        self.last_counts["ccadb_all_records"] = report.as_dict()
        # Validate first, apply second (see load_ccadb_removed_csv).
        ccadb.require_counts(report)
        self.ccadb_all_records = list(rows)

        revoked_added = 0
        purposes_added = 0
        for row in rows:
            rev_status = (row.revocation_status or "").strip().lower()
            statuses = [value for value in row.statuses.values() if value]
            any_distrusted = any(ccadb.is_distrusted_status(value) for value in statuses)
            any_included = any(ccadb.is_included_status(value) for value in statuses)
            all_distrusted = bool(statuses) and all(
                ccadb.is_distrusted_status(value) for value in statuses
            )

            # Store-wide distrust only excludes root records: intermediates are
            # not candidates (the policy only publishes self-signed roots), and
            # blacklisting thousands of merely "not trusted" intermediates would
            # assert "revoked" about certificates nobody revoked.
            is_root_record = "root" in (row.record_type or "").lower()
            if rev_status in ("revoked", "parent cert revoked") or (
                is_root_record and all_distrusted and not any_included
            ):
                if row.sha256.lower() not in self.sha256:
                    self.sha256.add(row.sha256.lower())
                    revoked_added += 1

            if row.purposes:
                self.ccadb_purposes_by_sha256.setdefault(row.sha256.lower(), set()).update(
                    row.purposes
                )
                purposes_added += 1

        return revoked_added, purposes_added

    def load_onecrl_json(self, json_text: str) -> int:
        """Parse Mozilla OneCRL Remote Settings JSON (enabled=true only)."""
        payload = json.loads(json_text)
        records = payload.get("data", [])
        if not isinstance(records, list):
            raise ValueError("OneCRL JSON missing 'data' list")
        return self.load_onecrl_records(records)

    def load_onecrl_records(self, records: Sequence[object]) -> int:
        """Apply already-authenticated OneCRL records.

        Any enabled record that cannot be parsed is an error: skipping it would
        silently drop a revocation from the authenticated set.
        """
        added = 0
        for rec in records:
            if not isinstance(rec, dict):
                raise ValueError("OneCRL record is not a JSON object")
            if rec.get("enabled") is not True:
                continue
            produced = 0
            issuer_b64 = rec.get("issuerName")
            serial_b64 = rec.get("serialNumber")
            if serial_b64 is not None or issuer_b64 is not None:
                if not isinstance(issuer_b64, str) or not issuer_b64.strip():
                    raise ValueError("OneCRL enabled record has an empty issuerName")
                if not isinstance(serial_b64, str):
                    raise ValueError("OneCRL enabled record has a non-string serialNumber")
                serial_hex = _normalize_serial_b64(serial_b64)
                if not serial_hex:
                    raise ValueError("OneCRL enabled record has an invalid serialNumber")
                self.onecrl_issuer_serial.add((issuer_b64.strip(), serial_hex))
                added += 1
                produced += 1
            pub_key_hash = rec.get("pubKeyHash")
            if pub_key_hash is not None:
                if not isinstance(pub_key_hash, str):
                    raise ValueError("OneCRL pubKeyHash is not a string")
                raw_pk = base64.b64decode(pub_key_hash, validate=True)
                if len(raw_pk) != 32:
                    raise ValueError(
                        f"OneCRL pubKeyHash is {len(raw_pk)} bytes, expected 32"
                    )
                self.spki_sha256.add(raw_pk.hex().lower())
                added += 1
                produced += 1
            if produced == 0:
                raise ValueError(
                    "OneCRL enabled record has neither issuer/serial nor pubKeyHash"
                )
        return added

    def sync_from_upstreams(
        self,
        blacklist_path: Path,
        overrides_path: Path,
        onecrl_url: str,
        ccadb_csv_url: str,
        windows_disallowed_url: str,
        ccadb_all_v4_url: Optional[str] = None,
        windows_authroot_url: Optional[str] = None,
        windows_authroot_cab_bytes: Optional[bytes] = None,
        windows_authroot_fallback_path: Optional[Path] = None,
        now: Optional[datetime.datetime] = None,
        allow_stale: bool = False,
        onecrl_metadata_url: Optional[str] = None,
        onecrl_collection: str = "security-state/onecrl",
        onecrl_root_sha256: str = "",
        ccadb_expected_total: Optional[int] = None,
    ) -> Dict[str, object]:
        """Unconditionally refresh revocations, merge overrides, and write atomically."""
        previous_store = RevocationStore()
        previous_count = previous_store.load_file(blacklist_path)

        # Always retain existing entries + manual overrides
        self.load_file(blacklist_path)
        self.load_authroot_disabled_file(blacklist_path.parent / "authroot-disabled.txt")
        overrides_count = self.load_file(overrides_path, strict=True)

        stats: Dict[str, object] = {
            "previous_count": previous_count,
            "overrides_count": overrides_count,
            "onecrl_added": 0,
            "ccadb_added": 0,
            "ccadb_v4_revoked_added": 0,
            "ccadb_v4_purposes": 0,
            "windows_disallowed_added": 0,
            "windows_authroot_disabled_added": 0,
            "degraded": False,
            "errors": [],
            "source_digests": {},
        }
        source_digests: Dict[str, Dict[str, object]] = {}
        stats["source_digests"] = source_digests

        primary_ok = 0
        onecrl_ok = False
        ccadb_ok = False

        try:
            if onecrl_metadata_url:
                from .onecrl import ONECRL_ROOT_SHA256, fetch_and_verify

                verified = fetch_and_verify(
                    records_url=onecrl_url,
                    metadata_url=onecrl_metadata_url,
                    collection=onecrl_collection,
                    expected_root_sha256=onecrl_root_sha256 or ONECRL_ROOT_SHA256,
                )
                onecrl_raw = verified["raw_records"]
                EVIDENCE.record_verification("onecrl_signature", verified["info"])
                EVIDENCE.record_snapshot(
                    "onecrl",
                    {
                        "url": onecrl_url,
                        "metadata_url": onecrl_metadata_url,
                        "fetched_at": utc_now_iso(),
                        "bytes": len(onecrl_raw),
                        "sha256": verified["info"]["records_sha256"],
                        "etag": verified["etag"],
                        "signer_id": verified["info"].get("signer_id", ""),
                        "root_sha256": verified["info"].get("root_sha256", ""),
                    },
                )
                added = self.load_onecrl_records(verified["records"])
                stats["onecrl_signature_verified"] = True
            else:
                onecrl_raw = http_get_bytes(
                    onecrl_url, timeout=30, max_bytes=10_000_000, snapshot="onecrl"
                )
                added = self.load_onecrl_json(onecrl_raw.decode("utf-8", errors="replace"))
                stats["onecrl_signature_verified"] = False
            source_digests["onecrl"] = {
                "url": onecrl_url,
                "sha256": hashlib.sha256(onecrl_raw).hexdigest(),
                "bytes": len(onecrl_raw),
            }
            stats["onecrl_added"] = added
            if added > 0:
                primary_ok += 1
                onecrl_ok = True
            else:
                stats["errors"].append("onecrl: returned 0 enabled records")
        except Exception as exc:
            logger.warning(f"OneCRL 同步失败（保留已有条目）: {exc}")
            stats["errors"].append(f"onecrl: {exc}")

        try:
            ccadb_raw = http_get_bytes(
                ccadb_csv_url,
                timeout=30,
                max_bytes=10_000_000,
                snapshot="ccadb_removed",
            )
            source_digests["ccadb_removed"] = {
                "url": ccadb_csv_url,
                "sha256": hashlib.sha256(ccadb_raw).hexdigest(),
                "bytes": len(ccadb_raw),
            }
            added = self.load_ccadb_removed_csv(
                ccadb_raw.decode("utf-8", errors="replace")
            )
            stats["ccadb_added"] = added
            stats["ccadb_counts"] = self.last_counts.get("ccadb_removed", {})
            if added > 0:
                primary_ok += 1
                ccadb_ok = True
            else:
                stats["errors"].append("ccadb: returned 0 fingerprint rows")
        except Exception as exc:
            logger.warning(f"CCADB Removed CSV 同步失败（保留已有条目）: {exc}")
            stats["errors"].append(f"ccadb: {exc}")

        if ccadb_all_v4_url:
            try:
                v4_raw = http_get_bytes(
                    ccadb_all_v4_url,
                    timeout=60,
                    max_bytes=40_000_000,
                    snapshot="ccadb_all_records",
                )
                source_digests["ccadb_all_v4"] = {
                    "url": ccadb_all_v4_url,
                    "sha256": hashlib.sha256(v4_raw).hexdigest(),
                    "bytes": len(v4_raw),
                }
                v4_rev, v4_purp = self.load_ccadb_all_records_v4(
                    v4_raw.decode("utf-8", errors="replace"),
                    expected_total=ccadb_expected_total,
                )
                stats["ccadb_v4_revoked_added"] = v4_rev
                stats["ccadb_v4_purposes"] = v4_purp
                stats["ccadb_all_records_counts"] = self.last_counts.get(
                    "ccadb_all_records", {}
                )
            except Exception as exc:
                logger.warning(f"CCADB AllRecords v4 同步失败（保留已有条目）: {exc}")
                stats["errors"].append(f"ccadb_v4: {exc}")

        try:
            cab_raw = http_get_bytes(
                windows_disallowed_url,
                timeout=30,
                max_bytes=10_000_000,
                snapshot="windows_disallowed_stl",
            )
            source_digests["windows_disallowed"] = {
                "url": windows_disallowed_url,
                "sha256": hashlib.sha256(cab_raw).hexdigest(),
                "bytes": len(cab_raw),
            }
            stl_bytes, verify_details = verify_and_extract_cab_stl_details(cab_raw)
            self.last_verifications["windows_disallowed"] = verify_details
            if not stl_bytes:
                raise ValueError("Disallowed CAB did not yield an STL")
            win_md5, win_sha1, win_sha256 = parse_windows_stl_hashes(stl_bytes)
            added = len(win_md5) + len(win_sha1) + len(win_sha256)
            if added == 0:
                raise ValueError("Disallowed STL yielded 0 hashes")
            self.md5.update(win_md5)
            self.sha1.update(win_sha1)
            self.sha256.update(win_sha256)
            stats["windows_disallowed_added"] = added
            primary_ok += 1
        except Exception as exc:
            logger.warning(f"Windows Disallowed STL 同步失败（保留已有条目）: {exc}")
            stats["errors"].append(f"windows_disallowed: {exc}")

        live_disabled: Optional[Set[str]] = None
        cab_bytes: Optional[bytes] = windows_authroot_cab_bytes
        if cab_bytes is None and windows_authroot_url:
            try:
                cab_bytes = http_get_bytes(windows_authroot_url, timeout=30, max_bytes=10_000_000)
            except Exception as exc:
                stats["errors"].append(f"windows_authroot_download: {exc}")
                logger.warning(f"Windows AuthRoot CAB 下载失败: {exc}")

        if cab_bytes is not None:
            try:
                stl_bytes, verify_details = verify_and_extract_cab_stl_details(cab_bytes)
                self.last_verifications["windows_authroot"] = verify_details
                live_disabled = parse_windows_authroot_disabled_hashes(stl_bytes, now=now)
                if not live_disabled:
                    raise ValueError("live AuthRoot disabled list is empty")
            except Exception as exc:
                stats["errors"].append(f"windows_authroot: {exc}")
                logger.warning(f"Windows AuthRoot 禁用列表解析失败: {exc}")

        if live_disabled is not None:
            # Replace, never union: a root Microsoft re-enables must disappear.
            self.windows_authroot_disabled_sha1 = set(live_disabled)
            stats["windows_authroot_disabled_added"] = len(live_disabled)
        elif self.windows_authroot_disabled_sha1:
            if not allow_stale:
                raise RuntimeError(
                    "Windows AuthRoot disabled list could not be parsed live; refusing to "
                    "build while disabled roots could be republished "
                    f"(pass --allow-stale-revocations to use the persisted set): {stats['errors']}"
                )
            stats["degraded"] = True
            stats["windows_authroot_disabled_added"] = len(
                self.windows_authroot_disabled_sha1
            )
            logger.warning(
                "Windows AuthRoot 禁用列表使用持久化回退 (%d 条)；本次运行标记 degraded",
                len(self.windows_authroot_disabled_sha1),
            )
        elif windows_authroot_url:
            raise ValueError(
                "Windows AuthRoot disabled list is unavailable (no live data, no persisted "
                "fallback); refusing to build while disabled roots could be republished"
            )

        if not (onecrl_ok and ccadb_ok):
            if allow_stale and previous_count > 0:
                stats["degraded"] = True
                logger.warning(
                    f"必需吊销源（OneCRL + CCADB）未全部成功，按 --allow-stale-revocations 降级保留旧 blacklist.txt: {stats['errors']}"
                )
            else:
                raise RuntimeError(
                    "Required revocation sources (OneCRL + CCADB) failed or returned empty "
                    f"(fail-closed; pass --allow-stale-revocations to use stale blacklist): {stats['errors']}"
                )
        elif stats["errors"]:
            stats["degraded"] = True

        if previous_count > 20 and self.total_entries < previous_count * 0.5:
            logger.error(
                f"吊销列表条目数异常下降 ({previous_count} -> {self.total_entries})，保留旧 blacklist.txt"
            )
            stats["degraded"] = True
            stats["errors"].append(
                f"blacklist shrank from {previous_count} to {self.total_entries}; kept previous file"
            )
            return stats

        self.save_atomic(blacklist_path)
        self.save_authroot_disabled_atomic(
            blacklist_path.parent / "authroot-disabled.txt"
        )
        stats["total_entries"] = self.total_entries
        return stats

    def save_authroot_disabled_atomic(self, path: Path) -> None:
        """Persist AuthRoot FILETIME-disabled SHA-1s for offline audits."""
        lines: List[str] = [
            "# Microsoft AuthRoot CERT_DISALLOWED_FILETIME entries already in effect.",
            "# These are trust-source conditions, not CRL revocations; kept out of blacklist.txt.",
        ]
        lines.extend(f"sha1:{h}" for h in sorted(self.windows_authroot_disabled_sha1))
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".authroot_disabled_", suffix=".tmp", dir=str(path.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write("\n".join(lines) + "\n")
            os.replace(tmp_path, path)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise

    def load_authroot_disabled_file(self, path: Path) -> int:
        """Load SHA-1 entries from an authroot-disabled.txt file."""
        if not path.exists():
            return 0
        loaded = 0
        for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.split("#", 1)[0].strip().lower()
            if not line.startswith("sha1:"):
                continue
            value = _normalize_hex(line.split(":", 1)[1])
            if len(value) == 40:
                self.windows_authroot_disabled_sha1.add(value)
                loaded += 1
        return loaded

    def save_atomic(self, blacklist_path: Path) -> None:
        """Atomically write normalized revocation entries to blacklist_path."""
        lines: List[str] = [
            "# CACert-Sync 吊销证书列表 (自动合并，请勿直接手工修改；应急阻断请写入 revoked-overrides.txt)",
        ]
        lines.extend(f"sha256:{h}" for h in sorted(self.sha256))
        lines.extend(f"sha1:{h}" for h in sorted(self.sha1))
        lines.extend(f"md5:{h}" for h in sorted(self.md5))
        lines.extend(f"spki_sha256:{h}" for h in sorted(self.spki_sha256))
        lines.extend(f"subject_spki_sha256:{h}" for h in sorted(self.subject_spki_sha256))
        lines.extend(f"mozilla_removed:{h}" for h in sorted(self.mozilla_removed_sha256))
        lines.extend(
            f"onecrl:{issuer_b64}:{serial_hex}"
            for issuer_b64, serial_hex in sorted(self.onecrl_issuer_serial)
        )

        blacklist_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            prefix=".blacklist_", suffix=".tmp", dir=str(blacklist_path.parent)
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write("\n".join(lines) + "\n")
            os.replace(tmp_path, blacklist_path)
        except Exception:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
            raise

    def load_windows_authroot_disabled_cab(
        self,
        cab_bytes: bytes,
        now: Optional[datetime.datetime] = None,
    ) -> int:
        """Replace the AuthRoot FILETIME-disabled set from a verified CAB."""
        stl_bytes = verify_and_extract_cab_stl(cab_bytes)
        disabled = parse_windows_authroot_disabled_hashes(stl_bytes, now=now)
        self.windows_authroot_disabled_sha1 = set(disabled)
        return len(disabled)

    def is_revoked(
        self,
        cert: CertificateIdentity,
        sources: Sequence[str] = (),
    ) -> Tuple[bool, str]:
        """Check certificate against all revocation dimensions."""
        if cert.sha1 in self.windows_authroot_disabled_sha1:
            return True, f"disabled:windows_authroot:{cert.sha1}"
        if cert.sha256 in self.sha256:
            return True, f"revoked:sha256:{cert.sha256}"
        if cert.sha1 in self.sha1:
            return True, f"revoked:sha1:{cert.sha1}"
        if cert.md5 in self.md5:
            return True, f"revoked:md5:{cert.md5}"
        if cert.spki_sha256 in self.spki_sha256:
            return True, f"revoked:spki_sha256:{cert.spki_sha256}"
        # Subject + SPKI is not unique across cross-signed variants. Applying it
        # to a self-signed trust anchor would revoke the trusted root when CCADB
        # removed only a different (cross-signed) certificate with the same key.
        if cert.subject_spki_sha256 in self.subject_spki_sha256 and not cert.is_self_signed:
            return True, f"revoked:subject_spki_sha256:{cert.subject_spki_sha256}"
        if (cert.issuer_der_b64, cert.serial_hex) in self.onecrl_issuer_serial:
            return True, f"revoked:onecrl:{cert.serial_hex}"
        # Block CCADB/Mozilla-removed roots unconditionally so lagging Windows
        # CTL / Apple snapshots cannot silently resurrect a removed root.
        if cert.sha256 in self.mozilla_removed_sha256:
            return True, f"revoked:mozilla_removed:{cert.sha256}"
        return False, "not_revoked"

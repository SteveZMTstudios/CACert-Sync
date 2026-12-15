"""Mozilla Remote Settings content-signature verification (OneCRL).

Remote Settings does not use JWS.  Each collection carries an Autograph
``contentsignaturepki`` block: an ECDSA P-384 / SHA-384 signature over a
canonical JSON rendering of the records, plus an ``x5u`` certificate chain
that terminates at a pinned Mozilla root.

The recipe below was verified end-to-end against the live OneCRL collection on
2026-12-14 (records ETag 1796664095215, 944 records):

* message = ``b"Content-Signature:\\x00"`` + canonical JSON of
  ``{"collection": "<bucket>/<collection>", "data": <records sorted by id>,
  "last_modified": "<records ETag>"}``
* canonical JSON: keys sorted, compact separators, non-ASCII escaped as
  ``\\uXXXX``, ``deleted`` dropped, ``attachment`` dropped when null
* signature is base64url of 96 raw bytes (r || s), not DER

Two traps, both real:

1. The timestamp is the *records* response ``ETag``, not the collection
   metadata ``last_modified`` (they differed by 344 ms when measured).
2. The payload includes the ``collection`` key; omitting it fails.

Evidence level: ``signed-upstream``.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
from typing import Any, Dict, Iterable, List, Optional, Sequence

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils as asym_utils

from .anchors import ONECRL_LEAF_SAN, ONECRL_ROOT_SHA256

CONTENT_SIGNATURE_PREFIX = b"Content-Signature:\x00"


class SignatureError(ValueError):
    """Raised when OneCRL content cannot be authenticated."""


def _escape(value: str) -> str:
    out: List[str] = []
    for char in value:
        code = ord(char)
        if char == '"':
            out.append('\\"')
        elif char == "\\":
            out.append("\\\\")
        elif code < 0x20:
            out.append("\\u%04x" % code)
        elif code > 126:
            if code > 0xFFFF:
                shifted = code - 0x10000
                out.append(
                    "\\u%04x\\u%04x"
                    % (0xD800 + (shifted >> 10), 0xDC00 + (shifted & 0x3FF))
                )
            else:
                out.append("\\u%04x" % code)
        else:
            out.append(char)
    return '"' + "".join(out) + '"'


def canonical_json(value: Any) -> str:
    """Canonical JSON as the Mozilla content-signature scheme defines it."""
    if isinstance(value, dict):
        return "{" + ",".join(
            _escape(key) + ":" + canonical_json(value[key]) for key in sorted(value)
        ) + "}"
    if isinstance(value, list):
        return "[" + ",".join(canonical_json(item) for item in value) + "]"
    if isinstance(value, str):
        return _escape(value)
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return "null"
    if isinstance(value, int):
        return str(value)
    raise SignatureError(f"unsupported canonical type: {type(value).__name__}")


def clean_record(record: Dict[str, Any]) -> Dict[str, Any]:
    """Strip fields the signer drops before serialization."""
    cleaned = dict(record)
    cleaned.pop("deleted", None)
    if cleaned.get("attachment") is None:
        cleaned.pop("attachment", None)
    return cleaned


def signed_payload(collection: str, records: Iterable[Dict[str, Any]], last_modified: str) -> bytes:
    data = [clean_record(record) for record in records]
    data.sort(key=lambda record: str(record.get("id", "")))
    payload = {
        "collection": collection,
        "data": data,
        "last_modified": str(last_modified),
    }
    return CONTENT_SIGNATURE_PREFIX + canonical_json(payload).encode("utf-8")


def _verify_cert_signature(child: x509.Certificate, issuer: x509.Certificate) -> None:
    key = issuer.public_key()
    if isinstance(key, ec.EllipticCurvePublicKey):
        key.verify(
            child.signature,
            child.tbs_certificate_bytes,
            ec.ECDSA(child.signature_hash_algorithm),
        )
    elif isinstance(key, rsa.RSAPublicKey):
        key.verify(
            child.signature,
            child.tbs_certificate_bytes,
            padding.PKCS1v15(),
            child.signature_hash_algorithm,
        )
    else:  # pragma: no cover - Mozilla's chains are EC/RSA only
        raise SignatureError(f"unsupported issuer key: {type(key).__name__}")


def _cert_valid_at(cert: x509.Certificate, now: datetime.datetime) -> bool:
    not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before
    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
    if not_before.tzinfo is None:
        not_before = not_before.replace(tzinfo=datetime.timezone.utc)
    if not_after.tzinfo is None:
        not_after = not_after.replace(tzinfo=datetime.timezone.utc)
    return not_before <= now <= not_after


def _fingerprint(cert: x509.Certificate) -> str:
    from cryptography.hazmat.primitives import serialization

    return hashlib.sha256(
        cert.public_bytes(serialization.Encoding.DER)
    ).hexdigest()


def verify_chain(
    chain_pem: bytes,
    *,
    expected_root_sha256: str = ONECRL_ROOT_SHA256,
    expected_leaf_san: str = ONECRL_LEAF_SAN,
    now: Optional[datetime.datetime] = None,
) -> Dict[str, Any]:
    """Verify the x5u chain: links, validity, pinned root, leaf SAN."""
    current_time = now or datetime.datetime.now(datetime.timezone.utc)
    if current_time.tzinfo is None:
        current_time = current_time.replace(tzinfo=datetime.timezone.utc)
    try:
        chain = x509.load_pem_x509_certificates(chain_pem)
    except Exception as exc:
        raise SignatureError(f"x5u chain is not valid PEM: {exc}") from exc
    if len(chain) < 2:
        raise SignatureError("x5u chain has fewer than two certificates")

    for index, cert in enumerate(chain):
        if not _cert_valid_at(cert, current_time):
            raise SignatureError(f"chain certificate {index} is outside its validity window")

    for index in range(len(chain) - 1):
        try:
            _verify_cert_signature(chain[index], chain[index + 1])
        except Exception as exc:
            raise SignatureError(f"chain link {index}->{index + 1} failed: {exc}") from exc

    root = chain[-1]
    if root.subject != root.issuer:
        raise SignatureError("x5u chain does not end in a self-signed root")
    try:
        _verify_cert_signature(root, root)
    except Exception as exc:
        raise SignatureError(f"root self-signature failed: {exc}") from exc

    root_sha256 = _fingerprint(root)
    if expected_root_sha256 and root_sha256.lower() != expected_root_sha256.lower():
        raise SignatureError(
            f"chain root {root_sha256} is not the pinned root {expected_root_sha256}"
        )

    try:
        san = chain[0].extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        ).value
        names = san.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound as exc:
        raise SignatureError("leaf certificate has no SAN extension") from exc
    if not names or set(names) != {expected_leaf_san}:
        raise SignatureError(
            f"leaf SAN {names} is not exactly {expected_leaf_san}"
        )

    not_after = getattr(chain[0], "not_valid_after_utc", None) or chain[0].not_valid_after
    return {
        "verified": True,
        "length": len(chain),
        "leaf_sha256": _fingerprint(chain[0]),
        "root_sha256": root_sha256,
        "leaf_san": list(names),
        "not_after": str(not_after),
    }


def _decode_signature(value: str) -> bytes:
    raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if len(raw) != 96:
        raise SignatureError(f"unexpected P-384 signature length: {len(raw)}")
    return asym_utils.encode_dss_signature(
        int.from_bytes(raw[:48], "big"),
        int.from_bytes(raw[48:], "big"),
    )


def verify_collection_signature(
    *,
    collection: str,
    records: Sequence[Dict[str, Any]],
    last_modified: str,
    signatures: Sequence[Dict[str, Any]],
    chain_pem: bytes,
    expected_root_sha256: str = ONECRL_ROOT_SHA256,
    expected_leaf_san: str = ONECRL_LEAF_SAN,
    now: Optional[datetime.datetime] = None,
) -> Dict[str, Any]:
    """Verify at least one metadata signature over the records.

    ``last_modified`` must be the records response ETag, not the collection
    metadata timestamp.
    """
    if not signatures:
        raise SignatureError("collection metadata carries no signature block")
    if not last_modified:
        raise SignatureError("records response has no ETag; signature cannot be bound")

    chain_info = verify_chain(
        chain_pem,
        expected_root_sha256=expected_root_sha256,
        expected_leaf_san=expected_leaf_san,
        now=now,
    )
    chain = x509.load_pem_x509_certificates(chain_pem)
    leaf = chain[0]
    public_key = leaf.public_key()
    if not isinstance(public_key, ec.EllipticCurvePublicKey):
        raise SignatureError("leaf certificate is not an EC key")

    message = signed_payload(collection, records, last_modified)
    errors: List[str] = []
    for index, entry in enumerate(signatures):
        signature = entry.get("signature") if isinstance(entry, dict) else None
        mode = (entry.get("mode") or "p384ecdsa") if isinstance(entry, dict) else ""
        if not signature or mode != "p384ecdsa":
            continue
        try:
            public_key.verify(
                _decode_signature(signature), message, ec.ECDSA(hashes.SHA384())
            )
        except Exception as exc:
            errors.append(f"signature[{index}]: {exc}")
            continue
        return {
            **chain_info,
            "collection": collection,
            "signer_id": (entry.get("signer_id") or ""),
            "x5u": (entry.get("x5u") or ""),
            "last_modified": str(last_modified),
            "signature_index": index,
            "payload_sha256": hashlib.sha256(message).hexdigest(),
            "records": len(records),
        }

    raise SignatureError(
        "no metadata signature verified: " + ("; ".join(errors) if errors else "no usable entry")
    )


def metadata_signatures(metadata: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Return the signature list from collection metadata, old or new shape."""
    data = metadata.get("data", metadata)
    entries = data.get("signatures")
    if isinstance(entries, list) and entries:
        return [entry for entry in entries if isinstance(entry, dict)]
    single = data.get("signature")
    return [single] if isinstance(single, dict) else []


def fetch_and_verify(
    *,
    records_url: str,
    metadata_url: str,
    collection: str = "security-state/onecrl",
    expected_root_sha256: str = ONECRL_ROOT_SHA256,
    timeout: int = 60,
) -> Dict[str, Any]:
    """Fetch the collection, its metadata, and the x5u chain; verify and return.

    The records ETag is the signed timestamp, so it must be read from the
    response headers rather than from the metadata document.
    """
    import requests  # noqa: F401  (kept for callers that monkeypatch requests)

    from .sources import http_get_bytes_with_headers

    raw_metadata, meta_headers = http_get_bytes_with_headers(
        metadata_url, timeout=timeout, snapshot="onecrl_metadata"
    )
    metadata = json.loads(raw_metadata)

    raw_records, headers = http_get_bytes_with_headers(
        records_url, timeout=timeout, snapshot="onecrl"
    )
    etag = (headers.get("etag") or "").strip('"')
    payload = json.loads(raw_records)
    records = payload.get("data")
    if not isinstance(records, list) or not records:
        raise SignatureError("OneCRL records response has no data list")

    signatures = metadata_signatures(metadata)
    if not signatures:
        raise SignatureError("OneCRL metadata has no signature block")

    x5u = signatures[0].get("x5u") or ""
    if not x5u:
        raise SignatureError("OneCRL signature entry has no x5u chain URL")
    if not x5u.startswith("https://") or not (
        x5u.split("/")[2].endswith(".mozilla.net") or x5u.split("/")[2].endswith(".mozilla.org")
    ):
        raise SignatureError(f"unexpected x5u host: {x5u}")
    chain_pem, _chain_headers = http_get_bytes_with_headers(
        x5u, timeout=timeout, snapshot="onecrl_x5u"
    )

    info = verify_collection_signature(
        collection=collection,
        records=records,
        last_modified=etag,
        signatures=signatures,
        chain_pem=chain_pem,
        expected_root_sha256=expected_root_sha256,
    )
    info["etag"] = etag
    info["records_sha256"] = hashlib.sha256(raw_records).hexdigest()
    info["metadata_sha256"] = hashlib.sha256(raw_metadata).hexdigest()
    return {
        "records": records,
        "info": info,
        "raw_records": raw_records,
        "raw_metadata": raw_metadata,
        "etag": etag,
    }

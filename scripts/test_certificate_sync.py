#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
离线安全回归与单元测试套件（覆盖 TrustPolicy、RevocationStore、Mozilla/Chrome 解析、
HTML 4.01 Transitional 合规性与静态安全断言）。
"""

from __future__ import annotations

import argparse
import base64
import datetime
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID

SCRIPT_DIR = Path(__file__).parent.absolute()
ROOT_DIR = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from cacert_sync.builder import CertificateSyncBuilder, sync_template_assets  # noqa: E402
from cacert_sync.models import CertificateIdentity, SourceResult  # noqa: E402
from cacert_sync.renderer import PageRenderer, validate_html401_transitional  # noqa: E402
from cacert_sync.revocation import RevocationStore, _verify_pkcs7_signature, parse_windows_stl_hashes, verify_and_extract_cab_stl  # noqa: E402
from cacert_sync.sources import parse_chrome_root_store, parse_mozilla_certdata  # noqa: E402
from cacert_sync.trust import TrustPolicy, TrustStoreError  # noqa: E402


def _make_root_cert(
    cn: str,
    org: str = "Test CA Org",
    serial: int = 123456,
    days_before: int = 30,
    days_after: int = 3650,
    key=None,
) -> tuple[CertificateIdentity, rsa.RSAPrivateKey]:
    priv = key or rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(priv.public_key())
        .serial_number(serial)
        .not_valid_before(now - datetime.timedelta(days=days_before))
        .not_valid_after(now + datetime.timedelta(days=days_after))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(priv, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    return CertificateIdentity.from_der(der), priv


def _to_octal_lines(raw: bytes) -> str:
    return "".join(f"\\{b:03o}" for b in raw)


def _make_certdata_entry(
    label: str,
    cert: CertificateIdentity,
    trust: str = "CKT_NSS_TRUSTED_DELEGATOR",
    distrust_after: str | None = None,
    distrust_on_cert: bool = True,
) -> str:
    serial_bytes = int(cert.serial_hex, 16).to_bytes(
        max(1, (int(cert.serial_hex, 16).bit_length() + 7) // 8), "big"
    )
    lines = [
        "CKA_CLASS CK_OBJECT_CLASS CKO_CERTIFICATE",
        f'CKA_LABEL UTF8 "{label}"',
        "CKA_VALUE MULTILINE_OCTAL",
        _to_octal_lines(cert.der),
        "END",
        "CKA_ISSUER MULTILINE_OCTAL",
        _to_octal_lines(cert.issuer_der),
        "END",
        "CKA_SERIAL_NUMBER MULTILINE_OCTAL",
        _to_octal_lines(serial_bytes),
        "END",
    ]
    if distrust_after is not None and distrust_on_cert:
        lines.extend(
            [
                "CKA_NSS_SERVER_DISTRUST_AFTER MULTILINE_OCTAL",
                _to_octal_lines(distrust_after.encode("ascii")),
                "END",
            ]
        )
    lines.extend(
        [
            "",
            "CKA_CLASS CK_OBJECT_CLASS CKO_NSS_TRUST",
            f'CKA_LABEL UTF8 "{label}"',
            "CKA_ISSUER MULTILINE_OCTAL",
            _to_octal_lines(cert.issuer_der),
            "END",
            "CKA_SERIAL_NUMBER MULTILINE_OCTAL",
            _to_octal_lines(serial_bytes),
            "END",
            f"CKA_TRUST_SERVER_AUTH CK_TRUST {trust}",
        ]
    )
    if distrust_after is not None and not distrust_on_cert:
        lines.extend(
            [
                "CKA_NSS_SERVER_DISTRUST_AFTER MULTILINE_OCTAL",
                _to_octal_lines(distrust_after.encode("ascii")),
                "END",
            ]
        )
    return "\n".join(lines) + "\n"


class SecurityRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_emudhra_four_roots_rejected_by_overrides(self) -> None:
        store = RevocationStore()
        store.load_file(ROOT_DIR / "revoked-overrides.txt")
        emudhra_sha256s = [
            "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b",
            "bc4d809b15189d78db3e1d8cf4f9726a795da1643ca5f1358e1ddb0edc0d7eb3",
            "125609aa301da0a249b97a8239cb6a34216f44dcac9f3954b14292f2e8c8608f",
            "40f6af0346a99aa1cd1d555a4e9cce62c7f9634603ee406615833dc8c8d00367",
        ]
        for h in emudhra_sha256s:
            self.assertIn(h, store.sha256)

    def test_spki_revocation_blocks_reissued_cert_with_same_key(self) -> None:
        cert1, priv = _make_root_cert("Test Root 1", serial=101)
        cert2, _ = _make_root_cert("Test Root 1 Reissued", serial=202, key=priv)
        self.assertNotEqual(cert1.sha256, cert2.sha256)
        self.assertEqual(cert1.spki_sha256, cert2.spki_sha256)

        store = RevocationStore()
        store.spki_sha256.add(cert1.spki_sha256)
        revoked, reason = store.is_revoked(cert2)
        self.assertTrue(revoked)
        self.assertIn("spki_sha256", reason)

    def test_onecrl_issuer_serial_enabled_vs_disabled(self) -> None:
        cert_bad, _ = _make_root_cert("OneCRL Revoked", serial=0x1234AB)
        cert_ok, _ = _make_root_cert("OneCRL Disabled", serial=0x5678CD)

        serial_bad_bytes = int(cert_bad.serial_hex, 16).to_bytes(3, "big")
        serial_ok_bytes = int(cert_ok.serial_hex, 16).to_bytes(3, "big")
        payload = {
            "data": [
                {
                    "enabled": True,
                    "issuerName": cert_bad.issuer_der_b64,
                    "serialNumber": base64.b64encode(serial_bad_bytes).decode("ascii"),
                },
                {
                    "enabled": False,
                    "issuerName": cert_ok.issuer_der_b64,
                    "serialNumber": base64.b64encode(serial_ok_bytes).decode("ascii"),
                },
            ]
        }
        store = RevocationStore()
        store.load_onecrl_json(json.dumps(payload))

        self.assertTrue(store.is_revoked(cert_bad)[0])
        self.assertFalse(store.is_revoked(cert_ok)[0])

    def test_ccadb_removed_csv_uses_header_names(self) -> None:
        cert, _ = _make_root_cert("CCADB Removed")
        csv_text = (
            '"Owner","Certificate Issuer Organization","Certificate Issuer Organizational Unit",'
            '"Root Certificate Name","NSS Release When Removed","Firefox Release When Removed",'
            '"Certificate Serial Number","SHA-256 Fingerprint","Subject + SPKI SHA256"\n'
            f'"Org","Org","","CCADB Removed","3.132","160","01","{cert.sha256}","{cert.subject_spki_sha256}"\n'
        )
        store = RevocationStore()
        store.load_ccadb_removed_csv(csv_text)
        self.assertIn(cert.sha256, store.sha256)
        self.assertIn(cert.subject_spki_sha256, store.subject_spki_sha256)
        self.assertTrue(store.is_revoked(cert)[0])

    def test_mozilla_certdata_trust_and_distrust_after(self) -> None:
        c_trusted, _ = _make_root_cert("Mozilla Trusted", serial=1)
        c_untrusted, _ = _make_root_cert("Mozilla Untrusted", serial=2)
        c_distrusted_past, _ = _make_root_cert("Mozilla Distrusted Past", serial=3)
        c_distrusted_future, _ = _make_root_cert("Mozilla Distrusted Future", serial=4)

        certdata = "\n".join(
            [
                _make_certdata_entry("Trusted", c_trusted, "CKT_NSS_TRUSTED_DELEGATOR"),
                _make_certdata_entry("Untrusted", c_untrusted, "CKT_NSS_NOT_TRUSTED"),
                _make_certdata_entry("Past", c_distrusted_past, "CKT_NSS_TRUSTED_DELEGATOR", "261116235959Z"),
                _make_certdata_entry("Future", c_distrusted_future, "CKT_NSS_TRUSTED_DELEGATOR", "281116235959Z"),
            ]
        )

        now = datetime.datetime(2026, 12, 6, 0, 0, 0, tzinfo=datetime.timezone.utc)
        trusted, distrusted = parse_mozilla_certdata(certdata, now=now)
        trusted_hashes = {c.sha256 for c in trusted}

        self.assertIn(c_trusted.sha256, trusted_hashes)
        self.assertIn(c_distrusted_future.sha256, trusted_hashes)
        self.assertNotIn(c_untrusted.sha256, trusted_hashes)
        self.assertNotIn(c_distrusted_past.sha256, trusted_hashes)
        self.assertIn(c_untrusted.sha256, distrusted)
        self.assertIn(c_distrusted_past.sha256, distrusted)

    def test_chrome_root_store_excludes_additional_certs(self) -> None:
        c_anchor, _ = _make_root_cert("Chrome Anchor", serial=10)
        c_additional, _ = _make_root_cert("Chrome Intermediate", serial=11)

        textproto = f"""
        version_major: 45
        trust_anchors {{
          sha256_hex: "{c_anchor.sha256}"
          crs_root_id: 1
        }}
        additional_certs {{
          sha256_hex: "{c_additional.sha256}"
          crs_root_id: 1
        }}
        """
        certs_text = c_anchor.pem + "\n" + c_additional.pem
        trusted, _ = parse_chrome_root_store(textproto, certs_text)
        trusted_hashes = {c.sha256 for c in trusted}

        self.assertIn(c_anchor.sha256, trusted_hashes)
        self.assertNotIn(c_additional.sha256, trusted_hashes)

    def test_trust_policy_fails_closed_when_source_unavailable(self) -> None:
        good_cert, _ = _make_root_cert("Good", serial=1)
        moz_ok = SourceResult("mozilla_nss", [good_cert] * 60, ok=True)
        chrome_fail = SourceResult("chrome_root_store", [], ok=False, error="network_error")
        with self.assertRaises(TrustStoreError):
            TrustPolicy(moz_ok, chrome_fail, RevocationStore())

    def test_revocation_store_atomic_merge_preserves_overrides(self) -> None:
        overrides = self.root / "revoked-overrides.txt"
        blacklist = self.root / "blacklist.txt"
        manual_hash = "1" * 64
        overrides.write_text(f"sha256:{manual_hash}\n", encoding="utf-8")
        blacklist.write_text(f"sha256:{'2' * 64}\n", encoding="utf-8")

        store = RevocationStore()
        with mock.patch("cacert_sync.revocation.http_get_bytes", side_effect=RuntimeError("offline")):
            stats = store.sync_from_upstreams(
                blacklist_path=blacklist,
                overrides_path=overrides,
                onecrl_url="https://example.invalid/onecrl",
                ccadb_csv_url="https://example.invalid/ccadb",
                windows_disallowed_url="http://example.invalid/cab",
                allow_stale=True,
            )

        self.assertTrue(stats["degraded"])
        content = blacklist.read_text(encoding="utf-8")
        self.assertIn(f"sha256:{manual_hash}", content)
        self.assertIn(f"sha256:{'2' * 64}", content)

    def test_revocation_store_fails_closed_by_default_even_with_existing_blacklist(self) -> None:
        overrides = self.root / "revoked-overrides.txt"
        blacklist = self.root / "blacklist.txt"
        overrides.write_text("", encoding="utf-8")
        original_content = f"sha256:{'2' * 64}\n"
        blacklist.write_text(original_content, encoding="utf-8")

        store = RevocationStore()
        with mock.patch("cacert_sync.revocation.http_get_bytes", side_effect=RuntimeError("offline")):
            with self.assertRaises(RuntimeError):
                store.sync_from_upstreams(
                    blacklist_path=blacklist,
                    overrides_path=overrides,
                    onecrl_url="https://example.invalid/onecrl",
                    ccadb_csv_url="https://example.invalid/ccadb",
                    windows_disallowed_url="http://example.invalid/cab",
                )
        self.assertEqual(blacklist.read_text(encoding="utf-8"), original_content)

    def test_revocation_store_fails_closed_when_ccadb_fails_even_if_onecrl_succeeds(self) -> None:
        overrides = self.root / "revoked-overrides.txt"
        blacklist = self.root / "blacklist.txt"
        overrides.write_text("", encoding="utf-8")

        def fake_partial_fetch(url: str, **kwargs) -> bytes:
            if "onecrl" in url:
                return b'{"data": [{"enabled": true, "issuerName": "aXNzdWVy", "serialNumber": "AQ=="}]}'
            raise RuntimeError("upstream down")

        store = RevocationStore()
        with mock.patch("cacert_sync.revocation.http_get_bytes", side_effect=fake_partial_fetch):
            with self.assertRaises(RuntimeError):
                store.sync_from_upstreams(
                    blacklist_path=blacklist,
                    overrides_path=overrides,
                    onecrl_url="https://example.invalid/onecrl",
                    ccadb_csv_url="https://example.invalid/ccadb",
                    windows_disallowed_url="http://example.invalid/cab",
                )
        self.assertFalse(blacklist.exists())

    def test_revocation_store_fails_closed_when_all_sources_fail_and_no_prior(self) -> None:
        overrides = self.root / "revoked-overrides.txt"
        blacklist = self.root / "blacklist.txt"
        overrides.write_text("", encoding="utf-8")

        store = RevocationStore()
        with mock.patch("cacert_sync.revocation.http_get_bytes", side_effect=RuntimeError("offline")):
            with self.assertRaises(RuntimeError):
                store.sync_from_upstreams(
                    blacklist_path=blacklist,
                    overrides_path=overrides,
                    onecrl_url="https://example.invalid/onecrl",
                    ccadb_csv_url="https://example.invalid/ccadb",
                    windows_disallowed_url="http://example.invalid/cab",
                )

    def test_revocation_store_fails_closed_when_upstreams_return_empty(self) -> None:
        overrides = self.root / "revoked-overrides.txt"
        blacklist = self.root / "blacklist.txt"
        overrides.write_text("", encoding="utf-8")

        def fake_empty_fetch(url: str, **kwargs) -> bytes:
            if "onecrl" in url:
                return b'{"data": []}'
            if "ccadb" in url:
                return b'"Owner","SHA-256 Fingerprint","Subject + SPKI SHA256"\n'
            return b"not-a-cab"

        store = RevocationStore()
        with mock.patch("cacert_sync.revocation.http_get_bytes", side_effect=fake_empty_fetch):
            with self.assertRaises(RuntimeError):
                store.sync_from_upstreams(
                    blacklist_path=blacklist,
                    overrides_path=overrides,
                    onecrl_url="https://example.invalid/onecrl",
                    ccadb_csv_url="https://example.invalid/ccadb",
                    windows_disallowed_url="http://example.invalid/cab",
                )
        self.assertFalse(blacklist.exists())

    def test_pkcs7_rejects_self_signed_fake_microsoft_signer(self) -> None:
        fake_cert_id, fake_key = _make_root_cert("Fake MS Publisher", org="Microsoft Corporation", serial=42)
        fake_x509 = x509.load_der_x509_certificate(fake_cert_id.der)
        fake_stl = (
            pkcs7.PKCS7SignatureBuilder()
            .set_data(b"\x30\x00")
            .add_signer(fake_x509, fake_key, hashes.SHA256())
            .sign(serialization.Encoding.DER, [])
        )
        with self.assertRaisesRegex(ValueError, "Self-signed"):
            _verify_pkcs7_signature(fake_stl, trusted_root_certs=[fake_cert_id])

    def test_windows_real_authroot_cab_signature_and_stl_parsing(self) -> None:
        cab_path = ROOT_DIR / "certs" / "all" / "authrootstl.cab"
        if not cab_path.exists():
            self.skipTest("certs/all/authrootstl.cab not present")
        cab_bytes = cab_path.read_bytes()
        stl_bytes = verify_and_extract_cab_stl(cab_bytes)
        md5s, sha1s, sha256s = parse_windows_stl_hashes(stl_bytes)
        self.assertGreater(len(sha1s), 100)

        # Tampering with CAB/STL must fail cryptographic verification
        tampered = bytearray(cab_bytes)
        tampered[-10] ^= 0xFF
        with self.assertRaises(Exception):
            verify_and_extract_cab_stl(bytes(tampered))

    def test_index_js_escapes_unicode_line_separators(self) -> None:
        cert, _ = _make_root_cert("Test\u2028Line\u2029Sep", serial=777)
        renderer = PageRenderer(ROOT_DIR / "templates" / "index.html")
        out_html = self.root / "index.html"
        out_json = self.root / "certs" / "index.json"
        out_js = self.root / "certs" / "index.js"
        renderer.render([(cert, ("mozilla",))], out_html, out_json, out_js)
        js_text = out_js.read_text(encoding="utf-8")
        self.assertNotIn("\u2028", js_text)
        self.assertNotIn("\u2029", js_text)
        self.assertIn("\\u2028", js_text)

    def test_html_renderer_escapes_dn_and_passes_html401(self) -> None:
        cert, _ = _make_root_cert(
            'Quoted "CA" <Test> & Co.',
            org='Org "Special" & <Ltd>',
            serial=999,
        )
        renderer = PageRenderer(ROOT_DIR / "templates" / "index.html")
        out_html = self.root / "index.html"
        out_json = self.root / "certs" / "index.json"
        out_js = self.root / "certs" / "index.js"

        renderer.render([(cert, ("mozilla", "chrome"))], out_html, out_json, out_js)
        html_text = out_html.read_text(encoding="utf-8")

        self.assertEqual(validate_html401_transitional(html_text), [])
        self.assertNotIn('Quoted "CA" <Test>', html_text)
        self.assertIn("Quoted &quot;CA&quot; &lt;Test&gt; &amp; Co.", html_text)
        self.assertTrue(out_json.exists())
        self.assertTrue(out_js.exists())
        records = json.loads(out_json.read_text(encoding="utf-8"))
        self.assertEqual(records[0]["sha256"], cert.sha256)

    def test_static_security_invariants(self) -> None:
        # 1. cors-proxy must be removed
        self.assertFalse((ROOT_DIR / "worker" / "cors-proxy").exists())

        # 2. Workers must not expose /fetch or /proxy
        for wf in (
            ROOT_DIR / "worker" / "ca-check" / "worker.js",
            ROOT_DIR / "worker" / "esa-ca-check" / "index.js",
        ):
            content = wf.read_text(encoding="utf-8")
            self.assertNotIn("'/fetch'", content)
            self.assertNotIn("'/proxy'", content)
            self.assertIn("'/chain'", content)

        # 3. Frontend must not use public CORS proxies or innerHTML
        js_src = (ROOT_DIR / "templates" / "assets" / "ios6-settings.src.js").read_text(encoding="utf-8")
        for bad in ("cors-proxy.cf", "corsproxy.io", "allorigins.win", "thingproxy", "isomorphic-git", "innerHTML"):
            self.assertNotIn(bad, js_src)

        lang_src = (ROOT_DIR / "templates" / "assets" / "ios6-lang.src.js").read_text(encoding="utf-8")
        self.assertNotIn("innerHTML", lang_src)

    def test_probe_endpoints_single_source_of_truth(self) -> None:
        # Templates and JS source must not hardcode Worker or direct API URLs
        tpl_text = (ROOT_DIR / "templates" / "index.html").read_text(encoding="utf-8")
        js_src = (ROOT_DIR / "templates" / "assets" / "ios6-settings.src.js").read_text(encoding="utf-8")
        for forbidden in ("ca-check.cf.", "ca-check.esa.", "https://a2z.tools", "api.certspotter.com", "api.domainee.dev", "tools.trustico.com"):
            self.assertNotIn(forbidden, tpl_text)
            self.assertNotIn(forbidden, js_src)

        cert, _ = _make_root_cert("SSOT Test Root", serial=888)
        custom_endpoints = ["https://probe1.example.test", "https://probe2.example.test/"]
        custom_direct_apis = [
            {"type": "a2z", "origin": "https://direct1.example.test/"},
            {"type": "certspotter", "origin": "https://direct2.example.test"},
        ]
        renderer = PageRenderer(
            ROOT_DIR / "templates" / "index.html",
            probe_endpoints=custom_endpoints,
            direct_apis=custom_direct_apis,
        )
        out_html = self.root / "index.html"
        out_json = self.root / "certs" / "index.json"
        out_js = self.root / "certs" / "index.js"
        renderer.render([(cert, ("mozilla",))], out_html, out_json, out_js)

        html_text = out_html.read_text(encoding="utf-8")
        js_text = out_js.read_text(encoding="utf-8")
        self.assertIn(
            "connect-src &#x27;self&#x27; https://direct1.example.test https://direct2.example.test https://probe1.example.test https://probe2.example.test;",
            html_text,
        )
        self.assertIn('action="https://probe1.example.test/chain"', html_text)
        self.assertIn('"probeEndpoints": ["https://probe1.example.test", "https://probe2.example.test"]', js_text)
        self.assertIn('"origin": "https://direct1.example.test"', js_text)
        self.assertIn('"origin": "https://direct2.example.test"', js_text)


def main() -> int:
    parser = argparse.ArgumentParser(description="CACert-Sync 离线安全回归测试")
    parser.add_argument("--no-preview", action="store_true", help="仅运行单元测试")
    parser.parse_args()

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(SecurityRegressionTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())

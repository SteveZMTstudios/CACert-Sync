"""Tests for pinned revisions, CCADB completeness checks, and OneCRL signatures."""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils as asym_utils
from cryptography.x509.oid import NameOID

from cacert_sync import ccadb, onecrl, pinning, revisions

NOW = datetime.datetime(2026, 12, 14, tzinfo=datetime.timezone.utc)


class PinningTests(unittest.TestCase):
    def test_pinned_urls_are_accepted(self) -> None:
        for url in (
            pinning.PINS["mozilla_nss"].urls
            + pinning.PINS["chrome_root_store"].urls
            + pinning.PINS["apple_root_store"].urls
        ):
            pinning.assert_pinned_url(url)

    def test_urls_for_uses_the_given_revision(self) -> None:
        revision = "f" * 40
        urls = pinning.urls_for("mozilla_nss", revision)
        self.assertTrue(all(revision in url for url in urls))
        self.assertFalse(any(pinning.MOZILLA_CHANGESET in url for url in urls))
        chrome = pinning.urls_for("chrome_root_store", revision)
        self.assertTrue(all(revision in url for url in chrome))
        apple = pinning.urls_for("apple_root_store", revision)
        self.assertTrue(all(revision in url for url in apple))

    def test_mutable_refs_are_rejected(self) -> None:
        for url in (
            "https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/root_store.textproto?format=TEXT",
            "https://hg.mozilla.org/releases/mozilla-release/raw-file/default/security/nss/lib/ckfw/builtins/certdata.txt",
            "https://raw.githubusercontent.com/chromium/chromium/main/net/data/ssl/chrome_root_store/root_store.certs",
            "https://codeload.github.com/apple-oss-distributions/security_certificates/tar.gz/refs/heads/main",
        ):
            with self.assertRaises(pinning.MutableRefError):
                pinning.assert_pinned_url(url)

    def test_every_revision_is_a_full_hash(self) -> None:
        for name in ("mozilla_nss", "chrome_root_store", "apple_root_store"):
            revision = pinning.PINS[name].revision
            self.assertEqual(len(revision), 40, name)
            int(revision, 16)


REMOVED_HEADER = (
    '"Owner","Certificate Issuer Organization","Certificate Issuer Organizational Unit",'
    '"Root Certificate Name","NSS Release When Removed","Firefox Release When Removed",'
    '"Certificate Serial Number","SHA-256 Fingerprint","Subject + SPKI SHA256",'
    '"Removal Bug No. or Date","Approval Bug No. or Date"\n'
)
SHA_A = "A" * 64
SHA_B = "B" * 64


class CcadbTests(unittest.TestCase):
    def _removed_csv(self, rows: int = 2) -> str:
        lines = [REMOVED_HEADER.rstrip("\n")]
        for index in range(rows):
            sha = (SHA_A if index == 0 else SHA_B)
            lines.append(
                f'"Org","Org","","CA{index}","3.132","160","01","{sha}","{sha}",'
                f'"https://bugzilla.mozilla.org/show_bug.cgi?id=1","https://bugzilla.mozilla.org/show_bug.cgi?id=2"'
            )
        return "\n".join(lines) + "\n"

    def test_removed_rows_keep_governance_trace(self) -> None:
        rows = ccadb.parse_removed_csv(self._removed_csv())
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0].sha256, SHA_A)
        self.assertEqual(rows[0].evidence_level, "governance")
        self.assertIn("bugzilla", rows[0].removal_bug)
        self.assertIn("bugzilla", rows[0].approval_bug)

    def test_removal_without_bug_is_unknown(self) -> None:
        lines = [REMOVED_HEADER.rstrip("\n")]
        lines.append(f'"Org","Org","","CA","3.132","160","01","{SHA_A}","{SHA_A}","",""')
        rows = ccadb.parse_removed_csv("\n".join(lines) + "\n")
        self.assertEqual(rows[0].evidence_level, "unknown")

    def test_count_mismatch_is_an_error(self) -> None:
        rows = ccadb.parse_removed_csv(self._removed_csv(rows=2))
        report = ccadb.count_report("removed", rows, expected_total=10479)
        self.assertFalse(report.ok)
        with self.assertRaises(ccadb.IncompleteSnapshotError):
            ccadb.require_counts(report)

    def test_duplicate_ids_are_an_error(self) -> None:
        rows = [
            ccadb.AllRecord(unique_id="A1", parent_unique_id="", sha256=SHA_A, record_type="", revocation_status=""),
            ccadb.AllRecord(unique_id="A1", parent_unique_id="", sha256=SHA_B, record_type="", revocation_status=""),
        ]
        report = ccadb.count_report("all", rows)
        self.assertFalse(report.ok)
        with self.assertRaises(ccadb.IncompleteSnapshotError):
            ccadb.require_counts(report)

    def test_count_ok_when_totals_agree(self) -> None:
        rows = ccadb.parse_removed_csv(self._removed_csv(rows=2))
        report = ccadb.count_report("removed", rows, expected_total=2)
        self.assertTrue(report.ok)
        ccadb.require_counts(report)

    def test_diff_ids(self) -> None:
        delta = ccadb.diff_ids(["a", "b", "c"], ["b", "c", "d"])
        self.assertEqual(delta["added"], ["d"])
        self.assertEqual(delta["removed"], ["a"])

    def test_set_equality_reports_both_directions(self) -> None:
        result = ccadb.compare_sets("published", {"a", "b"}, {"b", "c"})
        self.assertEqual(result.missing, ("a",))
        self.assertEqual(result.extra, ("c",))
        self.assertFalse(result.ok)
        self.assertTrue(ccadb.compare_sets("published", {"a"}, {"A"}).ok)

    def test_ledger_rejects_unaccounted_removal(self) -> None:
        previous = {"ids": ["A1", "A2"]}
        ledger = ccadb.build_ledger(
            previous,
            ["A2"],
            {},
            snapshot_sha256="deadbeef",
            recorded_at="2026-12-14T00:00:00Z",
        )
        self.assertFalse(ledger["ok"])
        self.assertEqual(ledger["unaccounted_removals"], ["A1"])

        accounted = ccadb.build_ledger(
            previous,
            ["A2"],
            {"A1": "https://bugzilla.mozilla.org/show_bug.cgi?id=9"},
            snapshot_sha256="deadbeef",
            recorded_at="2026-12-14T00:00:00Z",
        )
        self.assertTrue(accounted["ok"])

    def test_all_records_status_and_purposes(self) -> None:
        text = "\n".join(
            [
                '"CCADBUniqueID","Certificate Record Type","Revocation Status","Apple Status","Chrome Status","Microsoft Status","Mozilla Status","TLS Capable","Code Signing Capable","S/MIME Capable","SHA-256 Fingerprint"',
                f'"A1","Root Certificate","Not Revoked","Trusted","Included","Trusted","Trusted","True","False","True","{SHA_A}"',
                f'"A2","Root Certificate","Revoked","Included","Removed","Included","Removed","True","False","False","{SHA_B}"',
            ]
        )
        rows = ccadb.parse_all_records_csv(text)
        self.assertEqual([row.unique_id for row in rows], ["A1", "A2"])
        self.assertEqual(rows[0].purposes, ("tls", "email"))
        self.assertEqual(rows[1].revocation_status, "Revoked")
        self.assertFalse(rows[1].distrusted_everywhere)

    def test_real_ccadb_status_vocabulary_is_recognized(self) -> None:
        # Real CCADB uses Trusted / Not Trusted / Not Included / Removed / Blocked.
        self.assertTrue(ccadb.is_distrusted_status("Not Trusted"))
        self.assertTrue(ccadb.is_distrusted_status("Blocked"))
        self.assertTrue(ccadb.is_distrusted_status("Disabled"))
        self.assertTrue(ccadb.is_distrusted_status("Removed"))
        self.assertTrue(ccadb.is_included_status("Trusted"))
        self.assertTrue(ccadb.is_included_status("Included"))
        self.assertFalse(ccadb.is_distrusted_status("Trusted"))


def _p384():
    return ec.generate_private_key(ec.SECP384R1())


def _cert(subject, issuer_key, issuer_name, public_key, san=None, ca=False):
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_name)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - datetime.timedelta(days=1))
        .not_valid_after(NOW + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if san:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False
        )
    return builder.sign(issuer_key, hashes.SHA256())


class OneCrlSignatureTests(unittest.TestCase):
    def _chain(self):
        root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "root-ca-production-amo")])
        root = _cert(root_name, root_key, root_name, root_key.public_key(), ca=True)

        inter_key = _p384()
        inter_name = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, "Content Signing Intermediate")]
        )
        inter = _cert(inter_name, root_key, root_name, inter_key.public_key(), ca=True)

        leaf_key = _p384()
        leaf_name = x509.Name(
            [x509.NameAttribute(NameOID.COMMON_NAME, onecrl.ONECRL_LEAF_SAN)]
        )
        leaf = _cert(
            leaf_name, inter_key, inter_name, leaf_key.public_key(), san=onecrl.ONECRL_LEAF_SAN
        )
        pem = b"".join(
            cert.public_bytes(serialization.Encoding.PEM) for cert in (leaf, inter, root)
        )
        root_sha256 = hashlib.sha256(root.public_bytes(serialization.Encoding.DER)).hexdigest()
        return leaf_key, pem, root_sha256

    def _sign(self, leaf_key, message: bytes) -> str:
        der = leaf_key.sign(message, ec.ECDSA(hashes.SHA384()))
        r, s = asym_utils.decode_dss_signature(der)
        raw = r.to_bytes(48, "big") + s.to_bytes(48, "big")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    def test_signature_verifies_and_tamper_fails(self) -> None:
        leaf_key, chain_pem, root_sha256 = self._chain()
        records = [
            {"id": "b", "enabled": True, "last_modified": 2, "details": {"bug": "x"}},
            {"id": "a", "enabled": False, "last_modified": 1, "details": {}},
        ]
        etag = "1796664095215"
        message = onecrl.signed_payload("security-state/onecrl", records, etag)
        signature = self._sign(leaf_key, message)
        signatures = [
            {"mode": "p384ecdsa", "signer_id": "onecrl_202402", "x5u": "x", "signature": signature}
        ]

        info = onecrl.verify_collection_signature(
            collection="security-state/onecrl",
            records=records,
            last_modified=etag,
            signatures=signatures,
            chain_pem=chain_pem,
            expected_root_sha256=root_sha256,
            now=NOW,
        )
        self.assertTrue(info["verified"])
        self.assertEqual(info["root_sha256"], root_sha256)

        tampered = [dict(record) for record in records]
        tampered[0]["enabled"] = False
        with self.assertRaises(onecrl.SignatureError):
            onecrl.verify_collection_signature(
                collection="security-state/onecrl",
                records=tampered,
                last_modified=etag,
                signatures=signatures,
                chain_pem=chain_pem,
                expected_root_sha256=root_sha256,
                now=NOW,
            )

    def test_wrong_etag_fails(self) -> None:
        leaf_key, chain_pem, root_sha256 = self._chain()
        records = [{"id": "a", "enabled": True, "last_modified": 1}]
        signature = self._sign(
            leaf_key, onecrl.signed_payload("security-state/onecrl", records, "111")
        )
        signatures = [{"mode": "p384ecdsa", "signature": signature}]
        with self.assertRaises(onecrl.SignatureError):
            onecrl.verify_collection_signature(
                collection="security-state/onecrl",
                records=records,
                last_modified="222",
                signatures=signatures,
                chain_pem=chain_pem,
                expected_root_sha256=root_sha256,
                now=NOW,
            )

    def test_wrong_root_fails(self) -> None:
        leaf_key, chain_pem, _ = self._chain()
        records = [{"id": "a", "enabled": True}]
        signature = self._sign(
            leaf_key, onecrl.signed_payload("security-state/onecrl", records, "1")
        )
        with self.assertRaises(onecrl.SignatureError):
            onecrl.verify_collection_signature(
                collection="security-state/onecrl",
                records=records,
                last_modified="1",
                signatures=[{"mode": "p384ecdsa", "signature": signature}],
                chain_pem=chain_pem,
                expected_root_sha256="00" * 32,
                now=NOW,
            )

    def test_canonical_json_escapes_non_ascii(self) -> None:
        self.assertEqual(onecrl.canonical_json({"b": 1, "a": "\u00e9"}), '{"a":"\\u00e9","b":1}')
        self.assertEqual(onecrl.canonical_json({"x": True}), '{"x":true}')


    def test_missing_capability_column_fails_closed(self) -> None:
        text = "\n".join(
            [
                '"CCADBUniqueID","Revocation Status","Apple Status","Chrome Status","Microsoft Status","Mozilla Status","SHA-256 Fingerprint"',
                f'"A1","Not Revoked","Included","Included","Included","Included","{SHA_A}"',
            ]
        )
        with self.assertRaises(ccadb.IncompleteSnapshotError):
            ccadb.parse_all_records_csv(text)


class ParseDropTests(unittest.TestCase):
    def test_removed_bad_fingerprint_is_counted(self) -> None:
        lines = [REMOVED_HEADER.rstrip("\n")]
        lines.append(f'"Org","Org","","CA","3.132","160","01","{"A" * 63}","{SHA_A}","",""')
        lines.append(f'"Org","Org","","CA2","3.132","160","01","{SHA_B}","{SHA_B}","",""')
        rows, dropped = ccadb.parse_removed_csv_report("\n".join(lines) + "\n")
        self.assertEqual(len(rows), 1)
        self.assertEqual(dropped, 1)
        report = ccadb.count_report("removed", rows, dropped_rows=dropped)
        self.assertFalse(report.ok)
        with self.assertRaises(ccadb.IncompleteSnapshotError):
            ccadb.require_counts(report)

    def test_all_records_bad_fingerprint_is_counted(self) -> None:
        text = "\n".join(
            [
                '"CCADBUniqueID","Certificate Record Type","Revocation Status","Apple Status","Chrome Status","Microsoft Status","Mozilla Status","TLS Capable","Code Signing Capable","S/MIME Capable","SHA-256 Fingerprint"',
                f'"A1","Root Certificate","Not Revoked","Trusted","Included","Trusted","Trusted","True","False","True","{SHA_A}"',
                f'"A2","Root Certificate","Not Revoked","Trusted","Included","Trusted","Trusted","True","False","True","{"C" * 63}"',
            ]
        )
        rows, dropped = ccadb.parse_all_records_csv_report(text)
        self.assertEqual(len(rows), 1)
        self.assertEqual(dropped, 1)

    def test_onecrl_invalid_pubkeyhash_raises(self) -> None:
        from cacert_sync.revocation import RevocationStore

        store = RevocationStore()
        with self.assertRaises(Exception):
            store.load_onecrl_records(
                [{"enabled": True, "pubKeyHash": "AA BB CC"}]
            )

    def test_invalid_override_line_is_strict_error(self) -> None:
        import tempfile

        from cacert_sync.revocation import RevocationStore

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "revoked-overrides.txt"
            path.write_text("sha256:" + "a" * 63 + "\n", encoding="utf-8")
            store = RevocationStore()
            self.assertEqual(store.load_file(path), 0)
            with self.assertRaises(ValueError):
                store.load_file(path, strict=True)

    def test_chrome_comment_with_quote_does_not_drop_anchors(self) -> None:
        from cacert_sync.sources import parse_chrome_root_store_report

        key = _p384()
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Comment Test Root")])
        cert = _cert(name, key, name, key.public_key(), ca=True)
        pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
        sha = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
        textproto = (
            '# legacy "Test Root {x}" root\n'
            "trust_anchors {\n"
            f'  sha256_hex: "{sha}"\n'
            "  constraints { sct_not_after_sec: 9999999999 }\n"
            "}\n"
        )
        trusted, distrusted, missing, no_hash = parse_chrome_root_store_report(
            textproto, pem, now=NOW
        )
        self.assertEqual(len(trusted), 1)
        self.assertEqual((missing, no_hash), (0, 0))

    def test_non_hex_fingerprint_is_dropped(self) -> None:
        lines = [REMOVED_HEADER.rstrip("\n")]
        lines.append(f'"Org","Org","","CA","3.132","160","01","{"G" * 64}","{SHA_A}","",""')
        rows, dropped = ccadb.parse_removed_csv_report("\n".join(lines) + "\n")
        self.assertEqual(len(rows), 0)
        self.assertEqual(dropped, 1)

    def test_extra_columns_do_not_crash_and_count_as_dropped(self) -> None:
        lines = [REMOVED_HEADER.rstrip("\n"), ",,,,,"]
        rows, dropped = ccadb.parse_removed_csv_report("\n".join(lines) + "\n")
        self.assertEqual((len(rows), dropped), (0, 0))
        lines.append("," * 11 + "NOTBLANK")
        rows, dropped = ccadb.parse_removed_csv_report("\n".join(lines) + "\n")
        self.assertEqual((len(rows), dropped), (0, 1))

    def test_valid_row_with_extra_nonblank_column_is_dropped(self) -> None:
        header = REMOVED_HEADER.rstrip("\n")
        lines = [
            header,
            f'"Org","Org","","CA","3.132","160","01","{SHA_A}","{SHA_A}","","",EXTRA',
        ]
        rows, dropped = ccadb.parse_removed_csv_report("\n".join(lines) + "\n")
        self.assertEqual((len(rows), dropped), (0, 1))

        all_header = '"CCADBUniqueID","Certificate Record Type","Revocation Status","Apple Status","Chrome Status","Microsoft Status","Mozilla Status","TLS Capable","Code Signing Capable","S/MIME Capable","SHA-256 Fingerprint"'
        all_rows = [
            all_header,
            f'"A1","Root Certificate","Not Revoked","Trusted","Included","Trusted","Trusted","True","False","True","{SHA_A}",EXTRA',
        ]
        rows, dropped = ccadb.parse_all_records_csv_report("\n".join(all_rows) + "\n")
        self.assertEqual((len(rows), dropped), (0, 1))

    def test_duplicate_removed_fingerprints_are_forbidden(self) -> None:
        lines = [REMOVED_HEADER.rstrip("\n")]
        for _ in range(2):
            lines.append(f'"Org","Org","","CA","3.132","160","01","{SHA_A}","{SHA_A}","",""')
        rows, dropped = ccadb.parse_removed_csv_report("\n".join(lines) + "\n")
        report = ccadb.count_report(
            "removed", rows, dropped_rows=dropped, duplicates_forbidden=True
        )
        self.assertFalse(report.ok)
        with self.assertRaises(ccadb.IncompleteSnapshotError):
            ccadb.require_counts(report)

    def test_all_records_rows_without_unique_id_fail(self) -> None:
        text = "\n".join(
            [
                '"CCADBUniqueID","Certificate Record Type","Revocation Status","Apple Status","Chrome Status","Microsoft Status","Mozilla Status","TLS Capable","Code Signing Capable","S/MIME Capable","SHA-256 Fingerprint"',
                f'"","Root Certificate","Not Revoked","Trusted","Included","Trusted","Trusted","True","False","True","{SHA_A}"',
            ]
        )
        rows, dropped = ccadb.parse_all_records_csv_report(text)
        report = ccadb.count_report(
            "all", rows, id_getter=lambda r: r.unique_id, dropped_rows=dropped, ids_required=True
        )
        self.assertFalse(report.ok)

    def test_chrome_comment_mentioning_keyword_does_not_swallow_next_anchor(self) -> None:
        from cacert_sync.sources import parse_chrome_root_store_report

        key = _p384()
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Comment Keyword Root")])
        cert = _cert(name, key, name, key.public_key(), ca=True)
        pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
        sha = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
        textproto = (
            "# Schema note: trust_anchors { is the field below\n"
            "trust_anchors {\n"
            '  # sha256_hex: "' + "0" * 64 + '"\n'
            '  # constraints { sct_not_after_sec: 1 }\n'
            f'  sha256_hex: "{sha}"\n'
            "  constraints { sct_not_after_sec: 9999999999 }\n"
            "}\n"
        )
        trusted, distrusted, missing, no_hash = parse_chrome_root_store_report(
            textproto, pem, now=NOW
        )
        self.assertEqual((len(trusted), len(distrusted), missing, no_hash), (1, 0, 0, 0))

    def test_chrome_base64_with_whitespace_is_accepted(self) -> None:
        import base64

        from cacert_sync.sources import _decode_chrome_payload

        encoded = base64.b64encode(b"hello") + b"\n"
        decoded = _decode_chrome_payload("https://example/x?format=TEXT", encoded)
        self.assertEqual(decoded, "hello")

    def test_onecrl_enabled_record_with_invalid_serial_raises(self) -> None:
        from cacert_sync.revocation import RevocationStore

        store = RevocationStore()
        with self.assertRaises(Exception):
            store.load_onecrl_records(
                [{"enabled": True, "issuerName": "aXNzdWVy", "serialNumber": "!!!bad"}]
            )

    def test_overrides_unknown_prefix_and_bad_onecrl_serial_rejected(self) -> None:
        from cacert_sync.revocation import RevocationStore

        store = RevocationStore()
        self.assertFalse(store._add_entry_line("xyz:" + "a" * 64))
        self.assertFalse(store._add_entry_line("onecrl:aXNzdWVy:zzzz"))
        self.assertTrue(store._add_entry_line("onecrl:aXNzdWVy:0a0b"))

    def test_chrome_missing_certificate_is_counted(self) -> None:
        from cacert_sync.sources import parse_chrome_root_store_report

        textproto = (
            "trust_anchors {\n"
            f'  sha256_hex: "{"d" * 64}"\n'
            "  constraints { sct_not_after_sec: 9999999999 }\n"
            "}\n"
        )
        trusted, distrusted, missing, no_hash = parse_chrome_root_store_report(
            textproto, "", now=NOW
        )
        self.assertEqual((len(trusted), missing, no_hash), (0, 1, 0))


class RevisionTests(unittest.TestCase):
    def test_parse_hg_atom(self) -> None:
        text = (
            "<feed><entry><id>tag:hg</id>"
            '<link href="https://hg.mozilla.org/releases/mozilla-release/#changeset-'
            + "a" * 40
            + '"/>'
            "<updated>2026-12-14T17:45:12Z</updated></entry></feed>"
        )
        revision, when = revisions.parse_hg_atom(text)
        self.assertEqual(revision, "a" * 40)
        self.assertEqual(when, "2026-12-14T17:45:12Z")

    def test_parse_github_atom(self) -> None:
        text = (
            "<feed><entry>"
            f"<id>tag:github.com,2008:Grit::Commit/{'b' * 40}</id>"
            "<updated>2025-10-16T22:36:09Z</updated></entry></feed>"
        )
        revision, when = revisions.parse_github_atom(text)
        self.assertEqual(revision, "b" * 40)
        self.assertEqual(when, "2025-10-16T22:36:09Z")

    def test_parse_chrome_atom_via_github(self) -> None:
        text = (
            "<feed><entry>"
            f"<id>tag:github.com,2008:Grit::Commit/{'c' * 40}</id>"
            "<updated>2026-11-05T15:14:26Z</updated></entry></feed>"
        )
        revision, when = revisions.parse_github_atom(text)
        self.assertEqual(revision, "c" * 40)
        self.assertEqual(when, "2026-11-05T15:14:26Z")


class InputPublishTests(unittest.TestCase):
    def test_mandatory_revocation_overrides_survive_the_merge(self) -> None:
        import verify_revoked_overrides as overrides_script

        root = Path(__file__).resolve().parent.parent
        self.assertEqual(
            overrides_script.check(
                root / "revoked-overrides.txt", root / "blacklist.txt"
            ),
            [],
        )

    def test_dropped_revocation_override_is_reported(self) -> None:
        import tempfile

        import verify_revoked_overrides as overrides_script

        with tempfile.TemporaryDirectory() as tmp:
            overrides = Path(tmp) / "revoked-overrides.txt"
            overrides.write_text(
                "# only one of the mandatory roots remains\n"
                "sha256:" + "a" * 64 + "\n",
                encoding="utf-8",
            )
            failures = overrides_script.check(overrides)
            self.assertEqual(len(failures), len(overrides_script.REQUIRED_SHA256))


if __name__ == "__main__":
    unittest.main()

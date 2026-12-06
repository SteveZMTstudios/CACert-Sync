"""Unified PKI TrustPolicy (deep module)."""

from __future__ import annotations

import datetime
from typing import Dict, List, Optional, Set, Tuple

from .models import CertificateIdentity, SourceResult, TrustDecision
from .revocation import RevocationStore


class TrustStoreError(RuntimeError):
    """Raised when authoritative trust anchors are unavailable or invalid (fail-closed)."""


class TrustPolicy:
    """Encapsulates all CA trust anchor and revocation decisions.

    Callers ask a single question: `evaluate(cert) -> TrustDecision`.
    """

    def __init__(
        self,
        mozilla_result: SourceResult,
        chrome_result: SourceResult,
        revocation_store: RevocationStore,
        now: Optional[datetime.datetime] = None,
        min_source_certs: int = 50,
    ) -> None:
        if not mozilla_result.ok or len(mozilla_result.certs) < min_source_certs:
            raise TrustStoreError(
                f"Mozilla NSS trust store unavailable or too small "
                f"(ok={mozilla_result.ok}, count={len(mozilla_result.certs)}, err={mozilla_result.error})"
            )
        if not chrome_result.ok or len(chrome_result.certs) < min_source_certs:
            raise TrustStoreError(
                f"Chrome Root Store unavailable or too small "
                f"(ok={chrome_result.ok}, count={len(chrome_result.certs)}, err={chrome_result.error})"
            )

        self._now = now or datetime.datetime.now(datetime.timezone.utc)
        if self._now.tzinfo is None:
            self._now = self._now.replace(tzinfo=datetime.timezone.utc)

        self._revocation_store = revocation_store
        self._explicitly_distrusted: Set[str] = set()
        for res in (mozilla_result, chrome_result):
            distrusted = res.metadata.get("distrusted_sha256")
            if isinstance(distrusted, set):
                self._explicitly_distrusted.update(distrusted)

        self._whitelist: Dict[str, CertificateIdentity] = {}
        self._sources_by_sha256: Dict[str, List[str]] = {}

        for src_name, res in (("mozilla", mozilla_result), ("chrome", chrome_result)):
            for cert in res.certs:
                self._whitelist.setdefault(cert.sha256, cert)
                src_list = self._sources_by_sha256.setdefault(cert.sha256, [])
                if src_name not in src_list:
                    src_list.append(src_name)

    @property
    def candidate_certs(self) -> List[CertificateIdentity]:
        return list(self._whitelist.values())

    def sources_for(self, sha256: str) -> Tuple[str, ...]:
        return tuple(self._sources_by_sha256.get(sha256.lower(), ()))

    def evaluate(self, cert: CertificateIdentity) -> TrustDecision:
        if cert.sha256 in self._explicitly_distrusted:
            return TrustDecision(False, "explicitly_distrusted_by_trust_store")

        revoked, rev_reason = self._revocation_store.is_revoked(cert)
        if revoked:
            return TrustDecision(False, rev_reason)

        if cert.sha256 not in self._whitelist:
            return TrustDecision(False, "not_in_trust_store_whitelist")

        if not cert.is_self_signed:
            return TrustDecision(False, "not_self_signed")

        if not cert.is_valid_at(self._now):
            return TrustDecision(False, "expired_or_not_yet_valid")

        return TrustDecision(True, "trusted", self.sources_for(cert.sha256))

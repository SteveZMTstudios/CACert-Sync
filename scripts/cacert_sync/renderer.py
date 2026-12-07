"""HTML 4.01 Transitional page & certificate index generator (deep module)."""

from __future__ import annotations

import datetime
import html
import json
import re
from pathlib import Path
from typing import Dict, Iterable, List, Sequence, Tuple

from .models import CertificateIdentity


_SOURCE_LABELS = {
    "mozilla": "Mozilla NSS",
    "chrome": "Chrome Root Store",
    "windows": "Microsoft Windows",
    "apple": "Apple Root Store",
}


def _esc(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _format_fingerprint(fp: str) -> str:
    if not fp or fp == "未知":
        return "未知"
    clean = fp.replace(":", "").strip()
    return ":".join(clean[i : i + 2] for i in range(0, len(clean), 2)).upper()


def validate_html401_transitional(html_text: str) -> List[str]:
    """Static structural validator for HTML 4.01 Transitional compliance."""
    errors: List[str] = []

    if "HTML 4.01 Transitional" not in html_text:
        errors.append("Missing HTML 4.01 Transitional DOCTYPE")

    if re.search(r"<br\s*/>", html_text, re.IGNORECASE):
        errors.append("Found XHTML-style <br />; use <br> for HTML 4.01")

    if re.search(r"\bplaceholder\s*=", html_text, re.IGNORECASE):
        errors.append("Found HTML5 'placeholder' attribute")

    if re.search(r"\bdata-[a-z0-9_-]+\s*=", html_text, re.IGNORECASE):
        errors.append("Found HTML5 'data-*' attribute")

    # Check for block-level tags inside <a>...</a>
    for match in re.finditer(r"<a\b[^>]*>(.*?)</a>", html_text, re.IGNORECASE | re.DOTALL):
        inner = match.group(1)
        if re.search(r"<(?:div|p|h[1-6]|ul|ol|li|table|form|blockquote)\b", inner, re.IGNORECASE):
            errors.append("Found block-level element inside <a> tag")
            break

    return errors


class PageRenderer:
    """Generates strict HTML 4.01 Transitional index.html and certs/index.{json,js}."""

    def __init__(
        self,
        template_path: Path,
        probe_endpoints: Optional[Sequence[str]] = None,
        direct_api_origin: str = "https://a2z.tools",
        direct_apis: Optional[Sequence[Dict[str, str]]] = None,
    ) -> None:
        self._template_path = template_path
        raw_endpoints = probe_endpoints if probe_endpoints is not None else [
            "https://ca-check.cf.miniproj.stevezmt.top",
            "https://ca-check.esa.stevezmt.top",
        ]
        self._probe_endpoints = [ep.rstrip("/") for ep in raw_endpoints if ep and ep.strip()]
        if direct_apis is not None:
            self._direct_apis = [
                {"type": str(item.get("type", "a2z")), "origin": str(item.get("origin", "")).rstrip("/")}
                for item in direct_apis
                if item.get("origin")
            ]
        elif direct_api_origin:
            self._direct_apis = [{"type": "a2z", "origin": direct_api_origin.rstrip("/")}]
        else:
            self._direct_apis = []

    def render(
        self,
        certs_with_sources: Sequence[
            Tuple[CertificateIdentity, Tuple[str, ...]]
            | Tuple[CertificateIdentity, Tuple[str, ...], Tuple[str, ...]]
        ],
        output_html_path: Path,
        output_json_path: Path,
        output_js_path: Path,
        now: datetime.datetime | None = None,
    ) -> None:
        template = self._template_path.read_text(encoding="utf-8")
        current_date = (now or datetime.datetime.now(datetime.timezone.utc)).strftime("%Y-%m-%d")

        sorted_items = sorted(
            certs_with_sources,
            key=lambda pair: pair[0].display_name.lower(),
        )

        cert_list_html: List[str] = []
        index_records: List[Dict[str, object]] = []

        for idx, item in enumerate(sorted_items):
            if len(item) == 3:
                cert, sources, purposes = item
            else:
                cert, sources = item
                purposes = ("tls",)
            cert_id = f"cert_{idx}"
            cert_stem = cert.normalized_filename().stem
            cert_file_rel = f"certs/{cert_stem}.crt"

            display_name = cert.display_name
            issuer_disp = cert.issuer_display
            sources_disp = ", ".join(_SOURCE_LABELS.get(s, s) for s in sources) if sources else "未知"
            valid_until = cert.not_after
            sha1_colons = _format_fingerprint(cert.sha1)
            sha256_colons = _format_fingerprint(cert.sha256)
            md5_colons = _format_fingerprint(cert.md5)
            pubkey_str = f"{cert.public_key_algorithm} {cert.public_key_size}".strip()

            search_extra = " ".join(
                [
                    cert.serial_hex,
                    sha1_colons,
                    cert.sha1,
                    sha256_colons,
                    cert.sha256,
                    cert.spki_sha256,
                    md5_colons,
                    cert.md5,
                    cert.full_subject,
                    cert.full_issuer,
                    pubkey_str,
                    cert.key_usage,
                    cert.basic_constraints,
                    cert.signature_algorithm,
                    f"v{cert.version}",
                    f"version {cert.version}",
                ]
            )

            index_records.append(
                {
                    "id": cert_id,
                    "name": display_name,
                    "issuer": issuer_disp,
                    "validUntil": valid_until,
                    "file": cert_file_rel,
                    "sha1": cert.sha1,
                    "sha256": cert.sha256,
                    "spkiSha256": cert.spki_sha256,
                    "sources": list(sources),
                    "purposes": list(purposes),
                    "searchText": f"{display_name} {issuer_disp} {valid_until} {search_extra}",
                }
            )

            # Note: <a> only contains inline <span> and <img> elements for strict HTML 4.01 Transitional.
            cert_list_html.append(
                f"""        <div class="ios-list-item-container" id="container_{_esc(cert_id)}">
          <a href="{_esc(cert_file_rel)}" class="ios-list-item-link" onclick="return handleItemClick(event, '{_esc(cert_id)}')">
            <span class="ios-list-item">
              <img class="ios-list-item-icon" src="assets/settings@96x96.png" width="30" height="30" alt="">
              <span class="ios-list-item-text">
                <span class="ios-list-item-title">{_esc(display_name)}</span>
                <span class="ios-list-item-subtitle">{_esc(issuer_disp)}</span>
              </span>
              <span class="ios-list-arrow"></span>
            </span>
          </a>
          <div class="cert-card" id="card_{_esc(cert_id)}" style="display: none;">
            <div class="cert-card-row1">
              <div class="cert-card-col-left">
                <img class="cert-card-img" src="assets/settings@128x128.png" width="128" height="128" alt="">
              </div>
              <div class="cert-card-col-right">
                <h2 class="cert-card-title">{_esc(display_name)}</h2>
                <p class="cert-card-subtitle">{_esc(issuer_disp)}</p>
                <div class="cert-card-status">
                  <span class="trusted-icon">&#10003;</span>
                  <span class="trusted-text">可信</span>
                </div>
                <a href="{_esc(cert_file_rel)}" class="cert-card-btn-link" target="_blank"><span class="cert-card-btn" id="btn_{_esc(cert_id)}">下载</span></a>
              </div>
            </div>
            <div class="cert-card-row2">
              <div class="cert-metadata-row">
                <span class="meta-label">包含</span>
                <span class="meta-value">根证书</span>
              </div>
              <div class="cert-metadata-row">
                <span class="meta-label">有效期至</span>
                <span class="meta-value">{_esc(valid_until)}</span>
              </div>
              <div class="cert-metadata-row">
                <span class="meta-label">文件名</span>
                <span class="meta-value">{_esc(cert_stem)}.crt</span>
              </div>
              <div class="cert-metadata-row">
                <span class="meta-label">权威来源</span>
                <span class="meta-value">{_esc(sources_disp)}</span>
              </div>
              <a href="javascript:void(0)" class="cert-more-toggle" onclick="return handleMoreToggleClick(event, '{_esc(cert_id)}')" id="more_toggle_link_{_esc(cert_id)}">
                <span class="ios-list-item cert-more-toggle-row">
                  <span class="ios-list-item-text">
                    <span class="ios-list-item-title more-toggle-title">更多详细信息</span>
                  </span>
                  <span class="ios-list-arrow more-toggle-arrow" id="more_arrow_{_esc(cert_id)}"></span>
                </span>
              </a>
              <div class="cert-more-details-content" id="more_content_{_esc(cert_id)}" style="display: none;">
                <div class="cert-metadata-row">
                  <span class="meta-label">版本</span>
                  <span class="meta-value">{_esc(cert.version)}</span>
                </div>
                <div class="cert-metadata-row">
                  <span class="meta-label">序列号</span>
                  <span class="meta-value">{_esc(cert.serial_hex)}</span>
                </div>
                <div class="cert-metadata-row">
                  <span class="meta-label">签名算法</span>
                  <span class="meta-value">{_esc(cert.signature_algorithm)}</span>
                </div>
                <div class="cert-metadata-row">
                  <span class="meta-label">颁发者</span>
                  <span class="meta-value">{_esc(cert.full_issuer)}</span>
                </div>
                <div class="cert-metadata-row">
                  <span class="meta-label">有效期</span>
                  <span class="meta-value">{_esc(cert.not_before)} - {_esc(cert.not_after)}</span>
                </div>
                <div class="cert-metadata-row">
                  <span class="meta-label">使用者</span>
                  <span class="meta-value">{_esc(cert.full_subject)}</span>
                </div>
                <div class="cert-metadata-row">
                  <span class="meta-label">公钥</span>
                  <span class="meta-value">{_esc(pubkey_str)}</span>
                </div>
                <div class="cert-metadata-row">
                  <span class="meta-label">密钥用途</span>
                  <span class="meta-value">{_esc(cert.key_usage)}</span>
                </div>
                <div class="cert-metadata-row">
                  <span class="meta-label">基本约束</span>
                  <span class="meta-value">{_esc(cert.basic_constraints)}</span>
                </div>
                <div class="cert-metadata-row">
                  <span class="meta-label">SHA-1指纹</span>
                  <span class="meta-value">{_esc(sha1_colons)}</span>
                </div>
                <div class="cert-metadata-row">
                  <span class="meta-label">SHA-256指纹</span>
                  <span class="meta-value">{_esc(sha256_colons)}</span>
                </div>
                <div class="cert-metadata-row">
                  <span class="meta-label">MD5指纹</span>
                  <span class="meta-value">{_esc(md5_colons)}</span>
                </div>
              </div>
            </div>
          </div>
        </div>"""
            )

        connect_origins = ["'self'"]
        for api in self._direct_apis:
            if api["origin"] not in connect_origins:
                connect_origins.append(api["origin"])
        for ep in self._probe_endpoints:
            if ep not in connect_origins:
                connect_origins.append(ep)
        csp_connect_src = " ".join(connect_origins)
        chain_form_action = f"{self._probe_endpoints[0]}/chain" if self._probe_endpoints else "/chain"

        html_content = template.replace("{{LAST_UPDATED}}", _esc(current_date))
        html_content = html_content.replace("{{CERTIFICATE_COUNT}}", str(len(sorted_items)))
        html_content = html_content.replace("{{CERTIFICATE_LIST_REPLACED}}", "\n".join(cert_list_html))
        html_content = html_content.replace("{{CSP_CONNECT_SRC}}", _esc(csp_connect_src))
        html_content = html_content.replace("{{CHAIN_FORM_ACTION}}", _esc(chain_form_action))
        html_content = html_content.replace("templates/assets/", "assets/")

        output_html_path.parent.mkdir(parents=True, exist_ok=True)
        output_html_path.write_text(html_content, encoding="utf-8")

        json_payload = json.dumps(index_records, ensure_ascii=False, indent=2)
        output_json_path.parent.mkdir(parents=True, exist_ok=True)
        output_json_path.write_text(json_payload + "\n", encoding="utf-8")

        # Use ensure_ascii=True for index.js so U+2028/U+2029 or control chars cannot break JS parsing
        config_obj = {
            "probeEndpoints": self._probe_endpoints,
            "directApis": self._direct_apis,
            "directApiOrigin": self._direct_apis[0]["origin"] if self._direct_apis else "",
        }
        js_config = json.dumps(config_obj, ensure_ascii=True).replace("</", "<\\/")
        js_payload = json.dumps(index_records, ensure_ascii=True).replace("</", "<\\/")
        output_js_path.write_text(
            f"window.CACERT_CONFIG = {js_config};\nwindow.CACERT_INDEX = {js_payload};\n",
            encoding="utf-8",
        )

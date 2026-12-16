"""HTML 4.01 Transitional page & certificate index generator (deep module)."""

from __future__ import annotations

import datetime
import html
import json
import re
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from lxml import etree

from .models import CertificateIdentity


CATALOG_NAMESPACE = "https://ca-update.stevezmt.top/ns/catalog"
_CATALOG_XSI_NAMESPACE = "http://www.w3.org/2001/XMLSchema-instance"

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
                    "fileName": f"{cert_stem}.crt",
                    "size": len(cert.pem.encode("utf-8")),
                    "sha1": cert.sha1,
                    "sha256": cert.sha256,
                    "md5": cert.md5,
                    "spkiSha256": cert.spki_sha256,
                    "sources": list(sources),
                    "sourcesLabel": sources_disp,
                    "purposes": list(purposes),
                    "version": cert.version,
                    "serial": cert.serial_hex,
                    "sigAlg": cert.signature_algorithm,
                    "issuerFull": cert.full_issuer,
                    "notBefore": cert.not_before,
                    "notAfter": cert.not_after,
                    "subjectFull": cert.full_subject,
                    "pubkey": pubkey_str,
                    "keyUsage": cert.key_usage,
                    "basicConstraints": cert.basic_constraints,
                    "searchText": f"{display_name} {issuer_disp} {valid_until} {search_extra}",
                }
            )

            # Note: <a> only contains inline <span> and <img> elements for strict HTML 4.01 Transitional.
            # Detail cards are lazy-rendered in pure ES5 from CACERT_INDEX on click
        # (see certs/catalog.xml for the no-JS XSLT catalog).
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

        # Render the static catalog as XML with an XSLT stylesheet. Clients with
        # native XSLT or the vendored polyfill transform catalog.xsl themselves.
        catalog_root = etree.Element(
            f"{{{CATALOG_NAMESPACE}}}catalog",
            nsmap={
                None: CATALOG_NAMESPACE,
                "xsi": _CATALOG_XSI_NAMESPACE,
            },
            generated=current_date,
            count=str(len(index_records)),
        )
        catalog_root.set(
            f"{{{_CATALOG_XSI_NAMESPACE}}}schemaLocation",
            f"{CATALOG_NAMESPACE} catalog.xsd",
        )
        for rec in index_records:
            cert_el = etree.SubElement(
                catalog_root,
                f"{{{CATALOG_NAMESPACE}}}certificate",
                id=rec["id"],
            )
            for tag, value in (
                ("name", rec["name"]),
                ("issuer", rec["issuer"]),
                ("sources", rec["sourcesLabel"]),
                ("validUntil", rec["validUntil"]),
                ("file", rec["fileName"]),
                ("sha1", rec["sha1"]),
                ("sha256", rec["sha256"]),
                ("spkiSha256", rec["spkiSha256"]),
            ):
                child = etree.SubElement(cert_el, f"{{{CATALOG_NAMESPACE}}}{tag}")
                child.text = str(value)

        # Chrome 158 (2026-11-17) removed native XSLT. Browsers that still have
        # native XSLT transform the document before scripts run; browsers that
        # do not get a WASM libxslt from this XHTML-namespaced script, which
        # applies the same catalog.xsl processing instruction.
        polyfill_script = etree.Element(
            "{http://www.w3.org/1999/xhtml}script",
            nsmap={None: "http://www.w3.org/1999/xhtml"},
        )
        polyfill_script.set("src", "../assets/vendor/xslt-polyfill.min.js")
        polyfill_script.text = " "
        catalog_root.insert(0, polyfill_script)

        catalog_tree = etree.ElementTree(catalog_root)
        catalog_body = etree.tostring(
            catalog_root,
            xml_declaration=True,
            encoding="utf-8",
            pretty_print=True,
        )
        stylesheet_pi = b'<?xml-stylesheet type="text/xsl" href="catalog.xsl"?>\n'
        declaration_end = catalog_body.find(b"\n")
        if declaration_end == -1:
            catalog_xml = stylesheet_pi + catalog_body
        else:
            catalog_xml = (
                catalog_body[: declaration_end + 1]
                + stylesheet_pi
                + catalog_body[declaration_end + 1 :]
            )

        catalog_dir = output_json_path.parent
        catalog_xml_path = catalog_dir / "catalog.xml"
        catalog_xsl_path = catalog_dir / "catalog.xsl"
        catalog_xsd_path = catalog_dir / "catalog.xsd"
        catalog_xml_path.write_bytes(catalog_xml)

        xsl_source = self._template_path.parent / "catalog.xsl"
        catalog_xsl_path.write_bytes(xsl_source.read_bytes())
        xsd_source = self._template_path.parent / "certificates.xsd"
        if not xsd_source.exists():
            raise ValueError(f"catalog schema template missing: {xsd_source}")
        catalog_xsd_path.write_bytes(xsd_source.read_bytes())
        try:
            catalog_schema = etree.XMLSchema(etree.parse(str(catalog_xsd_path)))
            catalog_doc = etree.parse(str(catalog_xml_path))
            if not catalog_schema.validate(catalog_doc):
                errors = "; ".join(str(err) for err in catalog_schema.error_log)
                raise ValueError(f"catalog XML failed XSD validation: {errors}")
        except (etree.XMLSyntaxError, etree.XMLSchemaParseError) as exc:
            raise ValueError(f"catalog schema/XML parse failed: {exc}") from exc
        # Static XHTML rendering of the catalog: valid XHTML 1.0 Transitional,
        # responsive via the shared stylesheet, independent of browser XSLT.
        try:
            catalog_transform = etree.XSLT(etree.parse(str(catalog_xsl_path)))
            catalog_html = str(catalog_transform(catalog_doc))
        except Exception as exc:
            raise ValueError(f"catalog XSLT transform failed: {exc}") from exc
        (catalog_dir / "catalog.html").write_text(catalog_html, encoding="utf-8")

/**
 * Shared normalization, validation, HTML 4.01 rendering, multi-upstream pool,
 * API-key injection, and rate-limiting core for both Cloudflare Worker and
 * Aliyun ESA edge routine.
 */

const DEFAULT_TIMEOUT_MS = 8000;
const DEFAULT_MAX_BYTES = 512 * 1024;

const rateBuckets = new Map();

export function checkRateLimit(clientKey, limit = 20, windowMs = 60000, nowMs = Date.now()) {
  const key = String(clientKey || 'unknown');
  if (rateBuckets.size > 2000) {
    for (const [k, stamps] of rateBuckets.entries()) {
      if (!stamps.length || nowMs - stamps[stamps.length - 1] >= windowMs) {
        rateBuckets.delete(k);
      }
    }
  }
  const stamps = (rateBuckets.get(key) || []).filter((ts) => nowMs - ts < windowMs);
  if (stamps.length >= limit) {
    const oldest = stamps[0];
    const retryAfterSec = Math.max(1, Math.ceil((windowMs - (nowMs - oldest)) / 1000));
    rateBuckets.set(key, stamps);
    return { allowed: false, retryAfterSec };
  }
  stamps.push(nowMs);
  rateBuckets.set(key, stamps);
  return { allowed: true, retryAfterSec: 0 };
}

export function resetRateLimitBuckets() {
  rateBuckets.clear();
}

export function getClientIp(request) {
  return (
    request.headers.get('cf-connecting-ip') ||
    request.headers.get('x-real-ip') ||
    (request.headers.get('x-forwarded-for') || '').split(',')[0].trim() ||
    'unknown'
  );
}

export function validateHost(raw) {
  if (typeof raw !== 'string') return null;
  const host = raw.trim().toLowerCase().replace(/\.+$/, '');
  if (!host || host.length > 253) return null;
  if (/[:/?#@\s\\]/.test(host)) return null;
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) return null;
  if (host === 'localhost' || /\.(localhost|local|internal|arpa)$/.test(host)) return null;
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(host)) {
    return null;
  }
  return host;
}

export function escapeHtml(str) {
  return String(str == null ? '' : str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function corsHeaders() {
  return {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
  };
}

export function jsonResponse(obj, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=UTF-8',
      'X-Content-Type-Options': 'nosniff',
      ...corsHeaders(),
      ...extraHeaders,
    },
  });
}

export function renderHtml401Result(contract, titlePrefix = 'CA Chain Check') {
  const hostEsc = escapeHtml(contract.host);
  let bodyRows = '';
  if (Array.isArray(contract.chain) && contract.chain.length > 0) {
    bodyRows += '<h2>Certificate Chain</h2><ul>';
    for (const item of contract.chain) {
      bodyRows += `<li><strong>[${escapeHtml(item.role || 'cert')}]</strong> ${escapeHtml(item.subject || '')}<br>` +
        `Issuer: ${escapeHtml(item.issuer || '')}<br>` +
        `SHA-1: ${escapeHtml(item.sha1 || '')} | SHA-256: ${escapeHtml(item.sha256 || '')}<br>` +
        `Valid: ${escapeHtml(item.notBefore || '')} - ${escapeHtml(item.notAfter || '')}</li>`;
    }
    bodyRows += '</ul>';
  } else if (Array.isArray(contract.roots) && contract.roots.length > 0) {
    bodyRows += '<h2>Root Certificates</h2><ul>';
    for (const root of contract.roots) {
      bodyRows += `<li>${escapeHtml(root.subject || '')}<br>` +
        `SHA-1: ${escapeHtml(root.sha1 || '')} | SHA-256: ${escapeHtml(root.sha256 || '')}</li>`;
    }
    bodyRows += '</ul>';
  } else {
    bodyRows += '<p>No certificate chain or root certificate data found for this host.</p>';
  }

  if (Array.isArray(contract.warnings) && contract.warnings.length > 0) {
    bodyRows += '<p><strong>Warnings:</strong> ' + contract.warnings.map(escapeHtml).join('; ') + '</p>';
  }

  const html = `<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN" "http://www.w3.org/TR/html4/loose.dtd">
<html>
<head>
  <title>${escapeHtml(titlePrefix)} - ${hostEsc}</title>
  <meta http-equiv="Content-Type" content="text/html; charset=utf-8">
</head>
<body>
  <h1>Certificate Chain Result: ${hostEsc}</h1>
  <p>Method: ${escapeHtml(contract.method)} | Source: ${escapeHtml(contract.source)} | Confidence: ${escapeHtml(contract.confidence)} | Observed: ${escapeHtml(contract.observedAt)}</p>
  ${bodyRows}
  <p><a href="https://ca-update.stevezmt.top/">Back to CACert-Sync</a></p>
</body>
</html>`;

  return new Response(html, {
    status: 200,
    headers: {
      'Content-Type': 'text/html; charset=UTF-8',
      'X-Content-Type-Options': 'nosniff',
      ...corsHeaders(),
    },
  });
}

export async function fetchBoundedText(url, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  const timeoutMs = options.timeoutMs || DEFAULT_TIMEOUT_MS;
  const maxBytes = options.maxBytes || DEFAULT_MAX_BYTES;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const headers = {
    'User-Agent': options.userAgent || 'CACert-Sync-ChainProbe/2.0',
    'Accept': 'application/json',
  };
  if (options.body) {
    headers['Content-Type'] = options.contentType || 'application/json';
  }
  if (options.apiKey) {
    const headerName = options.apiKeyHeader || 'Authorization';
    headers[headerName] = headerName.toLowerCase() === 'authorization'
      ? `Bearer ${options.apiKey}`
      : options.apiKey;
  }
  try {
    const resp = await fetch(url, {
      method,
      body: options.body || undefined,
      redirect: 'manual',
      signal: controller.signal,
      headers,
    });
    if (!resp.ok) throw new Error(`upstream_http_${resp.status}`);
    const len = resp.headers.get('content-length');
    if (len && parseInt(len, 10) > maxBytes) throw new Error('upstream_response_too_large');
    const buf = await resp.arrayBuffer();
    if (buf.byteLength > maxBytes) throw new Error('upstream_response_too_large');
    return new TextDecoder().decode(buf);
  } finally {
    clearTimeout(timer);
  }
}

export function computeTimeOk(chain) {
  if (!Array.isArray(chain) || chain.length === 0) return false;
  const nowMs = Date.now();
  return chain.every((c) => {
    const nb = c.notBefore ? Date.parse(c.notBefore) : NaN;
    const na = c.notAfter ? Date.parse(c.notAfter) : NaN;
    if (Number.isNaN(nb) || Number.isNaN(na)) return false;
    return nb <= nowMs && na >= nowMs;
  });
}

function formatDnObject(dnObj) {
  if (!dnObj) return '';
  if (typeof dnObj === 'string') return dnObj;
  const keyMap = [
    ['CN', dnObj.CN || dnObj.commonName],
    ['OU', dnObj.OU || dnObj.organizationalUnitName],
    ['O', dnObj.O || dnObj.organizationName],
    ['L', dnObj.L || dnObj.localityName],
    ['ST', dnObj.ST || dnObj.stateOrProvinceName],
    ['C', dnObj.C || dnObj.countryName],
  ];
  const parts = [];
  for (const [k, v] of keyMap) {
    if (v) parts.push(`${k}=${v}`);
  }
  return parts.join(', ');
}

function cleanFingerprint(fp) {
  return String(fp || '').replace(/[^0-9a-fA-F]/g, '').toLowerCase();
}

export function normalizeA2zChain(host, json, observedAt, sourceLabel = 'a2z.tools') {
  const result = json && json.result;
  if (!result || !result.ok) return null;

  const rawChain = Array.isArray(result.chain) ? result.chain.slice() : [];
  if (rawChain.length === 0 && result.leaf) rawChain.push(result.leaf);
  if (rawChain.length === 0) return null;

  const chain = rawChain.map((item, idx) => {
    const subj = item.subject || '';
    const iss = item.issuer || '';
    const selfSigned = Boolean(subj && subj === iss);
    return {
      role: idx === 0 ? 'leaf' : selfSigned ? 'root' : 'intermediate',
      subject: subj,
      issuer: iss,
      sha1: cleanFingerprint(item.thumbprint),
      sha256: '',
      spkiSha256: '',
      notBefore: item.notBefore || '',
      notAfter: item.notAfter || '',
      selfSigned,
    };
  });

  const roots = chain.filter((c) => c.selfSigned);
  return {
    host,
    method: 'public-api',
    source: sourceLabel,
    observedAt,
    confidence: 'cached',
    chain,
    roots,
    verification: { chainComplete: roots.length > 0, timeOk: computeTimeOk(chain), errors: [] },
    warnings: [],
  };
}

export function normalizeDomaineeChain(host, json, observedAt, sourceLabel = 'api.domainee.dev') {
  const data = json && json.data;
  if (!json || !json.ok || !data) return null;
  const rawChain = Array.isArray(data.chain) ? data.chain : [];
  if (rawChain.length === 0) return null;

  const chain = rawChain.map((item, idx) => {
    const subj = formatDnObject(item.subject);
    const iss = formatDnObject(item.issuer);
    const selfSigned = Boolean(subj && subj === iss);
    return {
      role: idx === 0 ? 'leaf' : selfSigned ? 'root' : 'intermediate',
      subject: subj,
      issuer: iss,
      sha1: cleanFingerprint(item.fingerprint),
      sha256: cleanFingerprint(item.fingerprint256),
      spkiSha256: '',
      notBefore: item.validFrom || '',
      notAfter: item.validTo || '',
      selfSigned,
    };
  });

  const roots = chain.filter((c) => c.selfSigned);
  return {
    host,
    method: 'public-api',
    source: sourceLabel,
    observedAt,
    confidence: 'live',
    chain,
    roots,
    verification: { chainComplete: roots.length > 0, timeOk: computeTimeOk(chain), errors: [] },
    warnings: [],
  };
}

export function normalizeTrusticoChain(host, json, observedAt, sourceLabel = 'tools.trustico.com') {
  const data = json && json.data;
  if (!json || !json.success || !data) return null;
  const rawChain = Array.isArray(data.chain) ? data.chain : [];
  if (rawChain.length === 0) return null;

  const chain = rawChain.map((item, idx) => {
    const info = item.info || item;
    const subj = formatDnObject(info.subject);
    const iss = formatDnObject(info.issuer);
    const trustAnchor = Boolean(item.isTrustAnchor || item.type === 'root');
    const selfSigned = Boolean(subj && subj === iss);
    const fingerprints = info.fingerprints || {};
    return {
      role: idx === 0 ? 'leaf' : (trustAnchor || selfSigned) ? 'root' : 'intermediate',
      subject: subj,
      issuer: iss,
      sha1: cleanFingerprint(fingerprints.sha1 || info.thumbprint || info.sha1),
      sha256: cleanFingerprint(fingerprints.sha256 || info.fingerprint256 || info.sha256),
      spkiSha256: '',
      notBefore: info.notBefore || '',
      notAfter: info.notAfter || '',
      selfSigned,
    };
  });

  const roots = chain.filter((c) => c.selfSigned);
  return {
    host,
    method: 'public-api',
    source: sourceLabel,
    observedAt,
    confidence: 'live',
    chain,
    roots,
    verification: { chainComplete: roots.length > 0, timeOk: computeTimeOk(chain), errors: [] },
    warnings: [],
  };
}

export function normalizeSsltestChain(host, json, observedAt, sourceLabel = 'api.ssltest.com') {
  if (!json || typeof json !== 'object') return null;
  const rawChain = Array.isArray(json.chain)
    ? json.chain
    : Array.isArray(json.certificates)
      ? json.certificates
      : (json.data && Array.isArray(json.data.chain))
        ? json.data.chain
        : [];
  if (rawChain.length === 0) return null;

  const chain = rawChain.map((item, idx) => {
    const subj = formatDnObject(item.subject || item.commonName);
    const iss = formatDnObject(item.issuer);
    const selfSigned = Boolean(subj && subj === iss);
    return {
      role: idx === 0 ? 'leaf' : selfSigned ? 'root' : 'intermediate',
      subject: subj,
      issuer: iss,
      sha1: cleanFingerprint(item.sha1 || item.thumbprint),
      sha256: cleanFingerprint(item.sha256 || item.fingerprint256),
      spkiSha256: '',
      notBefore: item.notBefore || item.validFrom || '',
      notAfter: item.notAfter || item.validTo || '',
      selfSigned,
    };
  });

  const roots = chain.filter((c) => c.selfSigned);
  return {
    host,
    method: 'public-api',
    source: sourceLabel,
    observedAt,
    confidence: 'live',
    chain,
    roots,
    verification: { chainComplete: roots.length > 0, timeOk: computeTimeOk(chain), errors: [] },
    warnings: [],
  };
}

export async function queryPublicApiPool(
  host,
  observedAt,
  fetchTextFn = fetchBoundedText,
  env = {},
  options = {},
) {
  const prefix = options.sourcePrefix ? `${options.sourcePrefix}:` : '';
  const baseFetchOpts = options.fetchOptions || {};
  const providers = [
    {
      name: 'a2z.tools',
      url: `https://a2z.tools/public-api/v1/ssl/certificate?host=${encodeURIComponent(host)}`,
      fetchOpts: { ...baseFetchOpts, apiKey: env && env.A2Z_API_KEY, apiKeyHeader: 'X-API-Key' },
      normalize: (json) => normalizeA2zChain(host, json, observedAt, `${prefix}a2z.tools`),
    },
    {
      name: 'api.domainee.dev',
      url: `https://api.domainee.dev/v1/tools/ssl-check?host=${encodeURIComponent(host)}`,
      fetchOpts: { ...baseFetchOpts, apiKey: env && env.DOMAINEE_API_KEY },
      normalize: (json) => normalizeDomaineeChain(host, json, observedAt, `${prefix}api.domainee.dev`),
    },
    {
      name: 'tools.trustico.com',
      url: 'https://tools.trustico.com/api/chain/analyze-url',
      fetchOpts: {
        ...baseFetchOpts,
        method: 'POST',
        body: JSON.stringify({ url: `https://${host}` }),
        apiKey: env && env.TRUSTICO_API_KEY,
      },
      normalize: (json) => normalizeTrusticoChain(host, json, observedAt, `${prefix}tools.trustico.com`),
    },
    {
      name: 'api.ssltest.com',
      url: `https://api.ssltest.com/v1/check?host=${encodeURIComponent(host)}`,
      fetchOpts: { ...baseFetchOpts, apiKey: env && env.SSLTEST_API_KEY },
      normalize: (json) => normalizeSsltestChain(host, json, observedAt, `${prefix}api.ssltest.com`),
    },
  ];

  let partial = null;
  const errors = [];

  for (const p of providers) {
    try {
      const raw = await fetchTextFn(p.url, p.fetchOpts);
      const contract = p.normalize(JSON.parse(raw));
      if (!contract) {
        errors.push(`${p.name}:empty_or_invalid`);
        continue;
      }
      if (contract.roots.length > 0) {
        return contract;
      }
      if (!partial) partial = contract;
      errors.push(`${p.name}:no_root`);
    } catch (err) {
      errors.push(`${p.name}:${err && err.message ? err.message : String(err)}`);
    }
  }

  if (partial) {
    partial.warnings.push(...errors);
    return partial;
  }
  throw new Error(errors.join('; ') || 'all_public_apis_failed');
}

export function normalizeCrtSh(host, entries, observedAt, sourceLabel = 'crt.sh') {
  if (!Array.isArray(entries) || entries.length === 0) {
    return {
      host,
      method: 'ct-history',
      source: sourceLabel,
      observedAt,
      confidence: 'historical',
      chain: [],
      roots: [],
      verification: { chainComplete: false, timeOk: false, errors: [] },
      warnings: ['no_ct_entries'],
    };
  }

  const nowMs = Date.now();
  const active = entries.filter((e) => e && e.not_after && Date.parse(e.not_after) > nowMs);
  const pool = active.length > 0 ? active : entries;
  pool.sort((a, b) => (Date.parse(b.not_before || 0) || 0) - (Date.parse(a.not_before || 0) || 0));
  const latest = pool[0];

  return {
    host,
    method: 'ct-history',
    source: sourceLabel,
    observedAt,
    confidence: 'historical',
    chain: [
      {
        role: 'leaf',
        subject: latest.common_name || host,
        issuer: latest.issuer_name || '',
        sha1: '',
        sha256: '',
        spkiSha256: '',
        notBefore: latest.not_before || '',
        notAfter: latest.not_after || '',
        selfSigned: false,
      },
    ],
    roots: [],
    verification: { chainComplete: false, timeOk: active.length > 0, errors: [] },
    warnings: ['ct_history_only_leaf_issuer_no_verified_root'],
  };
}

export function normalizeCertSpotter(host, entries, observedAt, sourceLabel = 'certspotter.com') {
  if (!Array.isArray(entries) || entries.length === 0) {
    return null;
  }
  const nowMs = Date.now();
  const active = entries.filter((e) => e && e.revoked !== true && e.not_after && Date.parse(e.not_after) > nowMs);
  const pool = active.length > 0 ? active : entries.filter((e) => e && e.revoked !== true);
  if (pool.length === 0) return null;
  pool.sort((a, b) => (Date.parse(b.not_before || 0) || 0) - (Date.parse(a.not_before || 0) || 0));
  const latest = pool[0];
  const dnsList = Array.isArray(latest.dns_names) && latest.dns_names.length ? latest.dns_names : [];
  const subj = dnsList.length ? `CN=${dnsList[0]}` : `CN=${host}`;
  const issuerName = latest.issuer && latest.issuer.name ? latest.issuer.name : '';

  return {
    host,
    method: 'ct-history',
    source: sourceLabel,
    observedAt,
    confidence: 'historical',
    chain: [
      {
        role: 'leaf',
        subject: subj,
        issuer: issuerName,
        sha1: '',
        sha256: (latest.cert_sha256 || '').toLowerCase(),
        spkiSha256: '',
        notBefore: latest.not_before || '',
        notAfter: latest.not_after || '',
        selfSigned: false,
      },
    ],
    roots: [],
    verification: { chainComplete: false, timeOk: active.length > 0, errors: [] },
    warnings: ['ct_history_only_leaf_issuer_no_verified_root'],
  };
}

export async function queryCtFallback(
  host,
  observedAt,
  fetchTextFn = fetchBoundedText,
  options = {},
) {
  const csSource = options.certspotterSource || 'certspotter.com';
  const crtSource = options.crtshSource || 'crt.sh';
  const env = options.env || {};
  try {
    const csUrl = `https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(host)}&include_subdomains=false&expand=dns_names&expand=issuer`;
    const csOpts = { ...(options.fetchOptions || {}), apiKey: env.CERTSPOTTER_API_KEY };
    const csRaw = await fetchTextFn(csUrl, csOpts);
    const csContract = normalizeCertSpotter(host, JSON.parse(csRaw), observedAt, csSource);
    if (csContract) return csContract;
  } catch (_) {
    // Fall back to crt.sh when Cert Spotter fails or returns empty
  }
  const crtUrl = `https://crt.sh/?q=${encodeURIComponent(host)}&output=json`;
  const crtRaw = await fetchTextFn(crtUrl, options.fetchOptions);
  return normalizeCrtSh(host, JSON.parse(crtRaw), observedAt, crtSource);
}

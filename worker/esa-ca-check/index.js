/**
 * Aliyun ESA Edge Routine for CACert-Sync (/chain).
 * Shares multi-upstream pool, API-key support, normalization, HTML 4.01 rendering,
 * and rate-limiting with worker/ca-check.
 */

import {
  checkRateLimit,
  corsHeaders,
  fetchBoundedText,
  getClientIp,
  jsonResponse,
  queryCtFallback,
  queryPublicApiPool,
  renderHtml401Result,
  validateHost,
} from '../shared/chain_core.js';

export { validateHost };

export async function handleChainRequest(request, fetchTextFn = fetchBoundedText, env = {}) {
  const url = new URL(request.url);
  const host = validateHost(url.searchParams.get('host'));
  if (!host) return jsonResponse({ error: 'invalid_or_missing_host' }, 400);

  const mode = (url.searchParams.get('mode') || 'auto').toLowerCase();
  const format = (url.searchParams.get('format') || 'json').toLowerCase();
  const observedAt = new Date().toISOString();
  const warnings = [];

  if (mode === 'direct') {
    return jsonResponse({ error: 'direct_tls_unsupported_on_esa' }, 400);
  }

  let result = null;
  let partialResult = null;
  if (mode === 'api' || mode === 'auto') {
    try {
      const apiContract = await queryPublicApiPool(host, observedAt, fetchTextFn, env, {
        sourcePrefix: 'aliyun-esa',
        fetchOptions: { timeoutMs: 6000, userAgent: 'CACert-Sync-ESA-Probe/2.0' },
      });
      if (mode === 'api' || apiContract.roots.length > 0) {
        result = apiContract;
      } else {
        partialResult = apiContract;
        warnings.push('public_api_no_root_falling_back');
      }
    } catch (err) {
      warnings.push(`public_api_failed:${err && err.message ? err.message : String(err)}`);
      if (mode === 'api') return jsonResponse({ error: 'public_api_failed', warnings }, 502);
    }
  }

  if (!result && (mode === 'ct' || mode === 'auto')) {
    try {
      const ctContract = await queryCtFallback(host, observedAt, fetchTextFn, {
        certspotterSource: 'aliyun-esa:certspotter.com',
        crtshSource: 'aliyun-esa:crt.sh',
        fetchOptions: { timeoutMs: 6000, userAgent: 'CACert-Sync-ESA-Probe/2.0' },
        env,
      });
      if (mode === 'auto' && partialResult) {
        result = partialResult;
        result.warnings.push(...warnings);
      } else {
        result = ctContract;
        if (warnings.length) result.warnings.push(...warnings);
      }
    } catch (err) {
      warnings.push(`ct_history_failed:${err && err.message ? err.message : String(err)}`);
      if (partialResult) {
        result = partialResult;
        result.warnings.push(...warnings);
      } else {
        return jsonResponse({ error: 'all_chain_sources_failed', warnings }, 502);
      }
    }
  }

  if (!result) return jsonResponse({ error: 'unsupported_mode' }, 400);
  return format === 'html'
    ? renderHtml401Result(result, 'CA Chain Check (ESA)')
    : jsonResponse(result, 200);
}

export default {
  async fetch(request, context, env = {}) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }
    if (request.method !== 'GET') {
      return jsonResponse({ error: 'method_not_allowed' }, 405);
    }
    const url = new URL(request.url);
    if (url.pathname === '/health') {
      return jsonResponse({ ok: true, service: 'cacert-chain-probe-esa' }, 200);
    }
    if (url.pathname !== '/chain') {
      return jsonResponse({ error: 'not_found' }, 404);
    }
    const rate = checkRateLimit(`esa:${getClientIp(request)}`, 20, 60000);
    if (!rate.allowed) {
      return jsonResponse(
        { error: 'rate_limit_exceeded', retryAfterSec: rate.retryAfterSec },
        429,
        { 'Retry-After': String(rate.retryAfterSec) },
      );
    }
    return handleChainRequest(request, fetchBoundedText, env);
  },
};

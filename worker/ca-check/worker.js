import { probeDirectTls } from './tls_probe.js';
import {
  checkRateLimit,
  computeTimeOk,
  corsHeaders,
  fetchBoundedText,
  getClientIp,
  jsonResponse,
  normalizeA2zChain,
  queryCtFallback,
  queryPublicApiPool,
  renderHtml401Result,
  validateHost,
} from '../shared/chain_core.js';

export { normalizeA2zChain, validateHost };

const CACHE_TTL_SECONDS = 300;

export async function handleChainRequest(
  request,
  probeTlsFn = probeDirectTls,
  fetchTextFn = fetchBoundedText,
  env = {},
) {
  const url = new URL(request.url);
  const host = validateHost(url.searchParams.get('host'));
  if (!host) {
    return jsonResponse({ error: 'invalid_or_missing_host' }, 400);
  }

  const mode = (url.searchParams.get('mode') || 'auto').toLowerCase();
  const format = (url.searchParams.get('format') || 'json').toLowerCase();
  const observedAt = new Date().toISOString();
  const warnings = [];
  let result = null;
  let partialResult = null;

  if (mode === 'direct' || mode === 'auto') {
    const directRes = await probeTlsFn(host, 6000);
    if (directRes && directRes.ok && Array.isArray(directRes.chain) && directRes.chain.length > 0) {
      const roots = directRes.chain.filter((c) => c.selfSigned);
      const directContract = {
        host,
        method: 'direct-tls',
        source: 'cloudflare-worker',
        observedAt,
        confidence: 'live',
        chain: directRes.chain,
        roots,
        verification: {
          chainComplete: roots.length > 0,
          timeOk: computeTimeOk(directRes.chain),
          errors: [],
        },
        warnings: [],
      };
      if (mode === 'direct' || roots.length > 0) {
        result = directContract;
      } else {
        partialResult = directContract;
        warnings.push('direct_tls_no_root_falling_back');
      }
    } else if (directRes && directRes.error) {
      warnings.push(`direct_tls_fallback:${directRes.error}`);
    }
    if (mode === 'direct' && !result) {
      return jsonResponse({ error: 'direct_tls_failed', warnings }, 502);
    }
  }

  if (!result && (mode === 'api' || mode === 'auto')) {
    try {
      const apiContract = await queryPublicApiPool(host, observedAt, fetchTextFn, env);
      if (mode === 'api' || apiContract.roots.length > 0) {
        result = apiContract;
        if (warnings.length) result.warnings.push(...warnings);
      } else {
        if (!partialResult) partialResult = apiContract;
        warnings.push('public_api_no_root_falling_back');
      }
    } catch (err) {
      warnings.push(`public_api_failed:${err && err.message ? err.message : String(err)}`);
      if (mode === 'api') {
        return jsonResponse({ error: 'public_api_failed', warnings }, 502);
      }
    }
  }

  if (!result && (mode === 'ct' || mode === 'auto')) {
    try {
      const ctContract = await queryCtFallback(host, observedAt, fetchTextFn, {
        certspotterSource: 'certspotter.com',
        crtshSource: 'crt.sh',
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

  if (!result) {
    return jsonResponse({ error: 'unsupported_mode' }, 400);
  }

  if (format === 'html') {
    return renderHtml401Result(result, 'CA Chain Check');
  }
  return jsonResponse(result, 200);
}

export default {
  async fetch(request, env, ctx) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }
    if (request.method !== 'GET') {
      return jsonResponse({ error: 'method_not_allowed' }, 405);
    }

    const url = new URL(request.url);
    if (url.pathname === '/health') {
      return jsonResponse({ ok: true, service: 'cacert-chain-probe-cf' }, 200);
    }
    if (url.pathname !== '/chain') {
      return jsonResponse({ error: 'not_found' }, 404);
    }

    const rate = checkRateLimit(`cf:${getClientIp(request)}`, 20, 60000);
    if (!rate.allowed) {
      return jsonResponse(
        { error: 'rate_limit_exceeded', retryAfterSec: rate.retryAfterSec },
        429,
        { 'Retry-After': String(rate.retryAfterSec) },
      );
    }

    const cache = typeof caches !== 'undefined' ? caches.default : null;
    const cacheKey = new Request(url.toString(), { method: 'GET' });
    if (cache) {
      const cached = await cache.match(cacheKey);
      if (cached) return cached;
    }

    const resp = await handleChainRequest(request, probeDirectTls, fetchBoundedText, env);
    if (cache && resp.status === 200 && ctx && typeof ctx.waitUntil === 'function') {
      const toCache = new Response(resp.clone().body, resp);
      toCache.headers.set('Cache-Control', `public, max-age=${CACHE_TTL_SECONDS}`);
      ctx.waitUntil(cache.put(cacheKey, toCache));
    }
    return resp;
  },
};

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
const DEFAULT_GITHUB_REPO = 'SteveZMTstudios/CACert-Sync';
const DEFAULT_WORKFLOW_FILE = 'sync-certificates.yml';
const DEFAULT_MAX_AGE_DAYS = 30;

export async function evaluateSyncTrigger(env = {}, now = new Date(), fetchFn = fetch) {
  const token = String(env.GITHUB_DISPATCH_TOKEN || '').trim();
  if (!token) {
    return { dispatched: false, reason: 'missing_token' };
  }

  const repo = String(env.GITHUB_REPO || DEFAULT_GITHUB_REPO).trim();
  const branch = String(env.GITHUB_REF || 'main').trim();
  const workflow = String(env.GITHUB_WORKFLOW || DEFAULT_WORKFLOW_FILE).trim();
  const maxAgeDays = Number(env.SYNC_MAX_AGE_DAYS) > 0 ? Number(env.SYNC_MAX_AGE_DAYS) : DEFAULT_MAX_AGE_DAYS;
  const today = now.toISOString().slice(0, 10);
  const rawBase = `https://raw.githubusercontent.com/${repo}/${branch}`;

  let reason = '';
  try {
    const nextResp = await fetchFn(env.NEXT_UPDATE_URL || `${rawBase}/next-update.txt`);
    if (nextResp.ok) {
      const nextDate = (await nextResp.text()).trim();
      if (/^\d{4}-\d{2}-\d{2}$/.test(nextDate) && today >= nextDate) {
        reason = `next_update_due:${nextDate}`;
      }
    }
  } catch (_) {}

  if (!reason) {
    try {
      const evResp = await fetchFn(env.EVIDENCE_URL || `${rawBase}/certs/provenance/evidence.json`);
      if (evResp.ok) {
        const ev = await evResp.json();
        const generatedAt = Date.parse(String(ev && ev.generated_at ? ev.generated_at : ''));
        if (Number.isFinite(generatedAt)) {
          const ageDays = (now.getTime() - generatedAt) / 86400000;
          if (ageDays >= maxAgeDays) {
            reason = `max_age_exceeded:${Math.floor(ageDays)}d`;
          }
        }
      }
    } catch (_) {}
  }

  if (!reason) {
    return { dispatched: false, reason: 'up_to_date' };
  }

  const dispatchUrl = `https://api.github.com/repos/${repo}/actions/workflows/${workflow}/dispatches`;
  const resp = await fetchFn(dispatchUrl, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: 'application/vnd.github+json',
      'User-Agent': 'cacert-sync-cf-trigger/1.0',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ ref: branch }),
  });

  if (!resp.ok) {
    return { dispatched: false, reason: `dispatch_failed:${resp.status}` };
  }
  return { dispatched: true, reason };
}

export async function handleTransparencyRequest(env = {}, fetchFn = fetch) {
  const repo = String(env.GITHUB_REPO || DEFAULT_GITHUB_REPO).trim();
  const branch = String(env.GITHUB_REF || 'main').trim();
  const headers = {
    Accept: 'application/vnd.github+json',
    'User-Agent': 'cacert-sync-cf-probe/1.0',
  };
  if (env.GITHUB_DISPATCH_TOKEN) {
    headers.Authorization = `Bearer ${String(env.GITHUB_DISPATCH_TOKEN).trim()}`;
  }

  let latestCommit = '';
  let latestReleaseTag = '';
  let latestReleaseCommit = '';
  let hasAttestation = false;
  const warnings = [];

  try {
    const commitResp = await fetchFn(`https://api.github.com/repos/${repo}/commits/${branch}`, { headers });
    if (commitResp.ok) {
      const data = await commitResp.json();
      latestCommit = String(data && data.sha ? data.sha : '');
    } else {
      warnings.push(`commit_http_${commitResp.status}`);
    }
  } catch (err) {
    warnings.push(`commit_error:${err && err.message ? err.message : String(err)}`);
  }

  try {
    const relResp = await fetchFn(`https://api.github.com/repos/${repo}/releases/latest`, { headers });
    if (relResp.ok) {
      const rel = await relResp.json();
      latestReleaseTag = String(rel && rel.tag_name ? rel.tag_name : '');
      latestReleaseCommit = String(rel && rel.target_commitish ? rel.target_commitish : '');
      const body = String(rel && rel.body ? rel.body : '');
      if (body.indexOf('attestation') !== -1 || body.indexOf('GitHub Actions Attestations') !== -1) {
        hasAttestation = true;
      }
    } else if (relResp.status !== 404) {
      warnings.push(`release_http_${relResp.status}`);
    }
  } catch (err) {
    warnings.push(`release_error:${err && err.message ? err.message : String(err)}`);
  }

  const relCommitLower = latestReleaseCommit.toLowerCase();
  const tagCommitBound = Boolean(
    /^[0-9a-f]{40}$/.test(relCommitLower) && latestReleaseTag.toLowerCase() === `commit-${relCommitLower}`,
  );

  return jsonResponse(
    {
      ok: Boolean(latestCommit),
      repo,
      branch,
      latestCommit,
      latestReleaseTag,
      latestReleaseCommit,
      tagCommitBound,
      hasAttestation,
      observedAt: new Date().toISOString(),
      warnings,
    },
    latestCommit ? 200 : 502,
  );
}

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
    if (url.pathname === '/transparency') {
      const cache = typeof caches !== 'undefined' ? caches.default : null;
      const cacheKey = new Request(url.toString(), { method: 'GET' });
      if (cache) {
        const cached = await cache.match(cacheKey);
        if (cached) return cached;
      }
      const resp = await handleTransparencyRequest(env);
      if (cache && resp.status === 200 && ctx && typeof ctx.waitUntil === 'function') {
        const toCache = new Response(resp.clone().body, resp);
        toCache.headers.set('Cache-Control', `public, max-age=${CACHE_TTL_SECONDS}`);
        ctx.waitUntil(cache.put(cacheKey, toCache));
      }
      return resp;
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

  async scheduled(_event, env, ctx) {
    const task = evaluateSyncTrigger(env);
    if (ctx && typeof ctx.waitUntil === 'function') {
      ctx.waitUntil(task);
      return;
    }
    await task;
  },
};

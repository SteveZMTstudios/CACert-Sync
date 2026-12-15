import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import cfWorker, { evaluateSyncTrigger, handleChainRequest as cfHandle, handleTransparencyRequest, normalizeA2zChain, validateHost as cfValidate } from './ca-check/worker.js';
import esaWorker, { handleChainRequest as esaHandle, validateHost as esaValidate } from './esa-ca-check/index.js';
import { buildClientHello, extractCertificatesFromTlsStream, parseX509Der } from './ca-check/tls_probe.js';
import { checkRateLimit, normalizeCertSpotter, normalizeDomaineeChain, normalizeTrusticoChain, queryPublicApiPool, resetRateLimitBuckets } from './shared/chain_core.js';

test('validateHost rejects SSRF targets and accepts valid domains', () => {
  for (const bad of ['', '127.0.0.1', '10.0.0.1', 'localhost', 'foo.local', 'intranet.internal', 'example.com:8443', 'https://example.com', 'singlelabel']) {
    assert.equal(cfValidate(bad), null, `CF should reject ${bad}`);
    assert.equal(esaValidate(bad), null, `ESA should reject ${bad}`);
  }
  assert.equal(cfValidate('Example.COM.'), 'example.com');
  assert.equal(esaValidate('sub.example.org'), 'sub.example.org');
});

test('Workers reject /fetch and /proxy with 404', async () => {
  for (const path of ['/fetch?url=https://example.com', '/proxy?service=crtsh&q=example.com']) {
    const req = new Request(`https://worker.test${path}`);
    const resCf = await cfWorker.fetch(req);
    const resEsa = await esaWorker.fetch(req);
    assert.equal(resCf.status, 404);
    assert.equal(resEsa.status, 404);
  }
});

test('CF Worker returns direct-tls chain contract when probe succeeds', async () => {
  const fakeProbe = async (host) => ({
    ok: true,
    chain: [
      {
        role: 'leaf',
        subject: `CN=${host}`,
        issuer: 'CN=Intermediate CA',
        sha1: 'a'.repeat(40),
        sha256: 'b'.repeat(64),
        spkiSha256: 'c'.repeat(64),
        notBefore: '2026-01-01T00:00:00Z',
        notAfter: '2027-01-01T00:00:00Z',
        selfSigned: false,
      },
      {
        role: 'root',
        subject: 'CN=Test Root CA',
        issuer: 'CN=Test Root CA',
        sha1: 'd'.repeat(40),
        sha256: 'e'.repeat(64),
        spkiSha256: 'f'.repeat(64),
        notBefore: '2020-01-01T00:00:00Z',
        notAfter: '2035-01-01T00:00:00Z',
        selfSigned: true,
      },
    ],
  });

  const reqJson = new Request('https://worker.test/chain?host=example.com&mode=direct&format=json');
  const resJson = await cfHandle(reqJson, fakeProbe);
  assert.equal(resJson.status, 200);
  const body = await resJson.json();
  assert.equal(body.method, 'direct-tls');
  assert.equal(body.chain.length, 2);
  assert.equal(body.roots.length, 1);

  const reqHtml = new Request('https://worker.test/chain?host=example.com&mode=direct&format=html');
  const resHtml = await cfHandle(reqHtml, fakeProbe);
  assert.equal(resHtml.status, 200);
  const html = await resHtml.text();
  assert.match(html, /HTML 4\.01 Transitional/);
  assert.match(html, /CN=Test Root CA/);
});

test('ESA Worker rejects mode=direct explicitly', async () => {
  const req = new Request('https://esa.test/chain?host=example.com&mode=direct');
  const res = await esaHandle(req);
  assert.equal(res.status, 400);
  const body = await res.json();
  assert.equal(body.error, 'direct_tls_unsupported_on_esa');
});

test('buildClientHello produces valid TLS 1.2 ClientHello record and parser handles TLS alert', () => {
  const hello = buildClientHello('example.com');
  assert.equal(hello[0], 0x16); // Handshake
  assert.equal(hello[5], 0x01); // ClientHello

  // Simulate TLS Alert (0x15, TLS 1.2, len=2, fatal=2, protocol_version=70)
  const alertRecord = new Uint8Array([0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46]);
  const parsed = extractCertificatesFromTlsStream(alertRecord);
  assert.equal(parsed.done, true);
  assert.equal(parsed.error, 'tls_alert_2_70');
});

test('mode=auto falls back to public-api when direct-tls returns leaf+intermediate without root', async () => {
  const noRootProbe = async (host) => ({
    ok: true,
    chain: [
      {
        role: 'leaf',
        subject: `CN=${host}`,
        issuer: 'CN=Intermediate CA',
        sha1: 'a'.repeat(40),
        sha256: 'b'.repeat(64),
        spkiSha256: 'c'.repeat(64),
        notBefore: '2026-01-01T00:00:00Z',
        notAfter: '2028-01-01T00:00:00Z',
        selfSigned: false,
      },
      {
        role: 'intermediate',
        subject: 'CN=Intermediate CA',
        issuer: 'CN=Trusted Root CA',
        sha1: 'd'.repeat(40),
        sha256: 'e'.repeat(64),
        spkiSha256: 'f'.repeat(64),
        notBefore: '2020-01-01T00:00:00Z',
        notAfter: '2035-01-01T00:00:00Z',
        selfSigned: false,
      },
    ],
  });

  const fakeFetchText = async () => JSON.stringify({
    result: {
      ok: true,
      chain: [
        { subject: 'CN=example.com', issuer: 'CN=Intermediate CA', thumbprint: '1'.repeat(40), notBefore: '2026-01-01T00:00:00Z', notAfter: '2028-01-01T00:00:00Z' },
        { subject: 'CN=Trusted Root CA', issuer: 'CN=Trusted Root CA', thumbprint: '2'.repeat(40), notBefore: '2020-01-01T00:00:00Z', notAfter: '2035-01-01T00:00:00Z' },
      ],
    },
  });

  const req = new Request('https://worker.test/chain?host=example.com&mode=auto&format=json');
  const res = await cfHandle(req, noRootProbe, fakeFetchText);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.method, 'public-api');
  assert.equal(body.confidence, 'cached');
  assert.equal(body.roots.length, 1);
  assert.ok(body.warnings.includes('direct_tls_no_root_falling_back'));
});

test('normalizeA2zChain marks confidence as cached and timeOk=false for expired certs', () => {
  const contract = normalizeA2zChain('expired.example', {
    result: {
      ok: true,
      chain: [
        { subject: 'CN=expired.example', issuer: 'CN=Root', thumbprint: 'a'.repeat(40), notBefore: '2020-01-01T00:00:00Z', notAfter: '2021-01-01T00:00:00Z' },
        { subject: 'CN=Root', issuer: 'CN=Root', thumbprint: 'b'.repeat(40), notBefore: '2020-01-01T00:00:00Z', notAfter: '2035-01-01T00:00:00Z' },
      ],
    },
  }, '2026-12-06T00:00:00Z');
  assert.equal(contract.confidence, 'cached');
  assert.equal(contract.verification.timeOk, false);
});

test('parseX509Der extracts subject, issuer, and hashes from real PEM cert', async (t) => {
  const pemFiles = fs.readdirSync('certs').filter((f) => f.endsWith('.crt'));
  if (pemFiles.length === 0) {
    t.skip('no certificate fixtures present');
    return;
  }
  const pem = fs.readFileSync(`certs/${pemFiles[0]}`, 'utf-8');
  const b64 = pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  const der = new Uint8Array(Buffer.from(b64, 'base64'));
  const expectedSha256 = crypto.createHash('sha256').update(der).digest('hex');

  const parsed = await parseX509Der(der);
  assert.equal(parsed.sha256, expectedSha256);
  assert.equal(parsed.selfSigned, true);
  assert.ok(parsed.subject.length > 0);
});

test('ESA mode=auto attempts CT fallback when A2Z returns no root and preserves warning', async () => {
  const calls = [];
  const fakeFetchText = async (url) => {
    calls.push(url);
    if (url.includes('a2z.tools')) {
      return JSON.stringify({
        result: {
          ok: true,
          chain: [
            { subject: 'CN=example.com', issuer: 'CN=Intermediate', thumbprint: 'a'.repeat(40), notBefore: '2026-01-01T00:00:00Z', notAfter: '2028-01-01T00:00:00Z' },
          ],
        },
      });
    }
    return JSON.stringify([
      { common_name: 'example.com', issuer_name: 'CN=Intermediate', not_before: '2026-01-01T00:00:00Z', not_after: '2028-01-01T00:00:00Z' },
    ]);
  };

  const req = new Request('https://esa.test/chain?host=example.com&mode=auto&format=json');
  const res = await esaHandle(req, fakeFetchText);
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(calls.length, 5);
  assert.ok(calls.some((u) => u.includes('certspotter.com')));
  assert.equal(body.method, 'public-api');
  assert.equal(body.confidence, 'cached');
  assert.ok(body.warnings.includes('public_api_no_root_falling_back'));
});

test('Worker rate limiter blocks excessive requests with 429 Retry-After', async () => {
  resetRateLimitBuckets();
  for (let i = 0; i < 20; i++) {
    assert.equal(checkRateLimit('198.51.100.1', 20, 60000, 1000 + i).allowed, true);
  }
  const blocked = checkRateLimit('198.51.100.1', 20, 60000, 1050);
  assert.equal(blocked.allowed, false);
  assert.ok(blocked.retryAfterSec >= 1);

  resetRateLimitBuckets();
  for (let i = 0; i < 20; i++) {
    checkRateLimit('cf:203.0.113.5', 20, 60000);
  }
  const req = new Request('https://worker.test/chain?host=example.com', {
    headers: { 'cf-connecting-ip': '203.0.113.5' },
  });
  const res = await cfWorker.fetch(req);
  assert.equal(res.status, 429);
  assert.ok(res.headers.get('Retry-After'));
});

test('normalizeCertSpotter filters revoked entries and normalizes CT issuance', () => {
  const entries = [
    {
      cert_sha256: '1'.repeat(64),
      dns_names: ['revoked.example.com'],
      issuer: { name: 'CN=Bad CA' },
      not_before: '2026-10-01T00:00:00Z',
      not_after: '2028-01-01T00:00:00Z',
      revoked: true,
    },
    {
      cert_sha256: '2'.repeat(64),
      dns_names: ['example.com', '*.example.com'],
      issuer: { name: 'C=GB, O=Sectigo Limited, CN=Sectigo R36' },
      not_before: '2026-09-17T00:00:00Z',
      not_after: '2028-12-13T21:47:42Z',
      revoked: false,
    },
  ];
  const contract = normalizeCertSpotter('example.com', entries, '2026-12-07T00:00:00Z');
  assert.equal(contract.method, 'ct-history');
  assert.equal(contract.confidence, 'historical');
  assert.equal(contract.chain[0].sha256, '2'.repeat(64));
  assert.equal(contract.chain[0].issuer, 'C=GB, O=Sectigo Limited, CN=Sectigo R36');
  assert.equal(contract.roots.length, 0);
});

test('normalizeDomaineeChain and normalizeTrusticoChain parse chain and fingerprints', () => {
  const dom = normalizeDomaineeChain('example.com', {
    ok: true,
    data: {
      chain: [
        { subject: { CN: 'example.com' }, issuer: { CN: 'Root CA', O: 'Org' }, validFrom: '2026-01-01T00:00:00Z', validTo: '2028-01-01T00:00:00Z', fingerprint256: 'AA:BB:' + 'CC'.repeat(30) },
        { subject: { CN: 'Root CA', O: 'Org' }, issuer: { CN: 'Root CA', O: 'Org' }, validFrom: '2020-01-01T00:00:00Z', validTo: '2035-01-01T00:00:00Z', fingerprint256: 'DD'.repeat(32) },
      ],
    },
  }, '2026-12-07T00:00:00Z');
  assert.equal(dom.roots.length, 1);
  assert.equal(dom.roots[0].sha256, 'dd'.repeat(32));

  const tr = normalizeTrusticoChain('example.com', {
    success: true,
    data: {
      chain: [
        { type: 'leaf', info: { subject: { commonName: 'example.com' }, issuer: { commonName: 'Root CA' }, notBefore: '2026-01-01T00:00:00Z', notAfter: '2028-01-01T00:00:00Z' } },
        { type: 'root', isTrustAnchor: true, info: { subject: { commonName: 'Root CA' }, issuer: { commonName: 'Root CA' }, notBefore: '2020-01-01T00:00:00Z', notAfter: '2035-01-01T00:00:00Z' } },
      ],
    },
  }, '2026-12-07T00:00:00Z');
  assert.equal(tr.roots.length, 1);
  assert.equal(tr.roots[0].subject, 'CN=Root CA');

  const trCross = normalizeTrusticoChain('example.com', {
    success: true,
    data: {
      chain: [
        { type: 'leaf', info: { subject: { commonName: 'example.com' }, issuer: { commonName: 'GTS Root R1' }, fingerprints: { sha1: '11'.repeat(20), sha256: '22'.repeat(32) } } },
        { type: 'root', isTrustAnchor: true, info: { subject: { commonName: 'GTS Root R1' }, issuer: { commonName: 'GlobalSign Root CA' }, fingerprints: { sha1: '33'.repeat(20), sha256: '44'.repeat(32) } } },
      ],
    },
  }, '2026-12-07T00:00:00Z');
  assert.equal(trCross.chain[1].role, 'root');
  assert.equal(trCross.chain[1].selfSigned, false);
  assert.equal(trCross.chain[1].sha256, '44'.repeat(32));
  assert.equal(trCross.roots.length, 0);
});

test('queryPublicApiPool falls back across providers and passes configured API keys', async () => {
  const seen = [];
  const fakeFetch = async (url, opts) => {
    seen.push({ url, apiKey: opts.apiKey });
    if (url.includes('a2z.tools')) {
      throw new Error('upstream_http_429');
    }
    if (url.includes('domainee.dev')) {
      return JSON.stringify({
        ok: true,
        data: {
          chain: [
            { subject: { CN: 'example.com' }, issuer: { CN: 'Root CA' }, validFrom: '2026-01-01T00:00:00Z', validTo: '2028-01-01T00:00:00Z' },
            { subject: { CN: 'Root CA' }, issuer: { CN: 'Root CA' }, validFrom: '2020-01-01T00:00:00Z', validTo: '2035-01-01T00:00:00Z' },
          ],
        },
      });
    }
    throw new Error('unexpected');
  };

  const res = await queryPublicApiPool('example.com', '2026-12-07T00:00:00Z', fakeFetch, {
    A2Z_API_KEY: 'a2z-secret',
    DOMAINEE_API_KEY: 'dom-secret',
  });
  assert.equal(seen[0].apiKey, 'a2z-secret');
  assert.equal(seen[1].apiKey, 'dom-secret');
  assert.equal(res.source, 'api.domainee.dev');
  assert.equal(res.roots.length, 1);
});

test('evaluateSyncTrigger dispatches on next-update due or 30-day age and skips otherwise', async () => {
  const noTok = await evaluateSyncTrigger({}, new Date('2026-12-16T00:00:00Z'));
  assert.deepEqual(noTok, { dispatched: false, reason: 'missing_token' });

  const calls = [];
  const makeFetch = (nextDate, generatedAt) => async (url, init) => {
    calls.push({ url, method: init && init.method || 'GET' });
    if (url.endsWith('next-update.txt')) return new Response(nextDate + '\n', { status: 200 });
    if (url.endsWith('evidence.json')) return new Response(JSON.stringify({ generated_at: generatedAt }), { status: 200 });
    if (url.endsWith('/dispatches')) return new Response(null, { status: 204 });
    return new Response('', { status: 404 });
  };

  const env = { GITHUB_DISPATCH_TOKEN: 'ghp_test' };
  const fresh = await evaluateSyncTrigger(env, new Date('2026-12-16T00:00:00Z'), makeFetch('2027-06-04', '2026-12-10T00:00:00Z'));
  assert.deepEqual(fresh, { dispatched: false, reason: 'up_to_date' });

  const due = await evaluateSyncTrigger(env, new Date('2027-06-04T03:00:00Z'), makeFetch('2027-06-04', '2027-05-30T00:00:00Z'));
  assert.equal(due.dispatched, true);
  assert.equal(due.reason, 'next_update_due:2027-06-04');

  const aged = await evaluateSyncTrigger(env, new Date('2027-01-20T03:00:00Z'), makeFetch('2027-06-04', '2026-12-15T00:00:00Z'));
  assert.equal(aged.dispatched, true);
  assert.match(aged.reason, /^max_age_exceeded:36d$/);
  assert.equal(calls.filter((c) => c.method === 'POST').length, 2);
});

test('handleTransparencyRequest returns latest commit, release, and attestation flag', async () => {
  const fullSha = 'a'.repeat(40);
  const fakeFetch = async (url) => {
    if (url.endsWith('/commits/main')) {
      return new Response(JSON.stringify({ sha: fullSha }), { status: 200 });
    }
    if (url.endsWith('/releases/latest')) {
      return new Response(
        JSON.stringify({
          tag_name: `commit-${fullSha}`,
          target_commitish: fullSha,
          body: 'GitHub Actions Attestations included',
        }),
        { status: 200 },
      );
    }
    return new Response('', { status: 404 });
  };
  const resp = await handleTransparencyRequest({}, fakeFetch);
  assert.equal(resp.status, 200);
  const body = await resp.json();
  assert.equal(body.ok, true);
  assert.equal(body.latestCommit, fullSha);
  assert.equal(body.latestReleaseCommit, fullSha);
  assert.equal(body.tagCommitBound, true);
  assert.equal(body.hasAttestation, true);
});

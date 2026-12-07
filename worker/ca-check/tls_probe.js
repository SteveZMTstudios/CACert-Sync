/**
 * Pure-JS userland TLS 1.2 Certificate-message probe over cloudflare:sockets.
 *
 * By negotiating TLS 1.2 (omitting the TLS 1.3 supported_versions extension),
 * dual-stack servers send the Certificate handshake message in cleartext,
 * allowing us to capture the full X.509 DER chain without external proxies.
 * TLS 1.3-only origins or Cloudflare-restricted IPs fail cleanly so the
 * caller can fall back to the fixed real-time TLS API.
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function u16(n) {
  return [(n >> 8) & 0xff, n & 0xff];
}

function u24(n) {
  return [(n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff];
}

function toHex(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

async function shaHex(alg, bytes) {
  const digest = await crypto.subtle.digest(alg, bytes);
  return toHex(digest);
}

export function buildClientHello(hostname) {
  const hostBytes = textEncoder.encode(hostname);

  // SNI extension (0x0000)
  const sniEntry = [0x00, ...u16(hostBytes.length), ...hostBytes];
  const sniList = [...u16(sniEntry.length), ...sniEntry];
  const sniExt = [0x00, 0x00, ...u16(sniList.length), ...sniList];

  // supported_groups (0x000a): x25519, secp256r1, secp384r1
  const groups = [0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18];
  const groupsExt = [0x00, 0x0a, ...u16(groups.length), ...groups];

  // ec_point_formats (0x000b): uncompressed
  const pointFormats = [0x01, 0x00];
  const pointExt = [0x00, 0x0b, ...u16(pointFormats.length), ...pointFormats];

  // signature_algorithms (0x000d)
  const sigAlgs = [
    0x00, 0x0c,
    0x04, 0x03, // ecdsa_secp256r1_sha256
    0x05, 0x03, // ecdsa_secp384r1_sha384
    0x08, 0x04, // rsa_pss_rsae_sha256
    0x04, 0x01, // rsa_pkcs1_sha256
    0x05, 0x01, // rsa_pkcs1_sha384
    0x02, 0x01, // rsa_pkcs1_sha1
  ];
  const sigExt = [0x00, 0x0d, ...u16(sigAlgs.length), ...sigAlgs];

  const extensions = [...sniExt, ...groupsExt, ...pointExt, ...sigExt];
  const random = new Uint8Array(32);
  crypto.getRandomValues(random);

  const cipherSuites = [
    0xc0, 0x2b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    0xc0, 0x2f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
    0xc0, 0x2c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
    0xc0, 0x30, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
    0x00, 0x9c, // TLS_RSA_WITH_AES_128_GCM_SHA256
    0x00, 0x9d, // TLS_RSA_WITH_AES_256_GCM_SHA384
    0x00, 0x2f, // TLS_RSA_WITH_AES_128_CBC_SHA
    0x00, 0x35, // TLS_RSA_WITH_AES_256_CBC_SHA
  ];

  const body = [
    0x03, 0x03, // TLS 1.2
    ...random,
    0x00, // session_id_len = 0
    ...u16(cipherSuites.length),
    ...cipherSuites,
    0x01, 0x00, // compression = null
    ...u16(extensions.length),
    ...extensions,
  ];

  const handshake = [0x01, ...u24(body.length), ...body];
  const record = [0x16, 0x03, 0x01, ...u16(handshake.length), ...handshake];
  return new Uint8Array(record);
}

export function extractCertificatesFromTlsStream(data) {
  let offset = 0;
  const hsBytes = [];

  while (offset + 5 <= data.length) {
    const contentType = data[offset];
    const recLen = (data[offset + 3] << 8) | data[offset + 4];
    offset += 5;
    if (offset + recLen > data.length) {
      break;
    }
    const fragment = data.subarray(offset, offset + recLen);
    offset += recLen;

    if (contentType === 0x15) {
      const level = fragment[0];
      const desc = fragment[1];
      return { done: true, error: `tls_alert_${level}_${desc}`, certs: [] };
    }
    if (contentType === 0x16) {
      for (let i = 0; i < fragment.length; i++) {
        hsBytes.push(fragment[i]);
      }
    }
  }

  const hs = new Uint8Array(hsBytes);
  let pos = 0;
  while (pos + 4 <= hs.length) {
    const hsType = hs[pos];
    const hsLen = (hs[pos + 1] << 16) | (hs[pos + 2] << 8) | hs[pos + 3];
    pos += 4;
    if (pos + hsLen > hs.length) {
      return { done: false, error: null, certs: [] };
    }
    const payload = hs.subarray(pos, pos + hsLen);
    pos += hsLen;

    if (hsType === 0x0b) {
      // Certificate message: 3-byte total list length, then (3-byte cert len + DER)*
      if (payload.length < 3) {
        return { done: true, error: 'invalid_certificate_message', certs: [] };
      }
      const totalLen = (payload[0] << 16) | (payload[1] << 8) | payload[2];
      let cPos = 3;
      const end = Math.min(payload.length, 3 + totalLen);
      const certs = [];
      while (cPos + 3 <= end) {
        const certLen = (payload[cPos] << 16) | (payload[cPos + 1] << 8) | payload[cPos + 2];
        cPos += 3;
        if (cPos + certLen > end) break;
        certs.push(payload.slice(cPos, cPos + certLen));
        cPos += certLen;
      }
      return { done: true, error: certs.length ? null : 'empty_certificate_list', certs };
    }
  }

  return { done: false, error: null, certs: [] };
}

function readAsn1Tlv(bytes, offset) {
  if (offset >= bytes.length) throw new Error('ASN1 EOF');
  const tag = bytes[offset];
  let lenByte = bytes[offset + 1];
  let headerLen = 2;
  let len = 0;

  if ((lenByte & 0x80) === 0) {
    len = lenByte;
  } else {
    const numOctets = lenByte & 0x7f;
    if (numOctets === 0 || numOctets > 4 || offset + 2 + numOctets > bytes.length) {
      throw new Error('Unsupported ASN1 length');
    }
    for (let i = 0; i < numOctets; i++) {
      len = (len << 8) | bytes[offset + 2 + i];
    }
    headerLen = 2 + numOctets;
  }

  const start = offset + headerLen;
  const end = start + len;
  if (end > bytes.length) throw new Error('ASN1 length overflow');
  return { tag, start, end, next: end, raw: bytes.subarray(offset, end), value: bytes.subarray(start, end) };
}

function readAsn1Children(bytes, start, end) {
  const items = [];
  let pos = start;
  while (pos < end) {
    const tlv = readAsn1Tlv(bytes, pos);
    items.push(tlv);
    pos = tlv.next;
  }
  return items;
}

function decodeOid(bytes) {
  if (!bytes.length) return '';
  const parts = [Math.floor(bytes[0] / 40), bytes[0] % 40];
  let val = 0;
  for (let i = 1; i < bytes.length; i++) {
    val = (val << 7) | (bytes[i] & 0x7f);
    if ((bytes[i] & 0x80) === 0) {
      parts.push(val);
      val = 0;
    }
  }
  return parts.join('.');
}

const OID_LABELS = {
  '2.5.4.3': 'CN',
  '2.5.4.6': 'C',
  '2.5.4.7': 'L',
  '2.5.4.8': 'ST',
  '2.5.4.10': 'O',
  '2.5.4.11': 'OU',
};

function decodeName(bytes, tlv) {
  const rdns = readAsn1Children(bytes, tlv.start, tlv.end);
  const parts = [];
  for (const rdn of rdns) {
    const attrs = readAsn1Children(bytes, rdn.start, rdn.end);
    for (const attr of attrs) {
      const pair = readAsn1Children(bytes, attr.start, attr.end);
      if (pair.length >= 2) {
        const oid = decodeOid(pair[0].value);
        const label = OID_LABELS[oid] || oid;
        const val = textDecoder.decode(pair[1].value);
        parts.push(`${label}=${val}`);
      }
    }
  }
  return parts.join(', ');
}

function decodeAsn1Time(tlv) {
  const str = textDecoder.decode(tlv.value).trim();
  if (tlv.tag === 0x17) {
    // UTCTime YYMMDDHHMMSSZ
    const m = str.match(/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/);
    if (!m) return str;
    const yy = parseInt(m[1], 10);
    const yyyy = yy >= 50 ? 1900 + yy : 2000 + yy;
    return `${yyyy}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z`;
  }
  if (tlv.tag === 0x18) {
    // GeneralizedTime YYYYMMDDHHMMSSZ
    const m = str.match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/);
    if (!m) return str;
    return `${m[1]}-${m[2]}-${m[3]}T${m[4]}:${m[5]}:${m[6]}Z`;
  }
  return str;
}

export async function parseX509Der(derBytes) {
  const certTlv = readAsn1Tlv(derBytes, 0);
  const certFields = readAsn1Children(derBytes, certTlv.start, certTlv.end);
  const tbsTlv = certFields[0];
  const tbsChildren = readAsn1Children(derBytes, tbsTlv.start, tbsTlv.end);

  let idx = 0;
  if (tbsChildren[0] && (tbsChildren[0].tag & 0xe0) === 0xa0) {
    idx = 1; // optional version [0]
  }
  // serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
  const issuerTlv = tbsChildren[idx + 2];
  const validityTlv = tbsChildren[idx + 3];
  const subjectTlv = tbsChildren[idx + 4];
  const spkiTlv = tbsChildren[idx + 5];

  const subject = decodeName(derBytes, subjectTlv);
  const issuer = decodeName(derBytes, issuerTlv);
  const validityChildren = readAsn1Children(derBytes, validityTlv.start, validityTlv.end);
  const notBefore = validityChildren[0] ? decodeAsn1Time(validityChildren[0]) : '';
  const notAfter = validityChildren[1] ? decodeAsn1Time(validityChildren[1]) : '';

  const [sha1, sha256, spkiSha256] = await Promise.all([
    shaHex('SHA-1', derBytes),
    shaHex('SHA-256', derBytes),
    shaHex('SHA-256', spkiTlv.raw),
  ]);

  return {
    subject,
    issuer,
    sha1,
    sha256,
    spkiSha256,
    notBefore,
    notAfter,
    selfSigned: Boolean(subject && subject === issuer),
  };
}

export async function probeDirectTls(hostname, timeoutMs = 6000) {
  let connectFn;
  try {
    const mod = await import('cloudflare:sockets');
    connectFn = mod.connect;
  } catch (err) {
    return { ok: false, error: 'cloudflare_sockets_unavailable' };
  }

  let socket;
  const timer = setTimeout(() => {
    try { socket && socket.close(); } catch (_) {}
  }, timeoutMs);

  try {
    socket = connectFn({ hostname, port: 443 });
    const writer = socket.writable.getWriter();
    await writer.write(buildClientHello(hostname));
    writer.releaseLock();

    const reader = socket.readable.getReader();
    const chunks = [];
    let total = 0;
    const deadline = Date.now() + timeoutMs;

    while (Date.now() < deadline && total < 262144) {
      const remaining = Math.max(50, deadline - Date.now());
      const readResult = await Promise.race([
        reader.read(),
        new Promise((_, reject) => setTimeout(() => reject(new Error('tls_read_timeout')), remaining)),
      ]);
      if (readResult.done) break;
      chunks.push(readResult.value);
      total += readResult.value.length;

      const merged = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) {
        merged.set(c, off);
        off += c.length;
      }

      const parsed = extractCertificatesFromTlsStream(merged);
      if (parsed.done) {
        try { reader.releaseLock(); } catch (_) {}
        try { socket.close(); } catch (_) {}
        if (parsed.error) {
          return { ok: false, error: parsed.error };
        }
        const chain = [];
        for (let i = 0; i < parsed.certs.length; i++) {
          const info = await parseX509Der(parsed.certs[i]);
          let role = 'intermediate';
          if (i === 0) role = 'leaf';
          else if (info.selfSigned) role = 'root';
          chain.push({ role, ...info });
        }
        return { ok: true, chain };
      }
    }
    return { ok: false, error: 'tls_certificate_not_received' };
  } catch (err) {
    return { ok: false, error: err && err.message ? err.message : String(err) };
  } finally {
    clearTimeout(timer);
    try { socket && socket.close(); } catch (_) {}
  }
}

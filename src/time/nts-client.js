// hotfix-011 (MIP-PROTO-41): the network NTS sampler that src/time/nts.js TrustedClock takes as its `sampler`, without a dependency.
//   NTS-KE (RFC 8915 §4): TLS 1.3 to port 4460 with ALPN `ntske/1`; the request is the records NTS Next Protocol Negotiation (type
//     1, protocol 0 = NTPv4), AEAD Algorithm Negotiation (type 4, 15 = AEAD_AES_SIV_CMAC_256) and End of Message (type 0); the
//     answer gives the cookies (type 5) and, when present, the NTPv4 server (type 6) and port (type 7). The C2S and S2C keys are TLS
//     exporter output (RFC 8915 §5.1): label "EXPORTER-network-time-security", context = protocol id (2 bytes, 0) ‖ AEAD id (2 bytes,
//     15) ‖ 0x00 (C2S) or 0x01 (S2C), 32 bytes each.
//   NTP (RFC 5905 mode 3 over UDP, node:dgram) with the extension fields of RFC 8915 §5.3–5.7: Unique Identifier (0x0104), NTS Cookie
//     (0x0204) and NTS Authenticator and Encrypted Extension Fields (0x0404). The answer's 0x0404 field is opened with the S2C key over
//     the packet before it (the associated data); no field, or a field that does not open, is E_NTS_AUTH, and nothing of that answer
//     is used. Only then is the header judged: the origin timestamp must echo the request's transmit timestamp (random bytes), the
//     authenticated Unique Identifier the request's.
//   The sample: the fields src/time/nts.js rawTimeErrorBound reads (rootDelay, rootDispersion, delta, epsilon, psi, theta in ms,
//     sampledAt in s), the source's operator and asn, and the extension 0x0404. A burst of exchanges per source: the one with the
//     smallest delay is the sample, psi is the RMS of the other offsets against it (RFC 5905 §10).
//   NtsSampler keeps the latest sample of every source (refreshed in the background, read synchronously by TrustedClock); a sample older
//     than maxAgeS is no sample (E_NTS_UNREACHABLE at the clock). The source table maps the policy's `nts_sources` names to a host, an
//     operator and an ASN; the code holds only the demo deployment's two sources, with the ASN measured for them (an ASN is never
//     assumed: docs/operations.md says where it was read, where the deployment's table lives and how an ASN is measured).
import { connect as tlsConnect } from 'node:tls';
import { createSocket } from 'node:dgram';
import { lookup } from 'node:dns/promises';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { sivDecrypt, sivEncrypt } from './aes-siv.js';
import { NTS_AUTH_EXTENSION, PHI, TimeError, TrustedClock } from './nts.js';

export const NTSKE_PORT = 4460;
export const NTSKE_ALPN = 'ntske/1';
export const NTP_PORT = 123;
export const EXPORTER_LABEL = 'EXPORTER-network-time-security';
export const PROTOCOL_NTPV4 = 0;
export const AEAD_AES_SIV_CMAC_256 = 15;
export const REC = Object.freeze({ END: 0, NEXT_PROTOCOL: 1, ERROR: 2, WARNING: 3, AEAD: 4, COOKIE: 5, SERVER: 6, PORT: 7 });
export const EF = Object.freeze({ UNIQUE_ID: 0x0104, COOKIE: 0x0204, COOKIE_PLACEHOLDER: 0x0304, AUTH: NTS_AUTH_EXTENSION });
export const UNMEASURED = 'unmeasured';
/**
 * The demo deployment's two sources (docs/operations.md). hotfix-011-b2: the ASN is the origin AS of the prefix the source's address
 * resolved into at the live measurement (time.cloudflare.com 162.159.200.1 and .123 in 162.159.200.0/24, AS13335 CLOUDFLARENET;
 * ptbtime1.ptb.de 192.53.103.108 in 192.53.103.0/24, AS680 DFN), read from RIPEstat prefix-overview (RIS snapshot
 * 2026-12-19T16:00Z, fetched 2026-12-20T16:37Z). A deployment's table (RIFTSEAL_RUNTIME_NTS_SOURCES_FILE) replaces this one.
 */
export const DEMO_NTS_SOURCES = Object.freeze([
  Object.freeze({ name: 'time.cloudflare.com', host: 'time.cloudflare.com', operator: 'Cloudflare', asn: 13335 }),
  Object.freeze({ name: 'ptbtime1.ptb.de', host: 'ptbtime1.ptb.de', operator: 'PTB', asn: 680 }),
]);

const NTP_EPOCH_OFFSET = 2208988800; // seconds from 1900-01-01 to 1970-01-01
const CLIENT_PRECISION_MS = 2 ** -20 * 1000; // the local clock read: process.hrtime, well below a microsecond; 2^-20 s is the bound used
/** The pause between the exchanges of one burst (RFC 5905 iburst: 2 s); a server may drop packets sent closer together. */
export const BURST_GAP_MS = 2000;
const UID_BYTES = 32;
const NONCE_BYTES = 16;

/** An NTS failure with its code (E_NTSKE_*, E_NTP_*, E_NTS_AUTH). */
export class NtsError extends Error {
  constructor(code, message) { super(`${code}: ${message}`); this.name = 'NtsError'; this.code = code; }
}

// ---- the local clock: one function for the sampling and for TrustedClock.localNow ----
const wall0 = Date.now(); const hr0 = process.hrtime.bigint();
/** The local time in ms: the wall clock at module load plus the monotonic time since (a step of the system clock does not jump it). */
export const localNowMs = () => wall0 + Number(process.hrtime.bigint() - hr0) / 1e6;
export const localNow = () => localNowMs() / 1000;

// ---- NTS-KE records ----
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };

/** One NTS-KE record: the critical bit and the 15-bit type, the body length, the body (RFC 8915 §4). */
export function encodeRecord(type, body = new Uint8Array(), critical = true) {
  return Buffer.concat([u16((critical ? 0x8000 : 0) | type), u16(body.length), Buffer.from(body)]);
}

/** The client's request: Next Protocol NTPv4, AEAD AES-SIV-CMAC-256, End of Message (all critical). */
export function keRequest() {
  return Buffer.concat([encodeRecord(REC.NEXT_PROTOCOL, u16(PROTOCOL_NTPV4)), encodeRecord(REC.AEAD, u16(AEAD_AES_SIV_CMAC_256)), encodeRecord(REC.END)]);
}

/** The complete records of `buf` up to and including End of Message: { records, done } (done: End of Message was read). */
export function decodeRecords(buf) {
  const records = []; let off = 0;
  while (off + 4 <= buf.length) {
    const head = buf.readUInt16BE(off); const len = buf.readUInt16BE(off + 2);
    if (off + 4 + len > buf.length) break;
    const rec = { critical: (head & 0x8000) !== 0, type: head & 0x7fff, body: new Uint8Array(buf.subarray(off + 4, off + 4 + len)) };
    records.push(rec); off += 4 + len;
    if (rec.type === REC.END) return { records, done: true, rest: buf.length - off };
  }
  return { records, done: false, rest: buf.length - off };
}

/** The server's answer judged: { cookies, server (null: the KE host), port (null: 123) }, or NtsError. */
export function parseKeResponse(records) {
  const out = { cookies: [], server: null, port: null };
  let next = null; let aead = null;
  for (const r of records) {
    const b = Buffer.from(r.body);
    switch (r.type) {
      case REC.END: break;
      case REC.NEXT_PROTOCOL: next = []; for (let i = 0; i + 2 <= b.length; i += 2) next.push(b.readUInt16BE(i)); break;
      case REC.ERROR: throw new NtsError('E_NTSKE_ERROR', `the server answered an Error record (code ${b.length >= 2 ? b.readUInt16BE(0) : 'none'})`);
      case REC.WARNING: break;
      case REC.AEAD: aead = b.length >= 2 ? b.readUInt16BE(0) : null; break;
      case REC.COOKIE: if (b.length) out.cookies.push(new Uint8Array(b)); break;
      case REC.SERVER: out.server = b.toString('ascii'); break;
      case REC.PORT: out.port = b.length === 2 ? b.readUInt16BE(0) : null; break;
      default: if (r.critical) throw new NtsError('E_NTSKE_RECORD', `an unknown critical record (type ${r.type})`);
    }
  }
  if (records.at(-1)?.type !== REC.END) throw new NtsError('E_NTSKE_RECORD', 'the answer does not end with End of Message');
  if (!next || next.length !== 1 || next[0] !== PROTOCOL_NTPV4) throw new NtsError('E_NTSKE_PROTOCOL', `the server did not select NTPv4 (${next ? next.join(',') : 'no Next Protocol record'})`);
  if (aead !== AEAD_AES_SIV_CMAC_256) throw new NtsError('E_NTSKE_AEAD', `the server did not select AEAD_AES_SIV_CMAC_256 (${aead ?? 'no AEAD record'})`);
  if (!out.cookies.length) throw new NtsError('E_NTSKE_COOKIES', 'the server gave no cookie');
  if (out.port !== null && !(out.port > 0)) throw new NtsError('E_NTSKE_RECORD', 'the NTPv4 port record is not a port');
  return out;
}

/** The exporter context of RFC 8915 §5.1: protocol id ‖ AEAD id ‖ 0x00 (C2S) / 0x01 (S2C). */
export const keyContext = (s2c) => Buffer.concat([u16(PROTOCOL_NTPV4), u16(AEAD_AES_SIV_CMAC_256), Buffer.from([s2c ? 1 : 0])]);

/**
 * NTS-KE with one server. @param o { port, timeoutMs, connect (tests: node:tls connect), ca, servername }
 * @returns { c2s, s2c, cookies, server, port }
 */
export function ntsKe(host, { port = NTSKE_PORT, timeoutMs = 5000, connect = tlsConnect, ca, servername = host } = {}) {
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0); let settled = false;
    const sock = connect({ host, port, servername, ALPNProtocols: [NTSKE_ALPN], minVersion: 'TLSv1.3', ...(ca ? { ca } : {}) });
    const finish = (err, val) => { if (settled) return; settled = true; clearTimeout(timer); sock.destroy(); if (err) reject(err); else resolve(val); };
    const timer = setTimeout(() => finish(new NtsError('E_NTSKE_TIMEOUT', `${host}:${port}: no complete answer within ${timeoutMs} ms`)), timeoutMs);
    sock.once('secureConnect', () => {
      if (sock.alpnProtocol !== NTSKE_ALPN) { finish(new NtsError('E_NTSKE_ALPN', `${host}:${port} did not negotiate ALPN ${NTSKE_ALPN} (${sock.alpnProtocol || 'none'})`)); return; }
      sock.write(keRequest());
    });
    sock.on('data', (d) => {
      buf = Buffer.concat([buf, d]);
      const { records, done } = decodeRecords(buf);
      if (!done) return;
      try {
        const r = parseKeResponse(records);
        const c2s = new Uint8Array(sock.exportKeyingMaterial(32, EXPORTER_LABEL, keyContext(false)));
        const s2c = new Uint8Array(sock.exportKeyingMaterial(32, EXPORTER_LABEL, keyContext(true)));
        finish(null, { c2s, s2c, cookies: r.cookies, server: r.server ?? host, port: r.port ?? NTP_PORT });
      } catch (e) { finish(e); }
    });
    sock.once('error', (e) => finish(new NtsError('E_NTSKE_CONNECT', `${host}:${port}: ${e.code ?? e.message}`)));
    sock.once('end', () => finish(new NtsError('E_NTSKE_CLOSED', `${host}:${port} closed the connection before End of Message`)));
  });
}

// ---- NTP packets ----
const pad4 = (n) => (n + 3) & ~3;

/** One extension field: type, length (header included, a multiple of 4), the body zero-padded (RFC 7822). */
export function extensionField(type, body) {
  const len = 4 + pad4(body.length);
  const b = Buffer.alloc(len);
  b.writeUInt16BE(type, 0); b.writeUInt16BE(len, 2); Buffer.from(body).copy(b, 4);
  return b;
}

/**
 * The NTS-protected client request. @param o { c2s, cookie, uniqueId (32 bytes), nonce (16 bytes), transmit (8 bytes), placeholders }
 * @returns Buffer
 */
export function buildRequest({ c2s, cookie, uniqueId, nonce, transmit, placeholders = 0 }) {
  const header = Buffer.alloc(48);
  header[0] = (0 << 6) | (4 << 3) | 3; // LI 0, VN 4, mode 3 (client)
  Buffer.from(transmit).copy(header, 40);
  const fields = [extensionField(EF.UNIQUE_ID, uniqueId), extensionField(EF.COOKIE, cookie)];
  for (let i = 0; i < placeholders; i++) fields.push(extensionField(EF.COOKIE_PLACEHOLDER, new Uint8Array(cookie.length)));
  const ad = Buffer.concat([header, ...fields]);
  const ct = sivEncrypt(c2s, new Uint8Array(), { ad: [ad], nonce });
  const body = Buffer.concat([u16(nonce.length), u16(ct.length), Buffer.from(nonce), Buffer.alloc(pad4(nonce.length) - nonce.length), Buffer.from(ct), Buffer.alloc(pad4(ct.length) - ct.length)]);
  return Buffer.concat([ad, extensionField(EF.AUTH, body)]);
}

/** The extension fields of `buf` from `from`: [{ type, start, end, body }]; a field that does not fit is E_NTP_FORMAT. */
export function extensionFields(buf, from = 48) {
  const out = []; let off = from;
  while (off + 4 <= buf.length) {
    const type = buf.readUInt16BE(off); const len = buf.readUInt16BE(off + 2);
    if (len < 4 || len % 4 !== 0 || off + len > buf.length) throw new NtsError('E_NTP_FORMAT', `extension field at ${off}: length ${len}`);
    out.push({ type, start: off, end: off + len, body: buf.subarray(off + 4, off + len) });
    off += len;
  }
  if (off !== buf.length) throw new NtsError('E_NTP_FORMAT', `${buf.length - off} trailing byte(s) after the extension fields`);
  return out;
}

const tsSeconds = (buf, off) => buf.readUInt32BE(off) + buf.readUInt32BE(off + 4) / 2 ** 32;
const short = (buf, off) => (buf.readUInt16BE(off) + buf.readUInt16BE(off + 2) / 2 ** 16) * 1000; // 16.16 seconds → ms

/** An NTP timestamp (seconds since 1900, era unknown) as unix seconds, in the era nearest `near` (unix seconds). */
export function ntpToUnix(ntpSeconds, near) {
  const base = ntpSeconds - NTP_EPOCH_OFFSET;
  const era = Math.round((near - base) / 2 ** 32);
  return base + era * 2 ** 32;
}

/**
 * The server's answer judged and opened. @param o { s2c, uniqueId, transmit (the request's 8 bytes), near (unix s, for the era) }
 * @returns { stratum, precision, rootDelay, rootDispersion (ms), t2, t3 (unix s), cookies (the new ones), extension }
 */
export function parseResponse(buf, { s2c, uniqueId, transmit, near }) {
  const b = Buffer.from(buf);
  if (b.length < 48) throw new NtsError('E_NTP_FORMAT', `an answer of ${b.length} bytes`);
  const li = b[0] >>> 6; const vn = (b[0] >>> 3) & 7; const mode = b[0] & 7;
  if (vn !== 4 || mode !== 4) throw new NtsError('E_NTP_FORMAT', `version ${vn}, mode ${mode}: not an NTPv4 server answer`);
  const fields = extensionFields(b);
  const auth = fields.find((f) => f.type === EF.AUTH);
  if (!auth) throw new NtsError('E_NTS_AUTH', 'the answer carries no NTS Authenticator and Encrypted Extension Fields (0x0404)');
  const nonceLen = auth.body.readUInt16BE(0); const ctLen = auth.body.readUInt16BE(2);
  const nonceStart = 4; const ctStart = nonceStart + pad4(nonceLen);
  if (ctStart + ctLen > auth.body.length) throw new NtsError('E_NTS_AUTH', 'the 0x0404 field is shorter than its nonce and ciphertext');
  const plain = sivDecrypt(s2c, auth.body.subarray(ctStart, ctStart + ctLen), { ad: [b.subarray(0, auth.start)], nonce: auth.body.subarray(nonceStart, nonceStart + nonceLen) });
  if (!plain) throw new NtsError('E_NTS_AUTH', 'the 0x0404 field does not open with the S2C key: the answer is not authenticated');
  // only the fields before the authenticator are authenticated; the unique identifier must be one of them
  const uid = fields.find((f) => f.type === EF.UNIQUE_ID && f.end <= auth.start);
  if (!uid || Buffer.compare(uid.body.subarray(0, uniqueId.length), Buffer.from(uniqueId)) !== 0) throw new NtsError('E_NTS_AUTH', 'the authenticated Unique Identifier is not the request\'s');
  // the header is judged only once it is authenticated (a changed byte anywhere before the authenticator is E_NTS_AUTH above)
  if (Buffer.compare(b.subarray(24, 32), Buffer.from(transmit)) !== 0) throw new NtsError('E_NTP_ORIGIN', 'the origin timestamp is not the request\'s transmit timestamp');
  const stratum = b[1];
  if (stratum === 0) throw new NtsError('E_NTP_KISS', `kiss code ${b.subarray(12, 16).toString('ascii')}`);
  if (li === 3) throw new NtsError('E_NTP_UNSYNC', 'the server reports leap indicator 3 (not synchronized)');
  const cookies = extensionFields(Buffer.from(plain), 0).filter((f) => f.type === EF.COOKIE).map((f) => new Uint8Array(f.body));
  return {
    stratum, precision: b.readInt8(3), rootDelay: short(b, 4), rootDispersion: short(b, 8),
    t2: ntpToUnix(tsSeconds(b, 32), near), t3: ntpToUnix(tsSeconds(b, 40), near), cookies, extension: EF.AUTH,
  };
}

/** The offset and delay of one exchange (RFC 5905 §8), in ms; t1, t4 local unix s, t2, t3 the server's. */
export function exchangeTimes({ t1, t2, t3, t4 }) {
  return { theta: (((t2 - t1) + (t3 - t4)) / 2) * 1000, delta: Math.max(0, (t4 - t1) - (t3 - t2)) * 1000 };
}

/** One UDP exchange (node:dgram): the answer's bytes, the local send and receive times. Tests pass their own `exchange`. */
export async function udpExchange(host, port, packet, { timeoutMs = 3000, now = localNow } = {}) {
  const { address, family } = await lookup(host);
  return new Promise((resolve, reject) => {
    const sock = createSocket(family === 6 ? 'udp6' : 'udp4');
    let t1 = 0;
    const done = (err, val) => { clearTimeout(timer); sock.close(); if (err) reject(err); else resolve(val); };
    const timer = setTimeout(() => done(new NtsError('E_NTP_TIMEOUT', `${host}:${port}: no answer within ${timeoutMs} ms`)), timeoutMs);
    sock.on('message', (msg, rinfo) => {
      if (rinfo.address !== address || rinfo.port !== port) return; // not the server's answer
      done(null, { bytes: msg, t1, t4: now() });
    });
    sock.once('error', (e) => done(new NtsError('E_NTP_SOCKET', `${host}:${port}: ${e.code ?? e.message}`)));
    t1 = now();
    sock.send(packet, port, address);
  });
}

/**
 * The sample of one source: NTS-KE when the source has no keys or cookies, then `burst` authenticated exchanges.
 * @param state { keys?, cookies? } the source's session (mutated: the cookies are single-use)
 * @param o { ke (ntsKe), exchange (udpExchange), burst, gapMs (the pause between exchanges) }
 */
export async function sampleSource(source, state, { ke = ntsKe, exchange = udpExchange, burst = 4, gapMs = BURST_GAP_MS } = {}) {
  const runs = []; let lost = null;
  for (let i = 0; i < burst; i++) {
    if (i > 0 && gapMs > 0) await new Promise((r) => { setTimeout(r, gapMs); });
    if (!state.keys || !state.cookies?.length) {
      const k = await ke(source.host, source.keOptions ?? {});
      state.keys = { c2s: k.c2s, s2c: k.s2c, server: k.server, port: k.port }; state.cookies = [...k.cookies]; state.keCookies = k.cookies.length;
    }
    const cookie = state.cookies.shift();
    const uniqueId = randomBytes(UID_BYTES); const nonce = randomBytes(NONCE_BYTES); const transmit = randomBytes(8);
    const packet = buildRequest({ c2s: state.keys.c2s, cookie, uniqueId, nonce, transmit });
    let answer;
    // a lost UDP packet is not a failed source: the exchange is skipped (its cookie is spent); every other error stops the sample
    try { answer = await exchange(state.keys.server, state.keys.port, packet); } catch (e) { if (e.code === 'E_NTP_TIMEOUT') { lost = e; continue; } throw e; }
    const { bytes, t1, t4 } = answer;
    let r;
    try { r = parseResponse(bytes, { s2c: state.keys.s2c, uniqueId, transmit, near: t1 }); } catch (e) {
      if (e.code === 'E_NTS_AUTH' || e.code === 'E_NTP_KISS') state.keys = null; // a new key exchange on the next sample
      throw e;
    }
    state.cookies.push(...r.cookies);
    runs.push({ ...r, ...exchangeTimes({ t1, t2: r.t2, t3: r.t3, t4 }), t1, t4 });
  }
  if (!runs.length) throw lost ?? new NtsError('E_NTP_TIMEOUT', `${source.name}: no exchange of the burst was answered`);
  const best = runs.reduce((a, b) => (b.delta < a.delta ? b : a));
  const psi = runs.length > 1 ? Math.sqrt(runs.filter((x) => x !== best).reduce((s, x) => s + (x.theta - best.theta) ** 2, 0) / (runs.length - 1)) : 0;
  return {
    name: source.name, operator: source.operator, asn: source.asn, extension: best.extension,
    rootDelay: best.rootDelay, rootDispersion: best.rootDispersion, delta: best.delta, theta: best.theta, psi,
    epsilon: 2 ** best.precision * 1000 + CLIENT_PRECISION_MS + PHI * (best.t4 - best.t1) * 1000,
    sampledAt: best.t4, stratum: best.stratum, exchanges: runs.length, lost: burst - runs.length, server: state.keys?.server ?? null, cookiesHeld: state.cookies.length,
  };
}

/**
 * The latest sample of every source, refreshed in the background; `sample(source)` (TrustedClock's sampler) is synchronous and gives
 * null for a source without a sample, or with one older than maxAgeS. @param o { sources, ke, exchange, burst, refreshS, maxAgeS, now, log }
 */
export class NtsSampler {
  constructor({ sources, ke, exchange, burst = 4, gapMs = BURST_GAP_MS, refreshS = 300, maxAgeS = 900, now = localNow, log = () => {} }) {
    Object.assign(this, { sources, ke, exchange, burst, gapMs, refreshS, maxAgeS, now, log });
    this.states = new Map(sources.map((s) => [s.name, {}]));
    this.latest = new Map(); this.errors = new Map(); this.timer = null;
  }

  /** Samples every source once (in parallel); a failed source keeps no fresh sample and its error is named. @returns { ok, failed } */
  async refresh() {
    const results = await Promise.all(this.sources.map(async (s) => {
      try {
        const x = await sampleSource(s, this.states.get(s.name), { ke: this.ke, exchange: this.exchange, burst: this.burst, gapMs: this.gapMs });
        this.latest.set(s.name, x); this.errors.delete(s.name);
        return null;
      } catch (e) {
        this.errors.set(s.name, e.code ?? e.message);
        this.log(`nts: ${s.name}: ${e.message}`);
        return s.name;
      }
    }));
    const failed = results.filter(Boolean);
    return { ok: this.sources.length - failed.length, failed };
  }

  /** TrustedClock's sampler: the latest sample of the source, or null (none, or older than maxAgeS). */
  sample(source) {
    const x = this.latest.get(source.name);
    return x && this.now() - x.sampledAt <= this.maxAgeS ? x : null;
  }

  /** The local time corrected by the median offset of the fresh samples (s); the local time when there is none. */
  correctedNow() {
    const fresh = this.sources.map((s) => this.sample(s)).filter(Boolean).map((x) => x.theta).sort((a, b) => a - b);
    if (!fresh.length) return this.now();
    const mid = fresh.length % 2 ? fresh[(fresh.length - 1) / 2] : (fresh[fresh.length / 2 - 1] + fresh[fresh.length / 2]) / 2;
    return this.now() + mid / 1000;
  }

  start() {
    if (this.timer) return;
    this.timer = setInterval(() => { this.refresh().catch((e) => this.log(`nts: refresh: ${e.message}`)); }, this.refreshS * 1000);
    this.timer.unref?.();
  }

  stop() { if (this.timer) clearInterval(this.timer); this.timer = null; }
}

/**
 * hotfix-011: the time of the process (bin/riftseal-github.js `now`): the local clock corrected by the median offset of the attached
 * sampler's fresh samples, in whole seconds; the local clock while no sampler is attached or no sample is fresh. It dates the
 * process's own steps (log lines, App JWTs, Permit times); the consumption and the receipt read the trusted clock itself, which
 * fails closed. @returns { now, attach(sampler) }
 */
export function processTime() {
  let sampler = null;
  return { now: () => Math.floor(sampler ? sampler.correctedNow() : localNow()), attach: (s) => { sampler = s; } };
}

/**
 * A source table: [{ name, host, port?, operator, asn }], name, host and operator non-empty strings, asn a positive integer (the AS
 * number) or a non-empty string (`unmeasured` among them), port 1…65535; else TimeError.
 */
export function checkSourceTable(table) {
  if (!Array.isArray(table) || !table.length) throw new TimeError('E_NTS_TABLE', 'the NTS source table is not a non-empty list');
  const asnOk = (v) => (Number.isSafeInteger(v) && v > 0) || (typeof v === 'string' && v.length > 0);
  for (const [i, s] of table.entries()) {
    const ok = s && ['name', 'host', 'operator'].every((k) => typeof s[k] === 'string' && s[k].length > 0) && asnOk(s.asn)
      && (s.port === undefined || (Number.isInteger(s.port) && s.port > 0 && s.port < 65536));
    if (!ok) throw new TimeError('E_NTS_TABLE', `entry ${i} is not { name, host, port?, operator, asn } (strings; asn a positive integer or a string)`);
  }
  if (new Set(table.map((s) => s.name)).size !== table.length) throw new TimeError('E_NTS_TABLE', 'a source name appears twice');
  return table.map((s) => ({ name: s.name, host: s.host, operator: s.operator, asn: s.asn, ...(s.port ? { keOptions: { port: s.port } } : {}) }));
}

/** The table from a JSON file (the deployment's, docs/operations.md), or the demo sources without a file. */
export function readSourceTable(file = null) {
  if (!file) return checkSourceTable(DEMO_NTS_SOURCES);
  let doc;
  try { doc = JSON.parse(readFileSync(file, 'utf8')); } catch (e) { throw new TimeError('E_NTS_TABLE', `${file}: ${e.message}`); }
  return checkSourceTable(doc);
}

/**
 * The live trusted clock of a deployment: the policy's `nts_sources` looked up in the table, a background sampler, TrustedClock over
 * it. A name of the policy the table does not have is E_NTS_SOURCES. @returns { clock, sampler }
 */
export function liveClock({ policy, table, ke, exchange, log = () => {}, refreshS, maxAgeS }) {
  const names = policy.get('nts_sources') ?? [];
  const missing = names.filter((n) => !table.some((s) => s.name === n));
  if (missing.length) throw new TimeError('E_NTS_SOURCES', `the policy names NTS source(s) the source table does not have: ${missing.join(', ')}`);
  const sources = table.filter((s) => names.includes(s.name));
  const sampler = new NtsSampler({ sources, ke, exchange, log, ...(refreshS ? { refreshS } : {}), ...(maxAgeS ? { maxAgeS } : {}) });
  const clock = new TrustedClock({ policy, sources, sampler: (s) => sampler.sample(s), localNow });
  return { clock, sampler };
}

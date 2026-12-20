// hotfix-011: the NTS client (src/time/nts-client.js) without the network: the NTS-KE records (RFC 8915 §4) encoded and judged, the
// exporter context of §5.1, an NTS-KE over TLS 1.3 on the loopback with the conformance test CA (the client's and the server's
// exported keys are the same bytes), the NTS-protected NTP request and the server's answer (RFC 8915 §5.3–5.7) built here with known
// keys: an answer that opens gives the server times and the new cookies; a changed byte, another key, a missing 0x0404 field, an
// origin that is not the request's, a kiss code and an unsynchronized server are named refusals. The sampler and the live clock run on
// fake exchanges: the burst's least-delay exchange is the sample, a lost packet is skipped, an old sample is none, and an unmeasured
// ASN is no independence (E_NTS_INDEPENDENCE).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { createServer } from 'node:tls';
import { pem } from './p3/github-mock.js';
import {
  AEAD_AES_SIV_CMAC_256, DEMO_NTS_SOURCES, EF, EXPORTER_LABEL, NTSKE_ALPN, NtsError, NtsSampler, REC, UNMEASURED, buildRequest,
  checkSourceTable, decodeRecords, encodeRecord, exchangeTimes, extensionField, extensionFields, keRequest, keyContext, liveClock,
  ntpToUnix, ntsKe, parseKeResponse, parseResponse, processTime, sampleSource,
} from '../src/time/nts-client.js';
import { sivDecrypt, sivEncrypt } from '../src/time/aes-siv.js';
import { TimeError, independent, timeErrorBound } from '../src/time/nts.js';

const x = (b) => Buffer.from(b).toString('hex');
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const KEYS = { c2s: new Uint8Array(32).fill(0x11), s2c: new Uint8Array(32).fill(0x22) };

/** An NTP timestamp (8 bytes) of unix seconds `t`. */
function ntpTs(t) {
  const b = Buffer.alloc(8);
  const s = Math.floor(t);
  b.writeUInt32BE((s + 2208988800) >>> 0, 0);
  b.writeUInt32BE(Math.floor((t - s) * 2 ** 32) >>> 0, 4);
  return b;
}

/**
 * The server side of one exchange, as RFC 8915 §5.7 builds it: the request's authenticator opened with C2S, the answer's header
 * (mode 4, origin = the request's transmit), the echoed Unique Identifier, and the new cookies encrypted with S2C.
 */
function serverAnswer(request, { t2, t3, stratum = 1, li = 0, cookies = [randomBytes(100)], s2c = KEYS.s2c, kiss = 'NTSN', rootDelay = 0x00000a00, rootDispersion = 0x00000100 } = {}) {
  const req = Buffer.from(request);
  const fields = extensionFields(req);
  const auth = fields.find((f) => f.type === EF.AUTH);
  const nl = auth.body.readUInt16BE(0); const cl = auth.body.readUInt16BE(2);
  const opened = sivDecrypt(KEYS.c2s, auth.body.subarray(4 + nl, 4 + nl + cl), { ad: [req.subarray(0, auth.start)], nonce: auth.body.subarray(4, 4 + nl) });
  assert.ok(opened, 'the request authenticates under C2S');
  const uid = fields.find((f) => f.type === EF.UNIQUE_ID).body;
  const header = Buffer.alloc(48);
  header[0] = (li << 6) | (4 << 3) | 4; header[1] = stratum; header[2] = 4; header.writeInt8(-20, 3);
  header.writeUInt32BE(rootDelay, 4); header.writeUInt32BE(rootDispersion, 8);
  if (stratum === 0) header.write(kiss, 12, 'ascii');
  req.copy(header, 24, 40, 48); ntpTs(t2).copy(header, 32); ntpTs(t3).copy(header, 40);
  const ad = Buffer.concat([header, extensionField(EF.UNIQUE_ID, uid)]);
  const nonce = randomBytes(16);
  const ct = sivEncrypt(s2c, Buffer.concat(cookies.map((c) => extensionField(EF.COOKIE, c))), { ad: [ad], nonce });
  return Buffer.concat([ad, extensionField(EF.AUTH, Buffer.concat([u16(16), u16(ct.length), nonce, ct]))]);
}

function request() {
  const uniqueId = randomBytes(32); const nonce = randomBytes(16); const transmit = randomBytes(8);
  return { uniqueId, transmit, packet: buildRequest({ c2s: KEYS.c2s, cookie: randomBytes(100), uniqueId, nonce, transmit }) };
}

test('hotfix-011 NTS-KE: the request is Next Protocol NTPv4, AEAD 15 and End of Message, all critical (RFC 8915 §4)', () => {
  assert.equal(x(keRequest()), '80010002000080040002000f80000000');
  assert.equal(x(encodeRecord(REC.COOKIE, Buffer.from('ab'), false)), '000500026162');
  assert.equal(x(keyContext(false)), '0000000f00');
  assert.equal(x(keyContext(true)), '0000000f01');
  assert.equal(EXPORTER_LABEL, 'EXPORTER-network-time-security');
});

test('hotfix-011 NTS-KE: the answer\'s records decoded across a split, the cookies, the server and the port; each wrong answer is a named refusal', () => {
  const ok = Buffer.concat([
    encodeRecord(REC.NEXT_PROTOCOL, u16(0)), encodeRecord(REC.AEAD, u16(AEAD_AES_SIV_CMAC_256)), encodeRecord(REC.COOKIE, Buffer.alloc(96, 1), false),
    encodeRecord(REC.COOKIE, Buffer.alloc(96, 2), false), encodeRecord(REC.SERVER, Buffer.from('ntp.example'), false), encodeRecord(REC.PORT, u16(4123), false), encodeRecord(REC.END),
  ]);
  assert.equal(decodeRecords(ok.subarray(0, 30)).done, false, 'a cut answer is not complete');
  const r = parseKeResponse(decodeRecords(ok).records);
  assert.equal(r.cookies.length, 2); assert.equal(r.server, 'ntp.example'); assert.equal(r.port, 4123);
  const records = (parts) => decodeRecords(Buffer.concat([...parts, encodeRecord(REC.END)])).records;
  const base = [encodeRecord(REC.NEXT_PROTOCOL, u16(0)), encodeRecord(REC.AEAD, u16(15)), encodeRecord(REC.COOKIE, Buffer.alloc(8), false)];
  const cases = [
    [[encodeRecord(REC.ERROR, u16(1))], 'E_NTSKE_ERROR'],
    [[encodeRecord(REC.NEXT_PROTOCOL, u16(0)), encodeRecord(REC.AEAD, u16(16)), encodeRecord(REC.COOKIE, Buffer.alloc(8), false)], 'E_NTSKE_AEAD'],
    [[encodeRecord(REC.NEXT_PROTOCOL, u16(1)), encodeRecord(REC.AEAD, u16(15)), encodeRecord(REC.COOKIE, Buffer.alloc(8), false)], 'E_NTSKE_PROTOCOL'],
    [[encodeRecord(REC.NEXT_PROTOCOL, u16(0)), encodeRecord(REC.AEAD, u16(15))], 'E_NTSKE_COOKIES'],
    [[...base, encodeRecord(99, Buffer.alloc(0))], 'E_NTSKE_RECORD'],
  ];
  for (const [parts, code] of cases) assert.throws(() => parseKeResponse(records(parts)), (e) => e instanceof NtsError && e.code === code, code);
  assert.throws(() => parseKeResponse(decodeRecords(Buffer.concat(base)).records), (e) => e.code === 'E_NTSKE_RECORD', 'no End of Message');
  assert.doesNotThrow(() => parseKeResponse(records([...base, encodeRecord(99, Buffer.alloc(0), false)])), 'an unknown non-critical record is ignored');
});

test('hotfix-011 NTS-KE over TLS 1.3 on the loopback: ALPN ntske/1, the cookies, and the client\'s C2S and S2C keys are the server\'s exporter output', async () => {
  let serverKeys = null;
  const server = createServer({ key: pem('server.key.pem'), cert: pem('server.cert.pem'), ALPNProtocols: [NTSKE_ALPN], minVersion: 'TLSv1.3' }, (sock) => {
    let buf = Buffer.alloc(0);
    sock.on('data', (d) => {
      buf = Buffer.concat([buf, d]);
      if (!decodeRecords(buf).done) return;
      assert.equal(x(buf), x(keRequest()));
      serverKeys = { c2s: x(sock.exportKeyingMaterial(32, EXPORTER_LABEL, keyContext(false))), s2c: x(sock.exportKeyingMaterial(32, EXPORTER_LABEL, keyContext(true))) };
      sock.end(Buffer.concat([encodeRecord(REC.NEXT_PROTOCOL, u16(0)), encodeRecord(REC.AEAD, u16(15)), ...[1, 2, 3].map((i) => encodeRecord(REC.COOKIE, Buffer.alloc(64, i), false)), encodeRecord(REC.END)]));
    });
  });
  await new Promise((r) => { server.listen(0, '127.0.0.1', r); });
  try {
    const k = await ntsKe('localhost', { port: server.address().port, ca: pem('ca.cert.pem'), timeoutMs: 5000 });
    assert.equal(k.cookies.length, 3);
    assert.equal(k.server, 'localhost'); assert.equal(k.port, 123);
    assert.deepEqual({ c2s: x(k.c2s), s2c: x(k.s2c) }, serverKeys);
    assert.notEqual(x(k.c2s), x(k.s2c));
  } finally { await new Promise((r) => { server.close(r); }); }
});

test('hotfix-011 NTS-KE over TLS: a server without ALPN ntske/1 is refused (E_NTSKE_ALPN)', async () => {
  const server = createServer({ key: pem('server.key.pem'), cert: pem('server.cert.pem'), minVersion: 'TLSv1.3' }, (sock) => { sock.on('data', () => {}); });
  await new Promise((r) => { server.listen(0, '127.0.0.1', r); });
  try {
    await assert.rejects(ntsKe('localhost', { port: server.address().port, ca: pem('ca.cert.pem'), timeoutMs: 3000 }), (e) => e.code === 'E_NTSKE_ALPN' || e.code === 'E_NTSKE_CONNECT');
  } finally { await new Promise((r) => { server.close(r); }); }
});

test('hotfix-011 NTP: the request is mode 3 with the Unique Identifier, the cookie and the authenticator (the request opens under C2S); the answer opens under S2C', () => {
  const { uniqueId, transmit, packet } = request();
  assert.equal(packet[0], 0x23);
  assert.deepEqual(extensionFields(packet).map((f) => f.type), [EF.UNIQUE_ID, EF.COOKIE, EF.AUTH]);
  const fresh = randomBytes(100);
  const answer = serverAnswer(packet, { t2: 1797781600.25, t3: 1797781600.5, cookies: [fresh] });
  const r = parseResponse(answer, { s2c: KEYS.s2c, uniqueId, transmit, near: 1797781600 });
  assert.equal(r.extension, 0x0404);
  assert.equal(r.stratum, 1); assert.equal(r.precision, -20);
  assert.ok(Math.abs(r.t2 - 1797781600.25) < 1e-6 && Math.abs(r.t3 - 1797781600.5) < 1e-6);
  assert.equal(r.rootDelay, (0x0a00 / 65536) * 1000); assert.equal(r.rootDispersion, (0x0100 / 65536) * 1000);
  assert.deepEqual(r.cookies.map(x), [x(fresh)]);
});

test('hotfix-011 NTP: a changed byte, another S2C key or a missing authenticator is E_NTS_AUTH; another origin, a kiss code, leap indicator 3 are named', () => {
  const { uniqueId, transmit, packet } = request();
  const o = { s2c: KEYS.s2c, uniqueId, transmit, near: 1797781600 };
  const answer = serverAnswer(packet, { t2: 1797781600, t3: 1797781600 });
  // the stratum, the origin timestamp, the Unique Identifier's body, the last ciphertext byte: not authenticated
  for (const at of [1, 30, 52, answer.length - 1]) {
    const bad = Buffer.from(answer); bad[at] ^= 1;
    assert.throws(() => parseResponse(bad, o), (e) => e.code === 'E_NTS_AUTH', `byte ${at}`);
  }
  // a changed extension field length: the fields cannot be read, so the authenticator is not found either
  const badLength = Buffer.from(answer); badLength[50] ^= 1;
  assert.throws(() => parseResponse(badLength, o), (e) => e.code === 'E_NTP_FORMAT');
  assert.throws(() => parseResponse(answer, { ...o, s2c: new Uint8Array(32).fill(0x33) }), (e) => e.code === 'E_NTS_AUTH');
  const noAuth = answer.subarray(0, 48 + 36);
  assert.throws(() => parseResponse(noAuth, o), (e) => e.code === 'E_NTS_AUTH' && /no NTS Authenticator/.test(e.message));
  assert.throws(() => parseResponse(answer, { ...o, uniqueId: randomBytes(32) }), (e) => e.code === 'E_NTS_AUTH');
  assert.throws(() => parseResponse(answer, { ...o, transmit: randomBytes(8) }), (e) => e.code === 'E_NTP_ORIGIN');
  assert.throws(() => parseResponse(serverAnswer(packet, { t2: 0, t3: 0, stratum: 0 }), o), (e) => e.code === 'E_NTP_KISS' && /NTSN/.test(e.message));
  assert.throws(() => parseResponse(serverAnswer(packet, { t2: 0, t3: 0, li: 3 }), o), (e) => e.code === 'E_NTP_UNSYNC');
});

test('hotfix-011 NTP: the offset and delay of RFC 5905 §8, and the era of a timestamp', () => {
  const t = exchangeTimes({ t1: 100, t2: 100.5, t3: 100.6, t4: 100.2 });
  assert.ok(Math.abs(t.theta - 450) < 1e-6 && Math.abs(t.delta - 100) < 1e-6);
  assert.equal(ntpToUnix(2208988800 + 1797781600, 1797781600), 1797781600);
  assert.equal(ntpToUnix(10, 2085978496 + 100), 2085978496 + 10, 'after the 2036 rollover (unix 2085978496 starts era 1)');
});

/** A fake server for the sampler: NTS-KE gives `cookies` cookies; each exchange answers with the server at local time + offsetMs. */
function fakeServer({ offsetMs, delays, cookies = 8, lose = [] }) {
  let n = 0; let local = 1797781600;
  return {
    ke: async () => ({ ...KEYS, cookies: Array.from({ length: cookies }, () => randomBytes(100)), server: 'ntp.example', port: 123 }),
    exchange: async (_h, _p, packet) => {
      const i = n++;
      if (lose.includes(i)) throw new NtsError('E_NTP_TIMEOUT', 'lost');
      const d = delays[i % delays.length] / 1000;
      const t1 = local; const t4 = local + d; local += 1;
      const t2 = t1 + d / 2 + offsetMs / 1000; const t3 = t2;
      return { bytes: serverAnswer(packet, { t2, t3 }), t1, t4 };
    },
  };
}
const SRC = { name: 'a', host: 'a.example', operator: 'op-a', asn: 'AS64501' };

test('hotfix-011 sampler: a burst\'s least-delay exchange is the sample (θ, δ, ψ, ε, the 0x0404 extension); the cookies stay replenished; a lost packet is skipped', async () => {
  const f = fakeServer({ offsetMs: 25, delays: [40, 12, 30, 20] });
  const state = {};
  const s = await sampleSource(SRC, state, { ke: f.ke, exchange: f.exchange, burst: 4, gapMs: 0 });
  assert.equal(s.extension, 0x0404); assert.equal(s.exchanges, 4); assert.equal(s.lost, 0);
  assert.ok(Math.abs(s.delta - 12) < 1e-3, `δ of the least-delay exchange (${s.delta})`);
  assert.ok(Math.abs(s.theta - 25) < 1e-3, `θ (${s.theta})`);
  assert.ok(s.psi < 1e-3 && s.epsilon > 0 && s.rootDelay > 0);
  assert.equal(state.cookies.length, 8, 'each answer gave one cookie back');
  assert.equal(s.operator, 'op-a'); assert.equal(s.asn, 'AS64501');
  const g = fakeServer({ offsetMs: 0, delays: [10], lose: [0, 2] });
  const t = await sampleSource(SRC, {}, { ke: g.ke, exchange: g.exchange, burst: 4, gapMs: 0 });
  assert.equal(t.exchanges, 2); assert.equal(t.lost, 2);
  const h = fakeServer({ offsetMs: 0, delays: [10], lose: [0, 1] });
  await assert.rejects(sampleSource(SRC, {}, { ke: h.ke, exchange: h.exchange, burst: 2, gapMs: 0 }), (e) => e.code === 'E_NTP_TIMEOUT');
});

test('hotfix-011 sampler and live clock: TrustedClock reads the fresh samples; an old sample is none (E_NTS_UNREACHABLE); an unmeasured ASN is no independence, the demo table\'s measured ASNs are', async () => {
  const policy = new Map([['nts_sources', ['a', 'b']], ['max_time_error_bound', 250]]);
  const table = checkSourceTable([SRC, { name: 'b', host: 'b.example', operator: 'op-b', asn: 'AS64502' }]);
  const fa = fakeServer({ offsetMs: 30, delays: [20] }); const fb = fakeServer({ offsetMs: 32, delays: [24] });
  let local = 1797781600;
  const { clock, sampler } = liveClock({ policy, table, ke: async (host) => (host === 'a.example' ? fa : fb).ke(), exchange: async (h, p, pk) => (sampler.current === 'a' ? fa : fb).exchange(h, p, pk) });
  // the two sources are sampled one at a time here, so the fake exchange knows which server it plays
  Object.assign(sampler, { burst: 1, gapMs: 0, now: () => local });
  for (const name of ['a', 'b']) {
    sampler.current = name;
    const src = sampler.sources.find((s) => s.name === name);
    sampler.latest.set(name, await sampleSource(src, {}, { ke: async () => (name === 'a' ? fa : fb).ke(), exchange: (name === 'a' ? fa : fb).exchange, burst: 1, gapMs: 0 }));
  }
  clock.localNow = () => local; local = sampler.latest.get('b').sampledAt;
  const read = clock.read();
  const samples = ['a', 'b'].map((n) => sampler.latest.get(n));
  assert.equal(read.timeErrorBound, timeErrorBound(samples, local));
  assert.ok(read.timeErrorBound >= 30 && read.timeErrorBound <= 250, `bound ${read.timeErrorBound} ms`);
  local += 901;
  assert.throws(() => clock.read(), (e) => e instanceof TimeError && e.code === 'E_NTS_UNREACHABLE', 'a sample older than maxAgeS is none');
  assert.equal(independent([{ operator: 'op-a', asn: UNMEASURED }, { operator: 'op-b', asn: 'AS1' }]), false);
  assert.equal(independent([{ operator: 'op-a', asn: 64501 }, { operator: 'op-b', asn: 64502 }]), true);
  // a synthetic table whose ASNs were not measured: no independence (E_NTS_INDEPENDENCE)
  const unmeasured = checkSourceTable([{ ...SRC, asn: UNMEASURED }, { name: 'b', host: 'b.example', operator: 'op-b', asn: UNMEASURED }]);
  const synth = liveClock({ policy, table: unmeasured });
  assert.throws(() => synth.clock.read(), (e) => e.code === 'E_NTS_INDEPENDENCE', 'an unmeasured ASN is no independence');
  // hotfix-011-b2: the demo table carries the measured ASNs (AS13335, AS680): it passes the independence check; without a sample
  // the reading is E_NTS_UNREACHABLE, never E_NTS_INDEPENDENCE
  assert.deepEqual(DEMO_NTS_SOURCES.map((s) => [s.operator, s.asn]), [['Cloudflare', 13335], ['PTB', 680]]);
  const demo = liveClock({ policy: new Map([['nts_sources', DEMO_NTS_SOURCES.map((s) => s.name)], ['max_time_error_bound', 250]]), table: checkSourceTable(DEMO_NTS_SOURCES) });
  assert.equal(independent(demo.sampler.sources), true);
  assert.throws(() => demo.clock.read(), (e) => e.code === 'E_NTS_UNREACHABLE', 'the demo table is independent; no sample yet');
  assert.throws(() => liveClock({ policy: new Map([['nts_sources', ['a', 'z']]]), table }), (e) => e.code === 'E_NTS_SOURCES' && /z/.test(e.message));
  for (const bad of [[], [{ name: 'a', host: '', operator: 'o', asn: 'x' }], [SRC, SRC], [{ ...SRC, port: 0 }], [{ ...SRC, asn: 0 }], [{ ...SRC, asn: '' }]]) assert.throws(() => checkSourceTable(bad), (e) => e.code === 'E_NTS_TABLE');
});

test('hotfix-011 sampler: refresh names a failed source and keeps the other; correctedNow is the local time plus the median offset, the local time without samples', async () => {
  const f = fakeServer({ offsetMs: 50, delays: [10] });
  let local = 1797781600;
  const sampler = new NtsSampler({ sources: [SRC, { name: 'down', host: 'down.example', operator: 'op-b', asn: 'AS2' }], burst: 1, gapMs: 0, now: () => local,
    ke: async (host) => { if (host === 'down.example') throw new NtsError('E_NTSKE_CONNECT', 'refused'); return f.ke(); }, exchange: f.exchange });
  assert.equal(sampler.correctedNow(), local);
  const r = await sampler.refresh();
  assert.deepEqual(r, { ok: 1, failed: ['down'] });
  assert.equal(sampler.errors.get('down'), 'E_NTSKE_CONNECT');
  local = sampler.latest.get('a').sampledAt;
  assert.ok(Math.abs(sampler.correctedNow() - (local + 0.05)) < 1e-3);
  const pt = processTime();
  assert.ok(Math.abs(pt.now() - Date.now() / 1000) < 2, 'without a sampler: the local clock');
  pt.attach(sampler);
  assert.equal(pt.now(), Math.floor(sampler.correctedNow()));
});

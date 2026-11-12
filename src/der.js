// Minimális DER-olvasó (ITU-T X.690 DER) az RFC 3161 / RFC 5652 időbélyeg-tokenhez: TLV, SEQUENCE, SET, INTEGER, OID,
// OCTET STRING, BIT STRING, BOOLEAN, NULL, GeneralizedTime, UTCTime, explicit és implicit tag. Csak olvasás; a nem DER
// alakot (határozatlan hossz, nem minimális hossz vagy tag-szám, nem minimális INTEGER, nem 00/FF BOOLEAN) elutasítja.

export class DerError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'DerError';
    this.code = code;
  }
}

const CLASSES = ['universal', 'application', 'context', 'private'];
export const TAG = Object.freeze({ BOOLEAN: 1, INTEGER: 2, BIT_STRING: 3, OCTET_STRING: 4, NULL: 5, OID: 6, UTF8String: 12, SEQUENCE: 16, SET: 17, PrintableString: 19, IA5String: 22, UTCTime: 23, GeneralizedTime: 24 });

function readHeader(b, off) {
  if (off >= b.length) throw new DerError('E_DER_TRUNCATED', 'hiányzó tag');
  const first = b[off];
  const cls = CLASSES[first >> 6];
  const constructed = (first & 0x20) !== 0;
  let tag = first & 0x1f;
  let p = off + 1;
  if (tag === 0x1f) {
    tag = 0;
    if (p >= b.length) throw new DerError('E_DER_TRUNCATED', 'hiányzó tag-szám');
    if (b[p] === 0x80) throw new DerError('E_DER_TAG', 'nem minimális tag-szám');
    for (;;) {
      if (p >= b.length) throw new DerError('E_DER_TRUNCATED', 'hiányzó tag-szám');
      const x = b[p++];
      tag = tag * 128 + (x & 0x7f);
      if (!Number.isSafeInteger(tag)) throw new DerError('E_DER_TAG', 'túl nagy tag-szám');
      if ((x & 0x80) === 0) break;
    }
    if (tag < 0x1f) throw new DerError('E_DER_TAG', 'a rövid alakú tag-szám hosszú alakban');
  }
  if (p >= b.length) throw new DerError('E_DER_TRUNCATED', 'hiányzó hossz');
  let len = b[p++];
  if (len === 0x80) throw new DerError('E_DER_INDEFINITE', 'határozatlan hossz (DER-ben tilos)');
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n > 6) throw new DerError('E_DER_LENGTH', 'túl hosszú hossz-mező');
    if (p + n > b.length) throw new DerError('E_DER_TRUNCATED', 'csonka hossz-mező');
    if (b[p] === 0) throw new DerError('E_DER_LENGTH', 'nem minimális hossz (vezető nulla)');
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + b[p++];
    if (len < 0x80) throw new DerError('E_DER_LENGTH', 'nem minimális hossz (rövid alak kellett volna)');
  }
  if (p + len > b.length) throw new DerError('E_DER_TRUNCATED', 'a tartalom túlnyúlik');
  return { cls, constructed, tag, start: off, valueStart: p, end: p + len };
}

function node(b, h) {
  const n = { cls: h.cls, constructed: h.constructed, tag: h.tag, bytes: b.subarray(h.start, h.end), value: b.subarray(h.valueStart, h.end) };
  if (h.constructed) {
    n.children = [];
    let off = h.valueStart;
    while (off < h.end) {
      const ch = readHeader(b.subarray(0, h.end), off);
      n.children.push(node(b, ch));
      off = ch.end;
    }
  }
  return n;
}

/** A bájtsor pontosan egy DER-elem; a fa a gyerekekkel. */
export function parse(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const h = readHeader(b, 0);
  if (h.end !== b.length) throw new DerError('E_DER_TRAILING', 'bájtok az elem után');
  return node(b, h);
}

/** Az elem osztályának, tag-számának és alakjának ellenőrzése. */
export function expect(n, tag, { cls = 'universal', constructed } = {}) {
  if (!n || n.cls !== cls || n.tag !== tag) throw new DerError('E_DER_UNEXPECTED', `várt ${cls} ${tag}, jött ${n ? `${n.cls} ${n.tag}` : 'semmi'}`);
  const c = constructed ?? (cls === 'universal' && (tag === TAG.SEQUENCE || tag === TAG.SET));
  if (n.constructed !== c) throw new DerError('E_DER_UNEXPECTED', `${cls} ${tag}: ${c ? 'összetett' : 'primitív'} alak kell`);
  return n;
}

export const sequence = (n) => expect(n, TAG.SEQUENCE).children;
export const set = (n) => expect(n, TAG.SET).children;

/** Explicit tag ([n] EXPLICIT): az egyetlen belső elem. */
export function explicit(n, number) {
  expect(n, number, { cls: 'context', constructed: true });
  if (n.children.length !== 1) throw new DerError('E_DER_UNEXPECTED', `[${number}] EXPLICIT: pontosan egy elem`);
  return n.children[0];
}

export function integer(n) {
  const v = expect(n, TAG.INTEGER).value;
  if (v.length === 0) throw new DerError('E_DER_INTEGER', 'üres INTEGER');
  if (v.length > 1 && ((v[0] === 0x00 && v[1] < 0x80) || (v[0] === 0xff && v[1] >= 0x80))) throw new DerError('E_DER_INTEGER', 'nem minimális INTEGER');
  let x = 0n;
  for (const byte of v) x = (x << 8n) | BigInt(byte);
  if (v[0] & 0x80) x -= 1n << BigInt(8 * v.length);
  return x;
}

export function oid(n) {
  const v = expect(n, TAG.OID).value;
  if (v.length === 0 || v[v.length - 1] & 0x80) throw new DerError('E_DER_OID', 'csonka OID');
  const arcs = [];
  let x = 0n;
  let first = true;
  for (let i = 0; i < v.length; i++) {
    if (x === 0n && v[i] === 0x80) throw new DerError('E_DER_OID', 'nem minimális OID-ív');
    x = (x << 7n) | BigInt(v[i] & 0x7f);
    if ((v[i] & 0x80) === 0) {
      if (first) {
        const a = x < 40n ? 0n : x < 80n ? 1n : 2n;
        arcs.push(a, x - 40n * a);
        first = false;
      } else arcs.push(x);
      x = 0n;
    }
  }
  return arcs.join('.');
}

export const octets = (n) => expect(n, TAG.OCTET_STRING).value;

export function bitString(n) {
  const v = expect(n, TAG.BIT_STRING).value;
  if (v.length === 0 || v[0] > 7 || (v.length === 1 && v[0] !== 0)) throw new DerError('E_DER_BITSTRING', 'hibás BIT STRING');
  if (v.length > 1 && v[0] && (v[v.length - 1] & ((1 << v[0]) - 1))) throw new DerError('E_DER_BITSTRING', 'a kitöltő bitek nem nullák');
  return { unused: v[0], bytes: v.subarray(1) };
}

export function boolean(n) {
  const v = expect(n, TAG.BOOLEAN).value;
  if (v.length !== 1 || (v[0] !== 0x00 && v[0] !== 0xff)) throw new DerError('E_DER_BOOLEAN', 'a DER BOOLEAN 00 vagy FF');
  return v[0] === 0xff;
}

export function nul(n) {
  if (expect(n, TAG.NULL).value.length !== 0) throw new DerError('E_DER_NULL', 'nem üres NULL');
  return null;
}

/** GeneralizedTime (DER: YYYYMMDDHHMMSS[.f]Z, záró nulla nélküli tört) vagy UTCTime → egész másodperc (Unix). */
export function time(n) {
  const s = Buffer.from(n.value).toString('latin1');
  let m;
  if (n.cls === 'universal' && n.tag === TAG.GeneralizedTime && !n.constructed) {
    m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d*[1-9]))?Z$/.exec(s);
  } else if (n.cls === 'universal' && n.tag === TAG.UTCTime && !n.constructed) {
    m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(s);
    if (m) m[1] = String(Number(m[1]) >= 50 ? 1900 + Number(m[1]) : 2000 + Number(m[1]));
  } else {
    throw new DerError('E_DER_UNEXPECTED', 'GeneralizedTime vagy UTCTime kell');
  }
  if (!m) throw new DerError('E_DER_TIME', `nem DER idő: ${s}`);
  const [y, mo, d, h, mi, se] = m.slice(1, 7).map(Number);
  const t = Date.UTC(y, mo - 1, d, h, mi, se);
  const back = new Date(t);
  if (back.getUTCMonth() !== mo - 1 || back.getUTCDate() !== d || h > 23 || mi > 59 || se > 59) throw new DerError('E_DER_TIME', `érvénytelen dátum: ${s}`);
  return Math.floor(t / 1000);
}

// TPM 2.0 serialization (TCG TPM 2.0 Library Part 2, big-endian): writer and reader for the commands and TPMS_ATTEST.
// The constants are the Part 2 tables (TPM_CC, TPM_RH, TPM_ST, TPM_ALG_ID, TPMA_NV, TPMA_OBJECT); their correctness is
// measured by the real TPM's (swtpm) response: for a wrong command code the TPM returns TPM_RC_COMMAND_CODE.

export const CC = Object.freeze({
  NV_UndefineSpace: 0x122, Clear: 0x126, NV_DefineSpace: 0x12a, CreatePrimary: 0x131, NV_Increment: 0x134, NV_Extend: 0x136,
  Startup: 0x144, Shutdown: 0x145, ActivateCredential: 0x147, NV_Read: 0x14e, PolicySecret: 0x151, Create: 0x153,
  Load: 0x157, FlushContext: 0x165, NV_ReadPublic: 0x169, ReadPublic: 0x173, StartAuthSession: 0x176, NV_Certify: 0x184,
});
export const RH = Object.freeze({ OWNER: 0x40000001, NULL: 0x40000007, PW: 0x40000009, LOCKOUT: 0x4000000a, ENDORSEMENT: 0x4000000b, PLATFORM: 0x4000000c });
export const ST = Object.freeze({ NO_SESSIONS: 0x8001, SESSIONS: 0x8002, ATTEST_NV: 0x8014 });
export const ALG = Object.freeze({ RSA: 0x0001, SHA256: 0x000b, AES: 0x0006, NULL: 0x0010, ECC: 0x0023, ECDSA: 0x0018, ECDH: 0x0019, ECDAA: 0x001a, CFB: 0x0043 });
export const ECC_NIST_P256 = 0x0003;
export const GENERATED_VALUE = 0xff544347;
export const SU = Object.freeze({ CLEAR: 0x0000, STATE: 0x0001 });
export const SE = Object.freeze({ POLICY: 0x01 });

/** TPMA_NV bits (Part 2 Table 233). */
export const NV = Object.freeze({
  OWNERWRITE: 1 << 1, AUTHWRITE: 1 << 2, OWNERREAD: 1 << 17, AUTHREAD: 1 << 18, NO_DA: 1 << 25, ORDERLY: 1 << 26,
  CLEAR_STCLEAR: 1 << 27, WRITTEN: 1 << 29,
});
export const NT = Object.freeze({ ORDINARY: 0, COUNTER: 1, BITS: 2, EXTEND: 4 });
export const ntOf = (attrs) => (attrs >>> 4) & 0xf;
export const withNt = (attrs, nt) => (attrs & ~0xf0) | (nt << 4);

/** TPMA_OBJECT bits (Part 2 Table 31). */
export const OBJ = Object.freeze({
  fixedTPM: 1 << 1, stClear: 1 << 2, fixedParent: 1 << 4, sensitiveDataOrigin: 1 << 5, userWithAuth: 1 << 6,
  adminWithPolicy: 1 << 7, noDA: 1 << 10, restricted: 1 << 16, decrypt: 1 << 17, sign: 1 << 18,
});

export class TpmError extends Error {
  constructor(rc, cc) {
    super(`TPM_RC 0x${rc.toString(16)} (command 0x${(cc ?? 0).toString(16)})`);
    this.name = 'TpmError';
    this.rc = rc;
    this.cc = cc;
  }
}

/**
 * issuer-sweep-1 (13): the value of an unsigned field of `bits` bits, or a RangeError (a value outside the width was masked before:
 * u8(256) wrote 0). A u64 takes a bigint too.
 */
function unsigned(name, v, bits) {
  const max = 2n ** BigInt(bits) - 1n;
  const ok = (typeof v === 'bigint' || Number.isSafeInteger(v)) && BigInt(v) >= 0n && BigInt(v) <= max;
  if (!ok) throw new RangeError(`Writer.${name}: ${String(v)} is not an integer from 0 to ${max}`);
  return v;
}

export class Writer {
  constructor() { this.parts = []; }
  u8(v) { this.parts.push(Buffer.from([unsigned('u8', v, 8)])); return this; }
  u16(v) { const b = Buffer.alloc(2); b.writeUInt16BE(unsigned('u16', v, 16)); this.parts.push(b); return this; }
  u32(v) { const b = Buffer.alloc(4); b.writeUInt32BE(unsigned('u32', v, 32)); this.parts.push(b); return this; }
  u64(v) { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(unsigned('u64', v, 64))); this.parts.push(b); return this; }
  raw(b) { this.parts.push(Buffer.from(b)); return this; }
  tpm2b(b) { this.u16(b.length); return this.raw(b); }
  bytes() { return new Uint8Array(Buffer.concat(this.parts)); }
}

export class Reader {
  constructor(b) { this.b = Buffer.from(b); this.i = 0; }
  need(n) { if (this.i + n > this.b.length) throw new Error('truncated TPM structure'); }
  u8() { this.need(1); return this.b[this.i++]; }
  u16() { this.need(2); const v = this.b.readUInt16BE(this.i); this.i += 2; return v; }
  u32() { this.need(4); const v = this.b.readUInt32BE(this.i); this.i += 4; return v; }
  u64() { this.need(8); const v = this.b.readBigUInt64BE(this.i); this.i += 8; return v; }
  raw(n) { this.need(n); const v = new Uint8Array(this.b.subarray(this.i, this.i + n)); this.i += n; return v; }
  tpm2b() { return this.raw(this.u16()); }
  rest() { return this.raw(this.b.length - this.i); }
  get done() { return this.i === this.b.length; }
}

/** Command: header (tag, size, code), handles, password or policy sessions, parameters. */
export function command(cc, { handles = [], sessions = null, params = new Uint8Array(0) }) {
  const body = new Writer();
  for (const h of handles) body.u32(h);
  if (sessions) {
    const area = new Writer();
    for (const s of sessions) {
      area.u32(s.handle).tpm2b(s.nonce ?? new Uint8Array(0)).u8(s.attributes ?? 0).tpm2b(s.hmac ?? new Uint8Array(0));
    }
    const a = area.bytes();
    body.u32(a.length).raw(a);
  }
  body.raw(params);
  const b = body.bytes();
  return new Writer().u16(sessions ? ST.SESSIONS : ST.NO_SESSIONS).u32(10 + b.length).u32(cc).raw(b).bytes();
}

export const pw = (auth = new Uint8Array(0)) => ({ handle: RH.PW, hmac: auth });

/** Response: TpmError on a TPM_RC error; otherwise { handles (the given count), params }. */
export function response(bytes, { cc, handleCount = 0, sessions = false }) {
  const r = new Reader(bytes);
  r.u16();
  const size = r.u32();
  const rc = r.u32();
  if (rc !== 0) throw new TpmError(rc, cc);
  if (size !== bytes.length) throw new Error('TPM response size mismatch');
  const handles = [];
  for (let i = 0; i < handleCount; i++) handles.push(r.u32());
  let params;
  if (sessions) { const n = r.u32(); params = r.raw(n); } else params = r.rest();
  return { handles, params };
}

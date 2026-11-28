// Covers: no CONF row; issuer-sweep-1 (13): the TPM structure writer (src/store/tpm/marshal.js Writer) writes only what fits its
// width: u8, u16, u32 and u64 refuse a value outside 0 … 2^n − 1 (or not an integer) with a RangeError instead of writing a
// masked one (u8(256) was one 0 byte, u32(2^32) four 0 bytes); the edge values are written big-endian. No TPM is needed.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Writer } from '../src/store/tpm/marshal.js';

const hex = (b) => Buffer.from(b).toString('hex');

test('issuer-sweep-1 (13) Writer u8, u16, u32, u64: a value outside the width or not an integer is a RangeError, not a masked write; the edge values are written', () => {
  const cases = [['u8', 8, 0xff], ['u16', 16, 0xffff], ['u32', 32, 0xffffffff], ['u64', 64, 2n ** 64n - 1n]];
  for (const [f, bits, max] of cases) {
    const over = typeof max === 'bigint' ? max + 1n : max + 1;
    for (const bad of [over, -1, 1.5, Number.NaN, '1']) {
      assert.throws(() => new Writer()[f](bad), (e) => e instanceof RangeError && new RegExp(`^Writer\\.${f}: ${String(bad).replace(/[.]/g, '\\.')} is not an integer from 0 to ${max}$`).test(e.message), `${f}(${String(bad)})`);
    }
    assert.equal(hex(new Writer()[f](max).bytes()), 'ff'.repeat(bits / 8));
    assert.equal(hex(new Writer()[f](0).bytes()), '00'.repeat(bits / 8));
  }
});

test('issuer-sweep-1 (13) parseAttest: a TPMS_ATTEST of an NV certificate with a byte after its structure is refused by name (it was ignored); the same structure without it parses', async () => {
  const { parseAttest } = await import('../src/store/tpm/attest.js');
  const { GENERATED_VALUE, ST } = await import('../src/store/tpm/marshal.js');
  const attest = new Writer().u32(GENERATED_VALUE).u16(ST.ATTEST_NV).tpm2b(new Uint8Array(34).fill(1)).tpm2b(new Uint8Array(32).fill(2))
    .u64(1000n).u32(1).u32(2).u8(1).u64(7n).tpm2b(new Uint8Array(34).fill(3)).u16(0).tpm2b(new Uint8Array(8).fill(4)).bytes();
  const ok = parseAttest(attest);
  assert.deepEqual([ok.magic, ok.type, ok.nv.offset, hex(ok.nv.nvContents)], [GENERATED_VALUE, ST.ATTEST_NV, 0, '04'.repeat(8)]);
  assert.throws(() => parseAttest(new Uint8Array([...attest, 0])), (e) => e.message === 'TPMS_ATTEST: 1 byte(s) after the structure');
});

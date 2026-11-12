// A kanári-blokklista (MIP-PROTO-15–18): a kibocsátó külön aláírt objektuma, a bejegyzések a kibocsátó HMAC-kulcsával
// képzett HMAC-ek a `package_digest`-en; a lista és a HMAC-kulcs a kibocsátónál marad, a tárba csak a lista hashe
// (`list_hash`, 2.2 `canary-list`) kerül.
import { createHmac, randomBytes } from 'node:crypto';
import { encode } from '../cbor.js';
import { digest } from '../digest.js';
import { signWith } from '../cose.js';
import { TYP, ISSUER_NAME } from './constants.js';

export class CanaryList {
  constructor({ hmacKey = new Uint8Array(randomBytes(32)) } = {}) {
    this.hmacKey = hmacKey;
    this.entries = [];
    this.payload = null;
    this.bytes = null;
  }

  mac(packageDigest) {
    return new Uint8Array(createHmac('sha256', this.hmacKey).update(packageDigest).digest());
  }

  /** Egyeztetés kizárólag a kibocsátónál (MIP-PROTO-16). */
  has(packageDigest) {
    const m = Buffer.from(this.mac(packageDigest));
    return this.entries.some((e) => Buffer.compare(Buffer.from(e), m) === 0);
  }

  /** A lista frissítése és aláírása; a hívó (a kibocsátó) ellenőrzi előtte, hogy a csomag nem használt (MIP-CONF-158). */
  update(packageDigests, signer, iat) {
    this.entries = packageDigests.map((p) => this.mac(p));
    this.payload = new Map([[1, ISSUER_NAME], [6, iat], ['entries', this.entries]]);
    const payloadBytes = encode(this.payload);
    this.bytes = signWith({ alg: signer.alg, kid: signer.kid, typ: TYP['canary-blocklist'], payload: payloadBytes }, signer.signRaw);
    return { listHash: digest('canary-list', payloadBytes), bytes: this.bytes };
  }

  get listHash() { return this.payload ? digest('canary-list', encode(this.payload)) : null; }
}

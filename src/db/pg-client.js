// Minimal PostgreSQL wire protocol client (protocol 3.0) for the DB adapter (MIP-DB), on top of `node:crypto` and the caller's Duplex
// transport, without new dependencies: startup, SCRAM-SHA-256 authentication (RFC 5802, RFC 7677; the PostgreSQL SASL flow), simple
// query, extended query with parameters (Parse/Bind/Describe/Execute/Sync), transactions with the server ReadyForQuery state, and the
// ErrorResponse fields (SQLSTATE). Values come in text format (the row diff compares byte-exact text). The client does not open the
// connection itself: the caller's `transport(host, port)` function provides the open Duplex before startup (src/db/transport.js,
// MIP-DB-15); without a transport there is no connection.
import { createHash, createHmac, pbkdf2Sync, randomBytes, timingSafeEqual } from 'node:crypto';

const PROTOCOL_3_0 = 196608;
const SCRAM = 'SCRAM-SHA-256';

export class PgError extends Error {
  /** @param fields the ErrorResponse fields by code letter (C: SQLSTATE, M: message, S: severity, D: detail) */
  constructor(fields) {
    super(`${fields.S ?? 'ERROR'} ${fields.C ?? '?????'}: ${fields.M ?? ''}`);
    this.name = 'PgError';
    this.code = fields.C ?? null;
    this.fields = fields;
  }
}

/** The client's own error (protocol, authentication, connection); `code` is the riftseal-side code. */
export class PgClientError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = 'PgClientError';
    this.code = code;
  }
}

const cstr = (s) => Buffer.concat([Buffer.from(s, 'utf8'), Buffer.from([0])]);
const i16 = (n) => { const b = Buffer.alloc(2); b.writeInt16BE(n); return b; };
const i32 = (n) => { const b = Buffer.alloc(4); b.writeInt32BE(n); return b; };

/** A frontend message: type byte, Int32 length (including itself), body. */
function msg(type, ...parts) {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from(type, 'ascii'), i32(body.length + 4), body]);
}

/** The ErrorResponse / NoticeResponse fields: (code letter, cstring)*, terminated by a zero byte. */
function fieldsOf(body) {
  const out = {};
  let i = 0;
  while (i < body.length && body[i] !== 0) {
    const code = String.fromCharCode(body[i]);
    const end = body.indexOf(0, i + 1);
    out[code] = body.subarray(i + 1, end).toString('utf8');
    i = end + 1;
  }
  return out;
}

/** RowDescription: the field names and type OIDs. */
function rowDescription(body) {
  const n = body.readInt16BE(0);
  const fields = [];
  let i = 2;
  for (let k = 0; k < n; k += 1) {
    const end = body.indexOf(0, i);
    const name = body.subarray(i, end).toString('utf8');
    i = end + 1;
    fields.push({ name, typeOid: body.readInt32BE(i + 6) });
    i += 18;
  }
  return fields;
}

/** DataRow: the column values as text, null for NULL. */
function dataRow(body) {
  const n = body.readInt16BE(0);
  const row = [];
  let i = 2;
  for (let k = 0; k < n; k += 1) {
    const len = body.readInt32BE(i);
    i += 4;
    if (len < 0) { row.push(null); continue; }
    row.push(body.subarray(i, i + len).toString('utf8'));
    i += len;
  }
  return row;
}

const hmac = (key, data) => createHmac('sha256', key).update(data).digest();
const sha256 = (data) => createHash('sha256').update(data).digest();
const xor = (a, b) => Buffer.from(a.map((x, i) => x ^ b[i]));

/** SCRAM-SHA-256 client side (RFC 5802 §3); the password is ASCII (without SASLprep). */
class Scram {
  constructor(password) {
    this.password = password;
    this.nonce = randomBytes(18).toString('base64');
    this.clientFirstBare = `n=,r=${this.nonce}`;
  }

  first() { return Buffer.from(`n,,${this.clientFirstBare}`, 'utf8'); }

  final(serverFirst) {
    const attrs = Object.fromEntries(serverFirst.split(',').map((kv) => [kv[0], kv.slice(2)]));
    if (!attrs.r?.startsWith(this.nonce) || !attrs.s || !Number.isSafeInteger(Number(attrs.i))) throw new PgClientError('E_PG_AUTH', 'malformed SCRAM server-first-message');
    const salted = pbkdf2Sync(this.password, Buffer.from(attrs.s, 'base64'), Number(attrs.i), 32, 'sha256');
    const clientKey = hmac(salted, 'Client Key');
    const withoutProof = `c=biws,r=${attrs.r}`;
    this.authMessage = `${this.clientFirstBare},${serverFirst},${withoutProof}`;
    this.serverKey = hmac(salted, 'Server Key');
    const proof = xor(clientKey, hmac(sha256(clientKey), this.authMessage));
    return Buffer.from(`${withoutProof},p=${proof.toString('base64')}`, 'utf8');
  }

  verify(serverFinal) {
    const v = serverFinal.startsWith('v=') ? Buffer.from(serverFinal.slice(2), 'base64') : Buffer.alloc(0);
    const want = hmac(this.serverKey, this.authMessage);
    if (v.length !== want.length || !timingSafeEqual(v, want)) throw new PgClientError('E_PG_AUTH', 'the server SCRAM signature does not match');
  }
}

export class PgClient {
  constructor(socket) {
    this.socket = socket;
    this.buf = Buffer.alloc(0);
    this.queue = [];
    this.waiters = [];
    this.closed = null;
    this.params = {};
    this.backendPid = null;
    this.txStatus = null;
    this.notices = [];
    this.notifications = [];
    socket.on('data', (d) => this.#onData(d));
    socket.on('error', (e) => this.#fail(new PgClientError('E_PG_CONNECTION', e.message)));
    socket.on('close', () => this.#fail(new PgClientError('E_PG_CONNECTION', 'the connection closed')));
  }

  /**
   * @param o { host, port, user, password, database, transport: (host, port, { connectTimeoutMs }) → Promise<Duplex>, connectTimeoutMs }
   * @returns {Promise<PgClient>} the authenticated client in ReadyForQuery state
   */
  static async connect({ host, port, user, password, database, transport, connectTimeoutMs = 10000 }) {
    if (typeof transport !== 'function') throw new PgClientError('E_DB_TRANSPORT', 'no transport (MIP-DB-15)');
    const socket = await transport(host, port, { connectTimeoutMs });
    const c = new PgClient(socket);
    try {
      await c.#startup({ user, password, database });
    } catch (e) {
      c.destroy();
      throw e;
    }
    return c;
  }

  #onData(d) {
    this.buf = Buffer.concat([this.buf, d]);
    while (this.buf.length >= 5) {
      const len = this.buf.readInt32BE(1);
      if (this.buf.length < len + 1) break;
      const m = { type: String.fromCharCode(this.buf[0]), body: this.buf.subarray(5, len + 1) };
      this.buf = this.buf.subarray(len + 1);
      if (m.type === 'N') { this.notices.push(fieldsOf(m.body)); continue; }
      // audit-9 (5): a NotificationResponse (LISTEN) is kept as { pid, channel, payload }; a ParameterDescription is skipped
      if (m.type === 'A') { const [channel, payload] = m.body.subarray(4).toString('utf8').split('\0'); this.notifications.push({ pid: m.body.readInt32BE(0), channel, payload }); continue; }
      if (m.type === 't') continue;
      if (m.type === 'S') { const [k, v] = m.body.toString('utf8').split('\0'); this.params[k] = v; continue; }
      const w = this.waiters.shift();
      if (w) w.ok(m); else this.queue.push(m);
    }
  }

  #fail(err) {
    if (this.closed) return;
    this.closed = err;
    for (const w of this.waiters.splice(0)) w.fail(err);
  }

  #next() {
    if (this.queue.length) return Promise.resolve(this.queue.shift());
    if (this.closed) return Promise.reject(this.closed);
    return new Promise((ok, fail) => this.waiters.push({ ok, fail }));
  }

  #send(...buffers) {
    if (this.closed) throw this.closed;
    this.socket.write(Buffer.concat(buffers));
  }

  async #startup({ user, password, database }) {
    const body = Buffer.concat([i32(PROTOCOL_3_0), cstr('user'), cstr(user), cstr('database'), cstr(database), cstr('application_name'), cstr('riftseal-db-adapter'), Buffer.from([0])]);
    this.socket.write(Buffer.concat([i32(body.length + 4), body]));
    let scram = null;
    for (;;) {
      const m = await this.#next();
      if (m.type === 'E') throw new PgError(fieldsOf(m.body));
      if (m.type === 'K') { this.backendPid = m.body.readInt32BE(0); continue; }
      if (m.type === 'Z') { this.txStatus = String.fromCharCode(m.body[0]); return; }
      if (m.type !== 'R') throw new PgClientError('E_PG_PROTOCOL', `unexpected message during startup: ${m.type}`);
      const code = m.body.readInt32BE(0);
      if (code === 0) continue;
      if (code === 10) {
        const mechs = m.body.subarray(4).toString('utf8').split('\0').filter(Boolean);
        if (!mechs.includes(SCRAM)) throw new PgClientError('E_PG_AUTH', `unsupported SASL mechanism: ${mechs.join(', ')}`);
        scram = new Scram(password);
        const first = scram.first();
        this.#send(msg('p', cstr(SCRAM), i32(first.length), first));
      } else if (code === 11 && scram) {
        this.#send(msg('p', scram.final(m.body.subarray(4).toString('utf8'))));
      } else if (code === 12 && scram) {
        scram.verify(m.body.subarray(4).toString('utf8'));
      } else {
        throw new PgClientError('E_PG_AUTH', `unsupported authentication (AuthenticationRequest ${code}); SCRAM-SHA-256 only`);
      }
    }
  }

  /** The messages up to ReadyForQuery; the first ErrorResponse is the error. @returns [{ command, fields, rows }] */
  async #collect({ dropResponse = false } = {}) {
    const results = [];
    let cur = { command: null, fields: [], rows: [] };
    let error = null;
    for (;;) {
      const m = await this.#next();
      switch (m.type) {
        case 'T': cur.fields = rowDescription(m.body); break;
        case 'D': cur.rows.push(dataRow(m.body)); break;
        case 'C': cur.command = m.body.subarray(0, m.body.length - 1).toString('utf8'); results.push(cur); cur = { command: null, fields: [], rows: [] }; break;
        case 'I': results.push({ command: null, fields: [], rows: [] }); break;
        case 'E': error ??= new PgError(fieldsOf(m.body)); break;
        case 'G': this.#send(msg('f', cstr('the DB adapter does not run COPY (MIP-DB-7)'))); break;
        case '1': case '2': case 'n': case 'H': case 'd': case 'c': case 's': break;
        case 'Z':
          this.txStatus = String.fromCharCode(m.body[0]);
          if (dropResponse) { this.destroy(); throw new PgClientError('E_PG_RESPONSE_LOST', 'the reply was lost (fault injection)'); }
          if (error) throw error;
          return results;
        default: throw new PgClientError('E_PG_PROTOCOL', `unexpected message: ${m.type}`);
      }
    }
  }

  /** Simple query (one or more statements). @returns [{ command, fields, rows }] */
  async simple(sql, o = {}) {
    this.#send(msg('Q', cstr(sql)));
    return this.#collect(o);
  }

  /**
   * Extended query for one statement, with text parameters (null: SQL NULL), an unnamed statement and portal.
   * @returns { command, fields, rows }
   */
  async query(sql, params = [], o = {}) {
    const values = params.map((v) => (v === null || v === undefined ? i32(-1) : (() => { const b = Buffer.from(String(v), 'utf8'); return Buffer.concat([i32(b.length), b]); })()));
    this.#send(
      msg('P', cstr(''), cstr(sql), i16(0)),
      msg('B', cstr(''), cstr(''), i16(0), i16(params.length), ...values, i16(0)),
      msg('D', Buffer.from('P', 'ascii'), cstr('')),
      msg('E', cstr(''), i32(0)),
      msg('S'),
    );
    const r = await this.#collect(o);
    return r[0] ?? { command: null, fields: [], rows: [] };
  }

  /** The rows as objects keyed by field name. */
  static objects(result) {
    return result.rows.map((row) => Object.fromEntries(result.fields.map((f, i) => [f.name, row[i]])));
  }

  async close() {
    if (this.closed) return;
    try { this.socket.end(msg('X')); } catch { /* already closed */ }
    this.closed = new PgClientError('E_PG_CONNECTION', 'the client is closed');
  }

  destroy() {
    this.socket.destroy();
    this.#fail(new PgClientError('E_PG_CONNECTION', 'the client was aborted'));
  }
}

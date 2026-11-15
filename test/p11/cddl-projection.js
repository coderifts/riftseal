// JSON projection of a CDDL object per MIP-SEAL-24, independent of the schema generator (src/fixtures/schemas.js): an integer
// map key becomes a decimal text key, a bstr becomes base64url text without padding (the length of `.size n` is ⌈4n/3⌉),
// everything else is the same. The input is the generated form of schemas/*.v1.cddl (one rule, one member per line); the output is
// the JSON Schema 2020-12 subset used by schemas/*.v1.schema.json. Test only (MIP-CONF-192).

const b64len = (n) => Math.ceil((n * 4) / 3);

/** The rules of a CDDL text: { name: { members: [{ key, optional, type }] } | { type } }. */
export function parseCddl(text) {
  const rules = {};
  const lines = text.split('\n').map((l) => l.replace(/\s+;.*$/, '').replace(/^;.*$/, '')).filter((l) => l.trim());
  for (let i = 0; i < lines.length; i += 1) {
    const head = /^([a-z0-9-]+) = (.*)$/.exec(lines[i]);
    if (!head) continue;
    if (head[2] !== '{') { rules[head[1]] = { type: head[2].trim() }; continue; }
    const members = [];
    for (i += 1; i < lines.length && lines[i].trim() !== '}'; i += 1) {
      const m = /^\s*(\? )?("([^"]+)"|-?\d+): (.*),$/.exec(lines[i]);
      if (!m) throw new Error(`unparsed CDDL line: ${lines[i]}`);
      members.push({ key: m[3] ?? m[2], optional: Boolean(m[1]), type: m[4].trim() });
    }
    rules[head[1]] = { members };
  }
  return rules;
}

/** Projection of a CDDL type. */
export function projectType(t, rules) {
  t = t.trim();
  let m;
  if ((m = /^\((.*) \/ null\)$/.exec(t))) return { anyOf: [projectType(m[1], rules), { type: 'null' }] };
  // MIP 1.2aq (U-163): the closed enum is a literal choice in CDDL, `enum` in the JSON projection
  if ((m = /^"([^"]*)"$/.exec(t))) return { type: 'string', enum: [m[1]] };
  if ((m = /^\(("[^"]*"(?: \/ "[^"]*")+)\)$/.exec(t))) return { type: 'string', enum: [...m[1].matchAll(/"([^"]*)"/g)].map((x) => x[1]) };
  if (t === 'tstr') return { type: 'string' };
  if (t === 'uint') return { type: 'integer', minimum: 0 };
  if (t === 'int') return { type: 'integer' };
  if (t === 'bool') return { type: 'boolean' };
  if (t === 'any') return {};
  if (t === 'nil' || t === 'null') return { type: 'null' };
  if (t === 'bstr' || /^bstr \.cbor /.test(t)) return { type: 'string', contentEncoding: 'base64url' };
  if ((m = /^bstr \.size (\d+)$/.exec(t))) return { type: 'string', contentEncoding: 'base64url', minLength: b64len(Number(m[1])), maxLength: b64len(Number(m[1])) };
  if ((m = /^bstr \.size \((\d+)\.\.\d+\)$/.exec(t))) return { type: 'string', contentEncoding: 'base64url', minLength: b64len(Number(m[1])) };
  if ((m = /^\[([*+]) (.*)\]$/.exec(t))) return { type: 'array', ...(m[1] === '+' ? { minItems: 1 } : {}), items: projectType(m[2], rules) };
  if (/^\{ \* \(tstr \/ int\) => any \}$/.test(t)) return { type: 'object' };
  if ((m = /^\{ \* tstr => (.*) \}$/.exec(t))) return { type: 'object', additionalProperties: projectType(m[1], rules) };
  if (/^-?\d+$/.test(t)) return { const: Number(t) };
  if (rules[t]?.members) return projectObject(rules[t], rules);
  if (rules[t]?.type) return projectType(rules[t].type, rules);
  throw new Error(`CDDL type cannot be projected: ${t}`);
}

/** Projection of a map rule: keys as text, the mandatory ones in `required`, no other key. */
export function projectObject(rule, rules) {
  const properties = {};
  for (const mem of rule.members) properties[String(mem.key)] = projectType(mem.type, rules);
  const required = rule.members.filter((x) => !x.optional).map((x) => String(x.key));
  return { type: 'object', properties, ...(required.length ? { required } : {}), additionalProperties: false };
}

/** Projection of the root rule (the first rule of the file). */
export function projectCddl(text) {
  const rules = parseCddl(text);
  return projectObject(rules[Object.keys(rules)[0]], rules);
}

/** The structural part of a JSON Schema (without the descriptive fields; `required` is a set, so it is sorted). */
export function structural(schema) {
  const { $schema: _s, $id: _i, title: _t, description: _d, ...rest } = schema;
  return normalize(rest);
}

/** Sorts the `required` lists everywhere (a set per JSON Schema). */
export function normalize(x) {
  if (Array.isArray(x)) return x.map(normalize);
  if (!x || typeof x !== 'object') return x;
  return Object.fromEntries(Object.entries(x).map(([k, v]) => [k, k === 'required' ? [...v].sort() : normalize(v)]));
}

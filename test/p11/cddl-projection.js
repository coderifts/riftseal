// A CDDL-objektum JSON-vetítése a MIP-SEAL-24 szabálya szerint, a sémagenerátortól (src/fixtures/schemas.js) függetlenül: az egész
// map-kulcs decimális szöveg-kulcs, a bstr base64url szöveg kitöltés nélkül (a `.size n` hossza ⌈4n/3⌉), minden más azonos. A
// bemenet a schemas/*.v1.cddl generált alakja (egy szabály soronként egy taggal); a kimenet a JSON Schema 2020-12 részhalmaza,
// amelyet a schemas/*.v1.schema.json használ. Csak teszt (MIP-CONF-192).

const b64len = (n) => Math.ceil((n * 4) / 3);

/** A CDDL-szöveg szabályai: { name: { members: [{ key, optional, type }] } | { type } }. */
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
      if (!m) throw new Error(`nem értelmezett CDDL-sor: ${lines[i]}`);
      members.push({ key: m[3] ?? m[2], optional: Boolean(m[1]), type: m[4].trim() });
    }
    rules[head[1]] = { members };
  }
  return rules;
}

/** Egy CDDL-típus vetítése. */
export function projectType(t, rules) {
  t = t.trim();
  let m;
  if ((m = /^\((.*) \/ null\)$/.exec(t))) return { anyOf: [projectType(m[1], rules), { type: 'null' }] };
  // MIP 1.2aq (U-163): a zárt enum literál-választék a CDDL-ben, `enum` a JSON-vetítésben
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
  throw new Error(`nem vetíthető CDDL-típus: ${t}`);
}

/** Egy map-szabály vetítése: a kulcsok szövegként, a kötelezők a `required`-ben, más kulcs nincs. */
export function projectObject(rule, rules) {
  const properties = {};
  for (const mem of rule.members) properties[String(mem.key)] = projectType(mem.type, rules);
  const required = rule.members.filter((x) => !x.optional).map((x) => String(x.key));
  return { type: 'object', properties, ...(required.length ? { required } : {}), additionalProperties: false };
}

/** A gyökérszabály (a fájl első szabálya) vetítése. */
export function projectCddl(text) {
  const rules = parseCddl(text);
  return projectObject(rules[Object.keys(rules)[0]], rules);
}

/** A JSON Schema szerkezeti része (a leíró mezők nélkül; a `required` halmaz, ezért rendezve). */
export function structural(schema) {
  const { $schema: _s, $id: _i, title: _t, description: _d, ...rest } = schema;
  return normalize(rest);
}

/** A `required` listák rendezése mindenütt (a JSON Schema szerint halmaz). */
export function normalize(x) {
  if (Array.isArray(x)) return x.map(normalize);
  if (!x || typeof x !== 'object') return x;
  return Object.fromEntries(Object.entries(x).map(([k, v]) => [k, k === 'required' ? [...v].sort() : normalize(v)]));
}

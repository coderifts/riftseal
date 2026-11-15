// Conformance of hook outcomes (MIP-GIT-3, MIP-CONF-783): exactly one of the two hooks writes the hook outcome (COMMITTED or
// REJECTED); only pre-receive writes REJECTED; next to a target-specific REJECTED of pre-receive, post-receive writes no outcome;
// resolving RECONCILING is a separate mutation of the store writer (`resolve`), not of the hook. Input is the HookService `writes` log:
// [{ jti, hook ('pre-receive' | 'post-receive' | 'reconcile' | 'resolve'), state, reason }].
export function hookConformance(writes) {
  const byJti = new Map();
  for (const w of writes) byJti.set(w.jti, [...(byJti.get(w.jti) ?? []), w]);
  const out = [];
  for (const [jti, ws] of byJti) {
    const post = ws.filter((w) => w.hook === 'post-receive');
    if (post.some((w) => w.state === 'REJECTED')) out.push({ jti, rule: 'MIP-GIT-3', detail: 'post-receive wrote REJECTED' });
    if (ws.some((w) => w.hook === 'pre-receive' && w.state === 'REJECTED') && post.length) out.push({ jti, rule: 'MIP-GIT-3', detail: 'post-receive also wrote an outcome next to the pre-receive REJECTED' });
    const outcomes = ws.filter((w) => ['pre-receive', 'post-receive'].includes(w.hook) && ['COMMITTED', 'REJECTED'].includes(w.state));
    if (outcomes.length > 1) out.push({ jti, rule: 'MIP-GIT-3', detail: `the hook outcome came from more than one write (${outcomes.map((w) => `${w.hook}:${w.state}`).join(', ')})` });
  }
  return out;
}

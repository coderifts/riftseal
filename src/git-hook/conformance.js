// A hook-kimenetek megfelelősége (MIP-GIT-3, MIP-CONF-783): a hook-kimenetet (COMMITTED vagy REJECTED) a két hook közül pontosan
// egy írja; REJECTED-et kizárólag a pre-receive ír; a pre-receive célspecifikus REJECTED-je mellett a post-receive nem ír kimenetet;
// a RECONCILING feloldása a tár írójának külön mutációja (`resolve`), nem a hooké. Bemenet a HookService `writes` naplója:
// [{ jti, hook ('pre-receive' | 'post-receive' | 'reconcile' | 'resolve'), state, reason }].
export function hookConformance(writes) {
  const byJti = new Map();
  for (const w of writes) byJti.set(w.jti, [...(byJti.get(w.jti) ?? []), w]);
  const out = [];
  for (const [jti, ws] of byJti) {
    const post = ws.filter((w) => w.hook === 'post-receive');
    if (post.some((w) => w.state === 'REJECTED')) out.push({ jti, rule: 'MIP-GIT-3', detail: 'a post-receive REJECTED-et írt' });
    if (ws.some((w) => w.hook === 'pre-receive' && w.state === 'REJECTED') && post.length) out.push({ jti, rule: 'MIP-GIT-3', detail: 'a pre-receive REJECTED-je mellett a post-receive is kimenetet írt' });
    const outcomes = ws.filter((w) => ['pre-receive', 'post-receive'].includes(w.hook) && ['COMMITTED', 'REJECTED'].includes(w.state));
    if (outcomes.length > 1) out.push({ jti, rule: 'MIP-GIT-3', detail: `a hook-kimenetet több írás adta (${outcomes.map((w) => `${w.hook}:${w.state}`).join(', ')})` });
  }
  return out;
}

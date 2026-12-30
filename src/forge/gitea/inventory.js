// gitea-gate-1 (MIP 1.2bd, MIP-FORGE-6): the Gitea gate's writer inventory, read with the bot user's token. The writers outside the
// executor (`writers_outside_executor_at_consumption`, MIP-GIT-23) are counted from the Gitea swagger's fields (29.0.0+dev-661):
//   collaborators whose permission (repoGetRepoPermissions) is write, admin or owner, the bot user excepted
//   teams (repoListTeams) whose permission is write, admin or owner
//   deploy keys (repoListKeys) with read_only false
//   the branch protection (repoGetBranchProtection): with enable_bypass_allowlist the bypass_allowlist_usernames and _teams (the docs:
//   "Let them bypass approvals, status checks and protected file rules when merging"); with enable_push and enable_push_whitelist the
//   push_whitelist_usernames and _teams, with enable_push and without the push allowlist every writer (already counted). The
//   field push_whitelist_deploy_keys is not read: a deploy key with read_only false is a writer above whatever that field says.
//   block_admin_merge_override false is one writer, the repository admins' merge override ("Remove the automatic bypass for repository admins")
// A read that fails is the state `unknown` (a transient refusal at the activation, as on the hosted path); a complete read is `clean`
// with the list of the writers it found, and INVENTORY_CLEAN needs 0 of them (so block_admin_merge_override true).
export const WRITE_PERMISSIONS = Object.freeze(['write', 'admin', 'owner']);

/** The writers named in a branch protection object (the keys of the list). */
export function protectionWriters(p) {
  const out = [];
  const names = (v) => (Array.isArray(v) ? v.filter((x) => typeof x === 'string') : []);
  if (p?.enable_bypass_allowlist === true) {
    for (const u of names(p.bypass_allowlist_usernames)) out.push(`bypass_user:${u}`);
    for (const t of names(p.bypass_allowlist_teams)) out.push(`bypass_team:${t}`);
  }
  if (p?.enable_push === true && p?.enable_push_whitelist === true) {
    for (const u of names(p.push_whitelist_usernames)) out.push(`push_user:${u}`);
    for (const t of names(p.push_whitelist_teams)) out.push(`push_team:${t}`);
  }
  if (p?.block_admin_merge_override !== true) out.push('admin_merge_override');
  return out;
}

/**
 * @param client the GiteaClient @param o { branch, botLogin } @returns { state: 'clean', writers: [key], protection } or
 *   { state: 'unknown', error }
 */
export async function readInventory(client, { branch, botLogin }) {
  try {
    const protection = await client.protection(branch);
    const writers = [];
    for (const u of await client.collaborators()) {
      const login = u?.login;
      if (typeof login !== 'string' || login === botLogin) continue;
      const p = await client.permission(login);
      if (WRITE_PERMISSIONS.includes(p?.permission)) writers.push(`collaborator:${login}`);
    }
    const teams = await client.teams();
    if (!Array.isArray(teams)) throw new Error('the teams are not a list');
    for (const t of teams) if (WRITE_PERMISSIONS.includes(t?.permission)) writers.push(`team:${t.name ?? t.id}`);
    for (const k of await client.keys()) if (k?.read_only === false) writers.push(`deploy_key:${k.id}`);
    for (const w of protectionWriters(protection)) if (!(w === `push_user:${botLogin}` || w === `bypass_user:${botLogin}`)) writers.push(w);
    return { state: 'clean', writers: [...new Set(writers)].sort(), protection };
  } catch (e) {
    return { state: 'unknown', error: e.message };
  }
}

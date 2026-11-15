// Writer inventory continuity as a measurement (MIP-MEAS-8): every summary carries the number of writers that appeared since the
// previous inventory. The input is the writer list of the MIP-GIT-28/29 inventory (src/issuer/github/inventory.js `writerList`: `collaborator:…`, `app:…`, `key:…`).

/** One summary: the number of writers and those that appeared since the previous inventory (sorted). */
export function inventorySummary(previous, current, { at }) {
  const prev = new Set(previous ?? []);
  const appeared = [...new Set(current)].filter((w) => !prev.has(w)).sort();
  return { at, writers: new Set(current).size, new_writers_since_previous: appeared.length, appeared };
}

/** Over a series of summaries: whether each carries the number, and whether it equals the difference of the two inventories. @returns [{ code, index, detail }] */
export function continuityIssues(summaries) {
  const out = [];
  summaries.forEach((s, index) => {
    if (!Number.isSafeInteger(s.new_writers_since_previous)) out.push({ code: 'E_MEAS_CONTINUITY', index, detail: 'the summary does not carry the number of writers that appeared since the previous inventory' });
    else if (Array.isArray(s.appeared) && s.appeared.length !== s.new_writers_since_previous) out.push({ code: 'E_MEAS_CONTINUITY', index, detail: 'the number does not match the list of appeared writers' });
  });
  return out;
}

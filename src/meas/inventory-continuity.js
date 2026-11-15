// Az író-leltár folytonossága mint mérés (MIP-MEAS-8): minden összesítő az előző leltár óta megjelent írók számát hordozza. A
// bemenet a MIP-GIT-28/29 leltár író-listája (src/issuer/github/inventory.js `writerList`: `collaborator:…`, `app:…`, `key:…`).

/** Egy összesítő: az írók száma és az előző leltár óta megjelentek (sorrendben). */
export function inventorySummary(previous, current, { at }) {
  const prev = new Set(previous ?? []);
  const appeared = [...new Set(current)].filter((w) => !prev.has(w)).sort();
  return { at, writers: new Set(current).size, new_writers_since_previous: appeared.length, appeared };
}

/** Az összesítők sorozatából: mindegyik hordozza-e a számot, és az egyezik-e a két leltár különbségével. @returns [{ code, index, detail }] */
export function continuityIssues(summaries) {
  const out = [];
  summaries.forEach((s, index) => {
    if (!Number.isSafeInteger(s.new_writers_since_previous)) out.push({ code: 'E_MEAS_CONTINUITY', index, detail: 'az összesítő nem hordozza az előző leltár óta megjelent írók számát' });
    else if (Array.isArray(s.appeared) && s.appeared.length !== s.new_writers_since_previous) out.push({ code: 'E_MEAS_CONTINUITY', index, detail: 'a szám nem a megjelent írók listájáé' });
  });
  return out;
}

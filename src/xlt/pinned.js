// The translator registry pinned by the owner (MIP-XLT-9): the built-in translators and any translator loaded from its measured
// module (TranslatorRegistry.load, MIP-XLT-15), admitted only if its hash is on the `translator_digests` list of the owner-signed
// policy or mandate. One helper for every side that renders a binding: the approver (src/approver/approval.js) and the issuer of the
// hosted runtime (src/issuer/github/runtime.js), so both admit exactly the same translators.
import { BUILTINS, TranslatorRegistry } from './registry.js';

/** @param o { policy, mandate (the verified payloads), translators (loaded, outside the built-ins), schemaPins } */
export function pinnedRegistry({ policy, mandate, translators = [], schemaPins = [] }) {
  return new TranslatorRegistry({ signed: [policy, mandate], builtins: [...BUILTINS, ...translators], schemaPins });
}

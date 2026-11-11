# RiftSeal

A RiftSeal a hatásengedélyező referencia-implementációja: a verifierrel kezd (P1), és a MIP-et követi. A normatív forrás a MIP (`spec/mip/riftseal-mip-v1.2ai.md`); ahol a kód és a MIP eltér, a MIP áll, és az eltérés hiba. A terv a `spec/plan/`-ban, a MIP generátora a `spec/mip/generator/`-ban van. Futtatás Node 20-tól, futásidejű függőség nélkül: `npm run lint` (ESLint, figyelmeztetés nélkül) és `npm test` (`node:test`).

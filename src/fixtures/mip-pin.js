// A MIP-pin: a fixture-generátor és a tesztek ezt a MIP-fájlt olvassák, és a vektorok `source` mezője ezt nevezi.
export const MIP_FILE = 'spec/mip/riftseal-mip-v1.2ao.md';
export const MIP_SHA256 = '0454f512cb89de9fdd7f2a7717ce9480d8e31019b082639ffaabae5743301dd5';
// MIP 1.2ap: a CONF-lefedettség és az 1.2ap új objektumai (SealRequest, hook-config) ehhez mérnek; a meglévő golden vektorok
// forrása a fenti 1.2ao pin marad (a vektorok bájtra változatlanok).
export const MIP_NEXT_FILE = 'spec/mip/riftseal-mip-v1.2ap.md';
export const MIP_NEXT_SHA256 = '3b8e8c2a8da8b75e736ff9d364802c7db746822141f88ce72f032e19e4ec2bfc';
// MIP 1.2aq: a CONF-lefedettség, a sémák (schemas/, a verifier 2.1 payload-sémája) és a meta-teszt ehhez mérnek; a golden vektorok
// forrása a fenti 1.2ao, illetve 1.2ap pin marad (bájtra változatlanok).
export const MIP_AQ_FILE = 'spec/mip/riftseal-mip-v1.2aq.md';
export const MIP_AQ_SHA256 = 'aba06e45bcece805383ee3f7f40240d3f02dd7ea34cc5e32a4ff5beddc4371ae';
export const MIP_AQ_REVIEW_SHA256 = 'd43e5d6e2f99a71eb5259af22b926ce2b798ae4e67462ec30db1df166fba9727';

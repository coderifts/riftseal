// The MIP pin: the fixture generator and the tests read this MIP file, and the vectors' `source` field names it.
export const MIP_FILE = 'spec/mip/riftseal-mip-v1.2ao.md';
export const MIP_SHA256 = '0454f512cb89de9fdd7f2a7717ce9480d8e31019b082639ffaabae5743301dd5';
// MIP 1.2ap: CONF coverage and the new 1.2ap objects (SealRequest, hook-config) measure against this; the source of the
// existing golden vectors stays the 1.2ao pin above (the vectors are byte-identical).
export const MIP_NEXT_FILE = 'spec/mip/riftseal-mip-v1.2ap.md';
export const MIP_NEXT_SHA256 = '3b8e8c2a8da8b75e736ff9d364802c7db746822141f88ce72f032e19e4ec2bfc';
// MIP 1.2aq: CONF coverage, the schemas (schemas/, the verifier's 2.1 payload schema) and the meta test measure against this;
// the source of the golden vectors stays the 1.2ao or 1.2ap pin above (byte-identical).
export const MIP_AQ_FILE = 'spec/mip/riftseal-mip-v1.2aq.md';
export const MIP_AQ_SHA256 = 'aba06e45bcece805383ee3f7f40240d3f02dd7ea34cc5e32a4ff5beddc4371ae';
export const MIP_AQ_REVIEW_SHA256 = 'd43e5d6e2f99a71eb5259af22b926ce2b798ae4e67462ec30db1df166fba9727';

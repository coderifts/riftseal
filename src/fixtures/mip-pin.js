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
// MIP 1.2ar: the English edition of 1.2aq, generated from spec/mip/generator/base12ar.md (changes12ar.py). The schemas, the
// verifier 2.1 schema, the CONF coverage, the known CONF id module and the P11 meta test read it; there is no review copy.
export const MIP_AR_FILE = 'spec/mip/riftseal-mip-v1.2ar.md';
export const MIP_AR_SHA256 = 'ca40ca18314b2b5964d5e4a1835c5df1fe2ae0f36e59444e1d4a733a430450f7';
// MIP 1.2as: the first release on the English base (changes12as.py over 1.2ar), the default layer of the generator until schema-4. The schemas,
// the verifier 2.1 schema, the CONF coverage, the known CONF id module and the P11 meta test read it; the 1.2ar pin above stays
// the reproduction target of MIP_LAYER=12ar and the English side of test/mip-12ar-equivalence.test.js (frozen on 1.2aq ↔ 1.2ar).
export const MIP_AS_FILE = 'spec/mip/riftseal-mip-v1.2as.md';
export const MIP_AS_SHA256 = 'f8cc5057be83e91b4b31376aa2acf849c07a9961a9cd8a0e05df738d830ed73b';
// MIP 1.2at (schema-4): the owner key rotation (changes12at.py over 1.2as), the base of the 1.2au layer. The schemas, the
// verifier 2.1 schema (its table version 1.2at), the CONF coverage, the known CONF id module, the consume vector and the P11 meta test
// read it; the 1.2as pin above stays the reproduction target of MIP_LAYER=12as and the source of the 1.2as table.
export const MIP_AT_FILE = 'spec/mip/riftseal-mip-v1.2at.md';
export const MIP_AT_SHA256 = 'de9677ad8e30905689c7ff54a7244bb00771725b6a3bf7168cd10cae5ab2728a';
// MIP 1.2au (hotfix-011-b2): the annex 18 regeneration only (changes12au.py over 1.2at, the 1.2at annex frozen), the default layer
// of the generator until semakor-a-1. The P11 meta test (MIP-CONF-385, MIP-CONF-855) and the README numbers read it; every other consumer stays on
// 1.2at (the 2.1 field table and spec_version 1.2at, the CONF coverage, the known CONF id module, the golden vectors), whose pin
// above is the reproduction target of MIP_LAYER=12at.
export const MIP_AU_FILE = 'spec/mip/riftseal-mip-v1.2au.md';
export const MIP_AU_SHA256 = 'd2d6381d70d8498d61b77e734a353f3840ff972c5236ef505ab436f4eda09dc7';
// MIP 1.2av (semakor-a-1, semakor-a-2): the sémakör A series (changes12av.py over 1.2au, the 1.2au annex frozen), the default
// layer of the generator until semakor-b-1. The P11 meta test (MIP-CONF-385, MIP-CONF-855, P13), the CONF coverage and the known CONF id module read
// it (semakor-a-2: MIP-CONF-899…903); the README rule row stays on 1.2au, whose pin above is the reproduction target of
// MIP_LAYER=12au; the 2.1 field tables, the 5.1 schema table and the golden vectors stay on 1.2at.
export const MIP_AV_FILE = 'spec/mip/riftseal-mip-v1.2av.md';
export const MIP_AV_SHA256 = '39cf1be3e1b72bfac03b580149b3edea99f891fb70b8d9a6ed94a6f59408e971';
// MIP 1.2aw (semakor-b-1): the empty layer of the sémakör B series (changes12aw.py over 1.2av, the 1.2av annex frozen), the
// default layer of the generator until t6b-sidecar-f1. The P11 meta test (MIP-CONF-385, MIP-CONF-855) reads it; since release-030-prep the CONF coverage,
// the known CONF id module, the README numbers and the 5.1 table reader read it too (the edition 0.3.0 implements); the 2.1 field
// tables keep their table version 1.2av (TABLE_SOURCES), and the 1.2av pin above is the reproduction target of MIP_LAYER=12av.
export const MIP_AW_FILE = 'spec/mip/riftseal-mip-v1.2aw.md';
export const MIP_AW_SHA256 = 'bf2b11cf5346910d820b16a1167e5ac2b108c26c711874636477cb8110d0790a';
// MIP 1.2ax (t6b-sidecar-f1): the evidence sidecar layer (changes12ax.py over 1.2aw, the 1.2aw annex frozen), the default layer of
// the generator until fix-041: MIP-PROTO-51, MIP-GIT-31 and MIP-CONF-927…931. The P11 meta test, the CONF coverage, the known CONF id module, the
// README numbers and the 5.1 table reader read it; the 1.2aw pin above is the reproduction target of MIP_LAYER=12aw. From 0.4.0 on
// the README and the package name 1.2ax, and the 12aw layer stays the frozen reproduction target.
export const MIP_AX_FILE = 'spec/mip/riftseal-mip-v1.2ax.md';
export const MIP_AX_SHA256 = '96219c0e8396832d37d9221c70ac0c283c9274dcf2d979094b7b75ee87743836';
// MIP 1.2ay (fix-041): the fix layer (changes12ay.py over 1.2ax, the 1.2ax annex frozen from the v0.4.0 tag), the default layer of the
// generator until deploy-gate-1: the MIP-VER-34 and MIP-DEF-23 sentences and MIP-CONF-942…946. The P11 meta test, the CONF coverage, the known CONF id
// module, the README numbers and the 5.1 table reader read it; the 1.2ax pin above is the reproduction target of MIP_LAYER=12ax. From
// 0.4.1 on the README "Implements MIP" line and the package name 1.2ay.
export const MIP_AY_FILE = 'spec/mip/riftseal-mip-v1.2ay.md';
export const MIP_AY_SHA256 = '8b82c0ecb981c01951141d77867c75a4cfdb6ddaa5a57f6d994b9a4092243371';
// MIP 1.2az (deploy-gate-1): the deployment gate layer (changes12az.py over 1.2ay, the 1.2ay annex frozen from the v0.4.1 tag), the
// default layer of the generator until fix-050: MIP-GIT-32…37, U-223 and MIP-CONF-947…956. The P11 meta test, the CONF coverage, the known CONF id
// module, the README numbers and the 5.1 table reader read it; the 1.2ay pin above is the reproduction target of MIP_LAYER=12ay. From
// 0.5.0 on the README "Implements MIP" line and the package name 1.2az.
export const MIP_AZ_FILE = 'spec/mip/riftseal-mip-v1.2az.md';
export const MIP_AZ_SHA256 = '815d6475e1eb6c41c6364ecd01b08bc13663b5a1d47f26ca35c690cc590e7dd2';
// MIP 1.2ba (fix-050): the fix layer (changes12ba.py over 1.2az, the 1.2az annex frozen from the v0.5.0 tag), the default layer of the
// generator until hook-gate-1: the deployment gate's sentences of MIP-GIT-32, 34, 35 and 37, MIP-PROTO-46 and MIP-DEF-23, U-224 and MIP-CONF-957…967. The
// P11 meta test, the CONF coverage, the known CONF id module, the README numbers and the 5.1 table reader read it; the 1.2az pin above
// is the reproduction target of MIP_LAYER=12az. From 0.5.1 on the README "Implements MIP" line and the package name 1.2ba.
export const MIP_BA_FILE = 'spec/mip/riftseal-mip-v1.2ba.md';
export const MIP_BA_SHA256 = '2da5f7c4a41d4463f1d1a9698bde2872c81e6fafc794e87714a839a9fe4a82f4';
// MIP 1.2bb (hook-gate-1): the hook gate layer (changes12bb.py over 1.2ba, the 1.2ba annex frozen from the v0.5.1 tag), the default layer
// of the generator until fix-060: the area HOOK (section 6.1, MIP-HOOK-1…9), the hook target of MIP-OBJ-40 and MIP-PROTO-46, MIP-DEF-19, the review
// sentences of MIP-GIT-32 and 35, U-225, U-226, U-227 and MIP-CONF-968…994 (hook-gate-2: 989…994 and U-227 in the same layer). The P11 meta test, the CONF coverage, the known CONF id module, the
// README numbers and the 5.1 table reader read it; the 1.2ba pin above is the reproduction target of MIP_LAYER=12ba. The README
// "Implements MIP" line and the package name 1.2bb from 0.6.0 on.
export const MIP_BB_FILE = 'spec/mip/riftseal-mip-v1.2bb.md';
export const MIP_BB_SHA256 = 'e8e5de4e21bcc95c345c6dee9260eab0facd7788e8b8fb3e0b85a24193baa579';
// MIP 1.2bc (fix-060): the fixes of the 0.6.1 round (changes12bc.py over 1.2bb, the 1.2bb annex frozen from the v0.6.0 tag), the default
// layer of the generator until gitea-gate-1: MIP-HOOK-4, MIP-HOOK-5, MIP-HOOK-7 and MIP-PROTO-46 (review-060), U-228, U-229 and MIP-CONF-995…1006. The P11
// meta test, the CONF coverage, the known CONF id module, the README numbers and the 5.1 table reader read it; the 1.2bb pin above is
// the reproduction target of MIP_LAYER=12bb. From 0.6.1 to the 0.7.0 release the README "Implements MIP" line and the package named 1.2bc.
export const MIP_BC_FILE = 'spec/mip/riftseal-mip-v1.2bc.md';
export const MIP_BC_SHA256 = '4aefee6708f58625ca473235c63bebddfcf6d8d3b20e95ec4b5d3a1b0a95b32b';
// MIP 1.2bd (gitea-gate-1): the Gitea required status check gate (changes12bd.py over 1.2bc, the 1.2bc annex frozen from the v0.6.1
// tag; the default layer of the generator until tool-gate-1): MIP-FORGE-1…MIP-FORGE-8 (section 6.2), MIP-HOOK-4 and MIP-HOOK-5 (review-061), U-230,
// U-231, U-232 and MIP-CONF-1007…1026. The P11 meta test, the CONF coverage, the known CONF id module, the README numbers and the 5.1
// table reader read it; the 1.2bc pin above is the reproduction target of MIP_LAYER=12bc. From 0.7.0 on the README "Implements MIP"
// line and the package name 1.2bd.
export const MIP_BD_FILE = 'spec/mip/riftseal-mip-v1.2bd.md';
export const MIP_BD_SHA256 = '0e054701bb9937876739bbeae6938dcbdba860771fe193c349a68641b9c7ff6a';
// MIP 1.2be (tool-gate-1): the MCP tool gate (changes12be.py over 1.2bd, the 1.2bd annex frozen from the v0.7.0 tag), the default layer
// of the generator until fix-080: MIP-TOOL-1…MIP-TOOL-8 (section 6.3), the tool target of MIP-OBJ-40 and MIP-PROTO-46, MIP-WIRE-2, MIP-FORGE-3,
// MIP-FORGE-4 and MIP-FORGE-7 (review-070), U-233…U-238 and MIP-CONF-1027…1054 (tool-gate-2: 1049…1053, release-080-prep: 1054). The P11 meta test, the CONF coverage, the known CONF
// id module, the README numbers and the 5.1 table reader read it; the 1.2bd pin above is the reproduction target of MIP_LAYER=12bd. The
// README "Implements MIP" line and the package description named 1.2be in 0.8.0.
export const MIP_BE_FILE = 'spec/mip/riftseal-mip-v1.2be.md';
export const MIP_BE_SHA256 = '81f289f5dbc9006d66537a032bde11d9e80bd461f0afad2ee98700b537eec96d';
// MIP 1.2bf (fix-080): the wording of the tool gate's rules after the review of 0.8.0 (changes12bf.py over 1.2be, the 1.2be annex frozen
// from the v0.8.0 tag), the default layer of the generator until fix-081: MIP-TOOL-4, MIP-TOOL-5, MIP-TOOL-7, MIP-TOOL-8, U-239 and
// MIP-CONF-1055…1066, no new rule. The P11 meta test, the CONF coverage, the known CONF id module, the README numbers and the 5.1 table
// reader read it; the 1.2be pin above is the reproduction target of MIP_LAYER=12be. The README "Implements MIP" line and the package
// description named 1.2bf in 0.8.1.
export const MIP_BF_FILE = 'spec/mip/riftseal-mip-v1.2bf.md';
export const MIP_BF_SHA256 = 'b8c2651c44e4bbea3ba410b9c5b67ed973155dec63aced1ad5f98af5cc2f3615';
// MIP 1.2bg (fix-081): the window of a gate's Permit and what a failed record write leaves (changes12bg.py over 1.2bf, the 1.2bf annex
// frozen from the v0.8.1 tag), the default layer of the generator until fix-082: MIP-GIT-34, MIP-GIT-35, MIP-HOOK-4, MIP-HOOK-5, MIP-FORGE-4,
// MIP-TOOL-4, MIP-TOOL-5, MIP-TOOL-7, U-239, U-240 and MIP-CONF-1067…1085, no new rule. The P11 meta test, the CONF coverage, the known
// CONF id module, the README numbers and the 5.1 table reader read it; the 1.2bf pin above is the reproduction target of MIP_LAYER=12bf.
// The README "Implements MIP" line and the package description named 1.2bg in 0.8.2.
export const MIP_BG_FILE = 'spec/mip/riftseal-mip-v1.2bg.md';
export const MIP_BG_SHA256 = '7ddc23b05d462e58a1046baa71583f615696ae05085029b2a8ab80624ea19ae4';
// MIP 1.2bh (fix-082): the renewal of the key status snapshot and the items of review-082 (changes12bh.py over 1.2bg, the 1.2bg annex
// frozen from the v0.8.2 tag), the default layer of the generator until fix-083: MIP-PROTO-21, MIP-GIT-3, MIP-GIT-35, MIP-HOOK-4, MIP-FORGE-4,
// MIP-TOOL-5, U-240, U-241 and MIP-CONF-1086…1103, no new rule. The P11 meta test, the CONF coverage, the known CONF id module, the
// README numbers and the 5.1 table reader read it; the 1.2bg pin above is the reproduction target of MIP_LAYER=12bg. The README
// "Implements MIP" line and the package description named 1.2bh in 0.8.3.
export const MIP_BH_FILE = 'spec/mip/riftseal-mip-v1.2bh.md';
export const MIP_BH_SHA256 = '5dfd12ff389703be4e48fa1d42acef007fc286d60fc655e30fc49bf91ec2ecc5';
// MIP 1.2bi (fix-083, fix-084, release-084-prep): the two chains of key status snapshots, the items of review-083 and review-084 and what
// fix-084 left open (changes12bi.py over 1.2bh, the 1.2bh annex
// frozen from the v0.8.3 tag), the default layer of the generator until gate-provision-1: MIP-VER-19, MIP-PROTO-21, MIP-GIT-3, MIP-FORGE-3, MIP-FORGE-4,
// MIP-TOOL-5, the 2.3 row of POST /v1/countersign, U-242, U-243, U-244 and MIP-CONF-1104…1129, no new rule. The P11 meta test, the CONF coverage, the
// known CONF id module, the README numbers and the 5.1 table reader read it; the 1.2bh pin above is the reproduction target of
// MIP_LAYER=12bh. The README "Implements MIP" line and the package description named 1.2bi in 0.8.4.
export const MIP_BI_FILE = 'spec/mip/riftseal-mip-v1.2bi.md';
export const MIP_BI_SHA256 = '1f3bc29f02f1db6c06065d115744f86e89173f12db5316ce02c203054802046d';
// MIP 1.2bj (gate-provision-1, release-085-prep): the setting up of the hook gate and the tool gate with the released commands, the anchor in the verifier's
// output and in the log (changes12bj.py over 1.2bi, the 1.2bi annex frozen from the v0.8.4 tag), the default layer of the generator:
// MIP-HOOK-4, MIP-HOOK-5, MIP-HOOK-7, MIP-TOOL-1, MIP-TOOL-7, MIP-DIV-21, MIP-PROTO-43, MIP-PROTO-50, MIP-VER-29, the 5.1 table, U-245, U-246 and
// MIP-CONF-1130…1141, no new rule. The P11 meta test, the CONF coverage, the known CONF id module, the README numbers and the 5.1 table
// reader read it; the 1.2bi pin above is the reproduction target of MIP_LAYER=12bi. The README "Implements MIP" line and
// the package description name 1.2bj.
export const MIP_BJ_FILE = 'spec/mip/riftseal-mip-v1.2bj.md';
export const MIP_BJ_SHA256 = '752a9b90247d97dcda3e95e482f95de59d44f1a8970b033dd5c03234223c6cc9';

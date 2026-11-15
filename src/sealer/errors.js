// A lezáró hibái. A SealError a csomag lezárásának hibája (a src/executor/package.js újraexportálja, a hívók onnan
// importálják); a PreSealError a pre-seal checker strukturált hibája (MIP-SEAL-17): a MIP a lezáró szabályaihoz kódot nem ad,
// ezért a kód a MIP-PROTO-8 legközelebbi kódja (E_PRECONDITION_FAILED), a `rule` a mért MIP-szabály, a `fieldPath` a hibás
// mező útja a csomagban vagy a lezárási kérésben. A só-ismétlés a meglévő E_SALT_REPEAT kódot tartja (MIP-OBJ-8).
// MIP 1.2ap U-82 (MIP-PROTO-8): a lezáró pre-seal elutasításának kódja E_SEAL_REJECTED, a `rule` mezővel (korábban a
// legközelebbi E_PRECONDITION_FAILED)
export const PRE_SEAL_CODE = 'E_SEAL_REJECTED';

export class SealError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = 'SealError';
    this.code = code;
  }
}

export class PreSealError extends SealError {
  constructor(rule, fieldPath, message, code = PRE_SEAL_CODE) {
    super(code, `${message} (${rule}${fieldPath ? `, ${fieldPath}` : ''})`);
    this.name = 'PreSealError';
    this.rule = rule;
    this.fieldPath = fieldPath;
  }
}

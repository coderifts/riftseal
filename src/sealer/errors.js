// Sealer errors. SealError is a package sealing error (re-exported by src/executor/package.js; callers import it from
// there); PreSealError is the structured error of the pre-seal checker (MIP-SEAL-17): the MIP gives no code for the sealer
// rules, so the code is the closest MIP-PROTO-8 code (E_PRECONDITION_FAILED), `rule` is the checked MIP rule, `fieldPath`
// is the path of the faulty field in the package or the seal request. Salt repetition keeps the existing E_SALT_REPEAT code
// (MIP-OBJ-8).
// MIP 1.2ap U-82 (MIP-PROTO-8): the code of a sealer pre-seal rejection is E_SEAL_REJECTED, with the `rule` field
// (previously the closest E_PRECONDITION_FAILED)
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

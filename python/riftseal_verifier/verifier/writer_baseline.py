"""schema-3 (table version 1.2as, U-198): the optional writer-baseline bundle element, counterpart of the JS
src/verifier/writer-baseline.js: checked with the pinned owner keys, the 2.2 `input` digest of its payload bytes must be the receipt's
`writer_baseline_digest`; a mismatch, a null digest or a receipt without the field is a schema error."""
from ..cose import verify, CoseError
from ..digest import digest

WRITER_BASELINE_TYP = "application/vnd.riftseal.writer-baseline.v1+cwt"


def writer_baseline_issues(st, data, receipt, owners):
    """The list of schema errors, {object, code, message} as the JS gives them (empty: the element matches the receipt)."""
    st.record(WRITER_BASELINE_TYP, data)
    opened = None
    for entry in owners:
        try:
            opened = verify(data, entry.key, expected_typ=WRITER_BASELINE_TYP)
            break
        except CoseError:
            continue
    if opened is None:
        return [{"object": "writer-baseline", "code": "E_WRITER_BASELINE_SIGNATURE", "message": "the writer-baseline element is not signed by a pinned owner key (MIP-GIT-18)"}]
    if receipt.get("writer_baseline_digest") != digest("input", opened["payload"]):
        return [{"object": "writer-baseline", "code": "E_WRITER_BASELINE_DIGEST", "message": "the receipt writer_baseline_digest is not the 2.2 input digest of the writer-baseline element payload (MIP-GIT-18, MIP-OBJ-23)"}]
    return []

# GENERATED FILE (python/tools/gen_schema21.py): the 2.1 consume record (MIP-OBJ-26, MIP-OBJ-34, MIP-PROTO-19) for the consume
# leaf check (schema-2, 1.2as U-197), from the MIP 1.2ar file (spec/mip/riftseal-mip-v1.2ar.md): the field rows, the field sets of a jti record and
# of the CANARY_IMPORT leaf, and the closed enums of the rule; tests/test_schema21.py checks it against the MIP file.
CONSUME_RECORD_FIELDS = [{'path': 'mutation_id', 'key': {'text': 'id'}, 'type': {'base': 'array', 'nullable': False}},
 {'path': 'jti', 'key': {'text': 'jti'}, 'type': {'base': 'bstr', 'nullable': False, 'size': 16}},
 {'path': 'package_digest',
  'key': {'text': 'package_digest'},
  'type': {'base': 'bstr', 'nullable': False, 'size': 32}},
 {'path': 'binding_index', 'key': {'text': 'binding_index'}, 'type': {'base': 'uint', 'nullable': False}},
 {'path': 'writer_epoch', 'key': {'text': 'writer_epoch'}, 'type': {'base': 'uint', 'nullable': False}},
 {'path': 'state', 'key': {'text': 'state'}, 'type': {'base': 'tstr', 'nullable': False}},
 {'path': 'attempted_at', 'key': {'text': 'attempted_at'}, 'type': {'base': 'uint', 'nullable': False}},
 {'path': 'time_error_bound', 'key': {'text': 'time_error_bound'}, 'type': {'base': 'uint', 'nullable': False}},
 {'path': 'reason', 'key': {'text': 'reason'}, 'type': {'base': 'tstr', 'nullable': True}},
 {'path': 'wire_evidence_hash',
  'key': {'text': 'wire_evidence_hash'},
  'type': {'base': 'bstr', 'nullable': True, 'size': 32}},
 {'path': 'outcome', 'key': {'text': 'outcome'}, 'type': {'base': 'tstr', 'nullable': True}},
 {'path': 'list_hash', 'key': {'text': 'list_hash'}, 'type': {'base': 'bstr', 'nullable': False, 'size': 32}}]
MUTATION_TYPES = ('ATTEMPTED', 'COMMITTED', 'REJECTED', 'RECONCILING', 'CANARY_IMPORT')
STATES = ('ATTEMPTED', 'COMMITTED', 'REJECTED', 'RECONCILING')
REASONS = ('wire_mismatch', 'predicate_mismatch', 'diff_mismatch', 'store_conflict', 'cas_conflict', 'other')
OUTCOMES = ('APPROVED_REQUEST', 'REQUEST_DISPATCHED', 'UNCERTAIN', 'TRANSITION_OBSERVED')
EVIDENCE_REASONS = ('wire_mismatch', 'cas_conflict')
JTI_KEYS = ('id', 'jti', 'package_digest', 'binding_index', 'writer_epoch', 'state', 'attempted_at', 'time_error_bound', 'reason', 'wire_evidence_hash', 'outcome')
CANARY_KEYS = ('id', 'state', 'list_hash')

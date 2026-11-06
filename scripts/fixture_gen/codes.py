"""The provisional violation code set (easyest-policy specs/policy-core-fixtures.md, Expected file).

The names the parent spec proposes, plus provisional additions for rules it gives no code.
Story 4 reconciles this list with schema/policy/CHANGELOG.md.
"""

# Proposed by easyest-policy specs/policy-core.md.
PROPOSED = (
    "subject_attribute_missing",
    "subject_attribute_forbidden",
    "subject_value_not_allowed",
    "subject_pattern_mismatch",
    "subject_unlisted_attribute",
    "subject_multi_valued_rdn",
    "subject_string_type_mismatch",
    "san_type_missing",
    "san_type_forbidden",
    "san_name_not_allowed",
    "san_name_blocked",
    "san_wildcard_not_allowed",
    "san_items_limit_exceeded",
    "algorithm_not_allowed",
    "algorithm_blocked",
    "signature_algorithm_not_allowed",
    "hash_not_allowed",
    "algorithm_prohibited",
    "algorithm_deprecated",
    "algorithm_requirement_unmet",
    "unlisted_extension",
    "required_extension_missing",
    "ra_populated_extension_in_csr",
    "binding_reference_critical",
    "binding_reference_invalid",
    "validity_too_long",
    "required_eku_missing",
)

# Provisional additions for rules without a proposed code.
ADDED = (
    "subject_value_blocked",
    "subject_length_limit_exceeded",
    "subject_occurrence_limit_exceeded",
    "subject_value_invalid_character",
    "subject_common_name_not_in_san",
    "subject_empty_not_allowed",
    "san_type_limit_exceeded",
    "san_unlisted_type",
    "san_name_invalid",
    "san_entry_undecodable",
    "san_empty",
    "key_size_below_minimum",
    "algorithm_parameters_invalid",
    "alternative_key_invalid",
    "hash_blocked",
    "hash_parameters_invalid",
    "mask_generation_unsupported",
)

CODES = PROPOSED + ADDED

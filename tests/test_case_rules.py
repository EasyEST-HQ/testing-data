"""Checks for the case model and its rules (scripts/fixture_gen/model.py, codes.py)."""

import pytest
from fixture_gen import codes, model


def case(**kw):
    base = {
        "name": "subject-x",
        "kind": "csr",
        "check": "subject.attributes",
        "policy": "check-subject",
        "result": "pass",
        "description": "d",
    }
    return model.Case(**{**base, **kw})


def test_a_valid_set_passes():
    model.validate([case(name="a-ok")])


def test_a_duplicate_name_is_an_error():
    with pytest.raises(ValueError, match="duplicate"):
        model.validate([case(name="a-ok"), case(name="a-ok", kind="cert")])


def test_a_passing_case_with_violations_is_an_error():
    with pytest.raises(ValueError, match="passing"):
        model.validate([case(name="a-ok", codes=[next(iter(codes.CODES))])])


def test_a_failing_case_without_codes_is_an_error():
    with pytest.raises(ValueError, match="failing"):
        model.validate([case(name="a", result="fail")])


def test_a_code_outside_the_list_is_an_error():
    with pytest.raises(ValueError, match="unknown code"):
        model.validate([case(name="a", result="fail", codes=["not_a_code"])])


def test_an_input_error_needs_a_reason_and_the_input_check():
    with pytest.raises(ValueError, match="reason"):
        model.validate([case(name="a", result="input_error", check="input")])


def test_a_name_ends_in_ok_if_and_only_if_it_passes():
    with pytest.raises(ValueError, match="-ok"):
        model.validate([case(name="a-ok", result="fail", codes=[next(iter(codes.CODES))])])


def test_the_code_list_has_no_duplicates_and_uses_snake_case():
    assert len(codes.CODES) == len(set(codes.CODES))
    assert all(code.replace("_", "").isalpha() and code.islower() for code in codes.CODES)


def test_the_codes_of_the_parent_spec_are_in_the_list():
    proposed = {
        "subject_attribute_missing", "subject_attribute_forbidden", "subject_value_not_allowed",
        "subject_pattern_mismatch", "subject_unlisted_attribute", "subject_multi_valued_rdn",
        "subject_string_type_mismatch", "san_type_missing", "san_type_forbidden",
        "san_name_not_allowed", "san_name_blocked", "san_wildcard_not_allowed",
        "san_items_limit_exceeded",
        "algorithm_not_allowed", "algorithm_blocked", "signature_algorithm_not_allowed",
        "hash_not_allowed", "algorithm_prohibited", "algorithm_deprecated",
        "algorithm_requirement_unmet",
        "unlisted_extension", "required_extension_missing", "ra_populated_extension_in_csr",
        "binding_reference_critical", "binding_reference_invalid", "validity_too_long",
        "required_eku_missing",
    }  # fmt: skip
    assert proposed <= set(codes.CODES)

"""The case table, one module per family."""

from . import (
    algorithms,
    certificate,
    common_name,
    composite,
    extensions,
    hostile,
    lifecycle,
    pem_boundary,
    post_quantum,
    san,
    subject,
)

FAMILIES = (
    subject, common_name, san, algorithms, lifecycle, composite, extensions, certificate, hostile,
    pem_boundary, post_quantum,
)  # fmt: skip
ALL = [case for family in FAMILIES for case in family.CASES]

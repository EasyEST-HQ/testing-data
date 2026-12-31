# Certificate Policy Testing data set

Conformance test data for EasyEST policy checks, and the script that generates it.

The data is a set of certificate signing requests and certificates, each with the result a
policy check must give. Any implementation can run the set. The Rust policy core of
[easyest-policy](https://github.com/EasyEST-HQ/easyest-policy) is the first consumer.

## Using the data

- DO NOT USE OUTSIDE OF DEV/TEST.
- USE IN TESTS ONLY.
- Pin a commit or a tag on main - must not follow a branch.
- Policies resolve profiles by name, for example `nsa-cnsa2-web-and-cloud-1.0`.
- Consumer supplies the profiles.
- The policies name the two test composites by their names in `dictionary/composites.yaml`.
- Binding reference use the placeholder arc `1.3.6.1.4.1.999979` until PEN is registered.
- Registration is a search and replace, followed by `python scripts/gen_fixtures.py sync`.
- `names.yaml` holds the standard OID of each dictionary name.
- Consumer checks it against its own dictionary.

## Making changes

- Setup: `pip install pre-commit && pre-commit install`.
- Change a case in `scripts/fixture_gen/cases/`, then run `python scripts/gen_fixtures.py sync`.
- The pre-commit hook runs `check`, which fails on a file that differs, is missing, or no case produces.
- Run every check: `pre-commit run --all-files`.
- Open an issue and a pull request in this repository for a change.
- A change to the expected results is a change to every consumer, so say so in the pull request.
- `VERSION` holds `X.Y.Z`; a reviewed PR that changes it approves a release from `EasyEST-HQ/release`.
- A change to `expected/` raises the minor version at least.
- A new root entry goes in the layer or excluded list of `.github/workflows/ci.yml`, or CI fails.

## Contents

- No private keys or secrets.
- Keys and signatures are synthetic, with correct DER framing, derived from the case name.
- Validator must never verify a signature.
- Case name ends in `-ok` if and only if the result is `pass`.
- Every case has a `result` of `pass`, `fail` or `input_error`, and sorted violation codes.
- Result codes are provisional until the policy core settles its catalogue.
- Scope: checks, composite and alternative-key table, hostile inputs and PEM boundary.
- Post-quantum keys: ML-DSA, SLH-DSA and ML-KEM, with the OIDs and sizes of RFC 9881, RFC 9909 and RFC 9935.
- ML-KEM is in certificates only: its key cannot sign a CSR.

## Layout

`csrs/`, `certs/` and `expected/` are generated - **DO NOT edit them by hand.**

| Path | Content | Written by |
| --- | --- | --- |
| `csrs/` | CSR inputs, DER and PEM | generator |
| `certs/` | Certificate inputs, DER and PEM | generator |
| `expected/` | One JSON file per case: the input, the check, the policy and the result | generator |
| `policies/` | The 29 `check-*` policies the cases name | manual |
| `dictionary/composites.yaml` | Test composite algorithms in the placeholder arc | manual |
| `names.yaml` | Dictionary names the generator turns into OIDs | manual |
| `scripts/` | The generator `gen_fixtures.py` and its package `fixture_gen/` | manual |
| `tests/` | Tests of the generator | manual |
| `VERSION` | Version of the set, `X.Y.Z` | manual |
| `LICENSE` | Apache License 2.0, the licence of the set | manual |
| `NOTICE` | Copyright and trademark statements | manual |
| `TRADEMARKS.md` | How to refer to the EasyEST marks | manual |

## Licence

- The set is licensed under the Apache License, Version 2.0 (`Apache-2.0`), in [LICENSE](LICENSE).
- Copyright and trademark statements are in [NOTICE](NOTICE).
- EasyEST is a trademark of 8OMATICS LIMITED, and [TRADEMARKS.md](TRADEMARKS.md) states how to refer to it.

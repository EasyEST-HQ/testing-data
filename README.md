# testing-data

Conformance test data for EasyEST policy checks, and the script that generates it.

The data is a set of certificate signing requests and certificates, each with the result a
policy check must give. Any implementation can run the set. The Rust policy core of
[easyest-policy](https://github.com/EasyEST-Foundation/easyest-policy) is the first consumer.

## Layout

| Path | Content | Written by |
| --- | --- | --- |
| `csrs/` | CSR inputs, DER and PEM | generator |
| `certs/` | Certificate inputs, DER and PEM | generator |
| `expected/` | One JSON file per case: the input, the check, the policy and the result | generator |
| `policies/` | The 26 `check-*` policies the cases name | hand |
| `dictionary/composites.yaml` | Test composite algorithms in the placeholder arc | hand |
| `names.yaml` | Dictionary names the generator turns into OIDs | hand |
| `scripts/` | The generator `gen_fixtures.py` and its package `fixture_gen/` | hand |
| `tests/` | Tests of the generator | hand |

`csrs/`, `certs/` and `expected/` are generated. Do not edit them by hand. Change a case in
`scripts/fixture_gen/cases/`, then run `python scripts/gen_fixtures.py sync`. The pre-commit hook
runs `check`, which fails on a file that differs, is missing, or no case produces.

## What the data contains

- No private key and no secret. Keys and signatures are synthetic, with correct DER framing,
  derived from the case name. A validator must never verify a signature.
- A case name ends in `-ok` if and only if the result is `pass`.
- Every case has a `result` of `pass`, `fail` or `input_error`, and sorted violation codes.
  The codes are provisional until the policy core settles its catalogue.
- Cases cover every check, the composite and alternative-key table, the hostile inputs and the
  PEM boundary.

## Using the data

- Pin a commit or a tag. A consumer must not follow a branch.
- Policies resolve profiles by name, for example `nsa-cnsa2-web-and-cloud-1.0`. The consumer
  supplies the profiles. The policies name the two test composites by dotted OID.
- The test composites and the binding reference use the placeholder arc `1.3.6.1.4.1.999979`
  until the project's Private Enterprise Number is registered. The registration is a search and
  replace, followed by `python scripts/gen_fixtures.py sync`.
- `names.yaml` holds the standard OID of each dictionary name. The consumer checks it against
  its own dictionary.

## Working here

- Setup: `pip install pre-commit && pre-commit install`.
- Run every check: `pre-commit run --all-files`.
- Open an issue and a pull request in this repository for a change. A change to the expected
  results is a change to every consumer, so say so in the pull request.

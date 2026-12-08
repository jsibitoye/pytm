# DR01 and mixed data on one flow

The tests in `tests/test_dr01_mixed_data_review.py` exercise OWASP PyTM PR [400](https://github.com/OWASP/pytm/pull/400) at `818a20446e7e7e31a05e2f4babb2b6ab1f67d2f1`. They check whether the sensitive item is also the item lacking protection, rather than allowing separate data objects to satisfy those conditions.

An encrypted flow carries a transient credential or PII item that is not stored, together with a public item that is stored without encryption. The model explicitly allows the classifications at both endpoints and on the flow, and `flow.hasDataLeaks()` is false. DR01 still applies. The first `any()` matches the sensitive item, while the at-rest `any()` matches the public item. The same false positive occurs when the sensitive item is stored with both at-rest encryption flags explicitly true and the public item remains unencrypted.

Each scenario runs as both a request and a response, and with both the PII and credentials flags. At the PR head, these eight cases fail; fourteen controls pass. The controls cover unprotected sensitive stored data, public stored data on its own, transient sensitive data on its own and unencrypted transmission of sensitive data. These are checks of the rule's existing fields, not recommendations for storing passwords.

At base `0b6357c3461d7cc3e5c6954a7e12c990e0bffde0`, the four transient-sensitive-plus-public cases pass. The four encrypted-sensitive-plus-public cases already fail there. Four controls for unprotected sensitive stored data fail on the base and pass on the PR, confirming the correction the PR makes. Both revisions total eight failures and fourteen passes, but the failing cases differ.

The data's source and destination encryption flags are set directly. This isolates the condition from endpoint-default propagation and the response-enrichment issue discussed in PR 404. No production rule change is included in this artifact.

Install the project with its development dependencies, then run `python -X utf8 -m pytest -q tests/test_dr01_mixed_data_review.py`. Validation used Windows, CPython 3.12.16, Pydantic 2.14.4 and pytest 9.2.0. Ruff checks and formatting pass for the new test file.

The existing suite at the PR head returned 293 passes and four failures. The base suite returned 284 passes and the same four failures. Those failures are diagram snapshots comparing slash and backslash forms of the datastore image path on Windows: `test_dfd`, `test_dfd_colormap`, `test_dfd_duplicates_ignore` and `test_multilevel_dfd`.

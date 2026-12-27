# Workflows

This folder holds the repository's GitHub Actions workflows. Some come from shared templates; the first
line of each such file names its template and version. The template tests are in testdata/.

| File | Version |
|---|---|
| `code-review.yml` | v5.24.0 |
| `code-review-claude.yml` | v1.3.9 |
| `code-review-on-ci.yml` | v1.1.3 |

CHANGELOG-code-review.md holds the code-review.yml version entries the suites read.

## Template tests

Run each from the repository root; each exits 0 when every check passes.

- `python3 -I .github/workflows/testdata/code-review-v51210-tests.py .github/workflows/code-review.yml`
- `python3 -I .github/workflows/testdata/code-review-v51213-tests.py .github/workflows/code-review.yml`
- `python3 -I .github/workflows/testdata/code-review-v51214-tests.py .github/workflows/code-review.yml`
- `python3 -I .github/workflows/testdata/code-review-v51215-tests.py .github/workflows/code-review.yml`
- `python3 -I .github/workflows/testdata/code-review-v5130-tests.py .github/workflows/code-review.yml`
- `python3 -I .github/workflows/testdata/code-review-v5220-tests.py .github/workflows/code-review.yml`
- `python3 -I .github/workflows/testdata/code-review-v5240-tests.py .github/workflows/code-review.yml`
- `python3 -I .github/workflows/testdata/code-review-claude-v134-tests.py` (reads code-review-claude.yml,
  code-review-on-ci.yml and this README)

The CI step "Code review template tests" in ci.yml runs them.

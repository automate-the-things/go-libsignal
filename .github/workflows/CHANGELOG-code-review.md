This file holds the code-review.yml version entries that the template suites under testdata/ read.

```text
# v5.24.0 -- a scoped second round keeps its base: the verdict records the base commit and branch, and a
# retargeted pull request or a rewritten base gets a full round. A P0 blocks in a scoped round too; both
# reviewers block on the same set (REVIEW_BLOCKING). Suite: testdata/code-review-v5240-tests.py.

# v5.23.1 -- the post step reads its count of codex passes in two lines instead of `A && B || C`,
# which shellcheck reports as SC2015. No behavior change.

# v5.22.0 -- a second round is scoped: when the latest verdict on an earlier head listed findings, the
# reviewer gets those findings and the fix diff, and answers each one. Suite: testdata/code-review-v5220-tests.py.

# v5.21.2 -- a failed continuation pass keeps the passes before it instead of discarding the review.

# v5.13.0 (2026-11-30, Tenant Agent order 21:20Z) -- a review needs no hosted runner slot: on GitHub, for a
# head in this repository, the codex job runs the supersede, scope and gate steps itself.

# v5.12.10 (2026-11-21) -- every non-draft check suite carries the required context, so a run for a label
# that requests no review no longer leaves the required context missing from the newest suite.
```

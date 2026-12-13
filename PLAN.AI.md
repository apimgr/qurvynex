# Project alignment plan

## Dependency order

1. Compare current files with the relevant AI.md PARTs and FINAL CHECKPOINT; record only verified AI.md contradictions in the parent API issue log.
2. Fix implementation and documentation discrepancies, including server-rendered pages, API contracts, and their tests.
3. Recheck all discovered changes against the current AI.md and run the required project gates.
4. Remove task artifacts from the checkout, prepare the commit message, commit on `main`, and verify the push and provider CI.

## Completion condition

All applicable AI.md requirements are implemented or verified as already satisfied, all project tests and linters pass, the working tree is clean, and post-push CI is green.

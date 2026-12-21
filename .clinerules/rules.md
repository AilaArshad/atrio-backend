# Cline Rules

Read and follow ../AGENTS.md exactly. Plan mode first; wait for approval before editing. Never edit files outside the assigned S1 task scope. Run lint and tests before declaring done.

- Branch hierarchy: `master` (default) -> `staging` -> `dev` -> feature/bug branches. All feature/bug branches are created from `dev`.
- Branch naming: `feature/<ticket-number>-<short-description>` for features, `bug/<ticket-number>-<short-description>` for bugs (kebab-case description).
- All feature/bug branches merge into `dev`. `dev` merges into `staging` only when the sprint is complete; `staging` merges into `master` for release. Never push directly to `master`, `staging`, or `dev`; PR + 1 review to merge.
- No implementation without a ticket: every change must reference a Jira AAECSB ticket / S1 task ID in branch name and PR.
- A bug found during testing gets its own bug ticket, linked in Jira to the feature ticket it was found in, and its branch is `bug/<bug-ticket-number>-<short-description>`.

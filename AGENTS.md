# Atrio — Agent Rules (identical in frontend and backend repos)

- Architecture: microservices, MVC in commerce services, MERN; Python/FastAPI AI service later.
- Sprint 1: foundation + Epic 2 Registration/Auth RA-01..RA-11, tasks S1-1..S1-57.
- Branch hierarchy: `master` (default) -> `staging` -> `dev` -> feature/bug branches. All feature/bug branches are created from `dev`.
- Branch naming: `feature/<ticket-number>-<short-description>` for features, `bug/<ticket-number>-<short-description>` for bugs (kebab-case description).
- All feature/bug branches merge into `dev`. `dev` merges into `staging` only when the sprint is complete; `staging` merges into `master` for release. Never push directly to `master`, `staging`, or `dev`; PR + 1 review to merge.
- No implementation without a ticket: every change must reference a Jira AAECSB ticket / S1 task ID in branch name and PR.
- A bug found during testing gets its own bug ticket, linked in Jira to the feature ticket it was found in, and its branch is `bug/<bug-ticket-number>-<short-description>`.
- One writer per branch/task; no two agents edit same files concurrently.
- Backend API contract in backend repo docs/contracts/ is source of truth; frontend types mirror it.
- Security (D-09): email verification before publish/AI quota; passwords >=10 chars, confirm match, common/breached rejected; Google linking only same verified email, no silent merge; 2FA mandatory Super Admin/Support, optional merchants; short-lived access + rotating refresh; sign out everywhere on password change; rate limiting/lockout; single-use expiring reset/invite links; terms acceptance recorded with timestamp+version.
- No secrets in code, prompts, commits, or chat. .env never committed; .env.example names only.
- Free-tier AI tools: test data only, never real merchant/shopper data or secrets.
- Tests required for acceptance criteria incl. negative cases; story Done only when integrated, tested, documented, demoable.
- Cash on Delivery only this release; no online payments. One store per merchant email.

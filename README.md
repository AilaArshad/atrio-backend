# Atrio Backend

![CI](https://img.shields.io/badge/CI-pending-lightgrey) ![Node](https://img.shields.io/badge/Node-20%20LTS-green) ![Express](https://img.shields.io/badge/Express-MVC-black) ![MongoDB](https://img.shields.io/badge/MongoDB-Atlas-green) ![Status](https://img.shields.io/badge/Sprint%201-in%20progress-orange)

Backend services for **Atrio**, an AI e-commerce store builder for non-technical Pakistani merchants. Sprint 1 delivers the accounts service: registration, email verification, Google sign-in, sessions, rate limiting, and mandatory-2FA admin/support sign-in (Epic 2, RA-01–RA-11).

## Tech Stack

Node.js 20 LTS · Express · MongoDB (Mongoose) · Vitest · Supertest · ESLint · Prettier · GitHub Actions

Architecture: microservices with MVC layering inside each service.

## Project Structure

```text
src/
  routes/        HTTP routes
  controllers/   Request handling
  services/      Business logic
  models/        Mongoose models
  middleware/    Auth, validation, error handling
  config/        Environment and database configuration
  utils/         Shared helpers
docs/contracts/  API contract (source of truth for the frontend)
tests/           Automated tests
```

## Setup

```bash
npm install
cp .env.example .env   # fill values locally, never commit .env
npm run dev
```

Health check: `GET http://localhost:5000/health`

## Scripts

| Command          | Description            |
| ---------------- | ---------------------- |
| `npm run dev`    | Run with auto-reload   |
| `npm start`      | Run in production mode |
| `npm run lint`   | Lint                   |
| `npm run format` | Format with Prettier   |
| `npm test`       | Run tests              |

## Branch Workflow

| Branch                           | Purpose                                   |
| -------------------------------- | ----------------------------------------- |
| `master`                         | Released, stable code                     |
| `staging`                        | Sprint-complete code awaiting release     |
| `dev`                            | Integration branch for the current sprint |
| `feature/<ticket>-<description>` | Feature work, branched from `dev`         |
| `bug/<ticket>-<description>`     | Bug fixes, branched from `dev`            |

- All feature/bug branches merge into `dev` via pull request (1 review required).
- `dev` merges into `staging` **only when the sprint is complete**.
- `staging` merges into `master` for release.
- No direct pushes to `master`, `staging`, or `dev`.

## Ticket Rules

- No implementation without a ticket. Every branch and pull request references its Jira ticket (AAECSB) / Sprint task ID (S1-n).
- A bug found during testing gets its own bug ticket, linked in Jira to the feature ticket it was found in.

## Team

| Member       | Role           |
| ------------ | -------------- |
| Mohid        | Backend owner  |
| Ayesha Javed | Frontend owner |
| Asma Ismail  | Contributor    |

## License

Private university project. License to be decided by the team; all rights reserved until then.

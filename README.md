# LabLoan: Lab Equipment Loan System

DFCS H4013 Application Security, CA3 Project. Group: _[number]_

LabLoan lets students borrow department lab equipment (dev boards, test gear, laptops). Technicians manage the catalogue and approve loans, and administrators manage user accounts.

## Run it

Requires Node.js 22.13 or later. No build tools are needed.

```bash
npm install
npm start          # http://localhost:3000
```

The SQLite database (`labloan.db`) is created and seeded with synthetic data on first run. Delete the file to reset.

| Username | Password | Role |
|---|---|---|
| admin | Password123! | admin |
| tech | Password123! | technician |
| alice | Password123! | student |
| bob | Password123! | student |

## Roles and functions

| Function | Student | Technician | Admin |
|---|---|---|---|
| Register / sign in / sign out | ✓ | ✓ | ✓ |
| Browse and search equipment | ✓ | ✓ | ✓ |
| Create / edit / delete equipment | | ✓ | ✓ |
| Create / view / edit / delete own loan requests | ✓ | | |
| View all loans; approve, reject, mark returned | | ✓ | ✓ |
| Change user roles; delete users | | | ✓ |

## Architecture

- **View:** EJS server-rendered templates (`views/`), CSS (`public/style.css`)
- **Server:** Node.js and Express 4 (`src/app.js`), cookie-based sessions (`express-session`)
- **Persistence:** SQLite via Node's built-in `node:sqlite` module (`src/db.js`), with tables `users`, `equipment` and `loans`

## Versions

| Branch | State |
|---|---|
| `v0` | AI-developed functional baseline, before dedicated security hardening |
| `v1` | After prompting AI to implement the documented security requirements |
| `v2` | After independent verification, remediation and regression testing |

## Provenance

**AI:** The v0 baseline was generated with Claude (Anthropic, model Claude Opus 5.5) on 18 Nov 2026 from a prompt asking for a minimal web app meeting the CA3 brief's application characteristics. Details are in the AI usage record.

**Third-party packages:**

| Package | Version | Licence |
|---|---|---|
| express | 4.22.3 | MIT |
| express-session | 1.19.0 | MIT |
| ejs | 7.0.2 | Apache-2.0 |
| bcryptjs | 3.0.3 | BSD-3-Clause |
| Archivo typeface (self-hosted, `public/fonts/`) | 5.3.0 (Fontsource) | SIL OFL 1.1 |

All data is synthetic. Run locally only.

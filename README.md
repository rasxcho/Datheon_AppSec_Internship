# Datheon_AppSec_Internship

IDOR discovery, BOLA remediation and secure session handling, built as a runnable lab: a deliberately flawed endpoint, the exploit that proves it, the hardened replacement, and the evidence.

> **Responsible use.** The vulnerable route is mounted only outside production and binds to `127.0.0.1`. All data is fictional. Test only systems you own or have written permission to test.

## Tasks completed (4 of 4)

| Task | Deliverable | Where |
|---|---|---|
| **1. Black-box recon and IDOR discovery** | Disclosure report with cURL reproduction and CVSS 3.1 calculation (7.5 High) | [`reports/TASK1_VULNERABILITY_DISCLOSURE_REPORT.md`](reports/TASK1_VULNERABILITY_DISCLOSURE_REPORT.md), `poc/idor_probe.ts`, `scripts/curl_repro.sh` |
| **2. BOLA remediation** | Hardened route, 13 integration tests, PR diff | `src/routes/dashboard.ts`, `tests/task2-bola.test.ts`, [`docs/TASK2_PR.diff`](docs/TASK2_PR.diff), [`docs/TASK2_PR_DESCRIPTION.md`](docs/TASK2_PR_DESCRIPTION.md) |
| **3. Session security** | HttpOnly signed cookies, rotation, expiry, sliding-window rate limiter with live demo | `src/lib/*`, `src/routes/auth.ts`, `tests/task3-session.test.ts`, [`docs/TASK3_SESSION_SECURITY.md`](docs/TASK3_SESSION_SECURITY.md) |
| **4. Public endpoint shielding, PII masking, DAST** | Masked public verify API, security headers on every response, gitleaks + Spectral + ZAP workflow | `src/lib/mask.ts`, `src/routes/publicVerify.ts`, `src/lib/securityHeaders.ts`, `tests/task4-public.test.ts`, `.github/workflows/security.yml`, [`docs/TASK4_PUBLIC_API_HARDENING.md`](docs/TASK4_PUBLIC_API_HARDENING.md) |

## Architecture

```
 browser / curl / poc script
          |  HTTP
   src/server.ts            thin Node adapter: http -> Web Request, stamps trusted client IP
          |
   src/router.ts            (Request) => Promise<Response>, same shape as Next.js route handlers
     |        |         \
 routes/    routes/     lab/vulnerableDashboard.ts   (Task 1 target, off in production)
 auth.ts    dashboard.ts (hardened)   publicVerify.ts (masked, public)
     \        |
      lib/ jwt (HS256) - session (cookies) - rateLimit (sliding window) - tokenStore (revocation)
            password (scrypt) - db (in-memory, fictional) - http (safe errors)
            mask (PII masking) - securityHeaders (applied to every response)
```

Hardened request path: **throttle -> authenticate (signed cookie) -> validate id -> query by id AND owner -> minimal response**. There are no runtime dependencies; only Node 20+ built-ins (`node:crypto`, `node:http`, `node:test`).

## Prerequisites and install

- Node.js 20 or newer and npm (check with `node --version`)
- Git

```bash
git clone https://github.com/rasxcho/Datheon_AppSec_Internship.git
cd Datheon_AppSec_Internship
npm install
```

## Run it

```bash
npm test                 # 50 tests: authorization, sessions, masking, security headers
npm start                # http://127.0.0.1:3000  (vulnerable lab route ON in dev)

# Task 1: open the lab dashboard page in a browser, watch the fetch in DevTools, then exploit it
#   http://127.0.0.1:3000/lab/dashboard?appId=DT-2026-001
./scripts/curl_repro.sh
npx tsx poc/idor_probe.ts http://127.0.0.1:3000 /api/vulnerable/dashboard   # exit 1 = vulnerable

# Task 2: same probe against the fixed route
npx tsx poc/idor_probe.ts http://127.0.0.1:3000 /api/dashboard               # exit 0, all 401
```

Lab accounts: `alice@example.com / Alice#Lab-2026` (owns DT-2026-001), `bob@example.com / Bob#Lab-2026!` (owns DT-2026-002).

Production: set `NODE_ENV=production` and a `JWT_SECRET` of 32+ characters (the app refuses to start otherwise). This enables `Secure` cookies with the `__Host-` prefix and removes the vulnerable lab route.

On every push and pull request, GitHub Actions runs `ci.yml` (typecheck and the full test suite) and `security.yml` (gitleaks, Spectral, a header gate that fails if a required security header is missing from any response, and an OWASP ZAP API scan).

## Pull request

Task 2 was delivered as a reviewed change: [PR #1](https://github.com/rasxcho/Datheon_AppSec_Internship/pull/1) (`fix/task2-bola-authorization` into `main`). `main` first held the vulnerable baseline, so the history shows the flaw and the fix. At the baseline commit 20 tests passed; after the fix, 33.

## Results

| Check | Before | After |
|---|---|---|
| Dashboard with no cookie | 200 + PII (`reports/evidence/task1_probe_vulnerable.txt`) | 401 |
| Alice requests Bob's record | n/a (anyone could) | 404, identical to a missing id |
| Forged `alg:none` / edited / expired token | n/a | 401 |
| 6th login attempt in a minute | n/a | 429 + `Retry-After` |
| Replay of a token after refresh or logout | n/a | 401 |
| Public verify response | n/a | masked name/email/phone only (`a***e@example.com`) |
| Security headers on 401/404/405/500 | partial | CSP, HSTS, nosniff, X-Frame-Options, Referrer-Policy, Permissions-Policy on all |

## Evidence

| Task | Report | Screenshots |
|---|---|---|
| 1 | [Task 1 report](reports/TASK1_VULNERABILITY_DISCLOSURE_REPORT.md) | `reports/screenshots/task1_*.png` |
| 2 | [PR description](docs/TASK2_PR_DESCRIPTION.md), [diff](docs/TASK2_PR.diff) | `reports/screenshots/task2_*.png` |
| 3 | [Task 3 and 4 report](reports/TASK3_TASK4_REPORT.md) | `task3_rotation.png`, `task3_logout_replay.png`, `task3_rate_limit.png` |
| 4 | [Task 3 and 4 report](reports/TASK3_TASK4_REPORT.md) | `task4_tests.png`, `task4_public_masked.png`, `task4_revoked.png`, `task4_headers_on_404.png`, `task4_header_gate.png`, `task4_actions_green.png`, `task4_security_jobs_green.png`, `task4_negative_test_red.png` |

## Notes and limitations

- Tests use Node's built-in runner (`node:test`) with Vitest-style `describe/it`; porting to Vitest or Jest is an import change only.
- The rate limiter and revocation list are in memory; for several instances, back them with Redis (see `docs/TASK3_SESSION_SECURITY.md`).
- All testing was done against a local lab with fictional data.

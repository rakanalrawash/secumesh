# SecuMesh

Website scanner for the OWASP Top 10:2025 with roles.
- **Security Admin** (the 5 team members): can scan any site AND the SecuMesh site itself, sees all scans, users and the audit log.
- **User** (anyone who registers): can scan any site EXCEPT SecuMesh itself, sees only their own scans.

The self-scan rule is enforced on the server (hostname check + an `X-SecuMesh-Instance` response header that catches CNAMEs and redirects).

## Put it online (Render, about 10 minutes)

1. Create a GitHub account, then a new **private** repo. Upload every file from this folder (not the `node_modules` folder).
2. Go to https://render.com, sign up with GitHub, click **New > Blueprint**, pick your repo, and click **Apply**.
3. When Render asks for `ADMIN_SEED`, paste the 5 admin accounts in this format (one line, comma-separated, no spaces around the comma, passwords at least 10 characters and with no commas):

   `rakan@mail.com:StrongPass-1,diaa@mail.com:StrongPass-2,saif@mail.com:StrongPass-3,besan@mail.com:StrongPass-4,dema@mail.com:StrongPass-5`

4. Wait for the deploy. Render gives you a link like `https://secumesh-xxxx.onrender.com`. That is the link you share.
5. The 5 admins sign in with those emails and passwords. Anyone else clicks "Create an account".

Do not write the real passwords in any file or in GitHub, only in the Render dashboard.

## Important: data persistence
SQLite is a file. On Render's **free** plan the disk is wiped on every restart or redeploy, and free services also sleep after 15 minutes idle. The 5 admins come back automatically (they are re-created from `ADMIN_SEED`), but registered users and scan history are lost. For real use: on Render add a Persistent Disk (paid plan), mount it at `/data`, and set the env var `DB_PATH=/data/secumesh.db`.

## Run locally
```
npm install
cp .env.example .env   # edit it
node --env-file=.env server.js
```
Open http://localhost:3000

## What it checks (OWASP Top 10:2025)
A01 CORS and exposed admin paths, A02 security headers, exposed files (.env, .git), directory listing, A03 outdated jQuery/Bootstrap, A04 HTTPS, HSTS, certificate and TLS version, A05 reflected input and SQL error probes, A06 forms without CSRF tokens, A07 cookie flags and password forms over HTTP, A08 scripts without SRI, A09 manual review note, A10 verbose errors.

## Security built in (maps to your report)
- A01 / SR02: server-side role checks on every route; scan results are only readable by their owner or an admin.
- A05 / SR01: parameterized SQL only; the UI never uses innerHTML for scan output.
- A07: bcrypt (cost 12), HttpOnly + SameSite cookie sessions stored hashed, login rate limit, generic login errors.
- SR03: rate limits on login and scans, one scan at a time per user.
- A10: no stack traces to clients. A09: audit log of logins, failed logins, scans and blocked self-scan attempts.
- SSRF guard: scanner refuses private/internal IPs (checked at connection time), odd ports, and re-checks every redirect.

Only scan sites you own or have written permission to test. Good legal practice targets: your own site, OWASP Juice Shop, http://testphp.vulnweb.com

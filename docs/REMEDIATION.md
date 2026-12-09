# Remediation log: `v0-vulnerable` → `main`

Every finding below was raised by the pipeline against tag
[`v0-vulnerable`](../../../tree/v0-vulnerable) and closed in the
`fix/remediate-findings` pull request. Each fix has a matching regression
test in [`tests/test_security.py`](../tests/test_security.py) so it can't
quietly come back.

| # | Finding | Caught by | Severity | Fix | Regression test |
|---|---|---|---|---|---|
| 1 | SQL injection in `/login` (string-formatted query) | Semgrep `tainted-sql-string`, Bandit B608 | ERROR / Medium | Bound parameters (`?` placeholders) | `test_sqli_auth_bypass_blocked` |
| 2 | SQL injection in `/account/<id>` (f-string query) | Semgrep `tainted-sql-string`, Bandit B608 | ERROR / Medium | `<int:>` route converter + bound parameter | `test_sqli_union_on_account_blocked` |
| 3 | OS command injection in `/ping` (`shell=True`) | Semgrep `subprocess-injection`, `subprocess-shell-true`; Bandit B602 | ERROR / High | Validate with `ipaddress`, fixed argv list, no shell, timeout | `test_command_injection_rejected`, `test_ping_uses_argv_not_shell` |
| 4 | Reflected XSS in `/search` | Semgrep `raw-html-format` | WARNING | Jinja2 template with auto-escaping, input length cap | `test_reflected_xss_escaped` |
| 5 | Hardcoded payment API key | Gitleaks `generic-api-key` | Secret | Removed from source; read from env / secrets manager; **rotated**; historical commit baselined in `.gitleaksignore` | `test_no_hardcoded_secret_key` |
| 6 | Hardcoded Flask `SECRET_KEY` | Bandit B105, code review | Low | `GATEKEEPER_SECRET_KEY` env var, random fallback | `test_no_hardcoded_secret_key` |
| 7 | Plaintext password storage | Code review | n/a | `werkzeug.security` salted hashes | `test_login_ok`, `test_login_denied` |
| 8 | Werkzeug debugger enabled, bound to `0.0.0.0` | Bandit B201 / B104, Semgrep | High | Dev server removed; served by gunicorn | n/a (runtime config) |
| 9 | 11 HIGH CVEs in Flask/Werkzeug/Jinja2/requests/urllib3 | Trivy fs, pip-audit | HIGH | Upgraded to patched releases; dropped unused `requests`/`urllib3` | CI SCA stage |
| 10 | 15 HIGH OS + library CVEs in image (`python:3.9-slim-buster`, EOL) | Trivy image | HIGH | `python:3.13-alpine`, `apk upgrade`, pip removed from runtime image | CI container stage |
| 11 | Container runs as root, no healthcheck | Code review | n/a | Dedicated `app` user, `HEALTHCHECK` | n/a |
| 12 | Missing CSP, `X-Content-Type-Options`, anti-clickjacking headers | ZAP 10038, 10021, 10020 (FAIL) | FAIL | `after_request` hook sets CSP, XCTO, XFO, COOP/COEP/CORP, Referrer-Policy, Permissions-Policy | `test_security_headers_present` |

## Accepted / tuned items

| Item | Decision | Why |
|---|---|---|
| ZAP 10049 "Non-storable content" | `IGNORE` in `zap/rules.tsv` | `Cache-Control: no-store` is deliberate for a service that returns balances |
| Trivy `--ignore-unfixed` | Gate only on fixable HIGH/CRITICAL | A gate that fails on CVEs with no patch just teaches people to bypass it. Unfixed issues still appear in the full report artifact |

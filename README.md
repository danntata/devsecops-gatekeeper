# DevSecOps-Gatekeeper · Secure CI/CD Pipeline

[![ci-pipeline](https://github.com/danntata/devsecops-gatekeeper/actions/workflows/ci-pipeline.yml/badge.svg)](https://github.com/danntata/devsecops-gatekeeper/actions/workflows/ci-pipeline.yml)
![SAST](https://img.shields.io/badge/SAST-Semgrep%20%2B%20Bandit-blue)
![SCA](https://img.shields.io/badge/SCA-pip--audit%20%2B%20Trivy-blue)
![Secrets](https://img.shields.io/badge/Secrets-Gitleaks-blue)
![DAST](https://img.shields.io/badge/DAST-OWASP%20ZAP-blue)

A shift-left GitHub Actions pipeline that **blocks vulnerable code before it
merges**. It's proven against a deliberately vulnerable Flask service: the
pipeline failed it at six stages, the findings were fixed in a pull request,
and the same pipeline then passed it.

> **Professional context:** I apply these controls professionally in a
> regulated financial-services environment. This repository is an independent
> lab rebuild: no employer code, configuration or data is included.

---

## Problem statement

Security reviews that happen at the end of a release find issues when they're
most expensive to fix, and they don't scale with daily deploys. The goal is to
move each check to the earliest point that can catch it (pre-commit, then pull
request), make the results visible to the developer who caused them, and
enforce a **consistent, severity-based gate** so that nothing critical reaches
`main`.

## Architecture

```mermaid
flowchart LR
    dev([Developer]) -->|git commit| pc[pre-commit<br/>ruff · bandit · gitleaks]
    pc -->|push / PR| gh{{GitHub Actions}}
    gh --> j1[1 · Unit tests<br/>ruff + pytest + Bandit]
    gh --> j2[2 · Secrets<br/>Gitleaks, full history]
    gh --> j3[3 · SAST<br/>Semgrep → SARIF]
    gh --> j4[4 · SCA<br/>pip-audit + Trivy fs]
    gh --> j5[5 · Container<br/>docker build + Trivy image]
    gh --> j6[6 · DAST<br/>ephemeral app + ZAP baseline]
    j1 & j2 & j3 & j4 & j5 & j6 --> gate{Security gate}
    gate -->|all green| merge([Merge allowed])
    gate -->|any red| block([PR blocked])
    j3 -.SARIF.-> sec[(GitHub Security tab)]
    j1 & j2 & j4 & j5 & j6 -.reports.-> art[(Run artifacts)]
```

| Stage | Tool | Gate (fails the build when…) | Evidence produced |
|---|---|---|---|
| 1 · Tests & lint | pytest, ruff, Bandit | any test fails · Bandit Medium+ | `junit.xml`, `bandit.json` |
| 2 · Secrets | Gitleaks (full history) | any un-baselined secret | `gitleaks.sarif` |
| 3 · SAST | Semgrep `p/python` + `p/flask` | any `ERROR` severity | `semgrep.sarif` → Security tab |
| 4 · SCA | pip-audit, Trivy fs (Snyk optional) | HIGH/CRITICAL in dependency tree | `pip-audit.json`, job summary |
| 5 · Container | Trivy image | fixable HIGH/CRITICAL | `trivy-image.txt` |
| 6 · DAST | OWASP ZAP baseline | any rule marked FAIL in `zap/rules.tsv` | `zap-report.html` |
| Gate | Python summary | any stage not green | Markdown verdict in run summary |

## Evidence: the gate in action

| | Commit | Result | Detail |
|---|---|---|---|
| 🔴 **Before** | tag `v0-vulnerable` | **BLOCKED at 6 of 6 gated stages** | [Pipeline run](https://github.com/danntata/devsecops-gatekeeper/actions/runs/48413617797) |
| 🟢 **After** | `fix/remediate-findings` PR | **PASSED** | [Pull request](https://github.com/danntata/devsecops-gatekeeper/pull/1) · [Pipeline run](https://github.com/danntata/devsecops-gatekeeper/actions/runs/48413899907) |

What the red run caught: 5 Semgrep ERRORs (SQLi ×2, command injection ×3),
5 Bandit Medium/High issues, 1 leaked API key, 11 HIGH dependency CVEs, 15 HIGH
image CVEs, and 3 failed ZAP header rules. The [remediation log](docs/REMEDIATION.md)
maps every finding to its fix and its regression test.

Downloadable reports (SARIF, ZAP HTML, Trivy, Bandit) are attached to each run
under **Artifacts**. Annotated screenshots are in [`evidence/`](evidence/).

## How to run

**In GitHub:** fork the repo, and the pipeline runs on every push and PR to `main`.
Optional: add a `SNYK_TOKEN` repository secret to turn on the Snyk step.

**Locally:**
```bash
pip install -r requirements.txt -r requirements-dev.txt
pytest                      # functional + security regression tests
bandit -r app -ll           # SAST
pip install pre-commit && pre-commit install   # same checks on every commit

docker build -t gatekeeper .
docker run -p 5000:5000 gatekeeper          # http://localhost:5000
```

**Replay the failure:** `git checkout v0-vulnerable` and push it to a branch.
Every stage goes red.

## Repository layout

```
app/                    Flask service (remediated)
  templates/            auto-escaping Jinja templates
tests/
  test_app.py           functional tests
  test_security.py      attack-replay regression tests
.github/workflows/
  ci-pipeline.yml       the six-stage pipeline + gate
zap/rules.tsv           DAST pass/fail policy
.gitleaksignore         baselined (rotated) historical secret
.pre-commit-config.yaml local shift-left hooks
docs/
  REMEDIATION.md        finding → fix → test traceability
  DESIGN-DECISIONS.md   why the pipeline is built this way
evidence/               screenshots of runs, Security tab, reports
```

## Key takeaways

- **Run scanners in parallel, then gate once.** Developers see every finding from one push instead of fixing one stage at a time.
- **Gate on severity and fixability, not on any finding.** A gate that blocks on unpatched or informational issues gets switched off. Trivy uses `--ignore-unfixed`, and ZAP fails only on an explicit list.
- **Deleting a secret doesn't un-leak it.** Gitleaks scans the full history. The fix is rotation, plus a fingerprint baseline so the old commit doesn't fail every build forever.
- **Secure the pipeline itself.** Actions are pinned to commit SHAs, scanner images to digests, and the token is read-only by default. CI holds your credentials and is a supply-chain target.
- **Scanners overlap, and that's intended.** Semgrep and Bandit both caught the SQLi, but only Semgrep flagged the XSS and only ZAP caught the missing headers at runtime. Defence in depth applies to tooling too.
- **Pair scanners with attack-replay tests.** Scanner rules change between versions. A pytest that sends `alice' --` and expects a 401 doesn't.

See [docs/DESIGN-DECISIONS.md](docs/DESIGN-DECISIONS.md) for the reasoning and trade-offs.

## Disclaimer

Tag `v0-vulnerable` contains deliberately insecure code for demonstration.
Don't deploy it. All credentials in it are fabricated or are AWS's public
documentation examples.

## License

MIT

# Design decisions

Short records of the choices behind this pipeline and what each one trades off.

### DD-01: Run every scanner in parallel, then gate once
**Decision:** The six stages run as independent jobs, and a final `security-gate` job turns their results into a single verdict.
**Why:** A strictly sequential "fail fast" pipeline stops at the first red stage, so a developer fixes one issue, pushes, and finds the next. Running in parallel shows *every* finding from one push and keeps wall-clock time near the slowest scanner (about 2 minutes), not the sum.
**Trade-off:** It uses more runner minutes per failing build. That's cheap compared with developer round-trips.

### DD-02: Gate on severity, not on "any finding"
**Decision:** Semgrep fails only on `ERROR`, Bandit on Medium+, Trivy on *fixable* HIGH/CRITICAL, and ZAP on an explicit FAIL list (`zap/rules.tsv`).
**Why:** A gate that blocks on every informational finding gets bypassed or switched off within a sprint. Lower-severity results still land in SARIF and artifacts for triage.
**Trade-off:** A real issue mis-rated as WARNING can slip through. Mitigation: the thresholds live in code and are reviewed like code.

### DD-03: Harden the pipeline's own supply chain
**Decision:** Pin third-party Actions to full commit SHAs, pin scanner images by `sha256` digest, and make `GITHUB_TOKEN` read-only by default, adding `security-events: write` only on the job that uploads SARIF.
**Why:** CI is a high-value target. A moved tag on a popular Action, or a poisoned `:latest` scanner image, runs with your repo's credentials. Security tooling has been the vector in real incidents.
**Trade-off:** Pins have to be bumped deliberately (Dependabot/Renovate can automate this).

### DD-04: Free, tokenless tools by default; Snyk optional
**Decision:** SCA uses pip-audit (OSV/PyPA advisories) and Trivy. The Snyk step runs only when a `SNYK_TOKEN` secret exists.
**Why:** Anyone can fork the repo and get a working pipeline with no vendor account, and two databases give better coverage than one.
**Trade-off:** No reachability analysis and no licence policy out of the box.

### DD-05: Scan the full git history for secrets, then baseline
**Decision:** Gitleaks scans all history (`fetch-depth: 0`). The historical leak is baselined by fingerprint in `.gitleaksignore`, not rewritten away.
**Why:** Deleting a secret in a new commit doesn't remove it from history, and anyone who cloned the repo still has it. The real control is **rotation**. The baseline records that the leak was handled and stops it re-failing every build, while any *new* leak still fails.

### DD-06: DAST against an ephemeral container
**Decision:** Build the image, run it on the runner, run the ZAP *baseline* (passive) scan, then tear it down.
**Why:** It tests the real artifact that would ship, including headers set at runtime, with no shared environment to manage.
**Trade-off:** A passive baseline doesn't actively exploit anything (for example, it won't confirm the reflected XSS). An authenticated `zap-full-scan` against a staging deployment is the next maturity step.

### DD-07: Security regression tests alongside scanners
**Decision:** Each remediated vulnerability gets a pytest that replays the attack.
**Why:** Scanners are heuristic and rules change between versions. A test that sends `alice' --` to `/login` and expects a 401 is deterministic and documents the threat.

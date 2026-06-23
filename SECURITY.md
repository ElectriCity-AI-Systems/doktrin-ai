# Security Policy

DOKTRIN-AI is a security tool, so we take vulnerabilities seriously.

## Reporting a vulnerability

**Please do NOT open a public issue for security vulnerabilities.**

Report privately:

- Preferred: GitHub → **Security** tab → **Report a vulnerability** (private
  advisory), if enabled on this repo.
- Or email **pierrestephan57@gmail.com** with subject `DOKTRIN-AI SECURITY`.

Include: affected version/commit, environment, reproduction steps, impact, and
any PoC. We aim to acknowledge within **72 hours** and to agree on a disclosure
timeline (typically up to 90 days, sooner for actively exploited issues).

Please act in good faith: test only against your own installation, do not access
others' data, and do not run denial-of-service or destructive tests.

## Design assumptions (read before assessing)

DOKTRIN-AI is **fail-closed and local-first by design**:

- Default doctrine state is `observe_only`; the host is not mutated until an
  operator opts in.
- There is **no free-form command input**. All mutations go through an
  allowlist of `RegisteredAction`s with simulate → snapshot → apply → validate →
  timed-rollback.
- Privileged routes require both a local request **and** an operator token
  (`DOKTRIN_OPERATOR_TOKEN`). Without a token they fail closed (503).
- Fleet-HQ server mode is **off by default** (`DOKTRIN_SERVER_MODE=0`); network
  routes return 503 until enabled. The central only enqueues reversible,
  allowlisted actions; the edge re-validates each through its own gate.

A report that simply notes "the app can change the system" or "privileged routes
exist" is expected behavior, not a vulnerability. Reports that bypass the
operator gate, the allowlist, the local-only check, or the edge re-validation —
or that leak secrets/tokens — are in scope and very welcome.

## Operator guidance

- Always set a strong `DOKTRIN_OPERATOR_TOKEN` and a stable `DOKTRIN_FLEET_SECRET`.
- Run Fleet-HQ only behind TLS / a reverse proxy (ideally mTLS).
- Never commit `.env`, `storage/fleet_secret.key`, or `config/operator_tokens.json`.

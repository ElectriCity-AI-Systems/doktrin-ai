# Contributing to DOKTRIN-AI

Thanks for your interest! Contributions are welcome under the terms below.

## Licensing of contributions (important)

DOKTRIN-AI is **dual-licensed**: PolyForm Noncommercial 1.0.0 for the public,
plus a separate Doktrin AI Commercial License (see `LICENSING.md`). For this to
work, contributions must be usable under **both**.

By submitting a contribution (pull request, patch, suggestion that is merged),
you certify that:

1. You wrote it, or have the right to submit it, and
2. You grant the project (Pierre Stephan / DOKTRIN-AI) a perpetual, worldwide,
   non-exclusive, royalty-free license to use, modify, and distribute your
   contribution under **both** the PolyForm Noncommercial license **and** the
   Doktrin AI Commercial License (and successor versions).

This is the standard inbound=outbound + commercial-relicensing model used by
dual-licensed projects. If you cannot agree to this, please open an issue to
discuss instead of submitting code.

We use the [Developer Certificate of Origin](https://developercertificate.org/).
Sign off each commit:

```bash
git commit -s -m "your message"
```

## What to work on

- Bug fixes, tests, docs, and i18n (de/en) improvements are always welcome.
- For larger changes or new modules, **open an issue first** so we can agree on
  scope and keep the architecture/doctrine invariants intact.

## Non-negotiable invariants (please preserve)

- **Fail-closed is the contract.** Default `observe_only`; new features must be
  feature-flag/config gated and degrade to observation when deps are absent.
- **No host mutation outside** the `can_apply_change` gate + allowlisted
  `RegisteredAction` flow. No free-form command execution paths.
- **Privileged routes stay local-only + operator-scoped.**
- The **doctrine text, safety model, architecture, and brand are proprietary**
  (`NOTICE`) — don't relicense or rebrand them.

## Dev setup

```bash
./install.sh                 # creates .venv, installs deps, writes .env template
source .venv/bin/activate
cp .env.example .env         # then edit
python app.py                # http://127.0.0.1:5000
```

## Before you open a PR

```bash
python3 -m unittest discover -s tests -v    # all tests must pass
```

- Match the surrounding style: `from __future__ import annotations`, dataclasses,
  type hints. Most code/comments/docs are **German** — match that when editing.
- Keep `requirements.txt` minimal (shell out to optional external tools rather
  than adding Python deps).
- Never commit secrets or runtime state (see `.gitignore`).

## Reporting bugs / security

- Normal bugs → GitHub Issues.
- Security vulnerabilities → **private**, see `SECURITY.md`.

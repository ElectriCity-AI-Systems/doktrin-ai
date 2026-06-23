# Changelog

All notable changes to DOKTRIN-AI are documented here.
Format loosely follows [Keep a Changelog](https://keepachangelog.com/);
versioning is [SemVer](https://semver.org/).

## [Unreleased]

### Added — Free / PRO tier ("pay what you want")
- **Offline Ed25519 licensing** (`modules/licensing.py`): publisher signs keys with a
  private key; the app ships the public key and verifies offline — no license server
  needed at runtime. CLI: `python -m modules.licensing keygen|issue|verify`.
- **Free vs PRO gating** (`modules/license_manager.py`): Free = full visibility +
  manual control + monitoring; PRO = Autonomy cockpit, One-Click Hardening (apply),
  Executive/Compliance reports & OSCAL export, AI Assistant, Fleet-HQ. PRO endpoints
  return HTTP 402 with upgrade info when unlicensed. Routes: `GET/POST/DELETE /api/license`.
- **Automatic key delivery** (`server/license_server.py`): PayPal IPN → verify → sign
  Ed25519 key → email it to the donor. Idempotent, fail-safe (always 200 to PayPal).
- **UI**: header FREE/PRO badge, PRO tags on nav, full-page PRO upgrade gate, in-modal
  upgrade prompt on 402, and Settings → DOKTRIN-AI PRO key activation. Donation =
  the "pay what you want" upgrade path.
- Tests: `tests/test_licensing.py`. Adds `cryptography` dependency.

## [3.0.0] - 2026-06-23

First public "pay what you want" release.

### Added
- **v3 capability layer & UI rebuild** — explainable Health Score
  (`modules/health_score.py`), One-Click Hardening profiles
  (`modules/hardening_orchestrator.py`), Autonomy cockpit
  (`modules/autonomy_manager.py`), Executive/compliance report
  (`modules/executive_report.py`); reconciled frontend to the real
  `control_plane.snapshot()` contract; de/en i18n; command palette; design tokens.
- **Server mode / Fleet-HQ** (`DOKTRIN_SERVER_MODE=1`, off by default) — central
  remote management: 30-day trial → subscription → coupling program → steering of
  customer devices. `modules/subscription_manager.py`,
  `modules/enrollment_manager.py`, `modules/capacity_planner.py`. The central
  enqueues only reversible, allowlisted actions; the edge re-validates each
  through its own `can_apply_change` gate (consent-based, revocable, fail-closed).
- Tests for all new modules; full suite green.

### Licensing
- Published under a layered model: **PolyForm Noncommercial 1.0.0** for the code;
  doctrine/safety/architecture/brand **All Rights Reserved**; commercial use via
  a separate **Doktrin AI Commercial License**; Fleet-HQ/B2B as a separate paid
  tier. See `LICENSE`, `NOTICE`, `LICENSING.md`.
- Added `.gitignore`, `.env.example`, `SECURITY.md`, `CONTRIBUTING.md`,
  `CODE_OF_CONDUCT.md`, GitHub funding config for public release.

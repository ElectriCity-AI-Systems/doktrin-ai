# DOKTRIN-AI — Licensing

DOKTRIN-AI uses a **layered, dual-license model**. The source is open and
"pay what you want" for noncommercial users; commercial and fleet use are paid.
This page is a plain-language summary — the binding texts are `LICENSE` (PolyForm
Noncommercial 1.0.0) and `NOTICE` (proprietary reservations).

## TL;DR — what may I do?

| Who / what                                                        | Allowed under the public release?                | License needed                          |
| ----------------------------------------------------------------- | ------------------------------------------------ | --------------------------------------- |
| Individual: run, study, modify, self-host for personal use        | ✅ Yes, free                                      | PolyForm Noncommercial 1.0.0            |
| Researcher / student / non-profit / school / gov / public-safety  | ✅ Yes, free                                      | PolyForm Noncommercial 1.0.0            |
| Hobby / homelab / testing / evaluation                            | ✅ Yes, free                                      | PolyForm Noncommercial 1.0.0            |
| Use **inside a business / for-profit** (even internal IT)         | ❌ No                                             | **Doktrin AI Commercial License**       |
| Sell it, or offer it / a derivative as a paid or hosted service   | ❌ No                                             | **Doktrin AI Commercial License**       |
| **Fleet-HQ** central management of multiple devices (B2B)         | ❌ No                                             | **Fleet-HQ paid license tier**          |
| Reuse the **doctrine text, safety model, architecture, or brand** | ❌ No (All Rights Reserved)                       | Written permission                      |

If you are unsure which column you fall into, assume you need a commercial
license and contact us — we are friendly.

## 1. Source code — PolyForm Noncommercial 1.0.0

The code is free for **any noncommercial purpose** (personal, research,
education, non-profits, government, public-safety/health). You may run, modify,
and redistribute it for those purposes, provided you keep the `LICENSE` and
`NOTICE` files with it. See `LICENSE` for the binding terms.

"Pay what you want": there is no fee for noncommercial use. If DOKTRIN-AI is
useful to you, voluntary support is genuinely appreciated and funds continued
development — **[❤ Donate via PayPal](https://www.paypal.com/donate/?hosted_button_id=M5YN7K6JRF72L)**
— but it is never required for noncommercial use.

## 2. Proprietary core — All Rights Reserved

The DOKTRIN doctrine text, the safety / fail-closed governance model, the system
architecture, and the **DOKTRIN / DOKTRIN-AI** name and branding are **not** open
licensed. The PolyForm grant explicitly excludes them. You may run the software
as shipped, but you may not extract, relicense, rebrand, or build derivative
products from these elements without written permission. See `NOTICE`.

## 3. Doktrin AI Commercial License (paid)

Required for **any** commercial use, including:

- use within a for-profit company (including internal/IT operations),
- bundling or embedding DOKTRIN-AI in a commercial product (OEM),
- offering DOKTRIN-AI, or a derivative, as a paid or hosted/managed service.

The commercial license additionally grants warranty/support options and removes
the noncommercial restriction. Terms and pricing are individual.

## 4. Fleet-HQ / B2B (separate paid tier)

The Fleet-HQ server mode (`DOKTRIN_SERVER_MODE=1`) — central remote management,
30-day trial → subscription → coupling, and steering of many customer devices —
is a commercial capability offered under a **separate paid license tier**, priced
by device/customer capacity. It is shipped in the source for transparency and
evaluation but **may not be operated commercially** without this tier.

> Per-server capacity (default coefficients, RAM-bound): Small 2 vCPU/4 GB
> ≈ 1,644 devices · Medium 4/8 ≈ 3,556 · Large 8/16 ≈ 7,379 · X-Large 16/32
> ≈ 15,025 (÷ plan device-cap = customers/server). See the in-app capacity
> calculator (Fleet tab) and `modules/capacity_planner.py`.

## Contributions

By submitting a contribution (pull request, patch) you agree it may be
distributed under **both** the PolyForm Noncommercial license **and** the
Doktrin AI Commercial License — i.e. you grant the project a license to use your
contribution under the commercial terms as well. See `CONTRIBUTING.md`. This
keeps the dual-license model intact.

## Contact

Commercial, Fleet-HQ, OEM, or brand-use licensing:
**pierrestephan57@gmail.com**

> This document is an informational summary and is not legal advice. Where this
> summary and the `LICENSE` / `NOTICE` files differ, those files govern.

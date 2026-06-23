## What & why

<!-- Describe the change and the motivation. Link any issue. -->

## Checklist

- [ ] Tests pass: `python3 -m unittest discover -s tests -v`
- [ ] No host-mutation paths added outside the allowlist + `can_apply_change` gate
- [ ] Stays fail-closed / feature-flag gated; degrades cleanly without optional deps
- [ ] No secrets or runtime state committed
- [ ] Commits signed off (`git commit -s`) — I agree to the dual-license terms in `CONTRIBUTING.md`

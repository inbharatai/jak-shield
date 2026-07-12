# Dependabot configuration fix

The Dependabot `groups.update-types` field accepts only semantic version levels (`major`, `minor`, and `patch`). Security update grouping must use `applies-to: security-updates` instead.

The repository now uses:

- a `security` group with `applies-to: security-updates`; and
- a separate `routine-minor-and-patch` group for version updates.

This keeps security updates grouped without using an invalid `security-update` value.

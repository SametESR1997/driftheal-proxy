## Summary

<!-- Briefly describe what this PR changes and why. -->

## Type of Change

- [ ] `feat`: New feature
- [ ] `fix`: Bug fix
- [ ] `security`: Security or privacy hardening
- [ ] `docs`: Documentation update
- [ ] `refactor` / `chore` / `test`: Maintenance or tests

## Verification

- [ ] `pnpm run typecheck`
- [ ] `pnpm run lint`
- [ ] `pnpm test`
- [ ] `pnpm run build:web`

## Security & Privacy Checklist

- [ ] No secrets, tokens, `.env.local`, or unmasked PII included in code, tests, or logs
- [ ] Provider verification still runs on raw HTTP bytes before JSON parsing (if touched)
- [ ] Tenant isolation (`owner_id`) and SSRF/sandbox invariants are preserved (if touched)

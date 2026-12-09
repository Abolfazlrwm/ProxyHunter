## Summary

<!-- What does this change and why? Link related issues (Fixes #123). -->

## Type of change

- [ ] Bug fix
- [ ] New feature (protocol, source type, output, API, ...)
- [ ] Documentation
- [ ] Refactoring / maintenance
- [ ] Source list update

## Checklist

- [ ] `make lint` passes (ruff + mypy)
- [ ] `make test` passes; new behaviour is covered by tests (no fake results or hard-coded successes)
- [ ] No credentials, real share links, databases or private configuration are committed
- [ ] Network access goes through `SafeHttpClient` / the tester's dialer (SSRF & rate limits apply)
- [ ] Secrets cannot appear in logs, errors, `statistics.json` or the API beyond published links
- [ ] Docs, `config/settings.yaml` comments and `CHANGELOG.md` updated if user-visible

## Notes for reviewers

<!-- Anything that needs special attention, trade-offs, follow-ups. -->

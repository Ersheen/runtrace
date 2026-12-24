# RunTrace TDD Evidence

## Source

- New source plan: `C:\Users\USER\Downloads\Implementation plan CallFence and RunTrace (1).md`
- Hardening remaining work: sanitization fidelity and a single authoritative CLI/reporting path.

## Journeys

- `--sanitize` must not expose account, principal, role, issuer, parameter name, or bucket name values.
- Aliases for the same role ARN must remain consistent across request and issuer fields.
- Rich subcommands must use the internal ingest, correlation, coverage, and report path.

## Validation

| Guarantee | Test or command | Result |
|---|---|---|
| Sanitizer removes private identity/resource fields | `TestSanitizeRedactsIdentityAndResourceFields` | PASS |
| Sanitizer preserves role alias consistency | `TestSanitizeRedactsIdentityAndResourceFields` | PASS |
| Full RunTrace suite passes | `go test ./...` | PASS |
| Race suite passes | `go test -race ./...` | PASS |
| Vet passes | `go vet ./...` | PASS |
| Correlation coverage | `go test -cover ./...` | 90.1% |
| Report coverage | `go test -cover ./...` | 100.0% |

RED evidence:

```text
--- FAIL: TestSanitizeRedactsIdentityAndResourceFields
sanitized output leaked "111111111111"
```

GREEN evidence:

```text
ok runtrace
ok runtrace/internal/correlate coverage: 90.1%
ok runtrace/internal/report coverage: 100.0%
```

## Known gaps

Live GitHub-to-AWS attribution remains unverified. Synthetic fixtures may only support the conservative verdict behavior documented in the README and handoff.

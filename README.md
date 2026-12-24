# RunTrace

RunTrace analyzes supplied CloudTrail records locally and produces evidence-linked findings about possible GitHub Actions runs. It is an offline investigation tool; synthetic fixtures do not establish verified GitHub-to-AWS attribution.

## Quick start

Requires Go 1.27.5 with toolchain auto-selection enabled. From this directory:

```sh
go run ./cmd/runtrace ingest --case fixtures/routine-deploy
go run ./cmd/runtrace explain --case fixtures/routine-deploy write-1
go run ./cmd/runtrace coverage --case fixtures/routine-deploy
go run ./cmd/runtrace report --case fixtures/routine-deploy --json report.json --html report.html
```

Open `report.html` in a browser. The routine fixture returns `insufficient` because its run identity is not independently verified. Output files must not already exist. See [scenarios](SCENARIOS.md) for other fixtures, including overlapping sessions, forged claims, reruns, denied calls, and coverage gaps.

For your own CloudTrail Records JSON, AWS CLI lookup-events JSON, or gzip export, use `--input FILE`. Optional `--metadata FILE` supplies analysis options. Keep real exports outside synced folders and review generated reports before sharing them.

## Other commands

The root `go run . sample.json` command is the older feasibility probe and remains for compatibility. `go run . --sanitize raw/sts.json raw/writes.json` creates a minimal aliased fixture; inspect its output before sharing. The authoritative correlation and report path is `go run ./cmd/runtrace`.

`go run ./cmd/capture` performs scoped, read-only AWS lookups when an authenticated AWS CLI profile is available, or summarizes supplied lookup-events files offline. See [sandbox notes](sandbox/README.md). The files in `sandbox/` are examples and have not been deployed as a live capture workflow.

## Verification and limits

Run `go test ./...` and `go vet ./...`. The latest local source-copy checks also passed race tests and build on Go 1.27.5. Fresh Staticcheck, govulncheck, and hosted CI remain unverified.

RunTrace links writes to STS sessions by temporary access key and records coverage, errors, ambiguity, and missing evidence. A matching key, session name, user agent, or self-reported run ID alone does not prove GitHub identity. Real GitHub-to-AWS attribution has not been validated. AI-assisted implementation.

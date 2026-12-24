# RunTrace Phase 0 Scenarios (A–G)

Use this matrix to resolve the Phase 0 Go/No-Go decision in [README.md](README.md) using isolated live AWS sandbox captures stored outside synced directories.

| Scenario | Condition | What to Record | Expected Check |
| --- | --- | --- | --- |
| **A** | Overlapping default sessions | Multiple concurrent GitHub Actions runs using default `AssumeRoleWithWebIdentity` | Verify whether `transactionContext` or `AccessKeyID` distinguishes sessions (`UniqueLinks` vs `AmbiguousLinks`) |
| **B** | Explicit session names | Custom `role-session-name` set in workflow | Confirm whether `sessionName` overwrites or preserves `transactionContext` fields |
| **C** | Pre-`6.2.0` actions | Older `aws-actions/configure-aws-credentials` version | Check whether `runId`/`runAttempt` are absent (`session_only` vs `context_present`) |
| **D** | Propagated identity | Separate `-run` and `-attempt` passed to `cmd/capture` | Verify `MatchingPairs` vs `ConflictingPairs` against independently recorded run metadata |
| **E** | Workflow reruns | Same `runId` with incremented `runAttempt` (pass `-run` and `-attempt`) | Confirm `runAttempt` updates accurately on rerun (`MatchingPairs == Writes`, `ConflictingPairs == 0`) |
| **F** | Denied requests | `ssm:PutParameter` denied by IAM policy | Confirm `Denied` increments and raw `ErrorCode` / `SessionIssuer.Arn` are captured |
| **G** | Misleading session names | Crafted `role-session-name` containing another run's ID | Confirm attribution never relies on `UserAgent` or session name substrings alone |

## Go / No-Go Gate

1. **Stop & publish findings** if propagated `userIdentity.transactionContext` already uniquely and reliably attributes all target writes and historical logs add no signal.
2. **Proceed to Phase 1** only if additional verification is needed: validate OIDC issuer, AWS account ID, `eventTime` window, and GitHub API run evidence before generating attribution reports.

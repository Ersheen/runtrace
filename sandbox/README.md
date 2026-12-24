# RunTrace Phase 0 Sandbox Setup

> **Before using GitHub credentials:** revoke any previously exposed GitHub PAT, and confirm your GitHub Actions no-cost minutes and AWS Free plan billing/credits.

## 1. AWS Setup (Free Plan / Least Privilege)

1. Create an AWS budget alert before provisioning anything.
2. Add GitHub's OIDC provider (`https://token.actions.githubusercontent.com`, audience `sts.amazonaws.com`).
3. Create an IAM role using [iam-trust-policy.json](iam-trust-policy.json) (replace `<ACCOUNT_ID>`, `<OWNER>/<REPO>`; note repositories created after 15 July 2026 use `repo:OWNER@ID/REPO@ID:...` subject format) and attach [iam-permissions-policy.json](iam-permissions-policy.json) (replace `<REGION>`, `<ACCOUNT_ID>`).
4. For Scenario D/E (Trusted Identity Propagation), apply [context-provider.json](context-provider.json):
   ```bash
   aws iam update-open-id-connect-provider \
     --open-id-connect-provider-arn "$OIDC_PROVIDER_ARN" \
     --context-provider file://context-provider.json
   ```

## 2. GitHub Repository Setup (`Ersheen/runtrace-sandbox`)

1. Copy [workflow-phase0.yml](workflow-phase0.yml) to `.github/workflows/phase0.yml` in `Ersheen/runtrace-sandbox`.
2. Set repository variables `RUNTRACE_ROLE_ARN` and `RUNTRACE_AWS_REGION`.
3. Trigger Scenarios A–G via `workflow_dispatch`, then collect read-only CloudTrail events locally with `go run ./cmd/capture` (see [../SCENARIOS.md](../SCENARIOS.md)).
4. Delete the test IAM role and `/runtrace/*` SSM parameter when finished.

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"runtrace/internal/cloudtrail"
	"strings"
	"testing"
)

func TestEvidence(t *testing.T) {
	b, err := os.ReadFile("sample.json")
	if err != nil {
		t.Fatal(err)
	}
	r, err := inspect(b)
	if err != nil || len(r) != 3 || r[0].Status != "context_present" || r[0].Attempt != "2" || r[1].Status != "error_event" || r[2].Status != "no_session" {
		t.Fatal(r, err)
	}
	r, err = inspect(bytes.ReplaceAll(b, []byte("transactionContext"), []byte("sessionName")))
	if err != nil || r[0].Status != "session_only" {
		t.Fatal(r, err)
	}
	if _, err = inspect([]byte("{}")); err == nil {
		t.Fatal("missing records")
	}
}
func TestEdgeCases(t *testing.T) {
	f := false
	events := []cloudtrail.Event{
		{
			EventID:     "sts1",
			EventSource: "sts.amazonaws.com",
			EventName:   "AssumeRoleWithWebIdentity",
		},
		{
			EventID:     "err-with-session",
			EventSource: "ssm.amazonaws.com",
			EventName:   "PutParameter",
			ErrorCode:   "AccessDenied",
			ReadOnly:    &f,
		},
		{
			EventID:     "missing-readonly",
			EventSource: "ssm.amazonaws.com",
			EventName:   "PutParameter",
		},
	}
	events[0].UserIdentity.TransactionContext = map[string]any{"runId": "999", "runAttempt": "1", "repositoryId": "secret-repo-42"}
	events[0].ResponseElements.Credentials.AccessKeyID = "ASIA123"
	events[1].UserIdentity.AccessKeyID = "ASIA123"
	events[2].UserIdentity.AccessKeyID = "ASIA123"
	res, err := correlate(events)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || res[0].Event != "err-with-session" || res[0].Status != "error_event" {
		t.Fatalf("expected 1 error_event, got %+v", res)
	}
	sanitized := redact(events)
	raw, err := json.Marshal(sanitized)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "secret-repo-42") || strings.Contains(string(raw), "ASIA123") {
		t.Fatalf("sanitized output leaked identifier: %s", raw)
	}
	if _, ok := sanitized[0].UserIdentity.TransactionContext["repositoryId"].(string); !ok {
		t.Fatalf("expected aliased repositoryId, got %+v", sanitized[0].UserIdentity.TransactionContext)
	}
}

func TestSanitizeRedactsIdentityAndResourceFields(t *testing.T) {
	events := []cloudtrail.Event{{
		EventID:     "private-event",
		EventSource: "sts.amazonaws.com",
		EventName:   "AssumeRoleWithWebIdentity",
		UserAgent:   "aws-cli/run",
	}}
	events[0].UserIdentity.AccountID = "111111111111"
	events[0].UserIdentity.PrincipalID = "AIDAEXAMPLE:private-user"
	events[0].UserIdentity.SessionContext.SessionIssuer.Arn = "arn:aws:iam::111111111111:role/private-role"
	events[0].RequestParameters.RoleArn = "arn:aws:iam::111111111111:role/private-role"
	events[0].RequestParameters.Name = "private-parameter"
	events[0].RequestParameters.BucketName = "private-bucket"

	sanitized := redact(events)
	raw, err := json.Marshal(sanitized)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{
		"111111111111",
		"AIDAEXAMPLE",
		"private-user",
		"private-role",
		"private-parameter",
		"private-bucket",
	} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("sanitized output leaked %q: %s", secret, raw)
		}
	}
	if sanitized[0].RequestParameters.RoleArn != sanitized[0].UserIdentity.SessionContext.SessionIssuer.Arn {
		t.Fatalf("role aliases lost consistency: %+v", sanitized[0])
	}
}

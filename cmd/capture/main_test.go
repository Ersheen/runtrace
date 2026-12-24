package main

import (
	"encoding/json"
	"runtrace/internal/cloudtrail"
	"testing"
)

func TestCapture(t *testing.T) {
	var s, w cloudtrail.Event
	s.EventID = "session"
	s.EventSource = "sts.amazonaws.com"
	s.EventName = "AssumeRoleWithWebIdentity"
	s.RequestParameters.RoleArn = "role"
	s.ResponseElements.Credentials.AccessKeyID = "K"
	s.UserIdentity.TransactionContext = map[string]any{"runId": "123", "runAttempt": "2"}
	w.EventID = "write"
	w.EventName = "PutParameter"
	w.EventSource = "ssm.amazonaws.com"
	w.RequestParameters.Name = "/runtrace/a"
	w.UserIdentity.SessionContext.SessionIssuer.Arn = "role"
	w.UserIdentity.AccessKeyID = "K"
	denied := w
	denied.EventID = "denied"
	denied.ErrorCode = "AccessDenied"
	other := w
	other.EventID = "other"
	other.RequestParameters.Name = "other"
	missing := w
	missing.EventID = "missing"
	missing.UserIdentity.AccessKeyID = ""
	page := func(events ...cloudtrail.Event) []byte {
		var rows []map[string]string
		for _, e := range events {
			b, _ := json.Marshal(e)
			rows = append(rows, map[string]string{"CloudTrailEvent": string(b)})
		}
		b, _ := json.Marshal(map[string]any{"Events": rows})
		return b
	}
	r, err := analyze("role", "/runtrace/a", "123", "2", page(w, denied, other, missing), page(s, w))
	if err != nil || r.Writes != 2 || r.Denied != 1 || r.MatchingPairs != 1 || r.MissingLinks != 1 || r.UniqueLinks != 1 {
		t.Fatal(r, err)
	}
	r, err = analyze("role", "/runtrace/a", "123", "1", page(s, w))
	if err != nil || r.ConflictingPairs != 1 {
		t.Fatal(r, err)
	}
	s2 := s
	s2.EventID = "second"
	r, err = analyze("role", "/runtrace/a", "", "", page(s, s2, w))
	if err != nil || r.AmbiguousLinks != 1 || r.UniqueLinks != 0 {
		t.Fatal(r, err)
	}
	if _, err = analyze("role", "/runtrace/a", "", "", []byte(`{"Events":[],"NextToken":"more"}`)); err == nil {
		t.Fatal("incomplete export accepted")
	}
}
func TestCaptureEdgeCases(t *testing.T) {
	var s, w, unauth, otherErr cloudtrail.Event
	s.EventID = "s1"
	s.EventSource = "sts.amazonaws.com"
	s.EventName = "AssumeRoleWithWebIdentity"
	s.RequestParameters.RoleArn = "arn:aws:iam::000000000000:role/runtrace"
	s.ResponseElements.Credentials.AccessKeyID = "K1"
	s.UserAgent = "actions-runner/run-555"
	s.UserIdentity.TransactionContext = map[string]any{"runId": "555", "runAttempt": "1"}

	w.EventID = "w1"
	w.EventSource = "ssm.amazonaws.com"
	w.EventName = "PutParameter"
	w.RequestParameters.Name = "/runtrace/demo"
	w.UserIdentity.SessionContext.SessionIssuer.Arn = "arn:aws:iam::000000000000:role/runtrace"
	w.UserIdentity.AccessKeyID = "K1"

	unauth = w
	unauth.EventID = "w2"
	unauth.ErrorCode = "UnauthorizedOperation"

	otherErr = w
	otherErr.EventID = "w3"
	otherErr.ErrorCode = "ThrottlingException"

	var rows []map[string]string
	for _, e := range []cloudtrail.Event{s, w, unauth, otherErr} {
		b, _ := json.Marshal(e)
		rows = append(rows, map[string]string{"CloudTrailEvent": string(b)})
	}
	doc, _ := json.Marshal(map[string]any{"Events": rows})

	r, err := analyze("arn:aws:iam::000000000000:role/runtrace", "/runtrace/demo", "555", "1", doc)
	if err != nil {
		t.Fatal(err)
	}
	if r.Denied != 1 || r.OtherErrors != 1 || r.AgentContainsExpectedID != 1 || r.ContextPairs != 1 || r.LinkedContextPairs != 1 || r.MatchingPairs != 1 {
		t.Fatalf("unexpected report: %+v", r)
	}

	if err := validateArgs("bad", "/runtrace/demo", "", ""); err == nil {
		t.Fatal("expected invalid role error")
	}
	if err := validateArgs("arn:aws:iam::000000000000:role/runtrace", "/other/demo", "", ""); err == nil {
		t.Fatal("expected invalid parameter error")
	}
	if err := validateArgs("arn:aws:iam::000000000000:role/runtrace", "/runtrace/demo", "555", ""); err == nil {
		t.Fatal("expected mismatched run/attempt error")
	}
	if err := validateArgs("arn:aws:iam::000000000000:role/runtrace", "/runtrace/demo", "555", "1"); err != nil {
		t.Fatalf("expected valid args, got %v", err)
	}
}

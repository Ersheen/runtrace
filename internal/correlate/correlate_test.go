package correlate

import (
	"runtrace/internal/cloudtrail"
	"strings"
	"testing"
)

func boolPtr(b bool) *bool { return &b }

func makeSTS(id, key, runID, attempt, sessionName, ua string) cloudtrail.Event {
	var e cloudtrail.Event
	e.EventID = id
	e.EventSource = "sts.amazonaws.com"
	e.EventName = "AssumeRoleWithWebIdentity"
	e.UserAgent = ua
	e.RequestParameters.RoleSessionName = sessionName
	e.UserIdentity.PrincipalID = "AROAX:repo:Ersheen/runtrace-sandbox:ref:refs/heads/main"
	if runID != "" || attempt != "" {
		e.UserIdentity.TransactionContext = map[string]any{
			"runId":        runID,
			"runAttempt":   attempt,
			"repositoryId": "999",
		}
	}
	e.ResponseElements.Credentials.AccessKeyID = key
	return e
}

func makeWrite(id, key string) cloudtrail.Event {
	var e cloudtrail.Event
	e.EventID = id
	e.EventSource = "ssm.amazonaws.com"
	e.EventName = "PutParameter"
	e.ReadOnly = boolPtr(false)
	e.UserIdentity.AccessKeyID = key
	return e
}

func TestTwelveFixtureCases(t *testing.T) {
	t.Run("1_routine_deploy_with_propagation", func(t *testing.T) {
		r, err := Analyze([]cloudtrail.Event{
			makeSTS("s1", "K1", "100", "1", "", "aws-sdk-js"),
			makeWrite("w1", "K1"),
		}, Options{})
		if err != nil || len(r.Findings) != 1 || r.Findings[0].Verdict != VerdictInsufficient || r.Findings[0].Evidence[1].Run.RunID != "100" || r.Findings[0].Evidence[1].Run.Attempt != 1 {
			t.Fatalf("got %+v err=%v", r, err)
		}
	})

	t.Run("2_overlapping_runs_default_names_no_run_id", func(t *testing.T) {
		r, err := Analyze([]cloudtrail.Event{
			makeSTS("s1", "K1", "", "", "GitHubActions", ""),
			makeSTS("s2", "K1", "", "", "GitHubActions", ""),
			makeWrite("w1", "K1"),
		}, Options{})
		if err != nil || len(r.Findings) != 1 || r.Findings[0].Verdict != VerdictAmbiguous {
			t.Fatalf("got %+v err=%v", r, err)
		}
	})

	t.Run("3_run_specific_session_names_no_propagation", func(t *testing.T) {
		r, err := Analyze([]cloudtrail.Event{
			makeSTS("s1", "K1", "", "", "gha-200-1", "gha-200-1"),
			makeWrite("w1", "K1"),
		}, Options{})
		if err != nil || len(r.Findings) != 1 || r.Findings[0].Verdict != VerdictSelfReported || r.Findings[0].Run.RunID != "200" {
			t.Fatalf("got %+v err=%v", r, err)
		}
	})

	t.Run("4_rerun_with_propagation_attempt_2", func(t *testing.T) {
		r, err := Analyze([]cloudtrail.Event{
			makeSTS("s1", "K1", "100", "2", "", ""),
			makeWrite("w1", "K1"),
		}, Options{})
		if err != nil || r.Findings[0].Verdict != VerdictInsufficient || r.Findings[0].Evidence[1].Run.Attempt != 2 {
			t.Fatalf("got %+v err=%v", r, err)
		}
	})

	t.Run("5_forged_session_name_propagation_on", func(t *testing.T) {
		r, err := Analyze([]cloudtrail.Event{
			makeSTS("s1", "K1", "100", "1", "gha-999-1", ""),
			makeWrite("w1", "K1"),
		}, Options{})
		if err != nil || r.Findings[0].Verdict != VerdictAmbiguous || len(r.Findings[0].Conflicts) == 0 {
			t.Fatalf("got %+v err=%v", r, err)
		}
	})

	t.Run("6_forged_session_name_no_propagation", func(t *testing.T) {
		r, err := Analyze([]cloudtrail.Event{
			makeSTS("s1", "K1", "", "", "gha-999-1", ""),
			makeWrite("w1", "K1"),
		}, Options{})
		if err != nil || r.Findings[0].Verdict != VerdictSelfReported || r.Findings[0].Verdict == VerdictResolved {
			t.Fatalf("got %+v err=%v", r, err)
		}
	})

	t.Run("7_forged_receipt_agreeing_with_forged_name", func(t *testing.T) {
		r, err := Analyze([]cloudtrail.Event{
			makeSTS("s1", "K1", "", "", "gha-999-1", ""),
			makeWrite("w1", "K1"),
		}, Options{Receipts: []Receipt{{EventID: "w1", RunID: "999", Attempt: 1}}})
		if err != nil || r.Findings[0].Verdict != VerdictSelfReported || r.Findings[0].Verdict == VerdictResolved {
			t.Fatalf("got %+v err=%v", r, err)
		}
	})

	t.Run("8_session_record_missing", func(t *testing.T) {
		r, err := Analyze([]cloudtrail.Event{
			makeWrite("w1", "K-missing"),
		}, Options{})
		if err != nil || r.Findings[0].Verdict != VerdictInsufficient {
			t.Fatalf("got %+v err=%v", r, err)
		}
	})

	t.Run("9_duplicated_and_late_records", func(t *testing.T) {
		sts := makeSTS("s1", "K1", "100", "1", "", "")
		w := makeWrite("w1", "K1")
		r, err := Analyze([]cloudtrail.Event{w, sts, w, sts}, Options{})
		if err != nil || len(r.Findings) != 1 || r.Findings[0].Verdict != VerdictInsufficient || r.Findings[0].Evidence[1].Run.RunID != "100" {
			t.Fatalf("got %+v err=%v", r, err)
		}
	})

	t.Run("10_denied_call", func(t *testing.T) {
		d := makeWrite("w-denied", "K1")
		d.ErrorCode = "AccessDenied"
		r, err := Analyze([]cloudtrail.Event{
			makeSTS("s1", "K1", "100", "1", "", ""),
			d,
		}, Options{})
		if err != nil || len(r.Findings) != 0 || len(r.Denied) != 1 || r.Denied[0].EventID != "w-denied" {
			t.Fatalf("got %+v err=%v", r, err)
		}
	})

	t.Run("11_role_chaining", func(t *testing.T) {
		var chainedSTS cloudtrail.Event
		chainedSTS.EventID = "s-chain"
		chainedSTS.EventSource = "sts.amazonaws.com"
		chainedSTS.EventName = "AssumeRole"
		chainedSTS.ResponseElements.Credentials.AccessKeyID = "K-chain"

		w := makeWrite("w1", "K-chain")
		w.UserIdentity.SessionContext.SessionIssuer.Type = "Role"
		r, err := Analyze([]cloudtrail.Event{chainedSTS, w}, Options{})
		if err != nil || len(r.Findings) != 1 || r.Findings[0].Verdict != VerdictInsufficient {
			t.Fatalf("got %+v err=%v", r, err)
		}
	})

	t.Run("12_s3_object_writes_data_events_off", func(t *testing.T) {
		r, err := Analyze([]cloudtrail.Event{
			makeSTS("s1", "K1", "100", "1", "", ""),
			makeWrite("w1", "K1"),
		}, Options{ExpectS3DataEvents: true})
		if err != nil {
			t.Fatal(err)
		}
		foundGap := false
		for _, row := range r.Coverage {
			if row.EventSource == "s3.amazonaws.com" && strings.Contains(row.Note, "s3_data_events_gap") {
				foundGap = true
			}
		}
		if !foundGap {
			t.Fatalf("expected S3 data events gap in coverage: %+v", r.Coverage)
		}
	})
}

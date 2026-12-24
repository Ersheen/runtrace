package correlate

import (
	"runtrace/internal/cloudtrail"
	"testing"
)

func TestConservativeAttribution(t *testing.T) {
	t.Run("ordinary role issuer is not chaining", func(t *testing.T) {
		s := makeSTS("s", "K", "", "", "gha-100-1", "")
		w := makeWrite("w", "K")
		w.UserIdentity.SessionContext.SessionIssuer.Type = "Role"
		r, err := Analyze([]cloudtrail.Event{s, w}, Options{})
		if err != nil || r.Findings[0].Verdict != VerdictSelfReported {
			t.Fatalf("%+v %v", r, err)
		}
	})
	t.Run("imported context does not prove identity", func(t *testing.T) {
		r, err := Analyze([]cloudtrail.Event{makeSTS("s", "K", "100", "1", "", ""), makeWrite("w", "K")}, Options{})
		if err != nil || r.Findings[0].Verdict != VerdictInsufficient {
			t.Fatalf("%+v %v", r, err)
		}
		for _, e := range r.Findings[0].Evidence {
			if e.Signed {
				t.Fatal("unsigned import labeled signed")
			}
		}
	})
	t.Run("all receipts contribute conflicts", func(t *testing.T) {
		r, err := Analyze([]cloudtrail.Event{makeSTS("s", "K", "", "", "", ""), makeWrite("w", "K")}, Options{Receipts: []Receipt{{EventID: "w", RunID: "100", Attempt: 1}, {EventID: "w", RunID: "200", Attempt: 1}}})
		if err != nil || r.Findings[0].Verdict != VerdictAmbiguous {
			t.Fatalf("%+v %v", r, err)
		}
	})
}

func TestSessionConstraintsAndMetadata(t *testing.T) {
	for _, test := range []struct {
		name   string
		mutate func(*cloudtrail.Event, *cloudtrail.Event)
	}{
		{"role", func(s, w *cloudtrail.Event) {
			s.RequestParameters.RoleArn = "arn:aws:iam::111111111111:role/a"
			w.UserIdentity.SessionContext.SessionIssuer.Arn = "arn:aws:iam::111111111111:role/b"
		}},
		{"account", func(s, w *cloudtrail.Event) {
			s.RequestParameters.RoleArn = "arn:aws:iam::111111111111:role/a"
			w.UserIdentity.AccountID = "222222222222"
		}},
		{"time", func(s, w *cloudtrail.Event) {
			s.EventTime = "2026-12-01T00:01:00Z"
			w.EventTime = "2026-12-01T00:00:00Z"
		}},
		{"expired", func(s, w *cloudtrail.Event) {
			s.ResponseElements.Credentials.Expiration = "2026-12-01T00:00:00Z"
			w.EventTime = "2026-12-01T00:01:00Z"
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := makeSTS("s", "K", "", "", "gha-100-1", "")
			w := makeWrite("w", "K")
			test.mutate(&s, &w)
			r, err := Analyze([]cloudtrail.Event{s, w}, Options{})
			if err != nil || r.Findings[0].Verdict != VerdictInsufficient {
				t.Fatalf("%+v %v", r, err)
			}
		})
	}
	s := makeSTS("s", "K", "", "", "gha-100-1", "")
	s.EventTime = "2026-12-01T00:00:00Z"
	for _, run := range []RunMetadata{{RunRef: RunRef{RunID: "200", Attempt: 1}}, {RunRef: RunRef{RunID: "100", Attempt: 1}, StartedAt: "2026-12-02T00:00:00Z"}} {
		r, err := Analyze([]cloudtrail.Event{s, makeWrite("w", "K")}, Options{Runs: []RunMetadata{run}})
		if err != nil || r.Findings[0].Verdict != VerdictAmbiguous {
			t.Fatalf("%+v %v", r, err)
		}
	}
	if sameRun(&RunRef{RepoID: "1", RunID: "100", Attempt: 1}, &RunRef{RepoID: "2", RunID: "100", Attempt: 1}) {
		t.Fatal("ignored repository contradiction")
	}
}

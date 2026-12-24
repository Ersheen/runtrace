package correlate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtrace/internal/cloudtrail"
	"testing"
)

func TestFixtureReplay(t *testing.T) {
	dirs, err := filepath.Glob("../../fixtures/*")
	if err != nil || len(dirs) < 12 {
		t.Fatalf("need 12 fixtures: %v", err)
	}
	for _, dir := range dirs {
		t.Run(filepath.Base(dir), func(t *testing.T) {
			data, err := cloudtrail.ReadFile(filepath.Join(dir, "events.json"))
			if err != nil {
				t.Fatal(err)
			}
			events, err := cloudtrail.Decode(data)
			if err != nil {
				t.Fatal(err)
			}
			var opts Options
			if b, err := os.ReadFile(filepath.Join(dir, "runs.json")); err == nil {
				if err = json.Unmarshal(b, &opts); err != nil {
					t.Fatal(err)
				}
			}
			data, err = os.ReadFile(filepath.Join(dir, "expected.json"))
			if err != nil {
				t.Fatal(err)
			}
			var expected struct {
				Verdicts map[string]Verdict `json:"verdicts"`
				Denied   int                `json:"denied"`
				Errors   int                `json:"errors"`
				Failure  bool               `json:"failure"`
				Gap      bool               `json:"gap"`
			}
			if err = json.Unmarshal(data, &expected); err != nil {
				t.Fatal(err)
			}
			report, err := Analyze(events, opts)
			if expected.Failure {
				if err == nil {
					t.Fatal("wanted input conflict")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(report.Findings) != len(expected.Verdicts) || len(report.Denied) != expected.Denied || len(report.Errors) != expected.Errors {
				t.Fatalf("counts: %+v", report)
			}
			for _, f := range report.Findings {
				if expected.Verdicts[f.EventID] != f.Verdict {
					t.Fatalf("%s: got %s want %s", f.EventID, f.Verdict, expected.Verdicts[f.EventID])
				}
				if f.Verdict == VerdictResolved {
					t.Fatal("offline fixture resolved")
				}
			}
			if expected.Gap {
				found := false
				for _, c := range report.Coverage {
					found = found || c.Note != ""
				}
				if !found {
					t.Fatal("missing gap")
				}
			}
		})
	}
}

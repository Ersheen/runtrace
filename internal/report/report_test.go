package report

import (
	"bytes"
	"runtrace/internal/correlate"
	"strings"
	"testing"
)

func TestReportJSONAndHTML(t *testing.T) {
	rep := correlate.Report{
		Findings: []correlate.Finding{{
			EventID:   "evt-1",
			Verdict:   correlate.VerdictAmbiguous,
			Run:       &correlate.RunRef{RunID: "123", Attempt: 1},
			Conflicts: []string{"<script>alert(1)</script>"},
			Evidence: []correlate.Evidence{{
				ID:     "sts-1",
				Source: "workflow:userAgent",
				Signed: false,
				Note:   "<img src=x onerror=alert(1)>",
			}},
		}},
		Denied: []correlate.DeniedCall{{
			EventID:     "evt-denied",
			EventSource: "ssm.amazonaws.com",
			EventName:   "PutParameter",
			ErrorCode:   "AccessDenied",
		}},
		Coverage: []correlate.CoverageRow{{
			EventSource: "ssm.amazonaws.com",
			EventName:   "PutParameter",
			Count:       1,
		}},
	}
	var jbuf bytes.Buffer
	if err := WriteJSON(&jbuf, rep); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(jbuf.String(), `"verdict": "ambiguous"`) {
		t.Fatalf("unexpected JSON: %s", jbuf.String())
	}

	var hbuf bytes.Buffer
	if err := WriteHTML(&hbuf, rep); err != nil {
		t.Fatal(err)
	}
	html := hbuf.String()
	if strings.Contains(html, "<script>") || strings.Contains(html, "<img ") {
		t.Fatalf("HTML output failed to escape untrusted text: %s", html)
	}
	if !strings.Contains(html, "evt-1") || !strings.Contains(html, "evt-denied") {
		t.Fatalf("missing expected IDs in HTML: %s", html)
	}
}

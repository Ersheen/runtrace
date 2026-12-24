package correlate

import (
	"fmt"
	"runtrace/internal/cloudtrail"
	"testing"
)

func benchmarkAnalyze(b *testing.B, n int) {
	events := make([]cloudtrail.Event, 0, n)
	for i := 0; i < n/2; i++ {
		key := fmt.Sprint("K", i)
		s := makeSTS(fmt.Sprint("s", i), key, "", "", fmt.Sprintf("gha-%d-1", i+1), "")
		s.EventTime = "2026-12-01T00:00:00Z"
		s.RequestParameters.RoleArn = "arn:aws:iam::111111111111:role/noise"
		w := makeWrite(fmt.Sprint("w", i), key)
		w.EventTime = "2026-12-01T00:01:00Z"
		w.UserIdentity.AccountID = "111111111111"
		w.UserIdentity.SessionContext.SessionIssuer.Arn = s.RequestParameters.RoleArn
		events = append(events, s, w)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		r, err := Analyze(events, Options{})
		if err != nil || len(r.Findings) != n/2 {
			b.Fatal(err)
		}
	}
}
func BenchmarkAnalyze10000(b *testing.B)  { benchmarkAnalyze(b, 10000) }
func BenchmarkAnalyze100000(b *testing.B) { benchmarkAnalyze(b, 100000) }

package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"runtrace/internal/cloudtrail"
	"testing"
)

func TestFormats(t *testing.T) {
	b, e := os.ReadFile("sample.json")
	if e != nil {
		t.Fatal(e)
	}
	events, e := cloudtrail.Decode(b)
	if e != nil {
		t.Fatal(e)
	}
	var lookup []map[string]string
	for _, v := range events {
		raw, _ := json.Marshal(v)
		lookup = append(lookup, map[string]string{"CloudTrailEvent": string(raw)})
	}
	doc, _ := json.Marshal(map[string]any{"Events": lookup})
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write(doc)
	w.Close()
	parsed, e := cloudtrail.Decode(buf.Bytes())
	if e != nil {
		t.Fatal(e)
	}
	rows, e := correlate(append(events, parsed...))
	if e != nil || len(rows) != 3 {
		t.Fatal(rows, e)
	}
	safe := redact(parsed)
	raw, _ := json.Marshal(safe)
	if bytes.Contains(raw, []byte("fake")) || bytes.Contains(raw, []byte(`"123"`)) {
		t.Fatal("identifier leaked")
	}
	rows, e = correlate(safe)
	if e != nil || rows[0].Status != "context_present" {
		t.Fatal(rows, e)
	}
	second := events[1]
	second.EventID = "other"
	rows, e = correlate(append(events, second))
	if e != nil || rows[0].Status != "ambiguous" {
		t.Fatal(rows, e)
	}
	second.EventID = events[1].EventID
	second.UserAgent = "conflict"
	if _, e = correlate(append(events, second)); e == nil {
		t.Fatal("accepted conflict")
	}
}
func TestMalformed(t *testing.T) {
	for _, raw := range []string{`{"Events":[{}]}`, `{"Records":[{}]}`, `{"Records":[]}`, "bad"} {
		if _, e := inspect([]byte(raw)); e == nil {
			t.Fatal(raw)
		}
	}
}
func TestSanitizedFixture(t *testing.T) {
	b, e := os.ReadFile("sanitized.json")
	if e != nil {
		t.Fatal(e)
	}
	rows, e := inspect(b)
	if e != nil || len(rows) != 3 || rows[0].Status != "context_present" {
		t.Fatalf("unexpected sanitized.json result: rows=%+v err=%v", rows, e)
	}
}

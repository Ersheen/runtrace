package cloudtrail

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func TestDecodeFormatsAndErrors(t *testing.T) {
	valid := []byte(`{"Records":[{"eventID":"one"}]}`)
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	z.Write(valid)
	z.Close()
	for _, raw := range [][]byte{valid, b.Bytes(), []byte(`{"Events":[{"CloudTrailEvent":"{\"eventID\":\"one\"}"}]}`)} {
		e, err := Decode(raw)
		if err != nil || len(e) != 1 || e[0].EventID != "one" {
			t.Fatalf("%+v %v", e, err)
		}
	}
	for _, raw := range [][]byte{nil, []byte(`{}`), []byte(`{"Records":[]}`), []byte(`{"Records":[{"eventID":"one","eventID":"two"}]}`), []byte(`{"Events":[{"CloudTrailEvent":"bad"}]}`), {31, 139, 0}, []byte(`{"Records":{}}`)} {
		if _, err := Decode(raw); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "with spaces.json")
	os.WriteFile(p, valid, 0600)
	if data, err := ReadFile(p); err != nil || !bytes.Equal(data, valid) {
		t.Fatal(err)
	}
	if _, err := ReadFile(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing file accepted")
	}
}

func FuzzDecode(f *testing.F) {
	f.Add([]byte(`{"Records":[{"eventID":"one"}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) < 1<<20 {
			_, _ = Decode(b)
		}
	})
}

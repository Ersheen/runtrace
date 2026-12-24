package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const events = `{"Records":[{"eventID":"write","eventSource":"ssm.amazonaws.com","eventName":"PutParameter","readOnly":false,"userIdentity":{"accessKeyId":"K"}}]}`

func TestCommands(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "events.json")
	if err := os.WriteFile(input, []byte(events), 0600); err != nil {
		t.Fatal(err)
	}
	// Expected output files are never inputs to attribution.
	os.WriteFile(filepath.Join(dir, "expected.json"), []byte(`malformed should be ignored`), 0600)
	saved := os.Stdout
	out, err := os.CreateTemp(t.TempDir(), "stdout")
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = out
	t.Cleanup(func() { os.Stdout = saved; out.Close() })
	for _, args := range [][]string{{"ingest", "--input", input}, {"coverage", "--case", dir}, {"explain", "--case", dir, "write"}, {"report", "--case", dir}} {
		if err := Run(args); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	j, h := filepath.Join(dir, "out.json"), filepath.Join(dir, "out.html")
	if err := Run([]string{"report", "--input", input, "--json", j, "--html", h}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(h)
	if err != nil || !strings.Contains(string(data), "write") {
		t.Fatalf("%v %s", err, data)
	}
	for _, args := range [][]string{nil, {"bad"}, {"report"}, {"report", "--case", dir, "--input", input}, {"report", "--case", dir, "extra"}, {"report", "--case", dir, "--metadata", input}, {"report", "--case", dir, "--json", input}, {"coverage", "--input", input, "--json", j}, {"explain", "--input", input}, {"explain", "--input", input, "missing"}, {"report", "--input", "missing"}} {
		if err := Run(args); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
	data, _ = os.ReadFile(input)
	if string(data) != events {
		t.Fatal("input overwritten")
	}
	os.WriteFile(filepath.Join(dir, "runs.json"), []byte(`invalid`), 0600)
	if err := Run([]string{"report", "--case", dir}); err == nil {
		t.Fatal("ignored invalid metadata")
	}
}

package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtrace/internal/cloudtrail"
	"runtrace/internal/correlate"
	"runtrace/internal/report"
)

func loadCase(dir string) (correlate.Report, error) {
	if dir == "" {
		return correlate.Report{}, errors.New("--case directory is required")
	}
	raw, err := cloudtrail.ReadFile(filepath.Join(dir, "events.json"))
	if err != nil {
		return correlate.Report{}, err
	}
	events, err := cloudtrail.Decode(raw)
	if err != nil {
		return correlate.Report{}, err
	}
	var opts correlate.Options
	if optRaw, err := cloudtrail.ReadFile(filepath.Join(dir, "runs.json")); err == nil {
		if err := json.Unmarshal(optRaw, &opts); err != nil {
			return correlate.Report{}, fmt.Errorf("invalid runs.json: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return correlate.Report{}, err
	}
	return correlate.Analyze(events, opts)
}

func Run(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: runtrace <ingest|explain|report|coverage> (--case DIR | --input FILE) [options]")
	}
	sub := args[0]
	if sub != "ingest" && sub != "explain" && sub != "report" && sub != "coverage" {
		return fmt.Errorf("unknown subcommand %q", sub)
	}
	fs := flag.NewFlagSet(sub, flag.ContinueOnError)
	caseDir := fs.String("case", "", "case fixture directory")
	input := fs.String("input", "", "CloudTrail Records, lookup-events JSON or gzip export")
	metadata := fs.String("metadata", "", "optional receipts and coverage options JSON for --input")
	jsonOut := fs.String("json", "", "JSON output path (report)")
	htmlOut := fs.String("html", "", "HTML output path (report)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if (*caseDir == "") == (*input == "") {
		return errors.New("specify exactly one of --case or --input")
	}
	if *metadata != "" && *input == "" {
		return errors.New("--metadata requires --input")
	}
	if sub != "report" && (*jsonOut != "" || *htmlOut != "") {
		return errors.New("output path options require report")
	}
	if sub != "explain" && fs.NArg() != 0 {
		return errors.New("unexpected positional argument")
	}
	var rep correlate.Report
	var err error
	if *caseDir != "" {
		rep, err = loadCase(*caseDir)
	} else {
		var raw []byte
		raw, err = cloudtrail.ReadFile(*input)
		if err == nil {
			var events []cloudtrail.Event
			events, err = cloudtrail.Decode(raw)
			if err == nil {
				var opts correlate.Options
				if *metadata != "" {
					var b []byte
					b, err = cloudtrail.ReadFile(*metadata)
					if err == nil {
						err = json.Unmarshal(b, &opts)
					}
				}
				if err == nil {
					rep, err = correlate.Analyze(events, opts)
				}
			}
		}
	}
	if err != nil {
		return err
	}
	switch sub {
	case "explain":
		if fs.NArg() != 1 {
			return errors.New("usage: runtrace explain --case <dir> <eventID>")
		}
		target := fs.Arg(0)
		for _, f := range rep.Findings {
			if f.EventID == target {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(f)
			}
		}
		return fmt.Errorf("event %q not found in findings", target)
	case "coverage":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rep.Coverage)
	case "ingest", "report":
		if *jsonOut == "" && *htmlOut == "" {
			return report.WriteJSON(os.Stdout, rep)
		}
		if *jsonOut != "" {
			f, err := os.OpenFile(*jsonOut, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				return err
			}
			err = report.WriteJSON(f, rep)
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return err
			}
		}
		if *htmlOut != "" {
			f, err := os.OpenFile(*htmlOut, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
			if err != nil {
				return err
			}
			err = report.WriteHTML(f, rep)
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("unknown subcommand %q", sub)
	}
}

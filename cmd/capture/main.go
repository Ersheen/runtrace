package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"runtrace/internal/cloudtrail"
	"strings"
	"time"
)

type report struct {
	Sessions, Writes, Denied, OtherErrors, UniqueLinks, AmbiguousLinks, MissingLinks           int
	ContextPairs, LinkedContextPairs, AgentContainsExpectedID, MatchingPairs, ConflictingPairs int
}

func analyze(role, param, run, attempt string, docs ...[]byte) (report, error) {
	var r report
	var writes []cloudtrail.Event
	sessions := map[string][]cloudtrail.Event{}
	seen := map[string]string{}
	for _, doc := range docs {
		var page struct {
			Events    []struct{ CloudTrailEvent string }
			NextToken string
		}
		if json.Unmarshal(doc, &page) != nil || page.Events == nil || page.NextToken != "" {
			return report{}, errors.New("expected complete lookup-events JSON")
		}
		for _, row := range page.Events {
			var e cloudtrail.Event
			if json.Unmarshal([]byte(row.CloudTrailEvent), &e) != nil || e.EventID == "" {
				return report{}, errors.New("malformed event or missing ID")
			}
			if prev, ok := seen[e.EventID]; ok {
				if prev != row.CloudTrailEvent {
					return report{}, errors.New("conflicting duplicate event")
				}
				continue
			}
			seen[e.EventID] = row.CloudTrailEvent
			switch {
			case e.EventSource == "sts.amazonaws.com" && e.EventName == "AssumeRoleWithWebIdentity" && e.RequestParameters.RoleArn == role && e.ErrorCode == "":
				r.Sessions++
				if run != "" && strings.Contains(e.UserAgent, run) {
					r.AgentContainsExpectedID++
				}
				if _, _, ok := cloudtrail.TransactionPair(e); ok {
					r.ContextPairs++
				}
				if k := e.ResponseElements.Credentials.AccessKeyID; k != "" {
					sessions[k] = append(sessions[k], e)
				}
			case e.EventSource == "ssm.amazonaws.com" && e.EventName == "PutParameter" && e.RequestParameters.Name == param && e.UserIdentity.SessionContext.SessionIssuer.Arn == role:
				switch {
				case strings.Contains(e.ErrorCode, "AccessDenied") || e.ErrorCode == "UnauthorizedOperation":
					r.Denied++
				case e.ErrorCode != "":
					r.OtherErrors++
				default:
					r.Writes++
					writes = append(writes, e)
				}
			}
		}
	}
	for _, e := range writes {
		candidates := sessions[e.UserIdentity.AccessKeyID]
		switch len(candidates) {
		case 0:
			r.MissingLinks++
		case 1:
			r.UniqueLinks++
			id, a, ok := cloudtrail.TransactionPair(candidates[0])
			if ok {
				r.LinkedContextPairs++
				if run != "" {
					if id == run && a == attempt {
						r.MatchingPairs++
					} else {
						r.ConflictingPairs++
					}
				}
			}
		default:
			r.AmbiguousLinks++
		}
	}
	return r, nil
}
func validateArgs(role, param, run, attempt string) error {
	if !strings.HasPrefix(role, "arn:") || !strings.Contains(role, ":role/") || !strings.HasPrefix(param, "/runtrace/") || (run == "") != (attempt == "") {
		return errors.New("specify -role and -parameter, optionally both -run and -attempt")
	}
	return nil
}
func collect() error {
	role := flag.String("role", "", "exact sandbox role ARN")
	param := flag.String("parameter", "", "exact /runtrace/ parameter name")
	region := flag.String("region", "", "AWS region for both lookups")
	start := flag.String("start", "", "RFC3339 window start")
	end := flag.String("end", "", "RFC3339 window end")
	run := flag.String("run", "", "expected GitHub run ID")
	attempt := flag.String("attempt", "", "expected GitHub attempt")
	flag.Parse()
	if err := validateArgs(*role, *param, *run, *attempt); err != nil {
		return err
	}
	var docs [][]byte
	if flag.NArg() > 0 {
		if *region != "" || *start != "" || *end != "" {
			return errors.New("offline mode uses the export window only")
		}
		for _, file := range flag.Args() {
			b, err := cloudtrail.ReadFile(file)
			if err != nil {
				return err
			}
			docs = append(docs, b)
		}
	} else {
		a, e1 := time.Parse(time.RFC3339, *start)
		b, e2 := time.Parse(time.RFC3339, *end)
		if *region == "" || e1 != nil || e2 != nil || !a.Before(b) || b.Sub(a) > 24*time.Hour {
			return errors.New("live mode needs -region and RFC3339 -start and -end within 24 hours")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		for i, name := range []string{"AssumeRoleWithWebIdentity", "PutParameter"} {
			if i > 0 {
				time.Sleep(550 * time.Millisecond)
			}
			cmd := exec.CommandContext(ctx, "aws", "cloudtrail", "lookup-events", "--region", *region, "--start-time", *start, "--end-time", *end, "--lookup-attributes", "AttributeKey=EventName,AttributeValue="+name, "--output", "json", "--no-cli-pager")
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			data, err := cmd.Output()
			if err != nil {
				msg := strings.TrimSpace(stderr.String())
				if msg != "" {
					return fmt.Errorf("AWS lookup %s failed (%s): %w", name, msg, err)
				}
				return fmt.Errorf("AWS lookup %s failed (check CLI, profile and CloudTrail read access): %w", name, err)
			}
			docs = append(docs, data)
		}
	}
	r, err := analyze(*role, *param, *run, *attempt, docs...)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}
func main() {
	if err := collect(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

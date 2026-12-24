package main

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"runtrace/internal/cli"
	"runtrace/internal/cloudtrail"
	"strings"
)

type result struct {
	Event, Status           string
	Session, RunID, Attempt string
	AgentMentionsRun        bool
}

func inspect(data []byte) ([]result, error) {
	events, e := cloudtrail.Decode(data)
	if e != nil {
		return nil, e
	}
	return correlate(events)
}
func correlate(events []cloudtrail.Event) ([]result, error) {
	sessions := map[string][]cloudtrail.Event{}
	var changes []cloudtrail.Event
	seen := map[string]cloudtrail.Event{}
	for _, e := range events {
		if old, ok := seen[e.EventID]; ok && reflect.DeepEqual(old, e) {
			continue
		}
		if _, ok := seen[e.EventID]; e.EventID == "" || ok {
			return nil, fmt.Errorf("missing or repeated eventID")
		}
		seen[e.EventID] = e
		if e.ErrorCode == "" && e.EventSource == "sts.amazonaws.com" && e.EventName == "AssumeRoleWithWebIdentity" {
			if k := e.ResponseElements.Credentials.AccessKeyID; k != "" && e.ErrorCode == "" {
				sessions[k] = append(sessions[k], e)
			}
		} else if e.ErrorCode != "" || e.ReadOnly != nil && !*e.ReadOnly {
			changes = append(changes, e)
		}
	}
	out := []result{}
	for _, e := range changes {
		r := result{Event: e.EventID, Status: "no_session"}
		s := sessions[e.UserIdentity.AccessKeyID]
		switch {
		case e.ErrorCode != "":
			r.Status = "error_event"
		case len(s) > 1:
			r.Status = "ambiguous"
		case len(s) == 1:
			r.Session = s[0].EventID
			r.AgentMentionsRun = strings.Contains(strings.ToLower(s[0].UserAgent), "run")
			r.RunID, r.Attempt, _ = cloudtrail.TransactionPair(s[0])
			r.Status = "session_only"
			if r.RunID != "" && r.Attempt != "" {
				r.Status = "context_present"
			}
		}
		out = append(out, r)
	}
	return out, nil
}
func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "ingest", "report", "explain", "coverage":
			if err := cli.Run(os.Args[1:]); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			return
		}
	}
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: runtrace [--sanitize] export.json [more.json.gz ...]")
		os.Exit(2)
	}
	files := os.Args[1:]
	sanitize := files[0] == "--sanitize"
	if sanitize {
		files = files[1:]
		if len(files) == 0 {
			fmt.Fprintln(os.Stderr, "usage: runtrace [--sanitize] export.json [more.json.gz ...]")
			os.Exit(2)
		}
	}
	var events []cloudtrail.Event
	for _, f := range files {
		data, e := cloudtrail.ReadFile(f)
		if e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		part, e := cloudtrail.Decode(data)
		if e != nil {
			fmt.Fprintln(os.Stderr, f, e)
			os.Exit(1)
		}
		events = append(events, part...)
	}
	rows, e := correlate(events)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if sanitize {
		e = enc.Encode(struct{ Records []cloudtrail.Event }{redact(events)})
	} else {
		e = enc.Encode(rows)
	}
	if e != nil {
		os.Exit(1)
	}
}
func redact(input []cloudtrail.Event) []cloudtrail.Event {
	ids := map[string]string{}
	alias := func(k, v string) string {
		if v == "" {
			return ""
		}
		if ids[k+v] == "" {
			ids[k+v] = fmt.Sprintf("%s%d", k, len(ids)+1)
		}
		return ids[k+v]
	}
	out := make([]cloudtrail.Event, len(input))
	for i, e := range input {
		e.EventID = alias("event", e.EventID)
		e.UserIdentity.AccessKeyID = alias("key", e.UserIdentity.AccessKeyID)
		e.ResponseElements.Credentials.AccessKeyID = alias("key", e.ResponseElements.Credentials.AccessKeyID)
		e.UserIdentity.AccountID = alias("account", e.UserIdentity.AccountID)
		e.UserIdentity.PrincipalID = alias("principal", e.UserIdentity.PrincipalID)
		e.UserIdentity.SessionContext.SessionIssuer.Arn = alias("role", e.UserIdentity.SessionContext.SessionIssuer.Arn)
		e.RequestParameters.RoleArn = alias("role", e.RequestParameters.RoleArn)
		e.RequestParameters.Name = alias("name", e.RequestParameters.Name)
		e.RequestParameters.BucketName = alias("bucket", e.RequestParameters.BucketName)
		if e.EventSource != "sts.amazonaws.com" {
			e.EventSource = "service"
		}
		if e.EventName != "AssumeRoleWithWebIdentity" {
			e.EventName = "other"
		}
		if e.ErrorCode != "" {
			e.ErrorCode = "error"
		}
		if strings.Contains(strings.ToLower(e.UserAgent), "run") {
			e.UserAgent = "run"
		} else {
			e.UserAgent = ""
		}
		c := e.UserIdentity.TransactionContext
		safe := map[string]any{}
		for _, k := range []string{"runId", "runAttempt", "repositoryId"} {
			if v, ok := c[k].(string); ok && v != "" {
				safe[k] = alias(k, v)
			}
		}
		e.UserIdentity.TransactionContext = safe
		out[i] = e
	}
	return out
}

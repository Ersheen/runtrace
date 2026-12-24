package correlate

import (
	"fmt"
	"reflect"
	"regexp"
	"runtrace/internal/cloudtrail"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Verdict is the attribution confidence for a single CloudTrail write event.
type Verdict string

const (
	VerdictResolved     Verdict = "resolved"
	VerdictSelfReported Verdict = "self_reported"
	VerdictAmbiguous    Verdict = "ambiguous"
	VerdictInsufficient Verdict = "insufficient"
)

// RunRef identifies a GitHub Actions workflow run and attempt.
type RunRef struct {
	RepoID  string `json:"repoId,omitempty"`
	RunID   string `json:"runId"`
	Attempt int    `json:"attempt,omitempty"`
}

// Evidence is one piece of supporting or conflicting attribution data.
type Evidence struct {
	ID     string  `json:"id"`
	Source string  `json:"source"`
	Signed bool    `json:"signed"`
	Run    *RunRef `json:"run,omitempty"`
	Note   string  `json:"note,omitempty"`
}

// Finding holds the attribution verdict and supporting evidence for one write event.
type Finding struct {
	EventID   string     `json:"eventID"`
	EventTime string     `json:"eventTime,omitempty"`
	Verdict   Verdict    `json:"verdict"`
	Run       *RunRef    `json:"run,omitempty"`
	Evidence  []Evidence `json:"evidence,omitempty"`
	Missing   []string   `json:"missing,omitempty"`
	Conflicts []string   `json:"conflicts,omitempty"`
}

// DeniedCall records a denied CloudTrail API call separately from successful writes.
type DeniedCall struct {
	EventID     string `json:"eventID"`
	EventSource string `json:"eventSource"`
	EventName   string `json:"eventName"`
	ErrorCode   string `json:"errorCode"`
	AccessKeyID string `json:"accessKeyId,omitempty"`
}

// CoverageRow summarizes observed CloudTrail event coverage and known gaps.
type CoverageRow struct {
	EventSource string `json:"eventSource"`
	EventName   string `json:"eventName"`
	Count       int    `json:"count"`
	Note        string `json:"note,omitempty"`
}

// Receipt represents an optional workflow-emitted deployment receipt (untrusted claim).
type Receipt struct {
	EventID string `json:"eventID,omitempty"`
	KeyID   string `json:"accessKeyId,omitempty"`
	RepoID  string `json:"repoId,omitempty"`
	RunID   string `json:"runId"`
	Attempt int    `json:"attempt,omitempty"`
}

// Options configures optional auxiliary inputs and coverage flags.
type Options struct {
	Runs               []RunMetadata `json:"runs,omitempty"`
	Receipts           []Receipt     `json:"receipts,omitempty"`
	ExpectS3DataEvents bool          `json:"expectS3DataEvents,omitempty"`
}

// RunMetadata can contradict claims, but cannot authenticate imported events.
type RunMetadata struct {
	RunRef
	StartedAt   string `json:"startedAt,omitempty"`
	CompletedAt string `json:"completedAt,omitempty"`
}

type SourceRecord struct {
	EventID     string `json:"eventID"`
	EventTime   string `json:"eventTime,omitempty"`
	EventSource string `json:"eventSource"`
	EventName   string `json:"eventName"`
}

// Report is the complete Phase 1-3 correlation output.
type Report struct {
	Findings []Finding      `json:"findings"`
	Denied   []DeniedCall   `json:"denied,omitempty"`
	Errors   []DeniedCall   `json:"errors,omitempty"`
	Records  []SourceRecord `json:"records"`
	Coverage []CoverageRow  `json:"coverage"`
}

var (
	ghaPattern = regexp.MustCompile(`gha-(\d+)(?:-(\d+))?`)
	runPattern = regexp.MustCompile(`run[-_/](\d+)`)
)

func parseRunClaim(text string) *RunRef {
	if m := ghaPattern.FindStringSubmatch(text); len(m) >= 2 {
		att := 1
		if len(m) >= 3 && m[2] != "" {
			if n, err := strconv.Atoi(m[2]); err == nil && n > 0 {
				att = n
			}
		}
		return &RunRef{RunID: m[1], Attempt: att}
	}
	if m := runPattern.FindStringSubmatch(text); len(m) >= 2 {
		return &RunRef{RunID: m[1], Attempt: 1}
	}
	return nil
}

func sameRun(a, b *RunRef) bool {
	if a == nil || b == nil {
		return false
	}
	if a.RunID != b.RunID {
		return false
	}
	if a.RepoID != "" && b.RepoID != "" && a.RepoID != b.RepoID {
		return false
	}
	if a.Attempt > 0 && b.Attempt > 0 && a.Attempt != b.Attempt {
		return false
	}
	return true
}

func parseOIDCRepo(principalID string) string {
	// Format may be "<provider>:repo:OWNER/REPO:..." or "<provider>:repo:OWNER@ID/REPO@ID:..."
	idx := strings.Index(principalID, "repo:")
	if idx < 0 {
		return ""
	}
	rest := principalID[idx+len("repo:"):]
	if end := strings.IndexByte(rest, ':'); end >= 0 {
		rest = rest[:end]
	}
	return rest
}

// Analyze deduplicates CloudTrail events, links writes to STS sessions, and assigns verdicts.
func Analyze(events []cloudtrail.Event, opts Options) (Report, error) {
	seen := make(map[string]cloudtrail.Event, len(events))
	oidcSessions := make(map[string][]cloudtrail.Event)
	assumeRoleSessions := make(map[string][]cloudtrail.Event)
	var writes []cloudtrail.Event
	var denied []DeniedCall
	var failures []DeniedCall
	var records []SourceRecord

	covCounts := make(map[string]int)
	hasS3DataWrite := false

	for _, e := range events {
		if e.EventID == "" {
			return Report{}, fmt.Errorf("missing eventID")
		}
		if prev, ok := seen[e.EventID]; ok {
			if !reflect.DeepEqual(prev, e) {
				return Report{}, fmt.Errorf("conflicting duplicate eventID %q", e.EventID)
			}
			continue
		}
		seen[e.EventID] = e
		records = append(records, SourceRecord{e.EventID, e.EventTime, e.EventSource, e.EventName})
		covCounts[e.EventSource+"|"+e.EventName]++

		if e.ErrorCode != "" {
			failure := DeniedCall{
				EventID:     e.EventID,
				EventSource: e.EventSource,
				EventName:   e.EventName,
				ErrorCode:   e.ErrorCode,
				AccessKeyID: e.UserIdentity.AccessKeyID,
			}
			if strings.Contains(e.ErrorCode, "AccessDenied") || e.ErrorCode == "UnauthorizedOperation" {
				denied = append(denied, failure)
			} else {
				failures = append(failures, failure)
			}
			continue
		}

		switch {
		case e.EventSource == "sts.amazonaws.com" && e.EventName == "AssumeRoleWithWebIdentity":
			if k := e.ResponseElements.Credentials.AccessKeyID; k != "" {
				oidcSessions[k] = append(oidcSessions[k], e)
			}
		case e.EventSource == "sts.amazonaws.com" && e.EventName == "AssumeRole":
			if k := e.ResponseElements.Credentials.AccessKeyID; k != "" {
				assumeRoleSessions[k] = append(assumeRoleSessions[k], e)
			}
		case e.ReadOnly != nil && !*e.ReadOnly:
			if e.EventSource == "s3.amazonaws.com" && (e.EventName == "PutObject" || e.EventName == "DeleteObject") {
				hasS3DataWrite = true
			}
			writes = append(writes, e)
		}
	}

	receiptByEvent := make(map[string][]Receipt)
	receiptByKey := make(map[string][]Receipt)
	for _, rc := range opts.Receipts {
		if rc.EventID != "" {
			receiptByEvent[rc.EventID] = append(receiptByEvent[rc.EventID], rc)
		}
		if rc.KeyID != "" {
			receiptByKey[rc.KeyID] = append(receiptByKey[rc.KeyID], rc)
		}
	}

	findings := make([]Finding, 0, len(writes))
	for _, w := range writes {
		f := Finding{EventID: w.EventID, EventTime: w.EventTime}
		key := w.UserIdentity.AccessKeyID

		// Role chaining detection: intermediate AssumeRole or Role issuer instead of direct OIDC session.
		if len(assumeRoleSessions[key]) > 0 {
			f.Verdict = VerdictInsufficient
			f.Missing = []string{"direct_oidc_session"}
			f.Evidence = []Evidence{{
				ID:     w.EventID,
				Source: "cloudtrail:session",
				Signed: false,
				Note:   "role_chaining",
			}}
			findings = append(findings, f)
			continue
		}

		cands := oidcSessions[key]
		if len(cands) == 0 {
			f.Verdict = VerdictInsufficient
			f.Missing = []string{"sts_session"}
			findings = append(findings, f)
			continue
		}
		if len(cands) > 1 {
			f.Verdict = VerdictAmbiguous
			for _, s := range cands {
				f.Evidence = append(f.Evidence, Evidence{
					ID:     s.EventID,
					Source: "sts:AssumeRoleWithWebIdentity",
					Signed: false,
					Note:   "candidate_session",
				})
			}
			findings = append(findings, f)
			continue
		}

		s := cands[0]
		if reason := sessionMismatch(s, w); reason != "" {
			f.Verdict = VerdictInsufficient
			f.Missing = []string{reason}
			findings = append(findings, f)
			continue
		}
		f.Evidence = append(f.Evidence, Evidence{
			ID:     s.EventID,
			Source: "sts:access_key_link",
			Signed: false,
		})

		var contextRun *RunRef
		if id, attStr, ok := cloudtrail.TransactionPair(s); ok {
			att, err := strconv.Atoi(attStr)
			repoID, _ := s.UserIdentity.TransactionContext["repositoryId"].(string)
			if err == nil && att > 0 && positiveID(id) && positiveID(repoID) {
				contextRun = &RunRef{RepoID: repoID, RunID: id, Attempt: att}
			} else {
				f.Missing = append(f.Missing, "valid_transaction_context")
			}
			f.Evidence = append(f.Evidence, Evidence{
				ID:     s.EventID,
				Source: "sts:transactionContext",
				Signed: false,
				Run:    contextRun,
			})
		}

		if repo := parseOIDCRepo(s.UserIdentity.PrincipalID); repo != "" {
			f.Evidence = append(f.Evidence, Evidence{
				ID:     s.EventID,
				Source: "sts:oidc_sub",
				Signed: false,
				Note:   repo,
			})
		}

		// Collect workflow-supplied claims (session name, user agent, receipt) as one untrusted witness.
		var claims []Evidence
		if ref := parseRunClaim(s.RequestParameters.RoleSessionName); ref != nil {
			claims = append(claims, Evidence{ID: s.EventID, Source: "workflow:roleSessionName", Signed: false, Run: ref})
		} else if ref := parseRunClaim(s.UserIdentity.PrincipalID); ref != nil {
			claims = append(claims, Evidence{ID: s.EventID, Source: "workflow:principalSessionName", Signed: false, Run: ref})
		}
		if ref := parseRunClaim(s.UserAgent); ref != nil {
			claims = append(claims, Evidence{ID: s.EventID, Source: "workflow:userAgent", Signed: false, Run: ref})
		}
		for _, rc := range receiptByEvent[w.EventID] {
			claims = append(claims, Evidence{ID: w.EventID, Source: "workflow:receipt", Signed: false, Run: &RunRef{RepoID: rc.RepoID, RunID: rc.RunID, Attempt: rc.Attempt}})
		}
		for _, rc := range receiptByKey[key] {
			claims = append(claims, Evidence{ID: key, Source: "workflow:receipt", Signed: false, Run: &RunRef{RepoID: rc.RepoID, RunID: rc.RunID, Attempt: rc.Attempt}})
		}
		f.Evidence = append(f.Evidence, claims...)

		var claimRef *RunRef
		claimConflict := false
		for _, c := range claims {
			if c.Run == nil {
				continue
			}
			if !positiveID(c.Run.RunID) || c.Run.Attempt < 1 {
				claimConflict = true
				f.Conflicts = append(f.Conflicts, "invalid workflow run claim")
				continue
			}
			if claimRef == nil {
				claimRef = c.Run
			} else if !sameRun(claimRef, c.Run) {
				claimConflict = true
				f.Conflicts = append(f.Conflicts, fmt.Sprintf("%s=%s:%d conflicts with %s:%d", c.Source, c.Run.RunID, c.Run.Attempt, claimRef.RunID, claimRef.Attempt))
			}
		}

		switch {
		case claimConflict:
			f.Verdict = VerdictAmbiguous
		case contextRun != nil && claimRef != nil && !sameRun(contextRun, claimRef):
			f.Verdict = VerdictAmbiguous
			f.Conflicts = append(f.Conflicts, fmt.Sprintf("workflow claim %s:%d contradicts imported context %s:%d", claimRef.RunID, claimRef.Attempt, contextRun.RunID, contextRun.Attempt))
		case contextRun != nil:
			f.Verdict = VerdictInsufficient
			f.Missing = append(f.Missing, "verified_identity_propagation", "independent_github_run_validation")
		case claimRef != nil:
			f.Verdict = VerdictSelfReported
			f.Run = claimRef
		default:
			f.Verdict = VerdictInsufficient
			f.Missing = []string{"run_id"}
		}

		if f.Run != nil && len(opts.Runs) > 0 {
			matched := false
			for _, run := range opts.Runs {
				if !sameRun(f.Run, &run.RunRef) {
					continue
				}
				matched = true
				if s.EventTime != "" {
					at, err := time.Parse(time.RFC3339, s.EventTime)
					for _, bound := range []struct {
						value string
						start bool
					}{{run.StartedAt, true}, {run.CompletedAt, false}} {
						if bound.value == "" {
							continue
						}
						limit, e := time.Parse(time.RFC3339, bound.value)
						if e != nil || err != nil || bound.start && at.Before(limit) || !bound.start && at.After(limit) {
							f.Conflicts = append(f.Conflicts, "session_outside_github_run_window")
						}
					}
				}
			}
			if !matched {
				f.Conflicts = append(f.Conflicts, "run_absent_from_supplied_metadata")
			}
			if len(f.Conflicts) > 0 {
				f.Verdict = VerdictAmbiguous
				f.Run = nil
			}
		}
		findings = append(findings, f)
	}

	var coverage []CoverageRow
	keys := make([]string, 0, len(covCounts))
	for k := range covCounts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts := strings.SplitN(k, "|", 2)
		coverage = append(coverage, CoverageRow{EventSource: parts[0], EventName: parts[1], Count: covCounts[k]})
	}
	if opts.ExpectS3DataEvents && !hasS3DataWrite {
		coverage = append(coverage, CoverageRow{
			EventSource: "s3.amazonaws.com",
			EventName:   "PutObject",
			Count:       0,
			Note:        "s3_data_events_gap: no S3 object data events observed",
		})
	}

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].EventTime != findings[j].EventTime {
			return findings[i].EventTime < findings[j].EventTime
		}
		return findings[i].EventID < findings[j].EventID
	})
	sort.Slice(records, func(i, j int) bool { return records[i].EventID < records[j].EventID })
	return Report{
		Findings: findings,
		Denied:   denied,
		Errors:   failures,
		Records:  records,
		Coverage: coverage,
	}, nil
}

func positiveID(s string) bool {
	n, err := strconv.ParseUint(s, 10, 64)
	return err == nil && n > 0 && strconv.FormatUint(n, 10) == s
}

// These checks can reject an inconsistent link; passing them does not authenticate an import.
func sessionMismatch(s, w cloudtrail.Event) string {
	if role := s.RequestParameters.RoleArn; role != "" {
		if issuer := w.UserIdentity.SessionContext.SessionIssuer.Arn; issuer != "" && issuer != role {
			return "role_issuer_mismatch"
		}
		parts := strings.Split(role, ":")
		if len(parts) != 6 {
			return "invalid_role_arn"
		}
		if account := w.UserIdentity.AccountID; account != "" && account != parts[4] {
			return "account_mismatch"
		}
	}
	if s.EventTime != "" && w.EventTime != "" {
		start, e1 := time.Parse(time.RFC3339, s.EventTime)
		end, e2 := time.Parse(time.RFC3339, w.EventTime)
		if e1 != nil || e2 != nil {
			return "invalid_event_time"
		}
		if end.Before(start) {
			return "write_precedes_session"
		}
	}
	if expiry := s.ResponseElements.Credentials.Expiration; expiry != "" && w.EventTime != "" {
		end, e1 := time.Parse(time.RFC3339, expiry)
		write, e2 := time.Parse(time.RFC3339, w.EventTime)
		if e1 != nil || e2 != nil {
			return "invalid_session_expiration"
		}
		if !write.Before(end) {
			return "write_after_session_expiration"
		}
	}
	return ""
}

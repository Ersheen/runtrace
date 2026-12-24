package report

import (
	"encoding/json"
	"html/template"
	"io"
	"runtrace/internal/correlate"
)

var htmlTmpl = template.Must(template.New("report").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>RunTrace Attribution Report</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; margin: 2rem; color: #111; }
  table { border-collapse: collapse; width: 100%; margin: 1rem 0 2rem; }
  th, td { border: 1px solid #d0d7de; padding: 0.5rem 0.75rem; text-align: left; vertical-align: top; }
  th { background: #f6f8fa; }
  .v-resolved { color: #1a7f37; font-weight: 600; }
  .v-self_reported { color: #9a6700; font-weight: 600; }
  .v-ambiguous, .v-insufficient { color: #cf222e; font-weight: 600; }
  code { background: #f6f8fa; padding: 0.1rem 0.3rem; border-radius: 3px; }
</style>
</head>
<body>
<h1>RunTrace Attribution Report</h1>
<p>Offline analysis of supplied records. Import provenance and GitHub identity propagation are not verified. Workflow claims are self-reported; missing records limit conclusions.</p>
<p>Findings: <strong>{{len .Findings}}</strong> | Denied calls: <strong>{{len .Denied}}</strong> | Coverage rows: <strong>{{len .Coverage}}</strong></p>

<h2>Findings</h2>
<table>
  <thead><tr><th>Event ID / time</th><th>Verdict</th><th>Run</th><th>Evidence</th><th>Missing / Conflicts</th></tr></thead>
  <tbody>
  {{range .Findings}}
    <tr>
      <td><a href="#record-{{.EventID}}"><code>{{.EventID}}</code></a><br>{{.EventTime}}</td>
      <td class="v-{{.Verdict}}">{{.Verdict}}</td>
      <td>{{if .Run}}<code>{{.Run.RunID}}</code>{{if .Run.Attempt}} (attempt {{.Run.Attempt}}){{end}}{{else}}—{{end}}</td>
      <td>
        {{range .Evidence}}<div><code>{{.ID}}</code> {{.Source}} (signed={{.Signed}}){{if .Note}} — {{.Note}}{{end}}</div>{{end}}
      </td>
      <td>
        {{range .Missing}}<div>missing: <code>{{.}}</code></div>{{end}}
        {{range .Conflicts}}<div>conflict: {{.}}</div>{{end}}
      </td>
    </tr>
  {{end}}
  </tbody>
</table>

{{if .Denied}}
<h2>Denied Calls</h2>
<table>
  <thead><tr><th>Event ID</th><th>Source</th><th>Name</th><th>Error</th><th>Access Key</th></tr></thead>
  <tbody>
  {{range .Denied}}
    <tr><td><code>{{.EventID}}</code></td><td>{{.EventSource}}</td><td>{{.EventName}}</td><td><code>{{.ErrorCode}}</code></td><td><code>{{.AccessKeyID}}</code></td></tr>
  {{end}}
  </tbody>
</table>
{{end}}

<h2>Coverage</h2>
<p>Counts describe supplied records only; absence of an event does not prove absence of an action.</p>
<table>
  <thead><tr><th>Source</th><th>Event</th><th>Count</th><th>Note</th></tr></thead>
  <tbody>
  {{range .Coverage}}
    <tr><td>{{.EventSource}}</td><td>{{.EventName}}</td><td>{{.Count}}</td><td>{{.Note}}</td></tr>
  {{end}}
  </tbody>
</table>
{{if .Errors}}<h2>Other failed calls</h2><ul>{{range .Errors}}<li>{{.EventID}} — {{.EventSource}} / {{.EventName}}: {{.ErrorCode}}</li>{{end}}</ul>{{end}}
<h2>Source record index</h2>
<table><thead><tr><th>ID</th><th>Time</th><th>Service</th><th>Event</th></tr></thead><tbody>
{{range .Records}}<tr id="record-{{.EventID}}"><td>{{.EventID}}</td><td>{{.EventTime}}</td><td>{{.EventSource}}</td><td>{{.EventName}}</td></tr>{{end}}
</tbody></table>
</body>
</html>
`))

// WriteJSON encodes the attribution report as indented JSON.
func WriteJSON(w io.Writer, r correlate.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteHTML renders the attribution report as a self-contained HTML page using html/template.
func WriteHTML(w io.Writer, r correlate.Report) error {
	return htmlTmpl.Execute(w, r)
}

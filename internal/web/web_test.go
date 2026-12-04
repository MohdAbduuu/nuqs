// Tests every page of the web UI: rendering, links between pages, live scan state, escaping and 404s.

package web

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nuqs-org/nuqs/checks"
	"github.com/nuqs-org/nuqs/checks/telnet"
	"github.com/nuqs-org/nuqs/internal/advisory"
	"github.com/nuqs-org/nuqs/internal/check"
	"github.com/nuqs-org/nuqs/internal/diff"
	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/nmap"
	"github.com/nuqs-org/nuqs/internal/store"
	"github.com/nuqs-org/nuqs/internal/tools"
)

const xss = `<script>alert("x")</script>`

// scanXML has one host with telnet open and a product name that tries to inject HTML.
const scanXML = `<nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>
<hostnames><hostname name="lab.local"/></hostnames><ports>
<port protocol="tcp" portid="23"><state state="open"/><service name="telnet" product="&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;" method="probed"/></port>
<port protocol="tcp" portid="21"><state state="open"/><service name="ftp" method="probed"/></port>
</ports></host></nmaprun>`

type fakeRunner struct {
	xml     string
	err     error
	release chan struct{} // if set, wait for it or ctx
}

func (f *fakeRunner) Run(ctx context.Context, _ []string, out io.Writer) error {
	if f.release != nil {
		select {
		case <-f.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if _, err := io.WriteString(out, f.xml); err != nil {
		return err
	}
	return f.err
}

// brokenCheck always fails, so pages have a check error to show.
type brokenCheck struct{}

func (brokenCheck) Info() check.Info {
	return check.Info{
		ID:          "ftp-anonymous-login",
		Title:       "FTP allows anonymous login",
		Description: "Anonymous FTP lets anyone sign in without a password.\nDisable anonymous login unless public file sharing is intentional.",
		Severity:    model.High,
		Fix:         "Turn it off.",
		Ports:       []int{21},
		Services:    []string{"ftp"},
		References:  []check.Reference{{Title: "CWE-287", URL: "https://cwe.mitre.org/data/definitions/287.html"}},
	}
}
func (brokenCheck) Run(context.Context, check.Target) (*check.Result, error) {
	return nil, errors.New("banner failed: " + xss)
}

func newTestWeb(t *testing.T, r nmap.Runner) *Handler {
	t.Helper()
	svc := &tools.Service{
		Version:      "v0.1.0-test",
		RunnerName:   "nmap",
		NewRunner:    func() nmap.Runner { return r },
		Checks:       func() []check.Check { return []check.Check{telnet.Check{}, brokenCheck{}} },
		EnforceScope: true,
		MaxWorkers:   128,
		Privileged:   func() bool { return false },
	}
	scans := &tools.Scans{Service: svc}
	t.Cleanup(scans.StopAll)
	h, err := New(svc, scans, "127.0.0.1:9002")
	if err != nil {
		t.Fatalf("web.New: %v", err)
	}
	return h
}

func get(t *testing.T, h http.Handler, path string) (int, string) {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9002"+path, nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

func mustContain(t *testing.T, where, body string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(body, want) {
			t.Errorf("%s is missing %q", where, want)
		}
	}
}

// startAndWait starts a full scan of 127.0.0.1 and waits for it to finish.
func startAndWait(t *testing.T, h *Handler, name string) tools.Scan {
	t.Helper()
	s, err := h.Scans.Start(tools.NewScan{Name: name, Kind: "full", Settings: tools.ScanRequest{Target: "127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	for range 500 {
		if got, _ := h.Scans.Get(s.ID); got.Status != tools.ScanRunning {
			return got
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("scan never finished")
	return s
}

func TestEmptyPages(t *testing.T) {
	h := newTestWeb(t, &fakeRunner{xml: scanXML})

	r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9002/", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusFound || w.Header().Get("Location") != "/scans" {
		t.Errorf("/ should go to /scans, got %d %s", w.Code, w.Header().Get("Location"))
	}

	code, body := get(t, h, "/scans")
	if code != http.StatusOK {
		t.Fatalf("/scans: %d", code)
	}
	mustContain(t, "/scans", body, "No scans yet", `id="tryScan"`, `data-target="127.0.0.1"`, `href="/scans/new"`,
		`aria-current="page">`, "/static/app.js", "Checking engine…")

	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9002/scans", nil))
	for _, hdr := range []string{"Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options", "Referrer-Policy"} {
		if w.Header().Get(hdr) == "" {
			t.Errorf("missing header %s", hdr)
		}
	}

	code, body = get(t, h, "/scans/new")
	if code != http.StatusOK {
		t.Fatalf("/scans/new: %d", code)
	}
	mustContain(t, "gallery", body, "Discovery", "Vulnerabilities", `href="/scans/new/discover"`,
		`href="/scans/new/quick"`, `href="/scans/new/full"`, `href="/scans/new/custom"`)

	code, body = get(t, h, "/checks")
	if code != http.StatusOK {
		t.Fatalf("/checks: %d", code)
	}
	mustContain(t, "/checks", body, `hx-get="/partials/checks"`, `href="/checks/telnet-open"`, `href="/checks/ftp-anonymous-login"`,
		"Telnet has no encryption, so everything typed in a session crosses the network in the clear.")
	if strings.Contains(body, "Turn off Telnet and use SSH instead.") {
		t.Error("/checks cards should stay short and not show the full fix text")
	}
	if strings.Contains(body, "Someone on the same Wi-Fi or LAN") {
		t.Error("/checks cards should only show the first line of the description")
	}
	_, body = get(t, h, "/partials/checks?q=ftp")
	if !strings.Contains(body, "ftp-anonymous-login") || strings.Contains(body, "telnet-open") {
		t.Errorf("search didn't filter: %s", body)
	}
	_, body = get(t, h, "/partials/checks?q=nothing-like-this")
	mustContain(t, "empty search", body, "No matching checks.")
	_, body = get(t, h, "/partials/checks?severity=medium")
	if !strings.Contains(body, "telnet-open") || strings.Contains(body, "ftp-anonymous-login") {
		t.Errorf("severity filter didn't filter: %s", body)
	}

	code, body = get(t, h, "/checks/telnet-open")
	if code != http.StatusOK {
		t.Fatalf("/checks/telnet-open: %d", code)
	}
	mustContain(t, "check detail", body, "Unencrypted Telnet server", "Why it matters",
		"Someone on the same Wi-Fi or LAN", "How to fix it", "Turn off Telnet and use SSH instead.",
		"Where it runs", "telnet", "Sources", "CWE-319", "cwe.mitre.org")
	if code, _ := get(t, h, "/checks/does-not-exist"); code != http.StatusNotFound {
		t.Errorf("unknown check detail: got %d, want 404", code)
	}

	for _, path := range []string{"/static/nuqs.css", "/static/htmx.min.js", "/static/app.js", "/static/nuqs-logo.png"} {
		if code, _ := get(t, h, path); code != http.StatusOK {
			t.Errorf("GET %s: %d", path, code)
		}
	}
}

func TestSettingsPage(t *testing.T) {
	h := newTestWeb(t, &fakeRunner{xml: scanXML})

	code, body := get(t, h, "/scans/new/full")
	if code != http.StatusOK {
		t.Fatalf("full: %d", code)
	}
	mustContain(t, "full settings", body, "New full scan", `data-kind="full"`, `id="modifiedTag" hidden`,
		`data-section="basic"`, `data-section="discovery"`, `data-section="advanced"`,
		`value="top1000" selected`, `id="largeNet" hidden`, `id="targetInfo"`, `form="scanForm"`, ">Launch<", `href="/scans">Cancel`,
		"You can scan this computer (127.0.0.1).", `href="/scans/new">Change type`)
	if strings.Contains(body, `id="lightVersion" checked`) {
		t.Error("full scan shouldn't use light version detection")
	}

	_, body = get(t, h, "/scans/new/quick")
	mustContain(t, "quick settings", body, `value="top100" selected`, `id="lightVersion" checked`)
	_, body = get(t, h, "/scans/new/custom")
	mustContain(t, "custom settings", body, "New custom scan", `data-kind="custom"`)

	_, body = get(t, h, "/scans/new/discover")
	mustContain(t, "discover settings", body, `data-kind="discover"`, `id="hostDiscovery"`, "Start it with sudo")
	for _, hidden := range []string{`id="portPreset"`, `id="sshUser"`, `id="udp"`, `value="off"`} {
		if strings.Contains(body, hidden) {
			t.Errorf("discover settings shouldn't have %s", hidden)
		}
	}
	_, body = get(t, h, "/scans/new/full")
	mustContain(t, "full settings", body, `id="udp" disabled`, `value="icmp" disabled`, `value="off"`)
	if code, _ := get(t, h, "/scans/new/nope"); code != http.StatusNotFound {
		t.Errorf("/scans/new/nope: %d, want 404", code)
	}
}

func TestCompletedScanPages(t *testing.T) {
	h := newTestWeb(t, &fakeRunner{xml: scanXML})
	s := startAndWait(t, h, "Lab box")

	_, body := get(t, h, "/scans")
	mustContain(t, "scans list", body, `href="/scans/`+s.ID+`"`, "Lab box", "Full scan", "Finished with errors in", "1 medium", `statusPill partial`)
	if strings.Contains(body, "data-watch") {
		t.Error("nothing is running, the list shouldn't watch")
	}

	code, body := get(t, h, "/scans/"+s.ID)
	if code != http.StatusOK {
		t.Fatalf("scan page: %d", code)
	}
	mustContain(t, "hosts tab", body, "Finished with errors in", `aria-current="page">Hosts`, `href="/scans/`+s.ID+`/hosts/127.0.0.1"`,
		"lab.local", `class="sevbar"`, "Scan details", "Full scan", "conic-gradient", "1 check couldn", "These aren't findings",
		`href="/api/scans/`+s.ID+`/report" download`, `href="/api/scans/`+s.ID+`/report/html" download`,
		`href="/scans/`+s.ID+`/report/print" target="_blank"`, `href="/api/scans/`+s.ID+`/report/csv" download`,
		`id="deleteScan"`, `data-id="`+s.ID+`"`, `id="deleteScanDialog"`, `id="cancelDeleteScan"`, `id="confirmDeleteScan"`, `id="deleteScanError"`, "Delete this scan?")
	printCode, printBody := get(t, h, "/scans/"+s.ID+"/report/print")
	if printCode != http.StatusOK {
		t.Fatalf("print page: %d", printCode)
	}
	mustContain(t, "print page", printBody, `src="/static/print.js"`, "<title>Nuqs scan "+s.ID+" — ", "2026-")
	if code, body := get(t, h, "/static/print.js"); code != http.StatusOK || !strings.Contains(body, "window.print") {
		t.Error("print script should be available")
	}
	if strings.Contains(body, xss) || strings.Contains(body, "data-watch") || strings.Contains(body, `id="stopScan"`) {
		t.Error("finished scan page must escape errors and not watch or offer stop")
	}

	_, body = get(t, h, "/scans/"+s.ID+"?tab=vulns")
	mustContain(t, "vulns tab", body, `aria-current="page">Vulnerabilities`, `href="/scans/`+s.ID+`/vulns/telnet-open"`, "Unencrypted Telnet")

	code, body = get(t, h, "/scans/"+s.ID+"/hosts/127.0.0.1")
	if code != http.StatusOK {
		t.Fatalf("host page: %d", code)
	}
	mustContain(t, "host page", body, "127.0.0.1", "lab.local", "23/tcp", "telnet", "21/tcp", "Copy fix", `href="/scans/`+s.ID+`"`,
		`href="/scans/`+s.ID+`/vulns/telnet-open"`, "&lt;script&gt;")
	if strings.Contains(body, xss) {
		t.Error("host page must escape the product name and check errors")
	}

	code, body = get(t, h, "/scans/"+s.ID+"/vulns/telnet-open")
	if code != http.StatusOK {
		t.Fatalf("finding page: %d", code)
	}
	mustContain(t, "finding page", body, "Why it matters", "Someone on the same Wi-Fi or LAN",
		"How to fix it", "References", "CWE-319", `href="/checks/telnet-open"`,
		"Found on 1 host", "This check looks at telnet", `href="/scans/`+s.ID+`/hosts/127.0.0.1"`,
		"port 23/tcp · telnet · &lt;script&gt;", "lab.local")
	if strings.Contains(body, xss) {
		t.Error("finding page must escape service product names in evidence metadata")
	}

	// Multi-line evidence renders each line separately on finding detail and host pages.
	scanObj, _ := h.Scans.Get(s.ID)
	scanObj.Report.Findings[0].Evidence = "line one observed\nline two detail"
	code, body = get(t, h, "/scans/"+s.ID+"/vulns/telnet-open")
	if code != http.StatusOK {
		t.Fatalf("multiline finding page: %d", code)
	}
	mustContain(t, "multiline evidence", body, "<p>line one observed</p><p>line two detail</p>", "port 23/tcp · telnet")

	for _, path := range []string{"/scans/99", "/scans/99/hosts/127.0.0.1", "/scans/" + s.ID + "/hosts/10.0.0.1", "/scans/" + s.ID + "/vulns/nope", "/scans/99/vulns/telnet-open", "/does-not-exist"} {
		if code, _ := get(t, h, path); code != http.StatusNotFound {
			t.Errorf("%s: %d, want 404", path, code)
		}
	}
	r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9002/scans", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /scans: %d", w.Code)
	}
}

func TestFindingFilters(t *testing.T) {
	h := newTestWeb(t, &fakeRunner{xml: scanXML})
	scan := startAndWait(t, h, "Filtered scan")
	url := "/scans/" + scan.ID + "?tab=vulns"
	_, body := get(t, h, url+"&severity=medium&confidence=confirmed")
	mustContain(t, "matching filters", body, "Showing 1 of 1<", `value="medium" selected`, `value="confirmed" selected`, "Unencrypted Telnet", "Clear filters")
	_, body = get(t, h, url+"&severity=medium&confidence=inferred")
	mustContain(t, "no matches", body, "Showing 0 of 1<", "No findings match these filters.")
	if strings.Contains(body, `/vulns/telnet-open`) {
		t.Error("nonmatching finding is linked")
	}
	for _, suffix := range []string{"", "&severity=bogus&confidence=bogus"} {
		_, body = get(t, h, url+suffix)
		mustContain(t, "unfiltered", body, "Unencrypted Telnet")
		if strings.Contains(body, "Clear filters") || strings.Contains(body, "findingMatchCount") {
			t.Errorf("inactive filters displayed for %q", suffix)
		}
	}
	detail := "/scans/" + scan.ID + "/vulns/telnet-open"
	_, body = get(t, h, url+"&confidence=confirmed&severity=medium")
	mustContain(t, "filtered link", body, detail+"?confidence=confirmed&amp;severity=medium")
	_, body = get(t, h, detail+"?confidence=confirmed&severity=medium")
	mustContain(t, "detail and return link", body, "Found on 1 host", url+"&amp;confidence=confirmed&amp;severity=medium")
	_, body = get(t, h, detail+"?confidence=inferred")
	mustContain(t, "filtered detail", body, "No findings match these filters.")

}

func TestFilterControls(t *testing.T) {
	h := newTestWeb(t, &fakeRunner{xml: scanXML})
	scan := startAndWait(t, h, "Filter controls")
	_, body := get(t, h, "/scans/"+scan.ID+"?tab=vulns&severity=medium")
	// Filters apply on change, the button is only there without JavaScript.
	mustContain(t, "controls", body, `<noscript><button type="submit">Apply</button></noscript>`, `class="filter on"><span>Severity</span>`, `class="clearFilters"`)
	if strings.Contains(body, "Apply filters") {
		t.Error("the Apply button should only show without JavaScript")
	}
}

func TestStaticFilesVersioned(t *testing.T) {
	h := newTestWeb(t, &fakeRunner{xml: scanXML})
	_, body := get(t, h, "/scans")
	if len(h.version) != 10 {
		t.Fatalf("version %q", h.version)
	}
	mustContain(t, "versioned assets", body, "/static/app.js?v="+h.version, "/static/nuqs.css?v="+h.version)
	if code, _ := get(t, h, "/static/app.js?v="+h.version); code != http.StatusOK {
		t.Errorf("versioned file: %d", code)
	}
}

func TestGroupedFindingHostCount(t *testing.T) {
	confirmed := model.Finding{CheckID: "example", Host: "host-a", Severity: model.High, Confidence: model.Confirmed, Port: 80}
	secondPort := confirmed
	secondPort.Port = 443
	inferred := confirmed
	inferred.Host = "host-b"
	inferred.Confidence = model.Inferred
	low := confirmed
	low.CheckID = "low"
	low.Severity = model.Low
	rows := groupFindings([]model.Finding{confirmed, secondPort, inferred, low}, findingFilters{Severity: "high", Confidence: model.Confirmed})
	if len(rows) != 1 || rows[0].Hosts != 1 {
		t.Fatalf("want one group on one host, got %+v", rows)
	}
}

func TestByFix(t *testing.T) {
	h := newTestWeb(t, &fakeRunner{xml: scanXML})
	scan := startAndWait(t, h, "Lab box")
	_, body := get(t, h, "/scans/"+scan.ID+"?tab=fixes")
	mustContain(t, "fixes tab", body, `aria-current="page">By Fix`, `By Fix <span class="count">1</span>`, `class="card fixCard" open`, "How to fix", `data-fix="`, "Unencrypted Telnet", `href="/scans/`+scan.ID+`/vulns/telnet-open?from=fixes"`)
	_, body = get(t, h, "/scans/"+scan.ID+"/vulns/telnet-open?from=fixes")
	mustContain(t, "finding breadcrumb", body, `href="/scans/`+scan.ID+`?tab=fixes"`)
}

func TestGroupByFix(t *testing.T) {
	registered := checks.All()
	findings := []model.Finding{
		{CheckID: "unknown-a", Fix: "Shared wording", Severity: model.Info, Host: "one"},
		{CheckID: "unknown-b", Fix: "Shared wording", Severity: model.Info, Host: "one"},
	}
	for _, c := range registered {
		info := c.Info()
		switch info.ID {
		case "ssh-password-auth":
			finding := model.Finding{CheckID: info.ID, Title: info.Title, Fix: info.Fix, Severity: info.Severity, Host: "one", Port: 22}
			findings = append(findings, finding)
			finding.Port = 2222
			findings = append(findings, finding)
		case "ssh-no-auth":
			findings = append(findings, model.Finding{CheckID: info.ID, Title: info.Title, Fix: info.Fix, Severity: info.Severity, Host: "two"})
		}
	}
	rows := groupByFix(findings, registered)
	if len(rows) != 3 || rows[0].Title != "Require SSH public-key authentication" || rows[0].Severity != "critical" ||
		rows[0].Findings != 3 || rows[0].Hosts != 2 || len(rows[0].Instructions) != 2 ||
		rows[0].SharedFix != check.SSHKeyOnlyFix || rows[0].Instructions[0].Text == rows[0].Instructions[1].Text {
		t.Fatalf("unexpected remediation groups: %+v", rows)
	}
	if rows := groupByFix(nil, nil); len(rows) != 0 {
		t.Fatalf("empty report produced groups: %+v", rows)
	}
}

func TestRunningAndFailedScan(t *testing.T) {
	runner := &fakeRunner{xml: scanXML, release: make(chan struct{})}
	h := newTestWeb(t, runner)
	s, err := h.Scans.Start(tools.NewScan{Kind: "quick", Settings: tools.ScanRequest{Target: "127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	_, body := get(t, h, "/scans/"+s.ID)
	mustContain(t, "running scan", body, `data-watch="`+s.ID+`"`, `id="stopScan"`, `id="stopScanDialog"`, `id="cancelStopScan"`, `id="confirmStopScan"`, `class="spinner"`, "Scanning · 0%",
		`role="progressbar"`, `aria-valuenow="0"`, `id="percentText">0%`, "Starting Nmap", "working out the time left")
	if strings.Contains(body, `id="deleteScan"`) || strings.Contains(body, `id="deleteScanDialog"`) {
		t.Error("running scan page must not offer delete")
	}
	_, body = get(t, h, "/scans")
	mustContain(t, "list while running", body, `data-watch="`+s.ID+`"`, `id="statusLabel">Scanning · 0%`)
	h.Scans.StopAll()
	for range 500 {
		if got, _ := h.Scans.Get(s.ID); got.Status != tools.ScanRunning {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, body = get(t, h, "/scans/"+s.ID)
	mustContain(t, "stopped scan", body, "Stopped after", "Stopped before any host was discovered", `id="deleteScan"`, `id="deleteScanDialog"`)

	h2 := newTestWeb(t, &fakeRunner{err: errors.New(`exec: "nmap": executable file not found in $PATH`)})
	failed := startAndWait(t, h2, xss)
	_, body = get(t, h2, "/scans/"+failed.ID)
	mustContain(t, "failed scan", body, "The scan couldn", "Nmap isn&#39;t installed", "Failed", `id="deleteScan"`, `id="deleteScanDialog"`)
	if strings.Contains(body, xss) {
		t.Error("failed scan page and delete dialog must escape scan name")
	}
}

func TestHelpers(t *testing.T) {
	for in, want := range map[float64]string{-1: "0.0s", 0: "0.0s", 0.05: "0.05s", 0.23: "0.2s", 12.34: "12.3s", 75: "1m 15s"} {
		if got := formatDuration(in); got != want {
			t.Errorf("formatDuration(%v) = %q, want %q", in, got, want)
		}
	}
	if got := string(donut(sevCounts{})); !strings.Contains(got, "var(--rule)") {
		t.Errorf("empty donut %q", got)
	}
	if got := string(donut(sevCounts{High: 1, Low: 3})); !strings.Contains(got, "var(--high) 0.00% 25.00%") || !strings.Contains(got, "var(--low) 25.00% 100.00%") {
		t.Errorf("donut %q", got)
	}
	if suggestedTarget([]netip.Prefix{netip.MustParsePrefix("10.0.0.5/32")}) != "10.0.0.5" ||
		suggestedTarget([]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}) != "10.0.0.1" {
		t.Error("suggestedTarget")
	}
	var c sevCounts
	for _, sev := range []model.Severity{model.Critical, model.High, model.Medium, model.Low, model.Info} {
		c.add(sev)
	}
	if c != (sevCounts{1, 1, 1, 1, 1}) || c.Total() != 5 {
		t.Errorf("counts %+v", c)
	}
	for settings, want := range map[tools.ScanRequest]string{
		{}:                               "Top 1,000",
		{TopPorts: 100}:                  "Top 100",
		{Ports: "22,80", SkipPing: true}: "22,80",
	} {
		d := scanDetails(tools.Scan{Settings: settings, Started: time.Now()})
		if d[2].Value != want {
			t.Errorf("ports for %+v: %q, want %q", settings, d[2].Value, want)
		}
		if settings.SkipPing != (d[3].Value == "Scan every address") {
			t.Errorf("discovery for %+v: %q", settings, d[3].Value)
		}
	}
	if badgeClass("nope") != "info" || severityRank("nope") != 5 {
		t.Error("unknown severities fall back to info")
	}
	if firstLine("") != "" || firstLine("\n  first line  \nsecond") != "first line" {
		t.Errorf("firstLine edge cases failed: %q %q", firstLine(""), firstLine("\n  first line  \nsecond"))
	}
	if got := refHost("https://www.openssh.com/legacy.html"); got != "openssh.com" {
		t.Errorf("refHost strip www: %q", got)
	}
	if got := refHost("not-a-url"); got != "not-a-url" {
		t.Errorf("refHost fallback: %q", got)
	}
	if got := formatServiceDetail(model.Service{Port: 443, Protocol: "tcp", Name: "https", Product: "nginx", Version: "1.24", Tunnel: "ssl", Guessed: true}); got != "port 443/tcp · https · nginx 1.24 · over TLS · guessed from port" {
		t.Errorf("formatServiceDetail = %q", got)
	}
}

func TestFindingTimelinePage(t *testing.T) {
	const fixedXML = `<nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><ports></ports></host></nmaprun>`
	const downXML = `<nmaprun></nmaprun>`

	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })

	runner := &fakeRunner{xml: scanXML}
	h := newTestWeb(t, runner)
	h.Scans.Store = st

	s1 := startAndWait(t, h, "First")
	runner.xml = fixedXML
	s2 := startAndWait(t, h, "Fixed")
	runner.xml = downXML
	s3 := startAndWait(t, h, "Host down")
	runner.xml = scanXML
	s4 := startAndWait(t, h, "Reopened")

	code, body := get(t, h, "/scans/"+s4.ID+"/vulns/telnet-open")
	if code != http.StatusOK {
		t.Fatalf("finding page: %d", code)
	}
	mustContain(t, "finding timeline", body,
		"Came back after being fixed",
		"reopened",
		"came back after fix",
		"127.0.0.1:23",
		"First seen",
		"Last seen",
		"Timeline across scans",
		"seen in 2 of 4 scans, came back after being fixed",
		`href="/scans/`+s1.ID+`"`,
		`href="/scans/`+s2.ID+`"`,
		`href="/scans/`+s3.ID+`"`,
		`href="/scans/`+s4.ID+`"`,
		"(this scan)",
		diff.PortClosed,
		"host didn&#39;t answer",
		"not checked",
	)
	if strings.Contains(body, xss) {
		t.Error("finding timeline page must escape untrusted evidence/banners")
	}
}

func TestLocalNetwork(t *testing.T) {
	orig := interfaceAddrs
	t.Cleanup(func() { interfaceAddrs = orig })
	cidr := func(s string) net.Addr {
		ip, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		n.IP = ip
		return n
	}
	cases := []struct {
		name  string
		addrs []net.Addr
		err   error
		want  string
	}{
		{"home wifi", []net.Addr{cidr("127.0.0.1/8"), cidr("192.168.1.23/24")}, nil, "192.168.1.0/24"},
		{"big office network is cut to a /24", []net.Addr{cidr("10.20.30.40/16")}, nil, "10.20.30.0/24"},
		{"small network stays small", []net.Addr{cidr("172.16.5.9/28")}, nil, "172.16.5.0/28"},
		{"public and IPv6 are skipped", []net.Addr{cidr("8.8.8.8/24"), cidr("fd00::5/64"), &net.IPAddr{IP: net.ParseIP("10.0.0.1")}}, nil, ""},
		{"no addresses", nil, nil, ""},
		{"error", nil, errors.New("boom"), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			interfaceAddrs = func() ([]net.Addr, error) { return c.addrs, c.err }
			if got := localNetwork(); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestUseMyNetwork(t *testing.T) {
	orig := interfaceAddrs
	t.Cleanup(func() { interfaceAddrs = orig })
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{&net.IPNet{IP: net.ParseIP("192.168.1.23").To4(), Mask: net.CIDRMask(24, 32)}}, nil
	}

	// Default scope is loopback only, so we only explain how to allow it.
	_, body := get(t, newTestWeb(t, &fakeRunner{}), "/scans/new/full")
	if strings.Contains(body, `id="useNetwork"`) || !strings.Contains(body, "nuqs serve --allow 192.168.1.0/24") {
		t.Error("outside the scope there should be a hint, not a button")
	}

	h := newTestWeb(t, &fakeRunner{})
	h.Service.AllowedScope = []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16")}
	_, body = get(t, h, "/scans/new/full")
	if !strings.Contains(body, `data-network="192.168.1.0/24"`) || strings.Contains(body, "nuqs serve --allow") {
		t.Error("inside the scope there should be a use my network button")
	}
	mustContain(t, "scope hint", body, "You can scan this computer (127.0.0.1) and 192.168.0.0/16.")
}

// cveXML is a host running an OpenSSH that the test CVE data affects.
const cveXML = `<nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.9p1" method="probed"><cpe>cpe:/a:openbsd:openssh:8.9p1</cpe></service></port>
<port protocol="tcp" portid="23"><state state="open"/><service name="telnet" method="probed"/></port>
</ports></host></nmaprun>`

func TestCVEFindings(t *testing.T) {
	h := newTestWeb(t, &fakeRunner{xml: cveXML})
	h.Service.DataDir = t.TempDir()
	if _, _, err := (&advisory.Updater{Dir: h.Service.DataDir}).Import("../advisory/testdata/feeds"); err != nil {
		t.Fatal(err)
	}
	scan := startAndWait(t, h, "CVE box")

	_, body := get(t, h, "/scans/"+scan.ID+"?tab=vulns")
	mustContain(t, "vulnerabilities tab", body, "CVE-2024-6387 in OpenSSH", "known exploited")
	if strings.Index(body, "CVE-2024-6387") > strings.Index(body, "Unencrypted Telnet") {
		t.Error("known exploited CVEs should be listed first")
	}
	_, body = get(t, h, "/scans/"+scan.ID+"?tab=fixes")
	mustContain(t, "fixes tab", body, "Upgrade OpenSSH", `title="Fixes a CVE attackers are using right now">known exploited`)
	if strings.Index(body, "Upgrade OpenSSH") > strings.Index(body, "Unencrypted Telnet") {
		t.Error("fixes for known exploited CVEs should be listed first")
	}
	_, body = get(t, h, "/scans/"+scan.ID+"/hosts/127.0.0.1")
	mustContain(t, "host page", body, "CVE-2024-6387 in OpenSSH", "known exploited")

	for kind, want := range map[string][2]bool{"exploited": {true, false}, "cve": {true, false}, "check": {false, true}} {
		_, body = get(t, h, "/scans/"+scan.ID+"?tab=vulns&kind="+kind)
		if strings.Contains(body, "CVE-2024-6387 in OpenSSH") != want[0] || strings.Contains(body, "Unencrypted Telnet") != want[1] {
			t.Errorf("type filter %s: CVE %v, telnet %v", kind, !want[0], !want[1])
		}
		mustContain(t, "type filter "+kind, body, `value="`+kind+`" selected`, "Showing 1 of 2")
	}
	if _, body = get(t, h, "/scans/"+scan.ID+"/vulns/CVE-2024-6387?kind=check"); !strings.Contains(body, "No findings match these filters.") {
		t.Error("the type filter should apply on the finding page too")
	}

	_, body = get(t, h, "/checks")
	mustContain(t, "check library", body, "Known CVEs", "<strong>5 known CVEs</strong>", "CVEs (NVD)", "Known exploited list (CISA)", `id="rematchCVEs"`)

	code, body := get(t, h, "/scans/"+scan.ID+"/vulns/CVE-2024-6387")
	if code != http.StatusOK {
		t.Fatalf("CVE finding page: %d", code)
	}
	mustContain(t, "CVE finding page", body, "known exploited", "60.5% chance of exploit", "A signal handler race condition",
		"nvd.nist.gov/vuln/detail/CVE-2024-6387", `href="/checks/CVE-2024-6387"`, "Upgrade OpenSSH to 9.8 or later.")

	code, body = get(t, h, "/checks/CVE-2024-6387")
	if code != http.StatusOK {
		t.Fatalf("CVE check page: %d", code)
	}
	mustContain(t, "CVE check page", body, "A signal handler race condition", "openbsd:openssh")
}

func TestGroupByFixCVEs(t *testing.T) {
	findings := []model.Finding{
		{CheckID: "CVE-2024-6387", Title: "CVE-2024-6387 in OpenSSH", Severity: model.High, Host: "a", Fix: "Upgrade OpenSSH to 9.8 or later.", Remediation: "Upgrade OpenSSH"},
		{CheckID: "CVE-2023-38408", Title: "CVE-2023-38408 in OpenSSH", Severity: model.Critical, Host: "b", Fix: "Upgrade OpenSSH to 9.3p2 or later.", Remediation: "Upgrade OpenSSH"},
	}
	rows := groupByFix(findings, nil)
	if len(rows) != 1 || rows[0].Title != "Upgrade OpenSSH" || rows[0].Findings != 2 || rows[0].Hosts != 2 || rows[0].Severity != "critical" || len(rows[0].Instructions) != 2 {
		t.Fatalf("one upgrade should fix every CVE of a product: %+v", rows)
	}
}

func TestCheckLibraryWithoutCVEData(t *testing.T) {
	h := newTestWeb(t, &fakeRunner{xml: cveXML})
	h.Service.DataDir = t.TempDir()
	_, body := get(t, h, "/checks")
	mustContain(t, "check library", body, "No CVE data yet. Run")
	if strings.Contains(body, `id="rematchCVEs"`) {
		t.Error("no retro-scan button without CVE data")
	}
}

func TestCVELibrary(t *testing.T) {
	h := newTestWeb(t, &fakeRunner{xml: cveXML})
	h.Service.DataDir = t.TempDir()
	code, body := get(t, h, "/cves")
	if code != http.StatusOK || !strings.Contains(body, "No CVE data yet.") || strings.Contains(body, `id="cveSearch"`) {
		t.Fatalf("no data: %d", code)
	}
	if _, _, err := (&advisory.Updater{Dir: h.Service.DataDir}).Import("../advisory/testdata/feeds"); err != nil {
		t.Fatal(err)
	}

	_, body = get(t, h, "/cves")
	mustContain(t, "CVE library", body, "these 5 known CVEs", `id="cveSearch"`, `href="/checks/CVE-2024-6387"`, "high 8.1", "known exploited",
		"A signal handler race condition", "openssh · 60.5% chance of exploit · 2024", "Showing 1–5 of 5", `aria-current="page"`, "CVE library")
	_, body = get(t, h, "/partials/cves?q=nginx")
	mustContain(t, "search", body, "CVE-2021-23017", "Showing 1–1 of 1 matching (5 in total)")
	if strings.Contains(body, "CVE-2024-6387") || strings.Contains(body, "<html") {
		t.Errorf("search should only return the matching cards:\n%s", body)
	}
	_, body = get(t, h, "/cves?exploited=1&severity=high&sort=epss")
	mustContain(t, "filters", body, `name="exploited" value="1" checked`, `value="high" selected`, `value="epss" selected`, "CVE-2024-6387", "CVE-2021-23017")
	_, body = get(t, h, "/partials/cves?q=nothing-like-this")
	mustContain(t, "no match", body, "No CVEs match this search.")

	old := tools.CVEPageSize
	tools.CVEPageSize = 2
	t.Cleanup(func() { tools.CVEPageSize = old })
	_, body = get(t, h, "/cves?page=2&sort=newest")
	mustContain(t, "paging", body, "Showing 3–4 of 5", "Page 2 of 3", `href="/cves?sort=newest"`, `href="/cves?page=3&amp;sort=newest"`, `hx-get="/partials/cves?page=3&amp;sort=newest"`)

	_, body = get(t, h, "/checks/CVE-2024-6387")
	mustContain(t, "CVE page", body, `href="/cves"`, "CVE library")
	_, body = get(t, h, "/checks")
	mustContain(t, "check library", body, `href="/cves">Browse all 5 CVEs`)

	if err := os.WriteFile(filepath.Join(h.Service.DataDir, advisory.FileName), []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/cves", "/partials/cves"} {
		if code, _ := get(t, h, path); code != http.StatusInternalServerError {
			t.Errorf("%s with broken data: %d", path, code)
		}
	}
	if productList([]string{"a", "b"}, 3) != "a, b" || productList([]string{"a", "b", "c", "d", "e"}, 3) != "a, b, c +2 more" {
		t.Error("productList")
	}
	if shorten("short", 10) != "short" || shorten("one two three four", 9) != "one two…" || shorten("abcdefghijklmnop", 6) != "abcdef…" {
		t.Error("shorten")
	}
}

func TestScanResultsTabSearch(t *testing.T) {
	const multiHostXML = `<nmaprun>
<host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/><hostnames><hostname name="web.lab"/></hostnames><ports>
<port protocol="tcp" portid="23"><state state="open"/><service name="telnet" product="Linux telnetd" method="probed"/></port>
<port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.18.0" cpe="cpe:/a:igor_sysoev:nginx:1.18.0" method="probed"/></port>
</ports></host>
<host><status state="up"/><address addr="127.0.0.2" addrtype="ipv4"/><hostnames><hostname name="db.lab"/></hostnames><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6" cpe="cpe:/a:openbsd:openssh:9.6" method="probed"/></port>
</ports></host>
</nmaprun>`

	h := newTestWeb(t, &fakeRunner{xml: multiHostXML})
	h.Service.DataDir = t.TempDir()
	if _, _, err := (&advisory.Updater{Dir: h.Service.DataDir}).Import("../advisory/testdata/feeds"); err != nil {
		t.Fatal(err)
	}
	scan := startAndWait(t, h, "127.0.0.1")

	// Hosts tab: match by address, hostname, port, service, and product name.
	for _, tc := range []struct {
		q, wantHost, hideHost string
	}{
		{"127.0.0.2", "127.0.0.2", "127.0.0.1"},
		{"web.lab", "127.0.0.1", "127.0.0.2"},
		{"22", "127.0.0.2", "127.0.0.1"},
		{"ssh", "127.0.0.2", "127.0.0.1"},
		{"nginx", "127.0.0.1", "127.0.0.2"},
	} {
		_, body := get(t, h, "/scans/"+scan.ID+"?q="+tc.q)
		mustContain(t, "hosts search "+tc.q, body, tc.wantHost, "Showing 1 of 2", `id="scanSearch"`)
		if strings.Contains(body, "/hosts/"+tc.hideHost) {
			t.Errorf("hosts search %q should hide %s", tc.q, tc.hideHost)
		}
	}
	_, body := get(t, h, "/scans/"+scan.ID+"?q=nothing-matches")
	mustContain(t, "hosts empty search", body, "Showing 0 of 2", "No hosts match this search.")

	// Vulnerabilities tab: match title, check/CVE ID, severity, and combine with existing filters.
	_, body = get(t, h, "/scans/"+scan.ID+"?tab=vulns&q=CVE-2024-6387")
	mustContain(t, "vulns CVE search", body, "CVE-2024-6387", "Showing 1 of ", `value="CVE-2024-6387"`)
	if strings.Contains(body, "telnet-open") {
		t.Error("vulns CVE search should exclude telnet-open")
	}
	_, body = get(t, h, "/scans/"+scan.ID+"?tab=vulns&q=telnet&severity=medium")
	mustContain(t, "vulns combined search+severity", body, "telnet-open", "Showing 1 of ", `value="medium" selected`)
	_, body = get(t, h, "/scans/"+scan.ID+"?tab=vulns&q=telnet&severity=high")
	mustContain(t, "vulns combined no match", body, "Showing 0 of ", "No findings match these filters.")

	// By Fix tab: match fix title and CVE IDs inside a fix card, and preserve q on detail back link.
	_, body = get(t, h, "/scans/"+scan.ID+"?tab=fixes&q=CVE-2024-6387")
	mustContain(t, "fixes CVE search", body, "CVE-2024-6387", "Showing 1 of ", "?from=fixes&amp;q=CVE-2024-6387")
	if strings.Contains(body, "telnet-open") {
		t.Error("fixes CVE search should exclude telnet fix")
	}
	_, body = get(t, h, "/scans/"+scan.ID+"?tab=fixes&q=no-such-fix")
	mustContain(t, "fixes empty search", body, "Showing 0 of ", "No fixes match this search.")
	_, body = get(t, h, "/scans/"+scan.ID+"/vulns/CVE-2024-6387?from=fixes&q=openssh")
	mustContain(t, "finding from fixes preserves query", body, "127.0.0.2", `href="/scans/`+scan.ID+`?tab=fixes&amp;q=openssh"`)

	// HTMX partial endpoint returns fragment + OOB match count + HX-Replace-Url header.
	req := httptest.NewRequest(http.MethodGet, "/partials/scans/"+scan.ID+"?tab=vulns&q=telnet&severity=medium", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("partial status = %d", rec.Code)
	}
	if got := rec.Header().Get("HX-Replace-Url"); got != "/scans/"+scan.ID+"?q=telnet&severity=medium&tab=vulns" {
		t.Errorf("HX-Replace-Url = %q", got)
	}
	partBody := rec.Body.String()
	mustContain(t, "partial body", partBody, "telnet-open", `hx-swap-oob="outerHTML"`, "Showing 1 of ")
	if strings.Contains(partBody, "<html") {
		t.Error("partial should not wrap in full layout HTML")
	}
	if code, _ := get(t, h, "/partials/scans/999"); code != http.StatusNotFound {
		t.Errorf("missing scan partial = %d, want 404", code)
	}
}

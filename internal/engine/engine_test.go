// Tests the engine: timeouts, panics, cancelling, the worker limit and sorting.

package engine

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nuqs-org/nuqs/internal/check"
	"github.com/nuqs-org/nuqs/internal/model"
)

// fakeScanner returns fixed hosts instead of running Nmap.
type fakeScanner struct {
	hosts []model.Host
	err   error
}

func (f fakeScanner) Scan(context.Context, []string) ([]model.Host, error) { return f.hosts, f.err }

// fakeCheck runs a function you give it and counts calls.
type fakeCheck struct {
	info  check.Info
	run   func(ctx context.Context, t check.Target) (*check.Result, error)
	calls atomic.Int32
}

func (f *fakeCheck) Info() check.Info { return f.info }
func (f *fakeCheck) Run(ctx context.Context, t check.Target) (*check.Result, error) {
	f.calls.Add(1)
	return f.run(ctx, t)
}

func newCheck(id string, sev model.Severity, services []string, run func(context.Context, check.Target) (*check.Result, error)) *fakeCheck {
	return &fakeCheck{info: check.Info{ID: id, Title: id + " title", Description: id + " description", Fix: id + " fix", Severity: sev, Services: services}, run: run}
}

func found(evidence string) func(context.Context, check.Target) (*check.Result, error) {
	return func(context.Context, check.Target) (*check.Result, error) {
		return &check.Result{Evidence: evidence}, nil
	}
}

func clean(context.Context, check.Target) (*check.Result, error) { return nil, nil }

var twoHosts = []model.Host{
	{Address: "10.0.0.10", Services: []model.Service{{Port: 80, Protocol: "tcp", Name: "http"}, {Port: 22, Protocol: "tcp", Name: "ssh"}}},
	{Address: "10.0.0.2", Services: []model.Service{{Port: 23, Protocol: "tcp", Name: "telnet"}}},
}

func TestFindingsAndApplicability(t *testing.T) {
	web := newCheck("web", model.Low, []string{"http"}, found("no headers"))
	tel := newCheck("tel", model.Medium, []string{"telnet"}, found("telnet open"))
	ok := newCheck("ok", model.High, []string{"ssh"}, clean)
	unused := newCheck("unused", model.High, []string{"ftp"}, found("x"))

	e := &Engine{Scanner: fakeScanner{hosts: twoHosts}, Checks: []check.Check{web, tel, ok, unused}}
	rep, err := e.Run(context.Background(), []string{"10.0.0.0/24"})
	if err != nil {
		t.Fatal(err)
	}

	if unused.calls.Load() != 0 {
		t.Error("a check must not run on services it doesn't apply to")
	}
	if web.calls.Load() != 1 || tel.calls.Load() != 1 || ok.calls.Load() != 1 {
		t.Errorf("each applicable check should run once: web=%d tel=%d ok=%d", web.calls.Load(), tel.calls.Load(), ok.calls.Load())
	}
	if len(rep.Findings) != 2 || len(rep.Errors) != 0 {
		t.Fatalf("expected 2 findings and 0 errors, got %+v / %+v", rep.Findings, rep.Errors)
	}

	// Worst first: the medium telnet finding comes before the low web one.
	f := rep.Findings[0]
	want := model.Finding{
		ID: "tel|10.0.0.2|23/tcp", CheckID: "tel", Title: "tel title", Severity: model.Medium, Confidence: model.Confirmed,
		Host: "10.0.0.2", Port: 23, Protocol: "tcp", Evidence: "telnet open", Fix: "tel fix",
	}
	if f != want {
		t.Errorf("finding = %+v\nwant      %+v", f, want)
	}
	if rep.Findings[1].CheckID != "web" {
		t.Errorf("second finding should be web, got %s", rep.Findings[1].CheckID)
	}

	// Hosts are sorted by IP, so 10.0.0.2 comes before 10.0.0.10.
	if rep.Hosts[0].Address != "10.0.0.2" {
		t.Errorf("hosts not sorted numerically: %s first", rep.Hosts[0].Address)
	}
	if rep.Started.IsZero() || rep.Finished.Before(rep.Started) {
		t.Error("start and finish times not set properly")
	}
	if len(rep.Targets) != 1 || rep.Targets[0] != "10.0.0.0/24" {
		t.Errorf("targets not recorded: %v", rep.Targets)
	}
}

func TestCheckErrorIsNotAFinding(t *testing.T) {
	bad := newCheck("bad", model.High, nil, func(context.Context, check.Target) (*check.Result, error) {
		return nil, errors.New("connection refused")
	})
	rep, err := (&Engine{Scanner: fakeScanner{hosts: twoHosts[1:]}, Checks: []check.Check{bad}}).Run(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 0 || len(rep.Errors) != 1 {
		t.Fatalf("expected 1 error and no findings, got %+v / %+v", rep.Findings, rep.Errors)
	}
	want := CheckError{CheckID: "bad", Host: "10.0.0.2", Port: 23, Error: "connection refused"}
	if rep.Errors[0] != want {
		t.Errorf("error = %+v, want %+v", rep.Errors[0], want)
	}
}

func TestPanicIsCaught(t *testing.T) {
	boom := newCheck("boom", model.High, nil, func(context.Context, check.Target) (*check.Result, error) { panic("oops") })
	fine := newCheck("fine", model.Low, nil, found("still ran"))
	rep, err := (&Engine{Scanner: fakeScanner{hosts: twoHosts}, Checks: []check.Check{boom, fine}}).Run(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Errors) != 3 || len(rep.Findings) != 3 {
		t.Fatalf("panics must become errors and other checks must keep running: %d errors, %d findings", len(rep.Errors), len(rep.Findings))
	}
	if !strings.Contains(rep.Errors[0].Error, "check panicked: oops") {
		t.Errorf("unexpected panic error: %s", rep.Errors[0].Error)
	}
}

func TestStuckCheckTimesOut(t *testing.T) {
	// This check ignores ctx completely, the worst case.
	stuck := newCheck("stuck", model.High, nil, func(context.Context, check.Target) (*check.Result, error) {
		time.Sleep(3 * time.Second)
		return &check.Result{Evidence: "too late"}, nil
	})
	start := time.Now()
	rep, err := (&Engine{Scanner: fakeScanner{hosts: twoHosts[1:]}, Checks: []check.Check{stuck}, CheckTimeout: 50 * time.Millisecond}).Run(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("the engine waited for a stuck check instead of timing out")
	}
	if len(rep.Errors) != 1 || !strings.Contains(rep.Errors[0].Error, "timed out after 50ms") {
		t.Errorf("expected a timeout error, got %+v", rep.Errors)
	}
	if len(rep.Findings) != 0 {
		t.Error("a timed out check must not produce a finding")
	}
}

func TestPoliteCheckTimesOut(t *testing.T) {
	// This check respects ctx and returns its error, the normal case.
	polite := newCheck("polite", model.High, nil, func(ctx context.Context, _ check.Target) (*check.Result, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	rep, err := (&Engine{Scanner: fakeScanner{hosts: twoHosts[1:]}, Checks: []check.Check{polite}, CheckTimeout: 20 * time.Millisecond}).Run(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Errors) != 1 || !strings.Contains(rep.Errors[0].Error, "timed out") {
		t.Errorf("expected a timeout error, got %+v", rep.Errors)
	}
}

func TestCancelStopsScan(t *testing.T) {
	var hosts []model.Host
	for i := range 50 {
		hosts = append(hosts, model.Host{Address: "10.0.1." + string(rune('a'+i%26)), Services: []model.Service{{Port: 80, Protocol: "tcp", Name: "http"}}})
	}
	ctx, cancel := context.WithCancel(context.Background())
	var started atomic.Int32
	slow := newCheck("slow", model.Low, nil, func(ctx context.Context, _ check.Target) (*check.Result, error) {
		if started.Add(1) == 2 {
			cancel()
		}
		<-ctx.Done()
		return nil, ctx.Err()
	})
	rep, err := (&Engine{Scanner: fakeScanner{hosts: hosts}, Checks: []check.Check{slow}, Workers: 2}).Run(ctx, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if rep == nil {
		t.Fatal("a cancelled scan should still return what it has")
	}
	if n := started.Load(); n > 4 {
		t.Errorf("cancel should stop new checks quickly, but %d started", n)
	}
}

func TestWorkerLimit(t *testing.T) {
	var hosts []model.Host
	for i := range 20 {
		hosts = append(hosts, model.Host{Address: "10.0.2." + string(rune('a'+i)), Services: []model.Service{{Port: 80, Protocol: "tcp", Name: "http"}}})
	}
	var now, peak atomic.Int32
	c := newCheck("count", model.Low, nil, func(context.Context, check.Target) (*check.Result, error) {
		n := now.Add(1)
		for {
			p := peak.Load()
			if n <= p || peak.CompareAndSwap(p, n) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		now.Add(-1)
		return nil, nil
	})
	if _, err := (&Engine{Scanner: fakeScanner{hosts: hosts}, Checks: []check.Check{c}, Workers: 3}).Run(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if p := peak.Load(); p > 3 || p < 2 {
		t.Errorf("expected at most 3 (and more than 1) checks at once, saw %d", p)
	}
	if c.calls.Load() != 20 {
		t.Errorf("all 20 checks should run, %d did", c.calls.Load())
	}
}

func TestEvents(t *testing.T) {
	var mu sync.Mutex
	var kinds []EventKind
	var doneCount int
	e := &Engine{
		Scanner: fakeScanner{hosts: twoHosts},
		Checks:  []check.Check{newCheck("all", model.Low, nil, clean)},
		OnEvent: func(ev Event) {
			mu.Lock()
			defer mu.Unlock()
			kinds = append(kinds, ev.Kind)
			if ev.Kind == CheckDone {
				doneCount++
			}
			if ev.Kind == ChecksStarted && ev.Count != 3 {
				t.Errorf("ChecksStarted count = %d, want 3", ev.Count)
			}
			if ev.Kind == DiscoveryDone && ev.Count != 2 {
				t.Errorf("DiscoveryDone count = %d, want 2", ev.Count)
			}
		},
	}
	if _, err := e.Run(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if kinds[0] != DiscoveryStarted || kinds[1] != DiscoveryDone || kinds[2] != ChecksStarted || kinds[len(kinds)-1] != ScanDone {
		t.Errorf("events out of order: %v", kinds)
	}
	if doneCount != 3 {
		t.Errorf("expected 3 CheckDone events, got %d", doneCount)
	}
}

type streamingScanner struct {
	host    model.Host
	release chan struct{}
}

func (s streamingScanner) Scan(context.Context, []string) ([]model.Host, error) {
	return []model.Host{s.host}, nil
}
func (s streamingScanner) StreamScan(ctx context.Context, _ []string, host func(model.Host), _ func(ScannerProgress)) error {
	host(s.host)
	select {
	case <-s.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestStreamingScannerStartsChecksBeforeDiscoveryFinishes(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	c := newCheck("web", model.Low, []string{"http"}, func(context.Context, check.Target) (*check.Result, error) {
		close(started)
		return &check.Result{Evidence: "checked"}, nil
	})
	s := streamingScanner{host: twoHosts[0], release: release}
	var mu sync.Mutex
	var events []EventKind
	done := make(chan struct{})
	go func() {
		_, _ = (&Engine{Scanner: s, Checks: []check.Check{c}, OnEvent: func(ev Event) {
			mu.Lock()
			events = append(events, ev.Kind)
			mu.Unlock()
		}}).Run(context.Background(), nil)
		close(done)
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("check did not start while discovery was still streaming")
	}
	close(release)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("streaming scan did not finish")
	}
	mu.Lock()
	defer mu.Unlock()
	first := func(want EventKind) int {
		for i, got := range events {
			if got == want {
				return i
			}
		}
		return -1
	}
	hostAt, checksAt := first(HostFound), first(ChecksStarted)
	discoveryAt, doneAt, checkDoneAt := first(DiscoveryDone), first(ScanDone), first(CheckDone)
	if hostAt < 0 || checksAt < 0 || discoveryAt < 0 || doneAt < 0 || checkDoneAt < 0 {
		t.Fatalf("missing streaming events: %v", events)
	}
	if hostAt >= checksAt || checksAt >= checkDoneAt || checksAt >= discoveryAt || discoveryAt >= doneAt {
		t.Fatalf("streaming events out of order: %v", events)
	}
}

func TestStreamingScannerReturnsPartialReportWhenStopped(t *testing.T) {
	release := make(chan struct{})
	found := make(chan struct{})
	c := newCheck("web", model.Low, []string{"http"}, func(context.Context, check.Target) (*check.Result, error) {
		close(found)
		return &check.Result{Evidence: "checked"}, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	s := streamingScanner{host: twoHosts[0], release: release}
	go func() {
		<-found
		cancel()
	}()
	rep, err := (&Engine{Scanner: s, Checks: []check.Check{c}}).Run(ctx, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if rep == nil || len(rep.Hosts) == 0 || len(rep.Findings) == 0 {
		t.Fatalf("partial report = %#v, want discovered hosts", rep)
	}
}

// progressScanner is a fakeScanner that also reports progress.
type progressScanner struct {
	fakeScanner
	updates []ScannerProgress
}

func (p progressScanner) ScanWithProgress(_ context.Context, _ []string, progress func(ScannerProgress)) ([]model.Host, error) {
	for _, u := range p.updates {
		progress(u)
	}
	return p.hosts, p.err
}

func TestScannerProgressIsPassedOn(t *testing.T) {
	updates := []ScannerProgress{{Task: "Connect Scan", Percent: 40, Remaining: 3 * time.Second}, {Task: "Service scan", Percent: 90}}
	var got []Event
	e := &Engine{
		Scanner: progressScanner{fakeScanner: fakeScanner{hosts: twoHosts}, updates: updates},
		Checks:  []check.Check{newCheck("all", model.Low, nil, clean)},
		OnEvent: func(ev Event) { got = append(got, ev) },
	}
	if _, err := e.Run(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if got[0].Kind != DiscoveryStarted || got[1].Kind != ScanProgress || got[2].Kind != ScanProgress || got[3].Kind != DiscoveryDone {
		t.Fatalf("progress should come between discovery start and done: %v", got[:4])
	}
	if got[1].Progress != updates[0] || got[2].Progress != updates[1] {
		t.Errorf("progress changed on the way: %+v %+v", got[1].Progress, got[2].Progress)
	}

	// Without OnEvent nobody's listening, so the plain Scan is used.
	e.OnEvent = nil
	if rep, err := e.Run(context.Background(), nil); err != nil || len(rep.Hosts) != 2 {
		t.Errorf("without OnEvent: %v %v", rep, err)
	}
	// A failing scan with progress still fails cleanly.
	e.Scanner = progressScanner{fakeScanner: fakeScanner{err: errors.New("boom")}}
	e.OnEvent = func(Event) {}
	if _, err := e.Run(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Errorf("want the scanner's error, got %v", err)
	}
}

func TestSetupErrors(t *testing.T) {
	if _, err := (&Engine{}).Run(context.Background(), nil); err == nil {
		t.Error("missing scanner should fail")
	}
	bad := newCheck("Bad ID", model.Low, nil, clean)
	if _, err := (&Engine{Scanner: fakeScanner{}, Checks: []check.Check{bad}}).Run(context.Background(), nil); err == nil {
		t.Error("invalid checks should fail before scanning")
	}
	boom := errors.New("nmap broke")
	rep, err := (&Engine{Scanner: fakeScanner{err: boom}}).Run(context.Background(), nil)
	if !errors.Is(err, boom) || rep != nil {
		t.Errorf("discovery errors should stop the scan, got %v, %v", rep, err)
	}
}

func TestNoHostsIsFine(t *testing.T) {
	rep, err := (&Engine{Scanner: fakeScanner{}}).Run(context.Background(), []string{"10.9.9.9"})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Findings == nil || rep.Errors == nil {
		t.Error("empty lists should be [] not null, so JSON stays simple for tools")
	}
}

func TestScannerSliceNotChanged(t *testing.T) {
	hosts := []model.Host{{Address: "10.0.0.10"}, {Address: "10.0.0.2"}}
	if _, err := (&Engine{Scanner: fakeScanner{hosts: hosts}}).Run(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if hosts[0].Address != "10.0.0.10" {
		t.Error("the engine sorted the scanner's own slice, it must sort a copy")
	}
}

func TestCompareAddr(t *testing.T) {
	if compareAddr("10.0.0.2", "10.0.0.10") >= 0 {
		t.Error("IPs should sort numerically")
	}
	if compareAddr("a.example", "b.example") >= 0 {
		t.Error("names should sort as text")
	}
	if compareAddr("10.0.0.1", "10.0.0.1") != 0 {
		t.Error("equal addresses should compare equal")
	}
}

func TestConfidence(t *testing.T) {
	result := func(c model.Confidence) func(context.Context, check.Target) (*check.Result, error) {
		return func(context.Context, check.Target) (*check.Result, error) {
			return &check.Result{Evidence: "e", Confidence: c}, nil
		}
	}
	cases := []struct {
		name string
		in   model.Confidence
		want model.Confidence // empty means the result must become an error
	}{
		{"empty means confirmed", "", model.Confirmed},
		{"confirmed", model.Confirmed, model.Confirmed},
		{"inferred", model.Inferred, model.Inferred},
		{"unknown", "maybe", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tel := newCheck("tel", model.Medium, []string{"telnet"}, result(c.in))
			e := &Engine{Scanner: fakeScanner{hosts: twoHosts}, Checks: []check.Check{tel}}
			rep, err := e.Run(context.Background(), []string{"10.0.0.2"})
			if err != nil {
				t.Fatal(err)
			}
			if c.want == "" {
				if len(rep.Findings) != 0 || len(rep.Errors) != 1 || !strings.Contains(rep.Errors[0].Error, "unknown confidence") {
					t.Fatalf("an unknown confidence must be an error, not a finding: %+v / %+v", rep.Findings, rep.Errors)
				}
				return
			}
			if len(rep.Findings) != 1 || rep.Findings[0].Confidence != c.want {
				t.Fatalf("want one %s finding, got %+v", c.want, rep.Findings)
			}
		})
	}
}

func TestSortPutsKnownExploitedFirst(t *testing.T) {
	r := &Report{Findings: []model.Finding{
		{CheckID: "low-epss", Severity: model.High, EPSS: 0.1},
		{CheckID: "critical", Severity: model.Critical},
		{CheckID: "kev", Severity: model.Medium, KEV: true},
		{CheckID: "high-epss", Severity: model.High, EPSS: 0.9},
		{CheckID: "kev-high", Severity: model.High, KEV: true},
	}}
	r.Sort()
	var got []string
	for _, f := range r.Findings {
		got = append(got, f.CheckID)
	}
	if strings.Join(got, ",") != "kev-high,kev,critical,high-epss,low-epss" {
		t.Errorf("order = %v", got)
	}
}

func TestResumeFromSeedSkipsCompletedWork(t *testing.T) {
	ran := map[string]int{}
	c1 := newCheck("c1", model.Low, []string{"http"}, func(_ context.Context, tgt check.Target) (*check.Result, error) {
		ran["c1"]++
		return &check.Result{Evidence: "c1"}, nil
	})
	c2 := newCheck("c2", model.High, []string{"http"}, func(_ context.Context, tgt check.Target) (*check.Result, error) {
		ran["c2"]++
		return &check.Result{Evidence: "c2"}, nil
	})

	seedHost := twoHosts[0] // 10.0.0.1 with http on 80/tcp
	seed := &Report{
		Targets: []string{seedHost.Address},
		Hosts:   []model.Host{seedHost},
		Findings: []model.Finding{{
			ID:       model.FindingID(seedHost.Address, "c1", 80, "tcp"),
			CheckID:  "c1",
			Severity: model.Low,
			Host:     seedHost.Address,
			Port:     80,
			Protocol: "tcp",
		}},
	}
	// Scanner returns an error if called — verifying discovery is skipped when all
	// explicit IP targets are already in Seed.Hosts.
	e := &Engine{
		Scanner:         fakeScanner{err: errors.New("discovery should have been skipped")},
		Checks:          []check.Check{c1, c2},
		Seed:            seed,
		CompletedChecks: map[string]bool{CheckKey(seedHost.Address, 80, "tcp", "c1"): true},
	}
	rep, err := e.Run(context.Background(), []string{seedHost.Address})
	if err != nil {
		t.Fatalf("resume run failed: %v", err)
	}
	if ran["c1"] != 0 || ran["c2"] != 1 {
		t.Fatalf("expected c1=0, c2=1, got %+v", ran)
	}
	if len(rep.Hosts) != 1 || len(rep.Findings) != 2 {
		t.Fatalf("expected 1 host and 2 findings, got hosts=%d findings=%d", len(rep.Hosts), len(rep.Findings))
	}
}

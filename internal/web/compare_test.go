// Tests scan history, comparing two scans (including lab telnet before/after),
// uncertainty notes, finding timeline links, and "Run again".

package web

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/nuqs-org/nuqs/internal/diff"
	"github.com/nuqs-org/nuqs/internal/engine"
	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/store"
	"github.com/nuqs-org/nuqs/internal/tools"
)

const telnetOffXML = `<nmaprun><host><status state="up"/><address addr="127.0.0.1" addrtype="ipv4"/>
<hostnames><hostname name="lab.local"/></hostnames><ports>
<port protocol="tcp" portid="21"><state state="open"/><service name="ftp" method="probed"/></port>
</ports></host></nmaprun>`

func TestCompareTelnetFixedAndTimeline(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	runner := &fakeRunner{xml: scanXML}
	h := newTestWeb(t, runner)
	h.Scans.Store = st

	// Scan 1: lab host has telnet open (port 23) + ftp (port 21).
	runScan := func(name, ports string) tools.Scan {
		t.Helper()
		s, err := h.Scans.Start(tools.NewScan{
			Name:     name,
			Kind:     "custom",
			Settings: tools.ScanRequest{Target: "127.0.0.1", Ports: ports},
		})
		if err != nil {
			t.Fatal(err)
		}
		for range 500 {
			if got, _ := h.Scans.Get(s.ID); got.Status != tools.ScanRunning {
				return got
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("scan %s never finished", s.ID)
		return tools.Scan{}
	}

	s1 := runScan("Before telnet off", "21,23")
	// Turn telnet off and run scan 2 with the exact same targets and ports.
	runner.xml = telnetOffXML
	s2 := runScan("After telnet off", "21,23")

	// History page (/scans) lists both scans and exposes the Compare button.
	_, body := get(t, h, "/scans")
	mustContain(t, "history page", body, `href="/scans/compare"`, "Before telnet off", "After telnet off")

	// Newer scan page shows "Since last scan", Compare link, and Run again button.
	_, body = get(t, h, "/scans/"+s2.ID)
	mustContain(t, "scan page since last", body,
		`id="runAgain"`,
		`href="/scans/compare?scan=`+s2.ID+`"`,
		"Since ",
		"1 fixed",
		"View diff",
	)

	// Compare explicitly (?scan=2&with=1), via "last scan of same targets" (?scan=2),
	// and with reversed order (?scan=1&with=2).
	for _, path := range []string{
		"/scans/compare?scan=" + s2.ID + "&with=" + s1.ID,
		"/scans/compare?scan=" + s2.ID,
		"/scans/compare?scan=" + s1.ID + "&with=" + s2.ID,
	} {
		code, body := get(t, h, path)
		if code != http.StatusOK {
			t.Fatalf("%s: status %d", path, code)
		}
		mustContain(t, path, body,
			`id="compareForm"`,
			"0 new",
			"1 fixed",
			"telnet-open",
			diff.PortClosed,
			`/scans/`+s1.ID+`/vulns/telnet-open?from=compare&amp;scan=`+s2.ID+`&amp;with=`+s1.ID,
		)
		if strings.Contains(body, "Comparison notes") {
			t.Errorf("%s: clean same-scope comparison should have no notes", path)
		}
	}

	// Following the fixed telnet finding link opens its detail page with the #55 timeline.
	code, detailBody := get(t, h, "/scans/"+s1.ID+"/vulns/telnet-open?from=compare&scan="+s2.ID+"&with="+s1.ID)
	if code != http.StatusOK {
		t.Fatalf("finding detail from compare: status %d", code)
	}
	mustContain(t, "finding detail timeline", detailBody,
		"Timeline across scans",
		`<span class="tlStatus fixed">fixed</span>`,
		diff.PortClosed,
		`href="/scans/compare?scan=`+s2.ID+`&amp;with=`+s1.ID+`"`,
	)

	// Run again keeps the exact same targets and ports as scan 2.
	s3, err := h.Scans.Rerun(s2.ID, "")
	if err != nil {
		t.Fatalf("Rerun: %v", err)
	}
	for range 500 {
		if got, _ := h.Scans.Get(s3.ID); got.Status != tools.ScanRunning {
			s3 = got
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if s3.Settings.Ports != "21,23" || len(s3.Targets) != 1 || s3.Targets[0] != "127.0.0.1" {
		t.Errorf("run again lost targets/ports: %+v", s3)
	}
}

func TestCompareNotesAndNotChecked(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })

	t0 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	r1 := store.Run{
		Name:     "Full lab",
		Kind:     "custom",
		Settings: `{"target":"127.0.0.1","ports":"23,80"}`,
		Targets:  []string{"127.0.0.1"},
		Status:   store.Completed,
		Started:  t0,
		Finished: t0.Add(time.Second),
		Report: &engine.Report{
			Targets: []string{"127.0.0.1"},
			Hosts: []model.Host{{
				Address:  "127.0.0.1",
				Services: []model.Service{{Port: 23, Protocol: "tcp", Name: "telnet"}},
			}},
			Findings: []model.Finding{{
				ID:       model.FindingID("127.0.0.1", "telnet-open", 23, "tcp"),
				CheckID:  "telnet-open",
				Title:    "Unencrypted Telnet",
				Severity: model.Medium,
				Host:     "127.0.0.1",
				Port:     23,
				Protocol: "tcp",
			}},
		},
	}
	if err := st.Save(&r1); err != nil {
		t.Fatal(err)
	}
	// Scan 2: stopped early, different ports, host didn't answer -> triggers notes + NotChecked.
	r2 := store.Run{
		Name:     "Partial quick",
		Kind:     "custom",
		Settings: `{"target":"127.0.0.1","ports":"80"}`,
		Targets:  []string{"127.0.0.1"},
		Status:   store.Stopped,
		Started:  t0.Add(time.Minute),
		Finished: t0.Add(time.Minute + time.Second),
		Report: &engine.Report{
			Targets: []string{"127.0.0.1"},
			Hosts:   []model.Host{},
		},
	}
	if err := st.Save(&r2); err != nil {
		t.Fatal(err)
	}

	h := newTestWeb(t, &fakeRunner{xml: scanXML})
	h.Scans.Store = st

	code, body := get(t, h, "/scans/compare?scan=2&with=1")
	if code != http.StatusOK {
		t.Fatalf("compare notes status = %d", code)
	}
	mustContain(t, "compare notes and not checked", body,
		"Comparison notes",
		"didn&#39;t finish cleanly",
		"same targets and ports",
		"Not checked (1)",
		"host didn&#39;t answer",
	)

	// Same scan selected gives a friendly message.
	_, body = get(t, h, "/scans/compare?scan=2&with=2")
	mustContain(t, "same scan", body, "Pick two different scans to compare.")

	// Bare /scans/compare falls back cleanly to the two newest scans.
	_, body = get(t, h, "/scans/compare")
	mustContain(t, "bare compare fallback", body, "Comparison notes", "Not checked (1)")

	// Without store, compare page explains saved scans are needed.
	hNoStore := newTestWeb(t, &fakeRunner{xml: scanXML})
	_, body = get(t, hNoStore, "/scans/compare")
	mustContain(t, "no store compare", body, "Comparing needs saved scans")
}

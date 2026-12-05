// Tests the By fix view: each fix text once, and what it fixes listed
// most urgent first.

package web

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/nuqs-org/nuqs/internal/check"
	"github.com/nuqs-org/nuqs/internal/engine"
	"github.com/nuqs-org/nuqs/internal/model"
)

func TestFixCards(t *testing.T) {
	fix := "Upgrade glibc to 2.36-9 or later."
	f := func(id, host string, sev model.Severity, kev bool) model.Finding {
		return model.Finding{CheckID: id, Title: id + " in glibc", Host: host, Severity: sev, KEV: kev, Remediation: "Upgrade the glibc package", Fix: fix}
	}
	rows := groupByFix([]model.Finding{
		f("CVE-1", "10.0.0.1", model.Low, false),
		f("CVE-2", "10.0.0.1", model.High, false),
		f("CVE-3", "10.0.0.1", model.Medium, true),
		f("CVE-2", "10.0.0.2", model.High, false),
	}, nil)
	if len(rows) != 1 {
		t.Fatalf("%d rows", len(rows))
	}
	r := rows[0]
	if len(r.Steps) != 1 || r.Steps[0].Text != fix || r.Steps[0].For != "" {
		t.Errorf("steps %+v", r.Steps)
	}
	var order []string
	for _, it := range r.Items {
		order = append(order, it.CheckID)
	}
	if !slices.Equal(order, []string{"CVE-3", "CVE-2", "CVE-1"}) { // known exploited, then severity
		t.Errorf("items in order %q", order)
	}
	if r.SameHosts || !slices.Equal(r.Items[1].Hosts, []string{"10.0.0.1", "10.0.0.2"}) || !slices.Equal(r.HostList, []string{"10.0.0.1", "10.0.0.2"}) {
		t.Errorf("hosts: same %v, items %+v", r.SameHosts, r.Items)
	}

	// Different texts under one fix each get a step, saying which findings they're for.
	rows = groupByFix([]model.Finding{
		{CheckID: "a", Title: "A", Host: "h", Remediation: "Fix it", Fix: "Do one thing."},
		{CheckID: "b", Title: "B", Host: "h", Remediation: "Fix it", Fix: "Do another."},
		{CheckID: "c", Title: "C", Host: "h", Remediation: "Fix it", Fix: "Do one thing."},
	}, nil)
	if s := rows[0].Steps; len(s) != 2 || s[0].For != "A, C" || s[1].For != "B" || !rows[0].SameHosts {
		t.Errorf("steps %+v", s)
	}
	if got := shortList([]string{"a", "b", "c", "d", "e"}, 3); !slices.Equal(got, []string{"a", "b", "c", "2 more"}) {
		t.Errorf("shortList %q", got)
	}
}

func TestFixCardsTargetsDifferingFixAndCollapse(t *testing.T) {
	// Shared remediation fix on top; only findings with a different fix keep item.Fix.
	sharedCheck := stubCheck{info: check.Info{
		ID:               "ssh-weak",
		Title:            "Weak SSH config",
		Severity:         model.High,
		RemediationID:    "ssh-harden",
		RemediationTitle: "Harden SSH",
		RemediationFix:   "Update /etc/ssh/sshd_config and reload sshd.",
	}}
	extraCheck := stubCheck{info: check.Info{
		ID:               "ssh-extra",
		Title:            "Legacy SSH key",
		Severity:         model.Medium,
		RemediationID:    "ssh-harden",
		RemediationTitle: "Harden SSH",
		RemediationFix:   "Update /etc/ssh/sshd_config and reload sshd.",
	}}
	rows := groupByFix([]model.Finding{
		{CheckID: "ssh-weak", Title: "Weak SSH config", Host: "10.0.0.1", Port: 22, Severity: model.High, Fix: "Update /etc/ssh/sshd_config and reload sshd."},
		{CheckID: "ssh-extra", Title: "Legacy SSH key", Host: "10.0.0.2", Port: 2222, Severity: model.Medium, Fix: "Regenerate host keys with ssh-keygen -A."},
	}, []check.Check{sharedCheck, extraCheck})
	if len(rows) != 1 {
		t.Fatalf("got %d rows, want 1", len(rows))
	}
	if rows[0].PrimaryFix != "Update /etc/ssh/sshd_config and reload sshd." {
		t.Fatalf("PrimaryFix = %q", rows[0].PrimaryFix)
	}
	if rows[0].Items[0].Fix != "" || !slices.Equal(rows[0].Items[0].Targets, []string{"10.0.0.1:22"}) {
		t.Errorf("shared fix item: Fix=%q Targets=%v", rows[0].Items[0].Fix, rows[0].Items[0].Targets)
	}
	if rows[0].Items[1].Fix != "Regenerate host keys with ssh-keygen -A." || !slices.Equal(rows[0].Items[1].Targets, []string{"10.0.0.2:2222"}) {
		t.Errorf("custom fix item: Fix=%q Targets=%v", rows[0].Items[1].Fix, rows[0].Items[1].Targets)
	}

	// CVE group with 14 CVEs picks the highest fixed version and collapses after 10.
	var findings []model.Finding
	for i := 1; i <= 14; i++ {
		fix := "Upgrade MySQL to 8.0.35 or later."
		if i == 7 {
			fix = "Upgrade MySQL to 8.0.39 or later."
		}
		findings = append(findings, model.Finding{
			CheckID:     fmt.Sprintf("CVE-2024-%04d", i),
			Title:       fmt.Sprintf("CVE-2024-%04d in MySQL", i),
			Host:        "10.0.0.5",
			Port:        3306,
			Severity:    model.High,
			KEV:         i == 3,
			Remediation: "Upgrade MySQL",
			Fix:         fix,
		})
	}
	cveRows := groupByFix(findings, nil)
	if len(cveRows) != 1 {
		t.Fatalf("got %d CVE rows, want 1", len(cveRows))
	}
	r := cveRows[0]
	if r.FixedVersion != "8.0.39 or later" {
		t.Errorf("FixedVersion = %q, want %q", r.FixedVersion, "8.0.39 or later")
	}
	if r.PrimaryFix != "Upgrade MySQL to 8.0.39 or later." {
		t.Errorf("PrimaryFix = %q", r.PrimaryFix)
	}
	if len(r.VisibleItems) != fixCollapseLimit || len(r.HiddenItems) != 4 {
		t.Errorf("visible=%d hidden=%d, want 10 and 4", len(r.VisibleItems), len(r.HiddenItems))
	}
	if !r.VisibleItems[0].KEV || !slices.Equal(r.VisibleItems[0].Targets, []string{"10.0.0.5:3306"}) {
		t.Errorf("first item should be KEV with host:port, got %+v", r.VisibleItems[0])
	}

	// extractFixedVersion handles "newer than" phrasing too.
	v, label := extractFixedVersion("Upgrade nginx to a version newer than 1.20.0.")
	if v != "1.20.0" || label != "newer than 1.20.0" {
		t.Errorf("extractFixedVersion = (%q, %q)", v, label)
	}

	// Rendered HTML includes fixBlock, fixVersion, host:port, and "Show all 14".
	h := newTestWeb(t, &fakeRunner{xml: scanXML})
	var buf strings.Builder
	data := scanData{Tab: "fixes", Fixes: cveRows}
	data.ID = "1"
	data.Report = &engine.Report{}
	if err := h.pages["scan.html"].ExecuteTemplate(&buf, "content", page{Data: data}); err != nil {
		t.Fatal(err)
	}
	html := buf.String()
	mustContain(t, "rendered By Fix", html,
		`class="fixBlock"`,
		`Fixes all · 8.0.39 or later`,
		`10.0.0.5:3306`,
		`known exploited`,
		`fixItemsMore`,
		`Show all 14`,
	)
}

type stubCheck struct{ info check.Info }

func (s stubCheck) Info() check.Info { return s.info }
func (s stubCheck) Run(_ context.Context, _ check.Target) (*check.Result, error) {
	return nil, nil
}

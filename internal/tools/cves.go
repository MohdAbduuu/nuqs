// Known CVEs: adding them to scans, looking one up, and retro-scan.

package tools

import (
	"cmp"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nuqs-org/nuqs/internal/advisory"
	"github.com/nuqs-org/nuqs/internal/check"
	"github.com/nuqs-org/nuqs/internal/engine"
	"github.com/nuqs-org/nuqs/internal/model"
	"github.com/nuqs-org/nuqs/internal/store"
	"github.com/nuqs-org/nuqs/internal/version"
)

// cveDataCheck is the check ID used when the CVE data can't be read.
const cveDataCheck = "cve-data"

// cveCache keeps the CVE data in memory and remembers which version of the
// file it came from.
type cveCache struct {
	mu   sync.Mutex
	db   *advisory.DB
	mod  time.Time
	size int64
}

// Advisories loads the CVE data from DataDir. It returns nil and no error
// when there's none yet. It's kept in memory and read again when the file
// changes, so a running server picks up "nuqs update" right away.
func (s *Service) Advisories() (*advisory.DB, error) {
	if s.DataDir == "" {
		return nil, nil
	}
	s.cves.mu.Lock()
	defer s.cves.mu.Unlock()
	fi, err := os.Stat(filepath.Join(s.DataDir, advisory.FileName))
	if err != nil {
		s.cves.db = nil
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read CVE data: %w", err)
	}
	if s.cves.db != nil && fi.ModTime().Equal(s.cves.mod) && fi.Size() == s.cves.size {
		return s.cves.db, nil
	}
	db, err := advisory.Load(s.DataDir)
	if err != nil {
		s.cves.db = nil
		return nil, err
	}
	s.cves.db, s.cves.mod, s.cves.size = db, fi.ModTime(), fi.Size()
	return db, nil
}

// CVEPageSize is how many CVEs one page of the CVE library shows.
var CVEPageSize = 60

// CVEQuery is a search in the CVE library. The zero value lists everything,
// most urgent first.
type CVEQuery struct {
	Text      string // matches the CVE ID, the description and product names
	Severity  string // "critical" to "info", empty for all
	Exploited bool   // only CVEs on CISA's known exploited list
	Sort      string // "risk" (default: known exploited, severity, EPSS), "newest" or "epss"
	Page      int    // 1 is the first page
}

// CVEItem is one CVE in the CVE library.
type CVEItem struct {
	ID        string
	Severity  string
	Score     float64
	Summary   string
	KEV       bool
	EPSS      float64
	Published time.Time
	Products  []string // like "openssh" or "http server"
}

// CVEPage is one page of CVE library results.
type CVEPage struct {
	Items    []CVEItem
	Total    int // CVEs matching the search
	All      int // CVEs in the data
	From, To int // which ones this page shows, counting from 1
	Page     int
	Pages    int
	Query    CVEQuery
}

// Link is the query string for another page of the same search.
func (p CVEPage) Link(page int) string {
	v := url.Values{}
	if p.Query.Text != "" {
		v.Set("q", p.Query.Text)
	}
	if p.Query.Severity != "" {
		v.Set("severity", p.Query.Severity)
	}
	if p.Query.Exploited {
		v.Set("exploited", "1")
	}
	if p.Query.Sort != "" && p.Query.Sort != "risk" {
		v.Set("sort", p.Query.Sort)
	}
	if page > 1 {
		v.Set("page", strconv.Itoa(page))
	}
	return v.Encode()
}

// SearchCVEs searches the downloaded CVE data, a page at a time.
func (s *Service) SearchCVEs(q CVEQuery) (CVEPage, error) {
	db, err := s.Advisories()
	if err != nil || db == nil {
		return CVEPage{Query: q}, err
	}
	text := strings.ToLower(strings.TrimSpace(q.Text))
	var hits []*advisory.Advisory
	for _, a := range db.Advisories {
		if q.Exploited && !a.KEV || q.Severity != "" && a.Severity.String() != q.Severity {
			continue
		}
		if text != "" && !strings.Contains(strings.ToLower(a.ID), text) && !strings.Contains(strings.ToLower(a.Summary), text) &&
			!slices.ContainsFunc(a.Affects, func(af advisory.Affected) bool {
				return strings.Contains(af.Product, strings.ReplaceAll(text, " ", "_"))
			}) {
			continue
		}
		hits = append(hits, a)
	}
	slices.SortFunc(hits, func(a, b *advisory.Advisory) int {
		switch q.Sort {
		case "newest":
			return cmp.Or(b.Published.Compare(a.Published), cmp.Compare(b.ID, a.ID))
		case "epss":
			return cmp.Or(cmp.Compare(b.EPSS, a.EPSS), cmp.Compare(b.ID, a.ID))
		default:
			return cmp.Or(compareBool(b.KEV, a.KEV), cmp.Compare(b.Severity, a.Severity), cmp.Compare(b.EPSS, a.EPSS), cmp.Compare(b.ID, a.ID))
		}
	})
	p := CVEPage{Total: len(hits), All: db.Len(), Query: q, Pages: max(1, (len(hits)+CVEPageSize-1)/CVEPageSize)}
	p.Page = min(max(q.Page, 1), p.Pages)
	start := (p.Page - 1) * CVEPageSize
	end := min(start+CVEPageSize, len(hits))
	if start < end {
		p.From, p.To = start+1, end
	}
	for _, a := range hits[start:end] {
		p.Items = append(p.Items, cveItem(a))
	}
	return p, nil
}

func cveItem(a *advisory.Advisory) CVEItem {
	it := CVEItem{ID: a.ID, Severity: a.Severity.String(), Score: a.Score, Summary: a.Summary, KEV: a.KEV, EPSS: a.EPSS, Published: a.Published}
	for _, af := range a.Affects {
		_, product, _ := strings.Cut(af.Product, ":")
		product = strings.ReplaceAll(product, "_", " ")
		if !slices.Contains(it.Products, product) {
			it.Products = append(it.Products, product)
		}
	}
	return it
}

func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case a:
		return 1
	default:
		return -1
	}
}

// addCVEs adds a finding for every known CVE that affects a service in the
// report, then sorts it again so known exploited ones come first.
func (s *Service) addCVEs(rep *engine.Report) {
	db, err := s.Advisories()
	if err != nil {
		rep.Errors = append(rep.Errors, engine.CheckError{CheckID: cveDataCheck, Error: err.Error() + ", run nuqs update to download it again"})
		return
	}
	if db == nil {
		db = advisory.New() // distro feeds can still match without NVD data
	}
	seenFinding := make(map[string]bool, len(rep.Findings))
	for _, f := range rep.Findings {
		seenFinding[f.ID] = true
	}
	appendFindings := func(items []model.Finding) {
		for _, f := range items {
			if !seenFinding[f.ID] {
				seenFinding[f.ID] = true
				rep.Findings = append(rep.Findings, f)
			}
		}
	}
	appendFindings(db.Findings(rep.Hosts))
	pkgs, errs := s.packageFindings(db, rep.Hosts)
	appendFindings(pkgs)
	for _, ce := range errs {
		if !slices.Contains(rep.Errors, ce) {
			rep.Errors = append(rep.Errors, ce)
		}
	}
	rep.Sort()
}

// cveInfo describes one CVE like a check, for the finding and check pages.
func (s *Service) cveInfo(id string) (CheckInfo, bool) {
	if !advisory.IsCVE(id) {
		return CheckInfo{}, false
	}
	db, err := s.Advisories()
	if err != nil || db == nil {
		return CheckInfo{}, false
	}
	a, ok := db.Get(id)
	if !ok {
		return CheckInfo{}, false
	}
	return CVEInfo(a), true
}

// CVEInfo describes one CVE the way a check is described.
func CVEInfo(a *advisory.Advisory) CheckInfo {
	info := CheckInfo{
		ID:          a.ID,
		Severity:    a.Severity.String(),
		Title:       a.ID,
		Description: a.Summary,
		Fix:         "Upgrade to a version the CVE lists as fixed, or apply your OS vendor's security update.",
		References:  []check.Reference{{Title: "NVD: " + a.ID, URL: "https://nvd.nist.gov/vuln/detail/" + a.ID}},
	}
	if a.Score > 0 {
		info.Description += fmt.Sprintf("\nCVSS score %.1f.", a.Score)
	}
	if a.KEV {
		info.Description += "\nCISA lists it as known exploited since " + a.KEVAdded + "."
		if a.Ransomware {
			info.Description += " Ransomware campaigns use it."
		}
		info.References = append(info.References, check.Reference{Title: "CISA known exploited vulnerabilities", URL: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=" + a.ID})
	}
	if a.EPSS > 0 {
		info.Description += fmt.Sprintf("\nEPSS gives it a %.1f%% chance of being exploited in the next 30 days.", a.EPSS*100)
	}
	for _, l := range a.Links {
		info.References = append(info.References, check.Reference{Title: l, URL: l})
	}
	for _, af := range a.Affects {
		info.Services = append(info.Services, af.Product)
	}
	return info
}

// RematchResult says what a retro-scan found.
type RematchResult struct {
	Scans     int // scans that were checked again
	New       int // CVE findings added to them
	Hosts     int // hosts those are on
	Exploited int // of the new findings and the old ones that just got on CISA's list, how many are known exploited
}

// Rematch is retro-scan: it matches the newest scan of every scope against
// the current CVE data again, with no network scan. Packages from logged in
// scans are matched again too. New CVEs are added to
// that scan, so they show in it and as new in "nuqs diff". CVEs it already
// had get their KEV and EPSS updated.
func (s *Service) Rematch(st *store.Store, db *advisory.DB, now time.Time) (RematchResult, error) {
	res, _, err := s.rematch(st, db, now)
	return res, err
}

// rematch is Rematch, and also says which scans changed.
func (s *Service) rematch(st *store.Store, db *advisory.DB, now time.Time) (RematchResult, []int64, error) {
	var res RematchResult
	var changed []int64
	if db == nil {
		return res, nil, nil
	}
	runs, err := st.Latest()
	if err != nil {
		return res, nil, err
	}
	hosts := map[string]bool{}
	for _, r := range runs {
		res.Scans++
		have := map[string]model.Finding{}
		for _, f := range r.Report.Findings {
			have[f.ID] = f
		}
		var add []model.Finding
		touched := false
		pkgs, _ := s.packageFindings(db, r.Report.Hosts)
		for _, f := range slices.Concat(db.Findings(r.Report.Hosts), pkgs) {
			old, had := have[f.ID]
			if !had {
				f.Evidence = "Found by retro-scan on " + now.Local().Format("2006-01-02") + ", the scan wasn't run again. " + f.Evidence
				add = append(add, f)
				hosts[f.Host] = true
				if f.KEV {
					res.Exploited++
				}
				continue
			}
			if old.KEV != f.KEV || old.EPSS != f.EPSS {
				if err := st.SetRisk(r.ID, f.ID, f.KEV, f.EPSS); err != nil {
					return res, nil, err
				}
				touched = true
				if f.KEV && !old.KEV {
					res.Exploited++
				}
			}
		}
		if len(add) > 0 {
			if err := st.AddFindings(r.ID, add); err != nil {
				return res, nil, err
			}
			res.New += len(add)
			touched = true
		}
		if touched {
			changed = append(changed, r.ID)
		}
	}
	res.Hosts = len(hosts)
	return res, changed, nil
}

// Rematch runs retro-scan for the web server: it matches the newest saved
// scans against the CVE data again, then reloads the scans that changed, so
// the pages show the new CVEs right away.
func (m *Scans) Rematch(now time.Time) (RematchResult, error) {
	if m.Store == nil {
		return RematchResult{}, errors.New("retro-scan needs saved scans")
	}
	db, err := m.Service.Advisories()
	if err != nil {
		return RematchResult{}, err
	}
	if db == nil {
		return RematchResult{}, errors.New("there's no CVE data yet, run nuqs update")
	}
	res, changed, err := m.Service.rematch(m.Store, db, now)
	if err != nil {
		return res, err
	}
	for _, id := range changed {
		r, err := m.Store.Run(id)
		if err != nil {
			return res, err
		}
		key := strconv.FormatInt(id, 10)
		m.mu.Lock()
		for _, e := range m.list {
			if e.scan.ID == key && e.scan.Status != ScanRunning {
				e.scan = fromRun(r)
			}
		}
		m.mu.Unlock()
	}
	return res, nil
}

// distroCache keeps one distro feed in memory, like cveCache.
type distroCache struct {
	d    *advisory.Distro
	mod  time.Time
	size int64
}

// Distro loads one distro feed from DataDir, nil and no error when it
// hasn't been downloaded. It's read again only when the file changes.
func (s *Service) Distro(feed string) (*advisory.Distro, error) {
	if s.DataDir == "" {
		return nil, nil
	}
	s.cves.mu.Lock()
	defer s.cves.mu.Unlock()
	fi, err := os.Stat(filepath.Join(s.DataDir, advisory.DistroFile(feed)))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if c := s.distros[feed]; c != nil && fi.ModTime().Equal(c.mod) && fi.Size() == c.size {
		return c.d, nil
	}
	d, err := advisory.LoadDistro(s.DataDir, feed)
	if err != nil {
		return nil, err
	}
	if s.distros == nil {
		s.distros = map[string]*distroCache{}
	}
	s.distros[feed] = &distroCache{d: d, mod: fi.ModTime(), size: fi.Size()}
	return d, nil
}

// packageFindings matches the packages a logged in scan found against the
// distro feeds. It also says which hosts had no data to match against.
func (s *Service) packageFindings(db *advisory.DB, hosts []model.Host) ([]model.Finding, []engine.CheckError) {
	var out []model.Finding
	var errs []engine.CheckError
	for _, h := range hosts {
		if h.OS == nil || len(h.Packages) == 0 {
			continue
		}
		feed, ok := advisory.FeedForOS(h.OS.ID)
		if !ok {
			continue
		}
		d, err := s.Distro(feed.ID)
		if err != nil || d == nil {
			msg := fmt.Sprintf("no %s data yet, so its packages weren't checked. Pick %q and run nuqs update, or use Vulnerability data in the web UI", feed.Name, feed.ID)
			if err != nil {
				msg = err.Error() + ", run nuqs update to download it again"
			}
			errs = append(errs, engine.CheckError{CheckID: cveDataCheck, Host: h.Address, Error: msg})
			continue
		}
		hits := d.MatchPackages(h.OS, h.Packages)
		// One upgrade to the newest fixed version fixes every CVE in a
		// package, so each of its findings says that same version. Then the
		// fix reads the same everywhere and By fix shows it once.
		newest := map[string]string{}
		scheme := advisory.DistroScheme(h.OS.ID)
		for _, hit := range hits {
			if v, ok := newest[hit.Package]; !ok || newer(scheme, hit.Fixed, v) {
				newest[hit.Package] = hit.Fixed
			}
		}
		for _, hit := range hits {
			out = append(out, packageFinding(db, h, feed, hit, newest[hit.Package]))
		}
	}
	return out, errs
}

// packageFinding turns one distro advisory match into a finding.
// upgradeTo is the version that fixes every CVE found in the package.
func packageFinding(db *advisory.DB, h model.Host, feed advisory.Feed, hit advisory.PackageHit, upgradeTo string) model.Finding {
	id, n := hit.Advisory, hit.Note
	if len(n.CVEs) == 1 {
		id = n.CVEs[0]
	}
	f := model.Finding{
		ID:          model.FindingID(h.Address, id+"/"+hit.Package, 0, ""),
		CheckID:     id,
		Title:       id + " in " + hit.Package,
		Severity:    n.Severity,
		Confidence:  model.Confirmed,
		Host:        h.Address,
		Remediation: "Upgrade the " + hit.Package + " package",
	}
	// NVD's rating is the one people know, use it when the distro gave none.
	for _, cve := range n.CVEs {
		a, ok := db.Get(cve)
		if !ok {
			continue
		}
		if !n.Rated && !a.Distro {
			f.Severity = a.Severity
		}
		f.KEV = f.KEV || a.KEV
		f.EPSS = max(f.EPSS, a.EPSS)
	}
	var names []string
	for _, p := range h.Packages {
		if p.Name == hit.Package || p.Source == hit.Package {
			names = append(names, p.Name)
		}
	}
	installed := hit.Package + " " + hit.Version
	if len(names) > 0 && !slices.Equal(names, []string{hit.Package}) {
		installed += " (installed as " + strings.Join(shortList(names, 6), ", ") + ")"
	}
	f.Evidence = fmt.Sprintf("Logged in and found %s on %s. %s says %s is fixed in %s.", installed, h.OS.Name, feed.OSV, hit.Advisory, hit.Fixed)
	if n.Summary != "" {
		f.Evidence += " " + n.Summary
	}
	f.Fix = fmt.Sprintf("Upgrade %s to %s or later.", hit.Package, upgradeTo)
	return f
}

// newer reports whether version a is newer than b. Versions that can't be
// compared count as not newer, so the first one found stays.
func newer(s version.Scheme, a, b string) bool {
	c, err := s.Compare(a, b)
	return err == nil && c > 0
}

// shortList keeps the first n names and says how many more there are.
func shortList(names []string, n int) []string {
	if len(names) <= n {
		return names
	}
	return append(slices.Clone(names[:n]), fmt.Sprintf("and %d more", len(names)-n))
}

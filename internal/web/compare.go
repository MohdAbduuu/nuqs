// The Compare scans page and "since last scan" summary, showing new, fixed,
// still open and not checked findings with links to each finding's timeline.

package web

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/nuqs-org/nuqs/internal/diff"
	"github.com/nuqs-org/nuqs/internal/tools"
)

type compareOption struct {
	ID      string
	Name    string
	Targets string
	Started time.Time
	Status  string
}

type diffRow struct {
	CheckID   string
	Title     string
	Severity  string
	KEV       bool
	Host      string
	Port      int
	Protocol  string
	Reason    string
	FirstSeen time.Time
	LastSeen  time.Time
	Href      string
}

type compareData struct {
	Scans      []compareOption
	NewID      string // selected newer scan ID
	OldID      string // selected older scan ID, empty for "last scan of same targets"
	OldScan    *compareOption
	NewScan    *compareOption
	HasDiff    bool
	Notes      []string
	Added      []diffRow
	Fixed      []diffRow
	Open       []diffRow
	NotChecked []diffRow
	Summary    string
	Notice     string // friendly explanation when no comparison can be shown
	NoStore    bool
}

// sinceLastSummary is the compact "since last scan" bar shown on a scan page.
type sinceLastSummary struct {
	OldID      string
	OldName    string
	Added      int
	Fixed      int
	Open       int
	NotChecked int
	Summary    string
	CompareURL string
}

func (h *Handler) comparePage(w http.ResponseWriter, r *http.Request) {
	data := compareData{}
	if h.Scans.Store == nil {
		data.NoStore = true
		h.render(w, r, "compare.html", page{
			Title:  "Compare scans",
			Nav:    "scans",
			Crumbs: []crumb{{Label: "Scans", Href: "/scans"}, {Label: "Compare"}},
			Data:   data,
		})
		return
	}

	byID := map[string]compareOption{}
	for _, entry := range h.Scans.History() {
		if entry.Status == tools.ScanRunning {
			continue
		}
		opt := compareOption{
			ID:      entry.ID,
			Name:    entry.Name,
			Targets: strings.Join(entry.Targets, ", "),
			Started: entry.Started,
			Status:  string(entry.Status),
		}
		data.Scans = append(data.Scans, opt)
		byID[opt.ID] = opt
	}

	if len(data.Scans) < 2 {
		data.Notice = "Run at least two finished scans to compare them."
		h.render(w, r, "compare.html", page{
			Title:  "Compare scans",
			Nav:    "scans",
			Crumbs: []crumb{{Label: "Scans", Href: "/scans"}, {Label: "Compare"}},
			Data:   data,
		})
		return
	}

	q := r.URL.Query()
	curStr := strings.TrimSpace(q.Get("scan"))
	oldStr := strings.TrimSpace(q.Get("with"))
	explicit := curStr != "" || oldStr != ""
	if curStr == "" {
		curStr = data.Scans[0].ID
	}

	curID, curErr := strconv.ParseInt(curStr, 10, 64)
	var oldID int64
	var oldErr error
	if oldStr != "" {
		oldID, oldErr = strconv.ParseInt(oldStr, 10, 64)
	}

	switch {
	case curErr != nil || curID < 1:
		data.Notice = "Pick a valid scan to compare."
	case oldStr != "" && (oldErr != nil || oldID < 1):
		data.NewID = curStr
		data.Notice = "Pick a valid older scan to compare with."
	case oldStr != "" && oldID == curID:
		data.NewID, data.OldID = curStr, oldStr
		data.Notice = "Pick two different scans to compare."
	default:
		// If the user picked two scans in reverse order, compare older -> newer automatically.
		if oldID > curID {
			oldID, curID = curID, oldID
			oldStr, curStr = strconv.FormatInt(oldID, 10), strconv.FormatInt(curID, 10)
		}
		data.NewID = curStr
		data.OldID = oldStr
		res, err := tools.Compare(h.Scans.Store, oldID, curID)
		// On a bare /scans/compare with no params, if the newest scan has no
		// earlier scan of the same targets, fall back to the two newest scans.
		if !explicit && errors.Is(err, tools.ErrNoEarlierScan) && len(data.Scans) >= 2 {
			if fallbackOld, parseErr := strconv.ParseInt(data.Scans[1].ID, 10, 64); parseErr == nil && fallbackOld < curID {
				data.OldID = data.Scans[1].ID
				res, err = tools.Compare(h.Scans.Store, fallbackOld, curID)
			}
		}
		switch {
		case errors.Is(err, tools.ErrNoEarlierScan):
			data.Notice = "There's no earlier finished scan of the same targets and ports to compare with. Pick a scan under \"Compare with\" to compare anyway."
		case errors.Is(err, tools.ErrNoReport):
			data.Notice = "One of those scans has no report to compare."
		case errors.Is(err, tools.ErrNotFound):
			data.Notice = "No scan with that ID."
		case errors.Is(err, tools.ErrNotOlder):
			data.Notice = "The scan to compare with has to be older."
		case err != nil:
			data.Notice = "Could not compare these scans."
		default:
			populateCompareResult(&data, res, byID)
		}
	}

	h.render(w, r, "compare.html", page{
		Title:  "Compare scans",
		Nav:    "scans",
		Crumbs: []crumb{{Label: "Scans", Href: "/scans"}, {Label: "Compare"}},
		Data:   data,
	})
}

func populateCompareResult(data *compareData, res diff.Result, byID map[string]compareOption) {
	newID := strconv.FormatInt(res.New.ID, 10)
	oldID := strconv.FormatInt(res.Old.ID, 10)
	data.HasDiff = true
	data.Notes = res.Notes
	data.Summary = res.Summary()

	if opt, ok := byID[newID]; ok {
		copyOpt := opt
		data.NewScan = &copyOpt
	} else {
		data.NewScan = &compareOption{ID: newID, Name: "Scan #" + newID, Targets: strings.Join(res.New.Targets, ", "), Started: res.New.Started}
	}
	if opt, ok := byID[oldID]; ok {
		copyOpt := opt
		data.OldScan = &copyOpt
	} else {
		data.OldScan = &compareOption{ID: oldID, Name: "Scan #" + oldID, Targets: strings.Join(res.Old.Targets, ", "), Started: res.Old.Started}
	}

	// New and still-open findings exist in the newer scan; fixed and not-checked
	// findings existed in the older scan. Linking to the scan that holds the
	// finding guarantees the detail page opens with its full #55 timeline.
	qSuffix := fmt.Sprintf("?from=compare&scan=%s&with=%s", newID, oldID)
	toRows := func(items []diff.Item, scanID string) []diffRow {
		rows := make([]diffRow, len(items))
		for i, it := range items {
			rows[i] = diffRow{
				CheckID:   it.CheckID,
				Title:     it.Title,
				Severity:  it.Severity.String(),
				KEV:       it.KEV,
				Host:      it.Host,
				Port:      it.Port,
				Protocol:  it.Protocol,
				Reason:    it.Reason,
				FirstSeen: it.FirstSeen,
				LastSeen:  it.LastSeen,
				Href:      "/scans/" + scanID + "/vulns/" + it.CheckID + qSuffix,
			}
		}
		return rows
	}

	data.Added = toRows(res.Added, newID)
	data.Fixed = toRows(res.Fixed, oldID)
	data.Open = toRows(res.Open, newID)
	data.NotChecked = toRows(res.NotChecked, oldID)
}

func (h *Handler) sinceLast(s tools.Scan) *sinceLastSummary {
	if h.Scans.Store == nil || s.Status == tools.ScanRunning || s.Report == nil {
		return nil
	}
	curID, err := strconv.ParseInt(s.ID, 10, 64)
	if err != nil || curID < 1 {
		return nil
	}
	res, err := tools.Compare(h.Scans.Store, 0, curID)
	if err != nil {
		return nil
	}
	oldID := strconv.FormatInt(res.Old.ID, 10)
	oldName := "Scan #" + oldID
	if oldScan, ok := h.Scans.Get(oldID); ok && oldScan.Name != "" {
		oldName = oldScan.Name
	}
	return &sinceLastSummary{
		OldID:      oldID,
		OldName:    oldName,
		Added:      len(res.Added),
		Fixed:      len(res.Fixed),
		Open:       len(res.Open),
		NotChecked: len(res.NotChecked),
		Summary:    res.Summary(),
		CompareURL: "/scans/compare?scan=" + s.ID,
	}
}

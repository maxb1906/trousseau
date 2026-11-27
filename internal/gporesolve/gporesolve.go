// Package gporesolve computes the GPOs that apply to a computer, the way the
// Group Policy engine does for the computer side: gPLink of the domain and
// of each parent OU, link order, inheritance blocking, enforced links,
// disabled links and GPOs, and security filtering (Apply Group Policy).
// Site links are not read and WMI filters are reported but not evaluated.
package gporesolve

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/maxb1906/trousseau/internal/dirindex"
	"github.com/maxb1906/trousseau/internal/model"
	"github.com/maxb1906/trousseau/internal/secdesc"
)

// Link is one entry of a gPLink attribute.
type Link struct {
	GUID      string `json:"guid"`
	GPODN     string `json:"gpo_dn"`
	Container string `json:"container"`
	Disabled  bool   `json:"disabled,omitempty"`
	Enforced  bool   `json:"enforced,omitempty"`
	// Order is the link order shown by GPMC (1 = highest precedence in the container).
	Order int `json:"order"`
}

var reLink = regexp.MustCompile(`(?i)\[LDAP://([^;\]]+);(\d+)\]`)
var reGUID = regexp.MustCompile(`\{[0-9A-Fa-f-]{36}\}`)

// ParseGPLink parses "[LDAP://cn={GUID},cn=policies,…;0][…;2]". The last
// entry of the attribute has the highest precedence (link order 1).
// Options: 1 = link disabled, 2 = enforced.
func ParseGPLink(gplink, container string) []Link {
	m := reLink.FindAllStringSubmatch(gplink, -1)
	out := make([]Link, 0, len(m))
	for i, x := range m {
		opt, _ := strconv.Atoi(x[2])
		l := Link{GPODN: x[1], Container: container, Disabled: opt&1 != 0, Enforced: opt&2 != 0, Order: len(m) - i}
		l.GUID = strings.ToUpper(reGUID.FindString(x[1]))
		out = append(out, l)
	}
	return out
}

// Status of a GPO for a computer.
const (
	StatusApplied      = "applied"
	StatusLinkDisabled = "link_disabled"
	StatusGPODisabled  = "computer_settings_disabled"
	StatusDenied       = "security_filtering"
	StatusBlocked      = "inheritance_blocked"
	StatusUnknownGPO   = "gpo_not_found"
	StatusDuplicate    = "duplicate_link"
)

// Entry is a GPO link evaluated for a computer.
type Entry struct {
	GPO         *model.GPO `json:"-"`
	GUID        string     `json:"guid"`
	Name        string     `json:"name"`
	Link        Link       `json:"link"`
	Status      string     `json:"status"`
	WMIFilter   string     `json:"wmi_filter,omitempty"`
	FilterKnown bool       `json:"filter_known"` // false when the GPO SD could not be read
	// Precedence among applied GPOs (1 wins).
	Precedence int `json:"precedence,omitempty"`
}

// Result of a resolution.
type Result struct {
	Target     string   `json:"target"`
	TargetDN   string   `json:"target_dn"`
	Containers []string `json:"containers"` // domain → parent OU
	// Applied are in precedence order (index 0 = precedence 1, wins conflicts).
	Applied    []Entry  `json:"applied"`
	NotApplied []Entry  `json:"not_applied"`
	Notes      []string `json:"notes"`
}

// Notes keys (translated by the report).
const (
	NoteSitesIgnored = "sites_ignored"
	NoteWMI          = "wmi_not_evaluated"
	NoteNoSD         = "filtering_unknown"
)

// ApplicationOrder returns the applied entries in the order the engine
// processes them (the last one wins).
func (r *Result) ApplicationOrder() []Entry {
	out := make([]Entry, len(r.Applied))
	for i, e := range r.Applied {
		out[len(r.Applied)-1-i] = e
	}
	return out
}

// Chain returns the containers from the domain root down to the parent of dn.
func Chain(ix *dirindex.Index, dn string) []string {
	root := ix.Snap.Domain.DN
	var up []string
	for p := model.Parent(dn); p != "" && model.IsUnder(p, root); p = model.Parent(p) {
		up = append(up, p)
		if model.SameDN(p, root) {
			break
		}
	}
	out := make([]string, len(up))
	for i, p := range up {
		out[len(up)-1-i] = p
	}
	return out
}

func containerLinks(ix *dirindex.Index, dn string) (gplink string, block bool) {
	if model.SameDN(dn, ix.Snap.Domain.DN) {
		return ix.Snap.Domain.GPLink, ix.Snap.Domain.GPOptions&1 != 0
	}
	if ou := ix.OU(dn); ou != nil {
		return ou.GPLink, ou.GPOptions&1 != 0
	}
	return "", false
}

// ForDN resolves the GPOs applying to the object dn (a computer).
func ForDN(ix *dirindex.Index, dn string) *Result {
	res := &Result{TargetDN: dn, Target: model.CN(dn), Notes: []string{NoteSitesIgnored}}
	chain := Chain(ix, dn)
	res.Containers = chain
	// Index of the deepest container blocking inheritance.
	blockAt := -1
	for i, c := range chain {
		if _, b := containerLinks(ix, c); b {
			blockAt = i
		}
	}
	token := ix.SIDsOf(dn)
	var normal, enforced []Entry
	for i, c := range chain {
		gl, _ := containerLinks(ix, c)
		for _, l := range ParseGPLink(gl, c) {
			e := Entry{GUID: l.GUID, Link: l, Name: l.GUID}
			if g := ix.GPO(l.GUID); g != nil {
				e.GPO, e.Name, e.WMIFilter = g, g.DisplayName, g.WMIFilter
			}
			switch {
			case l.Disabled:
				e.Status = StatusLinkDisabled
			case !l.Enforced && i < blockAt:
				e.Status = StatusBlocked
			case e.GPO == nil:
				e.Status = StatusUnknownGPO
			case e.GPO.Flags&2 != 0:
				e.Status = StatusGPODisabled
			default:
				ok, known := SecurityFilter(e.GPO, token)
				e.FilterKnown = known
				if !ok {
					e.Status = StatusDenied
				} else {
					e.Status = StatusApplied
				}
			}
			if e.Status != StatusApplied {
				res.NotApplied = append(res.NotApplied, e)
				continue
			}
			if l.Enforced {
				enforced = append(enforced, e)
			} else {
				normal = append(normal, e)
			}
		}
	}
	// Processing order: non-enforced from the top down, then enforced from
	// the bottom up (the enforced link closest to the domain wins).
	order := append(append([]Entry(nil), normal...), reverseByContainer(enforced)...)
	// A GPO linked several times is applied once, at its highest precedence.
	seen := map[string]bool{}
	for i := len(order) - 1; i >= 0; i-- {
		e := order[i]
		if seen[e.GUID] {
			e.Status = StatusDuplicate
			res.NotApplied = append(res.NotApplied, e)
			continue
		}
		seen[e.GUID] = true
		e.Precedence = len(res.Applied) + 1
		res.Applied = append(res.Applied, e)
		if e.WMIFilter != "" && !hasNote(res.Notes, NoteWMI) {
			res.Notes = append(res.Notes, NoteWMI)
		}
		if !e.FilterKnown && !hasNote(res.Notes, NoteNoSD) {
			res.Notes = append(res.Notes, NoteNoSD)
		}
	}
	return res
}

// reverseByContainer orders enforced links bottom-up by container while
// keeping the gPLink order inside each container.
func reverseByContainer(es []Entry) []Entry {
	var groups [][]Entry
	for _, e := range es {
		if n := len(groups); n > 0 && model.SameDN(groups[n-1][0].Link.Container, e.Link.Container) {
			groups[n-1] = append(groups[n-1], e)
		} else {
			groups = append(groups, []Entry{e})
		}
	}
	var out []Entry
	for i := len(groups) - 1; i >= 0; i-- {
		out = append(out, groups[i]...)
	}
	return out
}

func hasNote(ns []string, n string) bool {
	for _, x := range ns {
		if x == n {
			return true
		}
	}
	return false
}

// SecurityFilter evaluates whether a principal with the token SIDs gets the
// GPO: Read and Apply Group Policy allowed, not denied. known is false when
// the GPO descriptor is missing (the GPO is then assumed to apply).
func SecurityFilter(g *model.GPO, token map[string]bool) (applies, known bool) {
	if len(g.SD) == 0 {
		return true, false
	}
	sd, err := secdesc.Parse(g.SD)
	if err != nil {
		return true, false
	}
	if sd.NoDACL {
		return true, true
	}
	var read, apply bool
	for _, a := range sd.DACL {
		if !a.Effective() || !token[string(a.SID)] {
			continue
		}
		full := a.Mask&secdesc.RightGenericAll != 0 || a.Mask&secdesc.FullControl == secdesc.FullControl
		isApply := full || (a.Mask&secdesc.RightControlAccess != 0 &&
			(a.ObjectType == "" || strings.EqualFold(a.ObjectType, secdesc.GUIDApplyGroupPolicy)))
		isRead := full || a.Mask&(secdesc.RightReadProp|secdesc.RightGenericRead) != 0
		if a.Deny() {
			if isApply {
				return false, true
			}
			if a.Mask&(secdesc.RightReadProp|secdesc.RightGenericRead) != 0 && a.ObjectType == "" {
				return false, true
			}
			continue
		}
		if isApply {
			apply = true
		}
		if isRead && a.ObjectType == "" {
			read = true
		}
	}
	return read && apply, true
}

// Find resolves a computer by sAMAccountName, name, DNS name or DN.
func Find(ix *dirindex.Index, name string) *model.Computer {
	n := strings.TrimSpace(name)
	ln := strings.ToLower(strings.TrimSuffix(n, "$"))
	for _, c := range ix.Snap.Computers {
		switch {
		case model.SameDN(c.DN, n),
			strings.EqualFold(strings.TrimSuffix(c.SAM, "$"), ln),
			strings.EqualFold(c.DNSHostName, n),
			strings.EqualFold(model.CN(c.DN), n):
			return c
		}
		if i := strings.IndexByte(ln, '.'); i > 0 && strings.EqualFold(strings.TrimSuffix(c.SAM, "$"), ln[:i]) {
			return c
		}
	}
	return nil
}

// LinkedTo returns, for each GPO GUID, the containers it is linked to.
func LinkedTo(ix *dirindex.Index) map[string][]Link {
	out := map[string][]Link{}
	add := func(gl, dn string) {
		for _, l := range ParseGPLink(gl, dn) {
			out[l.GUID] = append(out[l.GUID], l)
		}
	}
	add(ix.Snap.Domain.GPLink, ix.Snap.Domain.DN)
	for _, o := range ix.Snap.OUs {
		add(o.GPLink, o.DN)
	}
	return out
}

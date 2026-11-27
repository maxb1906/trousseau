// Package report builds the audit report from a snapshot (checks, score,
// paths, inventory, Aplomb bridge) and renders it as self-contained HTML (no
// CDN, no external resource), versioned JSON and Markdown, in French or English.
package report

import (
	"sort"
	"strings"
	"time"

	"github.com/maxb1906/trousseau/internal/aplomb"
	"github.com/maxb1906/trousseau/internal/checks"
	"github.com/maxb1906/trousseau/internal/gporesolve"
	"github.com/maxb1906/trousseau/internal/i18n"
	"github.com/maxb1906/trousseau/internal/model"
	"github.com/maxb1906/trousseau/internal/paths"
	"github.com/maxb1906/trousseau/internal/score"
)

// Schema is the version of the report JSON format.
const Schema = "trousseau.report/1"

// Report is the rendered audit, in one language.
type Report struct {
	Schema      string         `json:"schema"`
	Tool        string         `json:"tool"`
	Version     string         `json:"version"`
	Lang        string         `json:"lang"`
	GeneratedAt time.Time      `json:"generated_at"`
	CollectedAt time.Time      `json:"collected_at"`
	DurationMS  int64          `json:"duration_ms"`
	Source      model.Source   `json:"source"`
	Options     checks.Options `json:"options"`
	Score       score.Score    `json:"score"`
	Top         []Action       `json:"top_actions"`
	Results     []Result       `json:"results"`
	Paths       []Path         `json:"paths"`
	Inventory   Inventory      `json:"inventory"`
	Aplomb      *Aplomb        `json:"aplomb,omitempty"`
	Gaps        []Gap          `json:"gaps,omitempty"`
}

// Action is a top action.
type Action struct {
	Rank        int     `json:"rank"`
	ID          string  `json:"id"`
	Title       string  `json:"title"`
	Severity    string  `json:"severity"`
	Count       int     `json:"count"`
	Effort      int     `json:"effort"`
	Impact      float64 `json:"impact"`
	Remediation string  `json:"remediation,omitempty"`
}

// Finding is a finding in the report language.
type Finding struct {
	Object      string            `json:"object"`
	DN          string            `json:"dn,omitempty"`
	Severity    string            `json:"severity"`
	Message     string            `json:"message"`
	Evidence    []checks.Evidence `json:"evidence,omitempty"`
	Remediation string            `json:"remediation,omitempty"`
}

// Result is a control in the report language.
type Result struct {
	ID          string    `json:"id"`
	Family      string    `json:"family"`
	Severity    string    `json:"severity"`
	Status      string    `json:"status"`
	Effort      int       `json:"effort"`
	Title       string    `json:"title"`
	Summary     string    `json:"summary"`
	Remediation string    `json:"remediation"`
	Note        string    `json:"note,omitempty"`
	Refs        []string  `json:"refs,omitempty"`
	Findings    []Finding `json:"findings,omitempty"`
}

// Path is an escalation chain.
type Path struct {
	Severity string `json:"severity"`
	Check    string `json:"check"`
	Steps    []Step `json:"steps"`
}

// Step of a path.
type Step struct {
	Kind string `json:"kind"`
	Text string `json:"text"`
}

// Inventory is the annex of the report.
type Inventory struct {
	Domain          string  `json:"domain"`
	NetBIOS         string  `json:"netbios,omitempty"`
	SID             string  `json:"sid"`
	DomainLevel     string  `json:"domain_level"`
	ForestLevel     string  `json:"forest_level"`
	RecycleBin      string  `json:"recycle_bin"`
	DCs             []DC    `json:"dcs"`
	Counts          Counts  `json:"counts"`
	OUs             []OU    `json:"ous"`
	GPOs            []GPO   `json:"gpos"`
	Trusts          []Trust `json:"trusts"`
	PrivilegedCount int     `json:"privileged_accounts"`
}

// Counts of objects.
type Counts struct {
	Users            int `json:"users"`
	EnabledUsers     int `json:"enabled_users"`
	Computers        int `json:"computers"`
	EnabledComputers int `json:"enabled_computers"`
	Groups           int `json:"groups"`
	OUs              int `json:"ous"`
	GPOs             int `json:"gpos"`
}

// DC is a domain controller.
type DC struct {
	Name     string `json:"name"`
	DNS      string `json:"dns"`
	OS       string `json:"os"`
	ReadOnly bool   `json:"read_only,omitempty"`
}

// OU of the inventory.
type OU struct {
	DN      string   `json:"dn"`
	Name    string   `json:"name"`
	Blocked bool     `json:"blocked,omitempty"`
	Links   []string `json:"links,omitempty"`
	Objects int      `json:"objects"`
}

// GPO of the inventory.
type GPO struct {
	Name     string   `json:"name"`
	GUID     string   `json:"guid"`
	Status   string   `json:"status"`
	Version  int      `json:"version"`
	Linked   []string `json:"linked_to,omitempty"`
	WMI      bool     `json:"wmi_filter,omitempty"`
	Readable bool     `json:"sysvol_readable"`
}

// Trust of the inventory.
type Trust struct {
	Partner    string `json:"partner"`
	Direction  string `json:"direction"`
	Attributes string `json:"attributes"`
}

// Gap is something not readable with the account.
type Gap struct {
	Item   string `json:"item"`
	Text   string `json:"text"`
	Reason string `json:"reason"`
}

// Aplomb is the bridge section.
type Aplomb struct {
	Catalog  string             `json:"catalog"`
	Coverage []aplomb.Coverage  `json:"coverage"`
	Host     *aplomb.HostBridge `json:"host,omitempty"`
	Counts   map[string]int     `json:"counts"`
}

// Options of a report build.
type Options struct {
	Lang    string
	Version string
	Checks  checks.Options
	// AplombReport is an imported Aplomb JSON report (optional).
	AplombReport *aplomb.Report
	Now          time.Time
}

// Build evaluates the snapshot and assembles the report.
func Build(s *model.Snapshot, o Options) *Report {
	lang := i18n.Normalize(o.Lang)
	ctx := checks.NewCtx(s, o.Checks)
	results := checks.Evaluate(ctx)
	now := o.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	r := &Report{Schema: Schema, Tool: "trousseau", Version: o.Version, Lang: lang, GeneratedAt: now,
		CollectedAt: s.CollectedAt, DurationMS: s.DurationMS, Source: s.Source, Options: ctx.Opt,
		Score: score.Compute(results)}
	byID := map[string]checks.Result{}
	for _, x := range results {
		byID[x.ID] = x
		r.Results = append(r.Results, localize(x, lang))
	}
	for i, a := range score.TopActions(results, 10) {
		x := byID[a.ID]
		act := Action{Rank: i + 1, ID: a.ID, Title: x.Title.Get(lang), Severity: string(a.Severity), Count: a.Count, Effort: a.Effort, Impact: a.Impact}
		for _, f := range x.Findings {
			if f.Remediation != "" {
				act.Remediation = f.Remediation
				break
			}
		}
		r.Top = append(r.Top, act)
	}
	for _, p := range paths.Build(ctx) {
		pv := Path{Severity: string(p.Severity), Check: p.Check}
		for _, st := range p.Steps {
			pv.Steps = append(pv.Steps, Step{Kind: st.Kind, Text: st.Text.Get(lang)})
		}
		r.Paths = append(r.Paths, pv)
	}
	r.Inventory = inventory(ctx, lang)
	if tb, err := aplomb.Load(); err == nil {
		a := &Aplomb{Catalog: tb.AplombCatalog, Coverage: aplomb.DomainCoverage(tb, ctx.Ix), Counts: map[string]int{}}
		for _, c := range a.Coverage {
			a.Counts[c.Status]++
		}
		if o.AplombReport != nil {
			a.Host = aplomb.ForHost(tb, ctx.Ix, o.AplombReport)
		}
		r.Aplomb = a
	}
	for _, g := range s.Gaps {
		r.Gaps = append(r.Gaps, Gap{Item: g.Item, Reason: g.Reason, Text: i18n.S(lang, "gap."+g.Item)})
	}
	return r
}

func localize(x checks.Result, lang string) Result {
	r := Result{ID: x.ID, Family: x.Family, Severity: string(x.Severity), Status: string(x.Status), Effort: x.Effort,
		Title: x.Title.Get(lang), Summary: x.Summary.Get(lang), Remediation: x.Remediation.Get(lang), Note: x.Note.Get(lang), Refs: x.Refs}
	for _, f := range x.Findings {
		r.Findings = append(r.Findings, Finding{Object: f.Object, DN: f.DN, Severity: string(f.Severity),
			Message: f.Message.Get(lang), Evidence: f.Evidence, Remediation: f.Remediation})
	}
	return r
}

func inventory(c *checks.Ctx, lang string) Inventory {
	s := c.Snap
	inv := Inventory{Domain: s.Domain.DNSName, NetBIOS: s.Domain.NetBIOS, SID: s.Domain.SID,
		DomainLevel: levelName(s.RootDSE.DomainFunctionality), ForestLevel: levelName(s.RootDSE.ForestFunctionality)}
	switch {
	case s.RecycleBin == nil:
		inv.RecycleBin = i18n.S(lang, "report.unknown")
	case *s.RecycleBin:
		inv.RecycleBin = i18n.S(lang, "report.enabled")
	default:
		inv.RecycleBin = i18n.S(lang, "report.disabled")
	}
	for _, u := range s.Users {
		inv.Counts.Users++
		if u.Enabled() {
			inv.Counts.EnabledUsers++
		}
		if u.Enabled() && c.Ix.IsPrivileged(u.DN) {
			inv.PrivilegedCount++
		}
	}
	for _, pc := range s.Computers {
		inv.Counts.Computers++
		if pc.Enabled() {
			inv.Counts.EnabledComputers++
		}
		if pc.IsDC() {
			inv.DCs = append(inv.DCs, DC{Name: strings.TrimSuffix(pc.SAM, "$"), DNS: pc.DNSHostName, OS: pc.OS, ReadOnly: pc.UAC&model.UACPartialSecretsAcct != 0})
		}
	}
	inv.Counts.Groups, inv.Counts.OUs, inv.Counts.GPOs = len(s.Groups), len(s.OUs), len(s.GPOs)
	names := map[string]string{}
	for _, g := range s.GPOs {
		names[strings.ToUpper(g.GUID)] = g.DisplayName
	}
	linkNames := func(gl, dn string) []string {
		var out []string
		for _, l := range gporesolve.ParseGPLink(gl, dn) {
			n := names[l.GUID]
			if n == "" {
				n = l.GUID
			}
			if l.Enforced {
				n += " [" + i18n.S(lang, "report.enforced") + "]"
			}
			if l.Disabled {
				n += " [" + i18n.S(lang, "report.link_disabled") + "]"
			}
			out = append(out, n)
		}
		// Display in link order (1 first).
		for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
			out[i], out[j] = out[j], out[i]
		}
		return out
	}
	count := func(dn string) int {
		n := 0
		for _, u := range s.Users {
			if model.Parent(u.DN) != "" && model.SameDN(model.Parent(u.DN), dn) {
				n++
			}
		}
		for _, pc := range s.Computers {
			if model.SameDN(model.Parent(pc.DN), dn) {
				n++
			}
		}
		return n
	}
	inv.OUs = append(inv.OUs, OU{DN: s.Domain.DN, Name: s.Domain.DNSName, Blocked: s.Domain.GPOptions&1 != 0, Links: linkNames(s.Domain.GPLink, s.Domain.DN), Objects: count(s.Domain.DN)})
	ous := append([]*model.OU(nil), s.OUs...)
	sort.Slice(ous, func(i, j int) bool { return reverseDN(ous[i].DN) < reverseDN(ous[j].DN) })
	for _, o := range ous {
		inv.OUs = append(inv.OUs, OU{DN: o.DN, Name: o.Name, Blocked: o.GPOptions&1 != 0, Links: linkNames(o.GPLink, o.DN), Objects: count(o.DN)})
	}
	links := gporesolve.LinkedTo(c.Ix)
	for _, g := range s.GPOs {
		gv := GPO{Name: g.DisplayName, GUID: g.GUID, Version: g.VersionNumber, WMI: g.WMIFilter != "", Readable: g.GPT != nil && g.GPT.Readable}
		switch g.Flags {
		case 1:
			gv.Status = i18n.S(lang, "report.gpo.user_disabled")
		case 2:
			gv.Status = i18n.S(lang, "report.gpo.computer_disabled")
		case 3:
			gv.Status = i18n.S(lang, "report.gpo.disabled")
		default:
			gv.Status = i18n.S(lang, "report.enabled")
		}
		for _, l := range links[strings.ToUpper(g.GUID)] {
			n := model.CN(l.Container)
			if model.SameDN(l.Container, s.Domain.DN) {
				n = s.Domain.DNSName
			}
			gv.Linked = append(gv.Linked, n)
		}
		inv.GPOs = append(inv.GPOs, gv)
	}
	sort.Slice(inv.GPOs, func(i, j int) bool { return strings.ToLower(inv.GPOs[i].Name) < strings.ToLower(inv.GPOs[j].Name) })
	for _, t := range s.Trusts {
		inv.Trusts = append(inv.Trusts, Trust{Partner: t.Partner, Direction: checks.TrustDirection(t.Direction).Get(lang), Attributes: hex(t.Attributes)})
	}
	return inv
}

func reverseDN(dn string) string {
	p := strings.Split(model.NormDN(dn), ",")
	for i, j := 0, len(p)-1; i < j; i, j = i+1, j-1 {
		p[i], p[j] = p[j], p[i]
	}
	return strings.Join(p, ",")
}

func hex(n int) string {
	const digits = "0123456789ABCDEF"
	if n == 0 {
		return "0x0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{digits[n%16]}, b...)
		n /= 16
	}
	return "0x" + string(b)
}

var levels = map[int]string{0: "2000", 2: "2003", 3: "2008", 4: "2008 R2", 5: "2012", 6: "2012 R2", 7: "2016", 10: "2025"}

func levelName(n int) string {
	if s, ok := levels[n]; ok {
		return "Windows Server " + s
	}
	if n < 0 {
		return "?"
	}
	return "level " + itoa(n)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for n > 0 {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	return s
}

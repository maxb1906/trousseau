// Package aplomb is the bridge between Trousseau and Aplomb (cadrage § 7):
// the versioned table mapping/aplomb.yaml, the import of an Aplomb JSON
// report, and the diagnosis "which GPO sets — or should set — this control".
package aplomb

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/maxb1906/trousseau/internal/dirindex"
	"github.com/maxb1906/trousseau/internal/gporesolve"
	"github.com/maxb1906/trousseau/internal/i18n"
	"github.com/maxb1906/trousseau/internal/model"
	"github.com/maxb1906/trousseau/mapping"
)

// Expect is the expected value of a setting.
type Expect struct {
	Equals  *string  `yaml:"equals" json:"equals,omitempty"`
	In      []string `yaml:"in" json:"in,omitempty"`
	Min     *int     `yaml:"min" json:"min,omitempty"`
	Max     *int     `yaml:"max" json:"max,omitempty"`
	Mask    *int     `yaml:"mask" json:"mask,omitempty"`
	Present bool     `yaml:"present" json:"present,omitempty"`
}

// Spec is a policy setting of the table.
type Spec struct {
	Kind   string `yaml:"kind" json:"kind"`
	Key    string `yaml:"key" json:"key,omitempty"`
	Name   string `yaml:"name" json:"name"`
	Expect Expect `yaml:"expect" json:"expect"`
}

// String renders the setting path.
func (s Spec) String() string {
	switch s.Kind {
	case "registry":
		return `HKLM\` + s.Key + `\` + s.Name
	case "system_access":
		return "[System Access] " + s.Name
	case "service":
		return "[Service General Setting] " + s.Name
	case "group":
		return "[Group Membership] " + s.Name
	}
	return s.Name
}

// ExpectString renders the expected value.
func (s Spec) ExpectString() string {
	e := s.Expect
	switch {
	case e.Equals != nil:
		return "= " + *e.Equals
	case len(e.In) > 0:
		return "∈ {" + strings.Join(e.In, ", ") + "}"
	case e.Min != nil && e.Max != nil:
		return fmt.Sprintf("%d–%d", *e.Min, *e.Max)
	case e.Min != nil:
		return fmt.Sprintf("≥ %d", *e.Min)
	case e.Max != nil:
		return fmt.Sprintf("≤ %d", *e.Max)
	case e.Mask != nil:
		return fmt.Sprintf("& 0x%X", *e.Mask)
	case e.Present:
		return "défini / set"
	}
	return "?"
}

// Rule is an entry of the table.
type Rule struct {
	Aplomb   string `yaml:"aplomb" json:"aplomb"`
	Fixable  string `yaml:"fixable" json:"fixable"`
	Match    string `yaml:"match" json:"match,omitempty"`
	Settings []Spec `yaml:"settings" json:"settings,omitempty"`
	Note     i18n.T `yaml:"note" json:"note,omitempty"`
}

// Table is the parsed mapping.
type Table struct {
	Version       int     `yaml:"version"`
	AplombCatalog string  `yaml:"aplomb_catalog"`
	Rules         []*Rule `yaml:"rules"`
	byID          map[string]*Rule
}

// Get returns the rule for an Aplomb ID.
func (t *Table) Get(id string) *Rule { return t.byID[strings.ToUpper(id)] }

// Load parses the embedded table.
func Load() (*Table, error) { return Parse(mapping.AplombYAML) }

// Parse parses and validates a table.
func Parse(b []byte) (*Table, error) {
	var t Table
	// fixable accepts true/false/partial: decode as string.
	if err := yaml.Unmarshal(b, &t); err != nil {
		return nil, fmt.Errorf("mapping/aplomb.yaml: %w", err)
	}
	if t.Version != 1 {
		return nil, fmt.Errorf("mapping/aplomb.yaml: unsupported version %d", t.Version)
	}
	t.byID = map[string]*Rule{}
	for _, r := range t.Rules {
		id := strings.ToUpper(r.Aplomb)
		if id == "" || t.byID[id] != nil {
			return nil, fmt.Errorf("mapping/aplomb.yaml: missing or duplicate rule %q", r.Aplomb)
		}
		switch r.Fixable {
		case "true", "false", "partial":
		default:
			return nil, fmt.Errorf("mapping/aplomb.yaml: %s: fixable must be true, false or partial", r.Aplomb)
		}
		if r.Fixable != "false" && len(r.Settings) == 0 {
			return nil, fmt.Errorf("mapping/aplomb.yaml: %s: fixable without settings", r.Aplomb)
		}
		if r.Match == "" {
			r.Match = "any"
		}
		for _, s := range r.Settings {
			switch s.Kind {
			case "registry", "system_access", "service", "group":
			default:
				return nil, fmt.Errorf("mapping/aplomb.yaml: %s: unknown kind %q", r.Aplomb, s.Kind)
			}
		}
		t.byID[id] = r
	}
	return &t, nil
}

// Compliant reports whether v satisfies the expectation.
func (e Expect) Compliant(v string) bool {
	v = strings.TrimSpace(v)
	n, nerr := strconv.Atoi(v)
	switch {
	case e.Equals != nil:
		return strings.EqualFold(v, *e.Equals)
	case len(e.In) > 0:
		for _, x := range e.In {
			if strings.EqualFold(v, x) {
				return true
			}
		}
		return false
	case e.Min != nil || e.Max != nil:
		if nerr != nil {
			return false
		}
		return (e.Min == nil || n >= *e.Min) && (e.Max == nil || n <= *e.Max)
	case e.Mask != nil:
		return nerr == nil && n&*e.Mask == *e.Mask
	case e.Present:
		return true
	}
	return false
}

// valueIn returns the value a GPO gives to the setting.
func valueIn(g *model.GPO, s Spec) (string, bool) {
	if g == nil || g.GPT == nil {
		return "", false
	}
	if s.Kind == "group" {
		for _, gm := range g.GPT.GroupMembership {
			if strings.EqualFold(gm.Group, s.Name) {
				return strings.Join(gm.Members, ", "), true
			}
		}
		return "", false
	}
	found, val := false, ""
	for _, st := range g.GPT.Settings {
		if st.Kind != s.Kind || st.Scope == "user" {
			continue
		}
		if s.Kind == "registry" && !strings.EqualFold(strings.Trim(st.Key, `\`), strings.Trim(s.Key, `\`)) {
			continue
		}
		if !strings.EqualFold(st.Name, s.Name) {
			continue
		}
		if st.Delete {
			found, val = false, ""
			continue
		}
		found, val = true, st.Value
	}
	return val, found
}

// GPOValue is the value a GPO gives to a setting.
type GPOValue struct {
	GPO       string   `json:"gpo"`
	GUID      string   `json:"guid"`
	Value     string   `json:"value"`
	Compliant bool     `json:"compliant"`
	LinkedTo  []string `json:"linked_to,omitempty"`
}

// SettingCoverage lists the GPOs that set one setting.
type SettingCoverage struct {
	Setting string     `json:"setting"`
	Expect  string     `json:"expect"`
	GPOs    []GPOValue `json:"gpos,omitempty"`
}

// Coverage is the domain-wide view of one Aplomb rule (usage without report).
type Coverage struct {
	Aplomb   string            `json:"aplomb"`
	Fixable  string            `json:"fixable"`
	Status   string            `json:"status"` // covered, conflict, uncovered, not_fixable
	Settings []SettingCoverage `json:"settings,omitempty"`
	Note     i18n.T            `json:"note,omitempty"`
}

// Coverage statuses.
const (
	Covered    = "covered"
	Conflict   = "conflict"
	Uncovered  = "uncovered"
	NotFixable = "not_fixable"
)

// DomainCoverage tells, for every Aplomb rule, which GPOs already set it.
func DomainCoverage(t *Table, ix *dirindex.Index) []Coverage {
	links := gporesolve.LinkedTo(ix)
	var out []Coverage
	for _, r := range t.Rules {
		c := Coverage{Aplomb: r.Aplomb, Fixable: r.Fixable, Note: r.Note}
		if r.Fixable == "false" {
			c.Status = NotFixable
			out = append(out, c)
			continue
		}
		good, bad := false, false
		for _, s := range r.Settings {
			sc := SettingCoverage{Setting: s.String(), Expect: s.ExpectString()}
			for _, g := range ix.Snap.GPOs {
				v, ok := valueIn(g, s)
				if !ok {
					continue
				}
				gv := GPOValue{GPO: g.DisplayName, GUID: g.GUID, Value: v, Compliant: s.Expect.Compliant(v)}
				for _, l := range links[strings.ToUpper(g.GUID)] {
					if !l.Disabled {
						gv.LinkedTo = append(gv.LinkedTo, linkName(ix, l.Container))
					}
				}
				if len(gv.LinkedTo) > 0 {
					if gv.Compliant {
						good = true
					} else {
						bad = true
					}
				}
				sc.GPOs = append(sc.GPOs, gv)
			}
			c.Settings = append(c.Settings, sc)
		}
		switch {
		case bad:
			c.Status = Conflict
		case good:
			c.Status = Covered
		default:
			c.Status = Uncovered
		}
		out = append(out, c)
	}
	return out
}

func linkName(ix *dirindex.Index, dn string) string {
	if model.SameDN(dn, ix.Snap.Domain.DN) {
		return ix.Snap.Domain.DNSName
	}
	return model.CN(dn)
}

// Report is the subset of an Aplomb JSON report read by Trousseau.
type Report struct {
	Tool string `json:"tool"`
	Meta struct {
		Tool        string `json:"tool"`
		Version     string `json:"version"`
		GeneratedAt string `json:"generated_at"`
	} `json:"meta"`
	Host struct {
		Name       string `json:"name"`
		Domain     string `json:"domain"`
		ComputerDN string `json:"computer_dn"`
		Role       string `json:"role"`
	} `json:"host"`
	Checks []struct {
		Rule   string `json:"rule"`
		Status string `json:"status"`
		Level  string `json:"level"`
		GPO    bool   `json:"gpo"`
	} `json:"checks"`
}

// LoadReport reads an Aplomb JSON report.
func LoadReport(path string) (*Report, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r Report
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("rapport Aplomb : %w", err)
	}
	if !strings.EqualFold(r.Meta.Tool, "aplomb") && !strings.EqualFold(r.Tool, "aplomb") {
		return nil, fmt.Errorf("%s n'est pas un rapport JSON d'Aplomb", path)
	}
	if r.Host.Name == "" && r.Host.ComputerDN == "" {
		return nil, fmt.Errorf("rapport Aplomb sans nom de machine")
	}
	return &r, nil
}

// Diagnosis statuses for a failed Aplomb control on a host.
const (
	DiagAppliedCompliant = "applied_compliant" // a compliant GPO applies, yet the host fails
	DiagConflict         = "conflict"          // the winning GPO sets a non-compliant value
	DiagNotApplied       = "not_applied"       // a compliant GPO exists but does not reach the host
	DiagMissing          = "missing"           // no GPO sets it: create one
	DiagNotFixable       = "not_fixable"
	DiagUnmapped         = "unmapped"
)

// Candidate is a compliant GPO that does not apply, and why.
type Candidate struct {
	GPO    string `json:"gpo"`
	GUID   string `json:"guid"`
	Reason string `json:"reason"` // gporesolve status, or "not_linked_above"
}

// Diagnosis explains, for one failed Aplomb control, the GPO side.
type Diagnosis struct {
	Aplomb     string      `json:"aplomb"`
	Level      string      `json:"level"`
	Status     string      `json:"status"`
	Fixable    string      `json:"fixable"`
	Setting    string      `json:"setting,omitempty"`
	Expect     string      `json:"expect,omitempty"`
	Winning    *GPOValue   `json:"winning,omitempty"`
	Candidates []Candidate `json:"candidates,omitempty"`
	// TargetOU is where a new GPO should be linked (parent OU of the host).
	TargetOU string `json:"target_ou,omitempty"`
	Note     i18n.T `json:"note,omitempty"`
}

// HostBridge is the result of crossing an Aplomb report with the domain.
type HostBridge struct {
	Host       string             `json:"host"`
	ComputerDN string             `json:"computer_dn,omitempty"`
	Found      bool               `json:"found"`
	Failed     int                `json:"failed"`
	Diagnoses  []Diagnosis        `json:"diagnoses"`
	Effective  *gporesolve.Result `json:"effective,omitempty"`
}

// ForHost diagnoses every failed Aplomb control of the report.
func ForHost(t *Table, ix *dirindex.Index, rep *Report) *HostBridge {
	hb := &HostBridge{Host: rep.Host.Name, ComputerDN: rep.Host.ComputerDN}
	var pc *model.Computer
	if rep.Host.ComputerDN != "" {
		pc = gporesolve.Find(ix, rep.Host.ComputerDN)
	}
	if pc == nil && rep.Host.Name != "" {
		pc = gporesolve.Find(ix, rep.Host.Name)
	}
	var res *gporesolve.Result
	if pc != nil {
		hb.Found, hb.ComputerDN = true, pc.DN
		res = gporesolve.ForDN(ix, pc.DN)
		hb.Effective = res
	}
	links := gporesolve.LinkedTo(ix)
	for _, c := range rep.Checks {
		if c.Status != "fail" {
			continue
		}
		hb.Failed++
		r := t.Get(c.Rule)
		d := Diagnosis{Aplomb: c.Rule, Level: c.Level}
		switch {
		case r == nil:
			d.Status = DiagUnmapped
		case r.Fixable == "false":
			d.Status, d.Fixable, d.Note = DiagNotFixable, r.Fixable, r.Note
		case res == nil:
			d.Status, d.Fixable = DiagMissing, r.Fixable
			d.Note = i18n.T{FR: "Machine absente de l'annuaire collecté : GPO effectives inconnues.", NL: "Host niet gevonden in de verzamelde directory: effectieve GPO's onbekend.", EN: "Host not found in the collected directory: effective GPOs unknown."}
		default:
			d = diagnose(r, ix, res, links)
			d.Level = c.Level
		}
		hb.Diagnoses = append(hb.Diagnoses, d)
	}
	sort.SliceStable(hb.Diagnoses, func(i, j int) bool { return rankDiag(hb.Diagnoses[i].Status) < rankDiag(hb.Diagnoses[j].Status) })
	return hb
}

func rankDiag(s string) int {
	switch s {
	case DiagConflict:
		return 0
	case DiagNotApplied:
		return 1
	case DiagMissing:
		return 2
	case DiagAppliedCompliant:
		return 3
	case DiagNotFixable:
		return 4
	}
	return 5
}

func diagnose(r *Rule, ix *dirindex.Index, res *gporesolve.Result, links map[string][]gporesolve.Link) Diagnosis {
	best := Diagnosis{Aplomb: r.Aplomb, Fixable: r.Fixable, Note: r.Note, Status: DiagMissing}
	if n := len(res.Containers); n > 0 {
		best.TargetOU = res.Containers[n-1]
	}
	applied := map[string]bool{}
	for _, e := range res.Applied {
		applied[e.GUID] = true
	}
	notApplied := map[string]string{}
	for _, e := range res.NotApplied {
		if _, ok := notApplied[e.GUID]; !ok {
			notApplied[e.GUID] = e.Status
		}
	}
	var ds []Diagnosis
	for _, s := range r.Settings {
		d := Diagnosis{Aplomb: r.Aplomb, Fixable: r.Fixable, Note: r.Note, Setting: s.String(), Expect: s.ExpectString(), TargetOU: best.TargetOU}
		// Winning value: last applied GPO that sets it.
		var win *GPOValue
		for _, e := range res.ApplicationOrder() {
			if v, ok := valueIn(e.GPO, s); ok {
				win = &GPOValue{GPO: e.Name, GUID: e.GUID, Value: v, Compliant: s.Expect.Compliant(v)}
			}
		}
		d.Winning = win
		switch {
		case win != nil && win.Compliant:
			d.Status = DiagAppliedCompliant
		case win != nil:
			d.Status = DiagConflict
		default:
			d.Status = DiagMissing
		}
		if d.Status != DiagAppliedCompliant {
			for _, g := range ix.Snap.GPOs {
				v, ok := valueIn(g, s)
				if !ok || !s.Expect.Compliant(v) || applied[g.GUID] {
					continue
				}
				reason, ok := notApplied[g.GUID]
				if !ok {
					reason = "not_linked_above"
					if len(links[strings.ToUpper(g.GUID)]) == 0 {
						reason = "not_linked"
					}
				}
				d.Candidates = append(d.Candidates, Candidate{GPO: g.DisplayName, GUID: g.GUID, Reason: reason})
			}
			if d.Status == DiagMissing && len(d.Candidates) > 0 {
				d.Status = DiagNotApplied
			}
		}
		ds = append(ds, d)
	}
	// any: one compliant setting is enough; otherwise (and for all) the most
	// actionable diagnosis is shown (conflict, then not applied, then missing).
	if r.Match != "all" {
		for _, d := range ds {
			if d.Status == DiagAppliedCompliant {
				return d
			}
		}
	}
	for i, d := range ds {
		if i == 0 || rankDiag(d.Status) < rankDiag(best.Status) {
			best = d
		}
	}
	return best
}

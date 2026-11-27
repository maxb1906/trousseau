// Package score computes the family and global scores (same scale and
// grades as Aplomb) and the top actions ranked by impact / effort.
package score

import (
	"math"
	"sort"

	"github.com/maxb1906/trousseau/internal/checks"
)

// CapScore caps the score when a critical control fails (grade C at best),
// as in Aplomb.
const CapScore = 74

// Counts of controls by status.
type Counts struct {
	Pass         int `json:"pass"`
	Fail         int `json:"fail"`
	NotEvaluable int `json:"not_evaluable"`
	Info         int `json:"info"`
	Critical     int `json:"critical"`
	High         int `json:"high"`
	Medium       int `json:"medium"`
	Low          int `json:"low"`
}

// Family score (-1 when nothing could be evaluated).
type Family struct {
	Family string `json:"family"`
	Score  int    `json:"score"`
	Grade  string `json:"grade"`
	Counts Counts `json:"counts"`
}

// Score is the overall result.
type Score struct {
	Score    int      `json:"score"`
	RawScore int      `json:"raw_score"`
	Grade    string   `json:"grade"`
	Capped   bool     `json:"capped"`
	Coverage int      `json:"coverage"`
	Counts   Counts   `json:"counts"`
	Families []Family `json:"families"`
}

// Grade converts a score to A–E ("-" when not computable).
func Grade(s int) string {
	switch {
	case s < 0:
		return "-"
	case s >= 90:
		return "A"
	case s >= 75:
		return "B"
	case s >= 60:
		return "C"
	case s >= 40:
		return "D"
	}
	return "E"
}

type acc struct {
	ok, total int
	c         Counts
}

func (a *acc) add(r checks.Result) {
	switch r.Status {
	case checks.Pass:
		a.c.Pass++
		w := checks.Weight(baseSeverity(r))
		a.ok += w
		a.total += w
	case checks.Fail:
		a.c.Fail++
		a.total += checks.Weight(r.Severity)
		switch r.Severity {
		case checks.Critical:
			a.c.Critical++
		case checks.High:
			a.c.High++
		case checks.Medium:
			a.c.Medium++
		default:
			a.c.Low++
		}
	case checks.NotEvaluable:
		a.c.NotEvaluable++
	case checks.InfoStatus:
		a.c.Info++
	}
}

func baseSeverity(r checks.Result) checks.Severity {
	if c := checks.Get(r.ID); c != nil {
		return c.Severity
	}
	return r.Severity
}

func (a *acc) score() int {
	if a.total == 0 {
		return -1
	}
	return int(math.Round(100 * float64(a.ok) / float64(a.total)))
}

// Compute scores the results.
func Compute(results []checks.Result) Score {
	g := &acc{}
	per := map[string]*acc{}
	for _, r := range results {
		g.add(r)
		if per[r.Family] == nil {
			per[r.Family] = &acc{}
		}
		per[r.Family].add(r)
	}
	s := Score{RawScore: g.score(), Counts: g.c}
	s.Score = s.RawScore
	if g.c.Critical > 0 && s.Score > CapScore {
		s.Score, s.Capped = CapScore, true
	}
	s.Grade = Grade(s.Score)
	evaluated := g.c.Pass + g.c.Fail
	if all := evaluated + g.c.NotEvaluable; all > 0 {
		s.Coverage = int(math.Floor(100 * float64(evaluated) / float64(all)))
	}
	for _, f := range checks.Families {
		a := per[f]
		if a == nil {
			continue
		}
		sc := a.score()
		if a.c.Critical > 0 && sc > CapScore {
			sc = CapScore
		}
		s.Families = append(s.Families, Family{Family: f, Score: sc, Grade: Grade(sc), Counts: a.c})
	}
	return s
}

// Action is an entry of the top actions.
type Action struct {
	ID       string          `json:"id"`
	Severity checks.Severity `json:"severity"`
	Count    int             `json:"count"`
	Effort   int             `json:"effort"`
	Impact   float64         `json:"impact"`
}

// TopActions ranks failed controls by impact / effort and keeps n.
func TopActions(results []checks.Result, n int) []Action {
	var out []Action
	for _, r := range results {
		if r.Status != checks.Fail {
			continue
		}
		count := 0
		for _, f := range r.Findings {
			if f.Severity != checks.Info {
				count++
			}
		}
		if count == 0 {
			count = 1
		}
		effort := r.Effort
		if effort < 1 {
			effort = 2
		}
		impact := float64(checks.Weight(r.Severity)) * (1 + math.Log2(float64(count))*0.25)
		out = append(out, Action{ID: r.ID, Severity: r.Severity, Count: count, Effort: effort, Impact: math.Round(impact/float64(effort)*100) / 100})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Impact != out[j].Impact {
			return out[i].Impact > out[j].Impact
		}
		return out[i].ID < out[j].ID
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

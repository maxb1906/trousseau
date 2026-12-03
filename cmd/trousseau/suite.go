package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/maxb1906/socle/v2/suite"

	"github.com/maxb1906/trousseau/internal/checks"
	"github.com/maxb1906/trousseau/internal/engine"
	"github.com/maxb1906/trousseau/internal/i18n"
	"github.com/maxb1906/trousseau/internal/model"
	"github.com/maxb1906/trousseau/internal/report"
	"github.com/maxb1906/trousseau/internal/score"
)

// suiteTool implémente « trousseau suite » : le contrat v2 des consoles
// (github.com/maxb1906/socle/v2/suite). Aucune interface, aucune question ;
// l'autorisation d'audit est l'écran de confirmation de la console.
type suiteTool struct{}

func (suiteTool) Manifest() suite.Manifest {
	d := checks.DefaultOptions()
	return suite.Manifest{
		Tool: "trousseau", Version: version, Domain: "active-directory", Scope: suite.ScopeDomain,
		Profiles: []suite.Profile{{
			ID: "rapide",
			Label: suite.T3("Audit Active Directory et lien hybride Entra ID",
				"Audit van Active Directory en de hybride koppeling met Entra ID",
				"Active Directory and Entra ID hybrid link audit"),
			Admin: suite.AdminNo,
			// Une fois par domaine, depuis la console (poste joint au domaine).
			Remote:    false,
			DurationS: 300,
			// inventaire : analyse hors ligne d'un export (« trousseau export ») ;
			// aplomb : rapport JSON d'Aplomb d'un poste à croiser avec les GPO.
			Params: map[string]any{
				"dc": "", "domaine": "", "lent": false, "sysvol": true, "inventaire": "", "aplomb": "",
				"dormance": d.DormantDays, "krbtgt": d.KrbtgtDays, "mdp_ancien": d.PwdOldDays, "sso": d.SSOKeyDays,
			},
			Footprint: suite.T3(
				"Recherches LDAP et lecture de SYSVOL/NETLOGON avec le compte de la session, sans aucune écriture ni demande de ticket ; Defender for Identity ou un EDR peut signaler l'énumération. Rapports et inventaire brut dans le dossier de sortie.",
				"LDAP-zoekopdrachten en lezen van SYSVOL/NETLOGON met het account van de sessie, zonder enige schrijfactie of ticketaanvraag; Defender for Identity of een EDR kan de opsomming signaleren. Rapporten en ruwe inventaris in de uitvoermap.",
				"LDAP searches and SYSVOL/NETLOGON reads with the session account, with no write and no ticket request; Defender for Identity or an EDR may flag the enumeration. Reports and raw inventory in the output folder."),
		}},
		Outputs: []string{"html", "json", "md"},
	}
}

func suiteSev(s checks.Severity) suite.Severity {
	switch s {
	case checks.Critical:
		return suite.SevCritical
	case checks.High:
		return suite.SevHigh
	case checks.Medium:
		return suite.SevMedium
	}
	return suite.SevInfo
}

func text(t i18n.T) suite.Text { return suite.T3(t.Get("fr"), t.Get("nl"), t.Get("en")) }

func intParam(req *suite.Request, name string, def int) int {
	var n int
	if _, err := fmt.Sscan(req.Param(name, fmt.Sprint(def)), &n); err != nil || n <= 0 {
		return def
	}
	return n
}

func (suiteTool) Run(ctx context.Context, req *suite.Request, em *suite.Emitter) (*suite.Result, error) {
	opts := checks.Options{
		DormantDays: intParam(req, "dormance", checks.DefaultOptions().DormantDays),
		KrbtgtDays:  intParam(req, "krbtgt", checks.DefaultOptions().KrbtgtDays),
		PwdOldDays:  intParam(req, "mdp_ancien", checks.DefaultOptions().PwdOldDays),
		SSOKeyDays:  intParam(req, "sso", checks.DefaultOptions().SSOKeyDays),
	}
	var snap *model.Snapshot
	var err error
	offline := req.Param("inventaire", "")
	if offline != "" {
		em.Phase("load", suite.T3("Lecture de l'inventaire", "Inventaris lezen", "Loading the inventory"))
		snap, err = model.Load(offline)
	} else {
		em.Phase("collect", suite.T3("Collecte en lecture seule", "Verzameling in alleen-lezen", "Read-only collection"))
		snap, err = engine.Collect(ctx, engine.CollectOptions{
			DC: req.Param("dc", ""), Domain: req.Param("domaine", ""),
			Slow: req.ParamBool("lent", false), NoSysvol: !req.ParamBool("sysvol", true),
			Progress: func(step string, i, n int) {
				em.Phase(step, suite.T3(i18n.S("fr", "step."+step), i18n.S("nl", "step."+step), i18n.S("en", "step."+step)))
				if n > 0 {
					em.Progress(80 * i / n)
				}
			},
		})
	}
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	em.Phase("analyze", suite.T3("Contrôles et rapports", "Controles en rapporten", "Controls and reports"))
	r, err := engine.Analyze(snap, engine.AnalyzeOptions{Lang: req.ReportLang, Checks: opts, AplombPath: req.Param("aplomb", "")})
	if err != nil {
		return nil, err
	}
	saveSnap := snap
	if offline != "" {
		saveSnap = nil // déjà sur disque, hors --out
	}
	files, err := engine.Save(r, saveSnap, req.Out)
	if err != nil {
		return nil, err
	}
	em.Progress(95)
	return suiteResult(snap, r, checks.Evaluate(checks.NewCtx(snap, opts)), filepath.Base(files.HTML), em), nil
}

// suiteResult construit l'enveloppe commune : un point d'attention par
// contrôle en défaut, une lacune par contrôle non évaluable.
func suiteResult(snap *model.Snapshot, r *report.Report, results []checks.Result, ref string, em *suite.Emitter) *suite.Result {
	res := &suite.Result{Host: suite.Host{Name: snap.Source.Machine, OS: "windows", Domain: snap.Domain.DNSName}}
	if r.Score.Score >= 0 {
		s := r.Score.Score
		res.Score = &s
	}
	failed, critical, ne := 0, 0, 0
	worst := suite.StatusOK
	for _, x := range results {
		switch x.Status {
		case checks.Fail:
			failed++
			sev := suiteSev(x.Severity)
			if sev == suite.SevCritical {
				critical++
			}
			n := fmt.Sprint(len(x.Findings))
			title := text(x.Title)
			title.FR += " (" + n + " objet(s))"
			title.NL += " (" + n + " object(en))"
			title.EN += " (" + n + " object(s))"
			f := suite.Finding{ID: x.ID, Severity: sev, Title: title, Hint: text(x.Remediation),
				Params: map[string]string{"count": n, "family": x.Family}, Ref: ref}
			res.Counts.Add(sev)
			res.Findings = append(res.Findings, f)
			em.Finding(f)
			switch {
			case sev == suite.SevCritical || sev == suite.SevHigh:
				worst = suite.StatusFail
			case worst == suite.StatusOK:
				worst = suite.StatusWarn
			}
		case checks.NotEvaluable:
			ne++
			impact := text(x.Title)
			if !x.Note.Empty() {
				note := text(x.Note)
				impact.FR += " — " + note.FR
				impact.NL += " — " + note.NL
				impact.EN += " — " + note.EN
			}
			res.Gaps = append(res.Gaps, suite.Gap{Reason: suite.GapUnavailable, Impact: impact})
		}
	}
	sort.SliceStable(res.Findings, func(i, j int) bool {
		return res.Findings[i].Severity.Rank() < res.Findings[j].Severity.Rank()
	})
	res.Status = worst
	grade := r.Score.Grade
	sc := "—"
	if r.Score.Score >= 0 {
		sc = fmt.Sprint(r.Score.Score)
	}
	d := snap.Domain.DNSName
	res.Summary = suite.T3(
		fmt.Sprintf("Domaine %s : score %s/100 (%s) ; %d contrôle(s) en défaut sur %d, dont %d critique(s) ; %d non évaluable(s) avec ce compte.", d, sc, grade, failed, len(results), critical, ne),
		fmt.Sprintf("Domein %s: score %s/100 (%s); %d van de %d controle(s) mislukt, waarvan %d kritiek; %d niet te evalueren met dit account.", d, sc, grade, failed, len(results), critical, ne),
		fmt.Sprintf("Domain %s: score %s/100 (%s); %d of %d control(s) failed, %d critical; %d not evaluable with this account.", d, sc, grade, failed, len(results), critical, ne))
	if top := score.TopActions(results, 3); len(top) > 0 {
		var fr, nl, en []string
		for _, a := range top {
			for _, x := range results {
				if x.ID == a.ID {
					fr, nl, en = append(fr, x.Title.Get("fr")), append(nl, x.Title.Get("nl")), append(en, x.Title.Get("en"))
				}
			}
		}
		res.Summary.FR += "\nPriorités : " + strings.Join(fr, " ; ") + "."
		res.Summary.NL += "\nPrioriteiten: " + strings.Join(nl, "; ") + "."
		res.Summary.EN += "\nPriorities: " + strings.Join(en, "; ") + "."
	}
	return res
}

// runSuite aiguille « trousseau suite … » avant toute interface ou pause.
func runSuite(args []string) int {
	engine.Version = version
	return suite.Main(args, suiteTool{}, os.Stdout, os.Stderr)
}

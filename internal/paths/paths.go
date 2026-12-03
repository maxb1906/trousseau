// Package paths builds the readable escalation chains of the report (one or
// two hops), e.g. Domain Users → GenericWrite → OU Serveurs → GPO → SRV-ERP.
// Trousseau is not BloodHound: only short, evident chains are shown.
package paths

import (
	"fmt"
	"sort"
	"strings"

	"github.com/maxb1906/trousseau/internal/checks"
	"github.com/maxb1906/trousseau/internal/gporesolve"
	"github.com/maxb1906/trousseau/internal/i18n"
	"github.com/maxb1906/trousseau/internal/model"
	"github.com/maxb1906/trousseau/internal/secdesc"
)

// Step kinds.
const (
	KindPrincipal = "principal"
	KindRight     = "right"
	KindObject    = "object"
	KindEffect    = "effect"
)

// Step is one element of a chain.
type Step struct {
	Kind string `json:"kind"`
	Text i18n.T `json:"text"`
}

// Path is an escalation chain.
type Path struct {
	Severity checks.Severity `json:"severity"`
	Check    string          `json:"check"`
	Steps    []Step          `json:"steps"`
}

func p(t string) Step          { return Step{KindPrincipal, i18n.Same(t)} }
func r(t string) Step          { return Step{KindRight, i18n.Same(t)} }
func o(t string) Step          { return Step{KindObject, i18n.Same(t)} }
func e(fr, nl, en string) Step { return Step{KindEffect, i18n.T{FR: fr, NL: nl, EN: en}} }

// tr sets the Dutch and English text of a step built in French.
func (s *Step) tr(nl, en string) { s.Text.NL, s.Text.EN = nl, en }

func anyUser() Step {
	return Step{KindPrincipal, i18n.T{FR: "Tout utilisateur du domaine", NL: "Elke domeingebruiker", EN: "Any domain user"}}
}

func names(list []string, max int) string {
	if len(list) > max {
		return strings.Join(list[:max], ", ") + fmt.Sprintf(" (+%d)", len(list)-max)
	}
	return strings.Join(list, ", ")
}

// Build computes the chains from a check context.
func Build(c *checks.Ctx) []Path {
	var out []Path
	add := func(sev checks.Severity, chk string, steps ...Step) {
		out = append(out, Path{Severity: sev, Check: chk, Steps: steps})
	}
	links := gporesolve.LinkedTo(c.Ix)
	sens := c.SensitiveContainers()
	// Objects below a container (computers and privileged users), for the second hop.
	below := func(dn string) []string {
		var l []string
		for _, pc := range c.Snap.Computers {
			if model.IsUnder(pc.DN, dn) && pc.Enabled() {
				l = append(l, strings.TrimSuffix(pc.SAM, "$"))
			}
		}
		for _, u := range c.Snap.Users {
			if model.IsUnder(u.DN, dn) && u.Enabled() && c.Ix.IsPrivileged(u.DN) {
				l = append(l, u.SAM)
			}
		}
		sort.Strings(l)
		return l
	}
	gpoTargets := func(guid string) (where []string, objs []string, sensitive bool) {
		for _, l := range links[strings.ToUpper(guid)] {
			if l.Disabled {
				continue
			}
			where = append(where, model.CN(l.Container))
			objs = append(objs, below(l.Container)...)
			if _, ok := sens[model.NormDN(l.Container)]; ok {
				sensitive = true
			}
		}
		return
	}

	// 1. Broad groups with dangerous rights (PRIV-007).
	aces, _ := c.BroadACEs()
	for _, a := range aces {
		who := p(c.Ix.Name(a.SID, "en"))
		who.Text.FR = c.Ix.Name(a.SID, "fr")
		right := r(rightsString(a.Rights))
		switch a.Kind {
		case "domain":
			add(checks.Critical, "TRS-PRIV-007", who, right, o(a.Label), e("contrôle du domaine", "overname van het domein", "domain takeover"))
		case "adminsdholder":
			add(checks.Critical, "TRS-PRIV-007", who, right, o("AdminSDHolder"),
				e("ACL recopiée sur tous les comptes protégés (SDProp, 60 min)", "ACL gekopieerd naar alle beschermde accounts (SDProp, 60 min)", "ACL copied to every protected account (SDProp, 60 min)"))
		case "group":
			priv := privOf(c, a.Target)
			if priv != "" && !strings.EqualFold(priv, a.Label) {
				add(checks.Critical, "TRS-PRIV-007", who, right, o("groupe "+a.Label), r("membre de"), o(priv))
				out[len(out)-1].Steps[2].tr("groep "+a.Label, "group "+a.Label)
				out[len(out)-1].Steps[3].tr("lid van", "member of")
			} else {
				add(checks.Critical, "TRS-PRIV-007", who, right, o(a.Label), e("ajout de membres au groupe privilégié", "leden toevoegen aan de bevoorrechte groep", "adding members to the privileged group"))
			}
		case "gpo":
			where, objs, sensitive := gpoTargets(guidOf(c, a.Target))
			sev := checks.High
			if sensitive {
				sev = checks.Critical
			}
			if len(where) == 0 {
				continue
			}
			steps := []Step{who, right, o("GPO « " + a.Label + " »"), r("liée à"), o("OU " + names(where, 3))}
			steps[2].tr("GPO \""+a.Label+"\"", "GPO \""+a.Label+"\"")
			steps[3].tr("gekoppeld aan", "linked to")
			if len(objs) > 0 {
				steps = append(steps, e("s'applique à "+names(objs, 4), "geldt voor "+names(objs, 4), "applies to "+names(objs, 4)))
			}
			add(sev, "TRS-PRIV-007", steps...)
		case "ou":
			objs := below(a.Target)
			if len(objs) == 0 {
				continue
			}
			sev := checks.High
			if _, ok := sens[model.NormDN(a.Target)]; ok {
				sev = checks.Critical
			}
			add(sev, "TRS-PRIV-007", who, right, o("OU "+a.Label),
				e("lier une GPO ou modifier les objets : "+names(objs, 4), "een GPO koppelen of de objecten wijzigen: "+names(objs, 4), "link a GPO or modify objects: "+names(objs, 4)))
		}
	}
	// 2. Non-admin GPO editors on sensitive OUs (PRIV-011).
	for _, g := range c.Snap.GPOs {
		eds, _ := c.GPOEditors(g)
		if len(eds) == 0 {
			continue
		}
		where, objs, sensitive := gpoTargets(g.GUID)
		if !sensitive {
			continue
		}
		for _, sid := range eds {
			if c.Ix.Broad(sid) {
				continue // already shown above
			}
			steps := []Step{p(c.Ix.Name(sid, "en")), r("GPO edit"), o("GPO « " + g.DisplayName + " »"), r("liée à"), o("OU " + names(where, 3))}
			steps[1].Text.FR, steps[1].Text.NL = "modification de GPO", "GPO wijzigen"
			steps[2].tr("GPO \""+g.DisplayName+"\"", "GPO \""+g.DisplayName+"\"")
			steps[3].tr("gekoppeld aan", "linked to")
			if len(objs) > 0 {
				steps = append(steps, e("s'applique à "+names(objs, 4), "geldt voor "+names(objs, 4), "applies to "+names(objs, 4)))
			}
			add(checks.Critical, "TRS-PRIV-011", steps...)
		}
	}
	// 3. DCSync outside expected groups (PRIV-006) and connector (HYB-002).
	if reps, ok := c.Replicators(); ok {
		var sids []string
		for s := range reps {
			sids = append(sids, s)
		}
		sort.Strings(sids)
		for _, sid := range sids {
			v := reps[sid]
			if !v[0] || !v[1] {
				continue
			}
			pr := c.Ix.BySID(sid)
			switch {
			case pr != nil && isConnector(pr.SAM):
				add(checks.High, "TRS-HYB-002", p(pr.SAM), r("DCSync"), o(c.Snap.Domain.DNSName),
					e("hash de tous les comptes (attendu, à protéger comme un DC)", "hash van alle accounts (verwacht, te beschermen als een DC)", "hash of every account (expected, protect like a DC)"))
			case !expected(sid):
				add(checks.Critical, "TRS-PRIV-006", p(c.Ix.Name(sid, "en")), r("DCSync"), o(c.Snap.Domain.DNSName),
					e("hash de krbtgt et de tous les comptes", "hash van krbtgt en van alle accounts", "hash of krbtgt and every account"))
			}
		}
	}
	// 4. Kerberoasting / AS-REP roasting of privileged accounts (attribute-based).
	for _, u := range c.Snap.Users {
		if !u.Enabled() {
			continue
		}
		priv := privOf(c, u.DN)
		if priv == "" {
			continue
		}
		if len(u.SPNs) > 0 && !strings.EqualFold(u.SAM, "krbtgt") {
			add(checks.Critical, "TRS-PRIV-001", anyUser(), r("Kerberoasting (SPN)"), o(u.SAM), r("membre de"), o(priv))
			out[len(out)-1].Steps[3].tr("lid van", "member of")
		}
		if u.Has(model.UACDontReqPreauth) {
			add(checks.Critical, "TRS-PRIV-002", anyUser(), r("AS-REP roasting"), o(u.SAM), r("membre de"), o(priv))
			out[len(out)-1].Steps[3].tr("lid van", "member of")
		}
	}
	// 5. Delegations.
	for _, pc := range c.Snap.Computers {
		if !pc.Enabled() || pc.IsDC() {
			continue
		}
		name := strings.TrimSuffix(pc.SAM, "$")
		if pc.Has(model.UACTrustedForDeleg) {
			add(checks.Critical, "TRS-PRIV-003", o(name), r("délégation sans contrainte"),
				e("TGT des comptes qui s'y connectent, dont un DC forcé (coercition)", "TGT's van de accounts die verbinding maken, ook een gedwongen DC (coercion)", "TGTs of connecting accounts, including a coerced DC"))
			out[len(out)-1].Steps[1].tr("onbeperkte delegatie", "unconstrained delegation")
		}
		for _, spn := range pc.AllowedToDelegateTo {
			if dc, ok := dcOf(c, spn); ok && pc.Has(model.UACTrustedToAuthForDel) {
				add(checks.Critical, "TRS-PRIV-004", o(name), r("S4U2Self + S4U2Proxy → "+spn), o(dc), e("usurpation d'un administrateur sur le DC", "imitatie van een beheerder op de DC", "impersonating an administrator on the DC"))
				break
			}
		}
	}
	for _, pc := range c.Snap.Computers {
		if len(pc.RBCD) == 0 || !(pc.IsDC() || c.Ix.IsPrivileged(pc.DN)) {
			continue
		}
		sd, err := secdesc.Parse(pc.RBCD)
		if err != nil {
			continue
		}
		for _, a := range sd.DACL {
			if a.Allow() {
				add(checks.Critical, "TRS-PRIV-005", p(c.Ix.Name(string(a.SID), "en")), r("RBCD"), o(strings.TrimSuffix(pc.SAM, "$")),
					e("usurpation de n'importe quel utilisateur sur cette machine", "imitatie van elke gebruiker op deze computer", "impersonating any user on this machine"))
			}
		}
	}
	// 6. GPP passwords: any user reads SYSVOL.
	for _, g := range c.Snap.GPOs {
		if g.GPT == nil || len(g.GPT.CPasswords) == 0 {
			continue
		}
		where, objs, _ := gpoTargets(g.GUID)
		steps := []Step{anyUser(), r("lecture SYSVOL (cpassword)"), o("GPO « " + g.DisplayName + " »")}
		steps[1].tr("SYSVOL lezen (cpassword)", "SYSVOL read (cpassword)")
		steps[2].tr("GPO \""+g.DisplayName+"\"", "GPO \""+g.DisplayName+"\"")
		acct := g.GPT.CPasswords[0].UserName
		if len(objs) > 0 {
			steps = append(steps, e("compte "+acct+" sur "+names(objs, 4), "account "+acct+" op "+names(objs, 4), "account "+acct+" on "+names(objs, 4)))
		} else if len(where) == 0 {
			steps = append(steps, e("compte "+acct, "account "+acct, "account "+acct))
		}
		add(checks.Critical, "TRS-GPO-003", steps...)
	}
	sort.SliceStable(out, func(i, j int) bool { return checks.Rank(out[i].Severity) > checks.Rank(out[j].Severity) })
	return out
}

func rightsString(rs []secdesc.Right) string {
	s := make([]string, len(rs))
	for i, x := range rs {
		s[i] = string(x)
	}
	return strings.Join(s, ", ")
}

func guidOf(c *checks.Ctx, dn string) string {
	for _, g := range c.Snap.GPOs {
		if model.SameDN(g.DN, dn) {
			return g.GUID
		}
	}
	return ""
}

// privOf returns the label of the tier-0 group dn belongs to (recursively), or "".
func privOf(c *checks.Ctx, dn string) string {
	groups := map[string]bool{}
	for _, g := range c.Ix.GroupsOf(dn) {
		groups[g] = true
	}
	for _, g := range c.Ix.PrivilegedGroups() {
		if groups[model.NormDN(g.Principal.DN)] {
			return g.Principal.Name()
		}
	}
	return ""
}

func isConnector(sam string) bool {
	s := strings.ToUpper(sam)
	return strings.HasPrefix(s, "MSOL_") || strings.HasPrefix(s, "SYNC_") || strings.HasPrefix(s, "AAD_")
}

func expected(sid string) bool {
	switch secdesc.SID(sid) {
	case secdesc.LocalSystem, secdesc.BuiltinAdmins, secdesc.EnterpriseDCs:
		return true
	}
	if !strings.HasPrefix(sid, "S-1-5-21-") {
		return false
	}
	switch secdesc.SID(sid).RID() {
	case secdesc.RIDDomainControllers, secdesc.RIDDomainAdmins, secdesc.RIDEnterpriseAdmins, secdesc.RIDEntReadOnlyDCs, secdesc.RIDReadOnlyDCs:
		return true
	}
	return false
}

func dcOf(c *checks.Ctx, spn string) (string, bool) {
	_, host, _ := strings.Cut(spn, "/")
	host, _, _ = strings.Cut(host, ":")
	for _, pc := range c.Snap.Computers {
		if pc.IsDC() && (strings.EqualFold(host, pc.DNSHostName) || strings.EqualFold(host, strings.TrimSuffix(pc.SAM, "$"))) {
			return strings.TrimSuffix(pc.SAM, "$"), true
		}
	}
	return "", false
}

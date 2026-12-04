package checks

import (
	"fmt"
	"sort"
	"strings"

	"github.com/maxb1906/trousseau/internal/gporesolve"
	"github.com/maxb1906/trousseau/internal/i18n"
	"github.com/maxb1906/trousseau/internal/model"
	"github.com/maxb1906/trousseau/internal/secdesc"
)

// Tiered administration (TRS-TIER): tier-0 accounts (Domain/Enterprise/Schema
// Admins, Administrators) must not be used or exposed on ordinary machines.

func init() {
	tierRef := []string{"Microsoft — Enterprise access model", "ANSSI — Recommandations pour l'administration sécurisée des SI reposant sur AD"}
	register(&Check{ID: "TRS-TIER-001", Family: "TIER", Severity: Info, Effort: 3,
		Title: i18n.T{FR: "Comptes de niveau 0 utilisables sur n'importe quelle machine", NL: "Tier-0-accounts bruikbaar op elke machine", EN: "Tier-0 accounts usable on any machine"},
		Summary: i18n.T{FR: "Ces comptes d'administration du domaine ne sont limités ni par « Se connecter à » (userWorkstations) ni par un silo d'authentification : une ouverture de session sur un poste compromis expose leurs identifiants.",
			NL: "Deze domeinbeheeraccounts worden niet beperkt door « Aanmelden bij » (userWorkstations) of door een verificatiesilo: een aanmelding op een gecompromitteerde pc stelt hun referenties bloot.",
			EN: "These domain administration accounts are restricted neither by \"Log On To\" (userWorkstations) nor by an authentication silo: a logon on a compromised PC exposes their credentials."},
		Remediation: i18n.T{FR: "Limiter les comptes de niveau 0 aux contrôleurs de domaine et aux postes d'administration (silo d'authentification ou « Se connecter à »).",
			NL: "Beperk tier-0-accounts tot de domeincontrollers en de beheerwerkstations (verificatiesilo of « Aanmelden bij »).",
			EN: "Restrict tier-0 accounts to domain controllers and admin workstations (authentication silo or \"Log On To\")."},
		Refs: tierRef, Run: tierUnrestricted})
	register(&Check{ID: "TRS-TIER-002", Family: "TIER", Severity: Medium, Effort: 2,
		Title: i18n.T{FR: "Comptes de niveau 0 membres de groupes métier", NL: "Tier-0-accounts lid van bedrijfsgroepen", EN: "Tier-0 accounts in business groups"},
		Summary: i18n.T{FR: "Un compte d'administration du domaine membre de groupes ordinaires (partages, messagerie, applications) sert aussi au travail quotidien : il est exposé partout où ces groupes donnent accès.",
			NL: "Een domeinbeheeraccount dat lid is van gewone groepen (shares, e-mail, toepassingen) wordt ook voor het dagelijkse werk gebruikt: het is blootgesteld overal waar die groepen toegang geven.",
			EN: "A domain administration account that belongs to ordinary groups (shares, mail, applications) is also used for daily work: it is exposed wherever those groups give access."},
		Remediation: i18n.T{FR: "Séparer le compte d'administration du compte de travail et retirer le premier des groupes métier.", NL: "Scheid het beheeraccount van het werkaccount en verwijder het eerste uit de bedrijfsgroepen.", EN: "Separate the admin account from the daily account and remove the former from business groups."},
		Refs:        tierRef, Run: tierBusinessGroups})
	register(&Check{ID: "TRS-TIER-003", Family: "TIER", Severity: Medium, Effort: 2,
		Title: i18n.T{FR: "Ouverture de session des administrateurs du domaine non interdite sur les postes et serveurs", NL: "Aanmelding van domeinbeheerders niet verboden op pc's en servers", EN: "Domain admin logon not denied on workstations and servers"},
		Summary: i18n.T{FR: "Aucune GPO liée hors des contrôleurs de domaine n'interdit l'ouverture de session locale ou à distance des Admins du domaine : rien n'empêche leur usage sur des machines de moindre confiance.",
			NL: "Geen enkele GPO gekoppeld buiten de domeincontrollers verbiedt de lokale of externe aanmelding van Domain Admins: niets verhindert hun gebruik op minder vertrouwde machines.",
			EN: "No GPO linked outside the domain controllers denies local or remote logon to Domain Admins: nothing prevents their use on less trusted machines."},
		Remediation: i18n.T{FR: "GPO sur les OU des postes et serveurs : « Interdire l'ouverture d'une session locale » et « … par les services Bureau à distance » pour Admins du domaine et Administrateurs de l'entreprise.",
			NL: "GPO op de OU's van pc's en servers: « Lokaal aanmelden weigeren » en « Aanmelden via Extern bureaublad-services weigeren » voor Domain Admins en Enterprise Admins.",
			EN: "GPO on workstation and server OUs: \"Deny log on locally\" and \"Deny log on through Remote Desktop Services\" for Domain Admins and Enterprise Admins."},
		Refs: tierRef, Run: tierDenyLogon})
}

// tier0Users returns the enabled user accounts that are recursive members of tier-0 groups.
func (c *Ctx) tier0Users() []*model.User {
	var out []*model.User
	for _, u := range c.Snap.Users {
		if u.Enabled() && c.Ix.IsTier0Member(u.DN) {
			out = append(out, u)
		}
	}
	return out
}

func tierUnrestricted(c *Ctx) Outcome {
	var f []Finding
	for _, u := range c.tier0Users() {
		if u.Workstations != "" || u.Silo != "" {
			continue
		}
		f = append(f, Finding{Object: u.SAM, DN: u.DN,
			Message:     i18n.T{FR: "Aucune restriction d'ouverture de session.", NL: "Geen aanmeldingsbeperking.", EN: "No logon restriction."},
			Evidence:    []Evidence{ev(u.DN, "userWorkstations", "—"), ev(u.DN, "msDS-AssignedAuthNPolicySilo", "—")},
			Remediation: fmt.Sprintf("# Silo d'authentification (niveau fonctionnel 2012 R2+) ou :\nSet-ADUser -Identity %s -LogonWorkstations 'DC1,PAW01'", ps(u.SAM))})
	}
	if len(f) == 0 {
		return pass()
	}
	return info(f, i18n.T{})
}

func tierBusinessGroups(c *Ctx) Outcome {
	priv := map[string]bool{}
	for _, g := range c.Ix.PrivilegedGroups() {
		priv[model.NormDN(g.Principal.DN)] = true
	}
	harmless := map[uint32]bool{secdesc.RIDProtectedUsers: true, 572: true /* Denied RODC Password Replication */}
	var f []Finding
	for _, u := range c.tier0Users() {
		var gs []string
		for _, g := range c.Snap.Groups {
			if priv[model.NormDN(g.DN)] || harmless[secdesc.SID(g.SID).RID()] || c.Ix.IsPrivileged(g.DN) {
				continue
			}
			for _, m := range g.Members {
				if model.SameDN(m, u.DN) {
					gs = append(gs, g.SAM)
				}
			}
		}
		if len(gs) == 0 {
			continue
		}
		sort.Strings(gs)
		f = append(f, Finding{Object: u.SAM, DN: u.DN,
			Message:  i18n.F("Membre de : %s.", "Lid van: %s.", "Member of: %s.", strings.Join(gs, ", ")),
			Evidence: []Evidence{ev(u.DN, "memberOf", strings.Join(gs, ","))},
			Remediation: fmt.Sprintf("foreach ($g in @(%s)) { Remove-ADGroupMember -Identity $g -Members %s -WhatIf }",
				strings.Join(func() []string {
					var q []string
					for _, g := range gs {
						q = append(q, ps(g))
					}
					return q
				}(), ","), ps(u.SAM))})
	}
	return fail(f)
}

var denyLogon = []string{"SeDenyInteractiveLogonRight", "SeDenyRemoteInteractiveLogonRight"}

// tier0Principal reports whether a [Privilege Rights] entry designates Domain
// Admins or Enterprise Admins (SID or name, French or English).
func (c *Ctx) tier0Principal(who string) bool {
	w := strings.TrimPrefix(strings.TrimSpace(who), "*")
	if s := secdesc.SID(w); strings.HasPrefix(w, "S-1-5-21-") && (s.RID() == secdesc.RIDDomainAdmins || s.RID() == secdesc.RIDEnterpriseAdmins) {
		return true
	}
	if i := strings.LastIndexByte(w, '\\'); i >= 0 {
		w = w[i+1:]
	}
	switch strings.ToLower(w) {
	case "domain admins", "enterprise admins", "admins du domaine", "administrateurs de l'entreprise", "domeinadministrators", "ondernemingsadministrators":
		return true
	}
	return false
}

func tierDenyLogon(c *Ctx) Outcome {
	nonDC := 0
	for _, pc := range c.Snap.Computers {
		if pc.Enabled() && !pc.IsDC() {
			nonDC++
		}
	}
	if nonDC == 0 {
		return pass()
	}
	if !gptReadable(c) && len(c.Snap.GPOs) > 0 {
		return notEvaluable(noteSysvol)
	}
	links := gporesolve.LinkedTo(c.Ix)
	dcOU := strings.ToLower("OU=Domain Controllers," + c.Snap.Domain.DN)
	for _, g := range c.Snap.GPOs {
		if g.GPT == nil || g.Flags&2 != 0 {
			continue
		}
		linked := false
		for _, l := range links[strings.ToUpper(g.GUID)] {
			if !l.Disabled && !strings.EqualFold(model.NormDN(l.Container), model.NormDN(dcOU)) {
				linked = true
			}
		}
		if !linked {
			continue
		}
		for _, p := range denyLogon {
			for _, who := range g.GPT.Privileges[p] {
				if c.tier0Principal(who) {
					return pass()
				}
			}
		}
	}
	d := c.Snap.Domain
	return fail([]Finding{{Object: d.DNSName, DN: d.DN,
		Message: i18n.F("Aucune GPO n'interdit l'ouverture de session des Admins du domaine sur les %d machines hors contrôleurs de domaine.",
			"Geen enkele GPO verbiedt de aanmelding van Domain Admins op de %d machines buiten de domeincontrollers.",
			"No GPO denies Domain Admins logon on the %d machines outside domain controllers.", nonDC),
		Evidence:    []Evidence{ev(d.DN, "GptTmpl.inf [Privilege Rights] SeDenyInteractiveLogonRight", "—")},
		Remediation: "# GPO « Restriction niveau 0 » liée aux OU des postes et serveurs : SeDenyInteractiveLogonRight, SeDenyRemoteInteractiveLogonRight = *<SID Admins du domaine>, *<SID Administrateurs de l'entreprise>"}})
}

package checks

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/maxb1906/trousseau/internal/i18n"
	"github.com/maxb1906/trousseau/internal/model"
	"github.com/maxb1906/trousseau/internal/secdesc"
)

func init() {
	register(&Check{ID: "TRS-HYB-001", Family: "HYB", Severity: Info, Effort: 1,
		Title:       i18n.T{FR: "Détection d'Entra Connect / Cloud Sync", NL: "Detectie van Entra Connect / Cloud Sync", EN: "Entra Connect / Cloud Sync detection"},
		Summary:     i18n.T{FR: "Comptes de synchronisation (MSOL_*, Sync_*, AAD_*, gMSA de Cloud Sync) : leur présence fait du lien hybride un actif critique.", NL: "Synchronisatieaccounts (MSOL_*, Sync_*, AAD_*, gMSA van Cloud Sync): door hun aanwezigheid wordt de hybride koppeling een kritieke asset.", EN: "Synchronisation accounts (MSOL_*, Sync_*, AAD_*, Cloud Sync gMSA): their presence makes the hybrid link a critical asset."},
		Remediation: i18n.T{FR: "Inventorier et protéger ces comptes comme des comptes de niveau 0.", NL: "Inventariseer en bescherm deze accounts als tier-0-accounts.", EN: "Inventory and protect these accounts as tier-0 accounts."},
		Run:         hybDetect})
	register(&Check{ID: "TRS-HYB-002", Family: "HYB", Severity: Critical, Effort: 1,
		Title:       i18n.T{FR: "Droits du compte connecteur Entra Connect", NL: "Rechten van het Entra Connect-connectoraccount", EN: "Entra Connect connector account rights"},
		Summary:     i18n.T{FR: "Le connecteur a des droits DCSync (attendus pour la synchronisation des hash) : c'est un chemin critique. Il ne doit appartenir à aucun groupe privilégié.", NL: "De connector heeft DCSync-rechten (verwacht voor wachtwoordhashsynchronisatie): een kritiek pad. Hij mag tot geen enkele bevoorrechte groep behoren.", EN: "The connector holds DCSync rights (expected for password hash sync): a critical path. It must not belong to any privileged group."},
		Remediation: i18n.T{FR: "Retirer le connecteur des groupes privilégiés ; restreindre ses connexions (Deny logon) hors du serveur Entra Connect.", NL: "Haal de connector uit de bevoorrechte groepen; beperk zijn aanmeldingen (Deny logon) buiten de Entra Connect-server.", EN: "Remove the connector from privileged groups; restrict its logons (Deny logon) outside the Entra Connect server."},
		Run:         hybConnector})
	register(&Check{ID: "TRS-HYB-003", Family: "HYB", Severity: Info, Effort: 2,
		Title:       i18n.T{FR: "Serveur Entra Connect identifié (actif de niveau 0)", NL: "Entra Connect-server geïdentificeerd (tier-0-asset)", EN: "Entra Connect server identified (tier-0 asset)"},
		Summary:     i18n.T{FR: "Qui administre ce serveur peut extraire les identifiants du connecteur et donc répliquer le domaine. Auditer le poste avec Aplomb.", NL: "Wie deze server beheert, kan de aanmeldgegevens van de connector uitlezen en dus het domein repliceren. Audit de host met Aplomb.", EN: "Whoever administers this server can extract the connector credentials and therefore replicate the domain. Audit the host with Aplomb."},
		Remediation: i18n.T{FR: "Traiter le serveur comme un DC : OU dédiée, administration restreinte, audit Aplomb.", NL: "Behandel de server als een DC: eigen OU, beperkt beheer, audit met Aplomb.", EN: "Treat the server like a DC: dedicated OU, restricted administration, Aplomb audit."},
		Run:         hybServer})
	register(&Check{ID: "TRS-HYB-004", Family: "HYB", Severity: High, Effort: 1,
		Title:       i18n.T{FR: "Clé Kerberos de l'authentification unique transparente (AZUREADSSOACC)", NL: "Kerberos-sleutel van Seamless SSO (AZUREADSSOACC)", EN: "Seamless SSO Kerberos key (AZUREADSSOACC)"},
		Summary:     i18n.T{FR: "La clé du compte AZUREADSSOACC permet de forger des tickets pour Entra ID. Microsoft recommande de la renouveler tous les 30 jours.", NL: "Met de sleutel van AZUREADSSOACC kunnen tickets voor Entra ID worden vervalst. Microsoft raadt aan hem elke 30 dagen te vernieuwen.", EN: "The AZUREADSSOACC key allows forging tickets for Entra ID. Microsoft recommends rotating it every 30 days."},
		Remediation: i18n.T{FR: "Renouveler la clé avec Update-AzureADSSOForest.", NL: "Vernieuw de sleutel met Update-AzureADSSOForest.", EN: "Rotate the key with Update-AzureADSSOForest."},
		Run:         hybSSOKey})
	register(&Check{ID: "TRS-HYB-005", Family: "HYB", Severity: Critical, Effort: 1,
		Title:       i18n.T{FR: "Délégations ou ACL sur AZUREADSSOACC", NL: "Delegaties of ACL's op AZUREADSSOACC", EN: "Delegations or ACLs on AZUREADSSOACC"},
		Summary:     i18n.T{FR: "Un non-administrateur capable de modifier AZUREADSSOACC ou une délégation sur ce compte permet d'usurper des utilisateurs auprès d'Entra ID.", NL: "Een niet-beheerder die AZUREADSSOACC kan wijzigen, of een delegatie op dit account, maakt het mogelijk gebruikers bij Entra ID te imiteren.", EN: "A non-administrator able to modify AZUREADSSOACC, or a delegation on this account, allows impersonating users to Entra ID."},
		Remediation: i18n.T{FR: "Retirer les ACE et délégations non administratives.", NL: "Verwijder de niet-beheers-ACE's en de delegaties.", EN: "Remove non-administrative ACEs and delegations."},
		Run:         hybSSOACL})
	register(&Check{ID: "TRS-HYB-006", Family: "HYB", Severity: Medium, Effort: 2,
		Title:       i18n.T{FR: "Comptes privilégiés AD synchronisés vers Entra ID", NL: "Bevoorrechte AD-accounts gesynchroniseerd naar Entra ID", EN: "Privileged AD accounts synchronised to Entra ID"},
		Summary:     i18n.T{FR: "mS-DS-ConsistencyGuid sur un compte admin indique qu'il est synchronisé : une compromission du cloud peut alors remonter vers l'AD (et inversement).", NL: "mS-DS-ConsistencyGuid op een beheerdersaccount betekent dat het wordt gesynchroniseerd: een compromittering in de cloud kan dan AD bereiken (en omgekeerd).", EN: "mS-DS-ConsistencyGuid on an admin account means it is synchronised: a cloud compromise can then reach AD (and the other way round)."},
		Remediation: i18n.T{FR: "Exclure les comptes d'administration du périmètre de synchronisation ; utiliser des comptes cloud dédiés.", NL: "Sluit beheerdersaccounts uit van de synchronisatie; gebruik aparte cloud-only-accounts.", EN: "Exclude admin accounts from the sync scope; use dedicated cloud-only accounts."},
		Run:         hybSynced})
}

// Connectors returns the synchronisation accounts.
func (c *Ctx) Connectors() []*model.User {
	var out []*model.User
	for _, u := range c.Snap.Users {
		if isConnector(u.SAM) || strings.Contains(strings.ToLower(u.Description), "azure active directory connect") ||
			strings.Contains(strings.ToLower(u.Description), "microsoft entra connect") {
			out = append(out, u)
		}
	}
	return out
}

func (c *Ctx) ssoAccount() *model.Computer {
	for _, pc := range c.Snap.Computers {
		if strings.EqualFold(pc.SAM, "AZUREADSSOACC$") {
			return pc
		}
	}
	return nil
}

func hybDetect(c *Ctx) Outcome {
	var f []Finding
	for _, u := range c.Connectors() {
		f = append(f, Finding{Object: u.SAM, DN: u.DN, Severity: Info,
			Message:  i18n.T{FR: "Compte de synchronisation Entra Connect / Cloud Sync.", NL: "Synchronisatieaccount van Entra Connect / Cloud Sync.", EN: "Entra Connect / Cloud Sync synchronisation account."},
			Evidence: []Evidence{ev(u.DN, "description", u.Description)}})
	}
	if sso := c.ssoAccount(); sso != nil {
		f = append(f, Finding{Object: sso.SAM, DN: sso.DN, Severity: Info,
			Message:  i18n.T{FR: "Authentification unique transparente (Seamless SSO) configurée.", NL: "Naadloze eenmalige aanmelding (Seamless SSO) geconfigureerd.", EN: "Seamless single sign-on configured."},
			Evidence: []Evidence{ev(sso.DN, "sAMAccountName", sso.SAM)}})
	}
	if len(f) == 0 {
		return passNote(i18n.T{FR: "Aucun indice de synchronisation hybride.", NL: "Geen aanwijzing voor hybride synchronisatie.", EN: "No sign of hybrid synchronisation."})
	}
	return info(f, i18n.T{})
}

func hybConnector(c *Ctx) Outcome {
	conns := c.Connectors()
	if len(conns) == 0 {
		return passNote(i18n.T{FR: "Aucun compte connecteur.", NL: "Geen connectoraccount.", EN: "No connector account."})
	}
	reps, sdOK := c.Replicators()
	var f []Finding
	failed := false
	for _, u := range conns {
		if r, ok := reps[u.SID]; ok && r[0] && r[1] {
			f = append(f, Finding{Object: u.SAM, DN: u.DN, Severity: High,
				Message:  i18n.T{FR: "Droits DCSync sur la racine du domaine (attendus pour la synchronisation des hash) : chemin critique.", NL: "DCSync-rechten op de domeinroot (verwacht voor wachtwoordhashsynchronisatie): kritiek pad.", EN: "DCSync rights on the domain root (expected for password hash sync): critical path."},
				Evidence: []Evidence{ev(c.Snap.Domain.DN, "nTSecurityDescriptor", "Allow "+u.SID+" DS-Replication-Get-Changes + Get-Changes-All")}})
		}
		for _, g := range c.Ix.PrivilegedGroups() {
			for _, m := range c.Ix.MembersOf(g.Principal.DN) {
				if model.SameDN(m.DN, u.DN) {
					failed = true
					f = append(f, Finding{Object: u.SAM, DN: u.DN, Severity: Critical,
						Message:     i18n.F("Membre de %s : anormal pour un compte connecteur.", "Lid van %s: abnormaal voor een connectoraccount.", "Member of %s: abnormal for a connector account.", g.Label),
						Evidence:    []Evidence{ev(g.Principal.DN, "member", u.DN)},
						Remediation: fmt.Sprintf("Remove-ADGroupMember -Identity %s -Members %s -Confirm:$false", ps(g.Principal.SID), ps(u.SAM))})
				}
			}
		}
	}
	if failed {
		return Outcome{Status: Fail, Findings: f}
	}
	o := info(f, i18n.T{})
	if !sdOK {
		o.Note = noteSD
	}
	return o
}

var reRunningOn = regexp.MustCompile(`(?i)running on computer\s+([A-Za-z0-9_.-]+)`)

// EntraConnectServers returns the server names found in connector descriptions.
func (c *Ctx) EntraConnectServers() []string {
	var out []string
	seen := map[string]bool{}
	for _, u := range c.Connectors() {
		if m := reRunningOn.FindStringSubmatch(u.Description); m != nil && !seen[strings.ToUpper(m[1])] {
			seen[strings.ToUpper(m[1])] = true
			out = append(out, strings.ToUpper(m[1]))
		}
	}
	return out
}

func hybServer(c *Ctx) Outcome {
	var f []Finding
	seen := map[string]bool{}
	for _, u := range c.Connectors() {
		m := reRunningOn.FindStringSubmatch(u.Description)
		if m == nil {
			continue
		}
		name := strings.ToUpper(m[1])
		if seen[name] {
			continue
		}
		seen[name] = true
		fd := Finding{Object: name, Severity: Info,
			Message:     i18n.T{FR: "Serveur Entra Connect : à traiter comme un actif de niveau 0 et à auditer avec Aplomb.", NL: "Entra Connect-server: te behandelen als tier-0-asset en te auditen met Aplomb.", EN: "Entra Connect server: treat as a tier-0 asset and audit with Aplomb."},
			Evidence:    []Evidence{ev(u.DN, "description", u.Description)},
			Remediation: fmt.Sprintf("# Sur %s : aplomb.exe audit", name)}
		for _, pc := range c.Snap.Computers {
			if strings.EqualFold(strings.TrimSuffix(pc.SAM, "$"), name) {
				fd.DN = pc.DN
				fd.Evidence = append(fd.Evidence, ev(pc.DN, "operatingSystem", pc.OS))
			}
		}
		f = append(f, fd)
	}
	if len(f) == 0 {
		if len(c.Connectors()) == 0 {
			return passNote(i18n.T{FR: "Aucun compte connecteur.", NL: "Geen connectoraccount.", EN: "No connector account."})
		}
		return notEvaluable(i18n.T{FR: "Serveur non identifiable depuis la description du connecteur.", NL: "Server niet te identificeren uit de beschrijving van de connector.", EN: "Server not identifiable from the connector description."})
	}
	return info(f, i18n.T{})
}

func hybSSOKey(c *Ctx) Outcome {
	sso := c.ssoAccount()
	if sso == nil {
		return passNote(i18n.T{FR: "Seamless SSO non configuré.", NL: "Seamless SSO niet geconfigureerd.", EN: "Seamless SSO not configured."})
	}
	age := c.Days(sso.PwdLastSet)
	if age < 0 {
		return notEvaluable(i18n.T{FR: "pwdLastSet d'AZUREADSSOACC non lu.", NL: "pwdLastSet van AZUREADSSOACC niet gelezen.", EN: "AZUREADSSOACC pwdLastSet not read."})
	}
	if age <= c.Opt.SSOKeyDays {
		return passNote(i18n.F("Clé renouvelée il y a %d jours.", "Sleutel %d dagen geleden vernieuwd.", "Key rotated %d days ago.", age))
	}
	sev := High
	if age > 365 {
		sev = Critical
	}
	return fail([]Finding{{Object: sso.SAM, DN: sso.DN, Severity: sev,
		Message:     i18n.F("Clé renouvelée il y a %d jours (seuil %d).", "Sleutel %d dagen geleden vernieuwd (drempel %d).", "Key rotated %d days ago (threshold %d).", age, c.Opt.SSOKeyDays),
		Evidence:    []Evidence{ev(sso.DN, "pwdLastSet", date(sso.PwdLastSet))},
		Remediation: "Import-Module 'C:\\Program Files\\Microsoft Azure Active Directory Connect\\AzureADSSO.psd1'\nNew-AzureADSSOAuthenticationContext\nUpdate-AzureADSSOForest -OnPremCredentials (Get-Credential)"}})
}

func hybSSOACL(c *Ctx) Outcome {
	sso := c.ssoAccount()
	if sso == nil {
		return passNote(i18n.T{FR: "Seamless SSO non configuré.", NL: "Seamless SSO niet geconfigureerd.", EN: "Seamless SSO not configured."})
	}
	var f []Finding
	a := &sso.Account
	if a.Has(model.UACTrustedForDeleg) || a.Has(model.UACTrustedToAuthForDel) || len(a.AllowedToDelegateTo) > 0 || len(a.RBCD) > 0 {
		f = append(f, Finding{Object: sso.SAM, DN: sso.DN,
			Message:     i18n.T{FR: "Délégation configurée sur le compte Seamless SSO.", NL: "Delegatie geconfigureerd op het Seamless SSO-account.", EN: "Delegation configured on the Seamless SSO account."},
			Evidence:    []Evidence{uacEv(a), ev(a.DN, "msDS-AllowedToDelegateTo", strings.Join(a.AllowedToDelegateTo, "; "))},
			Remediation: fmt.Sprintf("Set-ADAccountControl -Identity %s -TrustedForDelegation $false -TrustedToAuthForDelegation $false\nSet-ADObject -Identity %s -Clear msDS-AllowedToDelegateTo,msDS-AllowedToActOnBehalfOfOtherIdentity", ps(sso.SAM), ps(sso.DN))})
	}
	sd := c.SD(sso.DN, sso.SD)
	if sd == nil {
		if len(f) == 0 {
			return notEvaluable(noteSD)
		}
		return fail(f)
	}
	per := map[string][]secdesc.Right{}
	var order []string
	for _, x := range sd.DACL {
		sid := string(x.SID)
		if c.Ix.AdminSID(sid) || c.connectorSID(sid) {
			continue
		}
		rs := secdesc.Dangerous(x)
		if len(rs) == 0 {
			continue
		}
		if _, ok := per[sid]; !ok {
			order = append(order, sid)
		}
		per[sid] = append(per[sid], rs...)
	}
	for _, sid := range order {
		rs := dedupRights(per[sid])
		f = append(f, Finding{Object: sso.SAM, DN: sso.DN,
			Message:     i18n.F("%s détient %s.", "%s heeft %s.", "%s holds %s.", c.principalLabel(sid), rightsString(rs)),
			Evidence:    []Evidence{ev(sso.DN, "nTSecurityDescriptor", "Allow "+sid+" "+rightsString(rs))},
			Remediation: removeACEScript(sso.DN, sid)})
	}
	return fail(f)
}

func hybSynced(c *Ctx) Outcome {
	if len(c.Connectors()) == 0 {
		return passNote(i18n.T{FR: "Aucune synchronisation détectée.", NL: "Geen synchronisatie gedetecteerd.", EN: "No synchronisation detected."})
	}
	var f []Finding
	for _, u := range c.Snap.Users {
		if !u.SyncAnchor || !u.Enabled() || !(c.Ix.IsPrivileged(u.DN) || u.AdminCount == 1) || isConnector(u.SAM) {
			continue
		}
		f = append(f, Finding{Object: u.SAM, DN: u.DN,
			Message:     i18n.T{FR: "Compte privilégié portant une ancre de synchronisation.", NL: "Bevoorrecht account met een synchronisatieanker.", EN: "Privileged account carrying a sync anchor."},
			Evidence:    []Evidence{ev(u.DN, "mS-DS-ConsistencyGuid", "(présent/present)")},
			Remediation: "# Entra Connect : exclure ce compte (filtrage par OU ou par attribut), ou\nSet-ADUser -Identity " + ps(u.SAM) + " -Clear 'mS-DS-ConsistencyGuid'  # après exclusion du périmètre"})
	}
	return fail(f)
}

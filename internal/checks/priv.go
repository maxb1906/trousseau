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

func init() {
	register(&Check{ID: "TRS-PRIV-001", Family: "PRIV", Severity: High, Effort: 2,
		Title: i18n.T{FR: "Comptes utilisateurs Kerberoastables (SPN)", NL: "Kerberoastbare gebruikersaccounts (SPN)", EN: "Kerberoastable user accounts (SPN)"},
		Summary: i18n.T{
			FR: "Un compte utilisateur portant un servicePrincipalName permet à n'importe quel utilisateur du domaine d'obtenir un ticket chiffré avec son mot de passe et de le casser hors ligne. Détecté par lecture d'attribut uniquement : aucun ticket n'est demandé.",
			NL: "Met een gebruikersaccount dat een servicePrincipalName draagt, kan elke domeingebruiker een ticket verkrijgen dat met zijn wachtwoord is versleuteld en het offline kraken. Alleen gedetecteerd door kenmerken te lezen: er wordt geen ticket aangevraagd.",
			EN: "A user account with a servicePrincipalName lets any domain user obtain a ticket encrypted with its password and crack it offline. Detected by reading attributes only: no ticket is requested."},
		Remediation: i18n.T{FR: "Remplacer par un compte de service géré (gMSA), ou imposer un mot de passe long et aléatoire (25+ caractères) et retirer les SPN inutiles.", NL: "Vervang door een groepsbeheerd serviceaccount (gMSA), of dwing een lang willekeurig wachtwoord af (25+ tekens) en verwijder overbodige SPN's.",
			EN: "Replace with a group Managed Service Account (gMSA), or enforce a long random password (25+ characters) and remove unneeded SPNs."},
		Refs: []string{"MITRE ATT&CK T1558.003"},
		Run:  privKerberoast})
	register(&Check{ID: "TRS-PRIV-002", Family: "PRIV", Severity: High, Effort: 1,
		Title: i18n.T{FR: "Comptes sans pré-authentification Kerberos (AS-REP Roastables)", NL: "Accounts zonder Kerberos-preauthenticatie (AS-REP roastable)", EN: "Accounts without Kerberos pre-authentication (AS-REP roastable)"},
		Summary: i18n.T{FR: "L'indicateur DONT_REQ_PREAUTH permet d'obtenir sans mot de passe une réponse chiffrée avec la clé du compte, cassable hors ligne.", NL: "Met de vlag DONT_REQ_PREAUTH kan iedereen zonder wachtwoord een antwoord verkrijgen dat met de sleutel van het account is versleuteld en offline te kraken is.",
			EN: "The DONT_REQ_PREAUTH flag lets anyone obtain, without a password, a reply encrypted with the account key, crackable offline."},
		Remediation: i18n.T{FR: "Réactiver la pré-authentification Kerberos.", NL: "Schakel Kerberos-preauthenticatie weer in.", EN: "Re-enable Kerberos pre-authentication."},
		Refs:        []string{"MITRE ATT&CK T1558.004"},
		Run:         privASREP})
	register(&Check{ID: "TRS-PRIV-003", Family: "PRIV", Severity: Critical, Effort: 2,
		Title: i18n.T{FR: "Délégation Kerberos sans contrainte hors contrôleurs de domaine", NL: "Onbeperkte Kerberos-delegatie buiten de domeincontrollers", EN: "Unconstrained Kerberos delegation outside domain controllers"},
		Summary: i18n.T{FR: "Un compte en délégation sans contrainte conserve les TGT des comptes qui s'y authentifient. Compromis, il permet d'usurper n'importe qui, y compris un DC forcé à s'y connecter.", NL: "Een account met onbeperkte delegatie bewaart de TGT's van de accounts die zich erbij aanmelden. Eenmaal gecompromitteerd kan het iedereen imiteren, ook een DC die gedwongen wordt verbinding te maken.",
			EN: "An account trusted for unconstrained delegation keeps the TGTs of accounts authenticating to it. Once compromised, it can impersonate anyone, including a DC coerced into connecting."},
		Remediation: i18n.T{FR: "Remplacer par une délégation contrainte ou RBCD limitée aux services nécessaires.", NL: "Vervang door beperkte delegatie of RBCD, beperkt tot de nodige services.", EN: "Replace with constrained delegation or RBCD limited to the required services."},
		Refs:        []string{"MITRE ATT&CK T1558"},
		Run:         privUnconstrained})
	register(&Check{ID: "TRS-PRIV-004", Family: "PRIV", Severity: High, Effort: 2,
		Title: i18n.T{FR: "Délégation contrainte avec transition de protocole", NL: "Beperkte delegatie met protocolovergang", EN: "Constrained delegation with protocol transition"},
		Summary: i18n.T{FR: "Avec TRUSTED_TO_AUTH_FOR_DELEGATION, le compte obtient un ticket au nom de n'importe quel utilisateur vers les SPN de msDS-AllowedToDelegateTo, sans que celui-ci se soit authentifié. Vers un DC, c'est une prise de contrôle du domaine.", NL: "Met TRUSTED_TO_AUTH_FOR_DELEGATION krijgt het account een ticket namens elke gebruiker naar de SPN's in msDS-AllowedToDelegateTo, zonder dat die gebruiker zich aanmeldt. Naar een DC is dat een overname van het domein.",
			EN: "With TRUSTED_TO_AUTH_FOR_DELEGATION, the account gets a ticket as any user to the SPNs in msDS-AllowedToDelegateTo without that user authenticating. Towards a DC, this is a domain takeover."},
		Remediation: i18n.T{FR: "Retirer la transition de protocole si elle n'est pas indispensable, et ne jamais déléguer vers un service de DC.", NL: "Verwijder de protocolovergang tenzij strikt nodig, en delegeer nooit naar een DC-service.", EN: "Remove protocol transition unless strictly needed, and never delegate to a DC service."},
		Run:         privConstrained})
	register(&Check{ID: "TRS-PRIV-005", Family: "PRIV", Severity: High, Effort: 1,
		Title: i18n.T{FR: "Délégation basée sur les ressources (RBCD) sur des objets sensibles", NL: "Resourcegebaseerde beperkte delegatie (RBCD) op gevoelige objecten", EN: "Resource-based constrained delegation (RBCD) on sensitive objects"},
		Summary: i18n.T{FR: "msDS-AllowedToActOnBehalfOfOtherIdentity autorise d'autres comptes à usurper n'importe quel utilisateur auprès de cet objet. Sur un DC ou un serveur de niveau 0, c'est un chemin d'élévation direct.", NL: "msDS-AllowedToActOnBehalfOfOtherIdentity laat andere accounts elke gebruiker imiteren bij dit object. Op een DC of tier-0-server is dat een rechtstreeks escalatiepad.",
			EN: "msDS-AllowedToActOnBehalfOfOtherIdentity allows other accounts to impersonate any user to this object. On a DC or tier-0 server, this is a direct escalation path."},
		Remediation: i18n.T{FR: "Vider l'attribut sauf besoin documenté.", NL: "Wis het kenmerk tenzij er een gedocumenteerde noodzaak is.", EN: "Clear the attribute unless there is a documented need."},
		Run:         privRBCD})
	register(&Check{ID: "TRS-PRIV-006", Family: "PRIV", Severity: Critical, Effort: 1,
		Title: i18n.T{FR: "Droits de réplication (DCSync) accordés hors des groupes attendus", NL: "Replicatierechten (DCSync) toegekend buiten de verwachte groepen", EN: "Replication rights (DCSync) granted outside expected groups"},
		Summary: i18n.T{FR: "DS-Replication-Get-Changes et Get-Changes-All sur la racine du domaine permettent d'extraire le hash de tous les comptes, dont krbtgt.", NL: "DS-Replication-Get-Changes en Get-Changes-All op de domeinroot maken het mogelijk de hash van elk account uit te lezen, ook die van krbtgt.",
			EN: "DS-Replication-Get-Changes and Get-Changes-All on the domain root allow extracting the hash of every account, including krbtgt."},
		Remediation: i18n.T{FR: "Retirer ces droits ; seuls les DC, Administrateurs et le connecteur Entra Connect en ont besoin.", NL: "Verwijder deze rechten; alleen de DC's, Administrators en de Entra Connect-connector hebben ze nodig.", EN: "Remove these rights; only DCs, Administrators and the Entra Connect connector need them."},
		Refs:        []string{"MITRE ATT&CK T1003.006"},
		Run:         privDCSync})
	register(&Check{ID: "TRS-PRIV-007", Family: "PRIV", Severity: Critical, Effort: 1,
		Title: i18n.T{FR: "ACL dangereuses détenues par des groupes larges", NL: "Gevaarlijke ACL's in handen van brede groepen", EN: "Dangerous ACLs held by broad groups"},
		Summary: i18n.T{FR: "Domain Users, Authenticated Users ou Everyone détiennent GenericAll, GenericWrite, WriteDacl, WriteOwner, AllExtendedRights ou le reset de mot de passe sur une OU, une GPO, AdminSDHolder, la racine du domaine ou un groupe privilégié.", NL: "Domain Users, Authenticated Users of Everyone hebben GenericAll, GenericWrite, WriteDacl, WriteOwner, AllExtendedRights of wachtwoordherstel op een OU, een GPO, AdminSDHolder, de domeinroot of een bevoorrechte groep.",
			EN: "Domain Users, Authenticated Users or Everyone hold GenericAll, GenericWrite, WriteDacl, WriteOwner, AllExtendedRights or password reset on an OU, a GPO, AdminSDHolder, the domain root or a privileged group."},
		Remediation: i18n.T{FR: "Supprimer l'ACE et déléguer à un groupe d'administration dédié si le besoin est réel.", NL: "Verwijder de ACE en delegeer aan een aparte beheergroep als de behoefte reëel is.", EN: "Remove the ACE and delegate to a dedicated admin group if the need is real."},
		Run:         privBroadACL})
	register(&Check{ID: "TRS-PRIV-008", Family: "PRIV", Severity: Medium, Effort: 2,
		Title: i18n.T{FR: "Membres des groupes privilégiés (directs et imbriqués)", NL: "Leden van bevoorrechte groepen (rechtstreeks en genest)", EN: "Members of privileged groups (direct and nested)"},
		Summary: i18n.T{FR: "Inventaire des membres effectifs des groupes privilégiés. En défaut si les groupes de niveau 0 comptent trop de comptes, ou contiennent des ordinateurs.", NL: "Inventaris van de effectieve leden van de bevoorrechte groepen. Mislukt als de tier-0-groepen te veel accounts tellen of computers bevatten.",
			EN: "Inventory of the effective members of privileged groups. Fails when tier-0 groups have too many accounts, or contain computers."},
		Remediation: i18n.T{FR: "Réduire les membres au strict nécessaire et utiliser des comptes d'administration dédiés.", NL: "Beperk de leden tot het strikte minimum en gebruik aparte beheerdersaccounts.", EN: "Reduce members to the strict minimum and use dedicated admin accounts."},
		Run:         privMembers})
	register(&Check{ID: "TRS-PRIV-009", Family: "PRIV", Severity: High, Effort: 1,
		Title:       i18n.T{FR: "sIDHistory renseigné", NL: "sIDHistory ingevuld", EN: "sIDHistory populated"},
		Summary:     i18n.T{FR: "Un SID historique donne au compte les droits de l'ancien SID. Hérité d'une migration, il est rarement encore utile et peut cacher des privilèges.", NL: "Een historische SID geeft het account de rechten van de oude SID. Overgeërfd van een migratie, is ze zelden nog nuttig en kan ze bevoegdheden verbergen.", EN: "A historical SID grants the account the rights of the old SID. Inherited from a migration, it is rarely still useful and can hide privileges."},
		Remediation: i18n.T{FR: "Nettoyer sIDHistory une fois la migration terminée.", NL: "Ruim sIDHistory op zodra de migratie is afgerond.", EN: "Clean sIDHistory once the migration is complete."},
		Refs:        []string{"MITRE ATT&CK T1134.005"},
		Run:         privSIDHistory})
	register(&Check{ID: "TRS-PRIV-010", Family: "PRIV", Severity: Medium, Effort: 1,
		Title:       i18n.T{FR: "Quota de création de comptes ordinateur (ms-DS-MachineAccountQuota)", NL: "Quotum voor het aanmaken van computeraccounts (ms-DS-MachineAccountQuota)", EN: "Machine account creation quota (ms-DS-MachineAccountQuota)"},
		Summary:     i18n.T{FR: "Tout utilisateur peut créer des comptes ordinateur, ce qui facilite les attaques RBCD et de relais.", NL: "Elke gebruiker kan computeraccounts aanmaken, wat RBCD- en relay-aanvallen mogelijk maakt.", EN: "Any user can create computer accounts, which enables RBCD and relay attacks."},
		Remediation: i18n.T{FR: "Mettre le quota à 0 et déléguer la jonction au domaine à un groupe dédié.", NL: "Zet het quotum op 0 en delegeer het toevoegen aan het domein aan een aparte groep.", EN: "Set the quota to 0 and delegate domain join to a dedicated group."},
		Run:         privMAQ})
	register(&Check{ID: "TRS-PRIV-011", Family: "PRIV", Severity: Critical, Effort: 1,
		Title: i18n.T{FR: "GPO modifiables par des non-administrateurs et liées à des comptes sensibles", NL: "GPO's die door niet-beheerders kunnen worden gewijzigd en gekoppeld zijn aan gevoelige accounts", EN: "GPOs editable by non-administrators and linked to sensitive accounts"},
		Summary: i18n.T{FR: "Modifier une GPO qui s'applique à des DC ou à des comptes privilégiés permet d'exécuter du code avec leurs droits.", NL: "Wie een GPO kan wijzigen die op DC's of bevoorrechte accounts van toepassing is, kan code uitvoeren met hun rechten.",
			EN: "Editing a GPO that applies to DCs or privileged accounts allows running code with their privileges."},
		Remediation: i18n.T{FR: "Retirer le droit de modification ou dissocier la GPO des OU sensibles.", NL: "Ontneem het wijzigingsrecht of ontkoppel de GPO van gevoelige OU's.", EN: "Remove the edit right or unlink the GPO from sensitive OUs."},
		Run:         privGPOEdit})
}

func privKerberoast(c *Ctx) Outcome {
	var f []Finding
	for _, u := range c.Snap.Users {
		if len(u.SPNs) == 0 || !u.Enabled() || strings.EqualFold(u.SAM, "krbtgt") {
			continue
		}
		sev := Medium
		age := c.Days(u.PwdLastSet)
		if age > c.Opt.PwdOldDays {
			sev = High
		}
		if c.Ix.IsPrivileged(u.DN) {
			sev = Critical

		}
		msg := i18n.F("%d SPN, mot de passe changé il y a %d jours.", "%d SPN, wachtwoord %d dagen geleden gewijzigd.", "%d SPN, password changed %d days ago.", len(u.SPNs), age)
		if c.Ix.IsPrivileged(u.DN) {
			msg.FR += " Compte privilégié."
			msg.NL += " Bevoorrecht account."
			msg.EN += " Privileged account."
		}
		f = append(f, Finding{Object: u.SAM, DN: u.DN, Severity: sev, Message: msg,
			Evidence: []Evidence{ev(u.DN, "servicePrincipalName", strings.Join(u.SPNs, "; ")), ev(u.DN, "pwdLastSet", date(u.PwdLastSet))},
			Remediation: fmt.Sprintf("# Préférer un gMSA ; à défaut, mot de passe aléatoire de 25+ caractères\nSet-ADAccountPassword -Identity %s -Reset\nSet-ADUser -Identity %s -ServicePrincipalNames @{Remove=%s}",
				ps(u.SAM), ps(u.SAM), ps(u.SPNs[0]))})
	}
	return fail(f)
}

func privASREP(c *Ctx) Outcome {
	var f []Finding
	for _, u := range c.Snap.Users {
		if !u.Has(model.UACDontReqPreauth) || !u.Enabled() {
			continue
		}
		sev := High
		if c.Ix.IsPrivileged(u.DN) {
			sev = Critical
		}
		f = append(f, Finding{Object: u.SAM, DN: u.DN, Severity: sev,
			Message:     i18n.T{FR: "DONT_REQ_PREAUTH (0x400000) positionné.", NL: "DONT_REQ_PREAUTH (0x400000) is ingesteld.", EN: "DONT_REQ_PREAUTH (0x400000) is set."},
			Evidence:    []Evidence{uacEv(&u.Account)},
			Remediation: fmt.Sprintf("Set-ADAccountControl -Identity %s -DoesNotRequirePreAuth $false", ps(u.SAM))})
	}
	return fail(f)
}

func privUnconstrained(c *Ctx) Outcome {
	var f []Finding
	add := func(a *model.Account, kind i18n.T) {
		f = append(f, Finding{Object: a.SAM, DN: a.DN,
			Message: i18n.T{FR: "TRUSTED_FOR_DELEGATION (0x80000) sur un " + kind.FR + " qui n'est pas un DC.",
				NL: "TRUSTED_FOR_DELEGATION (0x80000) op een " + kind.NL + " die geen DC is.",
				EN: "TRUSTED_FOR_DELEGATION (0x80000) on a " + kind.EN + " that is not a DC."},
			Evidence:    []Evidence{uacEv(a)},
			Remediation: fmt.Sprintf("Set-ADAccountControl -Identity %s -TrustedForDelegation $false", ps(a.SAM))})
	}
	for _, pc := range c.Snap.Computers {
		if pc.Has(model.UACTrustedForDeleg) && !pc.IsDC() && pc.Enabled() {
			add(&pc.Account, i18n.T{FR: "ordinateur", NL: "computer", EN: "computer"})
		}
	}
	for _, u := range c.Snap.Users {
		if u.Has(model.UACTrustedForDeleg) && u.Enabled() {
			add(&u.Account, i18n.T{FR: "compte utilisateur", NL: "gebruikersaccount", EN: "user account"})
		}
	}
	return fail(f)
}

// dcSPN reports whether an SPN targets a domain controller.
func (c *Ctx) dcSPN(spn string) (string, bool) {
	_, host, _ := strings.Cut(spn, "/")
	host, _, _ = strings.Cut(host, ":")
	host = strings.ToLower(host)
	for _, pc := range c.Snap.Computers {
		if !pc.IsDC() {
			continue
		}
		short := strings.ToLower(strings.TrimSuffix(pc.SAM, "$"))
		if host == strings.ToLower(pc.DNSHostName) || host == short {
			return pc.SAM, true
		}
	}
	return "", false
}

func privConstrained(c *Ctx) Outcome {
	var f []Finding
	check := func(a *model.Account) {
		if len(a.AllowedToDelegateTo) == 0 || !a.Enabled() {
			return
		}
		pt := a.Has(model.UACTrustedToAuthForDel)
		var dcTargets []string
		for _, s := range a.AllowedToDelegateTo {
			if dc, ok := c.dcSPN(s); ok {
				dcTargets = append(dcTargets, s+" → "+dc)
			}
		}
		if !pt && len(dcTargets) == 0 {
			return
		}
		sev := High
		msg := i18n.T{FR: "Transition de protocole activée.", NL: "Protocolovergang ingeschakeld.", EN: "Protocol transition enabled."}
		if len(dcTargets) > 0 {
			sev = Critical
			msg = i18n.F("Délégation vers un service de contrôleur de domaine : %s.", "Delegatie naar een service van een domeincontroller: %s.", "Delegation to a domain controller service: %s.", strings.Join(dcTargets, ", "))
			if pt {
				msg.FR += " Transition de protocole activée."
				msg.NL += " Protocolovergang ingeschakeld."
				msg.EN += " Protocol transition enabled."
			}
		}
		f = append(f, Finding{Object: a.SAM, DN: a.DN, Severity: sev, Message: msg,
			Evidence: []Evidence{uacEv(a), ev(a.DN, "msDS-AllowedToDelegateTo", strings.Join(a.AllowedToDelegateTo, "; "))},
			Remediation: fmt.Sprintf("Set-ADAccountControl -Identity %s -TrustedToAuthForDelegation $false\nSet-ADObject -Identity %s -Clear 'msDS-AllowedToDelegateTo'",
				ps(a.SAM), ps(a.DN))})
	}
	for _, pc := range c.Snap.Computers {
		if !pc.IsDC() {
			check(&pc.Account)
		}
	}
	for _, u := range c.Snap.Users {
		check(&u.Account)
	}
	return fail(f)
}

func (c *Ctx) sensitive(a *model.Account, comp *model.Computer) bool {
	if comp != nil && comp.IsDC() {
		return true
	}
	return c.Ix.IsPrivileged(a.DN) || strings.EqualFold(a.SAM, "krbtgt") || strings.EqualFold(a.SAM, "AZUREADSSOACC$")
}

func privRBCD(c *Ctx) Outcome {
	var f []Finding
	check := func(a *model.Account, comp *model.Computer) {
		if len(a.RBCD) == 0 {
			return
		}
		sd := c.SD(a.DN+"#rbcd", a.RBCD)
		var who []string
		if sd != nil {
			for _, x := range sd.DACL {
				if x.Allow() {
					who = append(who, c.principalLabel(string(x.SID)))
				}
			}
		}
		sev := Medium
		if c.sensitive(a, comp) {
			sev = Critical
		}
		f = append(f, Finding{Object: a.SAM, DN: a.DN, Severity: sev,
			Message:     i18n.F("Comptes autorisés à usurper des utilisateurs auprès de cet objet : %s.", "Accounts die gebruikers bij dit object mogen imiteren: %s.", "Accounts allowed to impersonate users to this object: %s.", strings.Join(who, ", ")),
			Evidence:    []Evidence{ev(a.DN, "msDS-AllowedToActOnBehalfOfOtherIdentity", strings.Join(who, "; "))},
			Remediation: fmt.Sprintf("Set-ADObject -Identity %s -Clear 'msDS-AllowedToActOnBehalfOfOtherIdentity'", ps(a.DN))})
	}
	for _, pc := range c.Snap.Computers {
		check(&pc.Account, pc)
	}
	for _, u := range c.Snap.Users {
		check(&u.Account, nil)
	}
	return fail(f)
}

// connectorSID reports whether sid is an Entra Connect / Cloud Sync account (HYB-002 handles it).
func (c *Ctx) connectorSID(sid string) bool {
	p := c.Ix.BySID(sid)
	return p != nil && isConnector(p.SAM)
}

func isConnector(sam string) bool {
	s := strings.ToUpper(sam)
	return strings.HasPrefix(s, "MSOL_") || strings.HasPrefix(s, "SYNC_") || strings.HasPrefix(s, "AAD_") ||
		strings.HasPrefix(s, "ADSYNCMSA") || strings.HasPrefix(s, "PROVAGENTGMSA") || strings.HasPrefix(s, "PGMSA")
}

// Replicators returns SIDs holding both replication rights on the domain root.
func (c *Ctx) Replicators() (map[string][2]bool, bool) {
	sd := c.SD(c.Snap.Domain.DN, c.Snap.Domain.SD)
	if sd == nil {
		return nil, false
	}
	out := map[string][2]bool{}
	for _, a := range sd.DACL {
		g, all := secdesc.Replication(a)
		if !g && !all {
			continue
		}
		v := out[string(a.SID)]
		v[0] = v[0] || g
		v[1] = v[1] || all
		out[string(a.SID)] = v
	}
	return out, true
}

func (c *Ctx) expectedReplicator(sid string) bool {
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

func privDCSync(c *Ctx) Outcome {
	reps, ok := c.Replicators()
	if !ok {
		return notEvaluable(noteSD)
	}
	var f []Finding
	var sids []string
	for s := range reps {
		sids = append(sids, s)
	}
	sort.Strings(sids)
	for _, sid := range sids {
		r := reps[sid]
		if !r[0] || !r[1] || c.expectedReplicator(sid) || c.connectorSID(sid) {
			continue
		}
		name := c.principalLabel(sid)
		f = append(f, Finding{Object: name, DN: c.Snap.Domain.DN,
			Message:     i18n.F("%s peut répliquer les secrets du domaine (DCSync).", "%s kan de geheimen van het domein repliceren (DCSync).", "%s can replicate domain secrets (DCSync).", name),
			Evidence:    []Evidence{ev(c.Snap.Domain.DN, "nTSecurityDescriptor", fmt.Sprintf("Allow %s DS-Replication-Get-Changes + Get-Changes-All", sid))},
			Remediation: removeACEScript(c.Snap.Domain.DN, sid)})
	}
	return fail(f)
}

// target is an object whose ACL is checked by PRIV-007.
type target struct {
	dn, label, kind string
	sd              []byte
	sev             Severity
}

func (c *Ctx) aclTargets() []target {
	var ts []target
	ts = append(ts, target{c.Snap.Domain.DN, c.Snap.Domain.DNSName, "domain", c.Snap.Domain.SD, Critical})
	if c.Snap.AdminSDHolder != nil {
		ts = append(ts, target{c.Snap.AdminSDHolder.DN, "AdminSDHolder", "adminsdholder", c.Snap.AdminSDHolder.SD, Critical})
	}
	privGroups := map[string]bool{}
	for _, g := range c.Ix.PrivilegedGroups() {
		privGroups[model.NormDN(g.Principal.DN)] = true
	}
	for _, g := range c.Snap.Groups {
		k := model.NormDN(g.DN)
		if privGroups[k] {
			ts = append(ts, target{g.DN, g.SAM, "group", g.SD, Critical})
			continue
		}
		// Groups nested in a privileged group are as sensitive.
		for _, pg := range c.Ix.GroupsOf(g.DN) {
			if privGroups[pg] {
				ts = append(ts, target{g.DN, g.SAM, "group", g.SD, Critical})
				break
			}
		}
	}
	for _, o := range c.Snap.OUs {
		ts = append(ts, target{o.DN, o.Name, "ou", o.SD, High})
	}
	for _, g := range c.Snap.GPOs {
		ts = append(ts, target{g.DN, g.DisplayName, "gpo", g.SD, High})
	}
	return ts
}

// BroadACE is a dangerous ACE held by a broad group (used by paths too).
type BroadACE struct {
	Target, Label, Kind string
	SID                 string
	Rights              []secdesc.Right
	Severity            Severity
}

// BroadACEs lists dangerous ACEs held by broad principals on sensitive objects.
func (c *Ctx) BroadACEs() ([]BroadACE, bool) {
	var out []BroadACE
	seenSD := false
	for _, t := range c.aclTargets() {
		sd := c.SD(t.dn, t.sd)
		if sd == nil {
			continue
		}
		seenSD = true
		per := map[string][]secdesc.Right{}
		var order []string
		for _, a := range sd.DACL {
			if !c.Ix.Broad(string(a.SID)) {
				continue
			}
			rs := secdesc.Dangerous(a)
			if t.kind == "ou" || t.kind == "domain" {
				rs = filterRights(rs, func(r secdesc.Right) bool { return r != secdesc.CreateChild })
			}
			// Replication rights are PRIV-006's business.
			rs = filterRights(rs, func(r secdesc.Right) bool {
				return r != secdesc.DCSyncGetChanges && r != secdesc.DCSyncGetChangesAll
			})
			if len(rs) == 0 {
				continue
			}
			if _, ok := per[string(a.SID)]; !ok {
				order = append(order, string(a.SID))
			}
			per[string(a.SID)] = append(per[string(a.SID)], rs...)
		}
		for _, sid := range order {
			out = append(out, BroadACE{Target: t.dn, Label: t.label, Kind: t.kind, SID: sid, Rights: dedupRights(per[sid]), Severity: t.sev})
		}
	}
	// Owner of sensitive objects being a broad group is as bad as WriteDacl.
	return out, seenSD
}

func filterRights(rs []secdesc.Right, keep func(secdesc.Right) bool) []secdesc.Right {
	var out []secdesc.Right
	for _, r := range rs {
		if keep(r) {
			out = append(out, r)
		}
	}
	return out
}

func dedupRights(rs []secdesc.Right) []secdesc.Right {
	seen := map[secdesc.Right]bool{}
	var out []secdesc.Right
	for _, r := range rs {
		if !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	return out
}

func kindLabel(kind string) i18n.T {
	switch kind {
	case "domain":
		return i18n.T{FR: "la racine du domaine", NL: "de domeinroot", EN: "the domain root"}
	case "adminsdholder":
		return i18n.T{FR: "AdminSDHolder", NL: "AdminSDHolder", EN: "AdminSDHolder"}
	case "group":
		return i18n.T{FR: "le groupe privilégié", NL: "de bevoorrechte groep", EN: "the privileged group"}
	case "ou":
		return i18n.T{FR: "l'OU", NL: "de OU", EN: "the OU"}
	case "gpo":
		return i18n.T{FR: "la GPO", NL: "de GPO", EN: "the GPO"}
	}
	return i18n.Same(kind)
}

func privBroadACL(c *Ctx) Outcome {
	aces, ok := c.BroadACEs()
	if !ok {
		return notEvaluable(noteSD)
	}
	var f []Finding
	for _, a := range aces {
		name := c.Ix.Name(a.SID, "fr")
		nameEN := c.Ix.Name(a.SID, "en")
		k := kindLabel(a.Kind)
		f = append(f, Finding{Object: a.Label, DN: a.Target, Severity: a.Severity,
			Message: i18n.T{FR: fmt.Sprintf("%s détient %s sur %s « %s ».", name, rightsString(a.Rights), k.FR, a.Label),
				NL: fmt.Sprintf("%s heeft %s op %s \"%s\".", nameEN, rightsString(a.Rights), k.NL, a.Label),
				EN: fmt.Sprintf("%s holds %s on %s \"%s\".", nameEN, rightsString(a.Rights), k.EN, a.Label)},
			Evidence:    []Evidence{ev(a.Target, "nTSecurityDescriptor", fmt.Sprintf("Allow %s %s", a.SID, rightsString(a.Rights)))},
			Remediation: removeACEScript(a.Target, a.SID)})
	}
	return fail(f)
}

func privMembers(c *Ctx) Outcome {
	var f []Finding
	failed := false
	tier0 := map[string]bool{}
	for _, g := range c.Ix.PrivilegedGroups() {
		members := c.Ix.MembersOf(g.Principal.DN)
		if len(members) == 0 {
			continue
		}
		var names []string
		var computers []string
		enabled := 0
		for _, m := range members {
			n := m.Name()
			if len(m.Via) > 0 {
				n += " (via " + strings.Join(m.Via, " → ") + ")"
			}
			if !m.Enabled {
				n += " [désactivé/disabled]"
			} else {
				enabled++
			}
			names = append(names, n)
			if m.Kind == "computer" {
				computers = append(computers, m.Name())
			}
			if g.Tier0 && m.Enabled && m.Kind == "user" {
				tier0[model.NormDN(m.DN)] = true
			}
		}
		sev := Info
		msg := i18n.F("%d membre(s) effectif(s), dont %d actif(s).", "%d effectieve leden, %d ingeschakeld.", "%d effective member(s), %d enabled.", len(members), enabled)
		if len(computers) > 0 && g.Tier0 {
			sev, failed = High, true
			msg.NL += " Computers als lid: " + strings.Join(computers, ", ") + "."
			msg.FR += " Ordinateurs membres : " + strings.Join(computers, ", ") + "."
			msg.EN += " Computer members: " + strings.Join(computers, ", ") + "."
		}
		f = append(f, Finding{Object: g.Label, DN: g.Principal.DN, Severity: sev, Message: msg,
			Evidence:    []Evidence{ev(g.Principal.DN, "member (récursif/recursive)", strings.Join(names, "; "))},
			Remediation: fmt.Sprintf("Get-ADGroupMember -Identity %s -Recursive | Select-Object SamAccountName, objectClass", ps(g.Principal.SID))})
	}
	if len(tier0) > c.Opt.MaxTier0 {
		failed = true
		f = append(f, Finding{Object: "Tier 0", Severity: Medium,
			Message: i18n.F("%d comptes utilisateurs actifs ont des droits d'administration du domaine (seuil : %d).", "%d ingeschakelde gebruikersaccounts hebben domeinbeheerdersrechten (drempel: %d).",
				"%d enabled user accounts have domain admin rights (threshold: %d).", len(tier0), c.Opt.MaxTier0)})
	}
	if failed {
		return Outcome{Status: Fail, Findings: f}
	}
	return info(f, i18n.T{})
}

func privSIDHistory(c *Ctx) Outcome {
	var f []Finding
	check := func(a *model.Account) {
		if len(a.SIDHistory) == 0 {
			return
		}
		sev := High
		for _, s := range a.SIDHistory {
			sid := secdesc.SID(s)
			// Same-domain SID or privileged RID in the history: escalation.
			if sid.Domain() == c.Ix.DomainSID || sid.RID() == secdesc.RIDDomainAdmins || sid.RID() == secdesc.RIDEnterpriseAdmins || sid == secdesc.BuiltinAdmins {
				sev = Critical
			}
		}
		var rm []string
		for _, s := range a.SIDHistory {
			rm = append(rm, ps(s))
		}
		f = append(f, Finding{Object: a.SAM, DN: a.DN, Severity: sev,
			Message:     i18n.F("%d SID historique(s).", "%d historische SID('s).", "%d historical SID(s).", len(a.SIDHistory)),
			Evidence:    []Evidence{ev(a.DN, "sIDHistory", strings.Join(a.SIDHistory, "; "))},
			Remediation: fmt.Sprintf("Set-ADUser -Identity %s -Remove @{sIDHistory=%s}", ps(a.DN), strings.Join(rm, ","))})
	}
	for _, u := range c.Snap.Users {
		check(&u.Account)
	}
	for _, pc := range c.Snap.Computers {
		check(&pc.Account)
	}
	return fail(f)
}

func privMAQ(c *Ctx) Outcome {
	q := c.Snap.Domain.MachineAccountQuota
	if q == nil {
		return notEvaluable(i18n.T{FR: "Attribut ms-DS-MachineAccountQuota non lu.", NL: "Kenmerk ms-DS-MachineAccountQuota niet gelezen.", EN: "ms-DS-MachineAccountQuota attribute not read."})
	}
	if *q <= 0 {
		return pass()
	}
	return fail([]Finding{{Object: c.Snap.Domain.DNSName, DN: c.Snap.Domain.DN,
		Message:     i18n.F("Chaque utilisateur peut créer %d comptes ordinateur.", "Elke gebruiker kan %d computeraccounts aanmaken.", "Each user can create %d computer accounts.", *q),
		Evidence:    []Evidence{ev(c.Snap.Domain.DN, "ms-DS-MachineAccountQuota", *q)},
		Remediation: fmt.Sprintf("Set-ADDomain -Identity %s -Replace @{'ms-DS-MachineAccountQuota'=0}", ps(c.Snap.Domain.DNSName))}})
}

// SensitiveContainers returns the containers (domain root, OUs) that hold
// privileged accounts or DCs, with a short description.
func (c *Ctx) SensitiveContainers() map[string][]string {
	out := map[string][]string{}
	add := func(dn, what string) {
		for p := model.Parent(dn); p != ""; p = model.Parent(p) {
			k := model.NormDN(p)
			if len(out[k]) < 5 {
				out[k] = append(out[k], what)
			}
			if model.SameDN(p, c.Snap.Domain.DN) {
				break
			}
		}
	}
	for _, pc := range c.Snap.Computers {
		if pc.IsDC() {
			add(pc.DN, pc.SAM+" (DC)")
		}
	}
	for _, u := range c.Snap.Users {
		if u.Enabled() && c.Ix.IsPrivileged(u.DN) {
			add(u.DN, u.SAM)
		}
	}
	// The Entra Connect server is a tier-0 asset (HYB-003).
	for _, name := range c.EntraConnectServers() {
		for _, pc := range c.Snap.Computers {
			if strings.EqualFold(strings.TrimSuffix(pc.SAM, "$"), name) {
				add(pc.DN, pc.SAM+" (Entra Connect)")
			}
		}
	}
	return out
}

// GPOEditors returns non-admin principals able to modify each GPO.
func (c *Ctx) GPOEditors(g *model.GPO) ([]string, bool) {
	sd := c.SD(g.DN, g.SD)
	if sd == nil {
		return nil, false
	}
	var out []string
	seen := map[string]bool{}
	if sd.Owner != "" && !c.Ix.AdminSID(string(sd.Owner)) && !seen[string(sd.Owner)] {
		seen[string(sd.Owner)] = true
		out = append(out, string(sd.Owner))
	}
	for _, a := range sd.DACL {
		sid := string(a.SID)
		if seen[sid] || c.Ix.AdminSID(sid) || c.connectorSID(sid) {
			continue
		}
		if secdesc.Modify(secdesc.Dangerous(a)) {
			seen[sid] = true
			out = append(out, sid)
		}
	}
	return out, true
}

func privGPOEdit(c *Ctx) Outcome {
	links := gporesolve.LinkedTo(c.Ix)
	sens := c.SensitiveContainers()
	var f []Finding
	anySD := false
	for _, g := range c.Snap.GPOs {
		eds, ok := c.GPOEditors(g)
		if ok {
			anySD = true
		}
		if len(eds) == 0 {
			continue
		}
		var where []string
		for _, l := range links[strings.ToUpper(g.GUID)] {
			if l.Disabled {
				continue
			}
			if who, ok := sens[model.NormDN(l.Container)]; ok {
				where = append(where, fmt.Sprintf("%s [%s]", model.CN(l.Container), strings.Join(who, ", ")))
			}
		}
		if len(where) == 0 {
			continue
		}
		var names []string
		for _, s := range eds {
			names = append(names, c.principalLabel(s))
		}
		rem := ""
		for _, s := range eds {
			rem += removeACEScript(g.DN, s) + "\n"
		}
		f = append(f, Finding{Object: g.DisplayName, DN: g.DN,
			Message: i18n.F("Modifiable par %s ; liée à : %s.", "Wijzigbaar door %s; gekoppeld aan: %s.", "Editable by %s; linked to: %s.", strings.Join(names, ", "), strings.Join(where, "; ")),
			Evidence: []Evidence{ev(g.DN, "nTSecurityDescriptor", "Write: "+strings.Join(eds, "; ")),
				ev(g.DN, "gPLink (containers)", strings.Join(where, "; "))},
			Remediation: strings.TrimSpace(rem)})
	}
	if !anySD && len(c.Snap.GPOs) > 0 {
		return notEvaluable(noteSD)
	}
	return fail(f)
}

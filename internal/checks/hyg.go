package checks

import (
	"fmt"
	"sort"
	"strings"

	"github.com/maxb1906/trousseau/internal/i18n"
	"github.com/maxb1906/trousseau/internal/model"
	"github.com/maxb1906/trousseau/internal/secdesc"
)

func init() {
	register(&Check{ID: "TRS-HYG-001", Family: "HYG", Severity: High, Effort: 1,
		Title:       i18n.T{FR: "Comptes d'administration dormants", NL: "Slapende beheerdersaccounts", EN: "Dormant administrative accounts"},
		Summary:     i18n.T{FR: "Des comptes privilégiés actifs ne se sont pas connectés depuis longtemps : ce sont des cibles faciles, rarement surveillées.", NL: "Ingeschakelde bevoorrechte accounts hebben zich al lang niet aangemeld: makkelijke doelwitten, zelden bewaakt.", EN: "Enabled privileged accounts have not logged on for a long time: easy targets, rarely monitored."},
		Remediation: i18n.T{FR: "Désactiver puis supprimer les comptes inutiles, retirer les droits sinon.", NL: "Schakel overbodige accounts uit en verwijder ze daarna, of ontneem ze anders hun rechten.", EN: "Disable then delete unneeded accounts, otherwise remove their rights."},
		Run:         hygDormantAdmins})
	register(&Check{ID: "TRS-HYG-002", Family: "HYG", Severity: Medium, Effort: 2,
		Title:       i18n.T{FR: "Mots de passe qui n'expirent jamais", NL: "Wachtwoorden die nooit verlopen", EN: "Passwords that never expire"},
		Summary:     i18n.T{FR: "DONT_EXPIRE_PASSWORD laisse un mot de passe indéfiniment valide. Les comptes du connecteur Entra Connect sont exclus (gérés par l'outil).", NL: "DONT_EXPIRE_PASSWORD laat een wachtwoord onbeperkt geldig. De connectoraccounts van Entra Connect zijn uitgesloten (beheerd door de tool).", EN: "DONT_EXPIRE_PASSWORD leaves a password valid forever. Entra Connect connector accounts are excluded (managed by the tool)."},
		Remediation: i18n.T{FR: "Retirer l'indicateur, ou convertir les comptes de service en gMSA.", NL: "Verwijder de vlag, of zet serviceaccounts om naar gMSA.", EN: "Remove the flag, or convert service accounts to gMSA."},
		Run:         hygNeverExpire})
	register(&Check{ID: "TRS-HYG-003", Family: "HYG", Severity: High, Effort: 1,
		Title:       i18n.T{FR: "Comptes autorisés sans mot de passe (PASSWD_NOTREQD)", NL: "Accounts toegestaan zonder wachtwoord (PASSWD_NOTREQD)", EN: "Accounts allowed without a password (PASSWD_NOTREQD)"},
		Summary:     i18n.T{FR: "PASSWD_NOTREQD permet de définir un mot de passe vide, quelle que soit la politique.", NL: "PASSWD_NOTREQD laat een leeg wachtwoord toe, ongeacht het beleid.", EN: "PASSWD_NOTREQD allows an empty password regardless of the policy."},
		Remediation: i18n.T{FR: "Retirer l'indicateur et vérifier que le mot de passe n'est pas vide.", NL: "Verwijder de vlag en controleer dat het wachtwoord niet leeg is.", EN: "Remove the flag and make sure the password is not empty."},
		Run:         hygPasswdNotReqd})
	register(&Check{ID: "TRS-HYG-004", Family: "HYG", Severity: High, Effort: 2,
		Title:       i18n.T{FR: "Mots de passe anciens sur les comptes privilégiés et de service", NL: "Oude wachtwoorden op bevoorrechte en serviceaccounts", EN: "Old passwords on privileged and service accounts"},
		Summary:     i18n.T{FR: "Un mot de passe non changé depuis plus d'un an a eu le temps de fuiter ou d'être cassé.", NL: "Een wachtwoord dat al meer dan een jaar niet is gewijzigd, heeft tijd gehad om uit te lekken of gekraakt te worden.", EN: "A password unchanged for more than a year has had time to leak or be cracked."},
		Remediation: i18n.T{FR: "Renouveler les mots de passe (gMSA pour les comptes de service).", NL: "Vernieuw de wachtwoorden (gMSA voor serviceaccounts).", EN: "Rotate the passwords (gMSA for service accounts)."},
		Run:         hygOldPasswords})
	register(&Check{ID: "TRS-HYG-005", Family: "HYG", Severity: High, Effort: 2,
		Title:       i18n.T{FR: "Mot de passe du compte krbtgt non renouvelé", NL: "Wachtwoord van het krbtgt-account niet vernieuwd", EN: "krbtgt password not rotated"},
		Summary:     i18n.T{FR: "La clé krbtgt signe tous les tickets Kerberos ; tant qu'elle n'est pas renouvelée, un « golden ticket » volé reste valide.", NL: "De krbtgt-sleutel ondertekent alle Kerberos-tickets; zolang hij niet is vernieuwd, blijft een gestolen golden ticket geldig.", EN: "The krbtgt key signs every Kerberos ticket; until it is rotated, a stolen golden ticket remains valid."},
		Remediation: i18n.T{FR: "Réinitialiser deux fois, en laissant la réplication se faire entre les deux (script Microsoft New-KrbtgtKeys.ps1).", NL: "Stel hem twee keer opnieuw in en laat de replicatie daartussen voltooien (Microsoft-script New-KrbtgtKeys.ps1).", EN: "Reset it twice, letting replication complete in between (Microsoft New-KrbtgtKeys.ps1 script)."},
		Refs:        []string{"MITRE ATT&CK T1558.001"},
		Run:         hygKrbtgt})
	register(&Check{ID: "TRS-HYG-006", Family: "HYG", Severity: High, Effort: 1,
		Title:       i18n.T{FR: "Politique de mot de passe du domaine faible", NL: "Zwak wachtwoordbeleid van het domein", EN: "Weak domain password policy"},
		Summary:     i18n.T{FR: "Longueur minimale, historique, verrouillage et chiffrement réversible, lus sur la racine du domaine et dans la Default Domain Policy.", NL: "Minimale lengte, geschiedenis, vergrendeling en omkeerbare versleuteling, gelezen op de domeinroot en in de Default Domain Policy.", EN: "Minimum length, history, lockout and reversible encryption, read on the domain root and in the Default Domain Policy."},
		Remediation: i18n.T{FR: "Renforcer la politique (14 caractères conseillés, verrouillage à 10 essais).", NL: "Versterk het beleid (14 tekens aangeraden, vergrendeling na 10 pogingen).", EN: "Strengthen the policy (14 characters advised, lockout at 10 attempts)."},
		Run:         hygPasswordPolicy})
	register(&Check{ID: "TRS-HYG-007", Family: "HYG", Severity: Medium, Effort: 1,
		Title:       i18n.T{FR: "Politiques de mot de passe affinées (PSO)", NL: "Verfijnd wachtwoordbeleid (PSO)", EN: "Fine-grained password policies (PSO)"},
		Summary:     i18n.T{FR: "Les PSO peuvent assouplir la politique pour certains comptes. Elles sont en général illisibles pour un utilisateur standard.", NL: "PSO's kunnen het beleid voor bepaalde accounts versoepelen. Ze zijn meestal onleesbaar voor een standaardgebruiker.", EN: "PSOs can weaken the policy for some accounts. They are usually unreadable for a standard user."},
		Remediation: i18n.T{FR: "Relancer avec un compte d'administration pour évaluer, ou vérifier avec Get-ADFineGrainedPasswordPolicy.", NL: "Voer opnieuw uit met een beheerdersaccount om te evalueren, of controleer met Get-ADFineGrainedPasswordPolicy.", EN: "Run again with an admin account to evaluate, or check with Get-ADFineGrainedPasswordPolicy."},
		Run:         hygPSO})
	register(&Check{ID: "TRS-HYG-008", Family: "HYG", Severity: High, Effort: 3,
		Title:       i18n.T{FR: "Systèmes d'exploitation obsolètes encore actifs", NL: "Verouderde besturingssystemen nog actief", EN: "Obsolete operating systems still active"},
		Summary:     i18n.T{FR: "Windows 7/8.1 et Server 2008/2012/2012 R2 ne reçoivent plus de correctifs de sécurité.", NL: "Windows 7/8.1 en Server 2008/2012/2012 R2 krijgen geen beveiligingsupdates meer.", EN: "Windows 7/8.1 and Server 2008/2012/2012 R2 no longer receive security updates."},
		Remediation: i18n.T{FR: "Migrer ou isoler ces machines.", NL: "Migreer of isoleer deze computers.", EN: "Migrate or isolate these machines."},
		Run:         hygObsoleteOS})
	register(&Check{ID: "TRS-HYG-009", Family: "HYG", Severity: Medium, Effort: 1,
		Title:       i18n.T{FR: "Ordinateurs dormants et comptes désactivés dans des groupes privilégiés", NL: "Slapende computers en uitgeschakelde accounts in bevoorrechte groepen", EN: "Dormant computers and disabled accounts in privileged groups"},
		Summary:     i18n.T{FR: "Des comptes inutilisés gardent leurs droits ; réactivés par un attaquant, ils passent inaperçus.", NL: "Ongebruikte accounts behouden hun rechten; heractiveert een aanvaller ze, dan valt dat niet op.", EN: "Unused accounts keep their rights; re-enabled by an attacker, they go unnoticed."},
		Remediation: i18n.T{FR: "Désactiver les ordinateurs dormants et retirer les comptes désactivés des groupes privilégiés.", NL: "Schakel slapende computers uit en haal uitgeschakelde accounts uit de bevoorrechte groepen.", EN: "Disable dormant computers and remove disabled accounts from privileged groups."},
		Run:         hygDormantObjects})
	register(&Check{ID: "TRS-HYG-010", Family: "HYG", Severity: Medium, Effort: 2,
		Title:       i18n.T{FR: "Comptes d'administration hors du groupe Protected Users", NL: "Beheerdersaccounts buiten de groep Protected Users", EN: "Admin accounts outside the Protected Users group"},
		Summary:     i18n.T{FR: "Protected Users interdit NTLM, la délégation et la mise en cache des identifiants pour ses membres.", NL: "Protected Users verbiedt NTLM, delegatie en het cachen van aanmeldgegevens voor de leden.", EN: "Protected Users forbids NTLM, delegation and credential caching for its members."},
		Remediation: i18n.T{FR: "Ajouter les comptes d'administration nominatifs (après test), en gardant un compte de secours hors du groupe.", NL: "Voeg de benoemde beheerdersaccounts toe (na testen) en houd één noodaccount buiten de groep.", EN: "Add named admin accounts (after testing), keeping one break-glass account outside the group."},
		Run:         hygProtectedUsers})
	register(&Check{ID: "TRS-HYG-011", Family: "HYG", Severity: Medium, Effort: 2,
		Title:       i18n.T{FR: "Couverture LAPS des ordinateurs", NL: "LAPS-dekking van de computers", EN: "LAPS coverage of computers"},
		Summary:     i18n.T{FR: "Sans LAPS, le mot de passe administrateur local est souvent identique partout. Seule la présence de la date d'expiration est lue, jamais le mot de passe.", NL: "Zonder LAPS is het wachtwoord van de lokale beheerder vaak overal hetzelfde. Alleen de vervaldatum wordt gelezen, nooit het wachtwoord.", EN: "Without LAPS, the local administrator password is often the same everywhere. Only the expiration date is read, never the password."},
		Remediation: i18n.T{FR: "Déployer Windows LAPS par GPO sur les OU concernées.", NL: "Rol Windows LAPS uit via GPO op de betreffende OU's.", EN: "Deploy Windows LAPS by GPO on the relevant OUs."},
		Run:         hygLAPS})
	register(&Check{ID: "TRS-HYG-012", Family: "HYG", Severity: Medium, Effort: 3,
		Title:       i18n.T{FR: "Niveaux fonctionnels et Corbeille AD", NL: "Functionele niveaus en AD-prullenbak", EN: "Functional levels and AD Recycle Bin"},
		Summary:     i18n.T{FR: "Un niveau fonctionnel ancien prive de protections récentes ; sans Corbeille, une suppression est difficile à annuler.", NL: "Een oud functioneel niveau mist recente beschermingen; zonder prullenbak is een verwijdering moeilijk ongedaan te maken.", EN: "An old functional level lacks recent protections; without the Recycle Bin, a deletion is hard to undo."},
		Remediation: i18n.T{FR: "Relever les niveaux fonctionnels une fois les anciens DC retirés, activer la Corbeille.", NL: "Verhoog de functionele niveaus zodra de oude DC's buiten gebruik zijn, en schakel de prullenbak in.", EN: "Raise functional levels once old DCs are retired, enable the Recycle Bin."},
		Run:         hygFunctional})
	register(&Check{ID: "TRS-HYG-013", Family: "HYG", Severity: High, Effort: 2,
		Title:       i18n.T{FR: "Approbations : sens, transitivité, filtrage SID", NL: "Vertrouwensrelaties: richting, transitiviteit, SID-filtering", EN: "Trusts: direction, transitivity, SID filtering"},
		Summary:     i18n.T{FR: "Une approbation sans filtrage SID ou avec délégation de TGT permet à l'autre domaine d'obtenir des droits ici.", NL: "Een vertrouwensrelatie zonder SID-filtering of met TGT-delegatie laat het andere domein hier rechten verkrijgen.", EN: "A trust without SID filtering or with TGT delegation lets the other domain obtain rights here."},
		Remediation: i18n.T{FR: "Activer la quarantaine (filtrage SID) sur les approbations externes, retirer celles qui sont inutiles.", NL: "Schakel quarantaine (SID-filtering) in op externe vertrouwensrelaties en verwijder overbodige.", EN: "Enable quarantine (SID filtering) on external trusts, remove unneeded ones."},
		Run:         hygTrusts})
	register(&Check{ID: "TRS-HYG-014", Family: "HYG", Severity: High, Effort: 1,
		Title:       i18n.T{FR: "« Accès compatible pré-Windows 2000 » ouvert à Everyone ou Anonymous", NL: "\"Pre-Windows 2000 Compatible Access\" open voor Everyone of Anonymous", EN: "\"Pre-Windows 2000 Compatible Access\" open to Everyone or Anonymous"},
		Summary:     i18n.T{FR: "Ce groupe donne un accès en lecture étendu à l'annuaire ; avec Everyone ou Anonymous, des sessions non authentifiées peuvent énumérer le domaine.", NL: "Deze groep geeft brede leestoegang tot de directory; met Everyone of Anonymous kunnen niet-geverifieerde sessies het domein opsommen.", EN: "This group grants broad read access to the directory; with Everyone or Anonymous, unauthenticated sessions can enumerate the domain."},
		Remediation: i18n.T{FR: "Retirer Everyone et Anonymous du groupe.", NL: "Verwijder Everyone en Anonymous uit de groep.", EN: "Remove Everyone and Anonymous from the group."},
		Run:         hygPreWin2000})
}

func (c *Ctx) daysInactive(a *model.Account) (int, bool) {
	if a.LastLogon != nil {
		d := c.Days(a.LastLogon)
		return d, d > c.Opt.DormantDays
	}
	// Never logged on: dormant if created long ago.
	if a.WhenCreated != nil && c.Days(a.WhenCreated) > c.Opt.DormantDays {
		return -1, true
	}
	return -1, false
}

func hygDormantAdmins(c *Ctx) Outcome {
	var f []Finding
	for _, u := range c.Snap.Users {
		if !u.Enabled() || !(u.AdminCount == 1 || c.Ix.IsPrivileged(u.DN)) {
			continue
		}
		d, dormant := c.daysInactive(&u.Account)
		if !dormant {
			continue
		}
		msg := i18n.F("Dernière connexion il y a %d jours (seuil %d).", "Laatste aanmelding %d dagen geleden (drempel %d).", "Last logon %d days ago (threshold %d).", d, c.Opt.DormantDays)
		if d < 0 {
			msg = i18n.T{FR: "Jamais connecté.", NL: "Nooit aangemeld.", EN: "Never logged on."}
		}
		f = append(f, Finding{Object: u.SAM, DN: u.DN, Message: msg,
			Evidence:    []Evidence{ev(u.DN, "lastLogonTimestamp", date(u.LastLogon)), ev(u.DN, "adminCount", u.AdminCount)},
			Remediation: fmt.Sprintf("Disable-ADAccount -Identity %s", ps(u.SAM))})
	}
	return fail(f)
}

func hygNeverExpire(c *Ctx) Outcome {
	var f []Finding
	var ordinary []string
	for _, u := range c.Snap.Users {
		if !u.Enabled() || !u.Has(model.UACDontExpirePassword) || isConnector(u.SAM) {
			continue
		}
		if c.Ix.IsPrivileged(u.DN) || u.AdminCount == 1 {
			f = append(f, Finding{Object: u.SAM, DN: u.DN, Severity: High,
				Message:     i18n.T{FR: "Compte d'administration dont le mot de passe n'expire jamais.", NL: "Beheerdersaccount waarvan het wachtwoord nooit verloopt.", EN: "Admin account whose password never expires."},
				Evidence:    []Evidence{uacEv(&u.Account), ev(u.DN, "pwdLastSet", date(u.PwdLastSet))},
				Remediation: fmt.Sprintf("Set-ADUser -Identity %s -PasswordNeverExpires $false", ps(u.SAM))})
			continue
		}
		ordinary = append(ordinary, u.SAM)
	}
	if len(ordinary) > 0 {
		sort.Strings(ordinary)
		shown := ordinary
		if len(shown) > 50 {
			shown = shown[:50]
		}
		f = append(f, Finding{Object: plural(len(ordinary), "compte ordinaire", "comptes ordinaires", "ordinary account", "ordinary accounts").FR,
			Severity:    Medium,
			Message:     i18n.F("%d compte(s) non privilégié(s) sans expiration de mot de passe.", "%d niet-bevoorrecht(e) account(s) zonder verloop van het wachtwoord.", "%d non-privileged account(s) without password expiry.", len(ordinary)),
			Evidence:    []Evidence{ev("", "userAccountControl & 0x10000", strings.Join(shown, ", "))},
			Remediation: "Get-ADUser -Filter 'PasswordNeverExpires -eq $true -and Enabled -eq $true' | Set-ADUser -PasswordNeverExpires $false"})
	}
	return fail(f)
}

func hygPasswdNotReqd(c *Ctx) Outcome {
	var f []Finding
	check := func(a *model.Account) {
		if !a.Enabled() || !a.Has(model.UACPasswdNotReqd) {
			return
		}
		sev := High
		if c.Ix.IsPrivileged(a.DN) {
			sev = Critical
		}
		f = append(f, Finding{Object: a.SAM, DN: a.DN, Severity: sev,
			Message:     i18n.T{FR: "PASSWD_NOTREQD (0x20) positionné sur un compte actif.", NL: "PASSWD_NOTREQD (0x20) ingesteld op een ingeschakeld account.", EN: "PASSWD_NOTREQD (0x20) set on an enabled account."},
			Evidence:    []Evidence{uacEv(a)},
			Remediation: fmt.Sprintf("Set-ADAccountControl -Identity %s -PasswordNotRequired $false", ps(a.SAM))})
	}
	for _, u := range c.Snap.Users {
		check(&u.Account)
	}
	return fail(f)
}

func isServiceAccount(u *model.User) bool {
	s := strings.ToLower(u.SAM)
	return len(u.SPNs) > 0 || strings.HasPrefix(s, "svc") || strings.HasPrefix(s, "srv_") || strings.HasPrefix(s, "sa_") ||
		strings.Contains(strings.ToLower(u.Description), "service")
}

func hygOldPasswords(c *Ctx) Outcome {
	var f []Finding
	for _, u := range c.Snap.Users {
		if !u.Enabled() || isConnector(u.SAM) || strings.EqualFold(u.SAM, "krbtgt") {
			continue
		}
		priv := c.Ix.IsPrivileged(u.DN)
		if !priv && !isServiceAccount(u) {
			continue
		}
		age := c.Days(u.PwdLastSet)
		if age <= c.Opt.PwdOldDays {
			continue
		}
		sev := Medium
		kind := i18n.T{FR: "Compte de service", NL: "Serviceaccount", EN: "Service account"}
		if priv {
			sev, kind = High, i18n.T{FR: "Compte privilégié", NL: "Bevoorrecht account", EN: "Privileged account"}
		}
		f = append(f, Finding{Object: u.SAM, DN: u.DN, Severity: sev,
			Message:     i18n.T{FR: fmt.Sprintf("%s : mot de passe changé il y a %d jours (seuil %d).", kind.FR, age, c.Opt.PwdOldDays), NL: fmt.Sprintf("%s: wachtwoord %d dagen geleden gewijzigd (drempel %d).", kind.NL, age, c.Opt.PwdOldDays), EN: fmt.Sprintf("%s: password changed %d days ago (threshold %d).", kind.EN, age, c.Opt.PwdOldDays)},
			Evidence:    []Evidence{ev(u.DN, "pwdLastSet", date(u.PwdLastSet))},
			Remediation: fmt.Sprintf("Set-ADAccountPassword -Identity %s -Reset -NewPassword (Read-Host -AsSecureString 'Nouveau mot de passe')", ps(u.SAM))})
	}
	return fail(f)
}

func hygKrbtgt(c *Ctx) Outcome {
	for _, u := range c.Snap.Users {
		if !strings.EqualFold(u.SAM, "krbtgt") {
			continue
		}
		age := c.Days(u.PwdLastSet)
		if age < 0 {
			return notEvaluable(i18n.T{FR: "pwdLastSet de krbtgt non lu.", NL: "pwdLastSet van krbtgt niet gelezen.", EN: "krbtgt pwdLastSet not read."})
		}
		if age <= c.Opt.KrbtgtDays {
			return passNote(i18n.F("Renouvelé il y a %d jours.", "%d dagen geleden vernieuwd.", "Rotated %d days ago.", age))
		}
		sev := High
		if age > 3*365 {
			sev = Critical
		}
		return fail([]Finding{{Object: "krbtgt", DN: u.DN, Severity: sev,
			Message:     i18n.F("Dernier renouvellement il y a %d jours (seuil %d).", "Laatst vernieuwd %d dagen geleden (drempel %d).", "Last rotated %d days ago (threshold %d).", age, c.Opt.KrbtgtDays),
			Evidence:    []Evidence{ev(u.DN, "pwdLastSet", date(u.PwdLastSet))},
			Remediation: "# Script Microsoft : https://github.com/microsoft/New-KrbtgtKeys.ps1\n# 1re réinitialisation, attendre la réplication + durée de vie max des tickets (10 h), puis 2e réinitialisation\n.\\New-KrbtgtKeys.ps1"}})
	}
	return notEvaluable(i18n.T{FR: "Compte krbtgt introuvable.", NL: "krbtgt-account niet gevonden.", EN: "krbtgt account not found."})
}

func (c *Ctx) gpoByGUID(guid string) *model.GPO { return c.Ix.GPO(guid) }

// gpoSetting returns the value of a setting of a GPO (kind/name, case-insensitive).
func gpoSetting(g *model.GPO, kind, key, name string) (string, bool) {
	if g == nil || g.GPT == nil {
		return "", false
	}
	for _, s := range g.GPT.Settings {
		if s.Kind == kind && strings.EqualFold(s.Name, name) && (key == "" || strings.EqualFold(s.Key, key)) && !s.Delete {
			return s.Value, true
		}
	}
	return "", false
}

func hygPasswordPolicy(c *Ctx) Outcome {
	d := c.Snap.Domain
	if d.MinPwdLength == nil && d.LockoutThreshold == nil {
		return notEvaluable(i18n.T{FR: "Attributs de politique de la racine du domaine non lus.", NL: "Beleidskenmerken van de domeinroot niet gelezen.", EN: "Domain root policy attributes not read."})
	}
	var f []Finding
	dn := d.DN
	ddp := c.gpoByGUID("{31B2F340-016D-11D2-945F-00C04FB984F9}")
	ddpEv := func(name string) []Evidence {
		if v, ok := gpoSetting(ddp, "system_access", "", name); ok {
			return []Evidence{ev(ddp.DN, "GptTmpl.inf [System Access] "+name, v)}
		}
		return nil
	}
	cmd := fmt.Sprintf("Set-ADDefaultDomainPasswordPolicy -Identity %s", ps(d.DNSName))
	if d.MinPwdLength != nil && *d.MinPwdLength < c.Opt.MinPwdLength {
		sev := Medium
		if *d.MinPwdLength < 8 {
			sev = High
		}
		f = append(f, Finding{Object: "minPwdLength", DN: dn, Severity: sev,
			Message:     i18n.F("Longueur minimale : %d caractères (attendu ≥ %d).", "Minimale lengte: %d tekens (verwacht ≥ %d).", "Minimum length: %d characters (expected ≥ %d).", *d.MinPwdLength, c.Opt.MinPwdLength),
			Evidence:    append([]Evidence{ev(dn, "minPwdLength", *d.MinPwdLength)}, ddpEv("MinimumPasswordLength")...),
			Remediation: cmd + " -MinPasswordLength 14"})
	}
	if d.LockoutThreshold != nil && *d.LockoutThreshold == 0 {
		f = append(f, Finding{Object: "lockoutThreshold", DN: dn, Severity: Medium,
			Message:     i18n.T{FR: "Aucun verrouillage après échecs : attaque par force brute ou pulvérisation possible.", NL: "Geen vergrendeling na mislukte pogingen: brute force en password spraying mogelijk.", EN: "No lockout after failures: brute-force and spraying possible."},
			Evidence:    append([]Evidence{ev(dn, "lockoutThreshold", 0)}, ddpEv("LockoutBadCount")...),
			Remediation: cmd + " -LockoutThreshold 10 -LockoutDuration 00:15:00 -LockoutObservationWindow 00:15:00"})
	}
	if d.PwdHistoryLength != nil && *d.PwdHistoryLength < 12 {
		f = append(f, Finding{Object: "pwdHistoryLength", DN: dn, Severity: Medium,
			Message:     i18n.F("Historique : %d mots de passe (attendu ≥ 12).", "Geschiedenis: %d wachtwoorden (verwacht ≥ 12).", "History: %d passwords (expected ≥ 12).", *d.PwdHistoryLength),
			Evidence:    []Evidence{ev(dn, "pwdHistoryLength", *d.PwdHistoryLength)},
			Remediation: cmd + " -PasswordHistoryCount 24"})
	}
	if d.PwdProperties != nil {
		p := *d.PwdProperties
		if p&16 != 0 {
			f = append(f, Finding{Object: "pwdProperties", DN: dn, Severity: Critical,
				Message:     i18n.T{FR: "Stockage des mots de passe avec chiffrement réversible.", NL: "Wachtwoorden opgeslagen met omkeerbare versleuteling.", EN: "Passwords stored with reversible encryption."},
				Evidence:    []Evidence{ev(dn, "pwdProperties", p)},
				Remediation: cmd + " -ReversibleEncryptionEnabled $false"})
		}
		if p&1 == 0 && d.MinPwdLength != nil && *d.MinPwdLength < 14 {
			f = append(f, Finding{Object: "pwdProperties", DN: dn, Severity: Medium,
				Message:     i18n.T{FR: "Complexité désactivée sans longueur compensatoire (14+).", NL: "Complexiteit uitgeschakeld zonder compenserende lengte (14+).", EN: "Complexity disabled without compensating length (14+)."},
				Evidence:    []Evidence{ev(dn, "pwdProperties", p)},
				Remediation: cmd + " -ComplexityEnabled $true"})
		}
	}
	if v, ok := gpoSetting(ddp, "system_access", "", "ClearTextPassword"); ok && v == "1" {
		f = append(f, Finding{Object: "Default Domain Policy", DN: ddp.DN, Severity: Critical,
			Message:  i18n.T{FR: "ClearTextPassword = 1 dans la Default Domain Policy.", NL: "ClearTextPassword = 1 in de Default Domain Policy.", EN: "ClearTextPassword = 1 in the Default Domain Policy."},
			Evidence: ddpEv("ClearTextPassword")})
	}
	return fail(f)
}

func hygPSO(c *Ctx) Outcome {
	if len(c.Snap.PSOs) == 0 {
		if c.Snap.HasGap(model.GapPSO) {
			return notEvaluable(i18n.T{FR: "Non évaluable avec ce compte : le conteneur Password Settings est vide ou illisible pour un utilisateur standard (impossible de distinguer « aucune PSO » de « accès refusé »).", NL: "Niet te evalueren met dit account: de container Password Settings is leeg of onleesbaar voor een standaardgebruiker (\"geen PSO\" en \"toegang geweigerd\" zijn niet te onderscheiden).",
				EN: "Not evaluable with this account: the Password Settings container is empty or unreadable for a standard user (\"no PSO\" and \"access denied\" cannot be told apart)."})
		}
		return pass()
	}
	var f []Finding
	for _, p := range c.Snap.PSOs {
		var issues []string
		if p.MinPwdLength < c.Opt.MinPwdLength {
			issues = append(issues, fmt.Sprintf("msDS-MinimumPasswordLength=%d", p.MinPwdLength))
		}
		if p.LockoutThreshold == 0 {
			issues = append(issues, "msDS-LockoutThreshold=0")
		}
		if !p.Complexity && p.MinPwdLength < 14 {
			issues = append(issues, "msDS-PasswordComplexityEnabled=FALSE")
		}
		if len(issues) == 0 {
			continue
		}
		f = append(f, Finding{Object: p.Name, DN: p.DN,
			Message:     i18n.F("PSO plus faible que l'attendu, s'applique à %d objet(s).", "PSO zwakker dan verwacht, geldt voor %d object(en).", "PSO weaker than expected, applies to %d object(s).", len(p.AppliesTo)),
			Evidence:    []Evidence{ev(p.DN, "msDS-PasswordSettings", strings.Join(issues, "; ")), ev(p.DN, "msDS-PSOAppliesTo", strings.Join(p.AppliesTo, "; "))},
			Remediation: fmt.Sprintf("Set-ADFineGrainedPasswordPolicy -Identity %s -MinPasswordLength 14 -LockoutThreshold 10", ps(p.Name))})
	}
	return fail(f)
}

// ObsoleteOS reports whether an operatingSystem value is out of support.
func ObsoleteOS(os string) bool {
	o := strings.ToLower(os)
	for _, k := range []string{"windows xp", "windows vista", "windows 7", "windows 8", "server 2003", "server 2008", "server 2012", "windows 2000", "windows nt"} {
		if strings.Contains(o, k) {
			return true
		}
	}
	return false
}

func hygObsoleteOS(c *Ctx) Outcome {
	var f []Finding
	for _, pc := range c.Snap.Computers {
		if !pc.Enabled() || !ObsoleteOS(pc.OS) {
			continue
		}
		if _, dormant := c.daysInactive(&pc.Account); dormant {
			continue // reported by HYG-009
		}
		sev := High
		if pc.IsDC() {
			sev = Critical
		}
		f = append(f, Finding{Object: pc.SAM, DN: pc.DN, Severity: sev,
			Message:     i18n.F("%s, dernière connexion il y a %d jours.", "%s, laatste aanmelding %d dagen geleden.", "%s, last logon %d days ago.", pc.OS, c.Days(pc.LastLogon)),
			Evidence:    []Evidence{ev(pc.DN, "operatingSystem", pc.OS), ev(pc.DN, "lastLogonTimestamp", date(pc.LastLogon))},
			Remediation: "Get-ADComputer -Filter \"OperatingSystem -like '*2012*' -or OperatingSystem -like '*2008*' -or OperatingSystem -like 'Windows 7*'\" -Properties OperatingSystem,LastLogonDate"})
	}
	return fail(f)
}

func hygDormantObjects(c *Ctx) Outcome {
	var f []Finding
	for _, pc := range c.Snap.Computers {
		if !pc.Enabled() || pc.IsDC() || strings.EqualFold(pc.SAM, "AZUREADSSOACC$") {
			continue
		}
		d, dormant := c.daysInactive(&pc.Account)
		if !dormant {
			continue
		}
		msg := i18n.F("Ordinateur sans connexion depuis %d jours.", "Computer zonder aanmelding sinds %d dagen.", "Computer without logon for %d days.", d)
		if d < 0 {
			msg = i18n.T{FR: "Ordinateur jamais connecté.", NL: "Computer nooit aangemeld.", EN: "Computer never logged on."}
		}
		f = append(f, Finding{Object: pc.SAM, DN: pc.DN, Severity: Medium, Message: msg,
			Evidence:    []Evidence{ev(pc.DN, "lastLogonTimestamp", date(pc.LastLogon)), ev(pc.DN, "operatingSystem", pc.OS)},
			Remediation: fmt.Sprintf("Disable-ADAccount -Identity %s", ps(pc.SAM))})
	}
	for _, g := range c.Ix.PrivilegedGroups() {
		for _, m := range c.Ix.MembersOf(g.Principal.DN) {
			if m.Enabled || m.User == nil {
				continue
			}
			f = append(f, Finding{Object: m.Name(), DN: m.DN, Severity: High,
				Message:     i18n.F("Compte désactivé, toujours membre de %s.", "Uitgeschakeld account, nog lid van %s.", "Disabled account, still a member of %s.", g.Label),
				Evidence:    []Evidence{uacEv(&m.User.Account), ev(g.Principal.DN, "member", m.DN)},
				Remediation: fmt.Sprintf("Remove-ADGroupMember -Identity %s -Members %s -Confirm:$false", ps(g.Principal.SID), ps(m.DN))})
		}
	}
	return fail(f)
}

func hygProtectedUsers(c *Ctx) Outcome {
	pu := c.Ix.GroupByRID(secdesc.RIDProtectedUsers)
	if pu == nil {
		return notEvaluable(i18n.T{FR: "Groupe Protected Users absent (niveau fonctionnel antérieur à 2012 R2 ?).", NL: "Groep Protected Users ontbreekt (functioneel niveau lager dan 2012 R2?).", EN: "Protected Users group missing (functional level below 2012 R2?)."})
	}
	in := map[string]bool{}
	for _, m := range c.Ix.MembersOf(pu.DN) {
		in[model.NormDN(m.DN)] = true
	}
	var missing []string
	var dns []string
	for _, u := range c.Snap.Users {
		if !u.Enabled() || secdesc.SID(u.SID).RID() == secdesc.RIDAdministrator || len(u.SPNs) > 0 || isConnector(u.SAM) {
			continue
		}
		if c.Ix.IsTier0Member(u.DN) && !in[model.NormDN(u.DN)] {
			missing = append(missing, u.SAM)
			dns = append(dns, u.DN)
		}
	}
	if len(missing) == 0 {
		return pass()
	}
	var q []string
	for _, s := range missing {
		q = append(q, ps(s))
	}
	return fail([]Finding{{Object: "Protected Users", DN: pu.DN,
		Message:     i18n.F("%d compte(s) d'administration hors du groupe : %s.", "%d beheerdersaccount(s) buiten de groep: %s.", "%d admin account(s) outside the group: %s.", len(missing), strings.Join(missing, ", ")),
		Evidence:    []Evidence{ev(pu.DN, "member", fmt.Sprintf("%d membre(s)/member(s)", len(in))), ev("", "tier0 hors Protected Users", strings.Join(dns, "; "))},
		Remediation: fmt.Sprintf("Add-ADGroupMember -Identity %s -Members %s", ps(pu.SID), strings.Join(q, ","))}})
}

func hygLAPS(c *Ctx) Outcome {
	var without []string
	total := 0
	for _, pc := range c.Snap.Computers {
		if !pc.Enabled() || pc.IsDC() || strings.EqualFold(pc.SAM, "AZUREADSSOACC$") {
			continue
		}
		if _, dormant := c.daysInactive(&pc.Account); dormant {
			continue
		}
		total++
		if !pc.LAPSLegacy && !pc.LAPSWindows {
			without = append(without, pc.SAM)
		}
	}
	if total == 0 {
		return passNote(i18n.T{FR: "Aucun ordinateur actif hors DC.", NL: "Geen actieve computer buiten de DC's.", EN: "No active non-DC computer."})
	}
	if len(without) == 0 {
		return passNote(i18n.F("%d ordinateur(s) actif(s), tous couverts.", "%d actieve computer(s), allemaal gedekt.", "%d active computer(s), all covered.", total))
	}
	sort.Strings(without)
	shown := without
	if len(shown) > 50 {
		shown = shown[:50]
	}
	sev := Medium
	if len(without)*2 > total {
		sev = High
	}
	return fail([]Finding{{Object: "LAPS", Severity: sev,
		Message:     i18n.F("%d ordinateur(s) actif(s) sur %d sans date d'expiration LAPS.", "%d van %d actieve computer(s) zonder LAPS-vervaldatum.", "%d of %d active computer(s) without a LAPS expiration date.", len(without), total),
		Evidence:    []Evidence{ev("", "msLAPS-PasswordExpirationTime / ms-Mcs-AdmPwdExpirationTime (absent)", strings.Join(shown, ", "))},
		Remediation: "Update-LapsADSchema\nSet-LapsADComputerSelfPermission -Identity 'OU=…'\n# puis GPO : Système > LAPS > Configurer le répertoire de sauvegarde des mots de passe"}})
}

var levelNames = map[int]string{0: "2000", 1: "2003 interim", 2: "2003", 3: "2008", 4: "2008 R2", 5: "2012", 6: "2012 R2", 7: "2016", 10: "2025"}

func levelName(n int) string {
	if s, ok := levelNames[n]; ok {
		return "Windows Server " + s
	}
	return fmt.Sprint(n)
}

func hygFunctional(c *Ctx) Outcome {
	var f []Finding
	r := c.Snap.RootDSE
	for _, x := range []struct {
		name, attr string
		lvl        int
	}{{"domain", "domainFunctionality", r.DomainFunctionality}, {"forest", "forestFunctionality", r.ForestFunctionality}} {
		if x.lvl < 0 || x.lvl >= 7 {
			continue
		}
		sev := Medium
		if x.lvl < 6 {
			sev = High
		}
		obj := map[string]i18n.T{"domain": {FR: "Domaine", NL: "Domein", EN: "Domain"}, "forest": {FR: "Forêt", NL: "Forest", EN: "Forest"}}[x.name]
		f = append(f, Finding{Object: obj.FR, Severity: sev,
			Message:     i18n.T{FR: fmt.Sprintf("%s au niveau %s (attendu ≥ 2016).", obj.FR, levelName(x.lvl)), NL: fmt.Sprintf("%s op niveau %s (verwacht ≥ 2016).", obj.NL, levelName(x.lvl)), EN: fmt.Sprintf("%s at level %s (expected ≥ 2016).", obj.EN, levelName(x.lvl))},
			Evidence:    []Evidence{ev("rootDSE", x.attr, x.lvl)},
			Remediation: map[string]string{"domain": "Set-ADDomainMode -Identity " + ps(c.Snap.Domain.DNSName) + " -DomainMode Windows2016Domain", "forest": "Set-ADForestMode -Identity " + ps(c.Snap.Domain.DNSName) + " -ForestMode Windows2016Forest"}[x.name]})
	}
	if c.Snap.RecycleBin != nil && !*c.Snap.RecycleBin {
		f = append(f, Finding{Object: "Recycle Bin", Severity: Medium,
			Message:     i18n.T{FR: "Corbeille Active Directory désactivée.", NL: "Active Directory-prullenbak uitgeschakeld.", EN: "Active Directory Recycle Bin disabled."},
			Evidence:    []Evidence{ev("CN=Recycle Bin Feature,CN=Optional Features,…", "msDS-EnabledFeatureBL", "(vide/empty)")},
			Remediation: fmt.Sprintf("Enable-ADOptionalFeature -Identity 'Recycle Bin Feature' -Scope ForestOrConfigurationSet -Target %s", ps(c.Snap.Domain.DNSName))})
	}
	o := fail(f)
	if c.Snap.RecycleBin == nil {
		o.Note = i18n.T{FR: "État de la Corbeille non lu avec ce compte.", NL: "Status van de prullenbak niet gelezen met dit account.", EN: "Recycle Bin state not read with this account."}
	}
	return o
}

// Trust attributes.
const (
	trustNonTransitive   = 0x1
	trustQuarantined     = 0x4
	trustForest          = 0x8
	trustWithinForest    = 0x20
	trustTreatAsExternal = 0x40
	trustTGTDelegation   = 0x800
)

// TrustDirection names a trust direction.
func TrustDirection(d int) i18n.T {
	switch d {
	case 1:
		return i18n.T{FR: "entrante", NL: "inkomend", EN: "inbound"}
	case 2:
		return i18n.T{FR: "sortante", NL: "uitgaand", EN: "outbound"}
	case 3:
		return i18n.T{FR: "bidirectionnelle", NL: "bidirectioneel", EN: "bidirectional"}
	}
	return i18n.T{FR: "désactivée", NL: "uitgeschakeld", EN: "disabled"}
}

func hygTrusts(c *Ctx) Outcome {
	if len(c.Snap.Trusts) == 0 {
		if c.Snap.HasGap(model.GapTrusts) {
			return notEvaluable(i18n.T{FR: "Approbations non lisibles avec ce compte.", NL: "Vertrouwensrelaties niet leesbaar met dit account.", EN: "Trusts not readable with this account."})
		}
		return passNote(i18n.T{FR: "Aucune approbation.", NL: "Geen vertrouwensrelatie.", EN: "No trust."})
	}
	var f []Finding
	failed := false
	for _, t := range c.Snap.Trusts {
		dir := TrustDirection(t.Direction)
		kind := i18n.T{FR: "externe", NL: "extern", EN: "external"}
		switch {
		case t.Attributes&trustWithinForest != 0:
			kind = i18n.T{FR: "intra-forêt", NL: "binnen het forest", EN: "within forest"}
		case t.Attributes&trustForest != 0:
			kind = i18n.T{FR: "de forêt", NL: "forest", EN: "forest"}
		case t.Type == 3:
			kind = i18n.T{FR: "Kerberos MIT", NL: "MIT Kerberos", EN: "MIT Kerberos"}
		}
		trans := i18n.T{FR: "transitive", NL: "transitief", EN: "transitive"}
		if t.Attributes&trustNonTransitive != 0 {
			trans = i18n.T{FR: "non transitive", NL: "niet-transitief", EN: "non-transitive"}
		}
		sev := Info
		var issues []i18n.T
		// Outbound (we trust them): their users reach our resources, our DCs must filter SIDs.
		outbound := t.Direction&2 != 0
		external := t.Attributes&(trustWithinForest|trustForest) == 0 && t.Type != 3
		if external && t.Attributes&trustQuarantined == 0 && outbound {
			sev = High
			issues = append(issues, i18n.T{FR: "filtrage SID (quarantaine) désactivé", NL: "SID-filtering (quarantaine) uitgeschakeld", EN: "SID filtering (quarantine) disabled"})
		}
		if t.Attributes&trustForest != 0 && t.Attributes&trustTreatAsExternal != 0 {
			if sev != High {
				sev = Medium
			}
			issues = append(issues, i18n.T{FR: "historique des SID autorisé (TREAT_AS_EXTERNAL)", NL: "SID-geschiedenis toegestaan (TREAT_AS_EXTERNAL)", EN: "SID history allowed (TREAT_AS_EXTERNAL)"})
		}
		if t.Attributes&trustTGTDelegation != 0 {
			sev = High
			issues = append(issues, i18n.T{FR: "délégation de TGT activée", NL: "TGT-delegatie ingeschakeld", EN: "TGT delegation enabled"})
		}
		msg := i18n.T{FR: fmt.Sprintf("Approbation %s, %s, %s.", kind.FR, dir.FR, trans.FR), NL: fmt.Sprintf("Vertrouwensrelatie %s, %s, %s.", kind.NL, dir.NL, trans.NL), EN: fmt.Sprintf("%s trust, %s, %s.", strings.ToUpper(kind.EN[:1])+kind.EN[1:], dir.EN, trans.EN)}
		rem := ""
		if len(issues) > 0 {
			failed = true
			var fr, nl, en []string
			for _, i := range issues {
				fr, nl, en = append(fr, i.FR), append(nl, i.NL), append(en, i.EN)
			}
			msg.FR += " " + strings.ToUpper(strings.Join(fr, " ; ")[:1]) + strings.Join(fr, " ; ")[1:] + "."
			msg.NL += " " + strings.ToUpper(strings.Join(nl, "; ")[:1]) + strings.Join(nl, "; ")[1:] + "."
			msg.EN += " " + strings.ToUpper(strings.Join(en, "; ")[:1]) + strings.Join(en, "; ")[1:] + "."
			rem = fmt.Sprintf("netdom trust %s /domain:%s /quarantine:yes", c.Snap.Domain.DNSName, t.Partner)
		}
		f = append(f, Finding{Object: t.Partner, DN: t.DN, Severity: sev, Message: msg,
			Evidence: []Evidence{ev(t.DN, "trustDirection", t.Direction), ev(t.DN, "trustType", t.Type),
				ev(t.DN, "trustAttributes", fmt.Sprintf("0x%X", t.Attributes))},
			Remediation: rem})
	}
	if failed {
		return Outcome{Status: Fail, Findings: f}
	}
	return info(f, i18n.T{})
}

func hygPreWin2000(c *Ctx) Outcome {
	g := c.Ix.BySID(string(secdesc.PreWin2000))
	if g == nil {
		return notEvaluable(i18n.T{FR: "Groupe « Accès compatible pré-Windows 2000 » non lu.", NL: "Groep \"Pre-Windows 2000 Compatible Access\" niet gelezen.", EN: "\"Pre-Windows 2000 Compatible Access\" group not read."})
	}
	var f []Finding
	for _, m := range c.Ix.MembersOf(g.DN) {
		if m.SID != string(secdesc.Everyone) && m.SID != string(secdesc.Anonymous) {
			continue
		}
		name := secdesc.WellKnownName(secdesc.SID(m.SID), "fr")
		nameEN := secdesc.WellKnownName(secdesc.SID(m.SID), "en")
		f = append(f, Finding{Object: nameEN, DN: g.DN,
			Message:     i18n.T{FR: name + " est membre du groupe.", NL: nameEN + " is lid van de groep.", EN: nameEN + " is a member of the group."},
			Evidence:    []Evidence{ev(g.DN, "member", m.DN)},
			Remediation: fmt.Sprintf("Set-ADGroup -Identity %s -Remove @{member=%s}", ps(g.SID), ps(m.DN))})
	}
	return fail(f)
}

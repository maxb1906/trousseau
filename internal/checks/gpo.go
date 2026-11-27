package checks

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/maxb1906/trousseau/internal/gporesolve"
	"github.com/maxb1906/trousseau/internal/i18n"
	"github.com/maxb1906/trousseau/internal/model"
	"github.com/maxb1906/trousseau/internal/secdesc"
)

func init() {
	register(&Check{ID: "TRS-GPO-001", Family: "GPO", Severity: Info, Effort: 1,
		Title:       i18n.T{FR: "GPO non liées", EN: "Unlinked GPOs"},
		Summary:     i18n.T{FR: "Aucun gPLink du domaine ni des OU ne référence ces GPO (les liens de site ne sont pas lus). Elles encombrent et peuvent être liées par erreur.", EN: "No gPLink of the domain or OUs references these GPOs (site links are not read). They add clutter and can be linked by mistake."},
		Remediation: i18n.T{FR: "Sauvegarder puis supprimer les GPO inutiles.", EN: "Back up then delete unneeded GPOs."},
		Run:         gpoUnlinked})
	register(&Check{ID: "TRS-GPO-002", Family: "GPO", Severity: Medium, Effort: 1,
		Title:       i18n.T{FR: "GPO vides, désactivées ou incohérentes entre AD et SYSVOL", EN: "Empty, disabled or AD/SYSVOL-inconsistent GPOs"},
		Summary:     i18n.T{FR: "Une version différente entre l'objet AD (GPC) et le dossier SYSVOL (GPT) signale un défaut de réplication : la GPO ne s'applique pas comme prévu.", EN: "A different version between the AD object (GPC) and the SYSVOL folder (GPT) indicates a replication fault: the GPO does not apply as intended."},
		Remediation: i18n.T{FR: "Vérifier la réplication DFSR de SYSVOL ; supprimer les GPO vides ou désactivées.", EN: "Check DFSR replication of SYSVOL; delete empty or disabled GPOs."},
		Run:         gpoConsistency})
	register(&Check{ID: "TRS-GPO-003", Family: "GPO", Severity: Critical, Effort: 1,
		Title:       i18n.T{FR: "Mots de passe dans les préférences de stratégie (cpassword)", EN: "Passwords in Group Policy Preferences (cpassword)"},
		Summary:     i18n.T{FR: "La clé de chiffrement des cpassword est publiée par Microsoft : tout utilisateur du domaine peut lire SYSVOL et retrouver le mot de passe. La valeur n'est ni lue ni affichée par Trousseau.", EN: "The cpassword encryption key is published by Microsoft: any domain user can read SYSVOL and recover the password. Trousseau neither reads nor displays the value."},
		Remediation: i18n.T{FR: "Supprimer l'élément de préférence et changer le mot de passe du compte concerné partout où il est utilisé (MS14-025).", EN: "Delete the preference item and change the account password everywhere it is used (MS14-025)."},
		Refs:        []string{"MS14-025", "MITRE ATT&CK T1552.006"},
		Run:         gpoCPassword})
	register(&Check{ID: "TRS-GPO-004", Family: "GPO", Severity: Critical, Effort: 1,
		Title:       i18n.T{FR: "Scripts SYSVOL/NETLOGON modifiables par des groupes larges", EN: "SYSVOL/NETLOGON scripts writable by broad groups"},
		Summary:     i18n.T{FR: "Un script de démarrage ou d'ouverture de session modifiable par tous est exécuté par les machines ou les utilisateurs, parfois en SYSTEM.", EN: "A startup or logon script writable by everyone is executed by machines or users, sometimes as SYSTEM."},
		Remediation: i18n.T{FR: "Retirer l'écriture aux groupes larges (lecture et exécution suffisent).", EN: "Remove write access for broad groups (read and execute are enough)."},
		Run:         gpoScriptACL})
	register(&Check{ID: "TRS-GPO-005", Family: "GPO", Severity: Critical, Effort: 1,
		Title:       i18n.T{FR: "Identifiants en clair dans les scripts", EN: "Clear-text credentials in scripts"},
		Summary:     i18n.T{FR: "Des scripts lisibles par tout le domaine contiennent un mot de passe (net use /user, password=…). L'extrait affiché est masqué.", EN: "Scripts readable by the whole domain contain a password (net use /user, password=…). The excerpt shown is masked."},
		Remediation: i18n.T{FR: "Retirer l'identifiant du script et changer le mot de passe du compte.", EN: "Remove the credential from the script and change the account password."},
		Refs:        []string{"MITRE ATT&CK T1552.001"},
		Run:         gpoScriptCreds})
	register(&Check{ID: "TRS-GPO-006", Family: "GPO", Severity: High, Effort: 2,
		Title:       i18n.T{FR: "Paramètres de sécurité des GPO (signature LDAP/SMB, NTLM, LM, droits)", EN: "GPO security settings (LDAP/SMB signing, NTLM, LM, rights)"},
		Summary:     i18n.T{FR: "Valeurs extraites de GptTmpl.inf et Registry.pol ; pour les DC, la valeur effective est calculée par la résolution des GPO.", EN: "Values extracted from GptTmpl.inf and Registry.pol; for DCs, the effective value is computed by GPO resolution."},
		Remediation: i18n.T{FR: "Corriger la valeur dans la GPO indiquée.", EN: "Fix the value in the GPO shown."},
		Run:         gpoSecurity})
}

func gptReadable(c *Ctx) bool {
	for _, g := range c.Snap.GPOs {
		if g.GPT != nil && g.GPT.Readable {
			return true
		}
	}
	return false
}

func gpoUnlinked(c *Ctx) Outcome {
	links := gporesolve.LinkedTo(c.Ix)
	var f []Finding
	for _, g := range c.Snap.GPOs {
		if len(links[strings.ToUpper(g.GUID)]) > 0 {
			continue
		}
		f = append(f, Finding{Object: g.DisplayName, DN: g.DN,
			Message:     i18n.T{FR: "Aucun lien sur le domaine ni sur une OU.", EN: "No link on the domain or any OU."},
			Evidence:    []Evidence{ev(g.DN, "cn", g.GUID), ev(g.DN, "whenChanged", date(g.WhenChanged))},
			Remediation: fmt.Sprintf("Backup-GPO -Guid %s -Path 'C:\\GPO-Backup'\nRemove-GPO -Guid %s", ps(strings.Trim(g.GUID, "{}")), ps(strings.Trim(g.GUID, "{}")))})
	}
	o := fail(f)
	o.Note = i18n.T{FR: "Les liens de site (CN=Sites) ne sont pas lus.", EN: "Site links (CN=Sites) are not read."}
	return o
}

func gpoConsistency(c *Ctx) Outcome {
	var f []Finding
	readable := gptReadable(c)
	for _, g := range c.Snap.GPOs {
		guid := strings.Trim(g.GUID, "{}")
		if g.Flags == 3 {
			f = append(f, Finding{Object: g.DisplayName, DN: g.DN, Severity: Info,
				Message:     i18n.T{FR: "GPO entièrement désactivée (ordinateur et utilisateur).", EN: "GPO fully disabled (computer and user)."},
				Evidence:    []Evidence{ev(g.DN, "flags", g.Flags)},
				Remediation: fmt.Sprintf("Remove-GPO -Guid %s", ps(guid))})
		}
		if g.GPT == nil || !g.GPT.Readable {
			continue
		}
		if g.GPT.Version != nil && *g.GPT.Version != g.VersionNumber {
			f = append(f, Finding{Object: g.DisplayName, DN: g.DN, Severity: Medium,
				Message: i18n.F("Version AD %d ≠ version SYSVOL %d (ordinateur %d/%d, utilisateur %d/%d).", "AD version %d ≠ SYSVOL version %d (computer %d/%d, user %d/%d).",
					g.VersionNumber, *g.GPT.Version, g.VersionNumber&0xFFFF, *g.GPT.Version&0xFFFF, g.VersionNumber>>16, *g.GPT.Version>>16),
				Evidence:    []Evidence{ev(g.DN, "versionNumber", g.VersionNumber), ev(g.FileSysPath+`\GPT.INI`, "Version", *g.GPT.Version)},
				Remediation: "dfsrdiag ReplicationState\nGet-WinEvent -LogName 'DFS Replication' -MaxEvents 50"})
		}
		empty := g.GPT.Files <= 1 && g.MachineExtensions == "" && g.UserExtensions == ""
		if empty && g.Flags != 3 {
			f = append(f, Finding{Object: g.DisplayName, DN: g.DN, Severity: Info,
				Message:     i18n.T{FR: "GPO vide (aucun paramètre).", EN: "Empty GPO (no setting)."},
				Evidence:    []Evidence{ev(g.FileSysPath, "fichiers/files", g.GPT.Files)},
				Remediation: fmt.Sprintf("Remove-GPO -Guid %s", ps(guid))})
		}
	}
	o := fail(f)
	if !readable && len(c.Snap.GPOs) > 0 {
		o.Note = i18n.T{FR: "SYSVOL illisible : seule la désactivation a été vérifiée.", EN: "SYSVOL unreadable: only the disabled state was checked."}
		if len(f) == 0 {
			return notEvaluable(noteSysvol)
		}
	}
	return o
}

func gpoCPassword(c *Ctx) Outcome {
	if !gptReadable(c) && len(c.Snap.GPOs) > 0 {
		return notEvaluable(noteSysvol)
	}
	var f []Finding
	for _, g := range c.Snap.GPOs {
		if g.GPT == nil {
			continue
		}
		for _, cp := range g.GPT.CPasswords {
			who := cp.UserName
			if who == "" {
				who = cp.Name
			}
			f = append(f, Finding{Object: g.DisplayName, DN: g.DN,
				Message: i18n.F("Élément %s « %s » avec cpassword (compte %s), modifié le %s.", "%s item \"%s\" with a cpassword (account %s), changed %s.",
					cp.Element, cp.Name, who, cp.Changed),
				Evidence:    []Evidence{ev(g.FileSysPath+`\`+strings.ReplaceAll(cp.File, "/", `\`), "cpassword", "(présent, non lu / present, not read)")},
				Remediation: fmt.Sprintf("# Supprimer l'élément « %s » dans la GPO %s (Préférences), puis :\nSet-ADAccountPassword -Identity %s -Reset   # ou changer le mot de passe local partout", cp.Name, ps(g.DisplayName), ps(who))})
		}
	}
	return fail(f)
}

// writeMaskNTFS: write data, append, WRITE_DAC, WRITE_OWNER, GENERIC_ALL, GENERIC_WRITE.
const writeMaskNTFS = 0x2 | 0x4 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000

func (c *Ctx) broadWriters(raw []byte) []string {
	sd, err := secdesc.Parse(raw)
	if err != nil || sd == nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	if sd.NoDACL {
		return []string{"(no DACL)"}
	}
	for _, a := range sd.DACL {
		if a.Allow() && a.Effective() && a.Mask&writeMaskNTFS != 0 && c.Ix.Broad(string(a.SID)) && !seen[string(a.SID)] {
			seen[string(a.SID)] = true
			out = append(out, string(a.SID))
		}
	}
	return out
}

type scriptRef struct {
	where string // GPO name or NETLOGON
	dn    string
	path  string
	file  model.File
}

func (c *Ctx) scripts() []scriptRef {
	var out []scriptRef
	for _, g := range c.Snap.GPOs {
		if g.GPT == nil {
			continue
		}
		root, _, _ := strings.Cut(g.FileSysPath, `\Policies\`)
		for _, s := range g.GPT.Scripts {
			out = append(out, scriptRef{where: g.DisplayName, dn: g.DN, path: root + `\` + strings.ReplaceAll(strings.TrimPrefix(s.Path, c.Snap.Domain.DNSName+"/"), "/", `\`), file: s})
		}
	}
	if c.Snap.Netlogon != nil {
		for _, s := range c.Snap.Netlogon.Files {
			out = append(out, scriptRef{where: "NETLOGON", path: c.Snap.Netlogon.Path + `\` + strings.ReplaceAll(s.Path, "/", `\`), file: s})
		}
	}
	return out
}

func gpoScriptACL(c *Ctx) Outcome {
	if c.Snap.HasGap(model.GapNTFSACL) {
		return notEvaluable(i18n.T{FR: "ACL NTFS non lisibles (collecte hors Windows ou partage inaccessible).", EN: "NTFS ACLs not readable (collection outside Windows or share unreachable)."})
	}
	refs := c.scripts()
	read := 0
	var f []Finding
	for _, r := range refs {
		if len(r.file.SD) == 0 {
			continue
		}
		read++
		ws := c.broadWriters(r.file.SD)
		if len(ws) == 0 {
			continue
		}
		var names []string
		for _, s := range ws {
			names = append(names, c.principalLabel(s))
		}
		rm := ""
		for _, s := range ws {
			rm += fmt.Sprintf("icacls %s /remove:g *%s\n", ps(r.path), s)
		}
		f = append(f, Finding{Object: r.path, DN: r.dn,
			Message:     i18n.F("Modifiable par %s (%s).", "Writable by %s (%s).", strings.Join(names, ", "), r.where),
			Evidence:    []Evidence{ev(r.path, "NTFS DACL", "Allow write: "+strings.Join(ws, "; "))},
			Remediation: strings.TrimSpace(rm)})
	}
	if read == 0 && len(refs) > 0 {
		return notEvaluable(i18n.T{FR: "Aucune ACL de script n'a pu être lue.", EN: "No script ACL could be read."})
	}
	return fail(f)
}

func gpoScriptCreds(c *Ctx) Outcome {
	if c.Snap.Netlogon == nil && !gptReadable(c) {
		return notEvaluable(noteSysvol)
	}
	var f []Finding
	for _, r := range c.scripts() {
		for _, h := range r.file.Hits {
			f = append(f, Finding{Object: r.path, DN: r.dn,
				Message:     i18n.F("Ligne %d (%s) : %s", "Line %d (%s): %s", h.Line, h.Pattern, h.Excerpt),
				Evidence:    []Evidence{ev(r.path, fmt.Sprintf("ligne/line %d", h.Line), h.Excerpt)},
				Remediation: "# Retirer l'identifiant du script, puis changer le mot de passe du compte cité"})
		}
	}
	return fail(f)
}

// Effective returns the winning value of a setting for a computer: the
// last applied GPO that sets it. ok=false when no applied GPO sets it.
func Effective(r *gporesolve.Result, kind, key, name string) (value string, gpo *model.GPO, ok bool) {
	for _, e := range r.ApplicationOrder() {
		if v, found := gpoSetting(e.GPO, kind, key, name); found {
			value, gpo, ok = v, e.GPO, true
		}
	}
	return
}

type secRule struct {
	kind, key, name string
	label           i18n.T
	bad             func(v string) bool
	sev             Severity
	dcOnly          bool // evaluated as the effective value on DCs
	requireOnDC     bool // missing on DCs is a finding
	fix             string
}

func atoi(v string) int { n, _ := strconv.Atoi(strings.TrimSpace(v)); return n }

var secRules = []secRule{
	{kind: "registry", key: `System\CurrentControlSet\Services\NTDS\Parameters`, name: "LDAPServerIntegrity", dcOnly: true, requireOnDC: true,
		label: i18n.T{FR: "Signature LDAP non exigée par les DC", EN: "LDAP signing not required by DCs"}, sev: High,
		bad: func(v string) bool { return atoi(v) < 2 }, fix: "Contrôleur de domaine : conditions requises pour la signature de serveur LDAP = Exiger la signature"},
	{kind: "registry", key: `System\CurrentControlSet\Services\LanManServer\Parameters`, name: "RequireSecuritySignature", dcOnly: true, requireOnDC: true,
		label: i18n.T{FR: "Signature SMB non exigée par les DC", EN: "SMB signing not required by DCs"}, sev: High,
		bad: func(v string) bool { return v != "1" }, fix: "Serveur réseau Microsoft : communications signées numériquement (toujours) = Activé"},
	{kind: "registry", key: `System\CurrentControlSet\Control\Lsa`, name: "LmCompatibilityLevel",
		label: i18n.T{FR: "NTLMv1/LM autorisés (LmCompatibilityLevel < 3)", EN: "NTLMv1/LM allowed (LmCompatibilityLevel < 3)"}, sev: High,
		bad: func(v string) bool { return atoi(v) < 3 }, fix: "Sécurité réseau : niveau d'authentification LAN Manager = Envoyer uniquement les réponses NTLMv2 (5)"},
	{kind: "registry", key: `System\CurrentControlSet\Control\Lsa`, name: "NoLMHash",
		label: i18n.T{FR: "Hash LM stocké (NoLMHash = 0)", EN: "LM hash stored (NoLMHash = 0)"}, sev: High,
		bad: func(v string) bool { return v == "0" }, fix: "Sécurité réseau : ne pas stocker de valeurs de hachage de niveau LAN Manager = Activé"},
	{kind: "registry", key: `System\CurrentControlSet\Services\LDAP`, name: "LDAPClientIntegrity",
		label: i18n.T{FR: "Signature LDAP client désactivée", EN: "LDAP client signing disabled"}, sev: Medium,
		bad: func(v string) bool { return v == "0" }, fix: "Sécurité réseau : conditions requises pour la signature de client LDAP = Négocier ou Exiger"},
	{kind: "registry", key: `System\CurrentControlSet\Services\LanmanWorkstation\Parameters`, name: "EnablePlainTextPassword",
		label: i18n.T{FR: "Envoi de mots de passe en clair aux serveurs SMB tiers", EN: "Clear-text passwords sent to third-party SMB servers"}, sev: High,
		bad: func(v string) bool { return v == "1" }, fix: "Client réseau Microsoft : envoyer un mot de passe non chiffré aux serveurs SMB tierce partie = Désactivé"},
	{kind: "system_access", name: "EnableGuestAccount",
		label: i18n.T{FR: "Compte Invité activé par GPO", EN: "Guest account enabled by GPO"}, sev: High,
		bad: func(v string) bool { return v == "1" }, fix: "Comptes : état du compte Invité = Désactivé"},
	{kind: "system_access", name: "ClearTextPassword",
		label: i18n.T{FR: "Chiffrement réversible des mots de passe", EN: "Reversible password encryption"}, sev: Critical,
		bad: func(v string) bool { return v == "1" }, fix: "Stocker les mots de passe en utilisant un chiffrement réversible = Désactivé"},
}

// dangerousPrivileges must never be granted to broad groups.
var dangerousPrivileges = []string{"SeDebugPrivilege", "SeTcbPrivilege", "SeBackupPrivilege", "SeRestorePrivilege",
	"SeTakeOwnershipPrivilege", "SeLoadDriverPrivilege", "SeImpersonatePrivilege", "SeAssignPrimaryTokenPrivilege",
	"SeCreateTokenPrivilege", "SeManageVolumePrivilege", "SeEnableDelegationPrivilege"}

func gpoSecurity(c *Ctx) Outcome {
	if !gptReadable(c) && len(c.Snap.GPOs) > 0 {
		return notEvaluable(noteSysvol)
	}
	links := gporesolve.LinkedTo(c.Ix)
	linked := func(g *model.GPO) bool {
		for _, l := range links[strings.ToUpper(g.GUID)] {
			if !l.Disabled {
				return true
			}
		}
		return false
	}
	var f []Finding
	// Effective values on DCs.
	var dcs []*model.Computer
	for _, pc := range c.Snap.Computers {
		if pc.IsDC() && pc.Enabled() {
			dcs = append(dcs, pc)
		}
	}
	for _, rule := range secRules {
		if !rule.dcOnly {
			continue
		}
		for _, dc := range dcs {
			res := gporesolve.ForDN(c.Ix, dc.DN)
			v, g, ok := Effective(res, rule.kind, rule.key, rule.name)
			switch {
			case ok && rule.bad(v):
				f = append(f, Finding{Object: dc.SAM, DN: g.DN, Severity: rule.sev,
					Message: i18n.T{FR: fmt.Sprintf("%s : valeur effective %s, imposée par « %s ».", rule.label.FR, v, g.DisplayName),
						EN: fmt.Sprintf("%s: effective value %s, set by \"%s\".", rule.label.EN, v, g.DisplayName)},
					Evidence:    []Evidence{ev(g.FileSysPath, rule.key+`\`+rule.name, v)},
					Remediation: "# GPO « " + g.DisplayName + " » : " + rule.fix})
			case !ok && rule.requireOnDC:
				f = append(f, Finding{Object: dc.SAM, DN: dc.DN, Severity: Medium,
					Message: i18n.T{FR: rule.label.FR + " : aucune GPO appliquée au DC ne l'impose (valeur locale inconnue).",
						EN: rule.label.EN + ": no GPO applied to the DC enforces it (local value unknown)."},
					Evidence:    []Evidence{ev(dc.DN, rule.key+`\`+rule.name, "(non défini/not set)")},
					Remediation: "# Default Domain Controllers Policy : " + rule.fix})
			}
		}
	}
	// Explicitly weak values in any linked GPO.
	for _, g := range c.Snap.GPOs {
		if g.GPT == nil || !linked(g) {
			continue
		}
		for _, rule := range secRules {
			if rule.dcOnly {
				continue
			}
			if v, ok := gpoSetting(g, rule.kind, rule.key, rule.name); ok && rule.bad(v) {
				f = append(f, Finding{Object: g.DisplayName, DN: g.DN, Severity: rule.sev,
					Message:     i18n.T{FR: fmt.Sprintf("%s (valeur %s).", rule.label.FR, v), EN: fmt.Sprintf("%s (value %s).", rule.label.EN, v)},
					Evidence:    []Evidence{ev(g.FileSysPath, strings.TrimPrefix(rule.key+`\`+rule.name, `\`), v)},
					Remediation: "# " + rule.fix})
			}
		}
		var privs []string
		for p := range g.GPT.Privileges {
			privs = append(privs, p)
		}
		sort.Strings(privs)
		for _, p := range privs {
			if !containsFold(dangerousPrivileges, p) {
				continue
			}
			for _, who := range g.GPT.Privileges[p] {
				sid := strings.TrimPrefix(who, "*")
				if !c.Ix.Broad(sid) {
					continue
				}
				f = append(f, Finding{Object: g.DisplayName, DN: g.DN, Severity: Critical,
					Message:     i18n.F("%s accordé à %s.", "%s granted to %s.", p, c.principalLabel(sid)),
					Evidence:    []Evidence{ev(g.FileSysPath, "GptTmpl.inf [Privilege Rights] "+p, strings.Join(g.GPT.Privileges[p], ","))},
					Remediation: "# Attribution des droits utilisateur : retirer " + c.principalLabel(sid) + " de " + p})
			}
		}
	}
	return fail(f)
}

func containsFold(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

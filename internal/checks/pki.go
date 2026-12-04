package checks

import (
	"fmt"
	"sort"
	"strings"

	"github.com/maxb1906/trousseau/internal/i18n"
	"github.com/maxb1906/trousseau/internal/model"
	"github.com/maxb1906/trousseau/internal/secdesc"
)

// AD CS (TRS-PKI): misconfigurations known as ESC1 to ESC8, read from the
// configuration partition only. Nothing is requested from the CA.

// Extended rights and usages of certificate templates.
const (
	GUIDCertEnroll     = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
	GUIDCertAutoEnroll = "a05b8cc2-17bc-4802-a710-e7c15ab866a2"

	EKUClientAuth     = "1.3.6.1.5.5.7.3.2"
	EKUPKINITClient   = "1.3.6.1.5.2.3.4"
	EKUSmartcardLogon = "1.3.6.1.4.1.311.20.2.2"
	EKUAnyPurpose     = "2.5.29.37.0"
	EKURequestAgent   = "1.3.6.1.4.1.311.20.2.1"
)

func init() {
	pkiRef := []string{"SpecterOps — Certified Pre-Owned (2021)", "MITRE ATT&CK T1649"}
	register(&Check{ID: "TRS-PKI-001", Family: "PKI", Severity: Critical, Effort: 1,
		Title: i18n.T{FR: "ESC1 — modèle de certificat où le demandeur choisit l'identité", NL: "ESC1 — certificaatsjabloon waarbij de aanvrager de identiteit kiest", EN: "ESC1 — certificate template letting the requester choose the identity"},
		Summary: i18n.T{FR: "Un modèle publié, utilisable pour s'authentifier, laisse le demandeur fournir le nom du sujet et est ouvert à un groupe large sans approbation : n'importe quel utilisateur obtient un certificat au nom d'un administrateur du domaine.",
			NL: "Een gepubliceerd sjabloon dat voor authenticatie bruikbaar is, laat de aanvrager de onderwerpnaam opgeven en staat open voor een brede groep zonder goedkeuring: elke gebruiker krijgt een certificaat op naam van een domeinbeheerder.",
			EN: "A published template usable for authentication lets the requester supply the subject name and is open to a broad group without approval: any user obtains a certificate as a domain administrator."},
		Remediation: i18n.T{FR: "Décocher « Fournir dans la demande » (certtmpl.msc, onglet Nom du sujet), ou exiger l'approbation du gestionnaire de certificats, et restreindre l'inscription à un groupe dédié.",
			NL: "Schakel « Opgeven in de aanvraag » uit (certtmpl.msc, tabblad Onderwerpnaam), of vereis goedkeuring door de certificaatbeheerder, en beperk de inschrijving tot een aparte groep.",
			EN: "Untick \"Supply in the request\" (certtmpl.msc, Subject Name tab), or require CA certificate manager approval, and restrict enrollment to a dedicated group."},
		Refs: pkiRef, Run: pkiESC1})
	register(&Check{ID: "TRS-PKI-002", Family: "PKI", Severity: High, Effort: 1,
		Title: i18n.T{FR: "ESC2 — modèle « tout usage » ouvert à un groupe large", NL: "ESC2 — sjabloon « elk doel » open voor een brede groep", EN: "ESC2 — \"any purpose\" template open to a broad group"},
		Summary: i18n.T{FR: "Un modèle publié sans usage restreint (Any Purpose ou aucun EKU) est inscriptible par un groupe large sans approbation : le certificat sert à tout, y compris comme agent d'inscription.",
			NL: "Een gepubliceerd sjabloon zonder beperkt gebruik (Any Purpose of geen EKU) is zonder goedkeuring inschrijfbaar voor een brede groep: het certificaat dient voor alles, ook als inschrijvingsagent.",
			EN: "A published template without a restricted usage (Any Purpose or no EKU) can be enrolled by a broad group without approval: the certificate works for anything, including as an enrollment agent."},
		Remediation: i18n.T{FR: "Restreindre les usages du modèle et l'inscription à un groupe dédié, ou dépublier le modèle.", NL: "Beperk het gebruik van het sjabloon en de inschrijving tot een aparte groep, of trek de publicatie in.", EN: "Restrict the template usages and enrollment to a dedicated group, or unpublish the template."},
		Refs:        pkiRef, Run: pkiESC2})
	register(&Check{ID: "TRS-PKI-003", Family: "PKI", Severity: High, Effort: 1,
		Title: i18n.T{FR: "ESC3 — agent d'inscription accessible à un groupe large", NL: "ESC3 — inschrijvingsagent toegankelijk voor een brede groep", EN: "ESC3 — enrollment agent available to a broad group"},
		Summary: i18n.T{FR: "Un modèle « Agent de demande de certificat » publié est inscriptible par un groupe large : son certificat permet de demander des certificats au nom d'autres utilisateurs.",
			NL: "Een gepubliceerd sjabloon « Certificaataanvraagagent » is inschrijfbaar voor een brede groep: met dat certificaat kan men certificaten aanvragen namens andere gebruikers.",
			EN: "A published \"Certificate Request Agent\" template can be enrolled by a broad group: its certificate allows requesting certificates on behalf of other users."},
		Remediation: i18n.T{FR: "Limiter l'inscription aux agents désignés et configurer des restrictions d'agent d'inscription sur l'AC.", NL: "Beperk de inschrijving tot de aangewezen agenten en stel beperkingen voor inschrijvingsagenten in op de CA.", EN: "Limit enrollment to designated agents and configure enrollment agent restrictions on the CA."},
		Refs:        pkiRef, Run: pkiESC3})
	register(&Check{ID: "TRS-PKI-004", Family: "PKI", Severity: Critical, Effort: 1,
		Title: i18n.T{FR: "ESC4 — modèle de certificat modifiable par un groupe large", NL: "ESC4 — certificaatsjabloon wijzigbaar door een brede groep", EN: "ESC4 — certificate template writable by a broad group"},
		Summary: i18n.T{FR: "Un groupe large peut modifier le modèle (contrôle total, écriture, propriétaire, DACL) : il peut le rendre vulnérable à ESC1 puis obtenir un certificat d'administrateur.",
			NL: "Een brede groep kan het sjabloon wijzigen (volledig beheer, schrijven, eigenaar, DACL): ze kan het kwetsbaar maken voor ESC1 en daarna een beheerderscertificaat verkrijgen.",
			EN: "A broad group can modify the template (full control, write, owner, DACL): it can make it vulnerable to ESC1, then obtain an administrator certificate."},
		Remediation: i18n.T{FR: "Retirer l'ACE ; seuls les administrateurs de l'entreprise doivent modifier les modèles.", NL: "Verwijder de ACE; alleen ondernemingsbeheerders mogen sjablonen wijzigen.", EN: "Remove the ACE; only Enterprise Admins should modify templates."},
		Refs:        pkiRef, Run: pkiESC4})
	register(&Check{ID: "TRS-PKI-005", Family: "PKI", Severity: Critical, Effort: 1,
		Title: i18n.T{FR: "ESC5 — objets de la PKI modifiables par un groupe large", NL: "ESC5 — PKI-objecten wijzigbaar door een brede groep", EN: "ESC5 — PKI objects writable by a broad group"},
		Summary: i18n.T{FR: "Un groupe large a des droits d'écriture sur le conteneur Public Key Services, les modèles, NTAuthCertificates ou une autorité de certification publiée : il peut publier un modèle ou une AC malveillante.",
			NL: "Een brede groep heeft schrijfrechten op de container Public Key Services, de sjablonen, NTAuthCertificates of een gepubliceerde certificeringsinstantie: ze kan een kwaadaardig sjabloon of een kwaadaardige CA publiceren.",
			EN: "A broad group has write rights on the Public Key Services container, the templates, NTAuthCertificates or a published certification authority: it can publish a malicious template or CA."},
		Remediation: i18n.T{FR: "Retirer l'ACE.", NL: "Verwijder de ACE.", EN: "Remove the ACE."},
		Refs:        pkiRef, Run: pkiESC5})
	register(&Check{ID: "TRS-PKI-006", Family: "PKI", Severity: High, Effort: 1,
		Title: i18n.T{FR: "ESC6 / ESC7 — configuration de l'autorité de certification", NL: "ESC6 / ESC7 — configuratie van de certificeringsinstantie", EN: "ESC6 / ESC7 — certification authority configuration"},
		Summary: i18n.T{FR: "EDITF_ATTRIBUTESUBJECTALTNAME2 (ESC6) et les droits ManageCA/ManageCertificates (ESC7) sont stockés sur l'AC elle-même (registre, sécurité de l'AC) : ils ne sont pas lisibles par LDAP.",
			NL: "EDITF_ATTRIBUTESUBJECTALTNAME2 (ESC6) en de rechten ManageCA/ManageCertificates (ESC7) staan op de CA zelf (register, CA-beveiliging): ze zijn niet leesbaar via LDAP.",
			EN: "EDITF_ATTRIBUTESUBJECTALTNAME2 (ESC6) and the ManageCA/ManageCertificates rights (ESC7) are stored on the CA itself (registry, CA security): they cannot be read over LDAP."},
		Remediation: i18n.T{FR: "Sur chaque AC : certutil -getreg policy\\EditFlags (le drapeau EDITF_ATTRIBUTESUBJECTALTNAME2 doit être absent) et vérifier l'onglet Sécurité de l'AC (certsrv.msc).",
			NL: "Op elke CA: certutil -getreg policy\\EditFlags (de vlag EDITF_ATTRIBUTESUBJECTALTNAME2 moet ontbreken) en controleer het tabblad Beveiliging van de CA (certsrv.msc).",
			EN: "On each CA: certutil -getreg policy\\EditFlags (the EDITF_ATTRIBUTESUBJECTALTNAME2 flag must be absent) and review the CA Security tab (certsrv.msc)."},
		Refs: pkiRef, Run: pkiESC67})
	register(&Check{ID: "TRS-PKI-007", Family: "PKI", Severity: Medium, Effort: 2,
		Title: i18n.T{FR: "ESC8 — inscription web à vérifier (relais NTLM)", NL: "ESC8 — webinschrijving te controleren (NTLM-relay)", EN: "ESC8 — web enrollment to check (NTLM relay)"},
		Summary: i18n.T{FR: "Si l'inscription web (certsrv) ou le service CES de l'AC accepte NTLM en HTTP, un attaquant relaie l'authentification d'un contrôleur de domaine et obtient son certificat. L'exposition réelle se vérifie depuis le réseau (sonde Arpent).",
			NL: "Als de webinschrijving (certsrv) of de CES-dienst van de CA NTLM via HTTP aanvaardt, kan een aanvaller de authenticatie van een domeincontroller doorsturen en zijn certificaat verkrijgen. De werkelijke blootstelling wordt vanaf het netwerk gecontroleerd (Arpent-sonde).",
			EN: "If the CA's web enrollment (certsrv) or CES service accepts NTLM over HTTP, an attacker relays a domain controller's authentication and obtains its certificate. Actual exposure is checked from the network (Arpent probe)."},
		Remediation: i18n.T{FR: "Désinstaller l'inscription web si elle est inutile ; sinon imposer HTTPS avec protection étendue de l'authentification (EPA) et désactiver NTLM sur IIS.",
			NL: "Verwijder de webinschrijving als ze niet nodig is; dwing anders HTTPS af met uitgebreide beveiliging voor verificatie (EPA) en schakel NTLM uit op IIS.",
			EN: "Uninstall web enrollment if unneeded; otherwise enforce HTTPS with Extended Protection for Authentication (EPA) and disable NTLM on IIS."},
		Refs: pkiRef, Run: pkiESC8})
}

var notePKI = i18n.T{
	FR: "Non évaluable : les objets AD CS (partition de configuration) n'ont pas été lus.",
	NL: "Niet te evalueren: de AD CS-objecten (configuratiepartitie) zijn niet gelezen.",
	EN: "Not evaluable: AD CS objects (configuration partition) were not read.",
}

var noteNoPKI = i18n.T{FR: "Aucune autorité de certification d'entreprise publiée dans l'annuaire.", NL: "Geen ondernemings-CA gepubliceerd in de directory.", EN: "No enterprise certification authority published in the directory."}

// pki returns the AD CS inventory, or the outcome to return.
func (c *Ctx) pki() (*model.PKI, *Outcome) {
	p := c.Snap.PKI
	switch {
	case p == nil || (c.Snap.HasGap(model.GapPKI) && len(p.Certs) == 0):
		o := notEvaluable(notePKI)
		return nil, &o
	case !p.Present:
		o := passNote(noteNoPKI)
		return nil, &o
	}
	return p, nil
}

// publishedBy returns the CAs publishing template name.
func publishedBy(p *model.PKI, name string) []string {
	var out []string
	for _, ca := range p.CAs {
		for _, t := range ca.Templates {
			if strings.EqualFold(t, name) {
				out = append(out, ca.Name)
			}
		}
	}
	return out
}

func canEnroll(a secdesc.ACE) bool {
	if !a.Allow() || !a.Effective() {
		return false
	}
	if a.Mask&secdesc.RightGenericAll != 0 || a.Mask&secdesc.FullControl == secdesc.FullControl {
		return true
	}
	ot := strings.ToLower(a.ObjectType)
	return a.Mask&secdesc.RightControlAccess != 0 && (ot == "" || ot == GUIDCertEnroll || ot == GUIDCertAutoEnroll)
}

// broadEnrollers lists the broad principals allowed to enroll; ok is false
// when the template descriptor was not read.
func (c *Ctx) broadEnrollers(t *model.CertTemplate) (sids []string, ok bool) {
	sd := c.SD(t.DN, t.SD)
	if sd == nil {
		return nil, false
	}
	seen := map[string]bool{}
	for _, a := range sd.DACL {
		s := string(a.SID)
		if c.Ix.Broad(s) && canEnroll(a) && !seen[s] {
			seen[s] = true
			sids = append(sids, s)
		}
	}
	return sids, true
}

func hasUsage(us []string, want ...string) bool {
	for _, u := range us {
		for _, w := range want {
			if u == w {
				return true
			}
		}
	}
	return false
}

func authUsage(t *model.CertTemplate) bool {
	u := t.Usages()
	return len(u) == 0 || hasUsage(u, EKUClientAuth, EKUPKINITClient, EKUSmartcardLogon, EKUAnyPurpose)
}

func anyPurpose(t *model.CertTemplate) bool {
	u := t.Usages()
	return len(u) == 0 || hasUsage(u, EKUAnyPurpose)
}

func noIssuanceControl(t *model.CertTemplate) bool {
	return t.EnrollmentFlag&model.CTFlagPendAllRequests == 0 && t.RASignatures == 0
}

func (c *Ctx) names(sids []string, lang string) string {
	var n []string
	for _, s := range sids {
		n = append(n, c.Ix.Name(s, lang))
	}
	sort.Strings(n)
	return strings.Join(n, ", ")
}

func templateLabel(t *model.CertTemplate) string {
	if t.DisplayName != "" && !strings.EqualFold(t.DisplayName, t.Name) {
		return t.Name + " (" + t.DisplayName + ")"
	}
	return t.Name
}

func templateEvidence(t *model.CertTemplate, cas []string) []Evidence {
	return []Evidence{
		ev(t.DN, "msPKI-Certificate-Name-Flag", fmt.Sprintf("0x%X", uint32(t.NameFlag))),
		ev(t.DN, "msPKI-Enrollment-Flag", fmt.Sprintf("0x%X", t.EnrollmentFlag)),
		ev(t.DN, "msPKI-RA-Signature", t.RASignatures),
		ev(t.DN, "EKU", strings.Join(t.Usages(), ",")),
		ev(t.DN, "certificateTemplates (CA)", strings.Join(cas, ",")),
	}
}

// approvalScript requires CA certificate manager approval on a template.
func approvalScript(t *model.CertTemplate) string {
	return fmt.Sprintf(`$dn = %s
$t = Get-ADObject -Identity $dn -Properties 'msPKI-Enrollment-Flag'
Set-ADObject -Identity $dn -Replace @{'msPKI-Enrollment-Flag' = ($t.'msPKI-Enrollment-Flag' -bor 2)}`, ps(t.DN))
}

// enrollRisk runs ESC1-3: published templates open to broad groups without
// issuance control and matching cond.
func (c *Ctx) enrollRisk(cond func(*model.CertTemplate) bool, msg func(t *model.CertTemplate, who i18n.T) i18n.T) Outcome {
	p, o := c.pki()
	if o != nil {
		return *o
	}
	var f []Finding
	read := false
	for _, t := range p.Certs {
		cas := publishedBy(p, t.Name)
		if len(cas) == 0 || !noIssuanceControl(t) || !cond(t) {
			if c.SD(t.DN, t.SD) != nil {
				read = true
			}
			continue
		}
		sids, ok := c.broadEnrollers(t)
		if !ok {
			continue
		}
		read = true
		if len(sids) == 0 {
			continue
		}
		who := i18n.T{FR: c.names(sids, "fr"), NL: c.names(sids, "en"), EN: c.names(sids, "en")}
		f = append(f, Finding{Object: templateLabel(t), DN: t.DN, Message: msg(t, who), Evidence: templateEvidence(t, cas), Remediation: approvalScript(t)})
	}
	if !read && len(p.Certs) > 0 {
		return notEvaluable(noteSD)
	}
	return fail(f)
}

func pkiESC1(c *Ctx) Outcome {
	return c.enrollRisk(func(t *model.CertTemplate) bool {
		return t.NameFlag&model.CTFlagEnrolleeSuppliesSubject != 0 && authUsage(t)
	}, func(t *model.CertTemplate, who i18n.T) i18n.T {
		return i18n.T{FR: fmt.Sprintf("%s peuvent demander un certificat d'authentification au nom de n'importe qui (sujet fourni dans la demande).", who.FR),
			NL: fmt.Sprintf("%s kunnen een authenticatiecertificaat aanvragen op naam van wie dan ook (onderwerp opgegeven in de aanvraag).", who.NL),
			EN: fmt.Sprintf("%s can request an authentication certificate as anyone (subject supplied in the request).", who.EN)}
	})
}

func pkiESC2(c *Ctx) Outcome {
	return c.enrollRisk(func(t *model.CertTemplate) bool {
		// ESC1 already reports templates with a supplied subject.
		return anyPurpose(t) && t.NameFlag&model.CTFlagEnrolleeSuppliesSubject == 0
	}, func(t *model.CertTemplate, who i18n.T) i18n.T {
		return i18n.T{FR: fmt.Sprintf("%s peuvent obtenir un certificat sans restriction d'usage.", who.FR),
			NL: fmt.Sprintf("%s kunnen een certificaat zonder gebruiksbeperking verkrijgen.", who.NL),
			EN: fmt.Sprintf("%s can obtain a certificate without usage restriction.", who.EN)}
	})
}

func pkiESC3(c *Ctx) Outcome {
	return c.enrollRisk(func(t *model.CertTemplate) bool {
		return hasUsage(t.Usages(), EKURequestAgent)
	}, func(t *model.CertTemplate, who i18n.T) i18n.T {
		return i18n.T{FR: fmt.Sprintf("%s peuvent devenir agents d'inscription.", who.FR),
			NL: fmt.Sprintf("%s kunnen inschrijvingsagent worden.", who.NL),
			EN: fmt.Sprintf("%s can become enrollment agents.", who.EN)}
	})
}

// pkiWriters lists broad principals with dangerous rights on an object
// (and a broad owner).
func (c *Ctx) pkiWriters(dn string, raw []byte) (map[string][]secdesc.Right, []string, bool) {
	sd := c.SD(dn, raw)
	if sd == nil {
		return nil, nil, false
	}
	per := map[string][]secdesc.Right{}
	var order []string
	add := func(s string, rs ...secdesc.Right) {
		if _, ok := per[s]; !ok {
			order = append(order, s)
		}
		per[s] = dedupRights(append(per[s], rs...))
	}
	if c.Ix.Broad(string(sd.Owner)) {
		add(string(sd.Owner), secdesc.WriteOwner)
	}
	for _, a := range sd.DACL {
		if !c.Ix.Broad(string(a.SID)) {
			continue
		}
		rs := filterRights(secdesc.Dangerous(a), func(r secdesc.Right) bool {
			return r != secdesc.AllExtendedRights && r != secdesc.ForceChangePassword
		})
		if len(rs) > 0 {
			add(string(a.SID), rs...)
		}
	}
	return per, order, true
}

func (c *Ctx) aclFindings(label, dn string, raw []byte, sev Severity) ([]Finding, bool) {
	per, order, ok := c.pkiWriters(dn, raw)
	if !ok {
		return nil, false
	}
	var f []Finding
	for _, s := range order {
		f = append(f, Finding{Object: label, DN: dn, Severity: sev,
			Message:     i18n.F("%s détient %s.", "%s heeft %s.", "%s holds %s.", c.Ix.Name(s, "en"), rightsString(per[s])),
			Evidence:    []Evidence{ev(dn, "nTSecurityDescriptor", fmt.Sprintf("Allow %s %s", s, rightsString(per[s])))},
			Remediation: removeACEScript(dn, s)})
	}
	return f, true
}

func pkiESC4(c *Ctx) Outcome {
	p, o := c.pki()
	if o != nil {
		return *o
	}
	var f []Finding
	read := false
	for _, t := range p.Certs {
		sev := Critical
		if len(publishedBy(p, t.Name)) == 0 {
			sev = High // not published: needs a CA admin to publish it
		}
		ff, ok := c.aclFindings(templateLabel(t), t.DN, t.SD, sev)
		read = read || ok
		f = append(f, ff...)
	}
	if !read && len(p.Certs) > 0 {
		return notEvaluable(noteSD)
	}
	return fail(f)
}

func pkiESC5(c *Ctx) Outcome {
	p, o := c.pki()
	if o != nil {
		return *o
	}
	type obj struct {
		label string
		o     *model.Object
	}
	objs := []obj{{"Public Key Services", p.Container}, {"Certificate Templates", p.Templates}, {"NTAuthCertificates", p.NTAuth}}
	for _, ca := range p.CAs {
		o := ca.Object
		objs = append(objs, obj{ca.Name, &o})
	}
	var f []Finding
	read := false
	for _, x := range objs {
		if x.o == nil {
			continue
		}
		ff, ok := c.aclFindings(x.label, x.o.DN, x.o.SD, Critical)
		read = read || ok
		f = append(f, ff...)
	}
	if !read {
		return notEvaluable(noteSD)
	}
	return fail(f)
}

func caNames(p *model.PKI) string {
	var n []string
	for _, ca := range p.CAs {
		h := ca.DNSHostName
		if h == "" {
			h = "?"
		}
		n = append(n, ca.Name+" ("+h+")")
	}
	return strings.Join(n, ", ")
}

func pkiESC67(c *Ctx) Outcome {
	p, o := c.pki()
	if o != nil {
		return *o
	}
	return notEvaluable(i18n.F("Non évaluable par LDAP : à vérifier sur l'AC %s (certutil -getreg policy\\EditFlags ; sécurité de l'AC dans certsrv.msc).",
		"Niet te evalueren via LDAP: te controleren op de CA %s (certutil -getreg policy\\EditFlags; CA-beveiliging in certsrv.msc).",
		"Not evaluable over LDAP: check on the CA %s (certutil -getreg policy\\EditFlags; CA security in certsrv.msc).", caNames(p)))
}

func pkiESC8(c *Ctx) Outcome {
	p, o := c.pki()
	if o != nil {
		return *o
	}
	var f []Finding
	for _, ca := range p.CAs {
		if ca.DNSHostName == "" {
			continue
		}
		var http []string
		for _, s := range ca.EnrollmentServers {
			if strings.Contains(strings.ToLower(s), "http://") {
				http = append(http, s)
			}
		}
		sev := Medium
		msg := i18n.F("Vérifier depuis le réseau http://%s/certsrv/ (inscription web) : NTLM en HTTP permet le relais.",
			"Controleer vanaf het netwerk http://%s/certsrv/ (webinschrijving): NTLM via HTTP maakt relay mogelijk.",
			"Check from the network http://%s/certsrv/ (web enrollment): NTLM over HTTP enables relaying.", ca.DNSHostName)
		evs := []Evidence{ev(ca.DN, "dNSHostName", ca.DNSHostName)}
		if len(http) > 0 {
			sev = High
			msg = i18n.F("Service d'inscription CES annoncé en HTTP : %s.", "CES-inschrijvingsdienst aangekondigd via HTTP: %s.", "CES enrollment service advertised over HTTP: %s.", strings.Join(http, ", "))
			evs = append(evs, ev(ca.DN, "msPKI-Enrollment-Servers", strings.Join(ca.EnrollmentServers, " | ")))
		}
		f = append(f, Finding{Object: ca.Name, DN: ca.DN, Severity: sev, Message: msg, Evidence: evs,
			Remediation: "# certsrv.msc / IIS : HTTPS + Extended Protection, NTLM désactivé (ou Uninstall-AdcsWebEnrollment)"})
	}
	if len(f) == 0 {
		return pass()
	}
	return info(f, i18n.T{FR: "À confirmer par la sonde réseau (Arpent) : l'annuaire n'indique pas si IIS accepte NTLM en HTTP.",
		NL: "Te bevestigen met de netwerksonde (Arpent): de directory geeft niet aan of IIS NTLM via HTTP aanvaardt.",
		EN: "To be confirmed by the network probe (Arpent): the directory does not tell whether IIS accepts NTLM over HTTP."})
}

# Trousseau

Audit en lecture seule d'Active Directory et du lien hybride Entra ID. Outil de la suite d'audit
**Géomètre** (console : édition Audit du moteur `socle/console`) ; contrat des consoles :
`github.com/maxb1906/socle/v2/suite` (`trousseau suite info|run`, `cmd/trousseau/suite.go`).
Cadrage complet : docs/cadrage.md (à lire avant toute tâche).

## Règles non négociables
- Lecture seule stricte : aucune écriture LDAP/SMB, aucune modification d'objet.
- Aucune action offensive : jamais de demande de ticket TGS/AS, de cassage
  ni d'extraction de secrets. Les détections se font uniquement par lecture d'attributs.
- Doit fonctionner avec un compte utilisateur standard ; un contrôle impossible
  à évaluer est marqué « non évaluable », jamais ignoré en silence.
- Le contenu de cpassword (GPP) et les mots de passe LAPS ne sont jamais lus ni affichés.

## Technique
- Go, binaire unique, cibles windows/amd64 et windows/arm64 (Windows 10/11, Server 2016+ joints au domaine).
- Codes de sortie du contrat v2 (0/1/2 selon les défauts, 3 erreur, 4 interrompu, 7 usage) ;
  `replace ../socle` dans go.mod tant que le socle v2 n'est pas publié.
- Développement sur une devbox Linux arm64 : compiler avec
  GOOS=windows GOARCH=amd64 go build -o dist/trousseau.exe ./cmd/trousseau (CLI seule),
  ou `make build-all` pour les exe complets (amd64, arm64) avec l'interface Wails (frontend Svelte, balises desktop,production).
- Interface Wails (décision du 2026-11-27) : frontend/ (Svelte 5), liaisons dans internal/gui ;
  chaînes FR/NL/EN dans internal/i18n/{fr,nl,en}.json (tests de complétude) ; textes des contrôles
  i18n.T{FR, NL, EN} (repli nl → en → fr), TestDutch vérifie le néerlandais sur les labs.
- Code spécifique à Windows (SSPI, DsGetDcName) isolé derrière des build tags ;
  les parseurs (secdesc, sysvol, checks) restent portables et testables sous Linux
  avec go test ./... à partir de testdata/.
- Contrôles identifiés TRS-<FAMILLE>-NNN, textes FR/NL/EN, remédiation PowerShell indicative.
- Licence GPL-3.0.

## Méthode
- Avancer par jalons (M0 → M6, voir cadrage §10), un jalon validé avant le suivant.
- Petits commits, tests à chaque parseur.

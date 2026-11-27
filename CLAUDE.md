# Trousseau

Audit en lecture seule d'Active Directory et du lien hybride Entra ID.
Cadrage complet : docs/cadrage.md (à lire avant toute tâche).

## Règles non négociables
- Lecture seule stricte : aucune écriture LDAP/SMB, aucune modification d'objet.
- Aucune action offensive : jamais de demande de ticket TGS/AS, de cassage
  ni d'extraction de secrets. Les détections se font uniquement par lecture d'attributs.
- Doit fonctionner avec un compte utilisateur standard ; un contrôle impossible
  à évaluer est marqué « non évaluable », jamais ignoré en silence.
- Le contenu de cpassword (GPP) et les mots de passe LAPS ne sont jamais lus ni affichés.

## Technique
- Go, binaire unique, cible windows/amd64 (Windows 10/11, Server 2016+ joints au domaine).
- Développement sur une devbox Linux arm64 : compiler avec
  GOOS=windows GOARCH=amd64 go build -o dist/trousseau.exe ./cmd/trousseau (CLI seule),
  ou `make windows` pour l'exe complet avec l'interface Wails (frontend Svelte, balises desktop,production).
- Interface Wails (décision du 2026-11-27) : frontend/ (Svelte 5), liaisons dans internal/gui ;
  chaînes FR/EN dans internal/i18n/{fr,en}.json (tests de complétude).
- Code spécifique à Windows (SSPI, DsGetDcName) isolé derrière des build tags ;
  les parseurs (secdesc, sysvol, checks) restent portables et testables sous Linux
  avec go test ./... à partir de testdata/.
- Contrôles identifiés TRS-<FAMILLE>-NNN, textes FR/EN, remédiation PowerShell indicative.
- Licence GPL-3.0.

## Méthode
- Avancer par jalons (M0 → M6, voir cadrage §10), un jalon validé avant le suivant.
- Petits commits, tests à chaque parseur.

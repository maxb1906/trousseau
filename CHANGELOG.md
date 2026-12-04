# Changelog

## Non publié — pistes (lot geometre)

- Famille **TRS-PKI** (AD CS, lecture de la partition de configuration) : ESC1, ESC2, ESC3, ESC4, ESC5 ; ESC6/ESC7
  « non évaluable » avec la commande à lancer sur l'AC ; ESC8 en information (HTTP du CES annoncé, `certsrv` à
  confirmer par une sonde réseau). Modèles non publiés ignorés pour ESC1-3, signalés en Élevé pour ESC4.
- Famille **TRS-TIER** : comptes de niveau 0 sans restriction d'ouverture de session (info), membres de groupes
  métier, absence de GPO « Interdire l'ouverture de session » pour les Admins du domaine hors DC.
- Collecte : `userWorkstations`, `msDS-AssignedAuthNPolicySilo`, étape `pki` ; lab de test complété ; 47 contrôles.

## 1.0.0 — réorganisation des suites (décembre 2026, première publication)

- Outil de la suite d'audit **Géomètre** : sous-commande `suite` (contrat v2 du socle, `trousseau suite
  info|run`), profil `rapide` (portée domaine, une fois depuis la console), analyse hors ligne par le
  paramètre `inventaire` ; conformité vérifiée par le kit du socle (`TestSuiteConformance`, `suitecheck`).
- **Néerlandais** : interface, rapports, 37 contrôles, constats, chemins d'élévation et pont Aplomb.
- **Codes de sortie du contrat v2** : 0 / 1 / 2 selon les défauts de l'audit (auparavant toujours 0),
  3 erreur (auparavant 1), 7 mauvaise utilisation (auparavant 2), 4 interrompu.
- Exe Windows amd64 **et arm64** ; CI GitHub (tests Linux/Windows, build, fumée Windows, suitecheck) et
  release GoReleaser (`trousseau_<version>_windows_<arch>.zip` + `SHA256SUMS`).

## Développement initial — 2026-11-27 (jalons M0 à M6, non publié)

- Collecte en lecture seule : bind Kerberos SSPI (LDAPS/StartTLS avec liaison de canal, LDAP en repli),
  recherche paginée, récupération par plage, SD_FLAGS sans SACL, garde contre les attributs secrets.
- SYSVOL/NETLOGON : GPT.INI, GptTmpl.inf (UTF-16), Registry.pol (PReg), préférences GPP (cpassword
  signalé, jamais lu), scripts (identifiants masqués), ACL NTFS.
- 37 contrôles TRS-PRIV/HYG/GPO/HYB, statut « non évaluable » explicite.
- Résolution des GPO effectives (ordre, blocage, appliqué, filtrage de sécurité).
- Chemins d'élévation à 1–2 sauts, score par famille (échelle Aplomb), top 10 impact/effort.
- Pont Aplomb : table des 57 règles, import du JSON d'Aplomb, diagnostic par faille.
- Rapports HTML autonome, JSON versionné, Markdown, en français et en anglais.
- Interface Wails (Svelte 5) et ligne de commande dans le même exe.

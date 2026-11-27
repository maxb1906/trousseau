# Changelog

## 1.0.0 — 2026-11-27 (à valider sur le lab)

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

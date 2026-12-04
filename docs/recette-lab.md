# Recette sur le lab Windows

La devbox ne peut pas exécuter l'exe : la collecte réelle utilise SSPI, DsGetDcName, SMB et les ACL NTFS,
et l'interface utilise WebView2. Tout ce qui est portable est couvert par `go test ./...` sur les domaines
synthétiques de `testdata/`. Ces domaines reprennent les pièges du lab : toutes les détections attendues
sont vérifiées, avec zéro échec sur le domaine propre. Ce document liste ce qui reste à valider sur le lab
Proxmox (cadrage § 10 et § 11).

Préparation : copier `dist/trousseau.exe` sur le poste client joint, puis ouvrir une session avec un
**compte utilisateur standard** (pas d'administrateur).

## M0 — Bind, pagination, inventaire

- [ ] `trousseau export --out inv.json` aboutit sans erreur.
- [ ] Le mode de liaison affiché dans le rapport (`bind_mode`) est noté. L'ordre de préférence est
      `ldaps` (LDAPS + liaison de canal), puis `starttls`, puis `ldap`.
      - Sans certificat LDAPS sur le DC, on obtient `ldap`. Vérifier qu'un DC qui exige la signature LDAP
        refuse ce mode. C'est une limite connue de go-ldap, qui ne signe pas en SASL : installer un
        certificat LDAPS (AD CS ou certificat manuel) lève cette limite.
- [ ] Les comptes de l'inventaire correspondent à
      `(Get-ADUser -Filter *).Count` et `(Get-ADComputer -Filter *).Count`, lancés avec un compte admin.
- [ ] Un groupe de plus de 1 500 membres (BadBlood) est complet : vérifie la récupération par plage.
- [ ] `--lent` : la collecte est nettement plus longue (pause de 400 ms entre les pages).
- [ ] Wireshark ou les journaux du DC ne montrent aucune écriture LDAP et aucun événement 4769/4768 lié
      à des comptes de service.
- [ ] Aucune requête ne demande `ms-Mcs-AdmPwd` ni `msLAPS-Password`. La garde est testée unitairement
      (`TestCheckAttrs`) ; vérifier en plus par capture réseau.

## M1 — HYG

- [ ] Les 14 contrôles HYG ont un statut cohérent avec le lab. HYG-007 (PSO) doit être « non évaluable »
      avec le compte standard.
- [ ] Le Server 2012 R2 du lab est remonté par HYG-008.

## M2 — PRIV et descripteurs de sécurité

- [ ] Les ACL piégées par BadBlood et GOAD sont détectées par PRIV-006, PRIV-007 et PRIV-011.
- [ ] Sur un domaine fraîchement promu, aucun faux positif sur PRIV-006 et PRIV-007.
- [ ] Les SD sont bien renvoyés au compte standard grâce au contrôle SD_FLAGS (OWNER|GROUP|DACL). Sinon,
      on voit le manque `security_descriptors` et les contrôles « non évaluables ».

## M3 — SYSVOL, GPO, résolution

- [ ] Pour trois postes témoins, `trousseau gpo-effectives <poste>` donne la même liste et le même ordre
      que `gpresult /scope computer /r`, lancé en admin sur le poste.
      Points d'attention :
      - ordre des liens (la dernière entrée de `gPLink` est l'ordre de liaison 1) ;
      - blocage d'héritage et liens appliqués ;
      - filtrage de sécurité ;
      - liens de site, non lus.
- [ ] Une préférence avec `cpassword` placée dans le lab est remontée par GPO-003, sans que la valeur
      apparaisse nulle part (HTML, JSON, MD, inventaire).
- [ ] Les ACL NTFS des scripts sont lues sur `\\domaine\SYSVOL` et `NETLOGON` (GPO-004 évaluable).

## M4 — HYB

- [ ] Sur le lab hybride, Entra Connect est détecté : compte `MSOL_*`, serveur identifié, droits DCSync
      signalés.
- [ ] Le compte `AZUREADSSOACC` et l'âge de sa clé sont remontés.

## M5 — Pont Aplomb

- [ ] Exécuter `aplomb.exe audit` sur un poste, puis `trousseau audit --aplomb aplomb-*.json` : chaque
      faille corrigeable par GPO reçoit un diagnostic. Un test unitaire vérifie la présence des 57 règles
      dans la table.

## M6 — Interface et livraison

- [ ] Double-clic sur `trousseau.exe` : la fenêtre s'ouvre et la console disparaît.
- [ ] Test de lancement automatisable : `trousseau.exe gui --smoke` ferme la fenêtre dès qu'elle est prête
      (code 0).
- [ ] Le changement de langue FR/NL/EN met à jour l'interface et le rapport (relire le néerlandais).
- [ ] Sur Windows Server sans WebView2 : message de repli, puis audit en console.
- [ ] Le profil WebView2 est créé sous `%TEMP%\trousseau-webview2\<pid>` puis supprimé à la fermeture.
- [ ] Rapport HTML relu et signature du binaire (non faite : aucun certificat disponible).

## Suite Géomètre (réorganisation, contrat v2)

- [ ] `trousseau.exe suite info --json` : contrat 2, profil `rapide`, portée `domaine`.
- [ ] Depuis le bundle `geometre-suite` (ou `suite-complete`), sur le poste client joint au domaine :
      `geometre tools --verify` montre Trousseau « prêt » (amd64 et arm64).
- [ ] `geometre run --profile bilan-domaine --target DC01` : écran de confirmation (empreinte LDAP signalée),
      Trousseau exécuté **une seule fois** depuis la console, puis Aplomb (profil `dc`) sur DC01 et Arpent ;
      la synthèse du dossier reprend le score, les contrôles en défaut et les « non évaluables ».
- [ ] `trousseau export --out inv.json` puis `geometre targets import trousseau inv.json --ou "OU=Postes"` :
      seuls les ordinateurs Windows actifs de l'OU sont proposés.
- [ ] Codes de sortie : `trousseau audit` renvoie 2 sur le lab vulnérable, 0 ou 1 sur un domaine propre ;
      `trousseau frobnicate` renvoie 7 ; DC injoignable (`--dc nope.invalid`) renvoie 3.
- [ ] Exe arm64 sur un poste Windows 11 ARM joint : collecte et interface identiques à amd64.

## Pistes — AD CS et niveaux (lot geometre, 2026-12)
- [ ] Lab ADCS (AC d'entreprise sur un serveur membre) : modèle dupliqué de « Utilisateur » avec « Fournir dans la demande » et inscription Utilisateurs du domaine → TRS-PKI-001 ; même modèle avec approbation du gestionnaire → plus de constat.
- [ ] Modèle « Agent d'inscription » ouvert aux Utilisateurs du domaine → TRS-PKI-003 ; ACE « Écriture » des Utilisateurs authentifiés sur un modèle → TRS-PKI-004.
- [ ] Compte standard : les descripteurs des modèles sont lus (sinon « non évaluable », jamais « conforme »).
- [ ] Inscription web installée : TRS-PKI-007 donne l'URL `http://<ac>/certsrv/` ; confirmer avec la sonde Arpent.
- [ ] TRS-TIER-003 : GPO « Interdire l'ouverture d'une session locale » pour Admins du domaine liée à l'OU des postes → conforme ; liée seulement à l'OU Domain Controllers → en défaut.
- [ ] Domaine sans AD CS : TRS-PKI-* conformes avec la note « aucune autorité de certification ».

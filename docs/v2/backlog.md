# WikiNess 2.0 — backlog corrigé

**Gate 0 · Identifiants proposés à rapprocher du registre MCPionce · [SDD](sdd.md) · [Traçabilité](traceability-matrix.md) · [Premier lot](first-lot.md)**

Les sous-tickets sont livrables indépendamment, sauf dépendance explicite. Les tickets agrégateurs résument leur famille et ne sont fermés qu’à réception des sous-tickets indiqués. La preuve de sortie de chaque ticket suit la [Definition of Done](definition-of-done.md).

## Consolidation et cœur

| Ticket | Livrable | Dépendances | Critères vérifiables | Exigences |
|---|---|---|---|---|
| WN-020 | Référence, décision PR nº 1, audit, SDD, revue et backlog. | — | SHA actuels et post-intégration une fois décidé, contrats rejoués, décisions et risques signés en revue. | F06 Q07 |
| WN-021 | Baselines et CI Windows/Linux. Tests de provenance et correction 0.1 compatible si validée. | WN-020 | Fixtures SQLite, contrats machine et hors ligne, latence, startup, mémoire, taille, couverture. Protéger l’union des sources connues et vérifier le comportement existant. L’attribution par observation relève de WN-023 et WN-024. | F02 F06 Q01 Q02 Q03 Q05 Q06 |
| WN-022 | Licence projet et qualification/redistribution des flux historiques. | WN-020 | Titulaire, licence de code et règles de NVD, EPSS et KEV documentés avec preuves de qualification. | F03 F07 Q07 Q08 |
| WN-023 | Modèle SQL et migration avec restauration. | WN-021 | Schéma versionné, FTS, états contrôlés, sauvegarde WAL, interruption, collision, course et restauration vérifiées sur Windows/Linux. | F02 F06 Q03 Q04 Q05 Q06 |
| WN-024 | Identité, révisions attribuées et projections. | WN-023 | Alias, rétractation, fusion réversible, conflits et CVSS concurrents. Projections stables et preuves corrélées. | F02 Q03 Q04 Q05 |
| WN-025 | Registre, checkpoints, cycle de vie et observabilité. | WN-022, WN-023 | Corpus négatif, 403/429/5xx, quarantaine bornée, budgets, code d’état, rétention, paginations et checkpoint atomique. | F03 Q03 Q04 Q05 Q07 Q08 |
| WN-026 | NVD, EPSS et KEV sur le tronc commun. | WN-022, WN-024, WN-025 | Compatibilité, rejeu, preuves indépendantes et tests de couverture du cœur. Une panne NVD n’interrompt pas KEV ni EPSS des CVE déjà présentes. Preuves de synchronisation réelle séparées. | F02 F03 F06 Q03 Q04 Q05 Q08 |

## Multisource et bulletins

| Ticket | Livrable | Dépendances | Critères vérifiables | Exigences |
|---|---|---|---|---|
| WN-027 | CVE List V5. | WN-026 | Révision amont figée, delta, rejet/retrait, CVE commun à NVD et provenance distincte. | F02 F03 Q03 Q08 |
| WN-028 | OSV et plages par écosystème. | WN-026 | Identité paquet et alias attesté, vecteurs PEP 440/SemVer, plages et inconnus. | F02 F03 F04 Q03 Q08 |
| WN-029.01 | GitHub Advisory Database. | WN-027, WN-028 | Corrélation CVE/GHSA/OSV avec avis multi-CVE et préservation de ses relations. | F02 F03 Q03 Q08 |
| WN-029.02 | CISA Vulnrichment. | WN-026 | Enrichissement attribué et distinction entre émetteur de métrique et agrégateur. | F02 F03 Q03 Q08 |
| WN-029.03 | ENISA EUVD. | WN-026 | Identifiant EUVD et corrélation sur assertion vérifiée, preuve de reprise. | F02 F03 Q03 Q08 |
| WN-029.04 | MITRE CWE. | WN-026 | Version de taxonomie, classification attribuée, recherche par CWE. | F02 F03 Q03 Q08 |
| WN-029.05 | NVD CPE Dictionary. | WN-026 | Identité CPE et liens produits attribués, dépréciation et reprise. | F02 F03 F04 Q03 Q08 |
| WN-029.06 | Étude Vulnerability-Lookup. | WN-026 | Provenance indirecte et conditions validées ou décision documentée. Ne compte que si L5. | F03 Q07 Q08 |
| WN-029.07 | Étude CERT/CC. | WN-026 | Contrat de flux structuré et droits qualifiés ou décision d’écart. | F03 Q07 Q08 |
| WN-029.08 | Étude GCVE. | WN-026 | Qualification de namespace et fédération, portée et risque exposés. | F02 Q07 Q08 |
| WN-029 | Agrégation des référentiels P0. | WN-029.01, WN-029.02, WN-029.03, WN-029.04, WN-029.05 | Cinq dossiers fournisseurs indépendants avec preuves et état. Les études ne bloquent pas ce lot. | F02 F03 Q03 Q08 |
| WN-030.01 | Parseur CSAF/VEX générique. | WN-025, WN-028 | Fixtures produits multiples, statut VEX daté, contraintes et refus d’entrées invalides. | F02 F04 Q07 |
| WN-030.02 | Parseur CVRF générique. | WN-025 | Fixtures CVRF, version de publication, statut par produit et sécurité XML. | F02 F04 Q07 |
| WN-030.03 | Microsoft MSRC. | WN-030.02 | Versions Windows, KB/correctifs conditionnels et preuves d’applicabilité. | F02 F03 F04 Q08 |
| WN-030.04 | Red Hat. | WN-030.01 | Données CSAF, RPM, rétroportage et provenance vérifiée. | F02 F03 F04 Q08 |
| WN-030.05 | Debian. | WN-025, WN-028 | Flux qualifié, comparateur Debian, état et version corrigée selon la distribution. | F02 F03 F04 Q08 |
| WN-030.06 | CERT-FR. | WN-025 | Flux structuré validé, rattachement de bulletin et recommandations attribuées. | F02 F03 F04 Q08 |
| WN-030.07 | Cisco PSIRT. | WN-030.01 | Contrat de flux qualifié, version de firmware et observation par gamme. | F02 F03 F04 Q08 |
| WN-030 | Agrégation de l’intelligence éditeur. | WN-030.03, WN-030.04, WN-030.05, WN-030.06, WN-030.07 | Les parseurs sont réutilisables et les preuves fournisseurs restent distinctes. | F02 F04 Q03 Q08 |
| WN-031 | Jalon 15 sources L5 et registre par famille. | WN-026, WN-027, WN-028, WN-029, WN-030 | 15 dossiers qualifiés, synchronisés réellement et corrélés. Si un flux doit être remplacé, prévoir un sous-ticket avec preuve équivalente. Les 50+ restent ultérieurs. | F03 Q03 Q07 Q08 |

## Recherche, distribution et écosystème

| Ticket | Livrable | Dépendances | Critères vérifiables | Exigences |
|---|---|---|---|---|
| WN-032 | Recherche littérale, avancée, versions, FTS5/BM25 et pagination. | WN-024, WN-026, WN-028 | Plan d’index, corpus Windows représentatif et P95. Latence CLI complète, RAM et SQLite reportés distinctement. | F01 F04 F06 Q01 Q02 |
| WN-033 | Priorité, remédiation, exports et compatibilité. | WN-028, WN-030.03, WN-032 | Conserver legacy-v1, valider defensive-v2 et publier schémas JSON/CSV/NDJSON, codes et notes de migration. | F04 F05 F06 Q07 |
| WN-034 | Diagnostics, registre, maintenance et chemins natifs. | WN-021, WN-023, WN-025 | `doctor`, compatibilité de `sources`, `sources status`, `db` explicite, métriques expurgées et chemins Unicode, espaces et longs. | F03 F06 Q01 Q04 Q06 |
| WN-035.01 | Prototype Windows précoce. | WN-021 | Build technique PyInstaller, FTS5, PowerShell, empreinte et smoke sous compte standard en VM propre. | F07 Q06 Q07 |
| WN-035.02 | Release stable Windows x64 et paquet Python. | WN-022, WN-026, WN-031, WN-032, WN-033, WN-034, WN-035.01 | Tous F01–F07 et Q01–Q08 obligatoires attestés. SBOM, verrouillage, signature, SHA-256, attestations, pas de Python sur l’hôte cible, installation et désinstallation, restauration. | F01 F02 F03 F04 F05 F06 F07 Q01 Q02 Q03 Q04 Q05 Q06 Q07 Q08 |
| WN-035 | Agrégation distribution Windows. | WN-035.01, WN-035.02 | Prototype et stable clairement distingués. | F07 Q06 Q07 |
| WN-036 | WinGet, Scoop et cibles élargies. | WN-035 | Installation et mise à jour mesurées par cible publiée. La couverture du cœur relève de WN-021 et du jalon cœur avant nouveaux flux. | F07 Q06 Q07 |
| WN-037 | TUI Textual. | WN-032, WN-033, WN-034 | Consultation clavier et parité hors ligne. | F01 F06 Q01 |
| WN-038 | API locale et MCP en lecture seule, intégration OSSOC. | WN-032, WN-033, WN-034 | Parité CLI, écoute locale et contrôles de taille, lecture seule et contenu externe traité comme donnée. | F02 F06 Q01 Q07 |
| WN-039 | Arbitrage GUI. | WN-037 | Décision produit. Si PySide6 retenu, preuve de navigation et packaging avec moteur partagé. | F01 Q01 Q06 |

Le parcours sépare prototype Windows précoce, mise en œuvre du cœur et publication stable. La constitution des 15 sources L5 précède la stable même si elle chevauche le développement de la recherche. Les objectifs d’écosystème sont indépendants du go de release CLI.

# Matrice de traçabilité bidirectionnelle

Dérivée des identifiants du [SDD](sdd.md) et du [backlog](backlog.md). La présence d’un ticket atteste la couverture du plan. La réalisation repose sur les preuves associées aux critères d’acceptation.

## Exigences vers tickets

| Exigence | Contrat | Tickets |
|---|---|---|
| F01 | Rechercher par alias, texte, produit, écosystème et version avec filtres composables. | WN-032, WN-035.02, WN-037, WN-039 |
| F02 | Consulter une fiche canonique, alias, observations concurrentes CVSS/CWE/EPSS/KEV, bulletins et provenance. | WN-021, WN-023, WN-024, WN-026, WN-027, WN-028, WN-029.01, WN-029.02, WN-029.03, WN-029.04, WN-029.05, WN-029.08, WN-029, WN-030.01, WN-030.02, WN-030.03, WN-030.04, WN-030.05, WN-030.06, WN-030.07, WN-030, WN-035.02, WN-038 |
| F03 | Synchroniser par flux et point de reprise avec état, historique, validation, quarantaine et reprises. | WN-022, WN-025, WN-026, WN-027, WN-028, WN-029.01, WN-029.02, WN-029.03, WN-029.04, WN-029.05, WN-029.06, WN-029.07, WN-029, WN-030.03, WN-030.04, WN-030.05, WN-030.06, WN-030.07, WN-031, WN-034, WN-035.02 |
| F04 | Vérifier les versions affectées et corrigées et consulter les remédiations. | WN-028, WN-029.05, WN-030.01, WN-030.02, WN-030.03, WN-030.04, WN-030.05, WN-030.06, WN-030.07, WN-030, WN-032, WN-033, WN-035.02 |
| F05 | Prioriser selon un profil historique conservé et une politique défensive expliquée. | WN-033, WN-035.02 |
| F06 | Préserver le contrat historique et fournir CLI, CSV et JSON documentés, avec guides utilisateur et développeur. | WN-020, WN-021, WN-023, WN-026, WN-032, WN-033, WN-034, WN-035.02, WN-037, WN-038 |
| F07 | Distribuer un exécutable Windows x64, un ZIP portable et un paquet Python multi-hôtes. | WN-022, WN-035.01, WN-035.02, WN-035, WN-036 |
| Q01 | Consultation intégralement hors ligne. | WN-021, WN-032, WN-034, WN-035.02, WN-037, WN-038, WN-039 |
| Q02 | Recherche simple P95 ≤ 100 ms sur le poste de référence. | WN-021, WN-032, WN-035.02 |
| Q03 | Attribution de 100 % des observations et conservation des conflits. | WN-021, WN-023, WN-024, WN-025, WN-026, WN-027, WN-028, WN-029.01, WN-029.02, WN-029.03, WN-029.04, WN-029.05, WN-029, WN-030, WN-031, WN-035.02 |
| Q04 | Transactions, migrations restaurables, reprises, tolérance aux échecs et idempotence. | WN-023, WN-024, WN-025, WN-026, WN-034, WN-035.02 |
| Q05 | ≥ 90 % de couverture des lignes du cœur. | WN-021, WN-023, WN-024, WN-025, WN-026, WN-035.02 |
| Q06 | Windows natif et fonctionnement multiplateforme. | WN-021, WN-023, WN-034, WN-035.01, WN-035.02, WN-035, WN-036, WN-039 |
| Q07 | Confiance à la livraison et données externes passives. | WN-020, WN-022, WN-025, WN-029.06, WN-029.07, WN-029.08, WN-030.01, WN-030.02, WN-031, WN-033, WN-035.01, WN-035.02, WN-035, WN-036, WN-038 |
| Q08 | Au moins 15 sources qualifiées, synchronisées et corrélées pour la stable. | WN-022, WN-025, WN-026, WN-027, WN-028, WN-029.01, WN-029.02, WN-029.03, WN-029.04, WN-029.05, WN-029.06, WN-029.07, WN-029.08, WN-029, WN-030.03, WN-030.04, WN-030.05, WN-030.06, WN-030.07, WN-030, WN-031, WN-035.02 |

## Tickets vers exigences

| Ticket | Livrable | Exigences |
|---|---|---|
| WN-020 | Référence, décision PR nº 1, audit, SDD, revue et backlog. | F06, Q07 |
| WN-021 | Baselines et CI Windows/Linux. Tests de provenance et correction 0.1 compatible si validée. | F02, F06, Q01, Q02, Q03, Q05, Q06 |
| WN-022 | Licence projet et qualification/redistribution des flux historiques. | F03, F07, Q07, Q08 |
| WN-023 | Modèle SQL et migration avec restauration. | F02, F06, Q03, Q04, Q05, Q06 |
| WN-024 | Identité, révisions attribuées et projections. | F02, Q03, Q04, Q05 |
| WN-025 | Registre, checkpoints, cycle de vie et observabilité. | F03, Q03, Q04, Q05, Q07, Q08 |
| WN-026 | NVD, EPSS et KEV sur le tronc commun. | F02, F03, F06, Q03, Q04, Q05, Q08 |
| WN-027 | CVE List V5. | F02, F03, Q03, Q08 |
| WN-028 | OSV et plages par écosystème. | F02, F03, F04, Q03, Q08 |
| WN-029.01 | GitHub Advisory Database. | F02, F03, Q03, Q08 |
| WN-029.02 | CISA Vulnrichment. | F02, F03, Q03, Q08 |
| WN-029.03 | ENISA EUVD. | F02, F03, Q03, Q08 |
| WN-029.04 | MITRE CWE. | F02, F03, Q03, Q08 |
| WN-029.05 | NVD CPE Dictionary. | F02, F03, F04, Q03, Q08 |
| WN-029.06 | Étude Vulnerability-Lookup. | F03, Q07, Q08 |
| WN-029.07 | Étude CERT/CC. | F03, Q07, Q08 |
| WN-029.08 | Étude GCVE. | F02, Q07, Q08 |
| WN-029 | Agrégation des référentiels P0. | F02, F03, Q03, Q08 |
| WN-030.01 | Parseur CSAF/VEX générique. | F02, F04, Q07 |
| WN-030.02 | Parseur CVRF générique. | F02, F04, Q07 |
| WN-030.03 | Microsoft MSRC. | F02, F03, F04, Q08 |
| WN-030.04 | Red Hat. | F02, F03, F04, Q08 |
| WN-030.05 | Debian. | F02, F03, F04, Q08 |
| WN-030.06 | CERT-FR. | F02, F03, F04, Q08 |
| WN-030.07 | Cisco PSIRT. | F02, F03, F04, Q08 |
| WN-030 | Agrégation de l’intelligence éditeur. | F02, F04, Q03, Q08 |
| WN-031 | Jalon 15 sources L5 et registre par famille. | F03, Q03, Q07, Q08 |
| WN-032 | Recherche littérale, avancée, versions, FTS5/BM25 et pagination. | F01, F04, F06, Q01, Q02 |
| WN-033 | Priorité, remédiation, exports et compatibilité. | F04, F05, F06, Q07 |
| WN-034 | Diagnostics, registre, maintenance et chemins natifs. | F03, F06, Q01, Q04, Q06 |
| WN-035.01 | Prototype Windows précoce. | F07, Q06, Q07 |
| WN-035.02 | Release stable Windows x64 et paquet Python. | F01, F02, F03, F04, F05, F06, F07, Q01, Q02, Q03, Q04, Q05, Q06, Q07, Q08 |
| WN-035 | Agrégation distribution Windows. | F07, Q06, Q07 |
| WN-036 | WinGet, Scoop et cibles élargies. | F07, Q06, Q07 |
| WN-037 | TUI Textual. | F01, F06, Q01 |
| WN-038 | API locale et MCP en lecture seule, intégration OSSOC. | F02, F06, Q01, Q07 |
| WN-039 | Arbitrage GUI. | F01, Q01, Q06 |

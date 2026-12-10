# Revue des 37 tickets et sous-tickets

**Contrôle Gate 0 des critères.** Le tableau désigne la pièce observable à joindre au ticket. La matrice issue du [backlog](backlog.md) vérifie séparément les exigences et le DAG. Un critère de conception validé ne déclare pas son scénario d’implémentation exécuté.

| Ticket | Pièce mesurable exigée pour sa clôture |
|---|---|
| WN-020 | Rapport avec deux SHA parents et SHA intégré, suite post-intégration, identité des sorties CLI, inventaire de droits, registre et synchronisation documentaire. |
| WN-021 | Quatre jobs Windows/Linux par version Python, rapport de couverture lignes/branches et rapports de benchmark. Comparaison exacte des captures 0.1 et résultat du test de provenance choisi. |
| WN-022 | Un enregistrement signé ou attesté pour la licence du code, un inventaire de résolution Python et une ligne datée par flux initial avec décision sur redistribution et emballage. |
| WN-023 | Résultats SQLite d’intégrité et FK, FTS reconstruit, comptes de lignes préservés, rapport d’arrêt avant/après publication et restauration sur les deux hôtes cibles. |
| WN-024 | Tests sur au moins deux scores attribués, une identité sans CVE, un conflit, une fusion puis une rétractation, preuves de séparation et projection reproductible. |
| WN-025 | Journal par source pour interruption avant/après commit, invalidité, 401/403/429/5xx, volet de quarantaine et comparaison des checkpoints rejoués. |
| WN-026 | Comparaisons des trois adaptateurs historiques avec fixtures, preuves de reprise et rapports d’accès ou d’échec datés par fournisseur. Scorecard cœur ≥ 90 %. |
| WN-027 | Lot de référence CVE List V5 piné, rapport delta, rejet/retrait, ajout d’une observation NVD concurrente et référence à sa révision. |
| WN-028 | Vecteurs SemVer et PEP 440, cas limites et inconnu, test de lien OSV/CVE validé et sortie d’applicabilité par paquet. |
| WN-029.01 | Exemple GHSA corrélé à un CVE et un OSV avec bulletin multi-CVE, empreinte du lot et provenances indépendantes. |
| WN-029.02 | Exemple d’observation Vulnrichment avec émetteur de métrique et agrégateur distincts plus rapport de rejeu. |
| WN-029.03 | Exemple EUVD avec identifiant conservé, assertion rapprochée et reprise vérifiée. |
| WN-029.04 | Version du référentiel CWE, exemple de classification attribuée et résultat d’une requête CWE. |
| WN-029.05 | Exemple CPE, alias ou dépréciation et reprise cohérente de l’identité produit. |
| WN-029.06 | Avis daté avec décision et preuves sur provenance indirecte, droits et doublons. La fiche de qualification seule ne compte pas L5. |
| WN-029.07 | Avis daté avec flux structuré, règles de droits et décision d’inclusion ou d’écart. |
| WN-029.08 | Avis daté avec contrat de namespace, portée et risque d’identité ou décision d’écart. |
| WN-029 | Cinq résultats fournisseurs obligatoires WN-029.01–05 et liste distincte des trois études. |
| WN-030.01 | Suite de fixtures CSAF/VEX avec avis multi-produit, statut daté, cas invalide et limites mesurées. |
| WN-030.02 | Suite CVRF avec deux révisions, état par produit et test de traitement XML sécurisé. |
| WN-030.03 | Rapport MSRC avec version/build corrects, correctif conditionnel et provenance. |
| WN-030.04 | Rapport Red Hat avec une preuve RPM et un cas de rétroportage. |
| WN-030.05 | Rapport Debian avec comparaison epoch/révision et statut de version par distribution. |
| WN-030.06 | Rapport CERT-FR avec flux qualifié, identifiant de bulletin et recommandation attribuée. |
| WN-030.07 | Rapport Cisco avec gamme et canal de firmware résolus et référence éditeur. |
| WN-030 | Cinq rapports fournisseurs WN-030.03–07, avec parseurs génériques réutilisés et droits documentés. |
| WN-031 | Liste dédupliquée d’au moins 15 preuves L5, filtrable par famille. Les remplacements possèdent le même niveau. |
| WN-032 | Rapport BM25, requête exacte, filtre et pagination sur snapshot figé, P95 chaud ≤ 100 ms sur référence Windows, mesures bout en bout et mémoire publiées. |
| WN-033 | Vecteurs legacy-v1 et defensive-v2, schémas validés JSON/CSV/NDJSON, codes de sortie et notes de migration. |
| WN-034 | Scénarios doctor/sources/db sans réseau lors de la lecture, répertoire Unicode, espace et chemin long, diagnostic sur erreur, captures de journaux expurgés. |
| WN-035.01 | Empreinte de l’artefact et test PowerShell en VM propre sous compte standard, avec FTS5 et chemins attestés. |
| WN-035.02 | Checklist F01–F07 / Q01–Q08 complète, SBOM, manifestes, empreintes et signatures vérifiés, test d’installation/exécution/migration/désinstallation sur Windows propre et contrôle du contenu des archives. |
| WN-035 | Dossiers prototype et stable avec statuts indépendants et SHA d’artefacts distincts. |
| WN-036 | Résultat par cible réellement distribuée pour installation, mise à niveau et désinstallation. Les cibles étudiées ont une décision datée. |
| WN-037 | Scénarios clavier tests, requête hors ligne et comparaison des résultats avec la CLI sur le même corpus. |
| WN-038 | Comparaison API/MCP avec CLI et contrôles négatifs de lecture seule, limite d’entrée, écoute locale et passivité du contenu. |
| WN-039 | Décision GUI enregistrée. Si une GUI est retenue, résultats de navigation, packaging et non-régression des requêtes partagées. |

Le jalon conception requiert le contrôle de cette grille. WN-021 à WN-026 restent exécutables uniquement dans leurs périmètres autorisés. WinGet, Scoop, TUI, GUI, REST et MCP ne font pas partie des critères obligatoires de la stable CLI.

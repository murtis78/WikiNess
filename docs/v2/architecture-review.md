# Registre de revue d’architecture — Gate 0

**10 décembre 2026 · GO documentaire Gate 0 · [Clôture et risques](gate0-closure.md)**

[Audit](audit-as-is.md) · [SDD](sdd.md) · [Backlog](backlog.md) · [Rapport](verification-report.md) · [Plan](first-lot.md)

## Décision et intégration de la PR nº 1

La [PR nº 1](https://github.com/murtis78/WikiNess/pull/1) ajoute une commande `sources` indépendante du stockage et du réseau, ses deux tests et la documentation associée. La base et le head sont connus et les tests des deux références passent. Les sorties communes ont été comparées sur la même base synthétique. Le champ `sync` indique une commande disponible et n’atteste aucune synchronisation. Deux pages de référence présentaient auparavant un HTTP 403 depuis l’environnement de vérification. La PR reste un catalogue L0, sans promesse de couverture d’ingestion.

**Décision : PR nº 1 intégrée après approbation explicite du head `364c633`.** La fusion a produit `6f91abe0106697357fdca4e73120ab44990020cc`. L’arbre de cette référence est identique à celui du head approuvé. Les 117 tests, les contrats CLI et les checks Linux post-intégration sont vérifiés. [Rapport](verification-report.md) · [Fusion](https://github.com/murtis78/WikiNess/commit/6f91abe0106697357fdca4e73120ab44990020cc)

## Arbitrages retenus et risques résiduels

- Garder le produit **CLI-first et autonome**. Le choix du monolithe modulaire et des interfaces facultatives a été validé.
- Utiliser des ancres stables, des assertions attribuées et des décisions de fusion réversibles. La maquette SQL teste des contraintes et FTS. Les règles de recherche, de fusion et de restauration attendent leurs preuves runtime.
- Séparer budget Windows de performance et baseline Linux. Séparer aussi prototype Windows et publication stable. La chaîne de signatures, la preuve des 15 flux et les résultats Windows restent ouverts.
- Conserver les preuves d’origine pour les faits 2.0. Les données historiques dont l’origine fine est irrécupérable portent une attribution historique explicite.
- Apache-2.0 est retenue pour le code original après attestation. Les données de tiers font l’objet de décisions distinctes et les permissions incomplètes empêchent leur inclusion dans un artefact. [Conformité](license-compliance.md)

## Registre REV-XXX

Les traitements ci-dessous décrivent la clôture documentaire proposée. Les preuves techniques de première implémentation restent dans les tickets.

| ID | Niveau | Traitement dans le dossier révisé | Ticket / preuve qui ferme le risque |
|---|---|---|---|
| REV-001 | P0 | Référence post-intégration et branche locale vérifiées. | WN-020 · SHA et rejeu attestés. |
| REV-002 | P0 | ERD, DDL, clés, index, FTS et invariants transverses. [Modèle](data-model.md) | WN-023 · migration testée. |
| REV-003 | P0 | Ancres, assertions, contradiction, fusion et séparation réversibles. [Modèle](data-model.md) | WN-024 · conflits et rétractations automatisés. |
| REV-004 | P0 | Politique par champ, autorité, version et départage stable. [Modèle](data-model.md) | WN-024 · reconstruction logique équivalente. |
| REV-005 | P0 | Temporalité, événements et retrait explicite. [Modèle](data-model.md) | WN-024 / WN-025 · révisions et snapshots. |
| REV-006 | P0 | Manifeste, transitions de publication et restauration. [Migration](migration-strategy.md) | WN-023 · arrêts et restauration Windows/Linux. |
| REV-007 | P0 | Frontières réseau, rendu et matrice de tests négatifs. [Sécurité](security-model.md) | WN-025 · suites négatives avec transport injecté. |
| REV-008 | P0 | Couverture mesurée maintenant, garde dès le cœur. [Tests](test-strategy.md) | WN-021 puis WN-023–026 · scorecard de couverture. |
| REV-009 | P1 | JSON historique et versionné, sorties NDJSON/CSV et guides. [CLI](cli-contract.md) | WN-033 · validateurs et snapshots. |
| REV-010 | P1 | Codes, stdout/stderr et erreurs distinguées. [CLI](cli-contract.md) | WN-033 / WN-034 · contrat d’erreurs. |
| REV-011 | P1 | Profil historique exact et classes défensives proposées. [Priorisation](scoring-policy.md) | WN-033 · calibration et vecteurs de score. |
| REV-012 | P1 | Comparateurs d’écosystèmes, calcul contextuel et état inconnu. [CLI](cli-contract.md) | WN-028 / WN-032 · vecteurs de versions. |
| REV-013 | P1 | Prototype sans dépendance de release et stable avec toutes les exigences. [Release](release-strategy.md) | WN-035.02 · attestation des 15 exigences. |
| REV-014 | P1 | Rétention bornée des éléments opérationnels, preuves protégées. [Modèle](data-model.md) | WN-023 / WN-025 · procédure et preuve de purge. |
| REV-015 | P1 | Données initiales conditionnées aux droits, guide d’import et fraîcheur. [Release](release-strategy.md) | WN-035.02 · smoke test après installation. |
| REV-016 | P1 | Seuil de 15 sources au moins L5 et ventilation par famille. [Registre](source-registry.md) | WN-031 · 15 dossiers qualifiés et corrélés. |
| REV-017 | P1 | Registre stable et état de synchronisation dans SQLite. [Registre](source-registry.md) | WN-025 / WN-034 · descripteurs et statuts testés. |
| REV-018 | P2 | Huit ADR validés pour la conception. [ADR](../adr/README.md) | WN-020 · décision et revue enregistrées. |
| REV-019 | P2 | États, compteurs, journaux expurgés et diagnostics. [Synchronisation](source-contract.md) | WN-025 / WN-034 · tests d’observabilité. |
| REV-020 | P2 | Versionnement, coexistence et dépréciation documentée. [CLI](cli-contract.md) | WN-033 / WN-035.02 · contrat de mise à jour. |

## Checklist de clôture Gate 0

| Contrôle | État du dossier |
|---|---|
| 1 · PR nº 1 revue et décision d’intégration | Revue terminée, fusion approuvée et réalisée. |
| 2 · SHA de référence figé | `6f91abe0106697357fdca4e73120ab44990020cc`, vérifié sur Git et GitHub. |
| 3 · Licence et redistribution initiale | Droits du code original attestés, Apache-2.0 retenue. Périmètre logiciel et exclusions de données établis. |
| 4 · SDD et modèle relationnel détaillés | Validés en conception. Maquette SQL contrôlée sur base isolée. |
| 5 · Provenance et identité formalisées | Règles formalisées et incohérence AS-IS documentée. |
| 6 · Contrat de migration et rollback | Livré, preuves runtime V2 non exécutées. |
| 7 · Registre et contrat d’adaptateur | Définis, avec états d’accès séparés de la preuve L5. |
| 8 · Backlog et dépendances | 37 tickets et sous-tickets relus. DAG vérifié. |
| 9 · Matrice de traçabilité | Livrée, cohérence bidirectionnelle vérifiée. |
| 10 · Fixtures historiques | Deux générations SQL et capture CLI générables, corpus synthétique livré. |
| 11 · Couverture initiale | Mesurée sur les deux révisions et rejouée sur le SHA intégré. Cœur historique à 86,1 %. |
| 12 · Plan de tests Windows | Livré, exécution native à réaliser. |
| 13 · Contrats historiques figés | Captures post-intégration vérifiées. |
| 14 · Definition of Done | Checklist validée. Les critères de release restent séparés. |

[Rapport de clôture et risques résiduels](gate0-closure.md) · [Revue des critères de chaque ticket](acceptance-review.md)

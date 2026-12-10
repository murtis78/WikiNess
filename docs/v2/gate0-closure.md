# Rapport de clôture — GATE 0 WikiNess 2.0

**10 décembre 2026 · WN-020 · GO documentaire · Application Core Engine sous gate distinct**

Référence immuable : **`6f91abe0106697357fdca4e73120ab44990020cc`**. La PR nº 1 a été revue, explicitement approuvée au head `364c633`, puis fusionnée. L’arbre intégré est identique au head approuvé. La branche de conception locale a été avancée par fast-forward en préservant les travaux documentaires. [Commit intégré](https://github.com/murtis78/WikiNess/commit/6f91abe0106697357fdca4e73120ab44990020cc) · [PR nº 1](https://github.com/murtis78/WikiNess/pull/1)

## Livrables de clôture

| Lot | Vérification | Preuves |
|---|---|---|
| A · Conception | 37 tickets et sous-tickets relus, 15 exigences couvertes dans les deux sens, DAG vérifié, critères de preuve associés à chaque ticket. Huit ADR et DoD validés en conception. | [Revue des critères](acceptance-review.md) · [Matrice](traceability-matrix.md) · [ADR](../adr/README.md) · [DoD](definition-of-done.md) |
| B · Git et référence | Un checkout de WikiNess et un checkout MCPionce inspectés, sans worktree additionnel. Le SHA résultant, les parents et la concordance d’arbre ont été vérifiés. Sur le SHA intégré, 117 tests passent. Les captures CLI sont identiques à celles du head approuvé. CI post-intégration verte sur Linux pour Python 3.11 et 3.12. | [Vérification](verification-report.md) · [Captures](evidence/cli-post-integration.json) · [CI post-intégration](https://github.com/murtis78/WikiNess/actions/runs/48548206745) |
| C · Licences | Attestation reçue pour le code original et Apache-2.0 préparée avec notice de portée. Inventaire de l’exécution, du build et des tests. Les droits non établis interdisent l’inclusion des données concernées dans les artefacts. | [Conformité](license-compliance.md) |
| D · Préparation Gate 1 | Plan d’exécution, deux fixtures historiques générables, captures, cas de provenance et corpus, maquette SQL, corpus de benchmark et plan de packaging. Le projet peut lancer la revue et les dry-runs de Gate 1 sur cette référence. | [Plan](first-lot.md) · [Tests](test-strategy.md) · [Migrations](migration-strategy.md) · [Packaging](release-strategy.md) |

## Registre des décisions

| ID | Décision validée |
|---|---|
| D-01 | CLI autonome principale. Windows-first, cross-platform, local-first et offline-first. Monolithe modulaire en Python, Typer, Rich, httpx, SQLite et FTS5. TUI, GUI, REST et MCP facultatifs. |
| D-02 | Provenance par observation, données externes strictement passives, consultation hors ligne et aucune télémétrie obligatoire. |
| D-03 | Apache-2.0 pour le code original attesté. Licences des dépendances et qualification de chaque source distinctes. Les artefacts excluent les données amont sans droit établi. |
| D-04 | Catalogue extensible sans plafond. La release stable exige au moins 15 sources de maturité L5 et 90 % de couverture des lignes du cœur. |
| D-05 | Intégration de la PR catalogue seule, à l’identique du head approuvé. Préparation et dry-runs du Gate 1 sur le SHA intégré. Toute modification du cœur ou fusion structurelle nécessite ses propres critères et son autorisation. |
| D-06 | Prototyper tôt Windows x64. La release stable dépend des preuves natives, de migration/restauration, de performance, du résultat des licences et des autres exigences du SDD. |

## Risques résiduels et critères de levée

| Risque | État observé | Critère de levée |
|---|---|---|
| R-01 · Provenance historique | FAIL reproduit : le score NVD reste présent, mais la liste n’indique plus cette source après import KEV. | Cas de non-régression sous WN-021 puis attribution par observation sous WN-024. [Preuve](evidence/provenance-main.json) |
| R-02 · Accès et données | Sonde NVD et EPSS HTTP 200. Flux KEV direct HTTP 403. Synchronisations réelles non validées. Redistribution NVD/EPSS à qualifier. | WN-022 et WN-026 vérifient les termes exacts et produisent des preuves d’import réel. Le jeu KEV du miroir officiel est documenté CC0, indépendamment du blocage HTTP. [Conformité](license-compliance.md) |
| R-03 · Migration et restauration | Maquette isolée vérifiée. Aucune migration de production éprouvée. | WN-023 démontre reprise, snapshots, WAL, rollback, conformité SQLite et restauration native. |
| R-04 · Windows et chaîne d’approvisionnement | CI observée Linux. Exécution Windows, SBOM natif et droits de la résolution cible restent à démontrer. | WN-021, WN-035.01 et WN-035.02 produisent tests natifs, preuves de VM propre et inventaire signé. |
| R-05 · Couverture et performance | Cœur historique 86,1 % des lignes. Benchmark Linux synthétique seulement. | ≥ 90 % des lignes du cœur, corpus représentatif Windows et P95 vérifié selon Q02 et Q05. |
| R-06 · Sources L5 | Les 25 fiches de la PR sont des entrées de catalogue L0. | WN-031 fournit au moins 15 dossiers qualifiés, synchronisés et corrélés. |

La conception validée et la référence figée constituent la clôture technique du Gate 0. Les contrôles d’implémentation et de release ci-dessus restent ouverts. La preuve WN-020 dans MCPionce porte l’état et le renvoi aux pièces.

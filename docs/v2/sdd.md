# WikiNess 2.0 — Software Design Document

**10 décembre 2026 · Conception Gate 0 validée · Référence `6f91abe0106697357fdca4e73120ab44990020cc`**

[Audit](audit-as-is.md) · [Revue et décisions](architecture-review.md) · [Backlog](backlog.md) · [Traçabilité](traceability-matrix.md)

## Positionnement et périmètre

WikiNess est un moteur de renseignement défensif et de recherche de vulnérabilités pour un poste autonome. Le produit est CLI-first, Windows-first, cross-platform, local-first et offline-first. La CLI autonome est l’interface principale. Le monolithe modulaire partage sa couche de lecture avec les éventuelles extensions TUI, GUI, REST et MCP. Les données couvrent les logiciels, systèmes, réseaux, hyperviseurs, le cloud, l’OT et l’IoT.

Conserver Python 3.11+, Typer, Rich, httpx, SQLite et FTS5. Conserver NVD, EPSS et KEV. La consultation, les diagnostics locaux et l’export fonctionnent hors ligne sans télémétrie obligatoire. Les adaptateurs traitent passivement les métadonnées et références documentaires structurées. Aucune collecte, exécution ou distribution de code d’exploitation. Apache-2.0 est retenue pour le code original. Les droits des dépendances et des données sont qualifiés séparément. [Conformité](license-compliance.md)

## Exigences et acceptation

| ID | Exigence | Preuve obligatoire |
|---|---|---|
| F01 | Rechercher par alias, texte, produit, écosystème et version avec filtres composables. | Cas exacts et BM25, requête sans texte, ambiguïté explicite, pagination stable et mesure hors ligne. |
| F02 | Consulter une fiche canonique, alias, observations concurrentes CVSS/CWE/EPSS/KEV, bulletins et provenance. | Import rejoué, source et observation attribuées, fiche sans CVE, conflit et séparation préservant les observations. |
| F03 | Synchroniser par flux et point de reprise avec état, historique, validation, quarantaine et reprises. | Une panne ou un lot invalide isolé conserve les données précédentes. Reprise, delta, retrait, rejet et relance vérifiés. |
| F04 | Vérifier les versions affectées et corrigées et consulter les remédiations. | Fixtures multi-écosystèmes, branches et rétroportages, quatre états d’applicabilité démontrés. |
| F05 | Prioriser selon un profil historique conservé et une politique défensive expliquée. | Comparer les vecteurs historiques et les classes 2.0, avec données inconnues, périmées et contradictoires. |
| F06 | Préserver le contrat historique et fournir CLI, CSV et JSON documentés, avec guides utilisateur et développeur. | Instantanés historiques et tests de schémas, encodage, stderr, statuts et codes. |
| F07 | Distribuer un exécutable Windows x64, un ZIP portable et un paquet Python multi-hôtes. | Contrôle d’installation, consultation, mise à niveau et désinstallation sous compte Windows standard, sans Python ni WSL. |
| Q01 | Consultation intégralement hors ligne. | Sockets interdits pendant recherche, détail, diagnostics locaux, export et consultation des bulletins. |
| Q02 | Recherche simple P95 ≤ 100 ms sur le poste de référence. | Corpus et requêtes figés, mesure distincte de la CLI bout en bout, du démarrage, de la RAM et du stockage. |
| Q03 | Attribution de 100 % des observations et conservation des conflits. | FK, révision, origine, date et règle de projection auditables. Historique non attribuable indiqué explicitement. |
| Q04 | Transactions, migrations restaurables, reprises, tolérance aux échecs et idempotence. | Tests d’arrêt avant et après commit et publication, base intacte et contrôles SQLite/FTS, rejeu déterministe. |
| Q05 | ≥ 90 % de couverture des lignes du cœur. | Mesure initiale WN-021, garde sans régression dès le cœur, couverture de lignes et branches publiée. |
| Q06 | Windows natif et fonctionnement multiplateforme. | CI Windows/Linux, modes PowerShell et chemins non triviaux, VM propre pour la distribution. |
| Q07 | Confiance à la livraison et données externes passives. | Revue des droits, tests négatifs, charges et budgets, verrouillage des dépendances, SBOM, checksums, attestations et signatures vérifiables. |
| Q08 | Au moins 15 sources qualifiées, synchronisées et corrélées pour la stable. | Au moins L5 par source, preuves distinctes et familles de couverture. Le catalogue est extensible sans plafond. |

## Architecture et contrats

```mermaid
flowchart LR
    FEED[Flux structurés] --> ADAPT[Adaptateurs]
    REG[Registre versionné] --> ADAPT
    ADAPT --> SYNC[Orchestrateur]
    SYNC --> DB[(SQLite : faits et provenance)]
    DB --> IDX[Projection et FTS5]
    CLI[CLI Typer] --> READ[Service de consultation]
    API[API locale et MCP facultatifs] --> READ
    READ --> IDX
    READ --> DB
```

| Contrat | Décision |
|---|---|
| [Modèle physique et provenance](data-model.md) | Sources, documents, révisions et observations séparés. DDL, clés, contraintes, index et cardinalités. Observations typées, alias réversibles, projections déterministes, cycle de vie et rétention. |
| [Migration et restauration](migration-strategy.md) | Backup SQLite, candidate indépendante, validation, publication récupérable et restauration explicite. Une lecture ordinaire ne migre jamais. |
| [Synchronisation](source-contract.md) | Machine d’états, checkpoint par lot, révision et portée, traitement des échecs partiels, quarantaine et observabilité. |
| [Registre](source-registry.md) | Descripteur déclaratif, état opérationnel SQLite, gouvernance des sources et critères L0 à L6. |
| [Contrats CLI et comparateurs](cli-contract.md) | Texte littéral, BM25, pagination, filtres, comparateurs par écosystème, formats et codes de sortie versionnés. |
| [Priorisation](scoring-policy.md) | `legacy-v1` reproduit le calcul du code historique. `defensive-v2` utilise preuves datées et classes proposées, à confirmer sur corpus. |
| [Sécurité](security-model.md) | Validations d’entrée et de ressources, séparation des responsabilités, contrôles de rendu et API/MCP de lecture. |
| [Tests](test-strategy.md) et [benchmarks](benchmark-protocol.md) | CI par hôte, preuve reproductible, contrôles dès le cœur et distinction des mesures AS-IS et des seuils produit. |
| [Distribution](release-strategy.md) | Prototype Windows précoce, release stable conditionnée aux exigences, dépendances figées, SBOM, signatures et mises à niveau. |

La CLI s’appuie sur les mêmes projections que les futures interfaces. Le dépôt SQLite est le seul écrivain, avec index reconstruit ou transcrit dans la transaction. Un adaptateur normalise selon le contrat et ne choisit pas les valeurs présentées. Les décisions structurantes sont consignées dans les [ADR](../adr/README.md).

## Séquencement

1. Consolider la référence, les contrats 0.1 et la CI Windows. Préparer tôt le prototype binaire.
2. Corriger la perte de provenance observable, puis livrer migration, modèle canonique et reprise avant les nouveaux flux. Préserver les données historiques et leurs limites d’attribution.
3. Démontrer le multisource sur CVE List V5, OSV et GHSA, puis la recherche et les remédiations. Qualifier les flux additionnels par famille et preuve.
4. Promouvoir la stable seulement après les preuves obligatoires et les 15 sources au moins L5. Les prototypes Windows restent testables pendant ce parcours.
5. Élargir les interfaces et la distribution selon les besoins, avec service de consultation partagé et extensions de lecture seulement.

Le [rapport de vérification](verification-report.md) identifie les mesures disponibles. La clôture de conception, l’autorisation d’application du Gate 1 et les conditions de release ont des preuves distinctes. Les seuils de performance, de couverture et de sources restent à démontrer. Les seuils du profil défensif seront évalués sur le corpus prévu et chaque flux conserve son propre dossier de preuve.

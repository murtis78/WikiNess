# Modèle physique SQLite 2.0

Proposition de contrat pour WN-023 et WN-024. [SDD](sdd.md) · [Migration](migration-strategy.md) · [DDL de conception](evidence/schema-v2-design.sql)

## Relations

```mermaid
erDiagram
    SOURCES ||--o{ SOURCE_RECORDS : publie
    SOURCE_RECORDS ||--o{ SOURCE_REVISIONS : versionne
    SYNC_RUNS ||--o{ SOURCE_REVISIONS : importe
    SOURCE_REVISIONS ||--o{ OBSERVATIONS : prouve
    OBSERVATIONS ||--o{ OBSERVATION_TARGETS : concerne
    VULNERABILITIES ||--o{ OBSERVATION_TARGETS : ancre
    VULNERABILITIES ||--o{ IDENTIFIERS : porte
    OBSERVATIONS ||--o| ALIAS_CLAIMS : justifie
    IDENTIFIERS ||--o{ ALIAS_CLAIMS : origine
    IDENTIFIERS ||--o{ ALIAS_CLAIMS : destination
    VULNERABILITIES ||--|| CANONICAL_MEMBERSHIPS : appartient
    VULNERABILITIES ||--o{ CANONICAL_PROJECTIONS : expose
    OBSERVATIONS ||--o{ CANONICAL_PROJECTIONS : retient
    OBSERVATIONS ||--o{ OBSERVATION_EVENTS : historise
```

Le DDL constitue une maquette exécutable hors production. Chaque observation, y compris un changement de statut, appartient à une révision attribuée. Les vues de lecture et FTS sont dérivées. Les éléments dépourvus de provenance fine en 0.1 reçoivent une observation historique marquée `legacy_unknown`, avec identifiant de ligne et empreinte de la sauvegarde. Cet émetteur synthétique est exclu du décompte des sources.

| Groupe | Invariants et accès |
|---|---|
| Sources, documents, révisions | Le fournisseur possède une clé textuelle stable. Le document est unique par source et identifiant externe. Une révision immuable est unique par document, révision amont normalisée et empreinte SHA-256 du contenu normalisé. Plusieurs révisions peuvent porter la même date. Le curseur du flux n’est jamais une date locale de récupération. |
| Observations et cibles | Une observation possède une clé stable dans sa révision. Chaque observation utile possède au moins une cible ou un lien vers un référentiel identifié. Un avis peut cibler plusieurs fiches sans les identifier comme équivalentes. Les tables typées stockent texte, métriques, avis, plages, remédiations et références. La projection ne reconnaît que les combinaisons type et table autorisées. |
| Identité | La clé interne opaque demeure stable. Un identifiant externe unique par espace de noms et valeur normalisée garde son ancre initiale. La carte des membres associe une ancre à une racine canonique. Le rapprochement conserve les objets d’origine, les preuves, l’opérateur ou la règle, et les transitions avant/après. |
| Projection | Pour chaque fiche, politique et champ projeté, l’observation sélectionnée est traçable et doit appartenir au groupe courant. Les évaluations concurrentes restent accessibles en suivant toutes les ancres. Un filtre utilise des observations actives du même contexte produit/écosystème que le résultat affiché. |
| Référentiels | L’identité produit est unique par espace de noms et clé normalisée. Les versions, les preuves d’applicabilité et les remédiations portent l’observation dont elles proviennent. Les références HTTPS et les classifications sont typées. |
| Recherche et import | Index explicites pour alias, cibles d’observation, métriques par date, produit/écosystème et exécutions. FTS5 utilise une ligne dérivée par racine, identifiée par un ROWID entier stable pour la vie de cette ligne. Projection, FTS et checkpoint évoluent dans le même lot transactionnel. |
| Instantanés | `sync_snapshots` isole les générations par source et portée et `snapshot_records` rattache les révisions d’une même source à une génération. `snapshot_heads` ne peut référencer qu’une génération vérifiée de cette portée. Les révisions candidates ne participent pas aux projections avant publication. |

Les invariants transverses exigent des tests transactionnels en plus des contraintes SQL. Une ancre a exactement un membre, une racine est son propre membre, la carte ne compte qu’un saut et un état de publication ne peut référencer un lot incomplet. Les FK composées relient exécution, source et révision. La couche d’écriture garantit que les données typées, les cibles et leurs révisions sont cohérentes. Les erreurs d’intégrité provoquent le rollback du lot.

## Identités et équivalences

1. Créer une ancre et ses identifiants normalisés. CVE et GHSA sont insensibles à la casse. Les autres espaces de noms déclarent leur normalisation et ne fusionnent jamais par simple rapprochement textuel.
2. Enregistrer toute assertion attribuée avec polarité `equivalent`, `distinct` ou `related`. Une citation commune est `related`. Une assertion positive d’une autorité qualifiée peut confirmer la relation pour une nouvelle ancre sans historique concurrent. Une relation négative, des identités déjà constituées ou des preuves incompatibles créent un dossier de conflit et exigent une décision attribuée.
3. En fusion confirmée, retenir la racine existante désignée par la décision. À défaut de préférence, retenir la clé d’ancre lexicographiquement minimale. Journaliser les membres et les anciennes racines, mettre à jour les appartenances et reprojeter en une transaction. Une ancienne clé résout vers la racine en cours avec indication de redirection.
4. Si une preuve est rétractée, dater la rétractation et placer la corrélation en revue. Rejouer les décisions toujours valides sur les ancres d’origine de la composante concernée. Un nouveau conflit empêche une fusion automatique. Publier les séparations, redirections et projections ensemble et conserver la décision antérieure. Le journal garde le lien vers l’opération annulée.
5. Les tests incluent A↔B puis B↔C avec A≠C, un bulletin commun, un doublon de révision, la rétractation d’une preuve et le retrait d’une autre preuve indépendante. Aucun rapprochement transitif silencieux n’est permis.

## Temps, états et rétention

Dates UTC ISO 8601. `published_at` et `upstream_modified_at` viennent de l’émetteur. `observed_at` est l’heure locale de récupération et `ingested_at` celle du commit. `superseded`, `withdrawn`, `rejected` et `disputed` sont des événements datés et attribués. `unknown` et `not_applicable` qualifient une assertion. La fraîcheur est dérivée d’une date de référence et du SLA du registre. Une absence dans un instantané incomplet ne change aucun état. Pour une source qui documente la suppression par absence, appliquer le changement uniquement à la fin de l’instantané intégral et garder la preuve du périmètre.

| Donnée | Politique initiale proposée |
|---|---|
| Décisions d’identité, preuves actives, faits projetés et rétractions | Conservés tant que la base existe. Un changement de politique reconstruit les projections et n’écrase jamais un fait. |
| Révisions et EPSS | Révisions normalisées et séries EPSS conservées par défaut. Toute réduction future demande une politique versionnée, un bilan de l’impact et la conservation des références nécessaires aux projections et à la restitution d’historique. |
| Exécutions terminales et quarantaine | Détail opérationnel 90 jours avec synthèse par source et provenance référencée préservées. Quarantaine 30 jours, limitée à l’identifiant, l’empreinte et aux diagnostics expurgés. Les lots incomplets ou points de reprise restent protégés. |
| Cache et sauvegardes | Cache de transport 7 jours avec plafond par source. Garder les trois dernières sauvegardes stables par base. Ne jamais purger la sauvegarde historique de migration sans décision explicite. |
| Entretien | Purge explicite et transactionnelle, inventaire simulé avant effacement et mesure de l’espace. L’entretien physique s’exécute hors synchronisation. |

## Règles de projection

Filtrer d’abord par autorité, statut actif, période et contexte. Retenir la dernière observation amont valide d’un même document si l’amont ordonne ses révisions. Si ce critère manque, utiliser un ordre stable par clé de source, de document, de révision et d’observation. Un simple rejeu ne devient jamais une observation plus qualifiée. Une date de référence fixe donne le même résultat à révisions et politique identiques.

| Champ | Règle de sélection et conservation |
|---|---|
| Identité | Autorité par espace de noms, avec preuves de conflit disponibles. |
| Titre et description | Document CNA qualifié, puis NVD, puis avis éditeur qualifié, puis observation historique. Appliquer le choix par champ, en ignorant les textes vides. Préférer la langue demandée puis le fallback configuré. |
| CVSS | Conserver émetteur, vecteur et version de toutes les évaluations. Pour la synthèse, préférer l’émetteur responsable du produit, puis NVD, puis un autre émetteur qualifié. À rang égal choisir 4.0, 3.1, 3.0 puis 2.0 et appliquer l’ordre stable. |
| EPSS et KEV | FIRST et CISA respectivement, valeur et date de l’observation. Afficher la fraîcheur. Une indisponibilité ne transforme pas le dernier état en négation. |
| Produit, versions et remédiation | Bulletin applicable au produit et à son canal de maintenance, puis source écosystème qualifiée. Rapporter les avis contradictoires. Si l’applicabilité reste indéterminée, exposer `Unknown`. |
| CWE et liens | Union attribuée avec déduplication sur l’identifiant ou l’URL normalisée. |

Les projections contiennent l’identifiant d’observation et `policy_version`. Les valeurs calculées exposent leur liste d’entrées et leur politique. Un choix de valeur sert la présentation et ne réduit jamais l’historique.

## Registre local WN-024 — périmètre du candidat de développement

Le module interne `wikiness.ledger` travaille sur une connexion V2 dédiée et inactive, avec des documents normalisés. Les tests utilisent uniquement des fichiers temporaires. WN-025 et WN-026 conservent la responsabilité des adaptateurs, des droits et des transactions de lot. Les écritures 0.1, la consultation historique et les flux existants n'alimentent pas ce registre.

Le test de référence se lance par `python -m pytest -q tests/test_ledger.py` sur les cas P01 et I01 à I03 de [corpus.json](evidence/corpus.json).

- `Ledger.record` accepte une révision complète datée avec fuseau, des cibles et des faits typés. Fournisseur et émetteur peuvent différer. Une origine HTTPS publique sans paramètres peut être conservée. L'identifiant de révision et le condensat normalisé protègent le rejeu. Une révision antérieure reste consultable dans les tables historiques, sans remplacer la tête courante. Une révision divergente sous la même clé est rejetée. Les portées locales excluent l'émetteur réservé legacy_unknown.
- Les décisions de rapprochement requièrent un acteur, un motif et une preuve explicite. Les liens documentaires seuls ne suffisent jamais. Les identifiants CVE et GHSA sont insensibles à la casse. Les autres valeurs restent sensibles à la casse. Les appartenances sont reconstruites depuis les décisions encore valides et les conflits explicites. Une décision suspendue doit être réexaminée avant une nouvelle confirmation.
- Les retraits lient l'acteur, le motif, l'observation et l'événement dans la justification JSON de l'opération. Les identifiants d'origine et toutes les évaluations demeurent. Une transaction unique couvre le document, les observations, les mouvements, les éventuels conflits et la projection. Une erreur au COMMIT entraîne un rollback.
- La règle de sélection locale conserve l'ordre des émetteurs CVSS dans sa version et préfère la version du score à rang égal. Les autres égalités utilisent des clés de source et de document stables. Un changement implicite de politique est refusé. Cette projection interne ne remplace ni la fiche historique ni son FTS. Les politiques d'autorité propres aux flux restent à qualifier. Les reconstructions globales doivent être mesurées avant emploi à grande échelle.

Le retour arrière consiste à conserver la base de départ et à écarter la copie de test. L'interface interne ne fournit ni service réseau ni procédure de déploiement sur des données utilisateur.

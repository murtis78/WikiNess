# Contrats CLI et exports

Contrat proposé WN-021, WN-032, WN-033 et WN-034. Les réponses observées sont figées dans les captures [main](evidence/cli-main.json) et [PR nº 1](evidence/cli-pr1.json). Les écarts documentés dans l’[audit](audit-as-is.md) sont des constats du comportement historique.

## Consultation et compatibilité

- Conserver `search <texte>`, `show <CVE>`, `prioritize`, `stats`, `--db`, `--json`, les filtres existants et la sortie Markdown de `show`. La référence intégrée inclut `sources` et `sources --category`. Préserver leurs sorties et ajouter `sources list` et `sources status`.
- Recherche v2 : identifiant normalisé exact avant FTS. Texte littéral par défaut et `--fts-query` explicite pour les expressions avancées. Autoriser la recherche par filtres seuls. `--vendor`, `--product`, `--ecosystem`, `--version`, `--source`, `--severity`, `--cwe` et les filtres KEV/EPSS se composent. `--version` nécessite une identité produit ou un ancrage d’écosystème. Collision ou ambiguïté explicite, sans choix arbitraire.
- Projeter le score BM25 ascendant, puis la clé canonique, pour les recherches FTS. Pondérations initiales à tester : alias 10, titre 5, produit 3, description 1. Mode filtre seul : ordre stable par clé canonique par défaut. Pagination par curseur opaque avec paramètres normalisés, position et génération d’index. Un curseur périmé demande de reprendre la première page.
- Diagnostic : `doctor` indique l’emplacement, les permissions, les capacités SQLite/FTS, la version de schéma, la fraîcheur et les actions possibles. Le mode par défaut fonctionne hors ligne. `db` suit les contrats de [maintenance explicite](migration-strategy.md).
- Les messages destinés à l’utilisateur vont sur stderr pour les sorties machine. Stdout reçoit les résultats sans progression, codes ANSI ni couleurs. Entrées invalides, résultat vide, source indisponible et base incomplète ont des diagnostics distincts. Aucune connexion Internet en consultation.

## Sorties machine

| Surface | Règle |
|---|---|
| JSON historique | `--json` conserve formes, champs, types et codes valides attestés. Tester les instantanés et les appels connus. Les ajouts ou changements incompatibles passent par un contrat opt-in. |
| JSON v2 | `--schema-version 2 --format json` fournit `schema_version`, `kind`, `items`, métadonnées et `next_cursor` pour une liste. Une fiche est un élément avec identifiants typés, observations attribuées et valeur de projection. L’absence de preuve est `null` ou un état documenté. |
| NDJSON | UTF-8, un objet par ligne, chaque objet porte `schema_version` et `kind`. Pas d’en-tête parasite. Toute erreur d’export interrompu rend un code non nul. |
| CSV | Schéma de colonnes par commande, UTF-8 avec BOM uniquement sur option tableur, fin de ligne CRLF et quoting reproductible. Échapper les cellules interprétables comme formules. Les listes sont des chaînes JSON encodées. |
| Table / Markdown | Colonnes et unités lisibles, caractères Unicode rendus littéralement. Lignes tronquées indiquées. Liens documentaires et contenus échappés, sans ouverture automatique. |
| Formats étendus | HTML, SARIF, VEX, CSAF et STIX nécessitent des profils validés. Ils suivent les contrats de leur standard avant publication. |

Un changement incompatible exige schéma majoré, note de migration, période de coexistence pour au moins une version mineure et avertissement sur stderr. Les captures stockées par version sont le contrat des clients. Des commandes futures peuvent exposer leurs propres versions.

| Codes de sortie v2 | Signification |
|---|---|
| 0 | Succès, y compris liste sans résultats. |
| 1 | Incident imprévu avec diagnostic nettoyé. |
| 2 | Erreur d’arguments, combinaison, configuration ou syntaxe utilisateur. |
| 3 | Identité introuvable pour une consultation unitaire. Le contrat historique de `show` conserve le code 1. |
| 4 | Synchronisation partielle avec données validées ou sources différées annoncées. |
| 5 | Source indisponible ou aucun import demandé réalisé à cause d’un échec. |
| 6 | Intégrité, permission SQLite, verrou ou schéma incompatible. |
| 130 | Interruption par l’utilisateur avec checkpoint conservé. |

## Contrat versions et applicabilité

Sélectionner le comparateur par écosystème et schéma de l’observation. npm standard utilise les règles SemVer de l’écosystème, PyPI celles de PEP 440, Debian son ordonnancement epoch/upstream/révision et RPM son epoch/version/release. Maven doit qualifier son ordre de versions. Windows interprète branche, build et correctif selon les preuves MSRC. Le firmware reste spécifique à l’éditeur et à sa branche. Les correctifs rétroportés suivent le bulletin de la distribution ou du canal, avec priorité pour ce contexte. Les cas non couverts retournent `Unknown`.

| Conclusion | Preuve |
|---|---|
| `Affected` | La version et le contexte correspondent à une assertion affectée applicable. |
| `Not affected` | Un fournisseur qualifié atteste explicitement la non-applicabilité pour ce contexte. |
| `Fixed` | La version ou le correctif installé est couvert par une assertion de correction applicable. |
| `Unknown` | Identité, canal ou comparateur non résolu, données insuffisantes ou contradictoires. L’absence de correspondance seule n’établit aucun statut. |

Exiger des vecteurs de limite inclusifs/exclusifs, préversions, epochs, rétroportage et firmwares inconnus avant d’activer un comparateur. Les plages brutes restent consultables. [SemVer](https://semver.org/) · [PEP 440](https://peps.python.org/pep-0440/) · [Debian Policy](https://www.debian.org/doc/debian-policy/ch-controlfields.html#version)

## Diagnostics locaux de développement WN-034

`wikiness --db "base de test.db" --json doctor` contrôle les capacités FTS5 en mémoire, la version SQLite, la lisibilité et le format du fichier. L'indice de permission d'écriture repose sur le système de fichiers, sans essai d'écriture. `sources status` omet le chemin et sépare les compteurs d'essais synthétiques des horodatages historiques NVD, EPSS et KEV. Un état absent ou non daté ne donne aucune preuve de synchronisation. Les dates valides sont exprimées en UTC. Les erreurs locales de récupération ou de lecture donnent le code 6. Une base absente reste absente et le diagnostic aboutit avec le code 0.

`sources list` conserve le résultat de `sources`, y compris avec `--category`. Les deux commandes de catalogue n'ouvrent aucune base. Les contrôles de chemin long et d'encodage s'appliquent aussi à `doctor` et `sources status`. Les statistiques de publication et la fraîcheur des futurs connecteurs nécessitent encore WN-025.

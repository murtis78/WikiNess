# Contrat d’adaptateur et de synchronisation

Contrat proposé WN-025 et WN-026. [Registre](source-registry.md) · [Sécurité](security-model.md)

| Surface | Contrat |
|---|---|
| Descripteur | `source_id`, `contract_version`, portée, capacités de delta, snapshot, conditionnel HTTP et retraits, budget, origine autorisée et règles de droits. |
| Entrée | Client de transport injecté, identité du flux, version, filtre et borne haute figée, révision ou ETag, curseur opaque précédent, taille de lot et signal d’annulation. Le moteur fournit la politique de validation, les secrets via transport et l’horloge UTC. |
| Sortie | Itérateur de lots bornés. Chaque lot annonce son checkpoint avant/après, sa catégorie delta ou snapshot, ses observations normalisées, ses retraits explicites, ses rejets et l’indicateur de fin. Un adaptateur ne choisit pas les valeurs canoniques et n’écrit pas dans SQLite. |
| Versions | Valider namespace, schéma amont et descripteur avant traitement. Un curseur est propre à une source, une portée, un contrat et une génération. Une modification incompatible le rend inexploitable et relance au dernier repère amont durable. |
| Idempotence | Clé unique (source, document, révision amont, empreinte normalisée). Un checkpoint avance avec le lot, les observations acceptées, les entrées de quarantaine vérifiées et leurs projections dans la même transaction. À l’exception de la trace d’exécution, un rejeu du lot reproduit le même état logique. |
| Instantanés | Figer la génération. Stocker l’avancement et les lots en attente sans changer la dernière vue complète lorsqu’une absence peut signifier un retrait. Valider manifeste, pagination et fin avant promotion et appliquer les retraits autorisés dans la transaction de publication. Les snapshots interrompus peuvent reprendre ou être écartés. |
| Reprise | Redémarrer à la dernière référence durable. Si le curseur expire, reprendre avec une fenêtre de chevauchement dédupliquée et les mêmes bornes, ou reconstruire un snapshot si le fournisseur l’exige. Un redémarrage ne déduit jamais son curseur de la date locale d’exécution. |

## États d’une exécution

`planned → running → succeeded | unchanged | partial | failed | interrupted`. `planned → skipped` si dépendance absente, droits non qualifiés ou source désactivée. Les transitions terminales enregistrent heure, compteurs, diagnostic, portée et dernier checkpoint validé. Une exécution reprise est liée à l’exécution initiale et possède son propre identifiant. Un processus mort est constaté sous le verrou du périmètre et clôturé en `interrupted`. `partial` indique qu’une portion valide est utilisable avec erreurs identifiées. Une promotion de snapshot exige une validation complète.

| Événement | Traitement |
|---|---|
| 403 ou 401 | Arrêter cette source avec `access_denied` ou `authentication_required`. Conserver les données antérieures. L’absence de preuve en ligne garde l’état de qualification précédent. |
| 429 | Respecter `Retry-After` dans le budget d’exécution. À épuisement, journaliser et garder le checkpoint. |
| 5xx, timeout ou erreur de transport | Backoff exponentiel avec jitter et plafond. Codes réessayables déclarés par source. Client et horloge simulables dans les tests. |
| Enregistrement invalide | Si l’identité, la pagination et le contrat global restent fiables, isoler un diagnostic expurgé, une empreinte et un identifiant. Si le lot est incohérent, abandonner la transaction sans avancer. |
| NVD indisponible | Continuer KEV. EPSS enrichit les CVE déjà disponibles localement. Les identifiants absents restent différés et comptabilisés. L’échec d’EPSS ou KEV conserve le dernier état et affiche la fraîcheur. |
| Source indisponible durablement | Permettre une désactivation explicite. Garder les données avec leur date et leur attribution. |

Rapporter le statut agrégé de `sync all`, les échecs partiels et les sources différées avec des codes documentés. Les journaux structurés locaux exposent durée, lots, enregistrements lus, importés, inchangés, invalides, rétractés, erreurs et ancienneté du dernier succès. Les événements contiennent identifiants de corrélation et codes stables. Aucun jeton ni payload externe n’y figure. [Contrat CLI](cli-contract.md)

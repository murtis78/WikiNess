# Sécurité des adaptateurs et des rendus

Principes : hôte unique, données externes passives, consultation hors ligne, automatisation de lecture et aucune télémétrie obligatoire. La frontière réseau appartient à la synchronisation explicitement demandée. L’API locale et le MCP futurs ont uniquement les capacités de consultation documentées.

| Surface | Contrôle obligatoire et test négatif |
|---|---|
| Transport | TLS validé, redirections contrôlées avant connexion et origines qualifiées. Bloquer protocoles non autorisés, destination locale/inattendue et transfert d’un secret entre origines. Réessayer uniquement dans le budget du contrat. |
| JSON, XML, archives | Validation de schéma et des identifiants avant normalisation. Limites de taille transportée, décompressée, profondeur et nombre d’entrées. XML sans DTD ni entités externes. Préférer des lecteurs de flux bornés. Si extraction requise, vérifier les chemins relatifs et refuser symlinks et traversées. |
| Stockage | Requêtes paramétrées. Préciser le mode FTS, échapper les termes littéraux et traiter les syntaxes invalides. Indexer le contenu normalisé, garder les entrées invalides dans la quarantaine minimale et laisser les liens passifs. |
| Rendu | Neutraliser séquences de contrôle, balisage Rich/Markdown, injections HTML et formules CSV. Autoriser seulement des références URL documentaires et traiter les textes comme littéraux. |
| Secrets | Injecter uniquement dans le transport correspondant. Nettoyer messages, URL, paramètres, journaux et exports. Utiliser des tests avec jetons synthétiques, sans secrets de production. |
| API/MCP | Écoute loopback par défaut, méthodes et permissions de lecture, limites de pagination, taille et cadence. Accès réseau étendu avec authentification explicite. Les contenus remis aux assistants restent des données distinctes des instructions. Aucun outil d’exécution, de synchronisation ou de mutation dans le contrat de lecture. |
| Livraison | Dépendances d’exécution et de build examinées et verrouillées pour les releases, SBOM, checksums, attestations de provenance et artefacts signés. Vérification des preuves depuis l’archive de release. |

Les tests négatifs utilisent un transport simulé et des données inoffensives. Aucune collecte, exécution ni distribution de code d’exploitation n’est dans le périmètre. [Politique WikiNess](https://github.com/murtis78/WikiNess/blob/bd4e62110218add4922f2e7f471e1053eef161ca/docs/safety.md)

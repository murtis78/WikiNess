# Distribution Windows et release

Contrat WN-035.01 pour le prototype et WN-035.02 pour la release stable.

## Maintenir un produit autonome

Windows x64 est la référence. Python 3.11+ avec Typer, Rich, httpx, SQLite et FTS5 est le cœur portable. Configurer les chemins via les conventions natives. Sur Windows, placer le binaire et les données sous `%LOCALAPPDATA%\WikiNess` par défaut, avec un mode portable explicite dans un chemin inscriptible. Les chemins avec espaces, UTF-8 et chemins longs font partie des tests PowerShell. Le ZIP fonctionne sans Python, Docker, WSL ou privilège administrateur.

Le paquet de base contient un registre et les composants d’exécution. Une base de démonstration synthétique est possible. Toute base prête à l’emploi provenant de tiers exige l’autorisation de redistribution de son contenu, un manifeste, une empreinte et une date de fraîcheur. Si rien n’est embarqué, l’outil indique la procédure de premier import et distingue la base vide d’une synchronisation indisponible.

## Prototype tôt, critères stables ensuite

- **WN-035.01** produit un artefact CI privé au travail en cours à partir de la révision retenue. Empaqueter avec PyInstaller et tester SQLite/FTS, PowerShell, chemins, fichiers portables et démarrage sous compte standard en VM propre. Relever les limites techniques, la RAM et le démarrage. Aucun indicateur de release stable n’est délivré par ce prototype.
- **WN-035.02** attend la preuve de tous les F01–F07 et Q01–Q08 obligatoires. Les dépendances incluent le jalon de 15 sources L5, la scorecard de couverture, les contrats d’export, les diagnostics, la migration/restauration, le prototype et l’intégrité du package. La TUI et la GUI restent des extensions selon la feuille de route.
- **WN-036** étend la distribution à WinGet, Scoop et aux autres plateformes avec leurs propres critères. Chaque support annoncé est vérifié sur l’hôte correspondant.

## Chaîne de publication et exploitation

Figer les dépendances d’exécution et de build avec empreintes, version de Python et PyInstaller, actions CI épinglées et environnement documenté. Construire wheel/sdist et ZIP Windows à partir d’un tag autorisé. Produire un SBOM CycloneDX ou SPDX, les SHA-256, l’attestation de provenance CI et une signature vérifiable du manifeste de distribution. Signer le binaire Windows pour la cible stable, avec identité et chaîne de confiance validées. Comparer les sorties de deux builds. Pour les formats dont la signature ou l’outil modifie l’empreinte, documenter les variations et comparer la sortie avant signature. Une attestation de provenance ne démontre à elle seule une reproduction bit à bit.

Le guide utilisateur décrit vérification, installation PowerShell, configuration, migration, import initial, restauration et désinstallation. La désinstallation du ZIP retire uniquement les fichiers installés et préserve le répertoire utilisateur et les sauvegardes. Une suppression de données est une action distincte. La documentation versionnée accompagne les artefacts et explique les contrats dépréciés. La publication sur PyPI et GitHub Releases suit la validation du titulaire des droits et les conditions propres aux données.

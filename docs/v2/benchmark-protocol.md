# Protocole de benchmark

Contrat Q02 pour WN-021 et WN-032. Le [rapport](verification-report.md) distingue la mesure Linux de départ des critères Windows à démontrer.

1. Figer SHA de code, versions de Python, SQLite et dépendances, version du jeu de données et de ses requêtes, nombre de lignes/relations, taille des fichiers et plan de requête. Relever CPU, RAM, stockage, OS, antivirus et mode d’alimentation du poste Windows x64 de référence. Noter la configuration de cache.
2. Exécuter séparément un corpus synthétique de contrôle, un snapshot représentatif qualifié et un jeu de requêtes figé couvrant texte courant, rare, absent, alias, filtres, version et plusieurs pages. Le script de départ génère des données synthétiques, identiques à révision et arguments constants.
3. En régime chaud, préchauffer et mesurer au moins 100 requêtes de la couche de lecture jusqu’aux résultats. Enregistrer médiane, P95 par rang supérieur et taille des résultats. L’objectif produit pour la recherche simple est P95 ≤ 100 ms sur poste et corpus de référence.
4. Mesurer séparément au moins 30 lancements PowerShell par scénario, du démarrage du processus à stdout complet. Séparer `--help` et une recherche. Décrire le traitement du cache froid reproductible. Budget Windows proposé, à confirmer en WN-032 : P95 ≤ 250 ms pour une recherche simple de bout en bout avec le binaire x64 sur données locales. L’initialisation d’une base et la synchronisation sont mesurées à part.
5. Mesurer mémoire de pointe du processus de consultation et d’import. Sous Windows utiliser `PeakWorkingSet64` ou un outil de mesure équivalent. Relever séparément la taille SQLite, WAL, SHM, sauvegardes et fichiers d’index. Rapporter le coût de chaque synchronisation complète et différentielle, et le débit.
6. Publier les commandes, les résultats bruts ou agrégats reproductibles, les limites et l’écart au seuil. Exiger une mesure Windows sur le corpus figé pour déclarer Q02 satisfait.

Exécution Linux de départ depuis la racine d’une archive de référence, avec les dépendances Python de WikiNess installées :

```bash
PYTHONPATH="$PWD/src" python /chemin/vers/docs/v2/evidence/baseline.py bench --rows 25000
```

[Résultat de départ](evidence/benchmark-main.json)

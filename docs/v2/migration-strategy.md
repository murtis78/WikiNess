# SQLite — migration, reprise et restauration

Contrat proposé WN-023 et WN-034. [DDL de conception](evidence/schema-v2-design.sql) · [Plan du premier lot](first-lot.md)

## Découverte et commandes

`db status` ouvre un fichier existant en lecture seule et classe son état : absent, vide, historique 0.1 sans colonnes tardives, historique 0.1 avec colonnes tardives, V2, futur, illisible ou récupération requise. `db check` vérifie le stockage et rapporte sa version et la cohérence de l’index. Une commande de consultation ne crée ni répertoire, ni fichier de base, ni schéma. Avec WAL et un répertoire en lecture seule, la lecture dépend des fichiers auxiliaires disponibles et des droits SQLite. Elle propose un snapshot vérifié en cas d’impossibilité. Le mode `immutable` est réservé aux snapshots effectivement figés.

`db backup --output PATH` utilise SQLite Online Backup dans un fichier voisin temporaire puis le vérifie et le publie. `db migrate --dry-run --output PATH` décrit les actions, le volume, les vérifications, les verrous et les destinations sans écrire. `db migrate --output PATH` prépare et publie vers une nouvelle destination. `db restore --from PATH --output PATH` valide et restaure une sauvegarde vers un nouveau fichier. `db reindex` reconstruit explicitement la projection à partir de la base courante. `--db` désigne la source. Une restauration conserve le fichier précédent et indique les imports postérieurs à rejouer. Le remplacement de la base configurée requiert une action explicite après vérification.

## Machine d’états persistante

Manifeste voisin atomiquement remplacé avec identifiant d’opération, version attendue, chemins, empreintes, état, diagnostic et dernière transition. Le manifeste ne contient ni clé API ni données métier. Verrou interprocessus par destination pour les commandes WikiNess. La migration de la base historique se fait pendant une fenêtre sans écrivain WikiNess sur la source. Une écriture externe détectée après le point de sauvegarde arrête l’opération et demande un nouveau snapshot. La cible est créée sur le même volume que ses fichiers temporaires.

| État durable | Action ou transition | Reprise après arrêt |
|---|---|---|
| `planned` | Détecter le format, la cible, la place libre et les verrous. Un schéma futur, un fichier invalide ou une collision arrête l’opération. | Refaire les contrôles. |
| `snapshot_ready` | Capturer avec SQLite Backup, vérifier et enregistrer l’empreinte. Une transaction validée dans le WAL appartient au snapshot. | Valider de nouveau la sauvegarde. Ne jamais copier uniquement le fichier principal d’une base ouverte en WAL. |
| `building` | Créer une base candidate voisine, avec migration transactionnelle, projection et FTS. Cartographier les lignes historiques et leurs attributions réelles ou inconnues. | Écarter la candidate incomplète identifiée par le manifeste puis repartir de la sauvegarde. |
| `verified` | `integrity_check`, `foreign_key_check`, contrôle FTS du contenu externe, comptes et comparaison des vues historiques. Fermer connexions et handles, replier le WAL de la candidate et vérifier l’absence de données nécessaires dans les fichiers auxiliaires. Persister l’empreinte. | Vérifier l’empreinte et préparer la publication. |
| `publishing` | Confirmer l’absence de cible, synchroniser la candidate et publier atomiquement sur le volume. Utiliser une primitive sans écrasement ou une réservation exclusive vérifiée. Le choix de la primitive doit être testé sous Windows et Linux. | Si la cible existe et correspond à l’empreinte, la vérifier puis terminer. Si la candidate est intacte et la cible absente, réessayer. Tout écart produit `recovery_required`. |
| `completed` | Vérifier la cible, enregistrer le résultat et conserver l’original, la sauvegarde et le manifeste. Le chemin de configuration reste explicite. | Retourner le résultat déjà enregistré. |
| `failed` / `recovery_required` | Préserver source et preuves. Rapporter le dernier état fiable, les artefacts vérifiés et les possibilités de reprise. | Reprise explicite ou restauration à partir d’une sauvegarde vérifiée. |

La restauration suit la même séquence de validation et publication. Quand le descripteur est verrouillé ou un fichier est ouvert par un antivirus sous Windows, le processus échoue proprement et conserve le candidat. Une opération échouée peut être abandonnée en ne nettoyant que ses fichiers identifiés. La cible acceptée reste intacte. WN-023 éprouve chaque frontière d’état, les collisions, les permissions, le WAL, le disque plein et les chemins natifs. [SQLite Online Backup](https://www.sqlite.org/backup.html) · [SQLite WAL](https://www.sqlite.org/wal.html)

Les migrations ultérieures entre versions V2 emploient des pas numérotés et mettent à jour `PRAGMA user_version` dans la transaction correspondante. Le mode de sauvegarde est obligatoire aussi pour ces pas.

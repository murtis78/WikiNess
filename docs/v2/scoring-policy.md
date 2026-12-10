# Politique de priorisation

Contrat proposé WN-033. Le score oriente la remédiation. Les évaluations techniques, estimations, faits confirmés et recommandations restent des dimensions distinctes.

## Profil historique `legacy-v1`

Reproduire l’ordre et les arrondis du code 0.1. Le score additionne le CVSS (0 si absent), 3 si KEV, `round(2 × EPSS, 4)` (0 si absent), 1 pour la sévérité `CRITICAL` sans distinction de casse, et 2 si l’indicateur communautaire historique est vrai. Arrondir la somme à quatre décimales. Le nombre d’entrées communautaires ne multiplie pas le coefficient. L’indice peut atteindre 18 et n’a pas l’unité du CVSS ou d’une probabilité. La capture de `show` permet de vérifier le détail historique et son écart de représentation dans le JSON. [Implémentation 0.1](https://github.com/murtis78/WikiNess/blob/bd4e62110218add4922f2e7f471e1053eef161ca/src/wikiness/scoring.py) · [Capture](evidence/cli-main.json)

Le profil utilise les champs importés de la projection historique. L’indicateur est un fait agrégé. Les fonctions v2 du profil ne collectent ni exécutables ni liens de code. Les exports v2 exposent explicitement chaque composante retenue, avec le profil et l’origine ou l’état historique inconnu.

## Profil `defensive-v2` — règle proposée pour validation WN-033

Entrées : résultat d’applicabilité, observation KEV, EPSS et date, CVSS sélectionné et ses alternatives, remédiation, date de référence et fraîcheur, décision SSVC si l’émetteur qualifié la fournit. L’inconnu est conservé comme état distinct. La fraîcheur répond au SLA du registre. Le contexte métier reste hors cœur.

Évaluer les classes dans cet ordre. Pour une applicabilité `Affected`, KEV confirmé et frais donne **Urgent**. Sinon, CVSS ≥ 9 ou EPSS frais ≥ 0,50 donne **Élevé**. Les autres cas `Affected` donnent **Planifié** si une preuve exploitable existe, et **À qualifier** si les signaux sont absents. Une applicabilité `Unknown` donne **À qualifier**, avec KEV confirmé mis en évidence. Une applicabilité `Fixed` ou `Not affected` donne **Suivi**. Afficher l’existence d’un correctif ou d’une mitigation sans effacer l’applicabilité. Un vieux signal positif s’affiche comme historique, sans être substitué à un signal courant.

Le tri est déterministe par classe, état de la preuve KEV, EPSS frais décroissant, CVSS décroissant, puis identifiant stable. Les valeurs inconnues suivent les valeurs connues. Dans une classe, la disponibilité d’un correctif est un axe de lecture documenté et n’altère pas les valeurs techniques. Le rapport expose les raisons, observations, versions de politique et date de référence. WN-033 fixe la classe par défaut, vérifie le corpus et versionne tout changement de seuil. Ces classes et seuils sont des propositions de conception.

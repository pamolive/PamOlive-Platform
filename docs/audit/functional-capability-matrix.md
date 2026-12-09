# Matrice de capacités — PamOlive Platform

## Portée actuelle — 9 décembre 2026

La correspondance versionnée des onze modules demeure [`pamolive.product-modules/1`](../../platform_core/product_modules.py). Le dernier commit de code de `main` est `422f256` ; la fusion documentaire #133 porte sa tête à `0876143`. La [CI du code exact](https://github.com/pamolive/PamOlive-Platform/actions/runs/48204048778) confirme 1 903 tests PostgreSQL/P0 (42 ignorés) et le navigateur synthétique, mais son image n'est pas qualifiée : 29 groupes High bloquent le scan. Les statuts détaillés du tableau daté du 6 décembre restent une photographie du candidat #119 et ne doivent pas être attribués à `main`.

## Relevé historique — 8 décembre 2026

Le dernier commit applicatif testé de `main` est
`f3d5740355a5648664b8aa0af52b28967f91c1ae` après les fusions #127 et
#128. La fusion documentaire #129 ne modifie pas ce code. Le contrat des
onze modules demeure
[`pamolive.product-modules/1`](../../platform_core/product_modules.py).
Le lecteur froid `usage-anchor` et le cadrage HTTP Graph sont intégrés ; les
preuves sur données synthétiques n'établissent ni l'indépendance de personnes
réelles, ni la compatibilité d'un fournisseur, ni une architecture multi-hôte.
La [CI exacte](https://github.com/pamolive/PamOlive-Platform/actions/runs/48176741320)
a passé 1 903 tests PostgreSQL/P0 (42 ignorés), 145 tests d'annuaire et
14 parcours navigateur synthétiques, mais le scan d'image bloque avec
29 bloqueurs ; l'image produit n'est pas qualifiée. Le tableau daté du
6 décembre ci-dessous décrit le candidat #119 et doit être lu comme
photographie historique, pas comme état actuel de `main`.

Relevé du 6 décembre 2026. La source de correspondance versionnée est
[`pamolive.product-modules/1`](../../platform_core/product_modules.py) ; le
registre technique et l'activation par organisation restent dans
`platform_core.registry` et `platform_core.services`. Cette matrice décrit le
candidat de la [PR #119](https://github.com/pamolive/PamOlive-Platform/pull/119)
(`f47e656`), **pas** le contenu de `main` (`3532232`). Une présence dans le
catalogue commercial ne crée ni permission ni service installé.

| Produit | Applications et composants présents dans le candidat | État vérifié | Qualification et travail restant |
| --- | --- | --- | --- |
| **Identity** | `identity`, modèles Identity/ExternalAccount/Grant/Credential ; Identity 360 et JML | Partiellement fonctionnel | UI, API et exports avec isolation et simulation de réconciliation ; les fixtures AD/LDAP/Entra ne sont pas un inventaire réel ni une preuve de personne indépendante. Voir [P1-C](../p1-c-identity360.md). |
| **Governance** | `governance`, `approvals`, `recertification` | Partiellement fonctionnel | Politiques, votes, rôles métier, exceptions et campagnes testés sur PostgreSQL ; le registre d'exception ne contourne pas SoD. Délégations avancées et vérification de sources externes restent à qualifier. Voir [P1-D](../p1-d-governance.md). |
| **Privilege** | `access`, `pam`, registre de confiance, broker et relais SSH/RDP | Laboratoire fonctionnel | Mandats et approbations P0-3, sessions, captures, arrêts et transport navigateur testés contre cibles jetables ; véritables administrateurs indépendants, cibles privilégiées réelles, politique OS fine et broker isolé restent non qualifiés. Voir [P0-3](../p0-3-validation.md) et [parcours navigateur](p1g-scim-browser-journey.md). |
| **Vault** | Aucun module commercial activable ; composants `components/vault` et runtime installé en qualification P2 | Architecture et composant partiel | Les tests de réservation du runtime ne constituent pas un coffre indépendant distribué, une gestion de clés séparée ou un contrat produit Vault complet. |
| **Observe** | `access`, `intelligence`, observations, évaluations et reçus V8 | Partiellement fonctionnel | Liste, détail, API et export ; PC-483/PC-991 sont des données de démonstration. La provenance V8 atteste l'acceptation, sans certifier la vérité du collecteur. Débit et télémétrie réelle non qualifiés. Voir [P1-E](../p1-e-observe.md) et [P0-4](../p0-4-validation.md). |
| **Connect** | `connectors`, adaptateurs SCIM/Graph/TeamViewer, inventaire et opérations externes | Partiellement fonctionnel | Le parcours SCIM arrivée, mobilité, départ et changement de destination est testé sur deux pairs HTTPS synthétiques ; aucune compatibilité fournisseur ni exécution sur annuaire réel n'est déduite. Voir [P1-F](../p1-f-inventory-validation.md) et [preuve navigateur](p1g-scim-browser-journey.md). |
| **Audit** | Noyau partagé `platform_core.audit`, attestations, preuves V7/V8 et vérificateurs | Noyau partagé, indépendant incomplet | Chaînes et restauration synthétiques vérifiées ; le propriétaire de la base et des clés applicatives reste une autorité de confiance. Témoin externe, rotation et export SIEM opérationnel restent à qualifier. |
| **Machine** | Réemploi de `identity` et `intelligence` pour identités non humaines et comptes techniques | Intégration partielle | La représentation et certains signaux existent ; cycle NHI, propriété attestée, fédération workload, inventaire et rotation de certificats ne forment pas encore un produit complet. |
| **Cloud** | Aucune application technique dédiée dans le mapping | Planifié | Pas d'adaptateur cloud/CIEM qualifié ni de calcul de permissions effectives multi-cloud. |
| **Defense** | Aucune application technique dédiée dans le mapping | Planifié | Pas de moteur ITDR/ISPM qualifié ni de réponse contrôlée produit ; les signaux génériques ne suffisent pas. |
| **Posture** | Aucune application technique dédiée dans le mapping | Planifié | Pas d'évaluation de posture publiée et qualifiée pour des sources réelles. |

## Parcours transversal et niveaux de preuve

Le contrat [`pamolive.access-contract/1`](../../platform_core/access_contract.py)
sépare intention, décision, droit demandé, droit local, effet fournisseur
enregistré, exécution confirmée, observation et preuve. Une demande approuvée ne
prouve pas un accès distant ; une confirmation SCIM est une relecture datée, pas
une garantie permanente. Les contrôles de modules et de tenant sont applicables
aux interfaces, API, services, tâches et exports ([P1-A/B1](../p1-a-b1-validation.md)).

Le [run PR #47601928560](https://github.com/pamolive/PamOlive-Platform/actions/runs/47601928560)
du merge synthétique de `f47e656` avec sa base rapporte 4 parcours navigateur
SCIM, 4 SSH et 1 RDP, sans échec, erreur ni skip. La suite PostgreSQL rapporte
1 825 tests dont 42 ignorés, sans échec, et l'annuaire 139 réussites. Les
fixtures utilisent des organisations, comptes, certificats et cibles
synthétiques ; l'authentificateur Chromium est virtuel. `full_P1G_qualified`
reste faux dans les reçus. Le scan de l'image exacte refuse 26 groupes High OS :
le candidat n'est ni fusionné ni publiable ([état de production](production-readiness.md)).

Les parcours encore absents ou insuffisamment prouvés pour P1-G complet
comprennent fournisseur réel autorisé, intervention fournisseur, accès d'urgence
opérationnel, approbation expirée et session révoquée sur cibles représentatives,
ainsi que la confirmation du retrait dans chaque système concerné. Les preuves
de laboratoire ne deviennent pas des qualifications de production par le seul
nombre de tests.

# Préparation à la production — état des portes

## Relevé du 13 décembre 2026 — contrôle serveur actif, livraison refusée

`main` est protégé par le check exact `platform-release-gate` de GitHub Actions, la mise à jour de la branche, l'application aux administrateurs et l'interdiction des force-pushs/suppressions. La [PR #157](https://github.com/pamolive/PamOlive-Platform/pull/157) reste un brouillon bloqué sur `c04d56e` : P1G synthétique, 2 032 tests PostgreSQL (42 ignorés), 145 tests d'annuaire, P2, contrats source et témoins Expat réussissent, mais le contrôle du lock applicatif (sept avis dans un paquet) fait échouer sécurité et la liaison du SBOM image. Aucun scan exact final, VEX, publication, fusion ni déploiement n'est autorisé par ces preuves.

## Relevé du 10 décembre 2026 — SHA `1714431`

La [PR #157](https://github.com/pamolive/PamOlive-Platform/pull/157) reste en brouillon. Ses deux CI Platform exactes, [push](https://github.com/pamolive/PamOlive-Platform/actions/runs/48629940372) et [PR](https://github.com/pamolive/PamOlive-Platform/actions/runs/48629958942), réussissent chacune 2 022 tests PostgreSQL (42 ignorés), 145 tests d'annuaire, HA, restauration, migration, Compose et les contrôles Expat de l'image. Leurs scans refusent chacun **30 groupes High et 30 bloqueurs**. La paire et la reconstruction indépendantes concordent avec les paquets et corps Expat du produit, mais le reçu garde `source_to_binary_proved=false`, `product_qualified=false` et `publication_authorized=false`. L'API GitHub indique en outre que `main` n'a ni protection de branche ni ruleset actif. **Aucune image qualifiée, publication ou installation NAS ; la fusion de cette PR n'est pas justifiée.**

## Relevé du 10 décembre 2026, 07:26 UTC

Le témoin Docker Engine Expat de la [PR #157](https://github.com/pamolive/PamOlive-Platform/pull/157) a réussi dans deux runs Linux sur `20901a4`, mais le [scan final du run push](https://github.com/pamolive/PamOlive-Platform/actions/runs/48437842825) conserve **30 bloqueurs**. Le reçu n'apporte ni preuve causale source vers ELF, ni qualification produit, ni autorisation de publication. `main` reste à `9513f420` ; aucune image n'est publiée et aucun changement NAS n'est réalisé. La correction locale de baseline doit encore recevoir sa propre CI sur le SHA final de la PR.

## Relevé du 9 décembre 2026, 23:30 UTC

Le `main` exact `9513f420` a passé les contrôles fonctionnels de sa [CI #48419717546](https://github.com/pamolive/PamOlive-Platform/actions/runs/48419717546) : 1 963 tests PostgreSQL réussis, 42 ignorés, 145 tests d'annuaire, P1G synthétique, HA, restauration, migration, SBOM et Compose. Le scan final refuse toujours **30 groupes High/30 bloqueurs**. Le [workflow Expat indépendant #48425904348](https://github.com/pamolive/PamOlive-Platform/actions/runs/48425904348) confirme deux `.deb` identiques sur le même SHA, sans preuve source-vers-ELF ni autorisation de publication. Le nouveau contrôle Docker Engine préparé localement n'a pas encore tourné en CI et ne change aucun gate. **Aucune image qualifiée, aucune publication ni installation NAS.**

## Relevé du 9 décembre 2026, 21:37 UTC

La [CI Platform exacte du `main` `543af844` #48403118468](https://github.com/pamolive/PamOlive-Platform/actions/runs/48403118468) a passé sécurité, source, P2, P1G, PostgreSQL, HA, restauration, migration/retour arrière, SBOM, Compose et second contrôle OCI Expat. Le scan final de cette image a refusé **30 groupes High/30 bloqueurs** (`passed=false`). Le reçu Expat reste diagnostique (`authorizes_exception=false`, `product_qualified=false`, `publication_authorized=false`) et ne prouve pas la chaîne source-vers-binaire. **Image de ce SHA non qualifiée et non autorisée à la publication par ce run ; aucune mise en production ni installation NAS autorisée par ces preuves.**

## Relevé du 9 décembre 2026, 21:03 UTC

Le `main` `543af844` a repassé le contrôle source P1G que le SHA précédent refusait. Sa CI exacte poursuit navigateur, PostgreSQL, HA et image ; ce succès partiel ne qualifie aucune image. Le dernier scan exact de `main` terminé, à `2eac766`, a refusé **30 groupes High/30 bloqueurs**. Le second contrôle Expat de #154 reste un reçu diagnostique sans autorité d'exception ni publication. **Aucune image n'est publiable ni déployable au NAS.**

## Relevé du 9 décembre 2026, 20:44 UTC

`main` est à `c3a8424` après #154. Le `main` précédent `2eac766` a passé les parcours P1G, 1 950 tests PostgreSQL (42 ignorés), HA, restauration, migrations/retour arrière, SBOM et Compose, puis son scan exact a refusé **30 groupes High/30 bloqueurs**. La CI de branche #154 a ajouté un second passage Expat réussi sur l'archive OCI, avec 1 963 tests PostgreSQL (42 ignorés), mais son scan est resté bloquant. Ce reçu garde toutes les autorités d'exception et de publication à `false` ; il partage le runner et le lecteur OCI générique. La CI exacte de `c3a8424` a échoué au contrôle source P1G avant navigateur à cause d'un pin de ligne devenu obsolète ; son job PostgreSQL reste en cours. **Aucune image n'est publiable ni déployable au NAS.**

## Relevé du 9 décembre 2026, 19:20 UTC

Après #153, `main` est à `eff3b0c` et le contrôle source P1G qui échouait sur `206aa07` passe sur le SHA exact. Le parcours navigateur, PostgreSQL, HA et le scan final de cette tête restent à terminer. Les scans des candidats précédents refusent toujours 30 groupes High ; l'attestation Expat de deux `.deb` reste diagnostique. **Aucune image n'est publiable ni déployable au NAS.**

## Relevé du 9 décembre 2026, 19:06 UTC

`main` est à `206aa07` après intégration du délai de transaction PostgreSQL en mode HA explicite. Les deux CI de branche ont passé la partition complète, P0 et 1 949 tests PostgreSQL (42 ignorés), mais la CI exacte du commit fusionné est encore en cours. L'attestation Expat de deux `.deb` a été vérifiée indépendamment sur le précédent SHA `5ec5359` ; elle reste diagnostique. Le scan d'image refuse toujours **30 groupes High** sur les derniers candidats, sans image retenue pour publication. Une transaction légitime inactive plus de 3 secondes sous HA doit être revue avant installation. **Aucune publication Docker ou installation NAS n'est justifiée.**

## Relevé du 9 décembre 2026, 18:48 UTC

`main` est à `5b576c6` après trois fusions ciblées. Le [run Expat manuel exact sur `5ec5359`](https://github.com/pamolive/PamOlive-Platform/actions/runs/48376641584) a réussi ses quatre jobs de construction, comparaison et attestation diagnostique ; la vérification indépendante des artefacts est en cours. La dernière CI exacte entièrement terminée sur `1c4699c` a passé les contrôles fonctionnels puis refusé l'image sur **30 groupes High bloquants**. Les CI des nouveaux SHA sont en cours. La PR #152 n'est pas encore qualifiée sur PostgreSQL et partition. **Aucune image n'est publiable ni déployable au NAS.**

## Relevé du 9 décembre 2026, 17:54 UTC

Le job de signature des deux `.deb` Expat sur `main` `1c4699c` a échoué avant attestation sur un import Python sous `-I -S -B`. La [PR #150](https://github.com/pamolive/PamOlive-Platform/pull/150) propose le correctif et attend sa CI ; la validation exacte de `main` devra être répétée après fusion. La CI Platform du SHA actuel n'est pas terminée. Les portes image, HA et P1G restent donc ouvertes ; aucun artefact n'est admis à la publication ou au NAS.

## Relevé du 9 décembre 2026, 17:45 UTC

`main` est à `1c4699c2a09dc7e0c4ea6c78ee9685e7ef22e77e`. Sa CI exacte et la nouvelle attestation diagnostique Expat tournent encore. La CI du SHA précédent `4beb2fa` a passé 1 929 tests PostgreSQL (42 ignorés) et 145 tests d'annuaire, puis échoué aux parcours HA et navigateur SSH avant le scan d'image. Les preuves actuelles ne qualifient donc ni image, ni résilience HA sous partition, ni parcours P1G complet. **Aucune publication Docker ou installation NAS n'est justifiée.** Voir l'[état de reprise](execution-state.md) pour les runs et diagnostics exacts ; les relevés ci-dessous sont historiques.

## Relevé du 9 décembre 2026, 17:20 UTC

`main` est à `4beb2faba6a9771f6dbf4f6659ebaa161c494961` après les fusions #145 et #146. Sa [CI Platform exacte](https://github.com/pamolive/PamOlive-Platform/actions/runs/48358992265) est en cours ; son [diagnostic Expat manuel](https://github.com/pamolive/PamOlive-Platform/actions/runs/48359593317) a réussi ses quatre jobs et l'attestation du ZIP de comparaison a été vérifiée. Les contrôles Vault et PAM public du même SHA ont réussi. La [CI du main précédent](https://github.com/pamolive/PamOlive-Platform/actions/runs/48349378028) a franchi les contrôles fonctionnels puis échoué au scan de l'image exacte. **Aucune image n'est qualifiée pour publication ou installation NAS.** Les sections datées ci-dessous sont historiques ; les portes d'exploitation réelle, de protection de `main` et de revue des alertes bloquantes restent ouvertes.

## État courant — 9 décembre 2026

`main` est à `0876143`, avec dernier changement de code à `422f256`. La [CI exacte du code](https://github.com/pamolive/PamOlive-Platform/actions/runs/48204048778) a passé 1 903 tests PostgreSQL/P0 (42 ignorés), navigateur synthétique, migrations, restauration, HA sur runner et Compose. Son scan de l'image exacte reste rouge avec **29 groupes High bloquants** ; le reçu Expat ne qualifie pas le produit. **Aucune image n'est publiable ni déployable au NAS sur ces preuves.** La qualification d'exploitation réelle, la protection de `main` et les revues indépendantes des décisions de sécurité restent à établir. Le tableau ancien ci-dessous décrit la photographie du 6 décembre.

## Relevé historique — 8 décembre 2026

Le dernier commit applicatif testé de `main` est
`f3d5740355a5648664b8aa0af52b28967f91c1ae` après les fusions #127
et #128. La fusion documentaire #129 ne modifie pas ce code. Les tests de
#128 ont passé 1 903 scénarios
PostgreSQL/P0 (42 ignorés) et 145 scénarios annuaire. La [CI du nouveau `main`](https://github.com/pamolive/PamOlive-Platform/actions/runs/48176741320)
confirme ces totaux, ainsi que 14 parcours navigateur synthétiques. Compose
vierge, transports natifs, HA, restauration et migrations ont passé ; le scan
de l'image exacte a échoué avec 29 bloqueurs. **Aucune image n'est qualifiée pour publication et aucune
installation NAS n'est autorisée par ces preuves.** La décision et le tableau
datés du 6 décembre ci-dessous sont historiques ; les portes image, revue
de sécurité, exploitation réelle et qualification multi-hôte restent ouvertes.
L'API GitHub ne rapporte toujours ni protection classique ni ruleset sur
`main` : les contrôles requis et une revue indépendante doivent être définis
avant de considérer la chaîne de livraison comme protégée.

Relevé historique du 6 décembre 2026. Références de ce relevé : `main`
`35322327567f141c07fce29c1059bf019605ba48`, [PR #119 en
brouillon](https://github.com/pamolive/PamOlive-Platform/pull/119), tête
`f47e656568abba1a262175ebe0ce10f5ce0aa96a`. Le [run PR
`47601928560`](https://github.com/pamolive/PamOlive-Platform/actions/runs/47601928560)
teste le merge synthétique `4b98409a594e1e244d1e6d32cc842e6c5e147c2f`
avec la base #118. Cette preuve ne qualifie ni `main` ni une future PR réorientée
directement vers `main`.

## Décision au 6 décembre 2026

**Pas de promotion, de fusion ou de déploiement du candidat #119.** Les jobs
sécurité, contrats source, bibliothèques et navigateur sont verts ; le job
PostgreSQL/image est rouge **uniquement au scan final de l'image exacte**. Son
[rapport](https://github.com/pamolive/PamOlive-Platform/actions/runs/47601928560/artifacts/15968563001)
compte 26 groupes High OS non triés, 73 correspondances High OS et zéro
correspondance High compilée. Aucune exception générale ni désactivation du
scanner n'a été appliquée. L'ID de configuration et l'archive de cette image
ne constituent pas un digest de manifeste GHCR publiable.

| Porte de l'objectif | État du candidat | Preuve et condition manquante |
| --- | --- | --- |
| **A — Convergence** | Incomplète | 95 PR ouvertes dont 94 brouillons au relevé ; #119 contient 81 commits et 90 fichiers depuis `main`. Les anciennes branches divergentes ne sont pas classées comme remplacées. L'API GitHub ne rapporte ni protection classique ni ruleset sur `main`. Revoir le diff cumulé, classifier chaque branche et préparer une protection avant fusion. Voir [convergence](pull-request-convergence.md). |
| **B — Stabilisation** | Partielle | 1 825 tests PostgreSQL exécutés, 42 ignorés, aucun échec ; 139 tests d'annuaire réussis ; 9 parcours navigateur synthétiques réussis. Migrations, upgrade/rollback sur copie, restauration, Compose et HA ont passé sur le merge #118/#119. La CI globale est rouge et le merge futur avec `main` reste à rejouer. |
| **C — Sécurité** | Bloquée | P0-1 à P0-4 et l'isolation participent aux suites ; security job vert, SBOM disponible. Les 26 High OS de l'image doivent recevoir une correction ou une disposition précise, justifiée et réévaluée. L'audit indépendant des personnes et des infrastructures réelles reste à faire. |
| **D — Exploitabilité** | Laboratoire seulement | Installation Compose, migrations, restauration et vérification historique réussies sur données synthétiques en CI. Ni le profil Synology de ce candidat, ni charge, monitoring, rotation des clés, RPO/RTO et reprise multi-hôte ne sont qualifiés ici. |
| **E — Bêta** | Non atteinte | Dépend des portes A–D, d'une image immuable publiée par digest, de parcours IAM/PAM représentatifs et de limites publiées. `full_P1G_qualified=false` dans les reçus navigateur. |
| **F — Enterprise production** | Non atteinte | Séparation effective Vault/broker/clés/témoin, HA multi-hôte avec PostgreSQL, charge/DR, revue cryptographique externe et pentest approprié restent à démontrer. Deux conteneurs d'un hôte ne qualifient pas plusieurs VM. |

## Résultats applicables et limites

Le navigateur a exécuté 4 cas SCIM, 4 cas SSH et 1 cas RDP sur le même commit
avec des bases de test distinctes, supprimées après usage ; l'OID de la base
initiale est conservé. Les cibles, certificats, comptes et secrets sont
synthétiques. Le reçu V8 atteste l'acceptation par PamOlive et non la vérité
d'un collecteur. Aucune intégration réelle à AD, Entra, SCIM, serveur SSH/RDP
privilégié ou NAS n'est qualifiée par ces essais.

Deux exécutions HA du commit final ont réussi la partition de la base du nœud
A. Un run précédent (`f7a457b`) a expiré après 15 s lors de l'écriture sur B,
malgré des lectures B saines. Sa cause est inconnue dans les journaux publics ;
attente d'un verrou PostgreSQL ou délai de persistance sont des hypothèses,
pas des constats. Avant de revendiquer une résilience sous partition, reproduire
sur PostgreSQL synthétique et relever seulement catégories d'attente et nombre
de bloqueurs, état de l'événement, audit et reçu, sans secret. Ne pas assouplir
la sonde HA pour la faire passer.

## Opérations préalables à une mise à niveau réelle

1. Qualifier les vulnérabilités High de l'image exacte, la provenance des
   composants et la politique d'exceptions au cas par cas ; refaire tous les
   contrôles sur le SHA final. Conserver les preuves d'image et SBOM.
2. Terminer la revue cumulative de #119 contre `main`, définir la protection
   GitHub (PR, approbation et checks requis), puis rejouer la CI du merge exact.
   Préserver les branches divergentes tant que leur contenu n'est pas intégré
   ou explicitement reporté.
3. Préparer un digest GHCR immuable après qualification. Vérifier architecture,
   labels, signature/attestation et pull du digest ; aucun tag `latest` ou
   `stable` n'est justifié par l'état actuel.
4. Sur une **copie** de données synthétiques représentatives, exécuter
   sauvegarde, migration avec rôle restreint, contrôle des preuves historiques
   V7/V8 et PAM, restauration et retour arrière permis. Après apparition des
   nouveaux espaces P0-4, ne jamais relancer l'ancien binaire sur la base.
5. Qualifier les ressources, ports, sauvegardes, permissions de volumes,
   réseau privé et procédure de reprise de l'environnement cible avant toute
   écriture. Le [runbook Synology](../synology-runtime-qualification.md) est une
   préparation, pas un résultat de déploiement de ce candidat.
6. Obtenir les essais fournisseur et cibles explicitement autorisés, les
   procédures de commissionnement et de récupération PAM, l'observabilité,
   les mesures de capacité et la revue humaine indépendante du profil annoncé.

Les rapports historiques de lots antérieurs restent utiles mais ne se
transfèrent pas automatiquement au commit, à l'image, aux données ou à
l'environnement de déploiement de #119. La [matrice fonctionnelle](functional-capability-matrix.md)
précise ce que le code candidat propose sans lui attribuer une qualification
réelle non obtenue.

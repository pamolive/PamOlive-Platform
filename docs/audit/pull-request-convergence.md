# Convergence des PR — état et relevés historiques

## Relevé du 13 décembre 2026 — #157 protégée et bloquée

La [PR #157](https://github.com/pamolive/PamOlive-Platform/pull/157) reste en brouillon sur `c04d56e`, base `main` `9513f420`. La CI exacte a réussi P1G synthétique, P2, les contrats source, 2 032 tests PostgreSQL (42 ignorés), 145 tests d'annuaire et les témoins Expat, mais sécurité et la liaison du SBOM image échouent sur le lock applicatif (sept avis dans un paquet) ; le check de livraison refuse. `main` est désormais protégée par ce check GitHub Actions exact, applicable aux administrateurs ; le check ignoré d'un push diagnostique a un autre nom. GitHub indique `mergeStateStatus=BLOCKED`. Aucun merge, force-push ni publication.

## Relevé du 10 décembre 2026 — #157 non fusionnable

`main` reste à `9513f420e6c30362963828662eea57ca84f12e56` ; la [PR #157](https://github.com/pamolive/PamOlive-Platform/pull/157) est un brouillon sur `17144319e0554e79755f20b94297df2d611e913c`. Ses CI push et PR ont chacune réussi 2 022 tests PostgreSQL (42 ignorés), 145 tests d'annuaire, les parcours HA/restauration/migration et les contrôles Expat, puis échoué au scan de leur image exacte avec **30 bloqueurs High**. La paire et la reconstruction indépendantes concordent, sans autorité de VEX ou publication. La PR est classée **bloquée**, à réexaminer après traitement des constats du scan et requalification du SHA final ; aucun merge n'a été effectué. L'API GitHub indique que `main` n'a ni protection de branche ni ruleset actif. Au relevé, 76 PR sont ouvertes, toutes en brouillon ; ce nombre ne permet pas de déduire leur fusionnabilité.

## Actualisation — 9 décembre 2026, 22:58 UTC

La [PR #156](https://github.com/pamolive/PamOlive-Platform/pull/156), limitée à cinq documents, a rejoint `main` `9513f420` par fusion normale. La suite fonctionnelle PostgreSQL/conteneur a passé sur sa branche et sur le `main` exact ; P1G était ignoré sur la branche et a réussi sur `main`. Les deux scans image ont échoué, toujours à **30 bloqueurs High** ; cette fusion documentaire ne qualifie ni l'image ni une publication.

Revues en lecture seule des brouillons historiques : [#25](https://github.com/pamolive/PamOlive-Platform/pull/25) contient des checkpoints diagnostiques Expat encore absents de `main`, mais son run natif a refusé la capture et la PR n'apporte pas de correction fonctionnelle ; [#26](https://github.com/pamolive/PamOlive-Platform/pull/26) ajoute un workflow de mesure en lecture seule, exécuté une fois avec succès mais dont l'artefact a expiré, et reste absent de `main` ; [#28](https://github.com/pamolive/PamOlive-Platform/pull/28) porte un bundle navigateur Chrome 157 limité au staging/cleanup et HOLD Phase A, alors que le chemin P1G courant utilise Chrome 158 et a passé sur `9513f420`. Ces preuves historiques ne sont pas transférables à l'image ou au navigateur courant. Aucune des trois PR n'a été modifiée, fermée ou fusionnée par cette revue.

La [PR #33](https://github.com/pamolive/PamOlive-Platform/pull/33) apporte un fournisseur OpenBao Transit absent de `main` ; son laboratoire synthétique a réussi sur sa branche, mais la branche diverge, son job PostgreSQL/conteneur échoue et la garde des clés sur un hôte indépendant ainsi que la restauration restent à qualifier. Elle exige portage, réconciliation des pins/CI et requalification. Les fonctions et fichiers de la [PR #34](https://github.com/pamolive/PamOlive-Platform/pull/34) sont aujourd'hui présents et étendus dans `main`, notamment via [#127](https://github.com/pamolive/PamOlive-Platform/pull/127) : le témoin W1 installé a une qualification à deux clusters et des droits SQL plus restreints ; rejouer l'ancien diff risquerait de les remplacer. Ces deux PR restent intactes pendant la revue.

## Actualisation — 9 décembre 2026, 21:37 UTC

La [PR #155](https://github.com/pamolive/PamOlive-Platform/pull/155) est intégrée à `main` `543af844`. Sa [CI exacte #48403118468](https://github.com/pamolive/PamOlive-Platform/actions/runs/48403118468) a réussi les contrôles sécurité, source, P2, P1G, PostgreSQL et les tests fonctionnels du conteneur, mais échoue au scan final de l'image avec **30 bloqueurs High**. Cette fusion n'autorise donc aucune publication de l'image de ce SHA. Les 75 PR ouvertes, toutes en brouillon au relevé, restent à examiner individuellement ; leur fusionnabilité doit être revérifiée avant toute action.

## Actualisation — 9 décembre 2026, 21:03 UTC

La [PR #155](https://github.com/pamolive/PamOlive-Platform/pull/155) a corrigé par fusion normale le contrat source P1G devenu obsolète après #154. `main` est à `543af844ff1acd69995d296e199ac30fb7fb932e` ; sa CI exacte a déjà réussi le contrôle P1G anciennement rouge, ainsi que sécurité, contrats source généraux et P2. Navigateur, PostgreSQL et image sont encore en cours. Les 75 PR ouvertes restantes sont des brouillons historiques, sans fusion groupée qualifiée.

## Actualisation — 9 décembre 2026, 20:44 UTC

Les [PR #147](https://github.com/pamolive/PamOlive-Platform/pull/147) et [#154](https://github.com/pamolive/PamOlive-Platform/pull/154) ont rejoint `main` par fusion normale, au SHA `c3a8424d6f55bd7e164a261b29187b4f787b0eb8`. #154 ajoute un reçu Expat diagnostique sur l'archive OCI exacte ; sa CI de branche a passé le nouveau contrôle et échoué uniquement au scan final de l'image, toujours bloquant. La CI exacte du nouveau `main` a révélé un pin de ligne P1G obsolète (841 au lieu de 853) et son job PostgreSQL poursuit. Les 75 PR ouvertes restantes sont des brouillons historiques ; aucune n'avait tous ses contrôles réussis au relevé. Elles demandent une réconciliation individuelle ; aucune fusion groupée n'est qualifiée.

## Actualisation — 9 décembre 2026, 19:20 UTC

La [PR #153](https://github.com/pamolive/PamOlive-Platform/pull/153) a corrigé par fusion normale le pin P1G devenu obsolète après #152. `main` est à `eff3b0cd3f6e1d039a8583f18c7fc94986b5ed95` et sa CI exacte a déjà réussi le contrôle source P1G précédemment rouge ; navigateur, PostgreSQL et scan restent actifs. La [PR documentaire #147](https://github.com/pamolive/PamOlive-Platform/pull/147) reste ouverte, ainsi que 75 brouillons historiques non réconciliés. Aucune fusion groupée de ces brouillons n'est qualifiée.

## Actualisation — 9 décembre 2026, 19:06 UTC

La [PR #152](https://github.com/pamolive/PamOlive-Platform/pull/152) a rejoint `main` par fusion normale au SHA `206aa07714b7386fd3c7437d4cd7f2571a036a89`. Ses deux CI de branche ont réussi les tests PostgreSQL, les cérémonies P0 et la partition HA complète, puis échoué uniquement au scan final bloquant ; la CI exacte du nouveau `main` est en cours. Les PR #149, #150 et #151 sont également fusionnées. La [PR documentaire #147](https://github.com/pamolive/PamOlive-Platform/pull/147) reste ouverte ; les anciennes PR brouillon restent à réconcilier individuellement, sans fusion groupée.

## Actualisation — 9 décembre 2026, 18:48 UTC

Les [PR #149](https://github.com/pamolive/PamOlive-Platform/pull/149), [#150](https://github.com/pamolive/PamOlive-Platform/pull/150) et [#151](https://github.com/pamolive/PamOlive-Platform/pull/151) sont fusionnées normalement. `main` est à `5b576c6e2d9b4b393a24ebeb556fdf36ee90ca12` ; sa CI exacte est en cours. Le [run Expat manuel #48376641584](https://github.com/pamolive/PamOlive-Platform/actions/runs/48376641584) a réussi les quatre jobs sur le SHA exact de #150. La [PR #152](https://github.com/pamolive/PamOlive-Platform/pull/152) reste ouverte en attente de PostgreSQL/P0/partition ; la [PR documentaire #147](https://github.com/pamolive/PamOlive-Platform/pull/147) porte le présent relevé. Les anciennes PR brouillon restent à réconcilier par contenu, sans fusion groupée.

## Actualisation — 9 décembre 2026, 17:54 UTC

Le [run Expat exact de `main` `1c4699c`](https://github.com/pamolive/PamOlive-Platform/actions/runs/48364833505) a échoué dans le nouveau job d'attestation avant la signature : l'import d'un module voisin manque sous Python `-I -S -B` ; les trois jobs antérieurs ont réussi. La [PR #150](https://github.com/pamolive/PamOlive-Platform/pull/150) corrige ce démarrage sous mode isolé et attend sa CI. La [PR #151](https://github.com/pamolive/PamOlive-Platform/pull/151) diagnostique le cinquième cas SSH synthétique, et les [PR #147](https://github.com/pamolive/PamOlive-Platform/pull/147) et [#149](https://github.com/pamolive/PamOlive-Platform/pull/149) restent distinctes. La CI Platform du même `main` est encore en cours ; aucune de ces PR n'est ici déclarée fusionnable sur seule base de son ouverture.

## Actualisation — 9 décembre 2026, 17:45 UTC

La [PR #148](https://github.com/pamolive/PamOlive-Platform/pull/148) est fusionnée dans `main` au commit `1c4699c2a09dc7e0c4ea6c78ee9685e7ef22e77e`. La [CI exacte](https://github.com/pamolive/PamOlive-Platform/actions/runs/48364810541) et le [diagnostic Expat manuel](https://github.com/pamolive/PamOlive-Platform/actions/runs/48364833505) de ce SHA sont en cours. La [CI du main précédent](https://github.com/pamolive/PamOlive-Platform/actions/runs/48358992265) a passé ses suites PostgreSQL et annuaire puis échoué aux cas HA et navigateur SSH avant le scan d'image. Les PR [#147](https://github.com/pamolive/PamOlive-Platform/pull/147) (documentation) et [#149](https://github.com/pamolive/PamOlive-Platform/pull/149) (liaison de l'artefact de publication) restent ouvertes et distinctes. Les anciens brouillons restent à réconcilier par contenu, sans fusion groupée.

## Actualisation — 9 décembre 2026, 17:25 UTC

`main` est à `4beb2faba6a9771f6dbf4f6659ebaa161c494961`. Les [PR #145](https://github.com/pamolive/PamOlive-Platform/pull/145) et [#146](https://github.com/pamolive/PamOlive-Platform/pull/146) ont été fusionnées normalement. La #146 a réussi ses trois jobs Expat exécutés sur sa tête exacte ; le [diagnostic manuel du nouveau main](https://github.com/pamolive/PamOlive-Platform/actions/runs/48359593317) a réussi ses quatre jobs. La [CI Platform du nouveau main](https://github.com/pamolive/PamOlive-Platform/actions/runs/48358992265) est encore en cours. Les 76 PR restantes sont toutes en brouillon ; 75 ont un contrôle en échec et la [PR documentaire #147](https://github.com/pamolive/PamOlive-Platform/pull/147) est encore en validation. Elles demandent une réconciliation par contenu et une validation propre ; leur arbre ne doit pas être fusionné en bloc. L'image reste non publiée tant que le scan exact refuse la promotion.

## Actualisation — 9 décembre 2026

`main` est à `0876143`. Les PR [#131](https://github.com/pamolive/PamOlive-Platform/pull/131) (backport Expat), [#132](https://github.com/pamolive/PamOlive-Platform/pull/132) (pin ADR021) et [#133](https://github.com/pamolive/PamOlive-Platform/pull/133) (journal de qualification) sont fusionnées sans force-push. Neuf PR historiques visant `main` restent ouvertes en brouillon. Leurs arbres anciens nécessitent une réconciliation par contenu ; leur présence ne prouve ni code absent de `main` ni fusion sûre. La [CI du dernier commit de code `422f256`](https://github.com/pamolive/PamOlive-Platform/actions/runs/48204048778) est verte hors scan d'image, qui refuse 29 groupes High. Aucune image n'a été publiée.

## Relevé historique — 8 décembre 2026

Les PR [#32](https://github.com/pamolive/PamOlive-Platform/pull/32),
[#127](https://github.com/pamolive/PamOlive-Platform/pull/127) et
[#128](https://github.com/pamolive/PamOlive-Platform/pull/128) et la PR
documentaire [#129](https://github.com/pamolive/PamOlive-Platform/pull/129)
sont fusionnées sans réécriture destructrice. Le dernier commit applicatif
testé est `f3d5740355a5648664b8aa0af52b28967f91c1ae` ; #129 ne change
que les documents. À ce relevé, 76 anciennes
PR restent ouvertes et brouillons. Les piles #87–#92 et #97–#102 divergent
de `main` et leurs têtes historiques n'ont pas une CI Platform verte : elles
ne constituent pas des candidats de fusion directe. Le délai absolu Graph de
#84 était déjà dans `main` ; seul son cadrage de réponse manquant a été porté
dans #128. La branche #59 apportait `usage-anchor`, porté de façon ciblée
dans #127 avec un observateur PostgreSQL restreint et une preuve W01/mTLS.

Les [tests PostgreSQL/P0 et annuaire de #128](https://github.com/pamolive/PamOlive-Platform/actions/runs/48172770198)
ont passé (1 903, dont 42 ignorés, et 145). La [CI du `main` exact](https://github.com/pamolive/PamOlive-Platform/actions/runs/48176741320)
confirme ces totaux et 14 parcours navigateur sans échec ; son scan d'image
reste rouge avec 29 bloqueurs. Aucune
image n'a été publiée ni déployée. Le relevé du 6 décembre ci-dessous garde
la trace des décisions de l'époque et ne décrit plus la tête courante.

## Actualisation du 8 décembre 2026

À 18:19 UTC, la #123 a été fusionnée dans main au commit
413c3a101a7c8080b3871c1961d039deff07e933. La #31 a ensuite été close :
son code est déjà dans main et sa note historique est désormais publiée.
La CI du nouveau SHA de main reste à vérifier ; le scan précédent ne qualifie
aucune image.

### Relevé avant la fusion de #123

- Main : dd3736916894a05974394bbb57e5c21156472cf9, après les fusions #111 et #122.
- 82 PR sont ouvertes à ce relevé, dont 12 visent directement main.
- Les #113 à #121 ont été closes : leurs têtes étaient déjà ancêtres de main via #111.
- La #30 a été close après vérification de son contenu dans le commit main d85fcc0.
- Les fonctionnalités de #31 et #105 sont dans main, mais leurs notes historiques
  doivent être publiées avant leur clôture. La #103 conserve un scénario
  navigateur de retrait de mandat absent du banc courant.
- La #123 valide le navigateur sur une branche de revue ; elle reste distincte
  de la preuve au futur SHA exact de main. Son scan image ne peut pas lever les
  29 groupes High bloquants observés sur main dd373691.

Le relevé du 6 décembre ci-dessous est conservé comme photographie historique.

## État vérifié

- `main` : `35322327567f141c07fce29c1059bf019605ba48`.
- GitHub rapporte 95 PR ouvertes, dont 94 brouillons. Ce volume excède la cible de trois PR de développement actives du plan de convergence ; fermer les PR sans intégrer leur contenu ne résoudrait rien.
- Les têtes #107 à #110 sont toutes des ancêtres de #111. Le diff de #111 regroupe Graph, retrait de mandat PAM, parcours Identity/PAM et acquisition source Expat. Les têtes #111 à #118 sont des ancêtres de #119.
- Les PR #112 à #119 apportent des incréments distincts de laboratoire ASGI, SSH, RDP et SCIM. Les comparaisons GitHub n'indiquent pas de conflit de fusion sur cette chaîne, mais ses contrôles d'image ne sont pas verts. La PR #104 et sa correction GCC ne font pas partie de cette démarche.
- Le diff cumulé `origin/main...58145cc` touche **89 fichiers** et ajoute environ **10 346 lignes** pour 513 lignes retirées. Il inclut du code produit P1-F/P1-G, des fixtures, la CI, le Dockerfile et des matériaux de supply chain. Aucune migration Django ne figure dans la liste des fichiers modifiés. Une revue de #119 contre sa seule base #118 ne couvre donc pas le diff qui serait présenté à `main`.

## Graphe de dépendance du candidat P1-F/P1-G

```text
main 3532232
  ├─ #107 Graph ─┐
  ├─ #108 PAM ───┤
  ├─ #109 UI ────┼─> #111 convergence
  └─ #110 Expat ─┘       └─> #112 ASGI
                              └─> #113 SSH fixture
                                   └─> #114 SSH browser
                                        └─> #115 RDP browser
                                             └─> #116 SCIM grant/retrait
                                                  └─> #117 SCIM arrivée/départ
                                                       └─> #118 SCIM mobilité
                                                            └─> #119 SCIM destination
```

Ce graphe indique une inclusion de commits, pas une qualification. Les anciennes PR restent traçables tant que leur successeur n'est pas intégré et vérifié sur `main`.

## Inventaire des autres PR ouvertes

La revue en lecture seule des **55 PR #25–#79** a comparé chaque tête avec `main` et #119 : aucune n'est intégrée à `main` par ascendance et toutes divergent de #119. Il existe des chaînes internes, notamment #27→#30→#31, #28→#73→#74→#77, #32/#42/#43→#44, #44/#49/#58→#59, #59→#60/#72 et #72→#75→#76→#78. Ces inclusions ne prouvent pas l'équivalence fonctionnelle de leurs diffs. #25, #26, #29, #33 et #79 gardent des trajectoires distinctes. #27 est la seule PR non brouillon de ce groupe ; sa CI PostgreSQL échoue et elle n'est pas un candidat de fusion validé.

Parmi les **39 PR #80–#103 et #105–#119**, toutes en brouillon au relevé, deux chaînes natives restent séparées du candidat P1-F/G : #80→#81→#84→#85→#96→#100→#102 et #84→#86→#87→#88→#89→#90→#93→#95. Les couples #94/#96, #99/#100, #101/#102, #103/#108 et #105/#107 divergent malgré des sujets communs. #104 reste différée à la demande du propriétaire. La PR #119 ne contient donc pas automatiquement les travaux des anciennes branches natives ou P2.

Ce classement porte sur l'ascendance et les diffs inspectés, pas sur une preuve de remplacement de toutes les fonctionnalités. Aucun des 95 dossiers ouverts ne doit être fermé pour seul motif d'ancienneté, de titre semblable ou de nombre de PR.

## Examen de contenu des PR #25 et #26 — 6 décembre 2026

Ces deux branches divergent de #119 depuis `main 3532232`, sans migration
Django. #25 ajoute des checkpoints bornés au diagnostic Expat natif, absents
du candidat ; son job spécialisé `capture` est `REFUSED_OR_UNKNOWN` et
PostgreSQL est rouge. **Reporter** ce diagnostic de laboratoire jusqu'à
résolution et qualification, sans l'importer comme contrôle produit. #26
ajoute un workflow isolé de mesure des métadonnées publiques du runner, épinglé
sur `main 3532232` ; son job `observe` est vert mais PostgreSQL rouge. **Le
conserver comme mesure de laboratoire** ; une réutilisation sur #119 exige
une nouvelle révision source et des empreintes revues. Aucun des deux ne
qualifie le candidat.

## Examen de contenu des PR #27 à #33 — 6 décembre 2026

Les sept têtes divergent de `main` et de #119 ; leurs commits ne sont pas
ancêtres du candidat. `git cherry` les marque propres à leurs branches. Aucun
de ces sept diffs ne crée une migration Django numérotée. Ce constat Git ne
prouve pas l'absence de conflit fonctionnel après intégration.

| PR | Contenu propre vérifié | Classement et condition |
| --- | --- | --- |
| #27 | Documentation et test du garde APT Expat. Le test exact de restauration du parent manquait au SHA `8f2b237` ; son invariant a été repris localement dans `test_83_positive_fixture_restores_parent_interpreter_state` (22 tests du fichier réussis, CI du futur commit encore absente). | **Absorption conditionnelle** après revue et CI du nouveau SHA ; sa CI PostgreSQL historique est rouge. Ne pas fusionner directement. |
| #28 | ADR-036 et laboratoire d'un bundle Chromium authentifié, dont douze fichiers absents de #119. | **Reporter et réévaluer** : le banc navigateur #119 suit un autre contrat ; aucune équivalence démontrée. |
| #29 | Matériaux source OpenSSL et ADR-037 ; 77 fichiers absents de #119, pins de confiance/build incomplets et conflit QUIC déclaré. | **Reporter** jusqu'à résolution de provenance et de composition ; ne pas l'utiliser comme remédiation de l'image. |
| #30 | UI des connecteurs et contrat de parcours Identity ; deux fichiers sont identiques dans #119, qui enrichit aussi le template. | **Redondance conditionnelle** seulement après intégration et vérification de #119 sur `main`. |
| #31 | Helper d'approbations enregistrées et UI ; helper présent dans #119, dont le contrat d'accès ajoute aussi le cache d'activation. | **Redondance conditionnelle** après comparaison finale des tests et intégration de #119. |
| #32 | Laboratoire Vault wheel installé/PostgreSQL ; vingt fichiers absents de #119, sans appelant ni migration Django. | **Reporter/rebaser séparément** ; sa CI historique PostgreSQL est rouge. |
| #33 | Adaptateur OpenBao et ADR-030 ; quatorze fichiers absents de #119. Sa base avec #32 précède deux commits propres ajoutés à #32. | **Reporter puis rebaser sur #32 actuel** ; qualifier mTLS, ACL, rotation et restauration avant toute prétention produit. |

Les sept PR sont signalées `UNSTABLE` par GitHub au relevé. Les statuts
« redondance conditionnelle » ne justifient aucune fermeture maintenant ; le
contenu doit encore être comparé à l'arbre final fusionné.

## Examen de contenu des PR #34 à #43 — 6 décembre 2026

Ces dix têtes divergent de #119 à partir de `main 3532232`. Aucune ne crée de
migration Django numérotée, mais #34–#40/#43 touchent les preuves et la
restauration du témoin PostgreSQL séparé. Les branches #34→#35→#36→#37→#38→
#39→#40→#43 forment une chaîne d'ascendance ; elle doit être revue comme un
cumul et non comme huit changements interchangeables. #34 part de #32 avant
son dernier commit, donc un rebase explicite est requis. Les jobs PostgreSQL
historiques de ces PR sont rouges ; #43 a une sécurité verte, sans validation
globale.

| PR | Contenu propre et classement |
| --- | --- |
| #34 | Témoin W1 mTLS et deux PostgreSQL : **reporter** ; jalon inclus dans #43 mais base #32 incomplète. |
| #35 | Fence miroir et révocation Vault : **reporter** ; vérifier le cumul avant tout remplacement par #43. |
| #36 | Lecture des reçus historiques via codec, HTTP, registre et service : **reporter**. |
| #37 | Redémarrage fermé en lecture seule du témoin : **reporter**. |
| #38 | Restauration logique PostgreSQL : **reporter** ; requalifier les reçus historiques. |
| #39 | Reprise après arrêt du cluster : **reporter** ; vérifier l'ordre des checkpoints. |
| #40 | PITR/WAL sur point nommé : **reporter** ; vérifier reprise et compatibilité WAL. |
| #43 | Archive d'audit après PITR : **reporter et rebaser après #32**, puis qualifier la chaîne entière avec ses tests et preuves. |
| #41 | Laboratoire de quatorze paquets Debian 13.8 Kerberos/glibc, sans Dockerfile produit : **reporter comme preuve candidate** ; #41 est ancêtre de #42. |
| #42 | Modifie Dockerfile, contexte, SBOM et CI pour paquets Debian officiels : **corriger/rebaser sur #119**, puis reconstruire et scanner l'image exacte. Sa recette Kerberos diffère de celle déjà présente dans #119 ; vérifier provenance et ABI avant intégration. |

Le fait qu'une PR antérieure soit ancêtre de #43 ou de #42 ne vaut ni équivalence
avec #119 ni autorisation de la fermer. #42 pourrait traiter des findings de
l'image, mais ses checks PostgreSQL/image sont rouges et le remplacement de la
recette Kerberos doit être comparé au mécanisme officiel actuellement utilisé.

## Examen de contenu des PR #44 à #53 — 6 décembre 2026

Toutes divergent de #119 depuis `main 3532232`, sans migration Django numérotée.
Leur CI PostgreSQL/image est rouge, même si des jobs source spécialisés passent.
La chaîne ne se réduit pas à un seul successeur : #49 (témoin) et #53
(packaging SQLite/ACL) sont des branches sœurs après #46.

| PR | Contenu propre et classement |
| --- | --- |
| #44 | Cumul de quarante commits regroupant Vault, témoin et Debian runtime : **reporter et rebaser par lots**, pas de fusion directe de ce gros diff. |
| #45 | Liaison archive/verdict au run et à la tentative Actions dans `release_evidence.py` : **rebaser et corriger** sur le pipeline courant ; le job d'attestation release est ignoré sur PR. |
| #46 | Authentification des octets Debian runtime/SDK et pins de contexte : **rebaser après décision de recette Debian**, sans importer isolément sur le Kerberos officiel différent de #119. |
| #47–#49 | Ancre externe signée, stockage/restauration et transfert synthétique entre runners : **reporter puis rebaser la tête #49** ; les jobs de restauration témoin ignorés en PR ne prouvent pas la garde externe. #47/#48 ne deviennent redondantes qu'après validation de #49 intégré. |
| #50–#51 | SQLite 3.54.1 reconstruit de source Forky, puis installé dans le Dockerfile Trixie : **reporter #50 comme preuve source ; rebaser/corriger #51** avec validation ABI et scan exact. |
| #52–#53 | ACL 2.4 reconstruit puis installé, avec inventaire ELF : **reporter #52 comme preuve source ; rebaser/corriger #53**. #53 contient #50–#52 mais les anciennes API par chemin et le graphe final restent à vérifier. |

Avant toute composition, résoudre un conflit de numérotation documentaire :
#28 et #50 utilisent chacun ADR-036 pour Chrome et SQLite ; #29 et #52
utilisent chacun ADR-037 pour OpenSSL et ACL. Le nouveau numéro devra être
attribué avec un lien de remplacement, sans écraser un ADR divergent. Les
diffs Dockerfile, pins, SBOM, provenance et restauration doivent être comparés
au candidat #119 sur une nouvelle image exacte ; la réussite d'un laboratoire
source ne suffit pas à valider son installation produit.

## Examen de contenu des PR #54 à #63 — 6 décembre 2026

Ces dix têtes divergent de #119 depuis `main 3532232`, sans migration Django
numérotée. #59 contient par ascendance #49, #53 et #54–#58 ; #63 contient à
son tour #59→#60→#61→#62→#63. Le diff de #59 atteint 69 commits et 165 fichiers
depuis `main`, dont 120 absents de #119 : le fusionner comme un bloc cacherait
les décisions de packaging et de témoin. Les laboratoires spécialisés ont des
jobs verts, mais `postgres-and-container` est rouge sur les dix PR ; les
attestations de release sont ignorées sur les PR.

| PR | Contenu propre et classement |
| --- | --- |
| #54–#55 | Laboratoire source Cyrus SASL puis installation dans l'image avec contrôles LDAP/PG : **reporter #54 comme preuve ; corriger/rebaser #55** sur le Dockerfile courant et refaire ABI, transports et scan exact. |
| #56–#58 | Bibliothèques X11 corrigées comme repli, puis laboratoire Cairo sans X et intégration headless : **reporter #56/#57 comme preuves alternatives ; corriger/rebaser #58** avec vérification FreeRDP/Pango/NLA/SSH et scan exact. |
| #59 | Cumul Cairo, témoin et autres bibliothèques : **reporter/rebaser par sous-lots**, sans fusion directe. |
| #60–#62 | Rotation signée des checkpoints, stockage atomique des révisions puis CLI de garde : **reporter avec la chaîne témoin**, dans cet ordre. Le contrôle de restauration témoin est ignoré sur ces PR. |
| #63 | Laboratoire de backport MIT Kerberos Trixie u2, sans installation produit : **reporter ou porter uniquement le laboratoire** après comparaison avec le Kerberos officiel u2 déjà présent dans #119 ; la CVE ciblée reste ouverte dans l'image. |

Aucune de ces branches ne prouve une correction produit par le seul succès
d'un job source. Les chemins témoins ont leurs propres risques de reçus,
archives et restauration ; SASL, Cairo/Pango/FreeRDP et Kerberos exigent une
vérification d'ABI et de provenance de l'image recomposée.

## Examen de contenu des PR #64 à #73 — 6 décembre 2026

#64→#65→#66→#67→#68→#69→#70→#71→#72 forment une chaîne d'ascendance
réelle de 93 commits depuis `main`. #73 est une branche Chrome séparée issue
de #28. Toutes divergent de #119 ; aucune n'ajoute de migration Django ni de
schéma applicatif. Les jobs source OpenSSL, Kerberos, util-linux et métadonnées
Chrome sont verts dans leurs laboratoires, mais les jobs PostgreSQL/image des
dix PR sont rouges et les parcours P1-G sont ignorés dans la chaîne #64–#72.

| PR | Contenu propre et classement |
| --- | --- |
| #64 | Laboratoire OpenSSL 3.5.9 et sept correctifs : **reporter comme preuve source** pour le sujet exact. |
| #65 | Kerberos u2 backport installé avec runtime/SDK : **corriger/rebaser** sur le Kerberos officiel différent de #119 ; vérifier ABI et image. |
| #66 | Laboratoire source util-linux : **reporter comme preuve**, sans présumer l'installation produit. |
| #67 | OpenSSL runtime/SDK installé : **corriger/rebaser**, puis vérifier provenance, ABI, TLS et image exacte. |
| #68 | Politique Grype des backports : **réévaluer** chaque sujet et condition sur le nouveau scan, sans copier les décisions. |
| #69 | util-linux dans Dockerfile : **corriger/rebaser** avec contrôle des pré-dépendances dpkg, couches et SBOM. |
| #70–#72 | Décisions SQLite, Expat/util-linux puis ACL/SASL : **réévaluer individuellement** sur l'image exacte, avec analyste, reviewers et échéances frais. |
| #73 | Mesure de métadonnées Chrome signées, issue de #28 : **reporter/rebaser** si sa preuve distincte est requise pour le navigateur #119 ; le parcours navigateur était ignoré dans sa CI. |

La politique de #72 contient 68 entrées, dont 30 `fixed_by_backport`, 3
`code_not_present` et encore 35 `untriaged` ; ses premières décisions expirent
le 7 décembre 2026. Ses empreintes et son sujet image ne sont pas ceux du
dernier scan #119. Il serait incorrect de la porter comme un ensemble de
waivers. Le numéro ADR-036 de #73/Chrome entre aussi en collision avec celui
de #50/SQLite. L'intégration doit traiter les versions, ABI, SDK, couches,
SBOM et nouvelles données Grype avant toute disposition.

## Examen de contenu des PR #74 à #83 — 6 décembre 2026

Trois trajectoires divergent de `main` et de #119, sans migration Django ni
schéma PostgreSQL annexe : Chrome #74→#77→#82 ; scan/ncurses #75→#76→#78→
#80→#81 ; scan/glibc #75→#76→#79→#83. #81 et #83 sont sœurs, pas une chaîne
linéaire. La branche Chrome est partie avant la tête #73 : celle-ci n'est pas
ancêtre de #82. Aucun de ces diffs n'est identique octet pour octet au
changement incrémental de #119.

| PR | Contenu propre et classement |
| --- | --- |
| #74, #77, #82 | Staging privé Chrome 158, mesure de sandbox namespace et preflight canonique : **reporter/réévaluer** les gardes propres. #119 utilise une autre préparation Chromium et ses parcours navigateur passent ; cela ne prouve pas l'équivalence des gardes. Les jobs navigateur, sandbox ou preflight de cette branche sont rouges. |
| #75 | Preuve GCC/libstdc++ sur un ancien sujet : **réévaluer** séparément sur l'image actuelle, sans importer de disposition. Ce chantier reste hors de l'action en cours. |
| #76, #81 | Séparation Perl et homonymes Debconf Text : **réévaluer** leurs preuves de chemins et paquets sur l'archive courante ; aucune preuve ancienne ne vaut une exception actuelle. |
| #78, #80 | Laboratoire ncurses-bin Essential, puis paquet backport installé avec terminfo : **reporter #78 comme preuve ; corriger/rebaser #80** avant CI image et scan exact. |
| #79, #83 | Laboratoire glibc/gettext puis classification de suite/ELF runtime, sans Dockerfile produit pour #83 : **reporter et vérifier** ; les dix XPASS historiques documentés ne qualifient pas un correctif d'image. |

Les laboratoires ncurses et glibc ont leurs jobs source verts, mais les jobs
PostgreSQL/image des dix PR sont rouges ; les parcours P1-G de la branche scan
sont ignorés. Leurs empreintes et décisions reposent sur un ancien sujet Debian
13.8 et ne couvrent pas les 26 High du scan exact de #119. La composition des
branches sœurs demandera un nouveau build et un triage indépendant.

## Examen de contenu des PR #84 à #93 — 6 décembre 2026

Ces dix têtes divergent de #119, sans migration Django ni schéma PostgreSQL
annexe. #84 descend de #81 ; #85 et #86 divergent après #84. #86→#87→#88→#89→
#90 forme la chaîne scan/SSH. #91→#92 part de #77 et ne contient pas #82.
#93 réunit un cumul de 125 commits et 287 fichiers depuis `main`, mais ne
contient ni #82, ni #85, ni #83 ; son job portail est rouge. Aucune fusion
directe du cumul n'est justifiée.

| PR | Contenu propre et classement |
| --- | --- |
| #84 | Deadline absolue TCP/TLS et lectures HTTP Graph (en-têtes, chunks, trailers) : **porter/corriger en priorité comme changement ciblé**. #119 borne la connexion et les lectures autrement, sans wrapper équivalent du parseur d'en-têtes ; refaire des tests adverses. |
| #85 | glibc backport dans Dockerfile : **reporter/rebaser** après qualification source et vérification ABI/image. |
| #86–#87 | Disposition ncurses et inventaire ELF dynamique : **réévaluer** sur le scan exact. Le runtime Vault installé est rouge dans la chaîne #87–#90. |
| #88–#90 | Fixtures SSH, ASGI TLS/WSS et navigateur natif : **reporter et comparer les garanties** aux parcours #119 ; les jobs P1-G de cette chaîne sont ignorés. |
| #91–#92 | Mesures sandbox Ubuntu et namespace loopback Chromium/PostgreSQL : **reporter et comparer** au navigateur #119 ; 22.04 et la mesure namespace passent, 24.04/26.04 échouent et le parcours P1-G est ignoré. |
| #93 | Cumul portal/scan/SSH/sandbox : **reporter et décomposer** ; le job portail rouge interdit une fusion directe. |

La deadline Graph #84 relève de la sécurité du transport et ne doit pas être
perdue dans la convergence. Elle demande une intégration ciblée et une revue
AppSec indépendantes de la remédiation des paquets image.

## Examen de contenu des PR #94 à #103 — 6 décembre 2026

Toutes divergent de #119 depuis `main 3532232`, sans migration Django. Le
job PostgreSQL/image est rouge sur chacune et aucun parcours P1-G n'est
qualifié par leur CI. Les chaînes prouvées sont #95→#96→#100→#102,
#97→#98→#99 et #95→#103. #94 diverge de #96, #99 diverge de #100 et #101
diverge de #102 : aucune inclusion par titre ne doit être présumée.

| PR | Contenu propre et classement |
| --- | --- |
| #94 | Laboratoire OpenSSL DANE, job spécialisé rouge : **réparer et reporter**. |
| #95 | Portail RDP, job dédié vert mais image rouge : **comparer puis reporter** face au parcours RDP distinct de #119. |
| #96 | Candidat glibc/OpenSSL de 129 commits et 315 fichiers : **décomposer/rebaser**, sans fusion globale. |
| #97–#99 | Laboratoires ACL tar, sed et coreutils, jobs spécialisés verts : **conserver comme preuves** ; #99 n'est pas ancêtre de #100, et ADR-037 collisionne avec un autre sujet. |
| #100 | Consommateurs ACL installés : **corriger/rebaser** sur l'image #119 avec ABI, inventaire et scan exact. |
| #101 | Preuve de compilation Python native : **conserver et comparer** ; sa branche diverge de #102. |
| #102 | Instrumentation des wheels dans l'image : **corriger/rebaser** en préservant les preuves propres à #101. |
| #103 | Code de retrait de mandat `sessions.py`, `views.py` et `config/urls.py` identique octet pour octet à #119, mais test navigateur distinct et job portail rouge : **redondance partielle conditionnelle** après comparaison/portage du test et intégration du candidat. |

Le classement de #25 à #103 ne clôt aucune PR. Les incréments #105–#119
doivent encore être confrontés au résultat final et aux
preuves du merge exact avec `main` ; #104 reste différée à la demande du
propriétaire.

## Décision de convergence

1. Ne pas ouvrir de nouvelle PR empilée pendant la qualification de #119.
2. Conserver #119 en brouillon sur #118. Le navigateur et la suite PostgreSQL ont passé sur la tête de code `58145cc`, mais le scan de l'image exacte du run #47595351836 a refusé 26 groupes High OS non triés ; la CI globale est rouge et la fusion reste interdite.
3. Après qualification de l'image et revue du diff cumulé, envisager de cibler `main` directement avec #119. Cette modification de base devra déclencher une nouvelle CI sur le merge exact avec `main` ; les résultats obtenus contre #118 ne seront pas réattribués au nouveau merge.
4. N'envisager la fusion qu'après CI applicable verte, revue et vérification des migrations, preuves de sécurité et contenu publié. Vérifier ensuite `main` et seulement alors classer les PR antérieures comme intégrées ou remplacées.

L'API disponible n'a pas confirmé de protection classique ni de ruleset sur `main`. Une possibilité technique de fusion ne vaut donc pas validation : les portes de revue et de sécurité restent obligatoires. Le contenu fonctionnel des branches divergentes doit encore être comparé avant toute déclaration de remplacement ; leur conservation est délibérée.

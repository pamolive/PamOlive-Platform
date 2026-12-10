# CVE-2026-141596 : témoin CDATA sur l'image exacte

## Liaison locale du reçu TAR au rapprochement des trois runs

Sur `0a758dc`, les images push et PR ont chacune passé le lecteur TAR système sur une couche vide valide, puis ont été refusées par le scan exact avec 30 groupes High. Le rapprochement des trois runs vérifiait les paquets et les quatre corps exportés, mais acceptait un artefact produit privé du reçu TAR. Un test adversaire a reproduit cette acceptation avant correction.

Le candidat local exige désormais le reçu TAR dans le ZIP produit authentifié par métadonnées et digest GitHub. Il vérifie son schéma, la révision, l'ID d'image, l'empreinte d'archive, les quatre chemins et les tailles/empreintes des corps exportés, ainsi que ses drapeaux de portée non promotionnelle. Les tests adverses rejettent la substitution de corps ou d'identité et une déclaration d'autorité indue. Le rejeu du corrélateur modifié sur les artefacts exacts de `0a758dc` réussit ; **213 tests Expat locaux passent, un est ignoré**. Ruff et le scan local de secrets des fichiers changés passent.

Le nouveau champ `external_tar_receipt_correlated=true` signifie seulement que le reçu et les octets exportés sont cohérents. Le reçu de l'image PR `0a758dc` a aussi été lié à ses propres quatre corps, image et archive lors d'un contrôle local. La revue indépendante ne trouve pas de contournement bloquant pour cette corrélation diagnostique ; elle relève que `tar_implementation` et `empty_layers` restent des métadonnées déclarées. Le corrélateur ne rejoue pas GNU tar et ne possède toujours pas l'archive OCI brute sur un autre runner ; `independent_oci_reextraction=false`, `source_to_binary_proved=false`, `product_qualified=false` et `publication_authorized=false` demeurent inchangés. Cette amélioration n'autorise ni VEX, ni fusion, ni publication. Elle est locale et attend une CI sur son propre SHA.

## Échec du premier essai TAR système et correction locale

Sur `189a1b6`, les deux jobs Platform ont réussi leurs tests PostgreSQL, annuaire, builds et contrôles précédant la lecture TAR système, puis ce nouveau contrôle a refusé une liste de couche avec `external_tar_listing`. Le scan exact n'a donc pas été exécuté sur ces images. Un fixture montre qu'une couche TAR valide sans membre produit une sortie vide avec code 0 sous GNU tar et bsdtar ; l'ancienne condition la rejetait. La correction locale accepte ce cas, compte les couches vides et conserve le refus explicite de NUL, CR ou ligne non terminée. La confirmation sur les images Linux exactes nécessite une nouvelle CI liée au prochain SHA. Aucune VEX ou publication n'en résulte.

## Lecture avec un autre parseur TAR — préparation locale

Le candidat local `deploy.expat_external_tar_crosscheck` utilise l'exécutable `tar` du système, sans `tarfile`, pour relire les quatre cibles dans la même archive Docker-save. Il vérifie l'empreinte complète, la configuration, les `diff_ids` de chaque couche, les whiteouts qui masquent une cible et les quatre corps réellement exportés. La CI le placera avant le scan exact, sans modifier ce scan. Six tests synthétiques du nouveau lecteur passent ; la suite Expat ciblée compte **115 réussites et 1 test ignoré**. Le contrôle Linux sur l'image réelle et une revue indépendante de ce nouveau code restent à réaliser.

Cette preuve apporte un second parseur TAR, mais conserve le même runner, l'archive et le transport. Le listing texte de `tar` ne prétend pas résoudre toutes les ambiguïtés d'un TAR hostile ; les contrôles `tarfile` et Docker Engine restent également exigés. Le reçu garde `independent_runner_or_transport=false`, `source_to_binary_proved=false`, `product_qualified=false` et `publication_authorized=false`. Les 30 blocages High du scan `0efcfda` restent applicables ; aucune VEX, fusion ou publication n'est justifiée par cette lecture.

## Lecteur séparé de l'archive — historique du 10 décembre

Le candidat ajoute `deploy.expat_archive_target_reader`, qui relit les deux paquets Debian et les deux ELF Expat ciblés depuis l'archive Docker-save, avec un parcours de couches distinct du contrôle OCI existant. Il vérifie l'empreinte complète de l'archive, le digest de configuration, les `diff_ids` décompressés, les masquages, les chemins ambigus et les quatre fichiers réellement exportés. Les tests adverses rejettent notamment la substitution d'un corps malgré un manifeste intact et des octets cachés après la fin TAR. La revue indépendante a confirmé ces corrections ; dix tests du lecteur et 72 tests Expat ciblés passent localement. Le contrôle Linux sur l'image de ce nouveau commit reste à exécuter.

Il s'agit d'une seconde interprétation **applicative**, avec le même `tarfile`, le même runner et la même archive ; le module ne vérifie pas lui-même `second-pass.json`. Le reçu garde explicitement `source_to_binary_proved=false`, `product_qualified=false` et `publication_authorized=false`. Aucune VEX ni publication n'est déduite de ce contrôle.

## État

Le témoin **diagnostique** est exécuté sur le commit `f16cbd0f6ef9aab6b2ba78c7b619c7336dd6cfe2`.
Le correctif source Expat est intégré au paquet local `2.10.0-1+pamolive5`.
Les deux cas amont du patch épinglé #1545 (entité interne avec CDATA valide et
invalide, suspension et reprise) sont reproduits par un programme C à entrées
fixes. Les runs Platform push `48540975523` et PR `48540983607` ont compilé
ce programme et l'ont exécuté dans leurs images exactes distinctes.

## Exécution observée

Le builder `native-test-builder` compile le même témoin contre le SDK Expat
épinglé, en narrow et wide. La CI exporte uniquement ces deux exécutables de
l'image de test, puis les monte en lecture seule dans **l'image produit chargée
et vérifiée par ID**. Chaque conteneur utilise un réseau désactivé, un système
de fichiers en lecture seule, sans capacités, avec limites de CPU, mémoire,
PID et temps. Le témoin impose `XML_GE=1`, des plafonds de callbacks/reprises,
et refuse tout résultat différent des textes `abZcdefZg` et `abZ` ainsi que
du code `XML_ERROR_UNCLOSED_CDATA_SECTION` attendu.

Le reçu host vérifie les sorties bornées, les chemins de bibliothèques signalés
par `dladdr`, leur résolution et leur SHA-256 relus dans l'image, puis les
compare au rapport Expat extrait de l'archive OCI. Il lie l'observation à la
révision, au run/attempt, à l'ID d'image et à l'empreinte de l'archive. Les
conteneurs portent un label propre au run ; la sortie du job vérifie et nettoie
uniquement ceux de ce label, en échouant si leur propriétaire est ambigu.

## Portée de la preuve

Les deux modes ont produit le comportement attendu : le cas valide se termine
avec `abZcdefZg`, et le cas invalide signale
`XML_ERROR_UNCLOSED_CDATA_SECTION` avec `abZ`. Le reçu de l'image push
`sha256:1948ae26bfb48111b2f13e958901e76dbcba984a80933bc16027cc419632f35f`
lie les observations à l'archive de SHA-256
`fbc6939dc49f89f1e6a16988965863d1f32eeb7561dd27f80726c5a34baab9dc`.
La revue indépendante a retéléchargé l'artefact GitHub ID `16405883922`,
vérifié son digest ZIP et les quatre JSON, puis rejoué le validateur du reçu.
Elle confirme les deux observations et les empreintes des bibliothèques
chargées. Les binaires du témoin ne sont pas exportés, seules leurs empreintes
sont consignées.

Cette preuve porte sur ces **deux cas bornés** dans les images testées. Elle ne
prouve pas tous les chemins de CVE-2026-141596, la
causalité complète source→binaire, ni l'absence d'autres vulnérabilités. Le
contre-témoin sur un build jetable privé sans le seul patch #1545 reste à
exécuter. Le reçu conserve donc `source_to_binary_proved=false`,
`product_qualified=false`, `authorizes_exception=false` et
`publication_authorized=false`. Aucun VEX, assouplissement du scan, merge ou
déploiement n'est autorisé par cette observation.

Les campagnes exactes du commit `5f18166` ont terminé avec 1 979 tests
PostgreSQL réussis (42 ignorés) et 145 tests d'annuaire réussis chacune. Leurs
scans ont refusé 30 groupes High, dont sept Expat. Le rapprochement V3 des
artefacts Expat et de l'image push vérifie les ZIP et les reçus, mais maintient
les drapeaux d'autorité à `false`. Cette preuve antérieure ne qualifie pas le
nouveau commit qui introduit le témoin. Les deux runs Platform du commit
`f16cbd0` ont chacun réussi 1 986 tests PostgreSQL (42 ignorés) et 145 tests
d'annuaire, puis échoué à la porte du scan exact : 30 groupes High, dont sept
Expat. Le rapprochement V3 des artefacts du nouveau run Expat `48541148450`
avec l'image push valide les digests ZIP, les métadonnées et les reçus ; il
conserve toutes les autorités de publication à `false`. Aucun résultat de
cette campagne ne permet de fusionner la PR #157.

## Contre-témoin privé exécuté

Le lanceur `deploy/expat-141596-counter/oracle_counter_141596.py` reconstruit
en espace privé l'archive source authentifiée avec les deux anciens correctifs,
#1537, #1535, le correctif UTF-16 et celui de lecture courte, mais **sans**
#1545. Il exige les empreintes des préimages pertinentes, compile séparément
narrow et wide, vérifie le chargeur et les empreintes avant et après le test,
puis accepte uniquement une divergence déterministe de statut ou de texte.
Un échec de construction, un crash, une limite de temps ou un autre diagnostic
reste inconclusif. Seul un reçu JSON diagnostique quitte le conteneur ; aucun
paquet ni binaire de ce contre-témoin n'est destiné au produit.

Le workflow `expat-141596-private-counter.yml` est limité à la branche de
diagnostic, à une image préparatoire et à un conteneur sans réseau, borné en
ressources. La revue indépendante a détecté puis fait corriger cinq défauts
de préparation : la classification des codes de sortie, la cohérence des UID
du volume monté, l'import sous Python isolé, le budget de temps et le pinning
du code monté. Huit tests purs passent localement ; le test de processus réel
POSIX est ignoré sous Windows.

Le [run Linux `48551691793`](https://github.com/pamolive/PamOlive-Platform/actions/runs/48551691793)
réussit au commit `f150789d6ae5ac0b7b29a5c3422e5c6d96b13356`. Son
artefact ID `16406954656` a un ZIP SHA-256
`57928df3e30d087d1111afa45531c5b173d21931d5d0e2600454cba279b51ca7` ;
les sept membres téléchargés correspondent octet pour octet. Les six patches
appliqués et les préimages de #1545 concordent aux pins. Le même oracle C
produit, sur les deux bibliothèques privées narrow et wide, une divergence
contrôlée du cas CDATA valide : `parser status or error mismatch`, code 1,
processus récolté et flux complets. La revue indépendante confirme le reçu et
ses limites. Le cas mal formé n'est pas atteint dans le contre-témoin car le
programme s'arrête au premier écart ; les bibliothèques privées sont compilées
par une recette différente de celle de l'image produit. Un vert privé apparié
avec la même recette et le seul patch #1545 ajouté restait à construire pour
réduire ce confondant. Ce reçu ne peut pas autoriser une VEX, une fusion ou
une publication.

## Paire privée rouge/vert vérifiée sur Linux

Le lanceur prépare désormais une seconde copie de la même source authentifiée
après les six patches, puis applique **uniquement #1545** à cette copie. Un
digest de l'arbre complet et les empreintes pré/post exigent que seuls
`lib/entities.h`, `lib/xmlparse.c` et `tests/misc_tests.c` changent. Les quatre
constructions rouge/vert × narrow/wide utilisent la même fonction, les mêmes
options et les mêmes limites. Le vert doit terminer sans erreur avec les deux
résultats JSON attendus et la bibliothèque privée effectivement chargée. Le
reçu conserve les observations rouges et ajoute les deux vertes, toujours sans
autorité de VEX, produit ou publication. Les 12 tests ciblés passent en local,
dont un test de processus POSIX ignoré sous Windows.

Le [run Linux apparié #48554299220](https://github.com/pamolive/PamOlive-Platform/actions/runs/48554299220)
réussit sur le commit `666000df9ab95c66d02407d2fd9f227790aa4699`.
L'artefact GitHub ID `16408952585` a un ZIP SHA-256
`fa3eda05f5a868350a2fbeb9293ddbc376685a0c8645162268bb027fd974bff5` ;
ses sept membres téléchargés correspondent octet pour octet aux fichiers
extraits. Le contrôle de fermeture de l'arbre source ne trouve que les trois
fichiers du patch #1545 différents entre rouge et vert. Les deux rouges narrow
et wide échouent de façon contrôlée sur le statut ou code d'erreur du cas
CDATA valide ; les deux verts réussissent ce cas et le cas mal formé avec les
sorties attendues. La revue indépendante confirme les pins, les octets du
patch, les résultats et les limites du reçu.

La causalité de #1545 est fortement étayée **dans cette construction privée**.
Le rouge s'arrête avant le cas mal formé et n'en conserve donc pas les valeurs ;
ses bibliothèques sont vérifiées par le chargeur et leur empreinte, mais le
processus rouge n'imprime pas lui-même son chemin `dladdr`. Les arbres privés
ne sont pas exportés et leurs digests ne sont pas recalculables depuis le seul
ZIP. La comparaison avec l'image produit `f16cbd0` traverse deux SHA et deux
recettes de build : elle ne démontre pas à elle seule la provenance du patch
vers les ELF du produit. Le reçu garde `advisory_admitted=false`,
`product_qualified=false` et `publication_authorized=false`. Aucune VEX,
exception de scan, fusion ou publication n'est justifiée par cette paire.

La [reconstruction indépendante #48554467506](https://github.com/pamolive/PamOlive-Platform/actions/runs/48554467506)
réussit sur le même SHA `666000d`. Son artefact de comparaison ID
`16410557372` relie les artefacts des deux builds indépendants ID
`16409079985` et `16410596962` à leurs digests GitHub. Le comparateur constate
deux paquets `.deb` égaux octet pour octet et revérifie le payload marqué du
témoin causal. Son reçu conserve `source_to_binary_proved=false`,
`product_qualified=false` et `publication_authorized=false`. Il ne compare pas
à lui seul ces paquets aux ELF de l'image produit exacte.

La [CI Platform push #48554299275](https://github.com/pamolive/PamOlive-Platform/actions/runs/48554299275)
a été relancée après un défaut APT du runner de sa première tentative. Sa
tentative 2 sur le même SHA a réussi 1 986 tests PostgreSQL (42 ignorés), 145
tests d'annuaire, le témoin Expat sur l'image chargée, HA, restauration,
migrations et Compose, puis son scan exact a refusé **30 groupes High et 30
bloqueurs**. L'image est
`sha256:4cf7b09952adc9da11bf875dfebb00462e1cf9d83fcbd195b15e5ca1cfe55d28`.
Le rapprochement V3 des artefacts du run indépendant `48554467506` et de ce
run produit vérifie les digests ZIP, les métadonnées et les reçus du même SHA ;
il garde `oci_archive_reverified=false`, `source_to_binary_proved=false`,
`product_qualified=false` et `publication_authorized=false`. La [CI Platform
PR #48554311130](https://github.com/pamolive/PamOlive-Platform/actions/runs/48554311130)
a ensuite réussi ses suites fonctionnelles et 1 986 tests PostgreSQL (42
ignorés), ainsi que 145 tests d'annuaire, mais son image distincte
`sha256:7a19d6b7506be53d55d3a0c612b1cbd33ff760e226083b273e6b1f4fa3d3a048`
est également refusée par le scan : **30 groupes High et 30 bloqueurs**.
Ces deux scans n'autorisent ni fusion ni publication.

Une **paire Debian rouge/verte** est préparée localement dans un workflow
diagnostique distinct. Elle réutilise la fonction de build du produit, les
matériaux authentifiés et le même chemin de source ; un vérificateur exige
que l'arbre entier ne diffère que dans les trois fichiers de #1545. Les deux
variantes de l'oracle chargent les ELF extraits des paquets reconstruits. Les
paquets rouges restent privés ; leur reçu est une déclaration du producteur,
sans preuve autonome de leurs octets. La revue indépendante a fait ajouter
le contrôle exact du message rouge, des empreintes du binaire et des faits de
processus. Neuf tests purs passent ; le workflow Linux n'a pas encore livré
de résultat à ce relevé.

Le second passage sur l'archive OCI exacte prépare aussi un export borné des
deux `.deb` et des deux ELF actifs du produit. Un comparateur local vérifie
les corps exportés contre la reconstruction R3 et le payload Debian ; ses
tests synthétiques passent. Il reste à exécuter la CI, à comparer les vrais
artefacts et à authentifier leurs identités GitHub. L'export seul ne permet
pas une réextraction indépendante de l'OCI. Même après égalité, la couverture
des deux fixtures et la confiance dans le compilateur, le linker et le runner
resteraient à évaluer avant toute décision VEX ou de publication. Les drapeaux
de qualification et publication restent faux.

## Résultat exact du candidat `fad698a` — 10 décembre 2026

Le [témoin Debian `48576659094`](https://github.com/pamolive/PamOlive-Platform/actions/runs/48576659094), la [reconstruction R3 `48576753450`](https://github.com/pamolive/PamOlive-Platform/actions/runs/48576753450) et les [CI Platform push `48576659086`](https://github.com/pamolive/PamOlive-Platform/actions/runs/48576659086) et [PR `48576678444`](https://github.com/pamolive/PamOlive-Platform/actions/runs/48576678444) ont terminé sur le candidat `fad698adf009b9f9732f82e92ae182d6f558c5c7` et son merge PR temporaire. Une revue indépendante a rejoué le validateur de la paire. Les deux `.deb` verts de la paire et les deux paquets R3 sont égaux octet pour octet ; les deux `.deb` et les deux ELF Expat exportés de l'image push sont identiques aux corps R3. Les quatre corps sont aussi identiques dans l'image PR. Le rapprochement V3 authentifie les métadonnées et digests des artefacts R3 et produit, mais ne relit pas l'OCI et ne lie pas la paire.

Les deux CI réussissent chacune 1 997 tests PostgreSQL (42 ignorés) et 145 tests d'annuaire. L'image push est `sha256:2dc4e6ee045ca5dc892f9f32c3589d465bf8630ffb58a97ab999ffa8d42f56d0` ; l'image PR distincte est `sha256:6fd6770defb5d7bb9762f4d7754213854f7ed1836d1c622574121386d6e8b7ac`. Chaque scan refuse **30 groupes High et 30 bloqueurs**. La revue indépendante refuse une VEX pour CVE-2026-141596 : il faut encore lier les trois runs et réextraire indépendamment de l'OCI les paquets et ELF actifs. `source_to_binary_proved=false`, `product_qualified=false`, `publication_authorized=false`. Aucune fusion ou publication.

## Corrélation locale des trois runs, sans promotion

Un nouveau vérificateur local lie les runs paire Debian, R3 et produit de `fad698a` par métadonnées GitHub, digests ZIP et contexte commun. Il rejoue `pair.json` depuis un snapshot de 57 fichiers Python épinglés, puis recoupe les paquets verts et les deux ELF avec R3 et l'export de l'image. Le résultat réel et 23 tests ciblés passent. La revue indépendante accepte cette preuve comme diagnostic ; elle maintient `independent_oci_reextraction=false`, `source_to_binary_proved=false`, `advisory_admitted=false`, `product_qualified=false` et `publication_authorized=false`. Le code est encore local ; sa propre CI et une réextraction applicative indépendante de l'OCI restent nécessaires.

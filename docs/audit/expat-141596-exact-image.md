# CVE-2026-141596 : témoin CDATA sur l'image exacte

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

## Vert privé apparié en attente de Linux

Le lanceur prépare désormais une seconde copie de la même source authentifiée
après les six patches, puis applique **uniquement #1545** à cette copie. Un
digest de l'arbre complet et les empreintes pré/post exigent que seuls
`lib/entities.h`, `lib/xmlparse.c` et `tests/misc_tests.c` changent. Les quatre
constructions rouge/vert × narrow/wide utilisent la même fonction, les mêmes
options et les mêmes limites. Le vert doit terminer sans erreur avec les deux
résultats JSON attendus et la bibliothèque privée effectivement chargée. Le
reçu conserve les observations rouges et ajoute les deux vertes, toujours sans
autorité de VEX, produit ou publication. Les 12 tests ciblés passent en local,
dont un test de processus POSIX ignoré sous Windows. **Le vert apparié n'a pas
encore été exécuté sur Linux.**

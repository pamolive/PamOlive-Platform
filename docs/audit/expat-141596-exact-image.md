# CVE-2026-141596 : témoin CDATA sur l'image exacte

## État

Ce changement prépare un témoin **diagnostique**. Le correctif source Expat est
déjà intégré au paquet local `2.10.0-1+pamolive5`. Les deux cas amont du patch
épinglé #1545 (entité interne avec CDATA valide et invalide, suspension et
reprise) sont reproduits par un programme C à entrées fixes. Une exécution
native sur une nouvelle image exacte reste nécessaire.

## Exécution prévue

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

Un résultat vert observerait le comportement de ces **deux cas bornés** dans
l'image testée. Il ne prouve pas tous les chemins de CVE-2026-141596, la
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
nouveau commit qui introduira le témoin.

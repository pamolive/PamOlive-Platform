# Expat : trois backports supplémentaires pour la PR #111

État : **intégration source locale, non qualifiée en image**. Aucun avis n'est
admis comme corrigé par la politique de scan, et aucune image issue de cette
révision n'est autorisée à la publication ou au déploiement.

## Portée exacte

Le scan de l'image PR #111 au commit `ed9c43c` attribue encore sept groupes
High à `libexpat1 2.10.0-1+pamolive2`. La source Expat 2.10.0 contient les
correctifs amont de 113351, 115506, 117610 et 118370 ; le scanner ne reconnaît
pas cette reconstruction locale comme une version Debian corrigée. Les trois
avis ci-dessous visent du code encore présent dans cette image :

| CVE | Cause | Correctif amont | Patch local SHA-256 |
| --- | --- | --- | --- |
| 2026-137992 | Déclarations `#IMPLIED` ou `#REQUIRED` dupliquées et coût quadratique de `storeAtts` | [#1537](https://github.com/libexpat/libexpat/pull/1537) | `9cd6b667103b698b540f58c4fc06ecbc2f47c8e66060bd3793eeeebc3fc0dd85` |
| 2026-141595 | Parcours répété des attributs sans valeur pour chaque balise | [#1535](https://github.com/libexpat/libexpat/pull/1535) | `79f199e93e452c0a0f1b550aa4d1d1d79085814258164dc3001c8ec4a11f7412` |
| 2026-141596 | Suspension dans CDATA d'une entité interne et état de parseur invalide | [#1545](https://github.com/libexpat/libexpat/pull/1545) | `fb290adc9d38fa50458d5d7b6d15cc499c92d7027bd85d667943dd42ca6c998e` |

Le nouveau paquet porte `2.10.0-1+pamolive3`. Il part des mêmes archives Expat
2.10.0 authentifiées, applique les deux backports locaux précédents, puis les
trois patchs ci-dessus **dans cet ordre**. Chaque étape refuse une préimage,
une empreinte de patch ou une postimage divergente ; l'application n'accepte ni
fuzz ni second passage. Les signatures des archives originales ne couvrent pas
les cinq modifications locales.

Le premier build Linux a refusé la compilation des tests du patch 141595 :
trois appels utilisaient `XML_Parse_SINGLE_BYTES`, absent du banc 2.10.0.
Le port local emploie `_XML_Parse_SINGLE_BYTES`, déjà défini par cette version.
Sa boucle conserve `g_chunkSize` de 0 à 5 et transmet les blocs non finaux à
`XML_Parse(..., XML_FALSE)` ; le cas à un octet reste donc couvert. Les corps
de test et les enregistrements restent présents. Un nouveau build Linux doit
encore confirmer leur exécution native.

La construction Debian et le parcours UBSan appliquent tous deux cette
séquence. Le parcours UBSan retire d'abord ses deux assertions de type
temporaires pour retrouver l'octet source exact, applique les patchs, puis
réinjecte les assertions dans sa seule copie de test. `SOURCE-REBUILD/3`,
`SANITIZER/3` et le rapport d'audit source conservent les reçus distincts des
deux anciens et des trois nouveaux backports. Le lecteur de l'image exacte
refuse les reçus absents, modifiés, V1/V2 historiques ou associés à une autre
version de paquet. Le SBOM garde l'identité amont Expat 2.10.0 et transporte
la preuve de reconstruction locale ; il ne prétend pas disposer d'Expat 2.12.

Le banc C `srcw` reste un port **test-only**, exécuté après la construction des
`.deb`. Son manifeste épingle maintenant les 35 fichiers de test du nouvel
arbre : 452 déclarations `START_TEST`, et les empreintes des noms et des lignes
d'enregistrement. Le patch de port s'applique sans fuzz ; les empreintes avant
et après sont vérifiées. Il ne modifie ni bibliothèque ni paquet déjà construit.

## Contrôles locaux et limites

- Suite pure isolée : **113 tests, 0 échec, 0 erreur, 0 ignoré**, aucune
  tentative de réseau, sous-processus, parseur XML natif ou compilateur.
- Sur une copie synthétique des sources épinglées, le patch du banc wide a été
  appliqué avec `--fuzz=0` ; les 35 empreintes avant/après et les 452 cas passent.
- Les 43 entrées de `source-checksums.sha256` correspondent aux fichiers locaux ;
  son SHA-256 est épinglé par le workflow Linux.
- Les **25 tests produit synthétiques passent** dans l'environnement local
  disposant de `cyclonedx`. Cela ne remplace ni un build Linux ni un scan de
  l'image reconstruite.

Il reste à exécuter sur Linux isolé : authentification des sources, compilation
Debian et UBSan, suites C narrow/wide, tests adverses ciblés des trois CVE,
comparaison ABI, extensions Python XML, consommateurs, image produit exacte,
SBOM et scan complet. Les nouveaux tests amont du patch 141595 et les tests
CDATA du patch 141596 doivent apparaître dans les journaux natifs. Le correctif
137992 exige un témoin natif borné avant/après ; les pins source seuls ne
prouvent pas la disparition de son coût quadratique. Le résultat du scan et une
revue indépendante sont nécessaires avant toute décision par CVE. Les autres
groupes High restent bloquants.

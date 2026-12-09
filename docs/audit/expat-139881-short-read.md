# CVE-2026-139881 — lecture courte de l'entropie Expat

Statut : reproduction et correctif source préparés en laboratoire ; **aucune
intégration dans le paquet produit, admission CVE ou autorisation de publication**.

## Constat

Le [suivi Debian](https://security-tracker.debian.org/tracker/CVE-2026-139881)
décrit le repli vers un sel prévisible après une lecture courte de
`/dev/urandom` dans Expat 2.2.3 à 2.11.0. Le [correctif amont #1542](https://github.com/libexpat/libexpat/pull/1542)
a été fusionné le 1er décembre 2026 ; Debian le marque encore non corrigé.
Le paquet local actuel `2.10.0-1+pamolive4` est dans cette plage. Aucun des six
patchs locaux n'édite `expat/lib/random_dev_urandom.c`.

L'archive source Debian épinglée, SHA-256
`b3644a12f62d7762b62c444f69d169ba0234f13138d0240244bca64cbe35286f`,
contient la fonction dont la boucle ne répète la lecture qu'après `EINTR`.
Après une lecture positive mais partielle, elle retourne `false` et le
parseur peut choisir son repli. Le `.deb` reconstruit du run Expat exact
`48242727906`, SHA-256
`12cc153f2bc8430bccfb0d5228e7336e18582826d2de069cae61852cccc70be1`,
contient une bibliothèque `libexpat.so.1.13.1` avec la chaîne `/dev/urandom`.
Cette observation du binaire ne prouve pas à elle seule qu'une exploitation
atteint ce chemin dans l'image produit. La CVE ne figure pas parmi les sept
groupes Expat du dernier scan, donc leur traitement ne suffira pas à couvrir
ce nouvel avis.

## Reproduction isolée

`random_short_read_oracle.c` remplace `open`, `read` et `close` par des fonctions
locales ; aucun périphérique réel n'est ouvert. Le scénario principal fournit
deux lectures de deux octets pour une demande de quatre. Le source 2.10.0
doit retourner `false` après la première lecture ; le source corrigé doit
retourner `true` après la deuxième. Les scénarios `EINTR` et fin de fichier
vérifient que le correctif conserve les comportements existants.

Le workflow `expat-139881-short-read.yml` télécharge uniquement l'archive
publique épinglée, vérifie taille et SHA-256, extrait deux fichiers exacts,
construit l'oracle dans un runner Linux jetable et conserve les marqueurs
bornés. Sa réussite native reste à observer ; les contrôles locaux ont
seulement vérifié l'application exacte du patch et les empreintes des arbres.

## Frontière du correctif

Le patch local `CVE-2026-139881.patch` reprend les quatre changements de code
de l'amont sur la préimage 2.10.0. Préimage SHA-256 :
`4d2a204c94285b0c459397619acfca5a8f5d690fbd8f419ac45879074e6afebd` ;
postimage SHA-256 :
`09c5165725280b1e286527701a16406e493855406f41e957b201c5c906564500` ;
patch local SHA-256 :
`6c07f77157f69a434d3c80aefb5260343caa9627cd5f9dfd2087124b0b200618`.
Le transformateur refuse toute préimage, empreinte de patch ou postimage
divergente. Cette étape source ne modifie pas encore `pamolive4`.

Avant toute admission : intégrer un nouveau paquet distinct, exécuter les
tests natifs Expat et Python, vérifier les octets du paquet et des quatre ELF
actifs dans l'image exacte, relancer les régressions et le scan, puis soumettre
la disposition de la CVE à une revue de sécurité indépendante. Le gate de
publication reste fermé.

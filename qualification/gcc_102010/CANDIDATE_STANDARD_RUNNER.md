# Candidat GCC 14 sur runner GitHub standard

Ce laboratoire tente le backport source `14.2.0-19+pamolive1` de
`CVE-2026-102010` sur une VM GitHub éphémère. Le dépôt public utilise un
runner standard gratuit. Ce backend Docker **ne remplace pas** la recette
`sbuild unshare` de `BINARY_BUILD.md` et ne produit aucune autorité de release.

Le stage `binary-candidate-input-export` lit la source Debian Trixie via un
index APT signé, contrôle les trois archives d'origine épinglées, applique le
patch local et exporte les trois fichiers d'entrée du build. Le `.dsc` du
backport reste **non signé** : sa provenance dépend de cette chaîne et de la
révision Git revue, pas d'une signature Debian sur le résultat local.

Le builder épinglé installe les dépendances de `gcc-14=14.2.0-19` depuis Trixie.
Le démon Docker rootful fait partie de la frontière de confiance de cette
expérience. La compilation tourne sous UID/GID 1001, sans réseau, sans
capabilities, avec `no-new-privileges`, rootfs en lecture seule et uniquement
deux répertoires dédiés montés : source en lecture seule et travail en écriture.
Le contrôleur vérifie la configuration du conteneur avant son démarrage et le
contrôle cgroup à l'intérieur. Aucun secret produit ni socket Docker n'est
monté.

Contrat de ressources : 4 CPU et 14 Gio disponibles, 75 Gio libres avant
préparation, puis 13 Gio de RAM disponibles et 60 Gio libres ; conteneur
limité à 2 CPU, 12 Gio RAM sans swap
additionnel et 4 096 processus. `/tmp` et `/var/tmp` sont montés depuis des
répertoires dédiés sous le travail du runner, avec permissions `0700`. Le
premier essai, [47440012393](https://github.com/pamolive/PamOlive-Platform/actions/runs/47440012393),
a signalé `No space left on device` sous `/tmp` au lien LTO de `cc1` :
l'ancien `/tmp` en tmpfs était limité à 1 Gio, malgré plus de 60 Gio libres
sur le disque du runner. Le rapport ne mesure pas directement les inodes ou
l'occupation du tmpfs au moment de l'échec. Les fichiers temporaires
du second essai utilisent la réserve disque surveillée, sans quota individuel.
Le préflight enregistre l'espace et les inodes des montages temporaires.
Le contrôleur vérifie l'espace toutes les 5 secondes et arrête **ce seul
conteneur** sous 12 Gio de réserve. Le build
est arrêté après 330 minutes, après une préparation bornée à 10 minutes,
dans un job de 355 minutes qui réserve au moins 15 minutes pour la collecte
et le téléversement. Les journaux de
préparation et de compilation sont bornés à 1 Gio chacun pendant leur écriture.
Ces limites ne garantissent pas l'achèvement
d'un build GCC complet.

Le [second essai](https://github.com/pamolive/PamOlive-Platform/actions/runs/47461373546)
a atteint sa limite de 18 031 secondes sans OOM, avec environ 42 Gio libres.
Le build amd64 a franchi `stamps/05-build-stamp` après environ 4 h 01, puis
a compilé JIT, HPPA64, NVPTX et GCN ; il s'est arrêté pendant GCN. Aucun
paquet ni résultat complet de tests GCC n'a été publié. Le nouvel essai
emploie uniquement les options Debian documentées
`nojit nonvptx nogcn nohppa64` pour omettre ces cibles sans rapport avec
l'image amd64. Leur retrait change la couverture JIT/offload : elle devra
être signalée, et les suites natives ainsi que la régression PBDS vérifiées.

La commande `dpkg-buildpackage -B -j2 -us -uc -rfakeroot` conserve les tests
Debian natifs, sans `nocheck`. Certaines recettes GCC masquent des échecs de tests :
le contrôleur conserve les protocoles et les résultats DejaGNU présents, mais
ne sait pas prouver la complétude de toutes les suites attendues. La couverture
des tests reste explicitement non vérifiée. Il conserve aussi
`installed-testlogs.tar` lorsqu'il est présent et exige le paquet
`gcc-14-test-results` parmi les 22 paquets attendus, soit la fermeture C/C++
estimée depuis l'index Trixie amd64. Le total conservé est plafonné à 128 Mio.
Il vérifie leur version,
l'architecture, la source, les dépendances déclarées, les `.buildinfo` et les
`.changes`. Cette vérification ne prouve pas encore la fermeture installable
des dépendances : `dependency_closure_verified` reste faux.
Le champ `Source` peut être absent dans le contrôle du binaire `gcc-14`, car il
porte le même nom que son paquet source Debian ; cette seule omission est
acceptée. Elle ne modifie aucun contrôle de version, d'architecture ou de
SHA-256 et n'est pas acceptée pour les autres binaires.

Seul le répertoire
de preuves, non monté dans le conteneur, est publié ; les résultats bruts du
build ne sont jamais repris par des globs d'upload. Le rapport et
les journaux restent disponibles même après échec.

Le diagnostic local `analyze_test_results.py` lit le paquet
`gcc-14-test-results` du candidat depuis les preuves téléchargées. Il exige
son SHA-256 exact, borne le décodage AR/XZ/TAR, récapitule chaque suite et
conserve les lignes `FAIL`, `UNRESOLVED`, `XPASS` et `ERROR`. Exemple :

```text
python -m qualification.gcc_102010.analyze_test_results \
  gcc-14-test-results_14.2.0-19+pamolive1_amd64.deb \
  --expected-sha256 <SHA-256 du manifeste de ce build> \
  --output gcc-test-results-diagnostic.json
```

Une ligne `PASS` pour la régression ne prouve ni l'exécution complète de la
suite ni l'acceptation du binaire. Comparer les échecs cas par cas avec le
paquet Debian Trixie de référence, puis examiner les protocoles bruts et les
autopkgtests. Le rapport fixe toujours `qualification=false` et n'est pas
une décision de publication.

Après la fin du run, lire via l'API GitHub authentifiée son ID, sa tête exacte,
l'ID de l'artefact et son digest SHA-256. Télécharger le **ZIP brut** de cet
artefact et exécuter sur Linux le contrôle indépendant des 22 `.deb`, de leurs
champs `dpkg-deb`, des SHA-256 et des métadonnées `.changes`/`.buildinfo` :

```text
python -m qualification.gcc_102010.verify_candidate_artifact \
  <ZIP brut de l'artefact GitHub> \
  --expected-revision <SHA exact de la branche laboratoire> \
  --expected-archive-sha256 <digest sha256:... lu séparément dans l'API> \
  --output gcc-candidate-recheck.json
```

Le vérificateur compare le ZIP à ce digest externe, n'extrait que les fichiers
requis dans un répertoire privé borné, puis contrôle leurs octets exacts. Le
digest fourni doit provenir du run et de l'ID d'artefact attendus ; une valeur
recopiée depuis le ZIP lui-même ne prouve aucune authenticité. Son champ
`installable_closure_verified` reste faux : une installation APT des 22
paquets dans Trixie isolé et un contrôle de toutes les versions installées
sont encore requis. Il ne valide pas les suites GCC ni l'image produit.

Le laboratoire dispose également d'une étape APT isolée, déclenchée uniquement
par l'ajout d'un `qualification/gcc_102010/closure-request.json` contenant les
trois champs `run_id`, `artifact_id` et `head_sha` du run **achevé avec succès**.
Le workflow `gcc-102010-isolated-apt-closure.yml` lit ces identifiants depuis
l'API GitHub, vérifie le dépôt, la branche, le SHA, le résultat, l'identité de
l'artefact et son digest, puis télécharge le ZIP brut. Le vérificateur conserve
une copie privée de ce ZIP, contrôle les 22 paquets et leurs empreintes contre
`.changes`/`.buildinfo`, puis transmet exactement ces fichiers au build Docker.
Le jeton GitHub n'est présent que dans l'étape de téléchargement.

La première étape Docker télécharge les dépendances depuis l'index APT signé de
Trixie sans installer les paquets candidats. La seconde étape installe ces
paquets avec `RUN --network=none`, `--no-download` et `--no-remove`, puis
exécute `dpkg --audit` et `apt-get check`. L'état brut `dpkg` est ensuite lu
depuis l'image arrêtée et vérifié par le code de l'hôte, hors de portée des
scripts `postinst`. Le reçu final lie le digest GitHub, le SHA du run, les empreintes des
22 paquets, le SHA de l'état `dpkg`, l'ID de l'image isolée et les empreintes du
Dockerfile et du vérificateur. Il établit uniquement que la fermeture de
dépendances est installable dans ce conteneur éphémère. Les scripts Debian des
paquets s'exécutent comme root dans ce conteneur sans réseau ; le noyau et le
daemon Docker du runner restent dans la frontière de confiance du laboratoire.
L'index APT signé est celui disponible au moment de ce test, non un snapshot
immuable. Les tests GCC, l'ABI, les consommateurs natifs, le scan de l'image
PamOlive et l'autorité de publication restent tous faux. Le résultat ne permet
pas à lui seul de résoudre le blocage de la PR #104.

`package_build_completed=true` signifie seulement que les 22 paquets ont passé
les contrôles de structure et d'empreinte du laboratoire. Le workflow peut être
vert dans cet état, mais `binary_build_candidate` reste toujours faux. Les champs
`authority`, `abi_qualified`,
`consumers_qualified` et `image_scan_passed` restent toujours faux. Aucune
installation dans l'image PamOlive, aucune modification de politique de scan,
aucune fusion et aucun déploiement ne sont effectués par ce workflow.

La suite exigerait : installation cohérente des paquets, comparaison ABI,
reconstruction de tous les consommateurs de l'en-tête, tests fonctionnels et
de sécurité, inventaire ELF/SBOM, preuve de l'archive exacte et scan complet
des deux contextes PR/branche. Le seul constat GCC reste bloquant jusque-là.

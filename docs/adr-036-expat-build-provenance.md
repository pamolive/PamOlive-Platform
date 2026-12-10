# ADR-036 — Provenance vérifiable de la reconstruction Expat

Statut : proposé pour revue AppSec ; aucune admission de CVE, d'image ou de
publication. La numérotation 036 évite les collisions existantes :
`adr-032-authenticated-ci-browser-bootstrap.md` est intitulé « Navigateur
authentifié dans le laboratoire CI » ; `adr-035-expat-two-advisory-local-backports.md`
est intitulé « Two local Expat 2.10.0 security backports » et
`adr-035-secure-ci-browser-prefix.md` « Préfixe isolé pour le navigateur du
laboratoire CI ».

## Incrément candidat du 10 décembre 2026 — corrélation sur la même branche

La [PR #157](https://github.com/pamolive/PamOlive-Platform/pull/157) a passé son
témoin Docker Engine sur le SHA `d8ef701` dans les runs push et PR ; les deux
scans exacts ont encore 30 bloqueurs. Les six objets Expat ciblés ont des
empreintes identiques entre ces runs, mais les archives et IDs d'image diffèrent.
Il faut donc exécuter la double reconstruction sur le **SHA exact de la
prochaine image candidate**, puis joindre ses artefacts au run produit de ce
même SHA, sans transférer de conclusion d'un ancien run de `main`.

Le candidat ouvre uniquement les trois jobs de reconstruction et de comparaison
au `workflow_dispatch` de `agent/expat-causal-proof-20261209`. Les triggers
`push` historiques restent inchangés ; le job d'attestation avec droits OIDC
reste limité à `main`. Le corrélateur exige explicitement cette branche ou
`main`, le même SHA, les bons événements et workflows, les tentatives et les
digests ZIP GitHub. Son nouveau reçu `/2` nomme la branche et garde
`oci_archive_reverified=false`, `source_to_binary_proved=false`,
`product_qualified=false` et `publication_authorized=false`. Une égalité des
`.deb` donnera une corroboration supplémentaire, sans admission VEX ni levée du
gate image : la chaîne d'outils est partagée et la causalité complète reste à
examiner indépendamment.

La revue contradictoire a aussi vérifié l'allowlist interne du comparateur :
le candidat accepte exclusivement le dispatch manuel de cette branche et
refuse son push. Les deux fichiers du comparateur ont été repinnés dans le
manifeste de 62 entrées, puis le SHA du manifeste dans les quatre jobs. Les
tests négatifs du comparateur et du corrélateur passent localement ; seul un
run Linux du SHA final peut vérifier toute la chaîne de bout en bout.

## Incrément local du 9 décembre 2026, 23:30 UTC

Le candidat `deploy/expat_engine_snapshot.py` ajoute, après les deux lectures
de l'archive OCI, une comparaison des deux `.deb` et quatre ELF copiés depuis
un conteneur Docker **créé mais jamais démarré** à partir de l'image chargée
exacte. Le hachage est réalisé sur l'hôte ; le conteneur est identifié par un
label propre au run et retiré par identifiant vérifié. L'ID immuable transmis à
`docker create` est celui de la même inspection que le vérificateur de l'archive
a liée au digest de configuration ou au descripteur OCI ; le label doit être
absent avant création et le nettoyage refuse un autre identifiant. Les copies
sont effacées après le contrôle. Ce chemin utilise le Docker Engine, distinct du lecteur TAR
des deux passages OCI, mais reste sur le même runner et dépend du même daemon.
Le reçu déclare donc `independent_oci_parser=false` et
`source_to_binary_proved=false`. Il n'apporte aucune admission VEX ni autorité
de publication. Les tests locaux synthétiques vérifient les substitutions de
paquet/ELF, mélanges de reçus, faux drapeaux d'autorité et fermeture des chemins.
L'exécution réelle du nouveau step CI et l'audit source-vers-build restent à
faire avant toute promotion de preuve.

## État de mise en œuvre au 9 décembre 2026

Après l'intégration de la PR #138, `main` est à `04503ed77ea155569f3346fcc8e49bed97603f63`.
Le [run Expat manuel exact #48236729833](https://github.com/pamolive/PamOlive-Platform/actions/runs/48236729833)
a réussi ses quatre jobs : premier build, build indépendant, comparaison et
attestation. Le ZIP du rapport de comparaison (artefact `16253715054`) a le
SHA-256 `6290d9ee969fe6e7609159b0f597cfaf904c2424acf05b5c1255d4e258ddbada`.
Son contenu a été obtenu par identifiant d'artefact puis vérifié contre le
digest retourné par GitHub. `gh attestation verify` a ensuite validé une
attestation, en exigeant le dépôt, le workflow signataire, le ref `main`, le
commit source exact et un runner non auto-hébergé. L'identité OIDC et le droit
d'écrire des attestations sont limités au job de signature, exécuté seulement
sur `workflow_dispatch` de `main`.

Cette preuve porte sur le ZIP et l'identité du workflow : elle n'atteste pas
la causalité source vers binaire ni les octets de l'archive OCI produit.
Les champs d'admission CVE, de qualification produit et de publication restent
à `false`.

La [CI produit du même commit #48236718286](https://github.com/pamolive/PamOlive-Platform/actions/runs/48236718286)
confirme le même résultat : le scan de l'image exacte garde 29 groupes High
bloquants, dont sept Expat. Le reçu produit Expat conserve
`authorizes_exception=false` ; l'image n'a pas été publiée.

Le candidat intégré sur `main` est désormais `2.10.0-1+pamolive4` avec six
backports locaux épinglés. Le
[run indépendant du main exact](https://github.com/pamolive/PamOlive-Platform/actions/runs/48214262539)
et le [run produit du même commit](https://github.com/pamolive/PamOlive-Platform/actions/runs/48214248067)
ont des tailles et empreintes identiques pour les deux `.deb` embarqués.
Le scan produit refuse toujours 29 groupes High. Ces reçus restent
diagnostiques : ils ne démontrent pas à eux seuls la causalité source vers
binaire, n'admettent aucun CVE et n'autorisent aucune publication.

Les sections suivantes conservent le contexte de la PR #111 et la décision
d'architecture initiale. Les mentions de cinq patchs, de `pamolive3` et des
travaux « ultérieurs » sont historiques ; elles ne décrivent pas l'état du
candidat `pamolive4`.

## Contexte historique et frontière de preuve

Le candidat PR #111 reconstruit Expat `2.10.0-1+pamolive3`. Le script
`build_debian.py` authentifie les matériaux, applique cinq patchs locaux épinglés,
construit `libexpat1` et `libexpat1-dev`, puis inscrit leurs SHA-256 dans
`SOURCE-REBUILD/3`. Ce reçu est produit par le constructeur lui-même ; son champ
`local_build_attestation=false` est exact. `expat_image.py` vérifie les reçus
embarqués et les quatre ELF actifs, mais ne prouve pas que les sources déclarées
ont produit les paquets. L'archive de preuves actuelle exclut précisément les
deux répertoires contenant les `.deb`.

Les sources Debian 2.10.0-1 et la release upstream 2.10.0 sont authentifiées
suivant les autorités et les empreintes déjà approuvées. Les **cinq patchs
locaux** sont vérifiés par empreintes et préimages/postimages exactes ; ils ne
sont couverts ni par la signature Debian ni par la signature upstream. Le
reçu `SOURCE-REBUILD/3` et les preuves antérieures restent historiques et
lisibles, sans promotion automatique vers la nouvelle preuve.

## Décision proposée

Exiger deux constructions **indépendantes**, séquentielles, dans des conteneurs
jetables séparés, à partir des mêmes matériaux authentifiés et du même contexte
immuable. Le premier est le build candidat de l'image. Le second reconstitue
les sources et les cinq patchs depuis les entrées épinglées ; il ne lit ni les
sorties ni le répertoire de travail du premier. Chaque build produit les deux
`.deb` et un journal borné de ses étapes. Un vérificateur indépendant de
`build_debian.py` compare les octets complets des deux `libexpat1` et des deux
`libexpat1-dev`, pas seulement leur version ou leur contrôle dpkg. Toute
non-reproductibilité est `HOLD` : aucune normalisation a posteriori des paquets,
tolérance de différence, sélection d'un build favorable ou réduction de gate.
L'indépendance concerne les exécutions, espaces de travail et sorties ; elle
ne constitue pas une diversité d'implémentation. L'égalité démontre une
reproductibilité sous le TCB retenu, pas une preuve causale autonome.

Le reçu de comparaison est généré **hors des deux constructeurs** après lecture
des paquets et des preuves par des descripteurs réguliers stables. Il lie au
minimum : identifiants du run et de ses deux jobs, SHA du commit et du contexte
scellé, digest des deux recettes et des images de base, digests des matériaux
et des cinq patchs, empreintes des arbres avant/après application, version et
architecture Debian, identité et résultat des deux commandes de build, SHA-256
et tailles des quatre `.deb` (deux noms, deux builds), et résultat de la
comparaison. Un identifiant de run ne remplace jamais les empreintes d'octets.
Le vérificateur refuse champs supplémentaires, doublons, schéma ancien utilisé
comme autorité, preuve incomplète et mélange de sorties de deux runs.
Les identités attendues — dépôt, commit, workflow, run/tentative, jobs,
recettes, bases et contexte — proviennent du contrôleur CI et des pins revus.
L'identité et le digest de transport sont reçus hors artefact. Aucun reçu
constructeur ne peut définir sa propre autorité.

Exporter les `.deb` candidats exacts dans un artefact DATA borné issu du même
stage BuildKit que le paquet installé, avec manifeste canonique et empreintes.
La CI compare ces octets aux paquets reconstruits indépendamment, puis aux
empreintes des paquets consignées dans le reçu produit par le build candidat.
Le transport doit inclure le digest de l'artefact, du contexte et de l'image
cible ; une copie ayant un nom identique mais des octets différents est refusée.
Les entrées authentifiées ne deviennent pas secrètes et les clés privées ne
doivent jamais entrer dans l'artefact. Les preuves historiques restent séparées.

Sur l'**archive produit exacte**, comparer le paquet `libexpat1` exporté au
paquet réellement installé : identité dpkg, contenu du `.deb` extrait et
octets de `libexpat.so.1` et `libexpatw.so.1` actifs. Vérifier leurs alias,
dépendances et l'absence des anciens fournisseurs dans toutes les couches,
comme le fait déjà `expat_image.py`. Les deux autres ELF actifs, `pyexpat` et
`_elementtree`, sont construits en aval avec le SDK local : les lier au SDK
exporté et à leur propre reçu de compilation, à leurs entrées Python épinglées
et aux empreintes finales de l'archive. Leur égalité avec un contenu du `.deb`
serait une fausse preuve. Le vérificateur doit refuser toute substitution d'un
des quatre ELF, même si les reçus JSON restent inchangés.

La comparaison de deux builds n'est pas une garantie contre une compromission
commune du toolchain, de l'image de base, du code de vérification ou de l'hôte.
Les recettes et scripts partagés font également partie de ce TCB commun.
Les digests, l'isolation, la revue du vérificateur et les tests adverses bornent
ce risque sans prétendre fournir une signature fournisseur des patchs locaux.

## Bornes et échecs fermés

- Construire sans réseau après acquisition authentifiée ; images de base,
  toolchain, contexte et matériaux épinglés. Désactiver les caches partagés entre
  les deux builds et donner à chacun un répertoire privé neuf.
- Conserver les limites actuelles des commandes (`dpkg-buildpackage` 900 s,
  sorties stdout/stderr 8 Mio chacune, lecture d'un paquet au plus 32 Mio).
  Ajouter avant exécution un plafond CI explicite pour CPU, RAM, PIDs, stockage,
  taille de l'artefact et durée globale ; un dépassement ou un résultat inconnu
  donne `HOLD`, jamais une preuve partielle. Ne pas lancer deux builds simultanés
  sur le runner courant sans mesure de ressources.
- Borner nombre, chemins, modes et tailles des membres de l'archive DATA
  extérieure ; y refuser liens, extensions TAR, padding non canonique, contenu
  supplémentaire, changements entre lectures et journaux tronqués qui
  masqueraient le résultat. Vérifier séparément les alias internes légitimes
  des `.deb` après extraction sûre.
- Conserver le reçu V3 pour lecture historique ; exiger le nouveau schéma et
  les deux paquets présents pour toute prétention de provenance. Aucune valeur
  `fixed4_admitted`, `product_qualified` ou VEX ne change à cette étape.

## Intégration et validation attendues

| Emplacement | Travail ultérieur, sous revue séparée |
| --- | --- |
| `deploy/expat-remediation/build_debian.py`, `source_audit.py`, `new_advisory_candidate.py` | Capturer les identités d'entrée et de sortie sans transformer le reçu V3 en attestation. Garder les cinq patchs et préimages/postimages fermés. |
| `deploy/expat-remediation/Dockerfile.lab`, `Dockerfile.candidate`, Dockerfile produit | Exporter les `.deb` du stage candidat, créer un stage de reconstruction indépendant sans partage de sorties, préserver les contrôles historiques. |
| Nouveau vérificateur hors build et ses tests purs | Valider schémas, hashes, fermeture des membres, comparaison des paquets et refus des mélanges, des anciennes preuves et des mutations. Ne jamais exécuter un outil fourni par l'artefact. |
| `deploy/expat_image.py`, tests produit | Relier la preuve des paquets à l'archive OCI/config exacts, aux deux bibliothèques et aux deux extensions CPython ; garder les quatre empreintes ELF et les gardes ABI. |
| `.github/workflows/ci.yml`, manifests de pins et documentation | Exécuter les deux builds isolés, exporter les paquets DATA bornés et leurs reçus publics, vérifier l'artefact avant le scan exact. Soumettre toute modification de pin à revue. |

Tests négatifs obligatoires : matériau ou signature modifiés ; patch remplacé,
réordonné ou appliqué sur une autre préimage ; recette ou base divergente ;
version/architecture différentes ; paquet supprimé ou substitué ; paquet de
runtime d'un run et SDK d'un autre ; ancien reçu V3 présenté comme preuve ;
reçu falsifié ; archive malformée ou trop grande ; égalité de noms avec octets
différents ; `.deb` valide mais ELF installé divergent ; l'un des deux modules
Python remplacé ; résultat de build interrompu ou non reproductible. Les tests
positifs portent sur deux builds réels et une seule archive image exacte. Refaire
le scan Grype de cette image et conserver tous les groupes High non résolus.

Le coût minimal est un second build Debian complet, plus l'export et la lecture
des deux paquets, la vérification des quatre ELF et l'espace temporaire associé.
Le temps CI et les besoins en disque/mémoire doivent être mesurés sur le runner
Linux isolé avant fixation des budgets ; si ce runner ne tient pas les bornes,
la qualification reste `HOLD`. Aucune admission VEX des sept CVE Expat ni
fusion de PR ne découle de cet ADR ou d'une comparaison réussie seule : chaque
avis exige encore sa preuve de correction ou de non-applicabilité et le scan
de l'image exacte.

## Incrément de comparaison proposé pour la CI

Le workflow `expat4-linux-qualification.yml` prépare un second build dans un
**nouveau job et une nouvelle VM**, après le premier. Ce job ne lit aucun
artefact du premier : il extrait le même commit dans un contexte neuf, vérifie
le manifeste de source, reconstruit l'image préparée sans cache partagé, puis
réexécute l'authentification et `build_debian.py` hors réseau. Le chemin de
travail `/expat-packages` reste identique ; le second build n'accepte un
répertoire préexistant que sous l'option explicite de tmpfs privé, vide,
appartenant au principal non privilégié et monté `exec,nosuid,nodev`.

Le premier job garde `AUTH_WORK` sur un tmpfs hôte privé de 64 Mio, monté
`noexec,nosuid,nodev` et contrôlé en taille, source, propriétaire et mode.
Il contient les copies des matériaux publics et les journaux GPG ; il n'est
jamais le répertoire des reçus du contrôleur CI. Après retrait du seul CID
étiqueté, les trois inventaires et les journaux publics (`pure.json`,
`python-config.json`, le manifeste Debian et les journaux GPG attendus) sont
lus avec refus des liens, bornes et vérification de stabilité, puis figés dans
les fichiers publiés. Le TAR des journaux est construit depuis une allowlist
fermée et contrôlé indépendamment. Le tmpfs est démonté après l'upload.

Le conteneur secondaire est limité à deux CPU, 6 Gio de RAM sans swap, 128 PID,
2 Gio de tmpfs de travail et 64 Mio pour `/tmp`. Seul son scratch de sortie,
tmpfs hôte privé de 4 Mio, est monté en écriture dans le conteneur. Les reçus,
le CID et le journal borné restent dans un autre tmpfs hôte de 32 Mio, jamais
monté dans le conteneur. Après constat du code de sortie et retrait du CID
étiqueté, les sorties régulières sont vérifiées par lecture sans suivi de lien,
figées sous des noms exclusifs et liées à un reçu de snapshot. Toute anomalie
de statut, d'identité ou de quota signifie `HOLD` ; seuls les snapshots
contrôlés et les diagnostics du contrôleur peuvent être publiés. Le job vérifie
les montages et refuse le build si les modes, l'identité ou les plafonds ne sont
pas effectifs. La préparation BuildKit conserve une limite de temps et un contrôle
préalable d'espace libre sur la VM éphémère, mais **n'a pas encore de quota
Docker de stockage propre** ; un dépassement ou un échec signifie `HOLD`.

Le test `wide-helper-run` de `build_debian.py` exécute un binaire synthétique
compilé dans son output privé sous l'UID non privilégié du job. L'opt-in de
`common.command` est limité à ce chemin attendu, sous une racine possédée par
cet UID en mode `0700`. Le fichier doit être régulier, exécutable par son
propriétaire, sans lien ni bit de privilège ; son inode et ses octets sont
contrôlés avant et après l'exécution, avec lecture `O_NOFOLLOW`. Les outils
système gardent l'exigence UID 0. Cette borne suppose qu'aucun autre processus
du même UID n'écrit dans l'output pendant l'intervalle de lancement ; les
contrôles avant/après ne constituent pas une défense contre un échange puis
une restauration du chemin pendant cet intervalle. Les autres exécutables
compilés dans `qualify_linux.py` et `check_sanitizer.py` restent hors de cet
opt-in et nécessitent une revue séparée si leurs étapes les atteignent.

Un troisième job lit les identifiants d'artefacts, empreintes ZIP, commit,
run/tentative et jobs depuis les sorties CI, hors des artefacts. Il télécharge
les ZIP par ID exact, compare leur SHA-256 aux sorties CI et métadonnées GitHub
avant de les ouvrir, puis refuse les membres supplémentaires, liens, tailles
excessives et mélanges de tentatives. Il lie le Dockerfile, son digest de base,
`materials.json`, le contexte du commit, le manifeste de source, les versions
et empreintes des outils critiques ainsi que l'inventaire complet des paquets.
Il compare les octets complets des deux `.deb`. Le reçu reste exclusivement
diagnostique : `source_to_binary_proved=false`,
`reproducible_under_recorded_tcb=false`, `product_qualified=false`, aucune
admission VEX ni autorisation de publication. Les premiers tests Linux du
second job, l'identité des ELF dans l'image OCI exacte et la revue indépendante
restent nécessaires avant toute promotion de cette preuve.

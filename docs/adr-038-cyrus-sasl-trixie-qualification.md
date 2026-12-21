# ADR-038 — Qualification de Cyrus SASL sur Trixie

Sur le candidat Debian `6b06ef2`, Grype relève un groupe High Cyrus SASL pour
CVE-2026-107161 et les paquets `2.1.28+dfsg1-9`. Debian annonce une
correction dans une mise à jour de Trixie et marque Forky corrigée à
`2.1.28+dfsg1-12`. Le défaut se situe dans le plugin DIGEST-MD5.
[Scan du candidat](https://github.com/pamolive/PamOlive-Platform/actions/runs/45112004806) ·
[Suivi Debian](https://security-tracker.debian.org/tracker/CVE-2026-107161)

L'image produit installe le cœur SASL et la base de modules par les dépendances
de libldap et libpq. Le client LDAP embarqué utilise un simple bind après
StartTLS et contrôle du certificat. Le greffon DIGEST-MD5 appartient au paquet
recommandé `libsasl2-modules`. Le laboratoire vérifie son absence dans les
deux variantes et conserve le module de base `libsasldb` requis.

La mise à jour officielle de Trixie est privilégiée dès sa disponibilité.
D'ici là, le laboratoire reconstruit la source Debian corrigée sur Trixie
amd64. Le téléchargement APT utilise un index source Forky authentifié et
contrôle les trois SHA-256. La compilation conserve les modifications
Debian, vérifie l'application du patch du CVE et ajoute uniquement
une entrée de changelog. Elle s'exécute hors réseau sous UID non privilégié.
Les programmes du SDK et les modules facultatifs restent dans le builder.
[Correction Debian](https://bugs.debian.org/1150516)

Le témoin et le candidat vérifient l'identité dpkg du couple, les SONAME,
les exports dynamiques des deux ELF et la chaîne libpq, libldap, libsasl2.
La comparaison conserve le type et la version des fonctions exportées
ainsi que la taille des symboles de données.
Les trois bibliothèques clientes sont initialisées sur des valeurs synthétiques
hors réseau.
Le laboratoire conserve les deux paquets, le buildinfo et les empreintes
des bibliothèques. Une qualification produit devra ensuite vérifier la
liaison depuis `_ldap` et Psycopg, des connexions LDAP StartTLS et PostgreSQL
TLS/SCRAM synthétiques, ainsi que le scan strict de l'image exacte.

Le candidat produit partage la recette de reconstruction avec le laboratoire.
Il contrôle les empreintes des trois paquets issues du buildinfo qualifié.
Il installe le SDK reconstruit dans le builder des wheels et les deux paquets
d'exécution après le dernier APT de l'image. Chaque installation s'effectue
hors réseau avec un montage des paquets en lecture seule. L'image finale
conserve le cœur SASL et `libsasldb`.

La CI prend l'identifiant Docker Engine après vérification de l'archive.
Elle vérifie les paquets et les bibliothèques chargées par `_ldap` et Psycopg C.
Un annuaire loopback éphémère et un PostgreSQL dédié en réseau interne servent
à valider les connexions LDAP StartTLS et PostgreSQL TLS avec SCRAM et liaison
de canal. Les rapports séparent le chargement des bibliothèques et les essais
de connexion. La décision de publication reste attachée au scan complet de
cette image.
[Qualification des paquets](https://github.com/pamolive/PamOlive-Platform/actions/runs/45119726353)

## Réintégration sur le candidat courant

La branche de laboratoire `agent/sasl-trixie-current-20261220` repart du
candidat Cairo `9ed8509`, dont le scan exact laisse 37 blocages, dont
`CVE-2026-107161`. La recette SASL historique est reprise sans élargir les
paquets installés : le builder Python reçoit le SDK reconstruit avant la
compilation de `_ldap`, et le runtime reçoit uniquement `libsasl2-2` et
`libsasl2-modules-db` après les installations APT. Les trois paquets sont
vérifiés par SHA-256 avant installation ; le module DIGEST-MD5 reste absent.

Le miroir Forky courant du 20 décembre 2026 contient `-13`, pas la source
épinglée `-12`. L'acquisition du port utilise donc l'instantané Debian du
23 novembre 2026, où l'index source signé répertorie `-12`. APT vérifie la
signature et les hash de l'index, puis la recette vérifie séparément les
SHA-256 des trois fichiers source. `Check-Valid-Until` est désactivé pour ce
seul index archivé ; ce choix ne prétend pas établir sa fraîcheur actuelle.
L'index `Sources.xz` archivé (11 493 012 octets) correspond à l'entrée
SHA-256 `efff50a3d51dd34ac4a30a33d6c11a40ca941a2f051176ce89e40b06c4069185`
du `InRelease` daté du 22 novembre 2026 ; APT doit encore vérifier sa
signature Debian dans la construction isolée.
Le scan et les avis courants restent évalués sur l'image finale.

La CI doit reprendre, sur la nouvelle archive exacte, l'inventaire des deux
ELF et de leurs propriétaires, la liaison `_ldap`/Psycopg C, un simple bind
LDAP avec StartTLS et un échange PostgreSQL TLS/SCRAM sur pairs synthétiques.
Le scan complet demeure inchangé. Les essais et la revue ancienne ne qualifient
pas automatiquement cette image ; aucune promotion n'est autorisée par cet ADR.

## Résultat de la réintégration

La [CI 50696037150](https://github.com/pamolive/PamOlive-Platform/actions/runs/50696037150)
au commit `3550f28` a passé 2 056 tests PostgreSQL (42 ignorés), 145 tests
d'annuaire, le build et les contrôles de paquets, d'ELF chargés, LDAP StartTLS
et PostgreSQL TLS/SCRAM sur l'image exacte. Son
[artefact de scan](https://github.com/pamolive/PamOlive-Platform/actions/runs/50696037150/artifacts/17395157760)
relie l'archive `sha256:00f77315f29d9537102269f5eee7459a88b5f368055536dbcdb06ef829a1bd3d`
à la configuration `sha256:59b4947132981071b6658331372b01239a36df9d3f4844ef903bedf90739f550`
(`linux/amd64`). Le runtime contient les deux paquets reconstruits
`2.1.28+dfsg1-12~pamolive13u1`, dont les octets ELF attendus, et aucun paquet
général `libsasl2-modules` ni fichier `libdigestmd5*` dans les répertoires
contrôlés.

Le contrôle runtime suivant appelle aussi l'API cliente de la bibliothèque
chargée avec la liste de mécanismes `DIGEST-MD5` et exige `SASL_NOMECH`. Il
détecte ainsi un mécanisme disponible même si son fichier a été renommé dans
les deux répertoires modules contrôlés. Cette observation isolée ne couvre pas
une injection de modules par montage ou par changement du profil de lancement.

La politique refuse toujours 37 entrées, dont `CVE-2026-107161`. Le groupe
SASL a changé d'empreinte avec la version ; les 36 autres identités sont
inchangées. Debian classe encore Trixie comme vulnérable, alors que le
correctif source `-12` est reconnu pour Forky/Sid. Le suffixe `~pamolive13u1`
est antérieur à `-12` dans l'ordre des versions Debian ; le remplacer pour
modifier uniquement l'attribution du scanner ne prouverait aucune correction.
Le patch source cible `plugins/digestmd5.c` et son test adversarial Debian
nécessite `libsasl2-modules`, absent de l'image produit. La présence du patch,
l'absence du module et les échanges LDAP/PostgreSQL sont trois preuves
distinctes. Une décision de portée exige encore une revue indépendante et une
règle d'admission liée à l'archive et au profil de montage. Le chemin actuel
`fixed_by_backport` est réservé à un ancien cas Kerberos et l'autorité de
construction de la recette ADR-021 reste refusée par
`recipe_build_authority_unavailable` ; cette qualification SASL ne peut pas
être convertie en exception par simple ajout de JSON ou de noms de relecteurs.
Le gate reste fermé.

Un second [run du même commit](https://github.com/pamolive/PamOlive-Platform/actions/runs/50695999507)
a refait le build et le scan. L'archive TAR et la configuration Docker ont des
empreintes différentes : la reproductibilité octet par octet de l'image
complète n'est pas établie. Les deux ELF SASL contrôlés ont toutefois les
mêmes SHA-256, les essais LDAP/PostgreSQL ont réussi deux fois et les 35
empreintes High ainsi que les deux identifiants Critical restent identiques.
Cette répétition limite l'incertitude sur les bibliothèques SASL sans fournir
l'attestation de provenance manquante pour l'ensemble du build.

## Port sur la PR 157

Le port repart du commit `3ec568f` et conserve les remédiations Expat, Cairo,
ncurses et Perl déjà présentes. Il reprend uniquement la recette SASL, le
contrôle des bibliothèques chargées et les pairs synthétiques LDAP/PostgreSQL.
Le suffixe local est désormais `+pamolive13u1`, ordonné après la source Debian
`-12` et avant `-13`. Le [probe source
50717101544](https://github.com/pamolive/PamOlive-Platform/actions/runs/50717101544)
a produit les trois paquets avec les SHA-256 épinglés dans `package.sha256` ;
les deux bibliothèques contrôlées correspondent aux SHA-256 du vérificateur.
Ce résultat qualifie ces entrées du port, pas l'image produit de la PR 157.
La compilation, les connexions synthétiques et le scan strict doivent encore
passer sur le commit exact qui contiendra ce port. L'absence du module
DIGEST-MD5 dans l'image ne prouve pas l'absence de montage externe au runtime.

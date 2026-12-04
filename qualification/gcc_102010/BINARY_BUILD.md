# Construction binaire isolée du backport GCC 14

Cette procédure ne s'exécute que sur une VM Linux amd64 éphémère, dédiée au
laboratoire. Elle ne s'applique ni au NAS, ni à une installation PamOlive
existante. Aucun paquet obtenu n'est accepté dans l'image produit avant les
qualifications indiquées ci-dessous.

## Entrées exactes

- Branche de laboratoire : `agent/gcc14-102010-repro`, révision
  `a29ac94d410192e22df6f1bd87cf7976b1d3223d`.
- Workflow : `GCC 14 CVE-2026-102010 Debian source backport` ; artefact de
  [l'exécution 47286853829](https://github.com/pamolive/PamOlive-Platform/actions/runs/47286853829)
  nommé `gcc14-102010-source-47286853829-1`, identifiant `15816649576`.
- `gcc-14_14.2.0-19+pamolive1.dsc` : SHA-256
  `caef4e6b6db89cfe1cb45b037f0d9846440523a71845439a724a37e8998ce98c`.
- `gcc-14_14.2.0-19+pamolive1.debian.tar.xz` : SHA-256
  `5d2c1368d2c232279e68d4264b13606eb1eb60d7be2d3d2acb46bd2e0f3e438d`.
- Tar original `gcc-14_14.2.0.orig.tar.gz`, acquis depuis l'index APT Debian
  signé de Trixie : SHA-256
  `e162a5ef3f0077ecae598c6556908d2ab80841532df3398072a96a6df6e6aa29`.

Le `.dsc` local n'est **pas signé**. Les trois SHA-256, l'identité du workflow
et le reçu de CI doivent être vérifiés avant le build. Le workflow a ré-extrait
ce `.dsc`, contrôlé le changelog, `debian/rules.patch` et le patch, puis appliqué
la série Debian. L'en-tête et le test obtenus ont les SHA attendus. Le reçu ne
prouve aucun paquet binaire ni la sûreté de l'image PamOlive.

L'artefact actuel expire le 11 décembre 2026 à 07:09:48 UTC. Avant son usage,
contrôler l'identifiant, la révision Git, le succès du run, sa non-expiration
et les empreintes des fichiers. S'il a expiré, relancer le workflow depuis la
même révision et vérifier les empreintes ; ne pas substituer des fichiers
récupérés ailleurs sous le même nom.

## Préparation de la VM

Enveloppe initiale à confirmer : 16 vCPU, 64 Go de RAM, 200 Go de SSD libres.
Créer une VM neuve avec Debian Trixie amd64, réseau limité aux miroirs Debian
et à la récupération de l'artefact GitHub ; ne monter aucun volume du NAS.
Installer `sbuild`, `mmdebstrap`, `debian-archive-keyring`, `dpkg-dev` et les
outils de vérification sur cette VM seulement. Créer un chroot Trixie propre
en mode `unshare` avec le keyring Debian officiel. Vérifier la disponibilité
des namespaces utilisateur et créer le tarball du chroot avec
`sbuild-createchroot --chroot-mode=unshare --make-sbuild-tarball`. Conserver les
journaux de création du chroot et les versions installées des outils. Les
capacités indiquées sont une enveloppe de départ à mesurer, pas une garantie
de durée ou d'espace suffisant.

Le script `build-binary.sh` est une commande candidate **non exécutée**. Il
attend trois chemins : le répertoire des trois archives source, le tarball du
chroot `unshare` neuf et un nouveau répertoire de résultats. Placer ces chemins,
`$HOME` et `TMPDIR` sur le même volume dédié ; définir `TMPDIR` explicitement.
Le script exige des ressources libres, utilise huit jobs par défaut, rejette
les variables de build héritées et `SBUILD_CONFIG`, puis fixe un profil vide.
Il refuse les chemins temporaires sans accès approprié au compte `unshare`,
désactive l'auto-création du chroot dans une configuration sbuild isolée et
demande l'absence de réseau durant la compilation. Vérifier la configuration
sbuild effective sur la VM avant l'exécution ; le script ne remplace pas cette
revue.

Le répertoire d'entrée doit contenir exactement les deux fichiers de
l'artefact et le tar original réacquis depuis l'index APT signé. Refaire le
contrôle `sha256sum --check` sur les trois valeurs ci-dessus. Refuser toute
entrée divergente, tout manque de disque ou de mémoire, ainsi qu'un chroot
partagé avec des services existants.

## Construction et preuves requises

Exécuter `sbuild` sur le `.dsc` local, avec distribution et architecture
`trixie/amd64`, chroot `unshare`, répertoire de résultats dédié et compilation
avec tests Debian activés. Ne pas définir `DEB_BUILD_OPTIONS=nocheck`, ne pas
désactiver les tests et ne pas modifier la série de patchs. La commande, la
configuration et la liste/version des dépendances du chroot doivent être
consignées avec le journal complet, les `.buildinfo` et les `.changes`.

Avant toute installation dans une image de test :

1. Vérifier les paquets produits, leur `Source`, leur version
   `14.2.0-19+pamolive1`, leurs dépendances et leurs SHA-256. La famille
   `gcc-14-base`, `libgcc-s1`, `libatomic1`, `libstdc++6`,
   `libgcc-14-dev` et `libstdc++-14-dev` doit rester cohérente. Tester leur
   installation ensemble dans un chroot vierge.
2. Exécuter le test PBDS ancien/corrigé sous ASan avec l'en-tête du
   `libstdc++-14-dev` **effectivement bâti**, les tests DejaGNU pertinents,
   puis comparer SONAME, symboles exportés et dépendances ABI à Trixie.
3. Reconstruire tous les consommateurs nécessaires avec l'en-tête corrigé et
   produire leurs reçus de source, de build et d'installation.
4. Construire une fermeture runtime sans consommateur C++ précompilé non
   qualifié. Conserver SBOM et identité de chaque paquet ; ne pas changer les
   métadonnées de version pour masquer le constat du scanner.
5. Refaire tests applicatifs, PostgreSQL, P0, migrations, tests natifs et scan
   complet de l'image exacte. Seule une image sans blocage permet d'envisager
   la fusion de la PR #104.

La construction source vérifiée n'autorise ni fusion, ni déploiement. La
référence de la [commande `sbuild`](https://manpages.debian.org/trixie/sbuild/sbuild.1.en.html)
décrit le chroot propre et la construction directe d'un `.dsc` local.

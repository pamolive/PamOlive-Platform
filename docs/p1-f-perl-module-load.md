# Module::Load 0.40 dans l'image candidate

Les constats `CVE-2026-151128` et `CVE-2026-151129` portent sur
`Module::Load` antérieur à 0.40. Le suivi Debian classe encore le paquet
Trixie comme vulnérable au moment de ce changement. Une montée APT ordinaire
ne fournit donc pas de correction démontrée pour l'image candidate.

La construction acquiert l'archive CPAN `Module-Load-0.40.tar.gz` dans une
étape distincte. L'archive (SHA-256
`07aa8d6b8ceeac098e82f6537646e2a39c4cfce051ae43b4c0e9ca5d598a2d45`)
et le module pur Perl extrait (SHA-256
`9e5fdc4a9afe31243056c69a9bd1e6b642181697c9ea54e4c2f04b4d6d5f35a8`)
sont épinglés. Le script contrôle aussi le nom, la version et la licence
`perl_5` de la distribution. Seul `Load.pm` est copié dans la zone locale
standard de Perl. L'archive n'est pas copiée dans l'image finale ; le script
de recette reste présent sous `/app/deploy`, avec les autres sources de
déploiement, sans être invoqué au lancement. Un reçu public dans
`/usr/share/pamolive/perl-module-load/receipt.json` conserve les empreintes.

La construction hors réseau vérifie le SHA-256 du fichier installé, sa version
0.40 et le chemin réellement résolu par `perl -MModule::Load` dans `@INC`.
Le témoin synthétique `deploy/check_perl_module_load.pl` vérifie le refus de
noms de package injectés dans `load_remote` et `autoload_remote`, puis le refus
d'un module situé hors `@INC` malgré des séparateurs répétés. Le garde-fou de
lancement refuse les variables `PERL*`, et le profil de montage contrôle les
chemins de l'interpréteur avant de lancer les services.

Cette intégration ne modifie pas les métadonnées du paquet Perl Debian. Un
scanner fondé sur la version du paquet peut donc continuer à signaler les deux
CVE. Le scan de l'image candidate mesure maintenant séparément les octets du
`Load.pm` final et le reçu de provenance, en refusant un remplacement, un lien
ou une disparition dans les couches OCI. Son constat reste diagnostique : il
ne prouve pas à lui seul la résolution par `@INC` au lancement et n'autorise
aucune exception. Une sonde isolée, sans réseau ni montage du projet, mesure
ensuite les racines `@INC`, le chemin chargé, la version et le SHA-256 du module
dans l'image exacte. Le rapport de liaison refuse un écart entre cette mesure,
le diagnostic de l'archive et l'identité de l'image. Il n'évalue pas les
montages d'un déploiement réel et ne change aucun verdict du scan.
Une décision par
constat exige le reçu de build de l'image exacte, la vérification des octets
actifs, des oracles, de l'environnement et des montages effectifs, puis la
revue AppSec prévue par l'ADR-021. Un administrateur contrôlant l'hôte ou
remplaçant le code avant le lancement reste hors de la garantie du conteneur.

Références : [Debian 151128](https://security-tracker.debian.org/tracker/CVE-2026-151128),
[Debian 151129](https://security-tracker.debian.org/tracker/CVE-2026-151129),
[distribution amont](https://metacpan.org/dist/Module-Load).

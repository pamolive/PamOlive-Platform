# Triage du scan exact de la PR #111

Relevé du 6 décembre 2026. Cette matrice concerne exclusivement le [run 47657577335](https://github.com/pamolive/PamOlive-Platform/actions/runs/47657577335), sur le merge synthétique `f0f8440c24f1900fff7e2d48359f2e75534f1bdd` et la configuration d'image `sha256:a58f8446aceee926d2c46319d4f3b44743ae5edfb872f0d2ecb54e53aac1f0d5` (`linux/amd64`). Le [rapport brut](https://github.com/pamolive/PamOlive-Platform/actions/runs/47657577335/artifacts/15992745821) est l'autorité pour les identités exactes, versions, fingerprints et paquets binaires. Une autre image exige un nouveau scan.

Le gate retourne `passed=false` : 26 groupes High OS non triés, 73 correspondances High OS et zéro correspondance compiled. Le statut `wont-fix` ou `not-fixed` rapporté par le scanner n'est **pas** une preuve de non-applicabilité. Aucune disposition VEX n'est active ; la politique conserve 35 entrées `untriaged`, dont 26 correspondent à cette image. La CI fonctionnelle de la PR est verte, mais ne remplace pas ce gate.

| Source | CVE | État du correctif dans le scan |
| --- | --- | --- |
| acl | CVE-2026-54369 | wont-fix |
| acl | CVE-2026-54370 | wont-fix |
| cyrus-sasl2 | CVE-2026-107161 | wont-fix |
| expat | CVE-2026-113351 | wont-fix |
| expat | CVE-2026-115506 | wont-fix |
| expat | CVE-2026-117610 | not-fixed |
| expat | CVE-2026-118370 | not-fixed |
| expat | CVE-2026-137992 | not-fixed |
| expat | CVE-2026-141595 | not-fixed |
| expat | CVE-2026-141596 | not-fixed |
| gcc-14 | CVE-2026-102010 | wont-fix |
| gcc-14 | CVE-2026-95619 | wont-fix |
| glibc | CVE-2026-84243 | wont-fix |
| krb5 | CVE-2026-107778 | wont-fix |
| libx11 | CVE-2026-88806 | wont-fix |
| libxrender | CVE-2026-88807 | wont-fix |
| ncurses | CVE-2025-69720 | wont-fix |
| perl | CVE-2026-82560 | wont-fix |
| perl | CVE-2026-9538 | wont-fix |
| sqlite3 | CVE-2026-119373 | wont-fix |
| sqlite3 | CVE-2026-119374 | wont-fix |
| sqlite3 | CVE-2026-119379 | wont-fix |
| util-linux | CVE-2026-76642 | wont-fix |
| util-linux | CVE-2026-78408 | wont-fix |
| util-linux | CVE-2026-78409 | wont-fix |
| util-linux | CVE-2026-78410 | wont-fix |

## Travaux distincts et limites

- **Expat (7)** : le runtime contient déjà une reconstruction locale. Les trois résultats récents 137992, 141595 et 141596 demandent d'examiner les correctifs amont et de qualifier tout nouveau backport sur les octets source, les binaires, les consommateurs XML et l'image finale. Aucune montée APT générale n'est considérée comme preuve.
- **Perl (2)** : le reçu actuel constate l'absence de noms littéraux `Pod/Text.pm` et `Archive/Tar.pm` dans toutes les couches, avec `runtime_absence_proven=false` et `authorizes_exception=false`. Une revue indépendante a refusé la première version du diagnostic des nœuds finaux à cause d'une complexité quadratique et d'un faux `present` sur hardlinks invalides. Même corrigé, ce diagnostic devra être complété par la vérification des chemins `@INC`, de `PERL5LIB` et des volumes du runtime exact avant toute décision individuelle.
- **ncurses (1)** : la CVE vise `infocmp -i`. `ncurses-bin` est un paquet essentiel de trixie ; le purger pour effacer le résultat est exclu. Un correctif source ciblé, une reconstruction Debian vérifiée et un test adverse sous limites sont à étudier, puis à rattacher au binaire exact. Le scanner pourrait encore attribuer la CVE à la version source : toute disposition exige une preuve et une revue individuelles.
- **Autres groupes (16)** : les bibliothèques et outils présents ne sont pas déclarés sûrs par simple absence d'usage observé. Les analyses de `docs/p1-f-os-high-triage.md` concernent une archive antérieure et ne doivent pas être recopiées comme décisions sur cette image. Chaque correctif ou restriction doit être éprouvé sur le digest final et son profil de déploiement.

La fusion dans `main` et la publication d'image restent bloquées. Aucun seuil, filtre, règle d'ignorance ou contrôle de secrets n'a été changé par ce triage.

## Nouveau scan exact — 6 décembre 2026

La [CI de la PR #111 au SHA `34fa3be`](https://github.com/pamolive/PamOlive-Platform/actions/runs/47663978756) a terminé. Son [artefact image](https://github.com/pamolive/PamOlive-Platform/actions/runs/47663978756/artifacts/15995277746) concerne l'image `sha256:8afd0ec6b69c8d176b87fb6f234af4dde0d910499732fb419da3305d40c2414a` (`linux/amd64`). La porte reste `passed=false` avec **26 groupes High OS**, **73 correspondances High OS**, **zéro High compilé** et 26 bloqueurs `untriaged_high`. La répartition par paquet source est inchangée : acl 2, cyrus-sasl2 1, expat 7, gcc-14 2, glibc 1, krb5 1, libx11 1, libxrender 1, ncurses 1, perl 2, sqlite3 3 et util-linux 4. Le nouveau diagnostic des chemins finaux Perl a effectué la résolution des liens, mais conserve `runtime_absence_proven=false` et `authorizes_exception=false`.

Les préparations locales Expat (trois avis récents) et ncurses sont des **candidats source non promus**. Les 112 tests purs Expat et 9 tests ncurses passent ; aucun binaire issu de ces candidats n'a été admis dans l'image scannée. Le test SCIM de réponse perdue après acceptation passe avec 37 tests de la suite, dont 2 ignorés ; il documente le maintien du verrou d'effet distant incertain. Ces travaux demandent leurs propres CI et preuves de source, de build, de runtime et de scan avant de réduire le nombre de bloqueurs. Ils ne changent aucune disposition VEX ni la règle de fusion.

## Scan et candidat ncurses ultérieurs

Le [scan complet au SHA `fe3e360`](https://github.com/pamolive/PamOlive-Platform/actions/runs/47672053621/artifacts/15998990321) concerne l'image `sha256:f2db0610591df72a36ec70e0cc08578fbe7e77c1c285abdf1f186136c6dad83a` (`linux/amd64`). Il refuse encore **26 groupes High OS, 73 correspondances High OS, zéro High compilé**, avec 26 bloqueurs `untriaged_high`. Son résultat ne couvre pas l'installation du candidat ncurses.

Le [workflow candidat ncurses #47674344862](https://github.com/pamolive/PamOlive-Platform/actions/runs/47674344862) a passé ASan rouge/vert et la construction Debian. Son [artefact](https://github.com/pamolive/PamOlive-Platform/actions/runs/47674344862/artifacts/15997992624) contient le `.deb` exact ; sa taille (438 880 octets), son SHA-256 (`d2ea7bb3f4a482e5f6162c4d9f9b120615da766952c309799c1416bea5f61090`) et le SHA-256 de l'ELF `infocmp` extrait (`06a15e9ba1dfbe0f1223e10292f0220a9d98d3c3577cd27b025e7c15ab275b39`) ont été recalculés indépendamment. Le Dockerfile local vise à reconstruire et installer exactement ces octets, puis à rescanner l'image produit. **Aucune disposition ni réduction du blocage n'est accordée avant le résultat de cette image.**

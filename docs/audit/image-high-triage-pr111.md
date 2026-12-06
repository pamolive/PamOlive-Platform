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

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
- **Cyrus SASL (1)** : le scanner attribue `CVE-2026-107161` à `libsasl2-2` et `libsasl2-modules-db`. Le [tracker Debian](https://security-tracker.debian.org/tracker/CVE-2026-107161) situe le défaut dans le plugin DIGEST-MD5 ; l'absence de `libsasl2-modules` dans l'ancien inventaire ne prouve rien pour l'image suivante. [Cyrus documente](https://www.cyrusimap.org/sasl/sasl/installation.html) la redirection des plugins par `SASL_PATH` et [d'autres variables de plugin/configuration](https://www.cyrusimap.org/sasl/sasl/sysadmin). Le garde local de lancement refuse désormais `SASL_PATH`, `SASL_CONF_PATH`, `SASL_CONFDIR`, `SASL_PLUGINDIR` et `SASL_DBNAME`, même vides ; il faudra encore vérifier les chemins et montages de l'image exacte, puis le comportement de la bibliothèque, avant toute disposition.

  Un second diagnostic local de l'archive indique si un nom littéral `libdigestmd5.so*` apparaît dans **n'importe quelle couche**, même si un whiteout le supprime de l'état final. Il donne également le nombre de nœuds finaux portant ce nom. Il ne résout pas les liens, ne détecte pas une copie renommée ou statique et ne vérifie pas les montages ; `authorizes_exception=false` reste constant. Même une observation d'absence ne suffirait pas à elle seule à disposer la CVE.
- **Autres groupes (16)** : les bibliothèques et outils présents ne sont pas déclarés sûrs par simple absence d'usage observé. Les analyses de `docs/p1-f-os-high-triage.md` concernent une archive antérieure et ne doivent pas être recopiées comme décisions sur cette image. Chaque correctif ou restriction doit être éprouvé sur le digest final et son profil de déploiement.

La fusion dans `main` et la publication d'image restent bloquées. Aucun seuil, filtre, règle d'ignorance ou contrôle de secrets n'a été changé par ce triage.

## Nouveau scan exact — 6 décembre 2026

La [CI de la PR #111 au SHA `34fa3be`](https://github.com/pamolive/PamOlive-Platform/actions/runs/47663978756) a terminé. Son [artefact image](https://github.com/pamolive/PamOlive-Platform/actions/runs/47663978756/artifacts/15995277746) concerne l'image `sha256:8afd0ec6b69c8d176b87fb6f234af4dde0d910499732fb419da3305d40c2414a` (`linux/amd64`). La porte reste `passed=false` avec **26 groupes High OS**, **73 correspondances High OS**, **zéro High compilé** et 26 bloqueurs `untriaged_high`. La répartition par paquet source est inchangée : acl 2, cyrus-sasl2 1, expat 7, gcc-14 2, glibc 1, krb5 1, libx11 1, libxrender 1, ncurses 1, perl 2, sqlite3 3 et util-linux 4. Le nouveau diagnostic des chemins finaux Perl a effectué la résolution des liens, mais conserve `runtime_absence_proven=false` et `authorizes_exception=false`.

Les préparations locales Expat (trois avis récents) et ncurses sont des **candidats source non promus**. Les 112 tests purs Expat et 9 tests ncurses passent ; aucun binaire issu de ces candidats n'a été admis dans l'image scannée. Le test SCIM de réponse perdue après acceptation passe avec 37 tests de la suite, dont 2 ignorés ; il documente le maintien du verrou d'effet distant incertain. Ces travaux demandent leurs propres CI et preuves de source, de build, de runtime et de scan avant de réduire le nombre de bloqueurs. Ils ne changent aucune disposition VEX ni la règle de fusion.

## Scan et candidat ncurses ultérieurs

Le [scan complet au SHA `fe3e360`](https://github.com/pamolive/PamOlive-Platform/actions/runs/47672053621/artifacts/15998990321) concerne l'image `sha256:f2db0610591df72a36ec70e0cc08578fbe7e77c1c285abdf1f186136c6dad83a` (`linux/amd64`). Il refuse encore **26 groupes High OS, 73 correspondances High OS, zéro High compilé**, avec 26 bloqueurs `untriaged_high`. Son résultat ne couvre pas l'installation du candidat ncurses.

Le [workflow candidat ncurses #47674344862](https://github.com/pamolive/PamOlive-Platform/actions/runs/47674344862) a passé ASan rouge/vert et la construction Debian. Son [artefact](https://github.com/pamolive/PamOlive-Platform/actions/runs/47674344862/artifacts/15997992624) contient le `.deb` exact ; sa taille (438 880 octets), son SHA-256 (`d2ea7bb3f4a482e5f6162c4d9f9b120615da766952c309799c1416bea5f61090`) et le SHA-256 de l'ELF `infocmp` extrait (`06a15e9ba1dfbe0f1223e10292f0220a9d98d3c3577cd27b025e7c15ab275b39`) ont été recalculés indépendamment. Le Dockerfile local vise à reconstruire et installer exactement ces octets, puis à rescanner l'image produit. **Aucune disposition ni réduction du blocage n'est accordée avant le résultat de cette image.**

## Image avec paquet ncurses reconstruit

La [CI de la PR #111 au SHA `ed9c43c`](https://github.com/pamolive/PamOlive-Platform/actions/runs/47679040221) a construit et testé l'image `sha256:86d34b96285ba0bcb70a9852dc2318f0e06a8ff8a0340f17c8a9700de7fc067b` (`linux/amd64`, merge synthétique `8fe50c8e2cbfaf1f71b38a31bb4db7121c426073`). L'[artefact du scan exact](https://github.com/pamolive/PamOlive-Platform/actions/runs/47679040221/artifacts/16001561109) rapporte encore `passed=false` : **26 groupes High OS, 73 correspondances High OS, zéro High compilé**, 26 bloqueurs `untriaged_high`. Le scan utilise Grype 0.121.3 et sa base datée du 6 décembre 2026 à 06:20 UTC.

Le groupe `ncurses` / `CVE-2025-69720` demeure un seul blocage. Le rapport liste `ncurses-bin` en version locale `6.5+20250216-2+pamolive1` et trois autres paquets du même source (`libncursesw6`, `libtinfo6`, `ncurses-base`) en `6.5+20250216-2`. Le candidat isolé du même SHA a de nouveau passé ASan rouge/vert et produit le `.deb` de 438 880 octets au SHA-256 épinglé. Cette combinaison prouve la présence du paquet local dans l'inventaire scanné, mais **ne suffit pas à elle seule** à accepter le groupe entier : les paquets attribués, le binaire installé et la portée exacte de la faille doivent être revus sous une règle VEX spécifique et indépendante. Aucune disposition `fixed_by_backport` n'a été ajoutée ; le gate reste fermé.

La revue indépendante recommande une preuve liée à l'archive de l'image exacte : empreinte de `/usr/bin/infocmp`, propriétaire `dpkg`, version installée et rattachement au paquet issu des sources signées. Elle déconseille une exception globale pour les quatre paquets. La politique actuelle agrège le groupe et réserve `fixed_by_backport` à Kerberos ; elle ne permet donc pas encore une disposition ncurses bornée sans extension explicite et tests négatifs. Les trois autres paquets doivent rester bloquants tant que leur contenu et leur applicabilité n'ont pas été examinés séparément.

Un diagnostic local non autorisant lit maintenant l'archive qualifiée séparément du calcul de politique : fichier final `/usr/bin/infocmp`, empreinte ELF, stanzas `dpkg`, listes de propriété et empreintes de ces métadonnées. `expected_final_footprint_observed` décrit uniquement ces octets finaux ; il n'atteste ni la transaction d'installation, ni la provenance du paquet, ni les montages runtime. `authorizes_exception=false` reste constant. Ses tests synthétiques refusent notamment le propriétaire concurrent, une liste absente ou invalide, les versions/architectures divergentes, le statut ambigu, le lien remplaçant l'ELF et l'empreinte différente. La CI de l'image exacte doit encore produire ce nouveau diagnostic avant de l'utiliser comme preuve.

## Diagnostic ncurses sur la nouvelle image exacte

La [CI `1d6b076` #47684587608](https://github.com/pamolive/PamOlive-Platform/actions/runs/47684587608) a réussi les suites PostgreSQL (**1 875 tests, 42 ignorés**), annuaire (**139 tests**), navigateur, sécurité et P2. Le [rapport de scan](https://github.com/pamolive/PamOlive-Platform/actions/runs/47684587608/artifacts/16003716579) de la configuration image `sha256:3aa6efd03b3051dc229b8cb6116d628825e037361b7a9e7db11d373f1960f267` conserve **26 groupes High OS, 73 matches High OS, zéro High compilé**, tous `untriaged_high`. Son diagnostic observe `expected_final_footprint_observed=true` : `/usr/bin/infocmp` est le fichier ELF final de SHA-256 `06a15e9ba1dfbe0f1223e10292f0220a9d98d3c3577cd27b025e7c15ab275b39`, `ncurses-bin` en est le seul propriétaire déclaré, et les quatre stanzas/listes `dpkg` ont les versions et architectures attendues. Cette preuve d'archive n'autorise toujours aucune exception (`authorizes_exception=false`).

La revue AppSec et Red Team a refusé une décision pour le groupe agrégé : elle couvrirait à tort les trois paquets sans programme. Le découpage local, borné à Debian 13 / ncurses / `CVE-2025-69720`, donne quatre fingerprints indépendants. Sur le même rapport brut, le nombre de sujets à traiter deviendra **29** au lieu de 26, sans changement des 73 correspondances ni de la règle `high_fix_available`. Une ancienne décision agrégée ne correspond à aucun nouveau fingerprint. Les 51 tests de politique passent, y compris les mutations de source, namespace, distribution et l'ancienne décision. Il manque encore la qualification individuelle des contenus des trois autres paquets et la chaîne source signée → patch → paquet → ELF final pour `ncurses-bin` ; aucune VEX n'est installée.

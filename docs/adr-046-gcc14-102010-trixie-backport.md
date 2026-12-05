# ADR-046 — GCC 14 / CVE-2026-102010 sur Debian Trixie

Statut : **retenu pour expérimentation source et binaire uniquement**. Aucune
admission dans l'image PamOlive, décision de scan ou livraison n'est autorisée
par cet ADR.

## Contexte

Le scan de branche `47400409852` sur `fb02e9614d6fa9aec0557b234909a69c1e81644e`
et le scan PR `47400422727` sur le merge ref
`4ab528fe4ebd714582d0ca80cf1edd7abb79e531`
ont chacun 48 groupes HIGH, 47 décisions ciblées appliquées et un seul
blocage : `gcc-14 / CVE-2026-102010`, empreinte
`sha256:1ac9084229cfe6de23da5ba3c9c0f4911f4ab5a65f62ee9d1ed6d947d49e36d1`.
Le [suivi Debian](https://security-tracker.debian.org/tracker/source-package/gcc-14)
classe encore Trixie `14.2.0-19` comme vulnérable. Le
[correctif GCC](https://github.com/gcc-mirror/gcc/commit/aaa8351f4d2e636f9680a1f0a8ebc2f0a60611e6)
modifie un template d'en-tête GNU PBDS : une mise à jour isolée de
`libstdc++.so` ne corrigerait pas un consommateur ayant déjà instancié ce code.

La preuve `code_not_present` historique concerne une autre archive et se
déclare non qualifiante. Les reçus courants indiquent
`PBDS_instantiations_proved=false`, `precompiled_config_proved=false` et
`CVE_closed=false`. Les 1421 chemins de l'inventaire ELF (822 ELF et 599 alias)
et tous les consommateurs C++ ne sont pas reliés à une preuve exhaustive
d'absence du template dans leurs builds exacts. La politique de scan conserve
donc `untriaged_high`.

## Options examinées

| Option | Avantage | Limite et décision |
| --- | --- | --- |
| Attendre le correctif Trixie officiel | Évite une maintenance locale de GCC | Aucun paquet corrigé disponible pour Trixie au moment de la revue ; conserver le blocage et surveiller Debian. |
| Importer GCC 14 de Forky | Paquet Debian déjà corrigé | Mélange de distributions et dépendances runtime GCC 16 ; intégration non retenue pour l'image Trixie. |
| Déclarer `code_not_present` | Pas de GCC local à maintenir | Preuve actuelle insuffisante pour l'image exacte ; aucun élargissement de la politique ou transfert d'une preuve historique. |
| Backporter le correctif exact sur `14.2.0-19` | Conserve la base Trixie et produit une identité corrigée explicite | Build GCC lourd, tests Debian parfois masqués et maintenance locale ; retenu seulement comme voie de qualification. |

## Décision de laboratoire

La PR #106 produit la source `14.2.0-19+pamolive1` à partir de l'index APT
Trixie signé, de trois archives épinglées et du patch GCC exact. La
reproduction ASan montre l'échec sur l'en-tête Trixie et l'absence de cet échec
sur l'en-tête corrigé. Le `.dsc` local n'est pas signé par Debian : la chaîne
de provenance repose sur l'index signé, les SHA-256, le patch et la révision Git
revue.

La recette `sbuild unshare` exige 16 CPU, 48 Gio disponibles et 180 Gio libres.
Le runner GitHub standard observé dispose de 4 CPU, environ 14 à 15 Gio de RAM
disponible et 85 Gio de disque ; `unshare` y est refusé. Un laboratoire distinct
essaie donc `dpkg-buildpackage -B -j2` dans un conteneur Docker éphémère,
sous UID/GID 1001 non privilégiés, sans réseau, sans capacités, avec racine
en lecture seule, plafonds CPU/RAM/processus/temps/journaux et surveillance
de la réserve disque. Le démon Docker rootful du runner reste
dans la frontière de confiance de cette expérience. Le
[run candidat](https://github.com/pamolive/PamOlive-Platform/actions/runs/47440012393)
était borné à 300 minutes de compilation et 350 minutes de job. Il a échoué
après 9 415 secondes, sans OOM ni arrêt du moniteur : le journal rapporte
`No space left on device` sous `/tmp` lors du lien LTO de `cc1`, alors que la
mesure du disque du runner indiquait encore environ 60 Gio libres. Ce run
avait un `/tmp` en tmpfs de 1 Gio ; son occupation et ses inodes n'ont pas été
mesurés directement à l'instant de l'échec. Aucun `.deb` candidat n'en est
sorti. Le nouvel essai emploie deux répertoires temporaires dédiés sur le
disque de travail surveillé, sans élargir les privilèges du conteneur. Une
limite atteinte reste un refus, pas une réussite partielle.

Le second essai a atteint sa limite contrôlée après 18 031 secondes, sans OOM
et avec environ 42 Gio de disque libres. Le build amd64 a franchi
`05-build-stamp` vers 4 h 01, puis a consacré le temps restant à JIT,
HPPA64, NVPTX et GCN ; il s'est arrêté pendant GCN. Aucun `.deb` candidat
n'en est sorti. Un nouvel essai emploie les options Debian
`nojit nonvptx nogcn nohppa64`, en maintenant `with_check=yes` pour les suites
natives et une limite de 330 minutes, avec 10 minutes au plus de préparation
dans un job de 355 minutes. La couverture JIT/offload est réduite
et doit être explicitement exclue de toute conclusion sur ces cibles.

Le contrat révisé exige 22 `.deb`, dont `gcc-14-test-results` et les
compilateurs/dépendances C++ de même version, avec un total plafonné à 128 Mio ;
il conserve `installed-testlogs.tar` lorsqu'il est présent. Les résultats restent à
examiner pour établir la couverture réelle. Même si le build produit les 22
paquets attendus, son contrôleur conserve
`binary_build_candidate=false`, `authority=false`, `abi_qualified=false`,
`dependency_closure_verified=false`, `consumers_qualified=false` et
`image_scan_passed=false`. La réussite du job n'est qu'une preuve de construction
et d'empreintes des paquets, pas une qualification du produit.

## Conditions avant intégration produit

1. Vérifier les sources, le patch et toutes les sorties `.deb`, `.buildinfo`,
   `.changes` avec leurs SHA-256, versions et architectures.
2. Examiner les journaux Debian et la **complétude** des tests GCC. Un retour
   zéro de `dpkg-buildpackage` ne suffit pas lorsque des recettes masquent des
   échecs ou suppriment certains résultats de tests. Tout manque de preuve
   reste bloquant.
3. Vérifier la fermeture installable des dépendances sur Trixie, la compatibilité
   ABI et les symboles des bibliothèques runtime. Les 22 paquets retenus sont
   une estimation issue de l'index Debian ; seule une installation APT isolée
   des `.deb` exacts du backport pourra confirmer cette fermeture.
   Ne pas importer une dépendance depuis Forky par effet de bord.
4. Installer une identité GCC cohérente dans les bases de compilation et dans
   l'image runtime. Reconstruire tous les consommateurs concernés, notamment
   les composants C++ et les wheels natives, sous cette même identité. Pour
   chaque consommateur C++ livré, prouver soit l'usage de l'en-tête PBDS
   corrigé lors de sa reconstruction, soit l'absence exhaustive d'instanciation
   du template vulnérable. Une absence de symbole dynamique ne suffit pas.
5. Relier chaque consommateur, archive et image à sa source et à son build ;
   vérifier inventaire ELF et SBOM dans l'archive Docker exacte au format
   accepté par le garde, puis exécution native et tests de sécurité sur l'image
   correspondante. Confronter `dpkg/status`, les `.deb` et leurs empreintes aux
   couches, à la configuration et au digest de l'image. Requalifier séparément
   la décision `GCC-95619`, liée à l'ancien `libstdc++.so` et à l'ancienne
   version.
6. Exécuter tous les contrôles de la PR #104 sur sa **nouvelle tête exacte** et
   son merge ref, avec les deux scans d'image sans HIGH non traité. Une preuve
   d'un autre SHA ou d'une autre archive ne vaut pas admission.
7. Faire relire l'ensemble indépendamment avant de passer la PR en revue finale.

Si le scan de cette nouvelle image conserve `CVE-2026-102010`, envisager alors
seulement une branche `fixed_by_backport` dédiée au nouveau fingerprint, à la
version locale, aux paquets effectivement signalés et à leurs preuves de build.
Ne pas élargir le traitement générique ni adapter préventivement l'ancienne
condition `code_not_present`. Les tests négatifs doivent refuser un paquet ou
un alias substitué, un ancien en-tête, un consommateur non couvert, une preuve
hors build, une décision expirée et une autre archive/image. Les dix
`autopkgtest` Debian et les tests des bibliothèques installées constituent des
portes distinctes du simple `dpkg-buildpackage -B`.

## Maintenance et retour arrière

Le patch local doit rester minimal, versionné et retirable dès qu'un paquet
Trixie officiel corrigé et qualifié est disponible. La veille Debian couvre
aussi les autres CVE de la même source GCC. Un changement de version invalide
les empreintes, les preuves ABI, les consommateurs et les décisions de scan.

À ce stade, aucun paquet expérimental n'est installé dans PamOlive : un échec
du laboratoire n'exige aucun retour arrière produit. Si une future image
candidate échoue, conserver l'ancien digest non promu et reconstruire une
nouvelle candidate ; ne pas masquer le constat dans la politique. Aucun
déploiement ou changement de données NAS n'est inclus dans cette décision.

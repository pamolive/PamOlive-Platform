# Qualification Linux du correctif Expat

Ce laboratoire construit une base candidate dans un job GitHub-hosted isolé. Il ne modifie pas le Dockerfile produit et ne publie aucune image GHCR. Le workflow se déclenche uniquement sur `agent/expat4-linux-qualification`, dans le dépôt canonique ; un lancement manuel reste limité à cette même branche.

Le correctif reconstruit Expat 2.10.0 depuis les sources Debian sur trixie, puis **les deux** modules CPython 3.12.16 `pyexpat` et `_elementtree` avec le même SDK. Le contrôle de version de la capsule C reste intact. Le résolveur ABI distingue les symboles par défaut `@@` des symboles non par défaut `@`.

La liste `source-checksums.sha256`, elle-même épinglée dans le workflow, lie les sources du laboratoire au contexte Git exact. Le contexte exclut les fichiers locaux non suivis. Les fichiers `Dockerfile.candidate` et `Dockerfile.diff` sont des documents historiques ; seul `Dockerfile.lab` est exécuté par ce job.

Les trois fichiers source Debian de `expat_2.10.0-1` sont acquis par leurs identifiants de contenu immuables sur `snapshot.debian.org/file/`. Le pool Debian courant ne conserve plus cette version. Les octets, tailles et SHA-256 restent identiques aux pins initiaux ; le téléchargeur refuse toujours les redirections hors de sa politique fermée et l'authentification de la signature Debian reste obligatoire. La disponibilité du serveur Snapshot demeure une dépendance réseau de la construction, et aucun succès de build n'est déduit de cette seule modification d'URL.

Le parcours du laboratoire est séquentiel :

1. Installer les outils trixie et acquérir dix matériaux publics par taille et SHA-256.
2. Exécuter les 96 tests purs et vérifier réellement les signatures GPG, hors réseau et sans privilèges. Les tests purs peuvent lire les archives comme données en mémoire ; ils n’exécutent pas leur contenu.
3. Reconstruire les bibliothèques et modules, hors réseau après installation des outils. Chaque builder revérifie lui-même les signatures avant extraction et compilation.
4. Vérifier les tests amont narrow/wide, UBSan sur le corpus borné, les ABI, les cas C/Python et les suites XML de la version exacte de CPython.
5. Exporter uniquement les preuves et journaux publics des étapes de cette VM.

La confiance initiale distingue les clés primaires et les sous-clés signataires, avec des usages et bundles fermés par `Root-bootstrap-decision.json`. Les pins ont été examinés à partir des publications officielles ; les trois signatures ont ensuite été vérifiées dans les runs Linux reçus. Cette vérification doit réussir à nouveau sur chaque candidat exact. Une signature valide atteste son matériau, pas la sécurité de tout le produit.

Les processus de compilation et d’oracles conservent leurs délais et sorties bornées. Le job dure au maximum 60 minutes. Le conteneur GPG utilise un compte non privilégié, un réseau désactivé, une racine en lecture seule, aucune capacité, 1 CPU, 512 Mio et 64 PID. Son nettoyage vise seulement le CID enregistré avec les labels du run et du commit. Toute ambiguïté échoue et bloque la suite ; la disparition de la VM ne prouve pas une libération.

Les artifacts excluent les homes GPG, les copies de matériaux, les arbres de travail, les paquets et l’image produit. En cas d’échec d’une couche BuildKit, ses journaux internes peuvent manquer : le log de build et le préflight disponibles ne permettent pas de déclarer cette étape réussie. Un export manquant reste inconnu.

Validation préparatoire actuelle : 96 tests purs sans échec ni exclusion, revue cryptographique et contre-tests indépendants, vérification statique du YAML et des commandes shell. Les adaptations de mise en forme sont contrôlées par comparaison des arbres syntaxiques ; la liste des empreintes est recalculée explicitement après ces changements.

Le run Linux `6997322` a réellement validé l’acquisition, les 31 tests alors présents et les trois signatures GPG hors réseau, avec neuf enfants terminés et drainés, puis le nettoyage du conteneur d’authentification. La construction a refusé la lecture stricte de `/etc/os-release` avant extraction/compilation Debian. Le correctif suivant lit le chemin fournisseur explicite `/usr/lib/os-release`, en conservant le lecteur régulier, le plafond et la garde trixie. Deux nouveaux tests refusent les liens, répertoires et autres distributions avant authentification ; les 33 tests passent localement. Sa nouvelle exécution native reste requise.

Le run `142675c` a confirmé le franchissement de cette garde puis l’échec de `dpkg-buildpackage` après environ 79 secondes. Ses journaux internes manquaient dans la couche BuildKit échouée ; la cause du sous-processus restait inconnue. Le wrapper de cette seule commande publie désormais, sur échec uniquement, les 8 Kio de fin de chaque flux et le reçu de processus de 4 Kio maximum, encodés en Base64 dans un JSON de diagnostic. Aucune sortie brute ni commande de workflow n’est relayée. Les lecteurs stricts, délais, plafonds, authentifications et contrôles H1 restent inchangés ; l’exception initiale est relancée, y compris si la sortie est fermée. Le succès ne lit ni ne publie ces journaux. Trois tests supplémentaires portent la suite locale à 36 cas ; ils ne constituent pas une compilation réussie.

Le run `5d7298f` a ensuite passé la construction du paquet, puis refusé un des deux `make check`. Le diagnostic s’applique désormais aussi à ces deux commandes, avec trois stages fermés et les mêmes arguments, environnements, délais et plafonds. Les deux suites restent obligatoires ; une erreur interrompt toujours la construction. Deux nouveaux cas portent la suite locale à 38 tests et vérifient les deux arbres, les stages, les commandes exactes et le refus d’un arbre inconnu avant toute IO. Le run `e256eff` a ensuite identifié `make-buildw-check`, terminé avec code 2 : le banc amont refuse UTF-16 sans `wchar_t`. Les deux CI Platform de ce commit sont en échec ; leur réception détaillée reste distincte de ce diagnostic natif.

Les quatre groupes High concernés ne seront pas déclarés corrigés par ces seuls tests préparatoires. Après succès du laboratoire, une livraison distincte devra intégrer le runtime produit, relancer les scans/SBOM et les consommateurs, puis toutes les régressions P0/PostgreSQL/SSH/RDP/restauration/Compose. Les 35 groupes High et la provenance de build restent des portes de promotion indépendantes.

La politique explicite [ADR-027](../../docs/adr-027-native-python-xml-pgo.md) retire seulement la paire PGO héritée des deux extensions XML. Elle conserve LTO et tous les autres contrôles ; aucun profil externe, repli de compilation ou équivalence de performance n’est revendiqué. Dix tests supplémentaires refusent les variantes ambiguës avant le compilateur. Le diagnostic UTF-16 reste une porte indépendante avant toute qualification des extensions.

Le port test-only [ADR-028](../../docs/adr-028-expat-utf16-test-harness.md) conserve les 444 déclarations de cas et leurs enregistrements. Il distingue XML_Char UTF-16 et XML_LChar narrow, sans allocation dans les diagnostics ni modification des bibliothèques. Les paquets sont hashés avant/après les tests ; les journaux et TRS frais des douze configurations narrow/wide sont requis. Le corpus C lié au .so wide et un smoke C++ complètent le runner XML_TESTING. Les dix nouveaux tests portent la préparation à 58 cas ; aucune compilation native du port n’est encore reçue. Les contrôles négatifs de compilation C99/C++/type incompatible restent explicitement à exécuter avant qualification finale.

Le run `4083f6c` franchit `build_debian.py` (58 s) et l’audit de source, puis échoue dans `make -j1` de la compilation UBSan. Les reçus internes Debian restent absents de l’export de cette couche échouée : ce franchissement par flot de contrôle ne vaut pas réception complète des corpus. La cause du compilateur est inconnue. Les trois commandes UBSan publient maintenant le même diagnostic borné d’échec, sans changer arguments, environnement, plafonds ou délais ; les trois tests supplémentaires portent la préparation à 61 cas. Aucun échec n’est transformé en succès.

Les trois contrôles négatifs de compilation sont désormais raccordés après le self-test positif du même header. Ils exigent un refus normal, des faits H1 complets, le diagnostic GCC JSON du garde exact et une identité de compilateur stable ; timeout, signal, succès inattendu ou diagnostic étranger refusent. Le journal UNKNOWN original reste conservé, et le reçu séparé ne revendique aucun succès de la commande. Les 22 tests purs supplémentaires portent la préparation à 83 cas ; leurs vrais résultats Linux restent à recevoir.

Le diagnostic `fa17614` est reçu : `ubsan-build` termine normalement avec code 2, flux complets, stdout 111 octets et stderr 629 octets. `make` invoque `aclocal-1.19`, absent. La release authentifiée active par défaut le mode mainteneur et propose explicitement `--disable-maintainer-mode`. Le build de release utilise maintenant cette seule option supplémentaire ; les fichiers générés signés sont conservés, sans modifier extraction, instrumentation, UBSan, délais ou `make check`. Les dates réelles de la VM ne sont pas déduites des métadonnées du TAR. Quatre nouveaux tests portent la préparation à 87 cas ; le nouveau résultat natif reste à recevoir.

Le run `549b0cd`, [43823586567](https://github.com/pamolive/PamOlive-Platform/actions/runs/43823586567), réussit réellement. Sa réception indépendante lie 35 sources et 36 processus GPG terminés normalement. Chaque variante C narrow/wide rapporte 5 328 cas réussis sur douze configurations ; UBSan termine configure/build/check avec succès, sans déduire son nombre interne de cas. Les ABI et les deux extensions Python passent leurs contrôles ; neuf cas Python sont reçus dans le builder et neuf dans le runtime final. La suite stdlib du builder rapporte 490 tests et 12 skips : leurs noms et raisons ne sont pas disponibles dans cet export, et cette somme ne prouve pas 478 cas exécutés. Le runtime final ne rejoue pas cette suite stdlib. Les paquets et ELF ne sont pas exportés comme données brutes. Ce succès concerne le laboratoire, pas l'image produit.

Le candidat suivant ajoute seulement `--verbose` au même appel stdlib borné pour rendre les skips visibles et exporte les six buffers publics exacts de chacun des trois refus natifs : intention, PID, résultat, UNKNOWN, stdout et stderr. Validation, empreintes et copies consomment les mêmes octets capturés une seule fois. Aucune exploration des répertoires de travail ni export de paquet, ELF ou home GPG. Les erreurs de copie et collisions interrompent la qualification ; des DATA partielles ne constituent pas un succès. Le contrôle anti-symlink du parent est préalable et ne fournit pas une atomicité contre un remplacement par root ; les diagnostics GCC reposent sur le compilateur et le builder de confiance. Les délais, ressources et contrôles H1 restent inchangés. Les neuf nouveaux tests portent la préparation à 96 ; leur exécution native reste à recevoir.

Une intégration produit distincte est maintenant préparée selon [ADR-031](../../docs/adr-031-expat-product-snapshot.md). Elle reprend les helpers exacts du `3d960926` reçu, installe runtime/SDK et les deux extensions puis construit un snapshot final. Le laboratoire et les nouvelles mesures produit demeurent distincts. Les 12 skips stdlib sont désormais nommés : huit sous-cas C14N non pris en charge, un cas de générateur non réentrant, un cas spécifique à la version Python, une API absente de la version C et un cas bigmem exigeant 2 Gio. Ce dernier et le déclencheur d'attribut géant complet ne sont pas exécutés ; aucun décompte de tests exécutés n'est déduit d'une soustraction aux 490 tests rapportés.


## Local two-advisory SOURCE candidate (not the historical native receipts)

The candidate revision `2.10.0-1+pamolive2` reconstructs the same authenticated
2.10.0 material with two exact local backports for CVE-2026-124317 and
CVE-2026-128241. Original signatures cover the original archives, not these
local patches. Both Debian and upstream UBSan paths apply identical pinned
pre/post images. Current V2 readers refuse historical V1 receipts and packages.
The historical run counts above remain scoped to their old sources.

Native before/after guarded custom-encoding and private xmlwf leaf-symlink
oracles are prepared, not executed here. The old wide port stays unchanged;
445 cases/5,340 checks per width is an unmeasured prediction. SDK/ABI/public
headers, old four-fix cases, H1 limits, snapshot and strict scan gates stay.
See ADR035 for local-version lineage, UNKNOWN handling, Linux-only CLI scope,
cooperative-build TCB and required future qualification. No advisory is closed.

## Three further advisories in the local product build

The pinned rebases for CVE-2026-137992, CVE-2026-141595 and
CVE-2026-141596 are applied after the two earlier local patches to the
authenticated Expat 2.10.0 source. The Debian package identity is now
`2.10.0-1+pamolive3`; the source audit, UBSan builder, runtime reader and
exact-image reader require distinct receipts for this sequence. The C wide
test-port manifest has been re-pinned to the resulting 452-case source tree.
See `docs/audit/expat-three-backports-pr111.md` for the precise scope and
remaining Linux/image qualification. No CVE or image is admitted by this
local source integration.

## UTF-16 conversion boundary backport

The next local package version is `2.10.0-1+pamolive4`. It preserves the five
earlier backports and adds the upstream `xmltok.c` correction from libexpat PR
#1519 for CVE-2026-134703. The patch is applied only to the pinned postimage
of the older `xmltok.c` backport. The wide exported ABI regression uses
opposite-endian UTF-16 and places a surrogate pair at the output boundary.

The unpatched package failed this regression in Linux run `48194486630`; its
public build log records the `UTF16_NON_NATIVE_BOUNDARY` stderr marker as
base64 in the bounded failure receipt. The patched build passed in
run `48197086244`. Run `48198204628` built the two Debian packages twice in
independent jobs and found their bytes equal. These observations do not prove
source-to-binary causality, qualify a product image, close the image scan, or
authorize a vulnerability exception. Exact product-image validation remains
required before this package can be admitted to a release.

## Short-read entropy backport candidate

The next local package version is `2.10.0-1+pamolive5`. It preserves the six
earlier patches and applies the pinned upstream PR #1542 delta for
CVE-2026-139881 to `expat/lib/random_dev_urandom.c`. The source audit,
Debian rebuild, sanitizer build, runtime version guard and product receipt
reader require the seventh backport. The Linux native oracle reproduced the
short-read failure and verified the corrected loop in run `48245739700`.
The first native build in run `48248059170` provided candidate package and
ELF hashes. Run `48249572122` rebuilt the same packages independently and
confirmed byte equality. Until exact-image tests and the image scan pass, the
package is a candidate only and the release gate remains closed.

## Main-revision diagnostic

The Expat4 qualification workflow runs automatically only on its dedicated
branch. A manual `workflow_dispatch` on `main` builds and compares both Debian
packages under that exact main revision. The comparator checks the controller's
branch and event against both artifact run receipts; a push to `main` cannot
use this diagnostic path. The resulting comparison is still non-authorizing:
it does not inspect the product OCI archive, prove source-to-binary causality,
qualify an image, or authorize a vulnerability exception. Product admission
requires a separate same-revision binding to the exact image and independent
security review.

The optional `python -m deploy.expat_product_receipts` tool cross-checks a
downloaded comparison receipt, `expat-image.json`, and `policy-result.json`
against a caller-supplied 40-character revision. It refuses package, image,
archive and report-hash mismatches and emits a new diagnostic receipt through
an exclusive output path. The caller must independently verify both GitHub run
identities and artifact ZIP digests. The tool does not read the OCI archive or
authenticate its own artifact transport; its output explicitly keeps those
claims and all product or publication authority false.

For a reproducible same-revision GitHub observation, run
`python -m deploy.expat_github_artifacts --comparison-run-id ID --product-run-id ID
--revision FULL_SHA --output NEW_REPORT.json` with an authenticated `gh`
session. This fetches the two exact run records and artifact listings from the
repository API, rejects wrong workflow/event/branch/attempt/repository links,
compares the complete downloaded ZIP digests with GitHub's artifact metadata,
and reads only the bounded Expat receipts. It accepts a failed product run only
as diagnostic input, since the current image scan is expected to refuse
publication. The output records this API and ZIP correlation while leaving
`oci_archive_reverified`, `source_to_binary_proved`, `product_qualified` and
`publication_authorized` false. GitHub API metadata is a transport trust
assumption, not a signed build attestation or proof that the collector's
sources caused the product binaries.

The default branch is `main`. For the reviewed candidate branch only, add
`--branch agent/expat-causal-proof-20261209` and dispatch the Expat workflow on
that exact branch revision. The branch route executes the two builds and byte
comparison but cannot execute the main-only attestation job. The correlation
receipt names the selected branch and remains diagnostic.

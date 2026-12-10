# Revue Expat VEX — 9 décembre 2026

Statut : **aucune admission**. Revue défensive en lecture seule par un agent AppSec indépendant du développement ; elle ne constitue pas un pentest humain ni une approbation de mise en production.

## Objet et preuves examinées

- `main` exact `9513f420e6c30362963828662eea57ca84f12e56` ; [CI produit #48419717546](https://github.com/pamolive/PamOlive-Platform/actions/runs/48419717546) : 30 groupes High et 30 bloqueurs, dont sept Expat. Aucun seuil de scan n'a été changé.
- [Workflow Expat #48425904348](https://github.com/pamolive/PamOlive-Platform/actions/runs/48425904348) du même SHA : deux builds isolés réussis, deux `.deb` byte-equal, comparaison et attestation réussies. Le reçu de comparaison conserve `source_to_binary_proved=false` et `publication_authorized=false`.
- La corrélation locale `deploy.expat_github_artifacts` des deux runs vérifie les identités GitHub, les digests ZIP et la cohérence des reçus. Elle conserve `oci_archive_reverified=false`, `source_to_binary_proved=false`, `product_qualified=false` et `publication_authorized=false`.
- L'observation produit et le second contrôle OCI lient deux `.deb` et quatre ELF à l'archive de l'image, mais partagent le lecteur OCI générique et le runner. Le reçu produit conserve `fixed4_admitted=false`, `snapshot.base_origin_attested=false` et `payload_binding.source_to_binary_proved=false`.

## Décision par avis

| Avis | État du correctif source | Limite de preuve pour l'image exacte | Décision |
| --- | --- | --- | --- |
| CVE-2026-113351 | Corrigé dans Expat 2.10.0 ; test borné de reset du parseur. | La causalité des sources vers les ELF installés reste non démontrée. | VEX refusé. |
| CVE-2026-115506 | Corrigé dans Expat 2.10.0 ; variantes bornées d'amplification DTD testées. | La couverture des chemins vulnérables et la causalité vers les ELF restent incomplètes. | VEX refusé. |
| CVE-2026-117610 | Corrigé dans Expat 2.10.0 ; régression du sous-parseur d'entité externe présente. | Le chemin source, paquet et ELF du produit n'est pas attesté de bout en bout. | VEX refusé. |
| CVE-2026-118370 | Corrigé dans Expat 2.10.0 ; contrôle de types sous UBSan. | Le déclencheur multigigaoctet n'est pas reproduit (`full_huge_attribute_trigger_executed=false`) ; analyse arithmétique et provenance de l'ELF requises. | VEX refusé. |

Les trois autres High Expat observés — CVE-2026-137992, CVE-2026-141595 et CVE-2026-141596 — disposent de patches locaux épinglés dans le code source. Leurs correctifs dans l'image exigent également des preuves par cas sur le candidat exact et une liaison source, build, paquet et ELF. Ils ne sont pas admis.

La [note de version upstream Expat 2.10.0](https://github.com/libexpat/libexpat/blob/R_2_10_0/expat/Changes) et les fiches Debian des [CVE-2026-117610](https://security-tracker.debian.org/tracker/CVE-2026-117610) et [CVE-2026-118370](https://security-tracker.debian.org/tracker/CVE-2026-118370) soutiennent l'état au niveau source. Le [suivi Debian d'Expat](https://security-tracker.debian.org/tracker/source-package/expat) indique encore des avis non corrigés dans les versions officielles disponibles ; une simple montée de version ne clôt pas les sept cas.

## Conditions de réexamen

Vérifier indépendamment les matériaux authentifiés et l'ordre des patches, attester la construction vers les octets exacts des paquets et des quatre ELF actifs, lier le résultat au SBOM et à l'archive scannée, puis revoir chaque avis et ses tests négatifs séparément. Toute règle VEX future doit être spécifique, bornée à l'image exacte et refuser les preuves absentes ou divergentes. La [porte actuelle](../../deploy/qualify_image_scan.py) continue de refuser toutes les dispositions Expat ; aucune exception ou publication n'est autorisée par cette revue.

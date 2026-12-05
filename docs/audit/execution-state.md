# État de reprise — 5 décembre 2026

## Référence et phase

- Dépôt : [PamOlive-Platform](https://github.com/pamolive/PamOlive-Platform).
- `main` observé : `35322327567f141c07fce29c1059bf019605ba48`.
- Phase : convergence du code P1-F/P1-G, qualification locale et CI ; aucune qualification de l'image pour publication.
- Branche de travail : `agent/p1fg-convergence-main`, tête `8585a2fdc2ee16550f46e3d0804fbb1b6f18ad79`, [PR #111 en brouillon](https://github.com/pamolive/PamOlive-Platform/pull/111). Elle réunit les têtes des PR #107 à #110. La PR #104 est hors de ce travail.

## Travail et preuves reçues

- Code réuni : lecture Graph optionnelle des appartenances directes, retrait ciblé d'un mandat PAM, parcours Identity/PAM et preuves UI synthétiques, acquisition source Expat/Kerberos du candidat image. Aucun de ces incréments ne vaut qualification complète P1-F ou P1-G.
- [CI de la PR #111, run 47537526051](https://github.com/pamolive/PamOlive-Platform/actions/runs/47537526051) : sécurité, contrats source, bibliothèques installées et navigateur P1-G réussis. La CI globale est rouge : seul le scan final de l'image échoue dans `postgres-and-container`. Son `headSha` est `8585a2f` ; le checkout de PR teste le merge synthétique avec `main` (`8b956911b7c0d1cb52544e9b3947b13624d3869a`).
- PostgreSQL : **1 786 tests exécutés**, dont **42 ignorés**, zéro échec ou erreur. Annuaire : **139 tests réussis**. Artefact : `pamolive-postgres-tests-47537526051-1`.
- Navigateur : un parcours synthétique observé, zéro erreur, échec ou skip. Il couvre la demande et deux votes UI, des contrôles de modules/tenant et une révocation locale ; il ne démontre ni une session PAM native créée par le navigateur, ni un effet réel chez un fournisseur. Artefact : `p1g-headless-8b956911b7c0d1cb52544e9b3947b13624d3869a-47537526051-1`.
- Image : build, extensions, transports SSH/RDP synthétiques, HA, restauration, migration, Compose et rattachement SBOM ont passé leurs étapes. Le scan final refuse **26 groupes High non triés**, exactement les mêmes couples paquet/CVE que dans le run #47530518465 de la PR #110. Artefact : `pamolive-image-security-47537526051-1`, `policy-result.json` (`passed: false`). L'image n'est ni qualifiée ni publiée.
- Vérifications locales sur la tête précédente : 128 tests Django ciblés (121 réussis, 7 ignorés), 47 tests de contrats/source, 155 contrats Chrome purs, 15 contrats UI purs, Ruff, contrôle Django et migrations. La revue AppSec indépendante n'a signalé aucun nouveau blocage statique dans la composition des quatre PR. Ces preuves ne remplacent pas la CI du merge exact.

## Décisions, risques et limites

- La PR #111 reste en brouillon ; `main` n'a pas changé, aucune image n'a été promue, aucun déploiement n'a été réalisé. Les contrôles d'image restent obligatoires.
- Le parcours navigateur et les tests natifs d'image sont deux preuves distinctes. Le raccord navigateur → WSS → session SSH synthétique → arrêt/capture reste à implémenter et à tester, puis le chemin RDP correspondant.
- Les 26 groupes High empêchent la qualification de l'image. Le résultat ne justifie ni exception globale ni désactivation du scan.
- État Daybreak : l'utilisateur a précédemment montré « Tout est prêt » ; l'activation dans cette session Codex n'a pas été recontrôlée dans ce lot. Aucun contrôle du navigateur personnel n'a été réalisé.
- Docker Desktop du PC : état actuel non vérifié dans ce lot ; la construction et Compose mentionnés ci-dessus sont ceux de la CI isolée.
- Synology : aucun contact dans ce lot ; état actuel non vérifié. Toute écriture reste soumise au plan d'installation et au périmètre explicitement approuvés.
- Aucun secret de production, compte privilégié réel ou système cible de production n'a servi aux tests du lot ; les identifiants des fixtures sont synthétiques.

## Prochaine action concrète

Préparer, dans une branche indépendante, le cas P1-G navigateur → WSS → SSH synthétique à partir de la fixture locale déjà livrée. Conserver le serveur ASGI TLS, le pin de cible, la sandbox Chromium et les preuves de fermeture/enregistrement ; distinguer ce test de l'actuel parcours UI. Revalider ensuite le SHA exact en CI. La PR #111 et l'image restent non fusionnables tant que leur porte image échoue.

## Mise à jour — 5 décembre 2026, parcours navigateur SSH et RDP

- `main` reste à `35322327567f141c07fce29c1059bf019605ba48`. La PR #104 et le dossier GCC sont hors du présent travail ; aucun NAS, poste utilisateur graphique, système réel ou secret réel n'a été utilisé.
- [PR #114](https://github.com/pamolive/PamOlive-Platform/pull/114), tête `e1bec187a39bc6a4108f54daa6de539af565ce21`, reste en brouillon. Son incrément SSH navigateur a passé les quatre scénarios synthétiques d'arrêt opérateur, désactivation de la cible, révocation IAM et expiration réelle du bail. La CI du SHA de code `8470660` a attesté 4 tests réussis, sans échec, erreur ni skip, avec fermeture du transport et du WSS ; PostgreSQL : 1 799 tests, 42 ignorés, zéro échec ; annuaire : 139 réussis. Son exécution sur la tête documentaire est encore distincte.
- [PR #115](https://github.com/pamolive/PamOlive-Platform/pull/115) empilée sur #114, tête de code `c9d2e8659f6d08f6517c6c39493cd985e359c66f`, reste en brouillon. Le laboratoire navigateur RDP utilise un pair CredSSP synthétique, un certificat cible épinglé, un socket de contrôle privé et une base PostgreSQL jetable distincte.
- [CI #47569013983](https://github.com/pamolive/PamOlive-Platform/actions/runs/47569013983), révision de merge CI `3c9a27233b818b0f2834e6ccf9f9f206d2362b4a` : source, sécurité, bibliothèques et `p1g-headless` réussis. Reçu RDP `OBSERVED_SYNTHETIC_NATIVE_RDP` : 1 test, 0 échec, 0 erreur, 0 skip ; authentification NLA, entrée, arrêt, flux WSS et couleurs dans la capture observés ; base de test supprimée et OID de la base initiale conservé. Régressions PostgreSQL : 1 802 tests, 42 ignorés, zéro échec ; annuaire : 139 réussis. Image construite ; démarrage Compose, transport SSH/RDP, HA, restauration et migration réussis. Le scan final refuse toujours 26 groupes High non triés, dont deux pour `gcc-14`, et la CI globale est donc rouge. Aucun contrôle n'a été affaibli.
- Revue AppSec indépendante favorable sur `ef7460c` et les contrôles RDP, après correction du garde de branche et de la preuve de nettoyage Docker. Le test vérifie les couleurs dans le flux WSS et la capture, sans lecture directe du canvas DOM. Le réseau hôte de la fixture n'est pas une barrière d'egress. `full_P1G_qualified` reste `false` ; aucune image publiée ni fusion dans `main`.

**Prochaine action :** poursuivre les lots P1-G indépendants sur données synthétiques ; garder #115 en brouillon et refuser fusion/publication tant que les 26 groupes High de l'image restent bloquants. Ne pas reprendre la remédiation GCC de la PR #104 dans ce lot.

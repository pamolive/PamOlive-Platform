# Constats de sécurité — état et relevés historiques

## Relevé du 10 décembre 2026, 07:26 UTC

La [PR #157](https://github.com/pamolive/PamOlive-Platform/pull/157) a passé son contrôle Docker Engine Expat sur le SHA `20901a4` dans les runs [push #48437842825](https://github.com/pamolive/PamOlive-Platform/actions/runs/48437842825) et [PR #48437848156](https://github.com/pamolive/PamOlive-Platform/actions/runs/48437848156). Le reçu conservé hache les six objets Expat ciblés depuis un conteneur non démarré ; il déclare toujours `source_to_binary_proved=false` et `publication_authorized=false`. Le scan final du run push reste `passed=false` avec **30 bloqueurs**. La PR est donc diagnostique, sans admission VEX ni levée du gate image.

## Relevé du 9 décembre 2026, 23:30 UTC

Sur le `main` exact `9513f420`, le [scan #48419717546](https://github.com/pamolive/PamOlive-Platform/actions/runs/48419717546) demeure `passed=false` avec **30 groupes High/30 bloqueurs**. La revue Expat indépendante refuse l'admission VEX des avis examinés, faute de preuve causale source vers ELF de cette image. Un candidat local ajoute un hachage hôte de six fichiers extraits par le Docker Engine depuis un conteneur non démarré ; il reste un contrôle diagnostique sur le même runner, sans exception, qualification produit ou publication. Les autres groupes High ne sont pas requalifiés par ce travail.

## Relevé du 9 décembre 2026, 21:37 UTC

Le [scan de l'image du `main` exact `543af844` #48403118468](https://github.com/pamolive/PamOlive-Platform/actions/runs/48403118468) est terminal et bloquant : `passed=false`, **30 groupes High/30 bloqueurs**. Tous les autres jobs ont réussi. Le second reçu Expat du même artefact OCI confirme deux paquets et quatre ELF cohérents avec le premier rapport, mais partage son lecteur OCI générique et son runner ; `independent_runner_or_transport_verified=false`, `source_to_binary_proved=false`, `authorizes_exception=false`, `product_qualified=false` et `publication_authorized=false`. Aucune publication de l'image de ce SHA ni exception n'est autorisée par ce run. Les autres groupes High ne sont pas requalifiés dans ce relevé.

## Relevé du 9 décembre 2026, 21:03 UTC

La [PR #155](https://github.com/pamolive/PamOlive-Platform/pull/155) a remplacé un numéro de ligne figé dans le test source P1G par une recherche de l'unique pin dans le vrai bloc `env` du step concerné. Le SHA `543af844` a passé ce contrat source et son scan de secrets ; navigateur et image restent en cours. La baseline ne change que deux numéros de ligne de décisions publiques déjà revues, sans changer hash ni `is_secret:false`. Le dernier scan complet d'un `main` exact terminé reste bloquant à **30 groupes High/30 bloqueurs** ; aucune image publiée.

## Relevé du 9 décembre 2026, 20:44 UTC

La [PR #154](https://github.com/pamolive/PamOlive-Platform/pull/154) a été fusionnée normalement à `c3a8424`. Son [run de branche #48392010681](https://github.com/pamolive/PamOlive-Platform/actions/runs/48392010681) a réussi le second contrôle des deux `.deb` et quatre ELF Expat dans l'archive OCI, lié au premier rapport par l'identité de l'image et le SHA de l'archive. Le contrôle utilise le même runner et le lecteur OCI générique : il n'est pas une preuve source-vers-binaire ni une vérification inter-runner. Son reçu garde `authorizes_exception=false`, `product_qualified=false` et `publication_authorized=false`. Le scan exact de cette branche et celui du `main` précédent `2eac766` ont refusé **30 groupes High/30 bloqueurs** ; aucun autre groupe n'a été requalifié ici. La CI exacte du nouveau `main` `c3a8424` a refusé un contrat source P1G à cause d'un numéro de ligne obsolète, avant navigateur ; son scan est encore à venir. Aucune image publiée.

## Relevé du 9 décembre 2026, 19:20 UTC

Le [run `main` `206aa07` #48381867062](https://github.com/pamolive/PamOlive-Platform/actions/runs/48381867062) a refusé le manifeste source P1G après modification de `config/settings.py` par #152. La [PR #153](https://github.com/pamolive/PamOlive-Platform/pull/153) actualise uniquement l'empreinte courante et la décision `is_secret:false` de ce condensat public ; la capture OS historique garde son ancienne empreinte. Les deux scans de secrets de la PR ont réussi et la CI du nouveau `main` `eff3b0c` a passé le premier contrôle P1G. Sa validation fonctionnelle est en cours et son scan d'image suivra ; aucune publication n'est autorisée.

## Relevé du 9 décembre 2026, 19:06 UTC

La [PR #152](https://github.com/pamolive/PamOlive-Platform/pull/152) a passé deux fois le scénario HA complet à deux nœuds/partition et ses tests PostgreSQL dédiés ; elle est fusionnée dans `main` à `206aa07`, dont la CI exacte reste en cours. Le délai serveur de 3 secondes s'applique seulement au mode HA explicite ; les déploiements devront garantir une configuration homogène et revoir les transactions légitimes inactives. Les attestations des deux paquets Expat du [run #48376641584](https://github.com/pamolive/PamOlive-Platform/actions/runs/48376641584) ont été vérifiées indépendamment, sans autorité d'exception ou de publication. Le scan image continue de refuser **30 groupes High bloquants** ; aucun artefact n'est publié.

## Relevé du 9 décembre 2026, 18:48 UTC

La [PR #150](https://github.com/pamolive/PamOlive-Platform/pull/150) corrige l'import des scripts Expat sous `-I -S -B`, sans supprimer l'isolation. Le [run exact #48376641584](https://github.com/pamolive/PamOlive-Platform/actions/runs/48376641584) a réussi les quatre jobs, dont la signature et la vérification internes des deux sujets `.deb`. Ce reçu atteste l'observation d'octets par le workflow ; il ne prouve ni causalité source vers binaire ni qualification de l'image. Le scan de l'image du `main` exact précédent `1c4699c` garde **30 groupes High bloquants** et aucune publication. La candidate HA [#152](https://github.com/pamolive/PamOlive-Platform/pull/152) reste en CI PostgreSQL ; son contrôle des secrets est vert après correction de seules métadonnées de lignes revues.

## Relevé du 9 décembre 2026, 17:54 UTC

Le [run Expat exact #48364833505](https://github.com/pamolive/PamOlive-Platform/actions/runs/48364833505) a réussi les trois jobs de construction/comparaison, puis échoué avant toute signature des sujets `.deb` : `ModuleNotFoundError` sous `python3 -I -S -B`. La [PR #150](https://github.com/pamolive/PamOlive-Platform/pull/150) garde ce mode isolé et ajoute un chemin d'import limité au répertoire des scripts suivis ; 21 tests ciblés et Ruff passent localement, un test de permissions Linux est ignoré sur Windows, et la CI de PR reste à terminer. Ni ce diagnostic ni son correctif n'accordent d'exception de scan ou d'autorité de qualification produit.

## Relevé du 9 décembre 2026, 17:45 UTC

`main` est à `1c4699c2a09dc7e0c4ea6c78ee9685e7ef22e77e`. Le run exact précédent `4beb2fa` a échoué sur le navigateur SSH synthétique et sur la partition de base HA, avant le scan de l'image. Le diagnostic HA a observé deux transactions PostgreSQL inactives bloquant deux requêtes par verrou `transactionid` pendant le timeout de 15,016 s du nœud B. L'origine des transactions et la cause de la demande d'accès absente en P1G restent à établir. La nouvelle attestation Expat de #148 ne porte que sur les deux `.deb` observés ; elle ne qualifie ni l'image, ni une exception, ni une publication. Le [run Expat manuel exact](https://github.com/pamolive/PamOlive-Platform/actions/runs/48364833505) est en cours. Les relevés ci-dessous sont historiques.

## Relevé du 9 décembre 2026, 17:20 UTC

`main` est à `4beb2faba6a9771f6dbf4f6659ebaa161c494961`. La [CI de ce SHA](https://github.com/pamolive/PamOlive-Platform/actions/runs/48358992265) est en cours ; son scan d'image exact n'a pas encore rendu de verdict. Le [scan du main précédent](https://github.com/pamolive/PamOlive-Platform/actions/runs/48349378028) est resté bloquant malgré les contrôles fonctionnels réussis. La PR #146 scelle les octets du contexte de build Expat mais ne prouve pas encore la causalité source vers binaire ni la qualification de l'archive OCI. Aucune exception, baisse de seuil ou publication d'image n'a été accordée. Le constat HA reste à diagnostiquer ; la PR #145 ajoute une collecte bornée lors du timeout sans déclarer la cause résolue. Les relevés ci-dessous sont historiques.

## État courant — 9 décembre 2026

Le dernier commit de code de `main` est `422f256`, suivi de la fusion documentaire #133 à `0876143`. Le [run exact du code](https://github.com/pamolive/PamOlive-Platform/actions/runs/48204048778) a passé les contrôles fonctionnels et d'exploitation, mais son scan d'image a refusé **29 groupes High** (267 correspondances OS brutes, zéro correspondance compilée). Sept groupes sont associés à Expat ; son reçu produit garde `fixed4_admitted=false`, `source_to_binary_proved=false` et `product_qualified=false`. La réussite du [laboratoire Expat indépendant](https://github.com/pamolive/PamOlive-Platform/actions/runs/48200810278) ne lève pas ce refus produit. Aucun seuil, exception ou contrôle n'a été affaibli ; aucune image n'est publiée. Les constats ci-dessous restent des relevés historiques et ne remplacent pas le scan actuel.

## Relevé historique — 8 décembre 2026

Le dernier commit applicatif testé de `main` est
`f3d5740355a5648664b8aa0af52b28967f91c1ae`. La fusion documentaire
#129 ne modifie pas ce code.
Les changements ciblés #127 et #128 ont passé leurs suites PostgreSQL et
leurs revues indépendantes sur branches. La [CI du SHA de fusion exact](https://github.com/pamolive/PamOlive-Platform/actions/runs/48176741320)
a passé sécurité, PostgreSQL/P0, annuaire et navigateur synthétique ; le scan
de son image indique `passed=false`, `all_findings_clear=false` et
29 bloqueurs. Aucune image
n'est admise à la publication ou au NAS. Les constats ci-dessous portent sur
la photographie historique #119 ; ils ne sont pas un triage du scan actuel.
L'API GitHub du 8 décembre ne rapporte ni protection classique ni ruleset
sur `main` ; cette absence reste un risque de gouvernance de livraison.

## Portée et preuves

Ce relevé porte sur le dépôt `pamolive/PamOlive-Platform`, `main`
`35322327567f141c07fce29c1059bf019605ba48` et la PR #119 en brouillon,
tête `f47e656568abba1a262175ebe0ce10f5ce0aa96a`. Le [run CI de la PR
#119](https://github.com/pamolive/PamOlive-Platform/actions/runs/47601928560)
teste le merge synthétique `4b98409a594e1e244d1e6d32cc842e6c5e147c2f` avec #118.
Il ne qualifie pas encore un merge avec `main`.

Les constats ci-dessous utilisent les reçus du run, les fichiers de la branche et
la revue contradictoire du diff. Ils ne constituent pas un pentest humain, une
qualification de fournisseur réel ou une vérification d'installation Synology.

## Bloqueurs et risques à suivre

| ID | Niveau et état | Preuve | Action requise |
| --- | --- | --- | --- |
| SC-01 | **Bloquant publication / fusion** : 26 groupes High OS non triés dans l'image exacte ; 73 correspondances High brutes, zéro correspondance High compilée. | [Artefact du scan exact](https://github.com/pamolive/PamOlive-Platform/actions/runs/47601928560/artifacts/15968563001), `policy-result.json` : `passed=false`, `all_findings_clear=false`, 26 bloqueurs `untriaged_high`. Paquets source : Expat 7, util-linux 4, SQLite 3, ACL 2, GCC 2, Perl 2, et un chacun pour cyrus-sasl2, glibc, Kerberos, libx11, libxrender et ncurses. | Qualifier chaque couple paquet/CVE sur l'image exacte, appliquer les corrections maintenables ou une décision VEX spécifique et indépendante lorsque justifiée. Garder le scan obligatoire. Ne pas publier l'image en l'état. |
| SC-02 | **P2 à investiguer**, avec élévation possible si reproduit : écriture B expirée pendant la partition de la base du nœud A. | Le [run `47601250733`](https://github.com/pamolive/PamOlive-Platform/actions/runs/47601250733) a échoué à l'étape HA sur un `TimeoutError` client après 15 s, alors que les lectures de B réussissaient. Deux exécutions HA sur le SHA final `f47e656` ont ensuite réussi (PR et push). L'état de l'événement au timeout n'a pas été conservé dans les preuves publiques. | Reproduire sur PostgreSQL synthétique avec un verrou A maintenu pendant la coupure ; collecter uniquement catégories d'attente, âge de transaction, nombre de bloqueurs, état de l'événement, audit et reçu. Examiner la limite serveur de transaction abandonnée si le verrou est confirmé. Ne pas augmenter le délai de la sonde ni désactiver la partition pour obtenir un vert. |
| SC-03 | **Risque de gouvernance avant fusion** : l'API GitHub ne rapporte ni protection classique ni ruleset de `main`. | Vérification de l'API GitHub au 6 décembre 2026 : protection classique absente et liste des rulesets vide. La PR #119 est techniquement fusionnable mais `UNSTABLE` et reste en brouillon. | Préparer une protection qui exige revue et contrôles applicables sur le merge exact, sans contournement administrateur ; valider ses effets sur les PR existantes avant activation. Aucune fusion ne doit dépendre de la seule possibilité technique de cliquer sur Merge. |
| SC-04 | **Limite de qualification**, pas un défaut produit démontré : les parcours SCIM/SSH/RDP sont synthétiques. | Reçu navigateur du [run final](https://github.com/pamolive/PamOlive-Platform/actions/runs/47601928560) : 4 SCIM, 4 SSH et 1 RDP, zéro échec/erreur/skip, bases de test supprimées et OID initial préservé ; `full_P1G_qualified=false`. | Tester les contrats d'intégration et l'exploitation dans des laboratoires explicitement autorisés avant toute affirmation de compatibilité fournisseur, d'architecture HA multi-hôte ou de disponibilité de production. |

## Contrôles qui ont passé sur le SHA final

- Sécurité, contrats source, bibliothèques P2 installées, vérificateur PAM public et
  runtime Vault installé : jobs verts. Le scan d'image SC-01 reste bloquant.
- PostgreSQL : **1 825 tests, 42 ignorés, zéro échec ou erreur**. Annuaire :
  **139 tests réussis**. Les tests ignorés ne sont pas comptés comme réussis.
- Neuf parcours navigateur synthétiques réussis sur le même SHA, avec suppression
  des bases de test. L'isolation des organisations et les refus de destination
  sont exercés dans ces fixtures ; leur portée reste celle de ces scénarios.
- Build de l'image, protocoles natifs SSH/RDP, restauration restreinte,
  migration historique, Compose et rattachement SBOM ont passé leurs étapes.
  Ces réussites ne transforment pas l'image refusée en artefact publiable.

Les preuves P0-1 à P0-4 ne sont pas requalifiées globalement par ce seul relevé.
Leur conservation est couverte par la suite PostgreSQL applicable ; une revue de
chaque exigence P0 reste nécessaire avant une revendication de production.

Le constat local ajouté au vérificateur de scan ne porte que sur les noms
littéraux des membres TAR pour deux modules Perl. Il ne résout pas les liens
symboliques et ne prouve pas l'absence de code au runtime. Il ne décide aucune
exception VEX et n'enlève aucun des 26 groupes bloquants ; son reçu doit encore
être produit par la CI sur l'archive exacte.

## Relevé plus récent — PR #119, tête `92f6827`, 6 décembre 2026

La [CI #47614383971](https://github.com/pamolive/PamOlive-Platform/actions/runs/47614383971) du dernier SHA passe les jobs sécurité, contrats source, bibliothèques installées et navigateur. **1 840 tests PostgreSQL** ont été exécutés, dont **42 ignorés**, zéro échec/erreur ; **139 tests d'annuaire** passent. Les reçus navigateur enregistrent **1 UI, 4 SSH, 1 RDP et 4 SCIM** sans échec, erreur ou skip. HA avec partition, restauration restreinte, migration historique, Compose et rattachement SBOM ont passé. Ces preuves restent synthétiques ; `full_P1G_qualified=false`.

Le [scan exact de cette tête](https://github.com/pamolive/PamOlive-Platform/actions/runs/47614383971/artifacts/15973917789) refuse toujours **26 groupes High OS**, 73 correspondances High brutes, zéro High compilé. L'archive est `d7449d8935449ec2882cc363402caffa47554df74e5c79cce65cc6aa5e1b2e36`. Trois reçus Expat y sont liés, mais `fixed4_admitted=false` et `product_qualified=false` : leur présence ne prouve pas la provenance source→binaire et n'autorise aucune exception. SC-01 demeure bloquant ; les autres constats ci-dessus ne sont pas levés par ce run.

La revue indépendante des trois CVE SQLite ([119373](https://security-tracker.debian.org/tracker/CVE-2026-119373), [119374](https://security-tracker.debian.org/tracker/CVE-2026-119374), [119379](https://security-tracker.debian.org/tracker/CVE-2026-119379)) trouve `libsqlite3-0 3.46.1-7+deb13u2` dans l'image. Le démarrage serveur impose PostgreSQL, mais les artefacts ne prouvent ni l'absence d'autres chemins SQLite ni l'inapplicabilité des conditions de chaque CVE. Un paquet trixie maintenu ou une preuve par CVE sur l'image exacte reste nécessaire ; copier un paquet forky/sid sans qualification ABI n'est pas accepté. Voir aussi les [CVE SQLite amont](https://www.sqlite.org/cves.html).

Pour Expat, les trois CVE [141595](https://security-tracker.debian.org/tracker/CVE-2026-141595), [141596](https://security-tracker.debian.org/tracker/CVE-2026-141596) et [137992](https://security-tracker.debian.org/tracker/CVE-2026-137992) restent bloquées sur `libexpat1 2.10.0-1+pamolive2`. Les corrections sont fusionnées [en amont](https://github.com/libexpat/libexpat/pull/1535), mais aucune version publiée ou paquet Debian corrigé n'était disponible au relevé. Un backport exigerait patches épinglés, tests adverses sous sanitizers, compatibilité ABI et preuve du binaire exact. Aucune disposition VEX n'est acquise.

La revue de l'[image runtime](../../Dockerfile) relie Cairo/Pango et guacd aux paquets X11/Xrender ; la [dépendance Debian de libcairo2](https://packages.debian.org/stable/libs/libcairo2) explique leur présence. Une séparation Core/broker réduirait l'exposition du Core, mais les images des deux composants devraient être scannées et le protocole guacd transporterait des identifiants de cible sur un nouveau canal à authentifier et chiffrer. Cette architecture ne supprime pas automatiquement les High du broker ni ceux de SQLite, Perl, ACL ou ncurses. Aucun changement de packaging n'a été effectué sur cette base.

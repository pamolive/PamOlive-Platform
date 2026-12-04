# Sauvegarde et qualification de restauration

## Périmètre

Le conteneur applicatif reste unique. Le qualificateur utilise ponctuellement la même image comme client Python, sans Web, worker, moteur natif ni port publié. Il travaille avec les outils de la version PostgreSQL du serveur, puis retire sa base de test et son rôle temporaire. **Il ne remplace jamais la base en service et ne supprime jamais l'archive source.**

Cette première intégration d'exploitation cible PostgreSQL dans un conteneur Docker accessible à l'administrateur, comme sur le NAS. Le runtime PAM-olive reste compatible avec PostgreSQL sur un serveur distinct, y compris natif. Un PostgreSQL natif ou managé nécessite encore l'adaptation du transport administratif du qualificateur ; il ne faut pas ajouter une base Docker uniquement pour contourner cette limite.

Prérequis sur l'hôte d'administration : Python 3.8+, Docker Compose et un accès Docker autorisé. Django et les bibliothèques applicatives restent dans l'image. Le rôle applicatif n'a pas besoin de `CREATEDB` : seul le client administratif local crée le rôle et la copie temporaires.

## Ce qui est conservé et contrôlé

- Archive PostgreSQL au format custom, empreinte SHA-256 et source jamais écrasée.
- Manifeste de tous les modèles Django gérés, y compris les tables implicites de relations plusieurs-à-plusieurs et le journal des migrations. Les valeurs ne sont pas publiées : seules les empreintes et les quantités sortent du vérificateur.
- Pour une nouvelle sauvegarde, manifeste et `pg_dump` lisent **le même instantané PostgreSQL exporté**. L'application peut rester ouverte ; ne pas exécuter de migration pendant cette opération.
- Migration en attente ou migration appliquée absente de l'image : refus. Il faut conserver l'image et les paquets correspondant à la sauvegarde, pas seulement le code actuel du noyau.
- Chaînes d'audit par organisation, signatures des attestations/votes présents, reçus de provenance V8 des nouvelles observations, vérification V7 des évaluations historiques, déchiffrement des facteurs MFA, tokens de connecteurs, secrets de cibles et blocs de captures.
- Ordre, tailles, empreintes HMAC et fin scellée des captures. Une capture en cours au point de sauvegarde reste un préfixe non scellé, signalé comme tel ; elle n'est pas inventée comme complète.
- Garde PostgreSQL append-only exercée sur la copie dans une transaction annulée. Une erreur de permission ou un mode lecture seule ne compte pas comme la preuve que ce trigger fonctionne.
- Refus réel d'un mauvais mot de passe depuis le réseau applicatif, avant de charger les données, et refus d'une mauvaise clé de chiffrement après restauration.

Les identifiants de séquences, rôles globaux, propriétaires et ACL ne constituent pas un manifeste Django. `pg_dump` conserve les séquences dans l'archive ; la copie de qualification reçoit volontairement un autre propriétaire et aucune ACL d'origine. Ce contrôle n'est pas une certification des objets SQL externes aux modèles chargés, d'une sauvegarde physique/PITR ou de toute l'infrastructure.

## Protection des fichiers et des copies

P1-D ajoute la vérification des demandes et décisions d'exception Governance : signatures et ancres, tenants, acteur/MFA historiques, ordre et cardinalité des décisions, période et absence de preuve orpheline. Le compteur `governance_exception_proofs_checked` indique le nombre réellement présent, y compris zéro. Cette vérification ne réactive aucune autorité. Les attestations utilisent `PAMOLIVE_ENCRYPTION_KEY`, dont la valeur exacte doit être conservée ; le trousseau V7/V8 ne remplace pas cette clé. Le downgrade du registre peuplé est refusé.

L'archive, les clés de l'installation et les éventuels diagnostics sont sensibles. Utiliser un répertoire privé, hors du dépôt, du contexte Docker et de tout partage Web. Sur Linux/NAS, dossiers 700 et fichiers 600 ; sur Windows, vérifier les ACL NTFS : le mode POSIX ne suffit pas à prouver cette protection. Sur Synology, enlever les ACL héritées du **nouveau répertoire de rapport privé**, sans modifier les ACL d'un partage existant.

Les clés ne sont pas dans le dump : conserver `SECRET_KEY`, `PAMOLIVE_ENCRYPTION_KEY` et les paramètres nécessaires dans une sauvegarde séparée, protégée et restaurable. Un compagnon chiffré lié au SHA-256 de l'archive permet de vérifier la clé choisie. Pour une archive ancienne, ce compagnon créé au moment du test ne prouve pas à lui seul quelle clé était utilisée autrefois ; les valeurs chiffrées et signatures réellement présentes fournissent cette preuve. Le rapport indique leur nombre, y compris zéro.

Les reçus P0-4 sont scellés avec une clé d'installation identifiée. Après rotation de `SECRET_KEY`, conserver les anciennes clés dans `PAMOLIVE_EVIDENCE_VERIFICATION_KEYS` (tableau JSON fourni par variable d'environnement) pendant toute la durée de vérification des reçus V8, des évaluations V7, des preuves historiques de possession de certificat et de la chaîne signée TeamViewer ; protéger ce trousseau comme la clé active. La création de nouvelles preuves continue d'utiliser uniquement la clé active et les formats historiques ne sont pas modifiés. Ce trousseau est réservé aux preuves et ne réactive pas les anciennes signatures de session Django. Conserver séparément la clé de chiffrement nécessaire à la lecture des secrets et notes TeamViewer : le trousseau de vérification ne les déchiffre pas. Le qualificateur vérifie chaque reçu V8 et refuse une observation non historique dépourvue de reçu. Il vérifie aussi les preuves de possession de certificat et la chaîne TeamViewer, y compris les liens historiques signés. Les anciennes observations restent `legacy_unknown` et leurs évaluations V7 sont vérifiées séparément ; une restauration ne peut pas recréer un événement authentique jadis écarté par collision.

Une clé de chiffrement explicite doit contenir au moins 40 caractères imprimables et ne peut pas être composée uniquement d’espaces. Seule l’absence de la variable déclenche le repli sur `SECRET_KEY`. Conserver la valeur exacte des clés valides, y compris leurs espaces éventuels.

Une ancienne `SECRET_KEY` courte, admise par une version antérieure, peut être conservée dans le trousseau de **vérification seulement** pour lire les preuves déjà signées. Elle ne signe aucune nouvelle preuve ; sa faible entropie historique ne peut pas être réparée rétroactivement. Les clés de chiffrement P0-1 conservent leur validation stricte.

Pour une archive créée avec une clé désormais refusée, conserver l’archive d’origine et la configuration exacte. Restaurer une copie dans un environnement hors ligne, avec l’image historique correspondante, sans portail ni worker. Traiter ensuite la migration des données chiffrées et le renouvellement des secrets exposés dans une opération contrôlée avant la remise en service. Si la clé d’origine était vide, les HMAC produits avec cette clé restent des preuves de provenance non fiable. Remplacer la variable ou la supprimer change la clé de lecture.

Le rôle de restauration a un mot de passe aléatoire, aucun privilège administrateur et aucune appartenance à un autre rôle. Le code ne lui accorde aucun droit sur les bases existantes ; il devient propriétaire de sa seule copie. `PUBLIC` n'a pas accès à cette copie. Le mot de passe temporaire n'est jamais placé dans les arguments d'un processus. Aucun rôle de l'application en service n'est désactivé ou modifié.

Ne restaurer que des archives de confiance. [PostgreSQL rappelle qu'une restauration exécute du SQL issu de la source](https://www.postgresql.org/docs/17/app-pgrestore.html) ; un compte limité réduit le périmètre mais ne transforme pas une archive arbitraire en code sûr.

## Nouvelle sauvegarde avec test complet

Depuis la racine du dépôt, avec un répertoire privé **déjà créé** pour l'archive et un répertoire de rapport **qui n'existe pas encore** :

```sh
python3 -m deploy.check_restore \
  --docker /usr/local/bin/docker \
  --postgres-container pam-olive-postgres-1 \
  --database-network pam-olive_internal \
  --application-image pamolive-platform-web \
  --application-env /volume1/docker/pamolive-platform/.env \
  --source-database pamolive_platform \
  --archive /volume1/docker/pamolive-platform-backups/nouvelle-sauvegarde.dump \
  --report-directory /volume1/docker/pamolive-platform-backups/nouveau-rapport
```

Ce sont les noms de l'installation NAS de référence, pas des valeurs universelles. Sur une autre installation, remplacer le conteneur PostgreSQL, le réseau, l'image, le nom exact de la base et les chemins. Sous Linux/macOS avec Docker dans le PATH, omettre `--docker /usr/local/bin/docker`. Sous Windows, utiliser `py -m deploy.check_restore`, des chemins privés Windows et écrire la commande sur une seule ligne ou utiliser les continuations PowerShell. Ne pas rediriger une sortie binaire `pg_dump` avec `>` dans une ancienne version de PowerShell : le programme écrit lui-même le flux binaire sans conversion de texte.

L'outil refuse d'écraser une archive ou un rapport existant. Il utilise les options [de dump PostgreSQL](https://www.postgresql.org/docs/17/app-pgdump.html) et ne démarre ni migrations ni tâches métier sur la source. Un échec laisse éventuellement une archive partielle privée : elle ne doit pas être considérée comme qualifiée.

## Tester une archive existante

Reprendre la commande précédente, **sans** `--source-database`, et fournir l'archive existante. Ajouter `--expected-manifest /chemin/prive/manifest.json` si le manifeste correspondant est disponible. Aucun manifeste n'est déduit de la base actuelle, qui a pu évoluer depuis la sauvegarde.

Les anciens manifestes `pamolive-preservation/1` sont acceptés explicitement comme contrôles partiels : le rapport porte `full_managed_model_manifest: false`. Ils ne deviennent pas rétroactivement des inventaires complets des relations implicites. Sans manifeste, le contrôle restaure l'archive et vérifie les preuves disponibles, mais ne revendique aucune comparaison de données à une référence indépendante.

## Rapport et nettoyage

Le résultat ne contient ni mots de passe, ni secrets déchiffrés. `report.json`, `key-check.json`, le nouveau `manifest.json` éventuel et les diagnostics restent dans le répertoire privé. Contrôler `result`, les quantités vérifiées, les refus de mauvaise clé/mauvais mot de passe et les deux indicateurs de retrait de copie/rôle.

Avant suppression, l'outil vérifie les OID, le propriétaire et l'absence de session dans les seuls objets qu'il a créés. Il n'utilise ni `--clean`, ni `--create`, ni `DROP OWNED`, ni terminaison forcée des connexions. Si une identité a changé ou qu'une session est encore active, il garde la copie pour inspection ; une expiration d'observation n'autorise pas un deuxième test ou une suppression aveugle. La copie sensible est rendue non connectable par son rôle quand son identité a pu être vérifiée.

La CI ajoute un corpus synthétique contenant des facteurs MFA, un compteur anti-rejeu, un hash de récupération, une appartenance M2M, un token SCIM, un secret de cible, des attestations/votes signés et une capture chiffrée scellée. Elle exige des valeurs réellement présentes ; une base presque vide ne suffit pas à qualifier ces chemins.

Elle injecte aussi une écriture dans la source **après** le manifeste et **avant** le dump. Cette écriture doit être présente en source mais absente de la copie restaurée, qui doit correspondre au manifeste du point de sauvegarde. Retirer l'import de l'instantané ferait échouer cette porte.

## Reprise physique à un point nommé

Une reprise à un point dans le temps utilise une sauvegarde physique du cluster et ses journaux WAL. Consigner la version majeure de PostgreSQL, l’identité du cluster, la timeline source et le point retenu. Conserver hors du cluster les empreintes des sauvegardes, les clés applicatives et les références aux preuves attendues. [Documentation PostgreSQL](https://www.postgresql.org/docs/17/continuous-archiving.html)

1. Préparer un nouveau répertoire de données isolé du trafic, des workers et des connecteurs. Vérifier la copie physique et les WAL requis par son manifeste avec `pg_verifybackup --wal-directory`, dans la version majeure correspondante. Un écart d’empreinte impose de reprendre une copie vérifiée avant tout démarrage.
2. Vérifier que les WAL sont disponibles jusqu’au point choisi sur la bonne timeline. La réussite de `pg_verifybackup` couvre la plage requise par la sauvegarde de base. Le point demandé peut dépendre de segments ultérieurs. [Périmètre du vérificateur PostgreSQL](https://www.postgresql.org/docs/17/app-pgverifybackup.html)
3. Démarrer le clone avec la cible de reprise déclarée et `recovery_target_action = 'pause'`. Vérifier en lecture seule le LSN atteint, l’empreinte de l’état attendu et la chaîne d’audit. Si PostgreSQL s’arrête avant d’atteindre la cible, maintenir la copie hors trafic et rétablir les segments nécessaires avant une nouvelle tentative.
4. Après validation du point, contrôler le clone promu sur sa nouvelle timeline en laboratoire. Le test du garde d’audit qui nécessite un accès en écriture s’exécute sur cette copie isolée avec son rôle de qualification restreint. Réconcilier séparément les révocations et les états externes avant toute remise en service. [Reprise PAM](pam-trust-operations.md) · [Enveloppes Vault](adr-020-isolated-vault-envelope.md) · [Témoin indépendant](adr-026-independent-usage-anchor.md)

## Ce succès n'autorise pas une bascule automatique

Le rapport de `deploy.check_restore` indique toujours `safe_to_serve: false`. La vérification est **hors ligne**. Une copie restaurée peut ressusciter des sessions, tickets, codes de récupération, autorisations ou tâches qui ont été révoqués après la sauvegarde.

Pour P0-3, conserver les enveloppes publiques successives du registre et les anciennes clés publiques avec leurs dates de révocation. Le vérificateur de restauration contrôle aussi les preuves WebAuthn consommées, leurs registres historiques et les mandats associés. Il ne réactive aucune autorité : le checkpoint courant reste géré et signé hors de la sauvegarde applicative par le témoin indépendant. Toute différence de génération, de révision ou d’empreinte bloque le PAM live. Voir [la procédure de confiance et de reprise](pam-trust-operations.md).

Une reprise réelle exige encore un protocole validé : fencing des anciens nœuds et de l'ancienne base, traitement des sessions/tickets et preuves anti-rejeu, revalidation des connecteurs et cibles, réconciliation des effets externes, contrôle des clés, puis remise en service autorisée. Ne pas exposer directement la copie, relancer des workers ou effectuer une rotation destructive des clés pour « faire marcher » la lecture. La qualification de restauration ne remplace pas les tests de charge, de failover PostgreSQL, de deux VM ou de reprise métier.

Pour P0-4, rapprocher aussi les générations de justificatifs de collecteurs, les derniers reçus V8 et les conflits avec un point de contrôle extérieur à la sauvegarde avant de reprendre l'ingestion. Une archive peut restaurer un ancien jeton encore chiffré ou un état de révocation périmé ; la validité cryptographique d'un reçu historique ne réactive pas ce jeton. Les identifiants d'événements source ne doivent pas être rejoués vers un autre collecteur. Le qualificateur local ne remplace pas ce contrôle externe.

## Fermeture des connexions et drainage de la copie synthétique

Le contrôle applicatif ferme explicitement toutes ses connexions Django avant
de publier un succès. Le protocole de snapshot et les vérifications de données,
preuves historiques, clés, ACL et protections P0 restent conservés.

La suppression reste limitée à la base et au rôle temporaires créés par le
contrôle. Le rôle est scellé NOLOGIN/PASSWORD NULL ; les OID, le propriétaire et
l'état scellé sont revérifiés pendant le drainage. Vingt observations au maximum
et un budget de trois secondes permettent une fermeture normale des sessions.
Deux observations nulles séparées par une vérification d'identité sont requises.
Une observation, même nulle, reçue après l'échéance refuse la suppression et
conserve la copie. Il n'y a ni terminaison forcée, ni élargissement du périmètre.
Un appel SQL déjà engagé n'est pas interrompu par ce budget : le refus est
appliqué à son retour. Ce contrôle n'est pas un superviseur absolu du transport.

Le résultat positif CI n'est écrit qu'après nettoyage réussi de la copie et
de la source synthétique. Un échec de nettoyage reste fatal sans masquer
l'échec principal. Une copie conservée est un résultat refusé, jamais un succès.

La revue indépendante de la révision R2 a passé 25 tests auteur et dix cas
adverses sur doublures, sans IO externe ni skip. Elle a reproduit puis fermé
le défaut R1 qui acceptait un zéro tardif. Les tests PostgreSQL complets restent
obligatoires dans la CI ; les tests purs ne prouvent pas la fermeture réelle.
Le run historique 43823595128 a retenu une copie pour session encore active,
sans exposer l'identité ni la cause de cette session. Cette correction ne
prétend pas avoir établi cette cause et attend une nouvelle restauration réelle.

## Extension du corpus historique et reçu public CI

Le run f66dc73 /43847896368 a réellement restauré une copie PostgreSQL :106
modèles,15 valeurs chiffrées,75 preuves signées,3 reçus de provenance et une
capture scellée. Il ne contenait toutefois aucun registre de confiance PAM ni
preuve d'exception Governance vérifiés. Son succès limité reste historique ;
il ne qualifie pas ces chemins absents.

Le nouveau corpus utilise uniquement une base synthétique fraîche et vide. Il
insère une observation et une évaluation V7 avec les modèles historiques avant
les migrations de provenance, puis applique toutes les migrations et exige la
conservation des octets/signatures. Il ne crée jamais legacy_unknown après V8,
ne désactive aucun trigger et refuse une source déjà peuplée.

Le corpus ajoute un registre PAM historique et au moins deux autorisations
personnelles réellement vérifiées, ainsi que trois preuves d'exception
Governance. Les ancrages publics sont capturés avant le dump, hors de la base
restaurée ; aucun checkpoint courant ni clé privée n'est repris pour réarmer
le PAM live. La restauration exige toujours un checkpoint actuel indépendant.
Les quatre tests dédiés PostgreSQL du corpus ont passé ; la vérification
complète de ces preuves après dump/restore reste à recevoir.

Le mode CI exige des compteurs minimaux de preuves réellement vérifiées, et un
retrait confirmé de la source synthétique. Le rapport public est écrit seulement
après le nettoyage de la copie, du rôle, de la source et des deux fichiers env.
Son schéma fermé ne contient que booléens, compteurs, temps et empreintes publiques.
Le fichier est exclusif, borné à16Kio, mode0600 ; ni dump, ni compagnon de clés,
ni environnement, ni sortie brute ne sont copiés vers les artefacts.

Le fichier seul ne vaut jamais qualification : la réception doit le lier aux
sources et à l'image exactes, ainsi qu'au succès de l'étape Restore. Un fsync ou
une écriture échouée reste fatal mais peut laisser un fichier complet ou partiel ;
aucune atomicité ou durabilité du stockage n'est revendiquée. Le job global peut
encore échouer lors du scan strict suivant. safe_to_serve reste false, sans
autorisation de reprise, de production, de NAS ou de session réelle.

### Réception PostgreSQL et intégration du snapshot image

Le run [43870177687](https://github.com/pamolive/PamOlive-Platform/actions/runs/43870177687)
a exécuté les quatre tests dédiés du corpus sur PostgreSQL :4 tests,11.871s,
aucun skip. Le job image avait échoué avant dump/restore ; aucun reçu de
restauration du corpus étendu n'est transféré de ce run.

La branche restore intègre maintenant le correctif runtime75813d8 comparant
deux vues image immuables, plutôt qu'une image et les montages live du worker.
Les octets des helpers et tests restore demeurent identiques au candidatbae ;
les seuils, ancrages, vérificateurs et nettoyages restent exacts. La restauration complète du corpus étendu est maintenant reçue au run5ee62e4,
sous réserve de la réception indépendante du rapport et de ses liens image/source.
Les scans stricts restent bloquants ; aucun réarmement PAM live ni accès NAS.

### Restauration étendue réelle et correction du répertoire de preuve

Le [run5ee62e4](https://github.com/pamolive/PamOlive-Platform/actions/runs/43891400303)
a réussi le dump/restore en12.958s :106modèles,82preuves signées,3reçus de
provenance,1observationlegacy/1évaluationV7,3preuvesGovernance,1registrePAM
et2autorisationspersonnelles,1capture scellée et1preuvecertificat. Les flags
de refus des mauvaises clés/mots de passe et d'isolation/nettoyage sont vrais ;
safe_to_serve restefalse et le PAM live exige un checkpoint courant indépendant.

Le job a ensuite refusé au mkdir exclusif de l'inventaire/SBOM : le nouveau
rapport restore avait créé son répertoire réservé. Cette intégration de chemin
était incorrecte. Le reçu va désormais dans un répertoire restore-public dédié,
créé frais en0700 et publié par son seul fichier JSON nommé. Le mkdir exclusif
du scan, les vérificateurs, les helpers restore et leurs plafonds restent exacts.
La reproduction réelle et un test du cycle des deux répertoires sont conservés.
Ce succès restore ne vaut pas succès SBOM/scan ou qualification globale ; leur
rejeu du candidat corrigé reste requis. Aucun accès NAS ni reprise de production.

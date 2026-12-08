# SCIM — preuve nécessaire pour lever un effet distant incertain

## État du contrôle

`remote_effect_unresolved` est une preuve immuable liée à une tentative d'ajout de droit. `withdrawals_ready()` refuse le transfert mover dès qu'une telle preuve existe, y compris si un retrait ultérieur a été confirmé sur la destination d'origine. Le retrait conservateur reste possible. Aucune opération de levée n'existe dans le code actuel.

Le test `test_mover_waits_after_uncertain_add_retry_then_confirmed_removal` reproduit le cas critique avec un pair HTTPS synthétique : l'ancien `PATCH` est accepté, mais la connexion est coupée sans réponse. Un retrait et une relecture négative sont ensuite confirmés. Le pair applique alors l'ancien ajout qu'il avait gardé en attente. Le transfert doit rester refusé à chacune de ces étapes. Le test modélise une perte de réponse après acceptation, **pas** un serveur SCIM qui renverrait un code d'échec tout en appliquant ensuite la requête.

## Pourquoi une relecture ne suffit pas

En l'absence de garantie supplémentaire du fournisseur, pour tout nombre fini de relectures négatives et de retraits confirmés, deux exécutions restent indiscernables depuis PamOlive : l'ancien ajout n'est plus en attente, ou il est encore en file chez le fournisseur et sera appliqué après la dernière relecture. Le protocole SCIM générique ne fournit pas à lui seul une barrière sur les requêtes acceptées dont la réponse a été perdue. Un délai, une rotation de jeton, une nouvelle URL, une approbation d'administrateur local ou une relecture négative ne prouvent donc pas cette quiescence. Un fournisseur particulier peut apporter une garantie plus forte, mais elle doit être documentée, authentifiée et testée avant de lever le marqueur.

## Contrat minimal pour une récupération future

La récupération doit être une capacité explicite par fournisseur et rester désactivée sans qualification de cette capacité. Elle demanderait, dans cet ordre :

1. Une attestation du fournisseur, obtenue par un canal authentifié indépendant du jeton SCIM utilisé pour l'écriture, qui couvre **toutes** les requêtes acceptées avant une barrière de traitement. La barrière doit garantir qu'aucune de ces requêtes ne pourra produire un effet ultérieur. Une simple réponse `GET`, un accusé de réception ou une durée de rétention supposée ne satisfait pas ce contrat.
2. Une liaison vérifiée à l'organisation, au connecteur, à l'identité stable de la destination d'origine, au compte distant, au groupe distant et aux identifiants des tentatives concernées. L'identité de destination doit être la même que celle enregistrée par les événements d'audit et la liaison P0-2. La rotation de jeton ne change pas cette identité ; le changement d'URL, de chemin, d'hôte ou d'identité cryptographique ne transfère aucun mandat.
3. Après la barrière, un nouveau retrait et une relecture confirmée, adressés uniquement à la destination d'origine avec des identifiants valables pour elle. Une destination devenue injoignable ou non vérifiable laisse le transfert bloqué.
4. Une preuve locale append-only reliant l'attestation, sa validation, la barrière et le retrait final à chaque `remote_effect_unresolved` d'origine, avec une décision de récupération distincte. Les preuves historiques et les événements de la chaîne d'audit restent inchangés. La projection d'état peut distinguer « incertitude historiquement constatée » et « récupération indépendamment attestée » ; elle ne doit jamais présenter la première comme une confirmation distante.

La validation doit se faire sous verrou avec une nouvelle lecture des tentatives, de la destination, de son identité cryptographique et des autorisations, pour écarter une rotation ou un nouveau changement concomitant. Une autre demande ou un autre compte ne peut pas réutiliser cette preuve. Des garde-fous de fréquence et un examen par une autorité de sécurité distincte des administrateurs de connecteur sont nécessaires avant toute mise à disposition.

## Décision actuelle et revue requise

Aucun fournisseur ni canal de barrière indépendante n'est qualifié dans PamOlive. **Ne pas implémenter de déblocage générique.** Le blocage existant est le résultat sûr ; l'indisponibilité du transfert est un risque résiduel explicite, à traiter par une procédure fournisseur documentée ou par une migration d'identité/destination évaluée séparément.

Avant de coder une récupération : revue contradictoire AppSec/PAM du modèle d'autorité, revue cryptographique de l'attestation et de la liaison de destination, revue Red Team des réponses retardées et des changements concurrents, puis tests PostgreSQL de concurrence, d'isolation entre organisations, de rotation et de révocation. Les tests doivent rejeter les attestations expirées, falsifiées, réutilisées, émises pour une autre destination ou insuffisantes pour couvrir toutes les tentatives.

Ce document et le test utilisent uniquement des données et serveurs synthétiques locaux. Ils ne qualifient aucun fournisseur réel.

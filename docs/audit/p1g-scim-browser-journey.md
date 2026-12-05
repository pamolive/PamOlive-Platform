# P1-G — parcours navigateur IAM/SCIM synthétique

## Portée

Ce lot qualifie un utilisateur SCIM déjà présent et son appartenance à un groupe
sur un pair HTTPS **synthétique**, lié à `127.0.0.1` et doté d'une CA éphémère.
Le connecteur, son jeton et ses correspondances sont créés par les interfaces
administratives Django de la fixture. La demande, les deux votes IAM et la
révocation du **même droit** passent par Chromium et les pages produit. Le
worker `process_changes` exécute l'adaptateur SCIM réel ; aucun état distant
n'est fabriqué en base de données pour satisfaire l'assertion.

La politique Governance publiée exige deux approbateurs pour ce droit IAM.
Après le premier vote, la fixture exige l'absence de droit local, d'opération
externe et d'effet distant. Après le second, elle exige un droit et une opération
liés au connecteur, mais aucun effet avant le worker. Le pair conserve seulement
des tuples méthode/chemin/statut, sans en-tête ni corps. Les lectures qui
entourent le PATCH démontrent l'ajout puis le retrait de `user-1` dans `group-1`.

Une première réponse PATCH `204` sans effet est simulée au retrait. Elle doit
produire une opération en reprise et une preuve **non confirmée** ; une relance
administrative explicite dans l'interface précède la confirmation distante.
L'organisation secondaire ne dispose pas du module Connectors et sa page est
refusée. Les vérifications d'isolation de la fixture navigateur restent actives.

Une source collecteur distincte envoie ensuite un événement par
`/api/v1/events/`. Le reçu V8, l'évaluation liée à la même intention et la page
Observe sont vérifiés séparément de `ExecutionEvidence`. Ce reçu atteste
l'acceptation des faits déclarés par PamOlive ; il ne certifie pas la vérité de
la télémétrie du pair SCIM. Les vues historiques PC-483/PC-991 restent un
autre jeu de données et ne servent pas à prouver ce droit.

## Qualification et limites

`run_lab.py --scim` exige la PR du même dépôt sur la branche dédiée, Linux non
root, PostgreSQL 17.12 local, une base de test fraîche et supprimée après usage,
le navigateur épinglé, le pair TLS borné et un reçu public typé. La suite pure
teste les refus de mauvais contexte CI. Les secrets éphémères, certificats
privés et diagnostics bruts restent hors artefact public.

L'arrêt du pair ferme les connexions TLS actives et attend le serveur et chaque
handler enregistré. Les attentes des threads partagent un budget de six secondes ;
`shutdown()` et le nettoyage des fichiers peuvent prolonger la durée totale.
Quatre tests de socket couvrent
une requête HTTPS normale, un corps HTTP volontairement incomplet, une poignée
TLS inachevée et un handler suspendu après la réponse. Le test du client lent
exige une fermeture effective : un simple délai d'attente ne suffit pas.

Le premier scénario ne prouve ni un fournisseur SCIM réel, ni la création ou la
désactivation d'un compte, ni une personne humaine ou un MFA matériel. Il ne
qualifie pas P1-G dans son ensemble, l'image Docker, le NAS ou la production.
La préparation des politiques et correspondances utilise le client HTTP Django
de la fixture, sans geste Chromium ; cette limite doit rester visible dans le
rapport du run. Les résultats exacts sont ceux de la CI du SHA de code, à
consigner seulement après exécution.

## Incrément suivant : arrivée et départ d'un compte absent

Le second cas repart d'un compte **absent** du pair HTTPS et sans
`AccountBinding` préparé. La demande et les deux votes passent par le
navigateur. Un administrateur avec MFA récente ouvre ensuite la page de
création SCIM, prévisualise la destination, confirme le périmètre et suit le
travail dans la page de détail. Une signature de prévisualisation modifiée
est refusée avant tout POST. Le worker réserve un seul POST, crée le compte
désactivé, le relit par nom, référence externe et identifiant distant, puis
scelle les preuves de demande, réservation et confirmation inactive.

Le test arrête le worker entre chaque effet : le groupe est confirmé pendant
que le compte reste désactivé ; une activation séparée n'est acceptée
qu'ensuite. Le départ est déclenché depuis la page de l'identité. Le compte
reste observable comme actif sur le pair avant le worker de retrait, puis la
désactivation et la suppression du groupe sont confirmées par relecture.
Le compteur POST reste à un. Une observation V8 distincte atteste seulement
la réception des faits déclarés par le collecteur synthétique.

La fixture de création est distincte de celle du compte préexistant. Elle
limite les routes, les corps, les connexions et le nombre de requêtes ; les
filtres de recherche sont masqués dans les diagnostics. Les tests de socket
couvrent notamment le refus d'un homonyme, la réponse POST perdue sans
second POST et un PATCH ignoré. Le reçu de laboratoire passe en version 2
pour exiger les deux parcours SCIM. Les tests navigateur ne remplacent pas
les tests PostgreSQL de concurrence, de changement de destination ni les
scénarios de réponse incertaine déjà présents dans la suite produit.

Le compte local et la configuration du connecteur sont préparés par la
fixture administrative avant le navigateur. Ce cas ne prouve ni une
création d'identité locale entièrement pilotée par l'interface, ni la
compatibilité d'un fournisseur SCIM réel, ni un accès effectif à une
application tierce.

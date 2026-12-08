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
rapport du run. Le reçu public de la CI du SHA de code `ae2907f` est conservé
dans le run `47589284542` : trois parcours Chromium, zéro échec, zéro erreur
et zéro test ignoré. La base de test fraîche a été supprimée, la base de départ
préservée et aucune cible réelle contactée. La suite PostgreSQL générale et les
autres contrôles restent des validations distinctes.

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

## Troisième incrément : mobilité entre deux groupes distincts

Le nouveau cas part d'un utilisateur distant synthétique déjà présent, sans
appartenance. Deux rôles métier sont publiés par le client administratif de la
fixture et liés à deux groupes différents du **même** connecteur. La demande
de rôle initial, la décision de mobilité indépendante et les deux votes IAM
passent par Chromium. Le worker confirme l'ajout du groupe ancien par lecture
après écriture ; `MoveGrant` rattache ce droit à la décision métier.

Une seconde demande omet l'ancien rôle et choisit le nouveau. Sa décision
retire le droit local et met en attente le retrait distant. Une tentative de
vote IAM sur le nouveau droit est refusée : la redirection HTTP seule ne vaut
pas preuve de refus, donc le test inspecte le message et l'absence de vote,
de droit et d'opération nouvelle. Le premier PATCH de retrait répond sans
changer le groupe : la preuve doit rester non confirmée et un second vote
reste refusé. Une reprise administrative depuis l'interface précède la
relecture confirmée du retrait. Alors seulement deux votes IAM permettent
au worker d'ajouter et de relire le nouveau groupe.

Les assertions portent sur les groupes `group-old` et `group-new`, les
séquences des quatre effets distants (ajout ancien, retrait ancien, ajout
nouveau, retrait nouveau après recertification), leurs `ExecutionEvidence`,
les événements d'audit et la chaîne vérifiée. Le test tente aussi, depuis une
session de l'autre organisation, de lire et de poster les décisions de
mobilité et d'accès ; ces requêtes doivent être refusées sans effet distant.
Le pair rejette et compte tout POST : ce scénario de mobilité ne crée aucun
compte, et aucun jeton ni corps de requête n'est conservé dans ses journaux.

Le reçu de laboratoire v3 exige les trois parcours SCIM et une marque de
mobilité distincte. Le run `47589284542` confirme ces quatre faits sur le
SHA `ae2907f`, avec trois tests passés sur Chromium et PostgreSQL local.
Ce cas ne teste ni la concurrence d'un vrai fournisseur, ni un
changement de destination, ni l'indépendance d'humains réels. Les rôles et
correspondances sont préparés par la fixture administrative, pas publiés par
Chromium. Les tests produit de destination, de concurrence et d'isolation
restent nécessaires séparément.

## Quatrième incrément : changement explicite de destination

Deux pairs HTTPS jetables partagent volontairement `user-1` et `group-1`, mais
possèdent des ports, certificats et jetons distincts. Le parcours approuve un
droit sur A, puis met son retrait en attente. L'administration tente de diriger
le connecteur A vers B depuis l'interface : l'URL et le sceau de destination de
A doivent rester identiques, et B ne doit recevoir ni ancien jeton ni effet.
Le serveur B compte aussi les authentifications refusées, sans conserver
l'en-tête ni le corps des requêtes.

La nouvelle destination exige un connecteur, son test et son activation
explicites, ainsi que de nouvelles correspondances et un compte local distinct.
Une édition de A change sa révision ; le retrait historique reste bloqué
jusqu'à une nouvelle vérification de A et une relance administrée. Sa liaison
immuable doit continuer à désigner A. Après son retrait confirmé, un droit
distinct peut être approuvé et confirmé sur B. Les résultats d'exécution,
l'audit, le refus interorganisation et l'absence de fuite de jeton sont vérifiés
séparément. Des identifiants distants égaux ne constituent pas une identité de
destination égale.

Ce banc complète les tests P0-2 du service et de PostgreSQL. Il ne certifie
aucun fournisseur SCIM réel, ne transforme pas un reçu d'observation V8 en
preuve de vérité distante et ne qualifie pas l'image ou P1-G dans son ensemble.
Le [run navigateur #47595351836](https://github.com/pamolive/PamOlive-Platform/actions/runs/47595351836)
sur la tête `58145cc` a passé les quatre parcours SCIM sans échec, erreur ni
skip. Le reçu v4 confirme le changement A→B, la conservation de l'OID de la
base initiale et la suppression de la base de test. La revue indépendante
AppSec/Red Team n'a pas identifié de défaut bloquant nouveau dans cet incrément.
Le scénario couvre une nouvelle URL, un autre port et une autre autorité de
certification ; il ne teste pas le remplacement d'un certificat à URL identique.
La même CI a passé la suite PostgreSQL, les contrôles natifs, la restauration
et les migrations, puis refusé l'image exacte sur 26 groupes High OS non
triés. Cette distinction empêche de présenter le parcours SCIM validé comme
une livraison publiable.

## Cinquième incrément : refus explicite et échéance d'approbation

Deux cas Chromium supplémentaires reprennent le pair SCIM HTTPS jetable et
la demande créée par l'interface Identity 360. Dans le premier, deux
approbateurs distincts votent successivement `approve` puis `deny` depuis
l'interface. La demande termine `denied` avec ses deux décisions conservées ;
aucun droit local, travail externe, reçu d'exécution ou effet sur le pair
n'est admis. Le worker est appelé pour vérifier qu'il n'a rien à exécuter.

Dans le second, le premier vote positif est conservé, puis la **fixture de
test seule** avance la fin de la demande au-delà de l'heure courante. La
page doit indiquer l'expiration et masquer le formulaire de cette demande.
Le contrat API et son export doivent exposer la fenêtre `expired` et le
vote historique. Un second approbateur utilise un POST authentifié de même
origine avec un jeton CSRF obtenu avant l'expiration : le serveur doit
refuser le vote et laisser la décision, l'audit, le droit, le travail SCIM
et le pair inchangés. Cette mutation synthétique de l'échéance ne constitue
pas une preuve de concurrence à l'horloge ; le test de service séparé couvre
le franchissement de l'échéance pendant la validation du vote.

Le reçu de laboratoire v5 exige six parcours SCIM et les deux nouvelles
marques de refus. `full_P1G_qualified` reste faux. La qualification Linux,
Chromium et PostgreSQL du SHA de ce changement est en attente ; les tests
purs du harnais ne la remplacent pas. Le scan d'image et la publication
restent des portes distinctes.

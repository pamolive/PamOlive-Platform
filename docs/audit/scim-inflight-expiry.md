# SCIM — expiration pendant un ajout distant

## Reproduction locale

Les tests adverses emploient des serveurs SCIM HTTPS jetables, des certificats et des jetons synthétiques. Avant correction, l'expiration d'un droit entre le PATCH et `_finish()` annulait l'ajout local sans programmer de retrait. Le défaut existait après une relecture positive et après un GET 503 suivant un PATCH appliqué. Deux tests échouaient sur l'absence de retrait ; le contrôle avant écriture passait déjà.

Un troisième scénario montre qu'un retrait confirmé après la perte du worker ne prouve pas qu'une requête ancienne, déjà envoyée, ne sera pas appliquée plus tard. Avant le garde-fou, `_uncovered()` était vide et `withdrawals_ready()` autorisait le nouveau rôle. Le test exige maintenant un refus.

## Correction

- La validation juste avant POST/PATCH est conservée. Le worker suit le franchissement de cette validation : une erreur ultérieure rend l'effet distant possible, même sans relecture exploitable.
- Si l'ajout devient obsolète, une opération de relecture et retrait est créée dans la même transaction, sur les correspondances compte/groupe, le connecteur et la révision de l'ajout d'origine. Les reprises après expiration du bail et les résultats tardifs utilisent des clés d'idempotence distinctes : un retrait déjà confirmé ne masque pas un ajout encore plus tardif.
- Une configuration modifiée laisse une réconciliation **bloquée et visible** sur l'ancien connecteur. Elle ne redirige ni l'ancien jeton ni le retrait vers un nouveau connecteur. Une reprise demande la qualification de la destination d'origine.
- Toute issue d'ajout post-écriture non confirmée crée immédiatement une `ExecutionEvidence` `remote_effect_unresolved` et un événement audité, même si le droit reste encore valide. Une reprise de bail sans résultat fiable crée conservativement la même preuve. Le transfert mover refuse un nouveau rôle malgré un premier retrait confirmé. Le retrait conservateur reste exécutable.
- Le code de transport initial et l'indicateur `write_started` figurent dans les métadonnées de l'événement d'exécution. Ils décrivent une possibilité d'effet, pas une confirmation de l'état du pair.
- L'index administrateur des connecteurs affiche le nombre d'opérations portant cette preuve et les 100 plus récentes. Le détail de l'opération affiche un avertissement explicite. Ces vues restent bornées à l'organisation et ne modifient pas le verrou de sécurité.
- Le contrat transverse d'accès expose `remote_effect_unresolved` sur chaque tentative liée, dans l'interface, l'API et l'export. Le champ reste un signal d'incertitude locale ; il ne crée pas une confirmation fournisseur et disparaît de cette projection lorsque Connect est désactivé, conformément à son contrat de module.
- La chronologie Observe reprend ce signal pour les opérations de provisioning corrélées par une évaluation vérifiée. Le statut local `succeeded` reste affiché avec un avertissement distinct ; l'API et l'export conservent le booléen sans exposer la charge privée des preuves. Connect désactivé supprime ces entrées de la projection.
- Les tableaux Connecteurs et les fiches de détail Identity/Access nomment explicitement le statut « État local » ; le détail de création SCIM signale aussi les effets distants incertains. Si `succeeded` coexiste avec le marqueur, ces interfaces affichent « Traitement local terminé » au lieu de « Confirmé sur le système cible ». L'API conserve le code historique et le booléen distincts.
- Le détail d'opération conserve les identifiants, codes, horodatages et confirmations des preuves, mais ne charge ni ne rend le JSON `observed` arbitraire. Les preuves historiques restent intactes en base ; cette projection évite qu'un champ sensible ancien ou ajouté par un autre rédacteur soit affiché aux lecteurs Connecteurs.

Sans évaluation vérifiée liant l'observation à la demande, Observe ne présente pas
la tentative comme corrélée ; l'index Connecteurs reste la voie de diagnostic.

Aucune migration de schéma n'est nécessaire. Les preuves existantes ne sont ni réécrites ni reclassées. Le changement s'appuie sur les correspondances et les protections de destination P0-2 déjà migrées ; la CI PostgreSQL doit vérifier cette hypothèse.

## Limite et exploitation

SCIM ne donne pas de borne générale pour l'application d'une requête après fermeture de la connexion. Un GET négatif unique, même confirmé, ne constitue donc pas une preuve de quiescence après un crash ou une réponse incertaine. Le marqueur `remote_effect_unresolved` bloque volontairement le transfert mover. **Aucune levée automatique ni procédure opérateur de résolution indépendante n'est livrée dans cet incrément.** Ce cas doit rester en revue manuelle et la branche en brouillon jusqu'à définition et test d'une procédure de résolution. Il ne faut ni effacer le marqueur en base ni considérer le premier retrait comme une autorisation de nouveau rôle.

Les tests synthétiques ne qualifient aucun fournisseur SCIM réel. Aucun NAS, annuaire réel ou secret réel n'a été utilisé.

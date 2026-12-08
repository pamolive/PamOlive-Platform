# P1-G — Retrait ciblé d'un mandat PAM

Le demandeur peut retirer son propre mandat PAM depuis le parcours d'accès.
Le retrait du mandat d'une autre personne exige le rôle administrateur de la
même organisation et une authentification MFA récente. La vue POST utilise la
protection CSRF ; le service répète l'autorisation après acquisition du verrou
d'organisation. Le module PAM doit être actif.

Une transaction verrouille la demande, la marque `revoked`, révoque ses baux
actifs et demande l'arrêt de ses relais ouverts. Les tickets des relais encore
en attente sont invalidés. L'opération ne touche pas les mandats d'autres
demandes. Une seconde tentative laisse l'horodatage initial intact et ne crée
pas un second événement de retrait. Les décisions signées, les captures et
les observations historiques restent consultables selon leurs autorisations.

Pour un relais déjà actif, le retrait demande sa fermeture ; le broker reste
responsable de fermer le transport natif et de sceller la capture. Le journal
local n'atteste pas à lui seul une déconnexion du compte sur la cible.

La modification n'ajoute pas de schéma ni de migration. La suite locale du
5 décembre 2026 a exécuté 73 tests du parcours d'accès et de la confiance PAM,
dont 13 ignorés sous les gardes PostgreSQL/natives, sans échec. La concurrence
PostgreSQL, le navigateur natif SSH/RDP et la qualification de l'image doivent
être reçus séparément sur le commit livré.

La régression PAM élargie a ensuite exécuté 166 tests : 131 réussis et 35
ignorés sous leurs gardes, sans échec après stabilisation de l'heure TOTP dans
la fixture du quorum. Une première exécution avait échoué à l'enrôlement sur
un changement d'intervalle de 30 secondes ; le test a été corrigé sans élargir
la fenêtre d'acceptation MFA du produit.

## Complément navigateur du 8 décembre 2026

Le banc synthétique ajoute deux parcours de retrait du même mandat ouvert :
SSH et RDP. Chaque parcours accepte une observation de collecteur via l'API,
vérifie son reçu de provenance V8 et son rapprochement avec l'intention,
affiche l'observation sur le contrat, puis déclenche le retrait par le vrai
formulaire du demandeur. Il vérifie la fermeture du WebSocket et de la cible,
le motif et les événements d'audit, ainsi que l'intégrité de la capture. Le reçu
atteste l'acceptation de l'observation par PamOlive, pas la vérité de la cible.
Le banc utilise des cibles et secrets synthétiques en boucle locale. Ces deux
nouveaux parcours restent candidats tant que leur CI sur la révision précise
ne les a pas exécutés sans échec ni test ignoré.

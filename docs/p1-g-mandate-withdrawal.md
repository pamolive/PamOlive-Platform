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

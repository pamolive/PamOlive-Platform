# Convergence des PR — relevé du 6 décembre 2026

## État vérifié

- `main` : `35322327567f141c07fce29c1059bf019605ba48`.
- GitHub rapporte 95 PR ouvertes, dont 94 brouillons. Ce volume excède la cible de trois PR de développement actives du plan de convergence ; fermer les PR sans intégrer leur contenu ne résoudrait rien.
- Les têtes #107 à #110 sont toutes des ancêtres de #111. Le diff de #111 regroupe Graph, retrait de mandat PAM, parcours Identity/PAM et acquisition source Expat. Les têtes #111 à #118 sont des ancêtres de #119.
- Les PR #112 à #119 apportent des incréments distincts de laboratoire ASGI, SSH, RDP et SCIM. Les comparaisons GitHub n'indiquent pas de conflit de fusion sur cette chaîne, mais ses contrôles d'image ne sont pas verts. La PR #104 et sa correction GCC ne font pas partie de cette démarche.
- Le diff cumulé `origin/main...58145cc` touche **89 fichiers** et ajoute environ **10 346 lignes** pour 513 lignes retirées. Il inclut du code produit P1-F/P1-G, des fixtures, la CI, le Dockerfile et des matériaux de supply chain. Aucune migration Django ne figure dans la liste des fichiers modifiés. Une revue de #119 contre sa seule base #118 ne couvre donc pas le diff qui serait présenté à `main`.

## Graphe de dépendance du candidat P1-F/P1-G

```text
main 3532232
  ├─ #107 Graph ─┐
  ├─ #108 PAM ───┤
  ├─ #109 UI ────┼─> #111 convergence
  └─ #110 Expat ─┘       └─> #112 ASGI
                              └─> #113 SSH fixture
                                   └─> #114 SSH browser
                                        └─> #115 RDP browser
                                             └─> #116 SCIM grant/retrait
                                                  └─> #117 SCIM arrivée/départ
                                                       └─> #118 SCIM mobilité
                                                            └─> #119 SCIM destination
```

Ce graphe indique une inclusion de commits, pas une qualification. Les anciennes PR restent traçables tant que leur successeur n'est pas intégré et vérifié sur `main`.

## Décision de convergence

1. Ne pas ouvrir de nouvelle PR empilée pendant la qualification de #119.
2. Conserver #119 en brouillon sur #118. Le navigateur et la suite PostgreSQL ont passé sur la tête de code `58145cc`, mais le scan de l'image exacte du run #47595351836 a refusé 26 groupes High OS non triés ; la CI globale est rouge et la fusion reste interdite.
3. Après qualification de l'image et revue du diff cumulé, envisager de cibler `main` directement avec #119. Cette modification de base devra déclencher une nouvelle CI sur le merge exact avec `main` ; les résultats obtenus contre #118 ne seront pas réattribués au nouveau merge.
4. N'envisager la fusion qu'après CI applicable verte, revue et vérification des migrations, preuves de sécurité et contenu publié. Vérifier ensuite `main` et seulement alors classer les PR antérieures comme intégrées ou remplacées.

L'API disponible n'a pas confirmé de protection classique ni de ruleset sur `main`. Une possibilité technique de fusion ne vaut donc pas validation : les portes de revue et de sécurité restent obligatoires. Les autres PR ouvertes n'ont pas encore été classées individuellement dans ce relevé ; leur conservation est délibérée.

# Qualification OpenSSL 3.5 sur Debian Trixie

Le laboratoire reconstruit `3.5.9-1~deb13u1+pamolive4` sur Linux AMD64. Il conserve les correctifs antérieurs et ajoute les modifications source officielles qui complètent les quatre corrections de l’avis du 24 novembre 2026. Les références de commits, les empreintes des projections et l’ordre de la série sont dans `source-plan.json`. Le plan ne contient que les modifications de code de production. Les tests Debian fournis avec la source acquise restent actifs.

APT authentifie les index et les matériaux amont. Le script vérifie également les quatre empreintes des matériaux, les empreintes avant et après application et l’ordre des correctifs. Les étapes de construction non privilégiée, d’installation du candidat et de test s’exécutent sans réseau après l’acquisition des dépendances.

Le job GitHub de la branche de laboratoire conserve l’archive des quatre paquets, les identités ELF du runtime, les rapports d’ABI stock et candidat, le résumé TAP et le reçu des matériaux. Le test SDK et le test TLS 1.3 réutilisent le programme de qualification historique. La portée de ce reçu est celle des paquets Linux AMD64. Une qualification de l’image finale, les scans de l’image et une revue des dispositions restent nécessaires avant une intégration produit.

La recette DANE historique reste disponible à côté de ce laboratoire. Dès qu’un paquet Trixie corrigé est disponible, vérifier sa provenance et sa compatibilité avant de privilégier une reconstruction locale. [Avis OpenSSL](https://openssl-library.org/news/secadv/20261124.txt)

# Audit du dépôt — relevé du 6 décembre 2026

## Périmètre et méthode

Ce relevé porte sur le checkout `agent/p1g-browser-scim-cutover` au commit
`f47e656568abba1a262175ebe0ce10f5ce0aa96a` et sur les métadonnées GitHub
consultées en lecture seule. `main` était à
`35322327567f141c07fce29c1059bf019605ba48`. Les décomptes de fichiers
proviennent de `git ls-files` dans ce checkout ; ils ne sont ni un inventaire
des fichiers d'une installation ni une preuve de qualification du produit.
L'[inventaire d'architecture](architecture-inventory.md) décrit le code et
les frontières de confiance. L'[état de reprise](execution-state.md) conserve
les résultats chronologiques ; le présent relevé les interprète pour la
convergence.

| Fait vérifié | Observation et portée |
| --- | --- |
| Arbre suivi | 1 499 fichiers, dont 169 fichiers Python sous un répertoire `tests`, 64 migrations numérotées et 9 Dockerfiles. Ces comptes incluent les fixtures et composants séparés ; ils ne mesurent pas la couverture fonctionnelle. |
| CI versionnée | 11 fichiers sous `.github/workflows/` dans le checkout. L'API Actions renvoie 36 enregistrements de workflow, y compris d'anciens identifiants ; leur correspondance avec les fichiers actuels reste à réconcilier avant nettoyage. |
| Publication GitHub | 95 PR ouvertes, dont 94 brouillons ; la seule non brouillon est #27. `main` est ancêtre de la tête de la [PR #119](https://github.com/pamolive/PamOlive-Platform/pull/119), mais celle-ci ajoute 81 commits et modifie 90 fichiers depuis `main`. |
| Protections de `main` | L'API de protection classique répond « Branch not protected » et l'API des rulesets retourne une liste vide avec les permissions de lecture actuelles. La possibilité technique de fusion ne remplace donc pas une politique de revue et des checks obligatoires. |
| Tags et releases | Un tag et une prépublication de données de laboratoire `data/a1-w3-inputs-20261115-dff762b7` ont été observés. Cela ne constitue pas une release produit. |
| GHCR | L'API de liste des packages renvoie 403 faute du scope `read:packages`. Aucun inventaire exhaustif d'images publiées n'est démontré par cet accès. |

## Structure effective du code

| Répertoire ou fichier | Rôle observé |
| --- | --- |
| [`config/`](../../config/settings.py) et [`platform_core/`](../../platform_core/services.py) | Démarrage Django, HTTP/ASGI, comptes, organisations, MFA/OIDC, activation de modules, autorisation, audit, outbox, contrats d'accès et extensions installables. |
| [`platform_modules/`](../../platform_modules/) | Applications Django pour `identity`, `access`, `approvals`, `connectors`, `recertification`, `pam`, `governance` et `intelligence`. Leurs modules techniques ne sont pas synonymes des onze lignes commerciales. |
| [`components/`](../../components/) | Bibliothèques et runtimes séparés : enveloppe et réservation Vault, registre Vault, vérificateur PAM public et témoin d'usage. Leur présence et leurs tests ne prouvent pas leur commissionnement en production. |
| [`deploy/`](../../deploy/) et [`Dockerfile`](../../Dockerfile) | Construction de l'image, runtime, qualification native, HA, sauvegarde/restauration, migrations et préparation Synology. |
| [`qualification/`](../../qualification/) et [`tests/`](../../tests/) | Laboratoires synthétiques et contrôles purs, PostgreSQL, protocole, navigateur, sécurité et migration. Les cibles réelles restent hors de ce périmètre. |
| [`docs/`](../) | ADR, architecture cible, état d'implémentation, exploitation et rapports historiques. |

Les [onze noms commerciaux](../../platform_core/product_modules.py) ne
créent ni activation ni droit supplémentaire. Le
[registre technique](../../platform_core/registry.py) et les
[`ModuleActivation`](../../platform_core/models.py) restent les autorités
utilisées par [`require_module`](../../platform_core/services.py). Les
dépendances sont vérifiées dans les services et tâches ; un module désactivé
ne doit pas être interprété comme une disparition de ses données historiques.

## État de convergence et qualification

Les PR #107 à #110 sont regroupées par ascendance dans #111 ; #111 à #118
sont ancêtres de #119. Le diff incrémental #118→#119 est de 6 commits et
16 fichiers, alors que sa [comparaison cumulée avec `main`](https://github.com/pamolive/PamOlive-Platform/compare/main...agent/p1g-browser-scim-cutover)
porte sur 81 commits et 90 fichiers. Les anciennes branches examinées dans
le [plan de convergence](pull-request-convergence.md) divergent de #119 ;
aucune ne doit être fermée ou déclarée remplacée sur son seul titre.
La PR #104 est hors de ce chantier à la demande du propriétaire.

Sur la tête `f47e656`, le [run de PR #47601928560](https://github.com/pamolive/PamOlive-Platform/actions/runs/47601928560)
rapporte 1 825 tests PostgreSQL exécutés, 42 ignorés, zéro échec ou erreur,
139 tests d'annuaire réussis et 9 parcours navigateur synthétiques
(4 SCIM, 4 SSH, 1 RDP) sans échec, erreur ni skip. Deux exécutions HA du
même commit ont passé la partition de base. Le scan de l'image exacte reste
rouge : [26 groupes High OS non triés](https://github.com/pamolive/PamOlive-Platform/actions/runs/47601928560/artifacts/15968563001),
73 correspondances High brutes et zéro correspondance High compilée. La
PR #119 est brouillon ; l'image n'est ni qualifiée ni publiée. Un run précédent
a expiré une fois sur une écriture du nœud B pendant la partition du nœud A :
la cause n'est pas établie par les journaux publics.

Les migrations P0 et P1 figurent dans les applications actuelles ; la suite
PostgreSQL et les étapes de restauration et de migration du run cité donnent
une preuve de laboratoire pour ce commit. Elles ne qualifient ni un fournisseur
SCIM réel, ni un annuaire client, ni une architecture sur plusieurs hôtes. Le
[rapport d'implémentation](../implementation-status.md) et les
[ADR-013](../adr-013-pam-quorum-trust.md) et
[ADR-014](../adr-014-event-provenance.md) restent les références détaillées
des contrôles P0. Aucune réécriture de données historiques n'a été effectuée
pour ce relevé.

## Risques de maintenance et travail restant

1. **Porte de publication.** Les 26 findings High OS exigent une correction,
   une preuve d'inapplicabilité spécifique ou une décision de risque
   individuelle conforme à la politique ; un simple changement de scanner
   ou une exception globale ne qualifie pas l'image. Le graphe d'images
   [`Dockerfile`](../../Dockerfile) contient plusieurs builds natifs et
   éléments à maintenir. La PR #104/GCC reste distincte.
2. **Convergence.** Les 95 PR demandent un classement fonctionnel, une revue
   du diff cumulé, puis une intégration contrôlée. Préparer une protection de
   `main` et des checks applicables avant fusion ; ne pas fermer les branches
   divergentes arbitrairement.
3. **Disponibilité.** Le timeout HA antérieur n'est pas expliqué par les
   preuves publiques. Une future reproduction synthétique doit relever
   uniquement les catégories de verrous/attentes PostgreSQL et l'état de
   l'événement après timeout, sans secret ni SQL brut.
4. **Documentation.** [`architecture.md`](../architecture.md) décrit en
   grande partie une cible Redis/stockage objet/services réplicables. Le
   runtime effectivement construit demeure un conteneur applicatif par
   instance avec PostgreSQL externe. Les notes historiques dans
   [`implementation-status.md`](../implementation-status.md) doivent
   rester datées et ne pas devenir des affirmations sur la tête courante.
5. **Qualifications externes.** Images GHCR non inventoriées avec le scope
   actuel ; aucun NAS, compte privilégié, IdP, annuaire, collecteur ou
   fournisseur réel n'a été contacté pour cet audit. Les profils Enterprise,
   la garde des clés et l'indépendance physique des témoins demandent des
   preuves séparées.

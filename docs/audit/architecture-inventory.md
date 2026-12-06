# Inventaire d'architecture — checkout du 6 décembre 2026

## Règle de lecture

Ce document décrit les composants visibles au commit
`f47e656568abba1a262175ebe0ce10f5ce0aa96a`, pas une architecture
Enterprise livrée. Les [ADR](../architecture-decisions.md) et
[`architecture.md`](../architecture.md) exposent aussi des cibles futures ;
leur schéma Redis/stockage objet ne correspond pas à tous les processus de
l'image courante. L'[audit du dépôt](repository-audit.md) précise les
qualifications et le contexte GitHub.

## Exécution et stockage actuellement représentés

```mermaid
flowchart LR
  UI["Navigateur / API"] --> TLS["Entrée TLS ou proxy approuvé"]
  TLS --> WEB["Django ASGI, session, API"]
  WEB --> PG[("PostgreSQL : état, sessions, audits, baux")]
  JOB["runjobs : expiration, outbox, connecteurs"] --> PG
  WEB --> NATIVE["Moteur privé guacd SSH/RDP"]
  JOB --> EXT["Pairs SCIM / Graph / LDAP / TeamViewer autorisés"]
  NATIVE --> TARGET["Cibles PAM épinglées"]
  UI -->|"WebSocket même origine"| WEB
```

Le [`Dockerfile`](../../Dockerfile) construit une image applicative avec
[`deploy/runtime.py`](../../deploy/runtime.py) comme superviseur. Celui-ci
démarre Web et tâches sous l'UID 1000 et le moteur natif privé sous l'UID
1001 ; le superviseur démarre en root avec des capacités bornées. Ce partage
d'image et d'hôte n'est pas une isolation contre la compromission du root
local. Le runtime exige une `DATABASE_URL` PostgreSQL ; SQLite demeure un
repli de développement dans [`settings.py`](../../config/settings.py).
Les sessions, audits, baux et tâches durables utilisent PostgreSQL, sans
Redis ni stockage objet exigés par le runtime actuel. Le
[`compose` Synology de test](../../deploy/synology-test/compose.yml)
est une préparation N0 isolée, pas la preuve d'une installation NAS.

La [qualification actif-actif](../active-active.md) couvre deux conteneurs
temporaires partageant PostgreSQL sur un hôte CI. Elle ne prouve pas une HA
PostgreSQL, un répartiteur réel ou plusieurs VM. Un WebSocket PAM reste lié
au nœud qui détient son transport : la perte de ce nœud termine la session,
avec nouvelle ouverture requise.

## Correspondance des onze domaines produit

[`pamolive.product-modules/1`](../../platform_core/product_modules.py)
est une taxonomie versionnée. Les statuts ci-dessous reprennent cette table
du code ; « partiel » n'est pas une qualification terrain.

| Produit | Applications techniques ou composant | Statut déclaré dans le code |
| --- | --- | --- |
| Identity | `identity` | `implemented_partial` |
| Governance | `governance`, `approvals`, `recertification` | `implemented_partial` |
| Privilege | `access`, `pam` | `laboratory` |
| Vault | Composants séparés sous `components/vault`, aucune application technique activable | `design_only` |
| Observe | `access`, `intelligence` | `implemented_partial` |
| Connect | `connectors` | `implemented_partial` |
| Audit | `platform_core` partagé | `shared_core` |
| Machine | `identity`, `intelligence` | `integrated_partial` |
| Cloud | Aucune application technique | `planned` |
| Defense | Aucune application technique | `planned` |
| Posture | Aucune application technique | `planned` |

Le registre [`ModuleDefinition`](../../platform_core/registry.py)
reste l'autorité technique. Les définitions livrées déclarent notamment
`access → identity`, `approvals → access`, `connectors → access`,
`recertification → identity`, `pam → access + approvals`,
`governance → access` et `intelligence → access`. Leur activation
[`ModuleActivation`](../../platform_core/models.py) est propre à
l'organisation ; [`require_module`](../../platform_core/services.py)
vérifie aussi les dépendances avant les opérations. Les extensions signées
ajoutent une vérification de livraison et de révision. La présence d'un
fichier ou d'une ligne de catalogue ne crée pas une permission.

## Frontières de confiance du code

| Frontière | Mécanisme vérifié dans le source | Limite de preuve |
| --- | --- | --- |
| Session → organisation | [`OrganizationMiddleware`](../../platform_core/tenancy.py) place une organisation active dans un contexte ; `ScopedModel` filtre par ce contexte. [`lock_authorized_actor`](../../platform_core/services.py) relit acteur, appartenance et organisation sous verrou pour les mutations. | Une compromission de l'application ou du superutilisateur PostgreSQL dépasse cette frontière applicative. |
| Compte → personne gouvernée | Compte Django et appartenance sont distincts des identités et comptes externes du module Identity. OIDC est limité par émetteur/organisation et n'accorde pas l'autorité globale du compte superutilisateur. | La preuve de personne physique et l'indépendance réelle des dépositaires PAM exigent une cérémonie et une garde hors du seul tenant. |
| Décision → effet | Le [contrat d'accès V1](../../platform_core/access_contract.py) projette séparément intention, décision, droit local, effet fournisseur, session et observation. Les appels métier utilisent modules et rôles ; le contrat est une lecture non signée. | Une approbation ou un droit en base n'est pas une confirmation du fournisseur ni un transport ouvert. |
| Secret PAM → cible | [`target_binding.py`](../../platform_modules/pam/target_binding.py) lie le ciphertext, l'organisation, le compte, l'hôte/port et la clé SSH ou le certificat RDP. Les sondes imposent des listes d'hôtes/réseaux, épinglent la résolution et revérifient avant ouverture. | Dans le chemin legacy, Web garde encore le pouvoir de déchiffrer ses ciphertexts ; le Vault isolé P2 n'est pas son remplaçant qualifié. |
| Jeton SCIM → destination | [`scim_credentials.py`](../../platform_modules/connectors/scim_credentials.py) scelle le jeton avec le connecteur, son URL et son organisation ; les opérations portent leur destination historique. | Les parcours navigateur utilisent des pairs HTTPS synthétiques, pas un annuaire client réel. |
| Observation → provenance | [`services.ingest_event`](../../platform_modules/access/services.py) accepte une autorité exclusive, revalide le collecteur sous verrou et sépare `manual`, `collector`, `internal` et `legacy_unknown`. [`provenance.py`](../../platform_modules/access/provenance.py) calcule l'empreinte canonique V8 et son reçu ; les contraintes SQL séparent les espaces de déduplication. | Le reçu atteste l'acceptation par PamOlive, pas la véracité de la télémétrie. Les lignes V7 historiques ne sont pas reclassées. |
| Audit applicatif → témoin | [`audit.py`](../../platform_core/audit.py) chaîne les événements par organisation. `components/usage-anchor` et les vérificateurs PAM existent comme composants séparés avec tests. | La base et le Web actuels ne constituent pas à eux seuls un témoin physiquement indépendant ; le déploiement et la récupération des clés restent à qualifier. |
| Vault → broker | Les contrats [ADR-020](../adr-020-isolated-vault-envelope.md), [ADR-022](../adr-022-vault-operation-contract.md) et [ADR-024](../adr-024-vault-reservation-boundary.md) définissent enveloppe, opération et réservation sans remise. Le code est dans `components/vault` et son runtime séparé. | Les preuves de laboratoire ne qualifient ni fournisseur KMS/HSM réel, ni remise de secret en production, ni indépendance d'hôte. |

## Chemins d'exécution à préserver

- **Interface/API.** [`config/urls.py`](../../config/urls.py) expose les
  pages Identity 360, Governance, Observe, connecteurs, PAM, OIDC et API
  `/api/v1/`. Le filtrage de tenant, des modules et des permissions doit
  être appliqué au service, pas seulement au menu.
- **Tâches.** [`runjobs`](../../platform_core/management/commands/runjobs.py)
  traite expirations, outbox, créations/retraits externes, collecteurs et
  sessions. Les tâches doivent revalider l'activation du module et l'autorité
  avant l'effet ; un résultat externe incertain reste distinct d'une
  confirmation.
- **PAM natif.** Les tickets et baux sont bornés et liés au contexte. Le
  transport WebSocket transmet au moteur privé les seuls secrets nécessaires
  après contrôles de cible ; le navigateur ne reçoit pas les identifiants
  techniques. Les captures chiffrées et preuves historiques sont conservées.
- **Connecteurs.** SCIM, LDAP/AD, Graph et TeamViewer ont des adaptateurs et
  surfaces distinctes. Les prévisualisations sans transport et les pairs
  synthétiques ne démontrent pas un provisioning réel sur un tenant tiers.

## Écart entre code et architecture cible

Le Core Django modulaire, PostgreSQL et les frontières P0 sont présents dans
le code. L'isolation opérationnelle Vault/broker/gestion des clés, une HA
multi-hôte, le témoin d'audit indépendant, Cloud/Defense/Posture et les
intégrations tierces réelles demeurent incomplets ou non qualifiés. Le
[run #47601928560](https://github.com/pamolive/PamOlive-Platform/actions/runs/47601928560)
vérifie des parcours synthétiques et des migrations/restaurations sur ce
commit, mais refuse l'image exacte sur 26 groupes High OS. Aucun profil
Enterprise ni image stable ne doit être déduit de ces tests.

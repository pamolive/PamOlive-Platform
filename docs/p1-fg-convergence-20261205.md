# P1-F/G — réunion locale du 5 décembre 2026

## Verdict de la CI intégrée

La [PR #111, run 47537526051](https://github.com/pamolive/PamOlive-Platform/actions/runs/47537526051)
sur la tête `8585a2fdc2ee16550f46e3d0804fbb1b6f18ad79` a réussi les jobs
sécurité, contrats source, bibliothèques installées et navigateur P1-G. Le
checkout de PR est le merge synthétique `8b956911b7c0d1cb52544e9b3947b13624d3869a`.
PostgreSQL a exécuté 1 786 tests, dont 42 ignorés, sans échec ; les 139 tests
d'annuaire passent. Le parcours navigateur synthétique a zéro échec, erreur
ou skip, mais ne couvre pas encore une session PAM native déclenchée par le
navigateur. Build image, SSH/RDP synthétiques, HA, restauration, migration,
Compose et SBOM passent. Le scan final refuse 26 groupes High non triés,
exactement les mêmes couples paquet/CVE que la PR #110. L'image n'est pas
qualifiée ni publiée ; la PR reste en brouillon. Voir le
[rapport de reprise](audit/execution-state.md).

Cette réunion, commencée au commit local `baf9672`, regroupe les têtes exactes des PR [#107](https://github.com/pamolive/PamOlive-Platform/pull/107), [#108](https://github.com/pamolive/PamOlive-Platform/pull/108), [#109](https://github.com/pamolive/PamOlive-Platform/pull/109) et [#110](https://github.com/pamolive/PamOlive-Platform/pull/110). Elle n'est pas fusionnée dans `main` (`35322327567f141c07fce29c1059bf019605ba48`). Aucun système réel ou NAS n'a été contacté.

## Contrôles sur ce commit local

- 128 tests Django ciblés sur SQLite en mémoire : 121 réussis, 7 ignorés par leurs gardes, zéro échec. Périmètre : adaptateurs, vues et inventaire Directory ; autorité PAM ; parcours Identity/PAM ; contrat d'accès et rendus ; cible SSH synthétique.
- 47 tests ciblés de contrats navigateur, acquisition Kerberos et contexte Docker : tous réussis.
- Ruff sur l'ensemble du dépôt, `manage.py check`, `makemigrations --check --dry-run` et `git diff --check` : réussis.
- Catalogue des secrets : 3 243 décisions portables. Les 11 chemins divergents des deux parents ont été rescannés et leurs détections rapprochées des décisions revues. Le hook ciblé sur tous les fichiers modifiés depuis `main`, avec copie de la baseline, ne signale aucune nouveauté.

Ces contrôles SQLite et source ne remplacent pas une suite PostgreSQL ni une image sur le SHA de réunion. Les quatre PR ont leurs propres preuves PostgreSQL, mais celles-ci ne démontrent pas à elles seules la réunion de leurs changements.

## État des portes externes

- [PR #109, CI `da1f57c`](https://github.com/pamolive/PamOlive-Platform/actions/runs/47530534775) : navigateur réel vert, 1 750 tests PostgreSQL avec 42 ignorés, sécurité verte ; construction d'image refusée sur l'ancienne URL Expat. Le nouveau commit `222e44e` ajoute seulement la cible SSH synthétique ; sa CI exacte est encore en cours lors de la rédaction.
- [PR #110, CI `4e83883`](https://github.com/pamolive/PamOlive-Platform/actions/runs/47530518465) : image construite, exportée et testée ; 1 768 tests PostgreSQL avec 42 ignorés, contrôles SSH/RDP, HA, restauration, migration, Compose, SBOM et contrôle Kerberos officiel réussis. Le scan de l'image exacte refuse 26 groupes High non triés. L'image n'est pas publiée.

La [CI ultérieure de la PR #109 sur `222e44e`](https://github.com/pamolive/PamOlive-Platform/actions/runs/47535242885) a confirmé le navigateur réel, la sécurité et 1 753 tests PostgreSQL avec 42 ignorés, zéro échec. La construction de cette branche s'arrête dans l'ancien `build-krb5.sh fetch`, avant Expat. Le résultat de la PR #110 ne se transfère pas automatiquement à la PR #109 ; seule une CI sur une tête intégrée pourrait qualifier leur combinaison.

Le prochain pas de P1-G est le service TLS ASGI et le parcours WSS/SSH ouvert par les véritables actions navigateur, dans une image de test qualifiée. `tests/fixtures/synthetic_ssh_peer.py` fournit seulement la cible locale réutilisable ; ses trois tests ne qualifient ni guacd ni le navigateur natif. Aucun résultat de cette réunion ne justifie une fusion ou un déploiement avec une porte image rouge.

## CI de la branche de convergence

Le job navigateur est autorisé uniquement pour une PR issue de `agent/p1fg-convergence-main` dans le dépôt d'origine, en plus de ses deux branches historiques déjà admises. Sa garde Python reprend exactement cette liste et refuse toujours les forks et autres branches. Quatre empreintes du manifeste d'entrées UI ont été recalculées sur les octets réunis : test du parcours, template du contrat d'accès, routes et recette du contexte Docker. Les 24 entrées restent exigées. Le pin source de `lab_support.py` dans le manifeste Chrome et son SHA-256 dans les trois lectures CI ont aussi été réalignés ; aucune vérification de dérive n'est désactivée. Les six nouvelles valeurs sont des empreintes SHA-256 publiques de fichiers suivis ; le catalogue des secrets conserve 3 243 décisions, avec seulement ces six substitutions et cinq déplacements de ligne déjà revus.

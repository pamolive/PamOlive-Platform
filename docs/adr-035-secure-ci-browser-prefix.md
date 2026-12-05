# ADR-035 — Préfixe isolé pour le navigateur du laboratoire CI

Statut : candidat local ; aucune qualification navigateur acquise.

## Constat

L'[ADR-032](adr-032-authenticated-ci-browser-bootstrap.md) retenait le chemin
fournisseur `/opt/google/chrome/chrome`. Le job CI du 5 décembre 2026
([run 47519918122](https://github.com/pamolive/PamOlive-Platform/actions/runs/47519918122))
a authentifié le Release Google, vérifié le paquet Chrome exact et exécuté les
négatifs cryptographiques natifs. Après l'installation, le garde a refusé
`tool_parent_writable_or_alias` : `/opt`, `/opt/google` et
`/opt/google/chrome` sont de mode `0777` sur ce runner. Le DEB authentifié
contient pourtant des entrées de répertoire `0755`. Le navigateur et le
parcours UI n'ont pas été exécutés.

## Décision proposée

Conserver la vérification signée Release → Packages → SHA-256 du DEB et
l'installation APT locale exacte. Le superviseur root extrait **seulement**
le bundle `opt/google/chrome` depuis le tar produit par le DEB déjà authentifié
dans un préfixe neuf `/usr/lib/pamolive-ci-browser`. Il n'extrait aucun octet
du répertoire `/opt` modifiable. L'extraction refuse les chemins non canoniques,
les doublons, les liens, les propriétaires non root, les modes inattendus et les
budgets dépassés. Elle exige le binaire régulier `0755` et le helper sandbox
root `4755`. La taille et le SHA-256 du binaire copié doivent correspondre à
l'entrée du payload authentifié.

Tous les ancêtres du nouveau préfixe sont contrôlés avant création. Un préfixe
préexistant provoque un refus ; aucun répertoire existant n'est adopté ou
réparé. Le préfixe reste privé pendant l'extraction puis ses seuls répertoires
nouvellement créés deviennent accessibles en lecture et traversée. Le garde
original `tool_pin` vérifie sans modification le binaire sécurisé, ses ancêtres,
son propriétaire, son descripteur et ses octets. Frontend, réception et test UI
le revérifient. Playwright conserve `chromium_sandbox=True` ; aucun
`--no-sandbox` n'est admis. Le reçu version 3 distingue le bundle extrait de
la seule installation du paquet.

## Frontières et alternatives

Un `chmod` du `/opt` préexistant ou un relâchement du garde transformerait un
refus légitime en admission ; ces options sont écartées. Un conteneur ou une
nouvelle namespace de montage peut isoler `/opt`, mais introduit des risques
supplémentaires pour le sandbox et le Python du runner. Le préfixe sûr sur le
même hôte est le plus petit changement testable.

La confiance inclut toujours le runner root jetable, `dpkg-deb`, APT, le paquet
Google signé et ses scripts mainteneur. Cette méthode ne défend pas contre un
root hostile. Une extraction sûre ne prouve pas que le Chrome déplacé trouve
toutes ses ressources, que le helper sandbox fonctionne depuis ce chemin ou
que les assertions UI passent. Ces points exigent une CI Linux réelle et un
reçu d'exécution. En cas d'échec, le candidat reste refusé ; aucun chemin de
repli vers `/opt` n'est prévu.

Le Release Google reste soumis à sa limite de fraîcheur de sept jours. Toute
mise à jour requiert de nouveaux matériaux signés, empreintes et tests. La
validation locale du 5 décembre couvre les tests purs et l'inspection des 261
entrées du bundle Chrome 158 authentifié ; elle ne qualifie ni l'installation
dans le nouveau préfixe, ni le lancement du navigateur.

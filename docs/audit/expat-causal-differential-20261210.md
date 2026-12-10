# Sonde différentielle Expat — candidat de revue

La PR #157 ajoute une observation de compilation après l'export des deux paquets
Expat propres du job `expat4-independent`. Dans une copie jetable des sources
authentifiées et patchées, la sonde vérifie les empreintes finales de
`expat/lib/xmlparse.c` et `expat/lib/xmltok.c`, ajoute deux symboles propres au run, puis
reconstruit le paquet hors ligne. Elle exige les deux symboles et leurs octets
dans une section allouée et un segment `PT_LOAD` de chacun des deux ELF du
paquet marqué. Le parser recoupe aussi `PT_DYNAMIC`, `.dynsym` et `.dynstr`.

Le build marqué reste dans le tmpfs privé du conteneur. Après la suppression
confirmée du conteneur, un paquet marqué borné est gelé comme **donnée
diagnostique exclue des chemins d'installation** sous le nom
`causal-marked-DO-NOT-INSTALL.data`, avec un reçu et les deux ELF marqués. Il
ne rejoint jamais `packages.tar`, le Dockerfile ou les chemins d'installation
du produit. Le comparateur relit lui-même l'archive ar/xz marquée, recalcule
son empreinte et exige que les deux ELF qu'elle contient soient identiques aux
deux ELF exportés. Il extrait aussi les ELF du `.deb` propre déjà comparé octet
pour octet. `dpkg-deb` reçoit dans la sonde une copie immuable des octets
vérifiés dans un memfd scellé ; sa sortie et son temps d'exécution sont bornés.

Cette sonde peut observer que les deux fichiers C participent à la construction
des bibliothèques. Elle ne démontre ni la sémantique de chaque correctif, ni la
fiabilité du compilateur et du runner, ni la provenance de tous les autres ELF
actifs. Les reçus conservent `source_to_binary_proved=false`,
`product_qualified=false`, `authorizes_exception=false` et
`publication_authorized=false`. Aucun résultat de cette sonde ne modifie le
scan, les règles VEX ou la porte de publication. Le reçu de comparaison V2
ajoute seulement `marked_package_payload_reverified=true` ; les vérificateurs
de cohérence acceptent les reçus historiques V1 avec leurs anciens schémas de
sortie et propagent explicitement la preuve V2 sous de nouveaux schémas. Une
rétrogradation en V1 ne peut donc pas revendiquer la preuve de paquet marqué.

Avant toute interprétation du résultat, le second build réel et le comparateur
doivent réussir sur Linux au même SHA. Les tests locaux couvrent la substitution
de paquet, la mutation d'inode, les marques absentes ou placées hors d'un segment
chargé, les métadonnées seules et un processus `dpkg-deb` bloqué. Ces tests
synthétiques ne remplacent pas le run Linux.

La revue indépendante a demandé des contrôles négatifs contre l'échange du
paquet marqué et d'un ELF malgré un reçu recalculé, la duplication d'un membre
ELF, l'insertion du paquet marqué dans `packages.tar`, l'absence de nettoyage
Docker et les sorties absentes ou trop grandes. Ce nouveau paquet public ne
prouve toujours ni les sept correctifs CVE dans l'image exacte, ni la fiabilité
du compilateur et du runner, ni une provenance complète source vers binaire.

# Sonde différentielle Expat — candidat de revue

La PR #157 ajoute une observation de compilation après l'export des deux paquets
Expat propres du job `expat4-independent`. Dans une copie jetable des sources
authentifiées et patchées, la sonde vérifie les empreintes finales de
`expat/lib/xmlparse.c` et `expat/lib/xmltok.c`, ajoute deux symboles propres au run, puis
reconstruit le paquet hors ligne. Elle exige les deux symboles et leurs octets
dans une section allouée et un segment `PT_LOAD` de chacun des deux ELF du
paquet marqué. Le parser recoupe aussi `PT_DYNAMIC`, `.dynsym` et `.dynstr`.

Le paquet marqué reste dans le tmpfs privé du conteneur et est supprimé à la
fin du contrôle. Seuls un reçu borné et les deux ELF marqués sont gelés après
la suppression confirmée du conteneur. Le comparateur relit ces ELF et extrait
indépendamment les deux ELF propres du `.deb` propre déjà comparé octet pour
octet. `dpkg-deb` reçoit une copie immuable des octets vérifiés dans un memfd
scellé ; sa sortie et son temps d'exécution sont bornés.

Cette sonde peut observer que les deux fichiers C participent à la construction
des bibliothèques. Elle ne démontre ni la sémantique de chaque correctif, ni la
fiabilité du compilateur et du runner, ni la provenance de tous les autres ELF
actifs. Les reçus conservent `source_to_binary_proved=false`,
`product_qualified=false`, `authorizes_exception=false` et
`publication_authorized=false`. Aucun résultat de cette sonde ne modifie le
scan, les règles VEX ou la porte de publication.

Avant toute interprétation du résultat, le second build réel et le comparateur
doivent réussir sur Linux au même SHA. Les tests locaux couvrent la substitution
de paquet, la mutation d'inode, les marques absentes ou placées hors d'un segment
chargé, les métadonnées seules et un processus `dpkg-deb` bloqué. Ces tests
synthétiques ne remplacent pas le run Linux.

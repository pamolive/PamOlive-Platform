# Kerberos Debian security u2 — candidat local

Le [DSA-6650-1](https://security-tracker.debian.org/tracker/DSA-6650-1)
classe `1.21.3-5+deb13u1` vulnérable et `1.21.3-5+deb13u2` corrigé pour
18 CVE. Le correctif ASN.1 de PamOlive est déjà inclus dans le packaging
Debian u2, avec les autres corrections. Le build courant ne doit donc ni
récupérer u1 par snapshot, ni réappliquer le patch local sur u2.

## Candidat de livraison

Le stage `krb5-official` acquiert une `InRelease` fraîche de
`trixie-security`, la vérifie avec `gpgv` et le trousseau Debian du builder,
et exige l'empreinte `5E04 A1E3 223A 19A2 0706 E20F 9904 613D 4CCE 68C6`
de la [clé de signature Debian 13 security](https://ftp-master.debian.org/keys.html).
Le contrôle `gpgv` hors image en CI vérifie aussi cette empreinte : un
trousseau fourni par l'image ne suffit pas à se déclarer autorité Debian.
Le stage
sélectionne l'index `main/binary-amd64/Packages.xz` par son SHA-256 signé,
puis accepte exactement dix paquets `krb5` amd64 de version
`1.21.3-5+deb13u2`. Chaque fichier `.deb` doit correspondre aux taille et
SHA-256 de cet index. Quatre paquets sont installés dans le runtime ; six
paquets supplémentaires de la même version composent le SDK du builder
FreeRDP. Les dépendances restent installées par APT authentifié.

Les quatre archives `.deb` runtime exactes (583 300 octets pour la version
contrôlée) sont conservées dans l'image. Le vérificateur borne leur taille,
recalcule leur SHA-256 contre l'index signé, lit leur `data.tar.xz` sans
extraction sur disque et compare **les octets** des quatre ELF versionnés à
ceux réellement présents dans l'image. Il contrôle aussi les liens SONAME
finaux, qui doivent viser les fichiers versionnés contenus dans les paquets.
Une modification d'ELF suivie d'un nouveau manifeste reste ainsi refusée.

L'inventaire `pamolive.krb5-official-inventory.v1` consigne les versions
`dpkg`, les quatre ELF actifs, leurs SONAME, symboles exportés et empreintes.
Le vérificateur de l'archive qualifiée relit les octets du manifeste, de
l'index signé, du statut `dpkg` et des quatre ELF. La CI revérifie aussi la
signature `InRelease` avec `gpgv` hors de l'image. Le SBOM v2 nomme la source
et les binaires **officiels Debian**, sans pedigree de backport local.

La fraîcheur `Date <= maintenant < Valid-Until` est exigée après la signature,
après l'index et juste avant la publication du reçu de provenance. Une image
historique reste vérifiable après cette fenêtre :
sa chaîne d'empreintes et sa signature ne changent pas. Une nouvelle version
ou un changement de dépôt exige une nouvelle revue ; aucun fallback u1 ou
version flottante n'est prévu.

## Compatibilité des preuves et limites

Les scripts et tests du backport v1 restent dans le dépôt pour lire les
preuves historiques. Ils ne constituent pas une autorité pour l'image u2.
L'ancienne disposition `fixed_by_backport` ne doit pas servir à justifier
un finding de l'image officielle. Les règles Critical/High et l'analyse
individuelle des findings restent applicables sans exception supplémentaire.

Le reçu de build repose encore sur le builder, le workflow et le runner
revus ; ce n'est pas une attestation cryptographique de compilation. La
validation source et les tests synthétiques ne prouvent ni l'installation
native, ni l'absence de nouvelles vulnérabilités, ni le fonctionnement
SSH/RDP. La CI image complète, le scan exact Grype, les tests P0 et les
preuves ABI doivent passer avant une fusion ou publication. Aucun NAS, KDC,
annuaire ou compte réel n'est utilisé par ce candidat.

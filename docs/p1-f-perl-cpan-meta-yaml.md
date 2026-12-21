# CPAN::Meta::YAML 0.021 dans l'image candidate

Le constat `CVE-2026-148636` concerne le temps quadratique de la suppression
des espaces en fin de valeur dans les versions antérieures à 0.021. Le suivi
Debian classe encore le paquet Perl de Trixie comme vulnérable. Une simple
montée APT du paquet Perl ne fournit donc pas de correction démontrée.

La construction acquiert l'archive publique
`CPAN-Meta-YAML-0.021.tar.gz` depuis CPAN dans une étape distincte. L'archive
(SHA-256 `552569d2c6167ae1e00e017b37a32e431f80cf7855d11b1fcbd43a826f4a6d3f`)
et le module pur Perl extrait (SHA-256
`0adc8e641a3b126b977b17c938a0b49e89935d8453880f012ca5c551c0b0060f`)
sont épinglés. Le lecteur contrôle le nom, la version, la licence et le
remplacement de la substitution `\s*\z` par `\s+\z`. Seul `YAML.pm` est copié
dans la zone locale de Perl ; un reçu public conserve les empreintes.
Le fichier source Debian `libcpan-meta-yaml-perl_0.021-1.dsc` publie la même
empreinte SHA-256 pour son archive amont de 50 885 octets. Cette corroboration
n'est pas une vérification de signature dans la construction actuelle.

La construction hors réseau vérifie la version 0.021, le chemin effectivement
chargé par `perl -MCPAN::Meta::YAML` et l'empreinte du fichier installé. La CI
mesure de nouveau ces trois éléments dans un conteneur isolé issu de l'image
exacte et les lie au module et au reçu observés dans l'archive.
Les tests synthétiques refusent une archive ou un module modifié, une
distribution différente et le motif vulnérable. La revue indépendante et la
qualification des configurations de déploiement restent nécessaires avant
toute décision de risque.

Cette intégration ne modifie pas les métadonnées du paquet Perl Debian.
Un scanner fondé sur la version du paquet peut donc continuer à signaler le
constat. Aucune exception ni modification des seuils du scan n'en découle.

Références : [suivi Debian](https://security-tracker.debian.org/tracker/CVE-2026-148636),
[distribution amont](https://metacpan.org/release/ETHER/CPAN-Meta-YAML-0.021),
[source Debian](https://deb.debian.org/debian/pool/main/libc/libcpan-meta-yaml-perl/libcpan-meta-yaml-perl_0.021-1.dsc).

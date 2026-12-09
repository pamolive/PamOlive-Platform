# Second contrôle Expat de l'archive OCI

Statut : candidat local du 9 décembre 2026 ; aucune qualification de l'image,
exception au scan ou autorisation de publication.

Après le contrôle Expat existant, le même job CI relit l'archive Docker-save
exportée, avant le scan de sécurité. `deploy.expat_oci_second_pass` vérifie
sur le même descripteur régulier : le SHA-256 complet de l'archive, l'ID de sa
configuration, les deux paquets `.deb` embarqués et les quatre ELF Expat
effectifs. Les six objets doivent correspondre à leurs empreintes publiques
revues et au premier reçu `expat-image.json`. Les alias des deux bibliothèques
sont également contrôlés. Le lecteur OCI générique conserve ses bornes de
2 Gio pour l'archive, 100 000 membres et 4 Gio de contenu de couches. Le
lecteur capture au plus 64 Mio par fichier et 128 Mio en tout ; le second
contrôle exige ensuite les tailles exactes de 132 052 et 190 412 octets
pour les deux paquets.

Le nouveau reçu `expat-oci-second-pass.json` contient uniquement des identités,
tailles et empreintes publiques. Il entre dans l'artefact de preuves existant,
y compris lorsque le scan refuse l'image. Aucun octet de l'archive OCI ni
secret n'est téléversé par cette étape. L'upload de l'image produit reste
conditionné à la réussite du job.

Le second contrôle possède une logique Expat distincte du premier, mais
partage le lecteur OCI générique et le runner. Il ne prouve donc ni une
exécution indépendante sur un autre hôte, ni la causalité des sources vers les
binaires, ni la correction d'un avis de vulnérabilité. Son reçu garde
`source_to_binary_proved`, `product_qualified`, `authorizes_exception` et
`publication_authorized` à `false`. Le scan inchangé conserve son pouvoir de
refus.

Les tests synthétiques refusent l'archive altérée, un paquet ou un ELF
substitué, un mauvais ID de configuration, un alias incorrect, un objet
manquant et un reçu falsifié. La première validation locale porte sur
13 tests nouveaux et 52 tests Expat existants, sans image produit réelle.

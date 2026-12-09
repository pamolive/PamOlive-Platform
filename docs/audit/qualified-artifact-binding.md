# Liaison de l'artefact Docker au run de qualification

Le workflow de publication ne doit charger aucun octet d'image avant d'avoir
lié l'archive téléchargée à **une tentative précise** de la CI réussie de
`main`. Cette étape ne publie pas une image et ne change aucun seuil du scan.

La CI nomme désormais l'artefact
`pamolive-linux-amd64-<sha>-<run_id>-<run_attempt>`. Le workflow manuel lit le
run, sa tentative exacte et la liste complète de ses artefacts depuis l'API
GitHub. Il exige le
dépôt officiel, le workflow `ci.yml`, un événement `push` sur `main`, la
révision exacte, l'état `completed/success`, le même identifiant de dépôt pour
la source et la tête, un nom unique, un artefact non expiré, et une correspondance
entre l'artefact et le run. La création de l'artefact doit être strictement
postérieure au démarrage de cette tentative et au plus tard égale à sa fin.
Un ancien artefact pré-nommé avec le suffixe d'une future tentative est refusé.
Il télécharge par **ID**, puis compare la taille et
le SHA-256 du ZIP au digest annoncé par GitHub avant d'en extraire uniquement
`pamolive-linux-amd64.tar` et `qualified-image.json` dans un répertoire privé.
Le vérificateur de l'image existant contrôle ensuite le TAR, sa configuration,
sa plateforme, ses étiquettes et son empreinte avant `docker image load`.
Le run, sa tentative et l'artefact sont relus juste avant le `docker push` ;
une nouvelle tentative apparue entre-temps interrompt la publication.

La liste doit tenir sur une seule page de 100 artefacts au maximum ; une liste
incomplète, une ancienne tentative, un ZIP ambigu, altéré, trop volumineux ou
avec un membre inattendu est refusé. Les anciens artefacts nommés uniquement
par SHA ne sont plus acceptés par la publication. Il faut relancer la CI du
`main` exact après cette mise à niveau, puis fournir l'ID de ce run au workflow
manuel. Celui-ci conserve sa condition `success` et ne peut pas promouvoir une
image dont le scan bloque la CI.

Le dépôt est public : les artefacts GitHub ne sont pas un espace privé pour une
image refusée. Aucun artefact d'image n'est ajouté au chemin d'échec. La
validation locale utilise des ZIP et des métadonnées synthétiques ; elle ne
remplace pas un essai du workflow sur une image réelle qualifiée. L'attestation
de la provenance source vers binaire Expat et la disposition des alertes de
l'image restent des contrôles distincts.
Une nouvelle tentative lancée après la dernière relecture et pendant le push
reste une course temporelle possible : les octets sélectionnés demeurent liés
à une tentative réussie, mais l'état « dernière tentative » ne peut pas être
rendu atomique avec GitHub et GHCR.

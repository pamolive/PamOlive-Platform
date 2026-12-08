# Témoin natif borné pour CVE-2026-137992

État : code et gardes purs locaux ; **aucune exécution Linux, admission de CVE,
disposition VEX ou qualification de l'image produit** n'est revendiquée.

La PR #104 au SHA `fb02e9614d6fa9aec0557b234909a69c1e81644e` possède une
décision `fixed_by_backport` pour cette CVE et un paquet Expat local plus récent.
Sa décision s'appuie sur le patch, la reconstruction et l'identité de l'image.
Son arbre ne contient pas de témoin natif avant/après spécifique à 137992 ;
le présent oracle ajoute ce contrôle indépendant, sans modifier cette politique.

`oracle_137992.py` authentifie les matériaux Debian et amont 2.10.0 déjà
épinglés avant extraction. L'audit source compare notamment les octets exacts
de `lib/xmlparse.c` entre l'archive Debian et la distribution amont. Cette
dernière fournit `configure`, absent de l'archive Debian `orig` ; son empreinte
est vérifiée et elle est extraite par un lecteur borné qui refuse les liens et
les chemins hors de l'arbre. Le pilote applique les deux anciens correctifs
locaux à une copie privée, duplique cet état, puis applique exclusivement
`CVE-2026-137992.patch` (`9cd6b667103b698b540f58c4fc06ecbc2f47c8e66060bd3793eeeebc3fc0dd85`)
à la seconde copie. Le lecteur de patch refuse une préimage, une position, un
contexte ou une postimage divergents. Une comparaison de tous les chemins du
source amont authentifié exige que seul `expat/lib/xmlparse.c` change, de
`9443794afe78dfab5cccf27e803b30359a55dbf9eaadbd54297522b72356833c`
à `de5596a09109619acfa7412283c506aa09549b9a97658ef174dce7b11cd9afd6`.
Les liens symboliques sont comparés par cible et doivent rester dans l'arbre.

Les deux copies reçoivent ensuite **la même instrumentation de test**, hors
paquet produit : un compteur reflète le nombre maximal d'entrées
`DEFAULT_ATTRIBUTE` stockées pour un type d'élément. Le programme C parse des
déclarations `#IMPLIED` dupliquées, par petits fragments, pour `n=16` et
`n=256`. Les compilations `configure`, `make` et `gcc` sont bornées par
`prlimit` à 1 Gio d'espace d'adressage, respectivement 120, 300 et 60 secondes
CPU ; les plafonds de durée réelle et de sortie de `common.command` restent
actifs. Les chemins et empreintes des trois outils système sont relevés avant
les deux builds et doivent rester identiques ensuite ; la CI dédiée devra
également épingler l'image de base qui les fournit. La source instrumentée et
le programme C sont relus avant/après construction. Chaque exécution du
programme C est limitée à 3 secondes CPU et
128 Mio de mémoire. Les résultats exigés
sont `[16,256]` avant et `[1,1]` après, avec exactement un élément et aucun
attribut rendu. Cela mesure directement la croissance de l'état interne ; ce
n'est pas un benchmark temporel, ni une preuve générale d'absence de déni de
service. `SOURCE-EQUIVALENCE.json` conserve la correspondance des sources et
`ORACLE-137992.json` les empreintes des deux arbres, les deux séries et
l'absence d'autorité de publication.

Commande Linux envisagée dans une CI dédiée, avec matériaux publics exacts et
espace de sortie privé neuf :

```text
python3 -I -B -S deploy/expat-remediation/oracle_137992.py <materials> <output>
```

Avant toute décision d'image, il faut exécuter ce témoin sur Linux isolé,
conserver ses journaux H1, lier les paquets et ELF effectivement installés à
la même séquence de sources, puis recontrôler le scan de l'image exacte. Les
autres CVE Expat et tous les autres groupes High gardent leurs propres portes.

## Workflow dédié

`.github/workflows/expat-137992-native-oracle.yml` ne s'exécute que sur
`agent/expat137992-native-oracle` dans le dépôt attendu. Il recrée le contexte
depuis le SHA Git exact, vérifie le manifeste Expat existant puis le manifeste
supplémentaire de l'oracle. Le seul accès réseau sert à construire l'étage
`expat-prepared`, qui acquiert les dix matériaux publics épinglés par le même
chargeur que la qualification Expat existante. Le conteneur du témoin est
ensuite lancé sans réseau ni montage de l'hôte, avec racine en lecture seule,
capacités supprimées, limites CPU/RAM/PID et espace de travail privé en tmpfs.

L'exporteur ne transmet que les trois reçus source/oracle, le reçu GPG et les
journaux H1 explicitement listés. Il refuse un journal manquant, divergent ou
trop volumineux. Le vérificateur de l'hôte contrôle les membres et le manifeste
de hachages **et rejoue les invariants sémantiques** du reçu (croissance
`[16,256]` → `[1,1]`, aucune admission), des trois signatures déclarées et des
13 journaux H1 (PID, succès, longueurs stdout/stderr). Ces contrôles ne
remplacent pas la vérification cryptographique GPG exécutée dans le conteneur.
Les journaux de diagnostic hôte `pure.log`, `prepared.log` et `native.stderr`
sont limités respectivement à 64 Kio, 8 Mio et 2 Mio. Un octet de dépassement
fait échouer le job ; le filtre continue de lire le flux et conserve son
début et sa fin dans la limite exacte. Les reçus `*-log-status.json` précisent
les nombres d'octets lus, gardés et omis. Les deux parties conservées et ces
reçus restent disponibles dans l'artefact pour diagnostiquer l'échec. Les
arbres source, binaires de test, fichiers d'entrée et charges synthétiques
restent dans le tmpfs du conteneur puis disparaissent avec lui. La sortie
porte toujours `product_qualified=false` et `advisory_admitted=false`.

Le run Linux dédié `48054930055` au SHA `005118d` a échoué pendant le premier
`configure`. Le journal hôte montre seulement `child_failed_or_unknown` ; le
fichier H1 complet était dans le tmpfs du conteneur et le shell quittait avant
l'exporteur. Aucune cause du retour non nul n'est déduite de ce message.

En cas d'échec d'une étape de build, l'exporteur de diagnostic sélectionne
exactement le journal H1 marqué `UNKNOWN` parmi les six étapes `configure`,
`make` et `gcc` avant/après. Il n'exporte que `intent.json`, `pid.json`,
`result.json`, `unknown.json`, `stdout` et `stderr` de cette étape, ainsi qu'un
manifeste de hachages et un reçu marqué `product_qualified=false`. Les deux
flux sont chacun plafonnés à 128 Kio ; les JSON à 16 Kio et la charge totale
à 512 Kio côté émetteur et vérificateur. Le lecteur refuse aussi toute archive
TAR de plus de 1 Mio.
Tout manque, dépassement, étape ambiguë, résultat de succès ou membre
supplémentaire est refusé. L'hôte revérifie l'archive et publie le statut de
cette vérification, mais le statut original de l'oracle garde le job en échec.
Les sources, binaires, charges synthétiques et `config.log` restent dans le
tmpfs ; aucun fichier de source n'est membre de l'archive. Le diagnostic peut
contenir les sorties du `configure` exécuté sur la source publique épinglée ;
ces sorties ne constituent aucune preuve de qualification. Une sortie dépassant
128 Kio ne sera pas exportée : ce refus conserve la confidentialité et les
limites, mais laisse alors la cause à investiguer dans un nouveau run isolé.
Les deux vérificateurs réémettent ensuite l'archive TAR canonique à partir des
corps validés et exigent une égalité octet par octet. Ce contrôle ferme les
octets de padding entre membres, les en-têtes (même si leur checksum TAR est
recalculé), les extensions et les zones finales non interprétées.

Le workflow Linux devra être rejoué avec ce diagnostic. Même un succès futur
ne modifierait pas la politique de scan et ne qualifierait pas l'image produit.

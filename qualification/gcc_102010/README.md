# GCC 14 CVE-2026-102010: reproduction isolée

Ce laboratoire construit deux fois une adaptation du test upstream
`priority_queues_erase_if.cc`
avec GCC 14.2.0 et ASan, en ne changeant que l'en-tête PBDS. Les deux paquets
Debian et les deux en-têtes sont vérifiés par SHA-256. Le test exige un
diagnostic ASan lié à l'ancien en-tête (utilisation après libération ou double
libération dans `clear()` après `erase_if`) et une exécution normale avec le
correctif. Le test natif s'exécute sans réseau dans une image
jetable. Aucun secret ni compte réel n'est utilisé.

La preuve concerne le défaut de l'en-tête et le comportement de ce programme
synthétique. Elle ne qualifie ni les consommateurs précompilés de l'image
PamOlive, ni un paquet GCC rétroporté, ni la PR #104. Son scan HIGH reste
bloquant jusqu'à la remédiation et la qualification complètes.

Le contrôle `source-backport.Dockerfile` acquiert séparément la source Debian
Trixie par l'index APT signé, vérifie les trois archives épinglées et applique
sans fuzz le correctif et son test au fichier source exact. Il ne construit
encore aucun paquet binaire Debian. Le stage suivant prépare un paquet source
local non signé, versionné `14.2.0-19+pamolive1`, qui contient le patch dans la
série dynamique Debian. La CI ré-extrait ce paquet source, applique sa série et
vérifie l'en-tête ainsi que le test résultants par empreinte. Le reçu distingue
ce travail de la qualification du runtime et du scan de l'image. Le workflow
exporte uniquement le `.dsc` local non signé et le tar Debian local, vérifie
leurs SHA-256, puis les conserve sept jours. Le tar original de Debian reste
obtenu par APT signé et son SHA-256 épinglé lors du build binaire futur.
Le test `test_build_binary.sh` vérifie cinq refus avant tout build sur le runner
Linux de CI : usage invalide, `nocheck`, configuration sbuild additionnelle,
`TMPDIR` ambigu et chevauchement des entrées avec les résultats.

Sources : [correctif GCC](https://github.com/gcc-mirror/gcc/commit/aaa8351f4d2e636f9680a1f0a8ebc2f0a60611e6),
[suivi Debian](https://security-tracker.debian.org/tracker/CVE-2026-102010).

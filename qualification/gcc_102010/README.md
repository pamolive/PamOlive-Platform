# GCC 14 CVE-2026-102010: reproduction isolée

Ce laboratoire construit deux fois une adaptation du test upstream
`priority_queues_erase_if.cc`
avec GCC 14.2.0 et ASan, en ne changeant que l'en-tête PBDS. Les deux paquets
Debian et les deux en-têtes sont vérifiés par SHA-256. Le test exige une
utilisation après libération détectée avec l'ancien en-tête et une exécution
normale avec le correctif. Le test natif s'exécute sans réseau dans une image
jetable. Aucun secret ni compte réel n'est utilisé.

La preuve concerne le défaut de l'en-tête et le comportement de ce programme
synthétique. Elle ne qualifie ni les consommateurs précompilés de l'image
PamOlive, ni un paquet GCC rétroporté, ni la PR #104. Son scan HIGH reste
bloquant jusqu'à la remédiation et la qualification complètes.

Sources : [correctif GCC](https://github.com/gcc-mirror/gcc/commit/aaa8351f4d2e636f9680a1f0a8ebc2f0a60611e6),
[suivi Debian](https://security-tracker.debian.org/tracker/CVE-2026-102010).

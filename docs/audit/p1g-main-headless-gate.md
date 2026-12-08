# Qualification navigateur P1-G sur `main`

Le job `p1g-headless` s'exécute sur un push de `main` et sur la branche de
revue interne `agent/p1g-main-headless-gate`. Les pull requests issues d'un fork
restent refusées. Le job utilise un runner GitHub Ubuntu 24.04, une base
PostgreSQL éphémère, des comptes synthétiques et les cibles locales du banc.

Le parcours exécute l'incrément JavaScript, les opérations SCIM (dont refus,
expiration et changement de destination), le transport SSH et le transport
RDP. Chaque variante dispose d'un nom de base de test distinct. Les gardes
contrôlent l'événement, le dépôt, la référence, le principal de la PR, le
profil de runner et les noms de bases avant le lancement du navigateur. Les
reçus publics ne contiennent pas de secrets de session.

La preuve recherchée est une exécution réussie du job sur le SHA exact de
`main`, avec les reçus typés des quatre parcours et sans test ignoré dans ces
parcours. Les anciens reçus des branches #113 à #121 restent historiques ;
leur ascendance ne qualifie pas le nouveau SHA. La réussite du navigateur ne
remplace pas les suites PostgreSQL, le scan de l'image ou la qualification de
publication. Les 29 groupes High relevés lors du scan précédent demeurent un
blocage de l'image tant que leur disposition n'est pas validée.

Ce changement n'utilise aucun NAS, compte réel ou secret réel. Un échec du
runner, de Chrome ou des tests est conservé comme refus de qualification ; le
job ne se replie pas sur un scénario moins exigeant.

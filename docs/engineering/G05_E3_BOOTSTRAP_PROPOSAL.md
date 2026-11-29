# Raccordement du bootstrap retenu au superviseur

Proposition initiale sur `552f103a`. Le 25 novembre, l’arbitrage
retient le broker comme propriétaire de la libération et précise la
garde commune avec STOP au point de soumission. Le raccordement et sa
qualification restent ouverts.
[Décision G05/E3](DECISIONS.md#25-novembre-2026--g05e3-libération-du-fournisseur-par-le-broker)

Le broker Rust de confiance possède le canal et l’autorité de libération pour une tentative donnée. Le bootstrap est retenu avant toute exécution du fournisseur. L’état central `Running` désigne le conteneur inspecté et le canal prêt, avec le fournisseur encore bloqué. Le broker attend ensuite une preuve d’ouverture durable fraîche pour la même tentative et vérifie que son autorité est toujours valide.

Le broker inscrit le marqueur durable avant le signal unique. STOP, perte d’autorité ou doute sur la livraison conduisent à l’arrêt ou à la réconciliation du même conteneur. L’échéance originale reste applicable. Le reçu historique SQLite reste rejouable et n’autorise aucun signal.

## Attribution à l’admission dans une source owned

L’arbitrage du 25 novembre retient l’attribution à la réservation
et le claim consommé pour la retrouver à l’ouverture. Sur `85a4a0fa`,
le transport owned authentifie le broker pour les sept opérations
de présence et de supervision. La réservation supervisée reçoit
seulement l’identité du runner. Les deux entrées produisent donc
des preuves distinctes que le reçu d’admission actuel ne réunit pas.
[Décision E3 en mode owned](DECISIONS.md#g05e3--autorité-de-louverture-en-mode-owned)

**Proposition soumise.** Ajouter une opération owned de réservation
explicitement habilitée pour le tenant, avec validation du droit
d’exécution et du grant de la session. Le port de présence garde
son périmètre. L’autre raccord possible consiste à joindre à la
route du contrôle une preuve du broker liée à l’opération et
revalidable au commit. La route actuelle devrait alors accepter et
vérifier cette preuve en plus de l’autorité du runner. Une opération
owned dédiée réutilise directement la validation du sujet du broker
et limite l’extension à la réservation.

Une seule opération du Store réserve ou restitue le reçu exact.
Sous l’epoch de la source, elle revalide le sujet et le grant, applique
la décision d’exécution et engage atomiquement le quota et
l’attribution. L’événement versionné dans `worker_mutations` lie
tenant, namespace, broker et incarnation à l’opération, au worker,
à la tentative et à l’autorité runtime. Il conserve les révisions
vérifiées et l’empreinte de la demande engagée. Le reçu du Store
identifie l’événement par sa séquence et son empreinte. Un rejeu
autorisé retrouve ce même reçu. Une divergence renvoie un conflit.
L’attribution des anciens événements reste `unknown`.

Sur deux bases neuves de formats 14 et 15, vérifier la réservation,
la réouverture et la relecture du même reçu par le claim. Une
révocation avant commit ou avant le premier claim ferme l’opération
concernée. Les demandes hors tenant et celles présentées par une autre
incarnation sont refusées avec la tête et le quota intacts. Avant
activation du format d’événement, vérifier le refus d’un ancien
lecteur à l’ouverture de la source. L’ouverture E3 retrouve ensuite
le reçu par `start_operation_id` puis respecte l’ordre des ACK et
de l’intention durable défini par l’arbitrage.

## Raccordement Docker et Podman à vérifier

Le registre opérateur doit autoriser explicitement `broker_proxy_v1`
pour `observe` avec réseau `none`. Le broker retient ce choix avant
admission et le propage à `LaunchSpecV1.egress` avant de calculer
l’empreinte de la spécification. Les parcours historiques conservent
leur profil. La résolution et la relecture d’un fournisseur géré avec
`egress` exigent le mode batch. Les plans historiques et le CLI
continuent d’exiger `observe` avec `bridge` pour ces fournisseurs.
[Registre du broker](../../src/broker/service/profile.rs) ·
[Préparation](../../src/runner/managed.rs)

Tant que le runtime retenu est indisponible, le writer vérifie les rejeux
existants et refuse une soumission E3 neuve avec `incompatible_control`
avant toute réservation. Les octets et empreintes historiques restent
en version 1. À l’activation, une réservation, une intention ou un refus
durable qui contient `egress` porte la version 2. Les lecteurs antérieurs
refusent ces enregistrements. La version 1 avec `egress`, forme
intermédiaire de `4ce0547a`, est également refusée. L’activation exige donc
des lecteurs compatibles sur tous les chemins de reprise du journal.
[Writer du broker](../../src/broker/writer.rs) ·
[Journal](../../src/broker/journal.rs)

Le broker prépare le canal avant de demander l’acquittement `Running`.
La poignée de préparation doit établir que le conteneur inspecté et
le canal appartiennent à la tentative courante. Le binding reprend
le worker, l’autorité et le conteneur inspecté. Son contexte lie le CID,
`StartedAt`, `RestartCount`, le confinement, la génération et l’époque
exclusive du canal. L’exécuteur attend l’ACK `Running` du même worker
et de la même tentative. Il utilise alors la poignée pour un seul
appel d’ouverture versionné, sous l’autorité encore courante.
La disponibilité de la boucle locale du helper indique seulement que
le helper écoute. Elle ne prouve pas que le bootstrap a reçu le signal.
[Exécuteur](../../src/runner/broker/executor.rs) ·
[Propriétaire du canal](../../src/broker/egress_owner/channel.rs)

Le transport retenu pour le premier raccordement local est le stdin
sans TTY du PID 1, détenu exclusivement par le broker pour cette
tentative. La garde d’invalidation couvre uniquement la vérification
finale et la soumission synchrone non bloquante de la petite trame.
L’attente de disponibilité et les requêtes d’inspection ou de contrôle
s’effectuent hors de cette garde. Le bootstrap valide la trame entière
avant de lire ses credentials ou d’appeler le fournisseur, y compris
pour une sonde de capacité ou une connexion au compte.

Une écriture complète prouve la soumission au transport du moteur.
L’observation du démarrage du fournisseur demande une preuve séparée.
Une soumission ambiguë ferme le droit d’écriture pour cette tentative
et déclenche la réconciliation avec l’échéance d’origine. Le parcours
TTY ne partage pas ce stdin et conserve son propre périmètre.
[Prévol local du transport](VALIDATION.md#25-novembre-2026--prévol-du-transport-stdin-e3)

## Preuve hors ligne

Le témoin du callback réel retient d’abord la réponse `Running`
après son commit SQLite. L’oracle attend zéro POST d’ouverture tant
que la réponse est retenue, puis un seul après réception. Il vérifie
aussi STOP avant ce POST et pendant l’attente de son reçu. Les essais
du reçu rejoué et perdu observent zéro nouvel appel, avec le bootstrap
toujours retenu.

Exercer le point de composition réel en tenant l’acquittement de la première ouverture. Observer zéro signal avant l’ACK, puis un seul après l’ACK frais avec la même autorité. Vérifier zéro signal quand la tête avance vers STOP, que l’autorité est perdue ou que le reçu est historique. Une réponse ambiguë ne déclenche aucun second envoi. Les fixtures restent locales et le réseau reste coupé.

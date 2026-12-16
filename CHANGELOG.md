# Changelog

All notable changes to MCP Tools will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Fixed

- Revue du transport stdin : HTTP et SSH refusent les réponses sans code de fin
  lisible et les lanceurs en échec, avec code processus et stderr borné après
  masquage des credentials. Un décodage de corps HTTP en échec arrête le script
  avant curl. Le lanceur Python utilise `-I -S` pour ignorer les modules du cwd.

- `files` : le programme Python reste fixe et reçoit les paramètres JSON sur
  stdin, dans Docker comme dans le repli local. Les textes accentués de plus de
  128 Kio ne dépassent plus la limite noyau d'un argument de processus. Les
  bornes métier de taille restent inchangées.
- `shell`, `http` et `ssh` : les scripts dépassant cette même limite passent
  également par stdin et un fichier temporaire anonyme. Le programme conserve
  une entrée standard fermée ; le garde de l'espace shell reste appliqué.
  Les grands corps HTTP passent à curl par fichier avec `--data-binary`, sans
  perte des retours de ligne ; les uploads SSH conservent leurs octets.
  Les arguments externes indivisibles trop grands (URL, en-tête, commande SSH,
  authentification) sont refusés explicitement, sans afficher leur contenu.

### Changed

- `calc` : la longueur maximale d'une expression passe de 1 000 à 10 000 caractères,
  réglable par `CALC_MAX_EXPRESSION_CHARS` (1 à 20 000), et elle est annoncée dans la
  description du paramètre `expr`. À 1 000, des calculs légitimes (tableau
  d'amortissement, statistiques sur 24 valeurs) étaient refusés sans que le modèle
  puisse le prévoir. Le script part sur l'entrée standard (`python3 -`, `docker run -i`)
  et non plus en argument : aucune limite noyau d'argument (MAX_ARG_STRLEN), quelle que
  soit la forme de l'expression.

## [0.11.1] — en préparation, non publiée

### Changed

- `shell` : en sandbox, les fichiers écrits sous `/tmp` peuvent être conservés
  entre les appels d'une même session MCP (#72). Désactivé par défaut
  (`SHELL_WORKSPACE_MAX_COUNT=0`) : l'identifiant de session devient un secret
  d'accès à ce `/tmp`. À activer, avec 16 espaces, seulement si chaque mission
  a son propre jeton ou si le client ne journalise pas cet identifiant
  (mcp-agent#618). Une fois activé, un worker qui télécharge et décompresse
  des sources à un appel les retrouve à l'appel suivant. Chaque appel garde un
  conteneur neuf : `cd`, variables et processus ne passent toujours pas.
  L'espace est un volume tmpfs propre au couple identifiant de session et jeton
  validé par `AuthMiddleware`, jamais tiré d'un argument. Il est gardé monté
  par un conteneur de maintien sans réseau ni droit, qui s'arrête seul peu après l'âge
  maximal. Bornes réglables : 256 Mio de mémoire noyau par espace, entrées et
  index des pages compris (152 Mio de données, 16384 entrées, fichier de
  152 Mio au plus), 4 Gio au total, 15 min d'inactivité, 2 h au plus
  (`SHELL_WORKSPACE_*`) ; `0` espace rend le comportement antérieur. Dans un
  appel avec espace, la taille d'un fichier est limitée à celle des données,
  partout dans le conteneur, et les attributs étendus, ACL POSIX comprises,
  sont refusés (`EOPNOTSUPP`) : le noyau les garderait hors du budget. Au-delà de la capacité, la commande n'est pas exécutée :
  la réponse est une erreur avec `workspace.reason: capacity` et un `hint`.
  Si l'espace ne peut pas être créé pour une autre raison, la commande
  s'exécute avec le `/tmp` éphémère et la réponse le dit
  (`workspace.persistent: false`, `reason: unavailable`).
  Sans session MCP, ou sur le chemin sans session du SDK (protocole
  `2026-07-28`), rien ne change. La réponse porte un champ `workspace` sans
  identifiant, y compris après un délai dépassé. Un espace reste compté dans la
  capacité jusqu'au retrait confirmé de son volume. Au premier appel sandbox,
  la purge retire les espaces d'un processus précédent, même avec `0` espace.
- `shell` : après une annulation MCP, y compris pendant le lancement de
  `docker run`, le conteneur d'appel est arrêté et retiré dans une tâche à
  part. Auparavant, l'annulation interrompait ce nettoyage et le conteneur
  pouvait tourner jusqu'à la fin de sa commande. Si le retrait échoue, une
  tâche le retente chaque minute tant que le processus tourne, avec ou sans
  espace ; un conteneur sans espace n'est pas retrouvé après un redémarrage.
  L'espace de la session est alors retiré et reste compté jusqu'à son
  démontage. Tant qu'un retrait est en cours, l'espace n'est remis à aucun
  appel. Après un délai dépassé, la réponse attend ce retrait 10 s au plus.
  Si le client `docker run` d'un appel avec espace se termine en laissant son
  conteneur en marche, ce conteneur est retiré avant de rendre l'espace (#72).
- `shell` : un contrôle Docker sans réponse sûre ne détruit plus l'espace
  d'une session ; seul un arrêt ou une absence confirmés du conteneur de
  maintien le font. Un maintien en pause compte comme présent. Si Docker
  confirme l'arrêt du maintien pendant un appel, la réponse de cet appel
  annonce `reason: lost`, y compris après un délai dépassé, et l'espace n'est
  plus remis. Sans confirmation dans le délai de réponse, elle annonce
  `reason: cleanup_pending` (#72).
- Une session MCP est liée au jeton qui l'a ouverte : un autre jeton qui
  présente son identifiant reçoit 404 du SDK, avant tout routage. Auparavant,
  deux jetons valides pouvaient partager le transport d'une session (#72).
- L'identifiant de session MCP ne sort plus en clair : les journaux du SDK le
  remplacent par une empreinte courte, et le journal d'accès du WAF ne garde
  plus l'en-tête `Mcp-Session-Id` (#72).

### Fixed

- `shell` : la description de `network` disait que `network=true` retirait
  `noexec` de `/tmp`. Docker ajoute `noexec` à un `--tmpfs` qui ne demande pas
  `exec` : `/tmp` reste non exécutable dans tous les modes. Seule la
  description change, pas les droits de la sandbox (#72).

- `shell` : la description de l'outil et celles de `command` et `cwd` disent
  qu'en sandbox chaque appel démarre dans un conteneur neuf. Aucun `cd` ni
  variable ne passe à l'appel suivant. Un fichier non plus, sauf sous `/tmp`
  dans une session MCP depuis #72. En sandbox, la réponse porte un champ
  `hint` quand `cwd` est fourni, donc ignoré, ou quand un échec signale « No such
  file or directory ». `status`, `returncode`, `stdout` et `stderr` ne changent
  pas. Le CLI affiche `hint` (#68).
- `files` : `expected_sha256` ne se fournit que pour recopier une empreinte
  rendue par un outil, et `content_base64` est réservé aux appelants
  programmatiques. Les refus `content_checksum_mismatch` et
  `invalid_expected_sha256` gardent `status`, `code` et
  `effect_state: not_published`. Seul leur `message` change : il dit que rien
  n'a été écrit et comment reprendre, sans donner l'empreinte réelle (#68).
- `files` `write` : un texte JSON passé comme chaîne dans `content` est écrit
  octet pour octet. Le SDK MCP 2.2 le décodait en objet puis le refusait
  (`Input should be a valid string`, `input_type=dict`), et changeait la chaîne
  `"null"` en `None`. Un objet ou une liste JSON est toléré et écrit avec
  `json.dumps(ensure_ascii=False, indent=2, allow_nan=False)`, ordre des clés
  conservé, sans retour à la ligne final. Taille, `sha256`, `expected_sha256` et
  reçu du catalogue portent sur ces octets. Un nombre, un booléen ou des octets
  sont refusés avec `invalid_content_type` et `effect_state: not_published`. Le
  schéma publié reste `string` ou `null` (#70).
- `http.body`, `http.auth_value`, `ssh.content`, `ssh.password`,
  `perplexity_doc.context` et `files.separator` reçoivent aussi intacte une
  chaîne de forme JSON. Leur schéma publié ne change pas (#70).

## [0.11.0] — 2026-11-20

### Fixed

- OpenTelemetry API figé à 1.45.2 pour CVE-2026-126360 (garde pip-audit rouge
  sur main depuis le 16/11). Mêmes dépendances que 1.45.1 ; aucune autre
  composante OTel ajoutée.
- Accès et fichiers PostgreSQL : le login SQL n'est plus lu dans Vault à chaque
  requête. Une tâche de fond le relit toutes les 30 s, les requêtes le prennent
  en mémoire. Le login sert au plus 60 s après la dernière lecture réussie, puis
  l'accès est refusé ; nouvel essai toutes les 5 s pendant une panne. Un refus
  explicite de Vault (401, 403, refus d'outil) l'oublie aussitôt ; un refus
  PostgreSQL ou une identité inattendue déclenche une seule relecture immédiate.
  Jetons et droits restent vérifiés à chaque requête. Réglages
  `ACCESS_VAULT_REFRESH_SECONDS`, `ACCESS_VAULT_VALIDITY_SECONDS`,
  `FILES_VAULT_REFRESH_SECONDS`, `FILES_VAULT_VALIDITY_SECONDS` (30 et 60 par
  défaut, transmis par le profil Compose) ; un intervalle à 0 rétablit l'ancien
  comportement. Arrêt de la tâche au shutdown ; un arrêt imprévu est journalisé
  (`credential.refresh_stopped`, type d'erreur seul).

- Accès PostgreSQL : rendre réglable le sous-budget de lecture du credential
  Vault par `ACCESS_VAULT_TIMEOUT_SECONDS`, défaut 2 s conservé. La deadline
  globale et sa réserve de nettoyage restent prioritaires ; aucun retry ni
  cache d'autorité n'est ajouté. Le diagnostic d'échec existant reçoit les
  durées bornées des phases parcourues, sans donnée de credential.
  Le profil Compose PostgreSQL transmet le réglage. Avec un budget global
  explicitement réduit à 2 s, la réserve limite le credential à 1 s, y compris
  dans les commandes opérateur ; le défaut usuel reste 2 s sous le global 5 s.

- Magasin d'accès PostgreSQL : diagnostic interne `access.failure` avant
  conversion en indisponibilité, limité à la phase, au type ASCII borné et au
  SQLSTATE valide s'il est disponible. Aucun message SQL ni secret journalisé ;
  refus métier, annulations et incertitude du COMMIT inchangés.

- Outillage de build : setuptools figé à84.1.0, première version corrigée pour
  GHSA-xmj3-9gf7-h52w ; garde CVE conservée sans exclusion.
- OpenTelemetry API figé à1.45.1 pour CVE-2026-114603, compatible avec le SDK MCP
  et typing-extensions déjà figés ; aucune autre composante OTel ajoutée.
- Certifi figé à2026.10.19 pour PYSEC-2026-4320 : retrait de la racine compromise
  en conservant les racines non affectées, conformément à l'avis amont.

- FILES catalogue : diagnostic interne corrélé avant absorption des refus et
  exceptions, limité au stade et au type borné ou au code statique du refus S3.
  Aucun argument, message d'erreur ou contenu n'est ajouté aux journaux ; les
  réponses MCP et le comportement de reprise restent inchangés.

- Export/import FILES opérateur : lecture des versions S3 par le transport
  opérateur existant, sans contexte MCP artificiel. Profil S3 explicite et pins
  Source conservés ; gardes ACCESS runtime et droits SQL/S3 inchangés.

- Profil PostgreSQL #45 : le provisionneur accorde au backup EXECUTE sur la seule
  probe infrastructure nécessaire à l'export, sans SET owner ni droit d'écriture.
  Les ACL d'import normal et le retrait complet des accès jobs sont explicités.

- Contrôle FILES opérateur NOINHERIT : `--check` utilise son SET owner existant
  seulement sans USAGE du schéma, dans une transaction READ ONLY et avec rôle
  LOCAL. Les lectures explicites DBaaS, les contrôles des droits app et la probe
  infrastructure sont conservés. Ordre documenté : probe, check, retrait des
  droits temporaires, readiness app. Qualification moteur PG17 isolée ; le
  parcours natif Catalog/TLS/Vault de la composition 48a est qualifié localement
  le 20/10/2026 (voir la matrice et ses limites).

### Added

- #45 (candidat local) : profils Compose PostgreSQL externe/local unique et
  opérateur Tools de préparation explicite TLS/base/rôles/config, SCRAM côté
  client et scopes Vault propres, sans runtime DDL ou modification des défauts
  S3. Hub off ; six parcours et UID/restart/reprise qualifiés localement le
  20/10/2026 sur 48a7976, sans qualification DBaaS distante.
  HBA locale : sources opérateur mesurées explicites /32 ou /128 ; provisionneur
  restreint puis NOLOGIN après installation. Précontrôle CAP_CHOWN et retrait
  de la seule sortie exclusive incomplète si l'attribution d'UID échoue.

- #846 Access : extension holds846 sur domaine neuf. Les calls Mission n'ont plus
  d'échéance par date et ne partent que par un retrait appuyé sur une claim Mission
  vérifiée (`python -m src.mcp_tools.retention_846`, cinq étapes, `reconcile`).
  Reçu à trois références agrégées. `verify` contrôle marqueur, grants, triggers
  et sources de l'extension.
- Mission #846 (préparation) : segments techniques UTC privés, issus des codes
  du diagnostic existant sans payload, et nettoyage opérateur borné à30jours.
  La politique annuelle d'activité et les échéances de sécurité restent séparées.
- Candidat Mission843 : lecteur local `hub_read` sans exécution MCP/admin,
  lookup des appels autorisés et lecture du pin Files publié, avec origine
  serveur immuable. Métadonnées distinctes du contenu S3 ; recette native à venir.
- #845 : retrait logique ferme aussi les lectures historiques/version_id ;
  registre privé maintenance et récupération opérateur du pin exact conservé
  au moins trente jours après ACK. Collecte protégée par les dépendances et
  inventaires PITR frais, aucun DELETE répété après réponse inconnue.
  Extension neuve non qualifiée nativement ; projection SQL absente refuse
  l'installation et l'activation.

- Candidat #31 : accès PostgreSQL explicites, contrôle frais avant admission,
  audit des mutations atomique, pages d'activité filtrées par droits courants.
- Opérateur public install/verify/bootstrap/purge, API/CLI et console avec
  pagination opaque et versions requises pour les mutations.
- Destinataire hub optionnel avec mapping local administré, contexte ES256
  limité à l'admission et batch de métadonnées revalidé avant restitution.

### Fixed

- #46 : les sélecteurs de fichiers libpq FILES `PGSERVICEFILE`/`PGPASSFILE`
  peuvent coexister avec ACCESS Vault. Politique commune runtime/opérateur/
  maintenance846, autres PG non vides refusés et PGSERVICE interdit même vide,
  sans mutation de l'environnement, direct ACCESS, cache ou fallback.
  Seize canaris PG/Vault acquis sur e064ca1 (gardes/connecteurs inchangés), puis
  complément réel Python/externe partagé sur 48a7976 le 20/10/2026 : FILES direct +
  ACCESS Vault, WAF HTTPS/readiness/restart/révocation et huit négatifs.
  Ces preuves restent distinctes.

### Qualification

- #45/#46 : [matrice locale du 20/10/2026](docs/postgres/standalone.md#qualification-locale-du-20102026)
  sur 48a79768587a3e5233527663f1048d4213bb20c1, distincte des historiques
  #30/PR37 et #31/PR38. HOST 499 +8, CI 49 sans skip/quatre sondes, six cellules
  tout-Vault et complément hybride sont des preuves séparées. PG17 local,
  imports logique normal/projeté et retour contrôlé ; pas de DBaaS distant
  non superuser, PG18, HA/PITR ou expiration réelle qualifiés. Bao binaire non
  relevé séparément ; Trivy historique informatif 125 HIGH/7 CRITICAL. Ces acquis
  produit ne sont pas réattribués au SHA du seul delta documentaire ; aucun
  déploiement, merge ou fermeture d'issue implicite.

## [0.10.0] — 2026-10-14

### Added

- Catalogue PostgreSQL optionnel pour `files` : contenu S3 versionné,
  pagination, métadonnées batch et réconciliation explicite des opérations.
- Installation et sauvegarde logiques publiques, credentials SQL directs ou
  Vault explicitement configurés, avec contrôles de rôles et de cible.

### Qualification

- Version préparée, sans tag ni release ; qualification PostgreSQL/S3 finale
  en cours. Le backend S3 existant reste le choix par défaut.

## [0.9.0] — 2026-10-13

### Fixed

- PyJWT passe à 2.15.0 (`PYSEC-2026-4183`) et urllib3 à 2.8.0
  (`PYSEC-2026-4175`) pour débloquer l'audit des dépendances (#34).
  Les planchers transitifs sont explicites dans le contrat ; les 53 autres
  paquets du lock sont conservés.

### Removed

- Retrait complet du sous-projet MCP CyberSec : serveur, catalogue, CLI,
  console, images de scanners, compositions Docker, laboratoire et tests
  dédiés. MCP Tools conserve son catalogue, ses sandboxes et ses contrats.
- Suppression des variables publiques `CYBERSEC_*`, des instructions de
  lancement et du couplage CyberSec dans le script de release.

### Migration

- Les contrôles de sécurité sont fournis par le serveur indépendant
  [MCP Sec Tools](https://github.com/Cloud-Temple/mcp-sec-tools). Les identités,
  campagnes et preuves CyberSec ne sont pas migrées automatiquement.
- Ce retrait du dépôt n'arrête aucun déploiement CyberSec existant et ne
  supprime aucun secret, objet S3 ni volume. Son arrêt doit être traité dans
  une opération distincte, depuis sa version déployée et son runbook conservé
  dans l'historique Git (par exemple `v0.8.1`).

## [0.8.1] — 2026-09-21

### Added

- `files operation='read'` accepte désormais une pagination S3 en octets avec
  `offset` et `limit`. Les pages retournent des octets base64 et un curseur
  explicite (`next_offset`, `end`) ; elles sont pincées par `VersionId` lorsque
  le bucket le fournit, ou protégées par ETag (`if_match`) sinon, pour ne jamais
  mélanger silencieusement deux générations d'objet.

## [0.8.0] — 2026-09-21

### Added

- `files operation='concat'` assemble, dans la sandbox S3, de 1 à 64 objets
  UTF-8 dans l'ordre explicite des sources. Les octets ne traversent jamais
  MCP : le résultat retourne seulement sa taille, son SHA-256 et le manifeste
  des offsets, tailles, empreintes et versions S3 disponibles de chaque source.
  La sortie est bornée à 5 MB, la destination ne peut pas être une source, et
  aucun `put_object` n'est lancé avant la validation et la lecture complète de
  toutes les sources.

### Sécurité

Le magasin de tokens échouait en OUVERT. Cette version le ferme, reprend chaque
chemin par lequel une panne, une corruption ou une course rendait un accès
accordé ou un succès annoncé à tort, et met la suite de tests sous un job de CI
qui lui est propre. Les chemins sont énumérés ci-dessous plutôt que comptés :
le découpage dépend de la granularité et un chiffre rond donnerait à cette
section une autorité que les comptages de tests, eux, ont vraiment.

Le défaut central : quand S3 devenait injoignable après un démarrage normal,
`initialize()` imprimait un avertissement et rendait la main sans toucher au
cache. Un token révoqué restait donc accepté aussi longtemps que durait la
panne. L'administrateur voyait une révocation réussie, le token continuait de
fonctionner.

#### Comportement en panne

- Le cache déjà chargé reste servi pendant `TOKEN_STORE_CACHE_TTL +
  TOKEN_STORE_STALE_GRACE`, puis l'accès est refusé. Couper net à la première
  micro-coupure casserait le service ; ne jamais couper ignore les révocations.
- `validate_token` lève `TokenStoreUnavailable`. Le middleware MCP et le
  routeur admin rendent **503**, pas 401 : ne pas pouvoir vérifier un accès
  n'est pas la même chose que le refuser, et un 401 pousserait le client à
  remplacer un token parfaitement valide.
- Un délai d'attente croissant, de 1 à 60 secondes, remplace la retentative à
  chaque requête entrante. `_cache_loaded_at` n'étant pas rafraîchi sur échec,
  la condition de rechargement restait vraie en permanence : une panne S3
  produisait un appel S3 par requête.
- Le magasin se répare seul quand S3 revient. `_maybe_refresh_cache` ne dépend
  plus de `_s3_available`, drapeau qui restait faux à vie lorsque S3 était
  injoignable au démarrage : il fallait redémarrer le service.
- Trois réglages : `TOKEN_STORE_CACHE_TTL`, `TOKEN_STORE_STALE_GRACE`,
  `TOKEN_STORE_FAIL_MODE`. Un TTL nul interdit de servir depuis le cache et
  l'emporte sur `fail_open` : entre deux réglages qui se contredisent, le plus
  restrictif gagne.
- La clé bootstrap reste comparée avant toute consultation de S3. C'est une
  décision assumée, pas un oubli : sans elle, la console et le diagnostic
  deviendraient inaccessibles pendant une panne.

**Conséquence d'exploitation à connaître avant de déployer.** Un service dont
S3 est *configuré mais injoignable* rend désormais 503 à tout porteur de token,
là où il rendait 401. Aucun accès n'était accordé dans un cas comme dans
l'autre ; ce qui change est le signal. Le 503 nomme la vraie cause au lieu de
faire croire à un token invalide, mais une sonde qui attendait 401 sur une
requête non authentifiée verra passer des 503, et un client qui réessaie sur
503 réessaiera tant que la configuration reste fausse. Un service dont S3
n'est *pas configuré du tout* continue de rendre 401 : le magasin sait alors
qu'il n'a rien à consulter, et le refus est la réponse juste.

Cette distinction a fait tomber la recette e2e du dépôt, et pour une bonne
raison. L'étape se disait « sans cible Internet, écriture S3 ni secret
externe », mais `.env.example` porte `S3_ENDPOINT_URL=https://s3.fr1.cloud-temple.com`
avec des identifiants factices : le service tentait donc une requête
authentifiée vers le stockage de production depuis un runner public, et le
magasin avalait l'échec, si bien que rien ne le signalait. La recette coupe
maintenant la cible pour de bon et redevient ce qu'elle annonce.

#### Intégrité du chargement

- Un échec de lecture n'est plus confondu avec un magasin vide. Le cache était
  vidé AVANT la boucle de lecture, dont le corps avalait toute erreur : quand
  le listing répondait mais que les lectures échouaient, le service affichait
  « 0 token(s) chargés » comme une réussite pendant que tout le monde recevait
  401. Le cache n'est désormais remplacé qu'après une lecture complète.
- Le nom de l'objet est confronté au champ `token_hash` qu'il contient, et les
  permissions doivent être une liste de chaînes. Une entrée qui ne le vérifie
  pas est écartée et signalée, au lieu d'entrer avec `["access"]` par défaut.
- Un objet disparu entre le listing et la lecture est traité comme une
  révocation concurrente, pas comme une panne.
- `list_objects_v2` est paginé. Au-delà de mille tokens, les suivants
  disparaissaient du cache sans aucun signal.
- `tool_ids` est typé au même titre que `permissions`, **aux deux bouts**.
  `check_tool_access` teste l'appartenance par `in` : sur une liste c'est une
  appartenance, sur une chaîne c'est une sous-chaîne. Un `tool_ids` arrivé sous
  forme de chaîne faisait donc basculer le contrôle d'accès aux outils sans
  qu'aucune erreur ne soit levée. Le contrôle vaut désormais au chargement ET à
  l'écriture : `create()` et `update()` déposaient dans le cache des valeurs
  venues telles quelles du corps JSON de `POST /admin/api/tokens`, si bien
  qu'un contrôle au seul chargement n'aurait tenu que jusqu'au rechargement
  suivant.

#### Mutations

- `update()` travaille sur une copie. `target_data = data` était une référence
  dans le cache : les permissions étaient élevées AVANT l'appel S3, et sur
  échec la méthode rendait une erreur pendant que l'élévation était déjà
  active en mémoire.
- La migration des permissions legacy `read`/`write` n'applique le changement
  en mémoire qu'une fois l'écriture S3 acceptée, et se déroule avant que le
  chargement ne soit déclaré réussi.
- `revoke()` refuse quand S3 est indisponible au lieu de supprimer du seul
  cache local et d'annoncer un succès. Une suppression dont le sort reste
  indéterminé inscrit le token à un registre de révocations incertaines :
  cette instance le refuse, et aucun rechargement ne le réintroduit tant que
  S3 n'a pas confirmé son absence. Le résultat rendu est une erreur explicite,
  pas un succès.
- `create()` rafraîchit le cache avant de vérifier l'unicité de `client_name`.
  Un token créé par une autre instance restait invisible jusqu'au TTL, et
  l'invariant tombait.
- Une date d'expiration illisible ferme la porte. `except Exception: pass`
  laissait ensuite le token être ACCEPTÉ : la seule protection contre un token
  périmé disparaissait dès que sa date était corrompue. La console signale
  désormais ces entrées par `date_invalide` au lieu de les afficher valides.

#### Ce que cette version ne résout pas

**La cohérence entre instances.** Chaque processus a son propre cache ; une
révocation faite sur une instance ne parvient aux autres qu'au rechargement
suivant de leur cache.

**La durabilité du registre de révocations incertaines.** Il vit en mémoire. Si
le processus redémarre avant que la révocation ait été rejouée, et que l'objet
est réellement resté en S3 parce que le `DELETE` avait échoué côté serveur, le
rechargement au démarrage le récupère et le token redevient valide. Le cas est
banal en conteneurs. Le message rendu à l'administrateur le dit maintenant
explicitement et demande de vérifier par une lecture. Fermer le trou demande
une marque de révocation persistée en S3, donc une écriture qui peut échouer
pour la même raison que le `DELETE` : c'est un chantier séparé, tracé comme
tel.

Un objet S3 par token évite en revanche le lost-update des magasins à fichier
unique : deux mutations portant sur des tokens différents ne se marchent jamais
dessus.

### CI

- Nouveau job `suite-unitaire`, sans Docker. La suite était exécutée par
  `python3 -m unittest discover` **à l'intérieur** du job `build-image`, donc
  après deux builds d'image, un démarrage de conteneur et un healthcheck : elle
  se taisait exactement quand autre chose était cassé. Elle en sort.
- Deux planchers de collecte. Un `collect_ignore`, un renommage ou un import
  cassé retirent des tests de la collecte sans produire un seul échec : la
  suite passe au vert en testant moins. Le plancher global voit
  `collect_ignore` ; le plancher par fichier ne le voit pas, parce que nommer
  un fichier le contourne, mais il voit la suppression et le renommage. Les
  deux sont nécessaires.
- La table de mutations tourne en CI (`scripts/mutations_magasin_tokens.py`,
  23 secondes). Les planchers comptent des tests collectés, pas des assertions
  vivantes : vider le corps d'un test en gardant son nom laisse les deux
  planchers verts et `pytest` au vert, protection en moins. La relecture
  indépendante l'a démontré en remettant un défaut en place sans qu'aucun garde
  ne réagisse. Le script remet chaque correctif dans son état d'origine et
  exige qu'au moins un test tombe. Une ancre qui ne s'applique plus fait
  échouer le job, et c'est voulu : un correctif qu'on déplace se réexamine.
- `pytest.ini` avec `--strict-markers` et un délai de 60 secondes par test.
- `requirements-dev.txt` fige le harnais de test. Il n'est pas installé par
  l'image.

### Tests

49 tests ajoutés sur le magasin de tokens, 102 au total. Chaque correctif est
prouvé par mutation : remettre le comportement d'origine fait tomber au moins
une assertion. 24 mutations, 24 détectées, deux passes identiques, et la table
est rejouée par la CI à chaque changement.

Le comportement en panne est aussi vérifié hors harnais, sur le service réel
contre un vrai S3 qu'on éteint. La recette est dans le dépôt et se rejoue :
`./scripts/e2e_panne_s3.sh`. Token accepté, S3 coupé, le même token reçoit 503
pendant que la clé bootstrap et `/health` restent joignables et qu'une
révocation est refusée au lieu d'être simulée, puis S3 revient et le token
repasse sans redémarrage. Comme la recette de `scripts/test_service.py`, elle
relève de la qualification manuelle : elle tire une image externe et construit
l'image du service.

Deux tests le disent explicitement : celui de la clé bootstrap et celui du
verrou réentrant épinglent des décisions de conception qui n'ont pas changé.
Ils passeraient aussi contre l'ancien code, ils servent de garde et non de
preuve.

## [0.7.1] — 2026-09-16

### Added
- **Corpus de règles agentiques `Cloud-Temple/agentic-rules` v1.1.0**, vendoré
  à la racine avec son empreinte de provenance (tag `v1.1.0`, commit
  `db3c642`) et un job de conformité qui compare les douze fichiers distribués
  à l'octet près. Le dépôt n'avait jusqu'ici aucune règle : ni `AGENTS.md`, ni
  `CLAUDE.md`, ni `QWEN.md`. Un agent y travaillait sans prérequis mémoire,
  sans règle de revue indépendante et sans workflow Git.

  La v1.1.0 ajoute la conduite à tenir quand l'espace mémoire configuré n'existe
  pas encore sur le serveur : il se crée, de façon bornée, au lieu d'arrêter le
  travail au démarrage.

  Configuration du dépôt dans `AGENTIC_RULES/project.config.yml` : espace
  mémoire `mcp-tools` sur `my-live-memory`, langue publique `fr`, relecteur
  `codex`, Graph Memory désactivé.

  Aucune dépendance ajoutée et aucun effet sur les images : les deux Dockerfile
  ne copient que leurs entrées explicites, jamais le contexte de build.

## [0.7.0] — 2026-09-03

Cette version introduit le service `mcp-cybersec`, publiable et déployable
indépendamment du service historique `mcp-tools`.

### Added
- **`mcp-cybersec`, second service MCP déployable séparément** — image,
  compose, WAF, port et réseaux propres. Le service historique `mcp-tools` et
  son catalogue ne sont pas modifiés.
- **Campagnes sous mandat** — création en état `prepared`, approbation
  administrative avec snapshot immuable et hash, fenêtre temporelle,
  capacités, limites de débit et arrêt d'urgence persistés dans S3.
- **Outillage cyber borné (13 outils)** — `campaign`, `scope`, `network`,
  `http`, `nmap`, `nuclei`, `evidence`, `shell`, `files`, `token` et les trois
  outils système. Les jobs `nmap` et `nuclei` sont asynchrones, idempotents et
  annulables.
- **Console `/admin` et CLI Click cybersec** — suivi des campagnes, mandats,
  jobs, preuves et tokens, avec journal d'activité corrélé réutilisant le
  socle observabilité déjà qualifié.
- **Recette laboratoire locale** — overlay Compose isolé, cible privée sans
  port exposé, manifeste `laboratory=true` et templates Nuclei officiels
  épinglés avec leur provenance.

### Fixed
- **Runners Docker exécutables** — syntaxe des bind mounts corrigée, répertoire
  runtime partagé avec le démon Docker, bridge scanner créé avant les jobs et
  mode découverte Nmap limité à `-sn` sans options incompatibles.
- **Verdict `tools/list`** — le probe SSE borné accepte désormais le catalogue
  Cybersec de 11,6 Ko ; un `tools/list` effectivement remis à l'ASGI n'est plus
  classé à tort `response_missing` dans `/admin` et la CLI.
- **Bornes de mandat exécutoires** — les ports, chemins URL, classes de test,
  débits Nmap et timeouts globaux sont maintenant refusés ou bornés avant le
  trafic ; Nuclei exige une URL explicite pour conserver port et chemin.
- **Publication d'une version déjà préparée** — le script de release tague le
  commit courant quand `VERSION` et les labels portent déjà la version cible,
  sans tenter de fabriquer un commit vide.
- **Probe d'import CI** — les vérifications Python remplacent explicitement
  l'entrypoint serveur de l'image afin de terminer au lieu de laisser le job
  GitHub Actions bloqué sur un serveur actif ; la recette MCP reçoit la même
  clé éphémère que le serveur Docker au lieu du placeholder de développement.
- **Recette CI réellement hermétique** — le smoke CLI vérifie health, catalogue,
  parité `/admin`, activité et shell interactif sans cible Internet ni mutation
  S3 ; la recette complète reste réservée à la qualification manuelle.
- **Scan d'images exécutable en CI** — Trivy remplace Docker Scout, qui
  s'arrêtait avant analyse faute d'éligibilité du compte GitHub Actions ; les
  vulnérabilités HIGH/CRITICAL des images service et sandbox sont rapportées.

### Security
- **Isolation stricte** — tenant obligatoire pour les tokens de mission,
  préfixe S3 par tenant/campagne, accès `files` limité au workspace de sa
  campagne, aucun accès agent au bucket, aux secrets ou au socket Docker.
- **Contrôle de périmètre systématique** — validation DNS/IP/URL, refus des
  plages privées, loopback et metadata, puis revalidation avant les actions
  réseau et les redirections HTTP. Nuclei reçoit les IP déjà validées (avec
  Host/SNI contrôlé), ce qui ferme la fenêtre de DNS rebinding. L'exception
  laboratoire exige les trois conditions explicites : mode local, CIDR local
  et mandat approuvé.
- **Shell sans réseau** — le shell de campagne est lancé avec
  `--network=none`, racine en lecture seule et ressources bornées. Les accès
  réseau passent uniquement par les outils à mandat (`network`, `http`,
  `nmap`, `nuclei`). Les artefacts de sortie contenant un lien symbolique ou
  sortant du workspace sont refusés avant toute écriture S3.
- **Secrets séparés** — seules les variables `CYBERSEC_*`, prévues pour une
  injection Vault, sont acceptées. Les identifiants, bucket et tokens de
  `mcp-tools` ne sont jamais repris, et le harnais E2E n'affiche plus aucun
  fragment de bearer dans ses journaux.

## [0.6.1] — 2026-08-29

### Added
- **Verdict de trace exploitable** — le flux d'activité groupe désormais les étapes par `trace_id` et expose l'état d'exécution, l'état de transport, le verdict terminal, les évictions du buffer, l'intégrité de chronologie et les corrélateurs sûrs (`call_id`, ID JSON-RPC, acteur, référence de session hachée).
- **Recherche précise** — `/admin/api/activity` et `system_activity` acceptent `trace_id` et `call_id`; une recherche ciblée conserve toute la chronologie concernée.
- **Journal HTTP corrélé** — les requêtes MCP comme les routes Admin alimentent le même journal HTTP avec leur `trace_id`; les lectures de journaux sont exclues pour éviter l'auto-bruit.

### Fixed
- **Fausse complétion de réponse** — une réponse n'est marquée terminée qu'après acceptation du corps par l'ASGI. Un échec d'émission est rendu comme `response_delivery_failed`, distinct d'une réponse MCP absente ou d'un résultat distant incertain.
- **Restitution CLI/Admin** — la CLI Click et le shell affichent par défaut une vue corrélée lisible, avec détails ou JSON machine sur demande, conforme à la vue `/admin`.
- **Verdicts conservateurs** — un appel MCP trop volumineux pour inspecter ses métadonnées reste tenu à une enveloppe terminale ; un flux SSE vide ne peut donc plus devenir un faux succès. Une annulation de mutation HTTP ou S3 indique `remote_result_uncertain`.
- **Journal HTTP Admin** — le statut vient désormais du message ASGI effectivement accepté. Une erreur métier d'outil encapsulée par le SDK retourne `422`, et une exception avant réponse est journalisée `500`, jamais `200` ou `0`.

## [0.6.0] — 2026-08-29

Migration majeure du SDK MCP et traçabilité d'exécution exploitable dans la console d'administration. Aucun changement de protocole requis côté agents existants : le transport Streamable HTTP historique reste accepté.

### Added
- **Journal d'activité corrélé** — chaque appel HTTP/MCP est tracé de sa réception à sa clôture : méthode RPC, outil, acteur, statut HTTP, octets émis, durée, annulation et erreur. La console `/admin` propose un onglet « Déroulé des appels » et l'outil admin `system_activity` rend ces traces disponibles aux agents autorisés
- **Diagnostic transport SSE** — un `POST /mcp` qui ferme un flux `text/event-stream` sans octet produit l'événement `transport.sse_empty`, sans confondre la fermeture normale de session avec une anomalie
- **Couverture E2E enrichie** — contrôles des traces admin, de leur refus pour un token non-admin, de l'alignement `mcp` / `mcp-types` v2, et de la parité de catalogue entre le CLI Click et `/admin`

### Changed
- **SDK MCP v2.1.1** ([#8](https://github.com/Cloud-Temple/mcp-tools/issues/8)) — serveur migré de `FastMCP` vers `MCPServer`, appels internes sur les API publiques `list_tools()` / `call_tool()`, et client CLI / recette sur `streamable_http_client` et `httpx2`
- **Compatibilité transport** — le serveur v2 conserve les sessions Streamable HTTP du client MCP 1.28, validées en recette contre un appel `date`
- **Catalogue d'outils** — `system_activity` devient le 13e outil ; `--tools all`, l'admin, le CLI Click, le shell interactif et la documentation affichent désormais 13 outils. La commande administrative `activity` est disponible dans les deux interfaces terminal

### Fixed
- **Annulation de sandbox** — `shell`, `network`, `http`, `ssh`, `files` et `calc` détruisent leur conteneur Docker sur annulation du call MCP v2 ; pour SSH, la trace indique explicitement que le résultat distant peut rester indéterminé
- **Secrets dans les journaux** — les arguments sensibles et les erreurs de validation ne sont plus recopiés dans l'audit admin ; les mots de passe, clés privées, tokens, commandes, corps et en-têtes sont masqués avant enregistrement
- **Console admin v2** — exécution des outils et lecture des schémas utilisent les API publiques du SDK ; les retours MCP en erreur et les interactions multi-tour non supportées sont traités explicitement
- **JSON du CLI** — `--json` écrit maintenant un flux JSON brut et parseable, sans repli de ligne Rich ; le CLI peut donc être comparé de façon fiable à `/admin` ou consommé par un script

## [0.5.2] — 2026-08-06

Outillage de publication. Aucun changement fonctionnel ni de dépendance : `src/` et `requirements.lock` sont inchangés.

### Added
- **`scripts/check_release_coherence.py`** — garde branché en CI (job `coherence-version`, déclenché aussi sur les tags `v*`). Échoue si `main` porte un `VERSION` correspondant à un tag pointant un **autre** commit, si un tag `vX.Y.Z` désigne un commit dont `VERSION` ≠ X.Y.Z, ou si un tag est publié sans entrée CHANGELOG. Le 2026-08-06, du travail avait été fusionné après la publication de v0.5.0 sans bump ni tag : la plateforme s'est vu annoncer une cible de déploiement qui a changé sous elle. Le garde reproduit ce cas et échoue dessus
- **`scripts/release.sh`** — rend la publication atomique : bump `VERSION` et `LABEL`, contrôles préalables (branche `main`, arbre propre, synchro `origin`, tag libre, CHANGELOG rédigé, aucun `.env` suivi par git), gardes de cohérence et de reproductibilité, puis commit + tag + release. `DRY_RUN=1` contrôle tout sans publier

### Fixed
- **Bits exécutables absents des scripts** — `core.fileMode=false` sur ce dépôt rend `chmod` invisible à git : `scripts/lock_requirements.sh` était livré en `100644`, donc `./scripts/lock_requirements.sh` — la commande documentée dans le README et le `Dockerfile` — échouait en « permission denied » depuis un clone neuf. Corrigé via `git update-index --chmod=+x`

## [0.5.1] — 2026-08-06

Durcissement de la recette E2E. Aucun changement d'artefact : `src/` et `VERSION` sont inchangés, l'image `v0.5.0` reste bit-à-bit identique.

### Fixed
- **`test_14_cli` ne s'exécutait jamais** — ses 52 assertions étaient enregistrées dans `TEST_REGISTRY` mais absentes de la séquence du run complet. Elles ne tournaient qu'avec `--test cli` explicite. La suite passe de 132 à 186 assertions
- **Deux assertions ne pouvaient pas échouer** — `perplexity citations` et `perplexity_doc citations` étaient des `record(..., True)` enfermés dans un `if citations:`. Citations présentes ⇒ succès automatique ; citations absentes ⇒ rien d'enregistré, l'anomalie passait inaperçue. Remplacées par une vérification réelle du type et du caractère non vide
- **Les tests Perplexity confondaient panne externe et défaut de code** — un `401 insufficient_quota` produisait un échec, donc un rouge permanent qu'on finit par ignorer. Discrimination ajoutée sur des signatures d'indisponibilité explicitement listées (quota, clé absente, 429, 502/503/504) ; toute autre erreur reste un échec

### Security
- **`.gitignore` ne couvrait pas les sauvegardes d'éditeur** — `.env` était ignoré mais pas `.env~`, qui contient exactement les mêmes secrets (identifiants S3, clé API). Un `git add -A` l'a mis en index le 2026-08-06 ; c'est la protection de secrets de GitHub qui a bloqué le push, pas nos règles. Aucune fuite. Motifs `*~`, `*.bak`, `*.orig` et `.env.*` ajoutés, avec exception explicite pour `.env.example`

### Added
- **`--test` accepte une liste** séparée par des virgules, pour que la CI lance un sous-ensemble en un passage
- **Recette E2E en CI** — 132 assertions hermétiques sur 9 outils, sans secret externe. Restent manuels et documentés comme tels : `token` et `admin` (identifiants S3), les deux `perplexity` (clé facturée), les cas SSH positifs (cible réelle)

## [0.5.0] — 2026-08-06

Build reproductible et remédiation de sécurité. Aucun changement fonctionnel : les 12 outils, leurs signatures et l'API sont inchangés.

### Fixed
- **v0.4.1 non reconstructible depuis son tag** ([#2](https://github.com/Cloud-Temple/mcp-tools/issues/2)) — `requirements.txt` déclarait `mcp[cli]>=1.8.0` sans borne haute. La sortie de MCP SDK 2.0.0, qui supprime `mcp.server.fastmcp`, rendait tout rebuild d'un tag publié inexécutable (`ModuleNotFoundError`), bloquant la recréation de l'unité Tools côté plateforme. Le tag applicatif était immuable, son build ne l'était pas
- **Le client MCP cassait aussi**, angle absent de l'issue — `streamablehttp_client` disparaît également en 2.0.0, ce qui briserait `scripts/cli/client.py` et la suite E2E sans qu'un healthcheck conteneur ne le détecte

### Security
- **`setuptools` 79.0.1 → 83.0.0** — PYSEC-2026-3447 (contournement d'exclusion `MANIFEST.in` sur systèmes de fichiers normalisants). Exploitabilité nulle dans cette image, qui ne construit aucune sdist, mais remontée par tout scanner de conformité. Avait échappé au premier audit car `pip freeze` exclut l'outillage par défaut
- **Docker CLI 27.4.1 → 29.7.2** — le binaire statique embarquait Go stdlib 1.22.10, porteuse de 18 CVE dont 2 critiques (CVE-2025-68121, CVE-2025-22871). Surface invisible pour `pip-audit`, qui n'audite que le Python
- **Sandbox : Alpine 3.20 → 3.24** — la 3.20 est sortie du support et cumulait **47 CVE critiques ou hautes sur 17 paquets**. Ramené à 3 vulnérabilités hautes, **zéro critique** : les critiques `curl`, `nodejs`, `openssl` et `expat` sont éliminées
- **`pillow` 12.2.0 → 12.3.0** dans la sandbox — 10 CVE hautes (dont CVE-2026-54058, CVE-2026-59197, CVE-2026-59204). Installée depuis la roue musllinux officielle, sans compilation
- **`git` retiré de l'image de service** — appelé par aucun outil (l'outil `git` est en Phase 2), mais il tirait 5 paquets `perl` porteurs de 2 CVE critiques marquées « not fixed » par Debian. Aucune perte de fonctionnalité : le tool `shell` n'exécute jamais dans l'image de service, il délègue à `mcp-tools-sandbox`, où `git` reste présent

### Added
- **`requirements.lock`** — clôture transitive complète (51 paquets, outillage `pip`/`setuptools`/`wheel` inclus), générée dans l'image cible. C'est désormais lui qu'installe le `Dockerfile`
- **`scripts/lock_requirements.sh`** — régénère le lock **dans** `python:3.11-slim` linux/amd64. Un `pip freeze` lancé sur un poste de développement résoudrait d'autres versions et produirait un lock faux
- **`test_15_reproducibility`** (`--test reproducibility`) — 8 contrôles : bornes de dépendances, présence et cohérence du lock, plafond `mcp < 2.0`, imports serveur **et** client dans l'image, `pip check`, `pip-audit`. Exécutable sans serveur, pour la CI
- **CI GitHub Actions** (`.github/workflows/build.yml`) — le dépôt n'en avait aucune, c'est pourquoi l'incident n'a été découvert qu'au moment d'un déploiement. Build frais, démarrage, healthcheck et scan CVE des deux images, avec un passage hebdomadaire qui détecte la dérive amont avant qu'elle ne bloque

### Changed
- **`requirements.txt` devient un contrat de compatibilité**, plus la source d'installation. Les 10 dépendances directes portent désormais une borne haute
- **`mcp[cli]` → `>=1.29.0,<2.0`**, figé à 1.29.0 par le lock. Le plafond ne peut être relevé sans réécrire les 11 fichiers de `src/` qui importent `FastMCP`, plus la CLI et la suite E2E
- **Images de base épinglées par digest** (`python:3.11-slim`, `alpine:3.24`) — un tag mouvant annulait la reproductibilité que cette version installe
- **`LABEL version`** du `Dockerfile` corrigé : il affichait encore `0.1.0`

### Known issues
- **`perl-base`** subsiste dans l'image de service : 2 CVE critiques et 2 hautes, toutes « not fixed » côté Debian. Le paquet est `Essential: yes` et livré par `python:3.11-slim` lui-même ; le retirer casserait dpkg. Exploitabilité nulle en pratique — le service n'exécute jamais perl. S'en affranchir suppose de changer d'image de base, décision volontairement hors périmètre
- **`msgpack` et `pkg_resources`** : 1 CVE haute chacun, **vendorés dans pip**, donc non upgradables séparément et jamais exécutés. `pip` doit rester dans l'image, le critère d'acceptation de l'issue #2 exigeant d'y lancer `pip show mcp`
- **`jq` et `wget`** dans la sandbox : 3 CVE hautes sans correctif publié dans Alpine 3.24

## [0.4.1] — 2026-06-29

### Fixed
- **OAuth well-known endpoints bloqués** — Les endpoints `/.well-known/oauth-protected-resource`, `/.well-known/oauth-authorization-server`, `/.well-known/openid-configuration` et `/register` retournaient 401 au lieu de 404. Le SDK MCP >= 2025-11-25 interprète un 401 sur ces endpoints comme "serveur cassé" et abandonne la connexion. Fix : `AuthMiddleware` retourne désormais 404 pour tous les chemins `/.well-known/*` et `/register` (RFC 9728, MCP Authorization spec 2025-11-25)

### Added
- **Tests OAuth discovery** — 5 nouveaux cas de test dans `test_02_auth` vérifient que les endpoints well-known et `/register` retournent 404

## [0.4.0] — 2026-05-21

### Added
- **Timeout dédié Perplexity** (`PERPLEXITY_TIMEOUT`) — Nouveau paramètre de configuration isolant le timeout des appels Perplexity API du timeout global des outils. Défaut : 600s (10 min). Les modèles `sonar-reasoning-pro` en mode `detailed` prennent 60-120s, le timeout global de 60s causait des échecs systématiques
- **Variables `TOOL_*` dans docker-compose.yml** — Les 5 variables de limites globales (`TOOL_MAX_OUTPUT_CHARS`, `TOOL_MAX_CONCURRENT`, `TOOL_DEFAULT_TIMEOUT`, `TOOL_MAX_TIMEOUT`, `PERPLEXITY_TIMEOUT`) sont désormais transmises au conteneur, permettant l'override par l'opérateur sans rebuild

### Changed
- **`tool_default_timeout`** — Défaut relevé de 60s à 600s (filet de sécurité global). Les outils sandbox conservent leur propre limite (`sandbox_max_timeout=30s`)
- **`tool_max_timeout`** — Défaut relevé de 60s à 600s (cohérence avec `tool_default_timeout`)
- **`perplexity.py`** — Utilise `settings.perplexity_timeout` au lieu de `settings.tool_default_timeout` pour les deux outils (`perplexity_search` et `perplexity_doc`)
- **`.env.example`** — Documenté avec les nouvelles valeurs de timeout et le paramètre `PERPLEXITY_TIMEOUT`

### Removed
- **Starter-kit** — Le dossier `starter-kit/` (boilerplate, CLINE_SETUP.md, README.md) a été retiré du dépôt. Le boilerplate est désormais maintenu séparément

## [0.3.1] — 2026-03-24

### Security
- **§3.6 Timing attack bootstrap key** — Remplacement de `==` par `hmac.compare_digest()` pour la comparaison de la bootstrap key admin dans `middleware.py` et `admin/api.py`. Élimine le canal auxiliaire de timing permettant de deviner la clé caractère par caractère
- **§3.7 Bootstrap key par défaut** — Ajout d'une vérification au démarrage (`server.py`) : affichage d'un avertissement ⚠️ CRITIQUE si `ADMIN_BOOTSTRAP_KEY` n'a pas été modifiée depuis la valeur par défaut `change_me_in_production`
- **§3.8 Token en query string supprimé** — Le support `?token=` dans `middleware.py` a été retiré. Seul le header `Authorization: Bearer <token>` est désormais accepté. Les query strings sont loguées par les proxies, navigateurs et headers Referer, exposant les tokens
- **§3.9 Audit persisté sur stderr** — Chaque entrée du journal d'audit est désormais dupliquée sur `stderr` en JSON structuré, permettant la collecte par Docker logs → Loki/ELK/CloudWatch. Le ring buffer mémoire (500 entrées) est conservé pour la console admin

### Added
- **`_security_checks()`** — Nouvelle fonction dans `server.py` vérifiant au démarrage la bootstrap key et l'état de la sandbox
- **Warning sandbox désactivée** — Avertissement au démarrage si `SANDBOX_ENABLED=false` (exécution locale = RCE sur l'hôte)
- **Rapport d'audit enrichi** — `DESIGN/mcp-tools/SECURITY_AUDIT.md` étendu avec §3.6-§3.9, statuts de correction pour §3.2/§3.3, et tableau historique des 9 vulnérabilités

### Fixed
- **Tests WAF corrigés** — Les tests 13e/13f ciblaient `/admin/api/health` (exclue du WAF) au lieu de `/health` (protégée par Coraza). Corrigé pour tester la bonne route → 138/138 PASS

## [0.3.0] — 2026-03-24

### Added
- **Console Admin v2** — Refonte complète de l'interface `/admin` :
  - **Token update** (PUT) — Modification des permissions, tool_ids et email via modal d'édition
  - **Token purge** — Suppression en masse des tokens expirés (POST /admin/api/tokens/purge)
  - **Journal d'audit** — Ring buffer 500 entrées traçant QUI fait QUOI (acteur, action, cible, détails)
  - **Tool picker intelligent** — 6 catégories avec descriptions, boutons Tout/Rien, masquage auto de l'outil `token` pour les non-admin
  - **Permissions access/admin** — Sélecteur radio avec aide contextuelle, picker désactivé pour admin
  - **Info token formatée** — Modal structuré (plus de dump JSON brut)
  - **Help banner** — Explication du modèle de permissions en haut de la page tokens
  - **Onglets Activité** — Journal d'audit + Requêtes HTTP avec filtres et recherche
- **Tests CLI E2E (test_14_cli)** — 38 tests via subprocess couvrant les 13 commandes Click : health, about, run-shell, network, http, date, calc, token (cycle create→info→update→revoke), files, et 11 --help
- **Endpoint GET /admin/api/audit** — Journal d'audit détaillé (actions token_create/update/revoke/purge, tool_run, login_failed)
- **TokenStore.purge_expired()** — Suppression en masse des tokens expirés de S3

### Changed
- **WAF Caddyfile** — Route `/admin*` bypassée du WAF Coraza (auth gérée par AdminMiddleware, Coraza bloquait les PUT)
- **Permissions corrigées** — Interface admin utilise le modèle `access`/`admin` (plus de read/write obsolètes)
- **Tool picker admin-only** — La catégorie "Administration" (outil `token`) est masquée pour les tokens non-admin
- **Docstrings scripts** — `mcp_cli.py` et `test_service.py` enrichis avec liste des 13 commandes et 15 catégories de tests

### Fixed
- **"Réponse vide" sur PUT** — WAF Coraza bloquait les requêtes PUT vers `/admin/api/*`
- **Outil `token` dans le picker non-admin** — La catégorie "Administration" n'apparaît plus quand la permission est "access"
- **Picker actif pour admin** — Le tool picker se désactive correctement quand on choisit la permission "admin"

## [0.2.2] — 2026-03-23

### Added
- **Opération `token update`** — Nouvelle opération pour modifier un token existant sans le révoquer. Permet de changer `tool_ids`, `permissions` et `email` tout en conservant le token brut. Implémenté dans `TokenStore.update()`, `token.py`, CLI Click (`token update`) et shell interactif
- **Support `tool_ids=["all"]`** — Le mot-clé `all` dans `tool_ids` est résolu côté serveur en la liste complète des 12 outils (`ALL_TOOL_IDS` dans `token.py`). Fonctionne pour `create` et `update`. Simplifie la création de tokens avec accès total : `token create agent --tools all`
- **Protection fail-closed explicite à la création** — `token create` refuse désormais de créer un token non-admin avec `tool_ids=[]` (vide) et retourne un message d'erreur clair expliquant le fail-closed (§3.2) avec suggestion d'utiliser `tool_ids=['all']`

### Changed
- **CLI Click : 15 paramètres MCP manquants ajoutés** — Audit complet paramètre par paramètre des 12 outils MCP (65 params). Corrections :
  - `run-shell` : ajout `--shell` (bash/sh/python3/node), `--network` (flag ⚠️ ÉLÉVATION DE PRIVILÈGE)
  - `http` : ajout `--header/-H` (répétable), `--body/-b` (texte brut), `--auth-type` (basic/bearer/api_key), `--auth-value`, `--method` étendu (PATCH/HEAD)
  - `files` : ajout opérations `versions`/`enable_versioning` au Choice, `--version-id`, `--access-key`, `--secret-key`, `--region`
  - `network ping` : ajout `--count` (1-10)
  - `search` / `doc` : ajout `--model` (Perplexity)
  - `date` : correction type `--days`/`--hours`/`--minutes` de int → float (aligné MCP)
- **Shell interactif aligné** — Toutes les commandes du shell interactif acceptent désormais tous les paramètres MCP via `--key value`. Commande `run` enrichie (--shell, --cwd, --timeout, --network). Autocomplétion étendue avec toutes les options
- **Token CLI** — 5 sous-commandes : `create`, `list`, `info`, `update`, `revoke`. Documentation enrichie avec liste des 12 outils disponibles et avertissement fail-closed
- **Affichage Rich** — Ajout de l'affichage pour les opérations S3 `versions` (tableau) et `enable_versioning` (message)
- **Documentation CLI** — Docstring `mcp_cli.py` enrichi avec exemples de toutes les commandes. Chaque commande Click documentée avec commentaire `# MCP params:` et exemples complets

## [0.2.1] — 2026-03-23

### Security
- **Audit de sécurité complet** — Rapport d'audit rédigé (`DESIGN/mcp-tools/SECURITY_AUDIT.md`). Architecture qualifiée "niveau Entreprise" par l'auditeur. 5 vulnérabilités identifiées, 3 corrigées dans cette version
- **§3.2 Fail-Closed `tool_ids`** (`context.py`) — Un token non-admin avec `tool_ids=[]` (vide) est désormais **refusé** au lieu d'avoir accès à tous les outils. Seuls les tokens `admin` conservent l'accès universel implicite. Applique le principe de moindre privilège. ⚠️ **Breaking change** : les tokens `access` existants avec `tool_ids=[]` doivent être mis à jour avec une liste explicite d'outils, ou promus en `admin`
- **§3.3 sshpass masqué** (`ssh.py`) — Le mot de passe SSH est passé via la variable d'environnement `SSHPASS` + flag `-e` au lieu de l'argument `-p` en ligne de commande. Masque le mot de passe de `/proc/[pid]/cmdline` dans le conteneur éphémère
- **§3.4 Documentation `network=true`** (`shell.py`) — Description du paramètre `network` enrichie avec ⚠️ ÉLÉVATION DE PRIVILÈGE pour alerter les LLMs que cette option retire l'isolation réseau et `noexec` de `/tmp`

### Fixed
- **Script SSH `set -e` masquait les erreurs** (`ssh.py`) — Le `set -e` dans le script shell généré provoquait une sortie immédiate avant `EXIT=$?` en cas d'échec SSH. Le parser recevait un output vide et retournait `exit_code=0` par défaut. Suppression de `set -e` : les exit codes sont capturés explicitement
- **Tests E2E permissions obsolètes** (`test_service.py`) — Les créations de tokens de test utilisaient `["read", "write"]` (modèle v0.1.8 obsolète). Corrigé en `["access"]` (modèle v0.1.9+)
- **Test token cleanup** (`test_service.py`) — Ajout d'un nettoyage préventif des tokens résiduels de runs précédents. Assertion `count=0` remplacée par vérification ciblée du `client_name` (cohabitation avec tokens de production)

### Changed
- **Rate-limit WAF augmenté** (`waf/Caddyfile`) — MCP : 300→1000 req/min, API : 30→100 req/min, Global : 500→2000 req/min. L'ancien rate-limit bloquait les suites de tests E2E complètes (~138 tests × 4-5 req HTTP chacun). Commentaires dans le Caddyfile mis à jour
- **138 tests E2E** — Total porté à 138 tests (vs ~108 en v0.2.0). Tous passent ✅

## [0.2.0] — 2026-03-23

### Added
- **Paramètre `network` sur le tool shell** — Nouveau paramètre `network: bool = false` (65ème paramètre MCP). Quand activé (`network=true`), le conteneur sandbox passe de `--network=none` à `--network=bridge` avec DNS, permettant `pip install`, `curl`, `wget`. Contraintes adaptées : tmpfs 256m (vs 32m), pids-limit 50 (vs 10), tmpfs supplémentaires sur `~/.local` (128m) et `~/.cache` (64m) pour pip
- **14 packages Python pré-installés dans l'image sandbox** — numpy, pandas, requests, beautifulsoup4, lxml, pyyaml, scipy, matplotlib, pillow, boto3, tabulate, toml, chardet, dateutil. Utilisables sans réseau (`network=false`). Packages Alpine pré-compilés (`py3-*`) pour limiter la taille de l'image
- **Variables d'environnement sandbox** — `OPENBLAS_NUM_THREADS=1` (évite conflit OpenBLAS vs pids-limit), `OPENBLAS_MAIN_FREE=1`, `PIP_BREAK_SYSTEM_PACKAGES=1` (fix PEP 668 Alpine Python, uniquement quand `network=true`)
- **6 nouveaux tests E2E shell** — Packages pré-installés (numpy v1.25.2, pandas v2.0.3, requests v2.32.4), curl avec `network=true` (HTTP 200), pip install + import (`cowsay`), régression `network=false` (toujours isolé). Total recette : ~108 tests
- **Documentation d'audit des tests** (`DESIGN/mcp-tools/TESTS_AUDIT.md`) — Référentiel exhaustif des ~108 tests E2E organisé par catégorie (14 catégories), avec explication de chaque test, critères de succès, matrice de sécurité sandbox, et classification par niveau de risque (critique/isolation/fonctionnel)

### Changed
- **Image sandbox enrichie** (`sandbox/Dockerfile`) — Passage de 1 package pip (boto3) à 14 packages Python. Utilisation des packages Alpine natifs (`py3-numpy`, `py3-pandas`, etc.) quand disponibles pour éviter la compilation C
- **Sécurité tmpfs différenciée** — `noexec` conservé sur tmpfs `/tmp` quand `network=false` (isolation maximale), retiré quand `network=true` (pip en a besoin)
- **65 paramètres MCP** — Ajout du paramètre `network` (total : 65 paramètres documentés avec `Annotated[type, Field(description="...")]`)

## [0.1.9] — 2026-03-23

### Changed
- **Simplification des permissions : `access`/`admin`** — Les permissions `read`/`write` (jamais vérifiées, inadaptées aux tools mixtes http/ssh/files) sont remplacées par un modèle à 2 niveaux : `access` (peut appeler les outils via `tool_ids`) et `admin` (accès total + gestion tokens). `check_tool_access()` vérifie désormais la permission `access` avant d'autoriser l'appel
- **Migration forcée des tokens** — Au démarrage, `_migrate_permissions()` détecte les tokens S3 avec anciennes permissions `read`/`write` et les réécrit automatiquement avec `access`. Log : `🔄 Token Store: N token(s) migrés (read/write → access)`
- **CLI et doc alignés** — `--permissions` default `access` (CLI Click + shell), exemples mis à jour, ARCHITECTURE.md corrigé

### Added
- **Tests WAF Coraza (OWASP CRS)** — 6 tests E2E (`--test waf`) vérifiant le blocage actif du WAF : XSS dans URL, SQL injection dans URL, path traversal (défense en profondeur : 401 auth ou 403 WAF), OS command injection via User-Agent (Shellshock), XSS via header Referer. `SecRuleEngine On` avec seuil anomaly score 5. Total recette : ~102 tests

### Fixed
- **Permissions `read`/`write` non implémentées** (Known Issue v0.1.8) — Résolu par simplification du modèle. Le mécanisme `tool_ids` fournit un contrôle plus fin et plus adapté que read/write pour un serveur de tools

## [0.1.8] — 2026-03-12

### Added
- **Champ `email` sur les tokens** — Nouveau paramètre optionnel `email` pour la traçabilité des propriétaires de tokens. Stocké dans le JSON S3, affiché dans `token list` (colonne Email), `token info` et `token create`. Rétrocompatible : les tokens existants sans email affichent une cellule vide
- **CLI `--email`** — Option `--email` sur `token create` (Click et shell interactif). Ex : `token create ct-user --email user@cloud-temple.com --expires 180`
- **Console admin** — Le formulaire de création de token dans `/admin` supporte le champ `email`

### Changed
- **64 paramètres MCP** — Le nouveau paramètre `email` porte le total à 64 paramètres documentés avec `Annotated[type, Field(description="...")]`

## [0.1.7] — 2026-03-08

### Fixed
- **Bug critique `tool_ids` vide** — Un token créé sans `tool_ids` (accès à tous les outils attendu) voyait TOUS ses accès refusés. La condition `if not tool_ids or ...` dans `check_tool_access()` bloquait quand la liste était vide. Corrigé en `if tool_ids and ...` → liste vide = accès total (convention Cloud Temple §3 ARCHITECTURE.md)

### Improved
- **Descriptions des paramètres MCP** — Ajout de `Annotated[type, Field(description="...")]` sur les **63 paramètres** des 13 tools MCP (9 fichiers). Les clients MCP (Cline, Claude Desktop, etc.) affichent désormais une description utile pour chaque paramètre au lieu de "No description". Chaque description est concise et adaptée pour un usage par LLM (valeurs possibles, exemples, contraintes)

### Added
- **Guide Cline/VSCodium** (`starter-kit/CLINE_SETUP.md`) — Guide complet pour configurer un serveur MCP dans Cline : chemins par OS (macOS/Linux/Windows, VS Code et VSCodium), config minimale, bootstrap key, token S3, multi-serveurs, debug (point rouge/orange), serveur distant, SSE vs Streamable HTTP
- **Section Cline dans README.md** — Configuration rapide avec exemple JSON et commande de création de token dédié

### Changed
- **Starter-kit entièrement mis à jour** — Boilerplate aligné sur les innovations mcp-tools v0.1.6 :
  - `server.py` : `mcp.streamable_http_app()` (remplace `mcp.sse_app()`), pile 5 middlewares ASGI, bannière dynamique `_build_banner()`, `HealthCheckMiddleware`
  - `client.py` : SDK MCP `streamablehttp_client` (remplace `httpx-sse`)
  - Nouveau : `admin/middleware.py` + `admin/api.py` + `static/admin.html` (console admin web SPA)
  - Nouveau : `auth/token_store.py` (Token Store S3 + cache TTL 5min)
  - Nouveau : `__main__.py` (`python -m mon_service`)
  - `auth/middleware.py` : supprimé `HostNormalizerMiddleware`, ajout ring buffer 200 entrées
  - `waf/Caddyfile` : `/sse` → `/mcp`, port 8082
  - `docker-compose.yml` : `expose` au lieu de `ports`, WAF port 8082
- **DESIGN/mcp-vault/ARCHITECTURE.md** v0.2.1-draft — Aligné avec innovations mcp-tools : pile 5 middleware ASGI, console admin web, WAF dans docker-compose, ContextVar, Token Store cache TTL, ring buffer, sécurité enrichie (9 couches)

## [0.1.6] — 2026-03-07

### Added
- **Console d'administration web** (`/admin`) — Interface SPA reprenant le design Cloud Temple (dark theme #0f0f23, accent #41a890). 4 vues : Dashboard (état serveur, stats tokens), Tools (exécution interactive avec formulaires dynamiques et listes déroulantes pour les enums), Tokens (CRUD avec checkboxes tool_ids), Activité (logs temps réel avec auto-refresh)
- **AdminMiddleware ASGI** — Intercepte `/admin`, `/admin/static/*`, `/admin/api/*` en outermost de la pile ASGI. Sert les fichiers statiques et route vers l'API REST admin
- **API REST admin** — 7 endpoints : `GET /admin/api/health`, `GET /admin/api/tools` (avec paramètres + enums enrichis), `POST /admin/api/tools/run` (exécution interactive), `GET/POST /admin/api/tokens` (CRUD), `DELETE /admin/api/tokens/{name}`, `GET /admin/api/logs` (ring buffer 200 entrées)
- **Enum enrichment** — Mapping `_PARAM_ENUMS` dans l'API pour injecter les valeurs possibles des opérations (network: ping/traceroute/nslookup/dig, shell: bash/sh/python3/node, http: GET/POST/.../HEAD, etc.) non exposées par le schema FastMCP → listes déroulantes dans l'UI
- **Tests E2E admin** — 16 tests dans `test_service.py` (`--test admin`) : accès HTML/CSS/JS, path traversal bloqué, API sans/mauvais/non-admin token → 401, API avec admin → health/tools/run/logs/404

### Fixed
- **CORS admin** — Suppression du wildcard `Access-Control-Allow-Origin: *` sur l'API admin. Same-origin uniquement (pas de CORS cross-origin)
- **Status code logs** — `add_log` enregistre maintenant le vrai status HTTP (200/404/500) au lieu de toujours 200

### Changed
- **Pile ASGI** — `AdminMiddleware → HealthCheckMiddleware → AuthMiddleware → LoggingMiddleware → FastMCP` (AdminMiddleware ajouté en outermost)
- **Bannière de démarrage** — Affiche l'URL admin (`http://host:port/admin`)

## [0.1.5] — 2026-03-06

### Added
- **Nouveau tool `token`** — Gestion des tokens d'authentification MCP (admin uniquement). 4 opérations : `create`, `list`, `info`, `revoke`. Chaque token restreint l'accès aux outils via `tool_ids`. **12 tests E2E** (validation, CRUD, auth autorisée/refusée, revoke + 401, doublon)
- **Token Store S3** (`src/mcp_tools/auth/token_store.py`) — Tokens stockés en S3 sous `_tokens/{sha256_hash}.json`. Cache mémoire avec TTL 5 min. SHA-256 du token comme clé (token brut jamais persisté). Config hybride SigV2/SigV4 Dell ECS
- **Middleware auth étendu** — En plus du `ADMIN_BOOTSTRAP_KEY`, le middleware valide les tokens clients depuis le Token Store S3. Vérification expiration. Injection `tool_ids` dans le contexte pour `check_tool_access()`
- **CLI Click** — Groupe `token` avec sous-commandes `create`, `list`, `info`, `revoke`. Options `--tools`, `--permissions`, `--expires`
- **Shell interactif** — Commande `token` avec parsing `--tools`, `--permissions`, `--expires`
- **Affichage Rich** — `show_token_result()` avec panel jaune pour le token brut (affiché une seule fois), table des tokens, détails info

## [0.1.4] — 2026-03-06

### Added
- **Nouveau tool `ssh`** — Exécution de commandes et transfert de fichiers via SSH dans un **conteneur sandbox Docker** éphémère (`--network=bridge`, `--read-only`, `--cap-drop=ALL`). 4 opérations : `exec`, `status`, `upload`, `download`. Auth : `password` (via sshpass) ou `key` (clé privée écrite dans tmpfs). Pas de blocage RFC 1918 (SSH vers infra interne est légitime). Timeout max 60s. Sudo supporté. **10 tests E2E** (validation params + host inaccessible en sandbox)
- **Nouveau tool `files`** — Opérations fichiers sur **S3 Dell ECS** (Cloud Temple) dans un **conteneur sandbox Docker** éphémère (`--network=bridge`, `--read-only`, `--cap-drop=ALL`). 8 opérations : `list`, `read`, `write`, `delete`, `info`, `diff`, `versions`, `enable_versioning`. Configuration hybride **SigV2/SigV4** requise par Dell ECS : SigV2 pour données (PUT/GET/DELETE), SigV4 pour métadonnées (HEAD/LIST/versioning). **Versioning S3** : lister toutes les versions d'un objet, lire une version spécifique par `version_id`, soft delete avec delete markers, activer le versioning sur un bucket. Params S3 optionnels (endpoint, access_key, secret_key, bucket, region) avec fallback config `.env`. **23 tests E2E** intégrés dans `test_service.py` : validation params (4), CRUD S3 (7), overwrite + read modifié (2), diff (1), versioning (3 : versions, read par version_id, read latest), soft delete + delete markers + accès post-delete (3), cleanup (3)
- **sandbox/Dockerfile** — Ajout `openssh-client` + `sshpass` (tool ssh), `boto3` via pip (tool files)
- **CLI Click** — Nouvelles commandes `ssh` et `files` avec options complètes
- **Shell interactif** — Commandes `ssh` et `files` avec aide contextuelle et parsing d'options
- **Affichage Rich** — `show_ssh_result()` et `show_files_result()` avec panels, tables S3, diff syntax

### Changed
- **Tests S3 consolidés** — Tous les tests S3 (CRUD, versioning, delete markers) sont désormais dans `test_service.py` (`--test files`). Les scripts externes `test_s3_files.py` et `test_s3_versioning.py` ont été supprimés
- **Credentials S3 purgés de l'historique git** — Les scripts qui contenaient des credentials S3 en dur ont été retirés de l'historique via réécriture git + gc aggressive

## [0.1.3] — 2026-03-06

### Added
- **Nouveau tool `date`** — Manipulation de dates/heures (8 opérations : now, today, diff, add, format, parse, week_number, day_of_week). Fuseaux horaires via `zoneinfo` (stdlib). Parsing flexible : ISO 8601, DD/MM/YYYY, YYYYMMDD, etc. Sorties ISO 8601. **12 tests E2E**
- **Nouveau tool `calc`** — Calculs mathématiques dans une **sandbox Python Docker** isolée (--network=none, --read-only, --cap-drop=ALL). Interface simplifiée : 1 seul param `expr` (expression Python). Modules `math` et `statistics` pré-importés. Respecte la priorité des opérations, parenthèses, fonctions math. Fallback local (SANDBOX_ENABLED=false). **12 tests E2E** (arithmétique, priorité, parenthèses, puissance, division/0, math.sqrt, math.pi, statistics.mean/median, sandbox, grands nombres, erreur syntaxe)
- **Nouveau tool `perplexity_doc`** — Documentation technique via Perplexity AI. Params `query` (technologie/librairie/API) + `context` optionnel (aspect spécifique à approfondir). System prompt orienté syntaxe, exemples de code, bonnes pratiques. Citations incluses. **3 tests E2E**

### Removed
- **`perplexity_chat` abandonné** — Le tool de conversation continue avec Perplexity a été retiré de la roadmap Phase 1

## [0.1.2] — 2026-03-05

### Changed
- **Tool `perplexity_search`** — Timeout depuis config (`settings.tool_default_timeout`), plus de hardcode. Nouveau param `model` optionnel (défaut : config `PERPLEXITY_MODEL`). Modèle effectif retourné dans la réponse
- **Tools `system_health` et `system_about`** — Ajout `check_tool_access()` + pattern `try/except` pour cohérence avec tous les autres tools. Description `system_about` améliorée
- **Tool `http` réécrit — Sandbox Docker + anti-SSRF** — Les requêtes HTTP sont désormais exécutées via `curl` dans un conteneur Docker éphémère (`--network=bridge`, `--read-only`, `--cap-drop=ALL`, `--user=sandbox`). Protection anti-SSRF complète :
  - Résolution DNS côté serveur avant exécution
  - Blocage RFC 1918 (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16), loopback (127.0.0.0/8), link-local (169.254.0.0/16 — metadata cloud), IPv6 privé
  - Validation du schéma URL (http/https uniquement)
- **Sémantique du status HTTP** — `status: "success"` = réponse reçue (même 404/500), `status: "error"` = erreur de transport uniquement (timeout, DNS, connexion, SSRF)
- **Nouveau param `body`** — Body texte brut en plus de `json_body` (JSON)
- **Nouveau param `auth_type` / `auth_value`** — Helpers d'authentification : `basic` (user:pass), `bearer` (token), `api_key` (X-API-Key)
- **Timeout depuis config** — Plus aucun hardcode, utilise `settings.tool_max_timeout`
- **Fallback local** — `SANDBOX_ENABLED=false` utilise httpx avec la même validation anti-SSRF
- **Tests E2E** — 10 tests http (GET, sandbox, POST JSON, POST body, 404=success, méthode invalide, SSRF ×3, auth bearer)

## [0.1.1] — 2026-03-05

### Changed
- **`ping` → `network`** — L'ancien tool `ping` est remplacé par `network`. Exécution dans un conteneur Docker sandbox éphémère avec réseau (`--network=bridge`, `--cap-add=NET_RAW`, `--read-only`). Opérations : ping, traceroute, nslookup, dig
- **Blocage RFC 1918** — Les IPs privées (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16), loopback, link-local sont interdites dans le tool `network` pour empêcher le scan interne
- **Validation du host** — Regex stricte + `subprocess_exec` (pas de shell) pour bloquer les injections de commandes
- **sandbox/Dockerfile** — Ajout des outils réseau (iputils, bind-tools, traceroute) à l'image Alpine
- **CLI sous-commandes** — `network ping <host> [-c N]`, `network dig <host> [MX +short]`, `network nslookup <host> [-type=mx]`, `network traceroute <host> [-m N]`. Tous les arguments sont passés directement à la commande (via `extra_args`)
- **Shell interactif** — Syntaxe `network <op> <host> [args...]` avec aide contextuelle et exemples
- **Tool MCP `extra_args`** — Nouveau paramètre `extra_args` (string) passé tel quel à la commande réseau. Backward compat : `count` fonctionne toujours pour les anciens appelants
- **Tests E2E** — 10 tests network (ping, nslookup, dig, traceroute, sandbox, RFC 1918 ×3, injection, opération invalide)

## [0.1.0] — 2026-03-05

### Fixed (5 mars 2026 — session CLI)
- **CLI : chargement automatique du `.env`** — `scripts/cli/__init__.py` utilise `python-dotenv` pour charger le `.env` du projet (token, config). Plus besoin d'exporter `MCP_TOKEN` manuellement
- **CLI : `health` sans auth** — Les commandes `health` (CLI Click et shell interactif) utilisent un appel REST `/health` au lieu du protocole MCP → pas d'auth requise
- **CLI : erreurs d'auth lisibles** — Le client MCP extrait les vraies sous-exceptions des `ExceptionGroup` (MCP SDK TaskGroup) et traduit les erreurs 401/403 en messages clairs
- **CLI : affichage health** — `show_health_result()` gère les deux formats (REST `service` et MCP `service_name`)

### Added

- **Serveur MCP** avec FastMCP (Streamable HTTP) sur port 8050
- **WAF Caddy + Coraza** (OWASP CRS, rate limiting, security headers) sur port 8082
- **HealthCheckMiddleware** ASGI — `/health` retourne `{"status":"ok","service":"mcp-tools","version":"0.1.0","transport":"streamable-http"}`
- **AuthMiddleware** — Bearer token avec support `tool_ids` pour restriction d'accès par outil
- **LoggingMiddleware** — Logs des requêtes HTTP sur stderr

#### Outils MCP (6)
- `shell` — Exécution de commandes bash (async, timeout, cwd)
- `ping` — Diagnostic réseau (ping, traceroute, nslookup, dig)
- `http` — Client HTTP/REST async (GET, POST, PUT, DELETE, PATCH, HEAD)
- `perplexity_search` — Recherche internet via Perplexity AI (brief/normal/detailed)
- `system_health` — Santé du service
- `system_about` — Métadonnées et liste des outils

#### CLI (3 couches)
- **CLI Click** (`scripts/mcp_cli.py`) — 7 commandes : health, about, run-shell, ping, http, search, shell
- **Shell interactif** — Autocomplétion, historique, commandes : run, ping, http, search
- **Affichage Rich** — Panels, tables, Markdown pour chaque outil

#### Infrastructure
- `Dockerfile` — Python 3.11-slim, binaires réseau (ping, dig, traceroute, git), utilisateur non-root
- `docker-compose.yml` — WAF + MCP service, réseau Docker isolé
- `scripts/test_service.py` — Script de recette E2E (18 tests, auto docker build/start/stop)
- `.env.example` — Template de configuration
- `.gitignore` — Protège .env, chantier/, memory-bank/

### Architecture
- Pattern starter-kit Cloud Temple respecté (PYTHONPATH=/app, ENTRYPOINT python -m)
- Tous les outils utilisent `try/except` → jamais d'exception levée (retour `{"status":"error"}`)
- Rate limit WAF calibré : 300 events/min pour /mcp, 500 events/min global

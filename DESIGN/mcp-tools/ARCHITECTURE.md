# Architecture — MCP Tools

> **Version** : 0.6.1 | **Date** : 2026-08-29 | **Auteur** : Cloud Temple
> **Projet** : mcp-tools | **Licence** : Apache 2.0
> **Statut** : 🚧 Implémentation en cours — 13/28 tools validés (shell, network, http, ssh, files, token, perplexity_search, perplexity_doc, date, calc, system_health, system_about, system_activity) + Token Manager S3 (CRUD + update) + Console Admin Web + traces corrélées + CLI Click et shell alignés

---

## 1. Vision

**MCP Tools** est un serveur MCP qui fournit une **bibliothèque de tools exécutables** pour les agents IA. C'est la **boîte à outils** de l'écosystème : SSH, HTTP, Docker, Git, recherche internet, calculs, manipulation de fichiers/PDFs, etc.

Les agents (via MCP Agent) appellent MCP Tools pour exécuter des actions concrètes. MCP Tools est un **serveur passif** — il ne prend pas de décisions, il exécute ce qu'on lui demande.

### Principes

1. **Même pattern que Live Memory** — Starter-kit (auth, CLI, shell, Docker)
2. **Token → subset de tools** — Un token autorise un sous-ensemble de tools, pas tous
3. **28 tools en 3 phases** — 13 essentiels (Phase 1), 12 enrichissement (Phase 2), 3 avancés (Phase 3)
4. **S'inspirer, pas copier** — On réécrit les tools en Python dans notre framework, en s'inspirant de Dragonfly et perplexity-mcp
5. **Timeout et limites sur tout** — Chaque tool a un timeout, une taille max d'output, des paramètres bornés

---

## 2. Architecture

```
     MCP Agent (instances d'agents)          Humain (CLI/Shell)
           │                                       │
           │  MCP Protocol (Streamable HTTP)       │
           ▼                                       ▼
┌────────────────────────────────────────────────────────┐
│                MCP Tools Server (:8050)                │
│                Python / MCPServer (SDK MCP v2)         │
│                                                        │
│  ┌──────────────────────────────────────────────────┐  │
│  │  Auth Middleware (starter-kit standard)          │  │
│  │  • Bearer Token + permissions (access/admin)     │  │
│  │  • tool_ids dans le token (whitelist de tools)   │  │
│  └──────────────────────────────────────────────────┘  │
│                                                        │
│  ┌──────────────────────────────────────────────────┐  │
│  │  13 Outils MCP implémentés (tools/)              │  │
│  │                                                  │  │
│  │  Infra :    ssh, shell, network                  │  │
│  │  Réseau :   http                                │  │
│  │  Données :  files                               │  │
│  │  Util. :    date, calc                           │  │
│  │  Recherche: perplexity_search, perplexity_doc    │  │
│  │  Système :  token, system_health, system_about, │  │
│  │             system_activity                      │  │
│  └──────────────────────────────────────────────────┘  │
│                                                        │
│  ┌──────────────────────────────────────────────────┐  │
│  │  Token Manager (S3 Dell ECS)                     │  │
│  │  _tokens/{sha256}.json — cache TTL 5min          │  │
│  │  create/list/info/update/revoke — admin only     │  │
│  │  tool_ids=["all"] → 13 outils, fail-closed §3.2  │  │
│  └──────────────────────────────────────────────────┘  │
└──────────────────────────┬─────────────────────────────┘
                           │
                    S3 Dell ECS          Docker Socket
                    Bucket : mcp-tools   /var/run/docker.sock
                                              │
                                    ┌─────────┴───────────┐
                                    │  Sandbox Container  │
                                    │  (Alpine éphémère)  │
                                    │  --network=none     │
                                    │  --read-only        │
                                    │  --cap-drop=ALL     │
                                    └─────────────────────┘
```

### 2.1 Sandbox Docker (tool shell)

Le tool `shell` n'exécute **pas** les commandes dans le conteneur MCP Tools.
Chaque commande est isolée dans un **conteneur Docker éphémère** (Alpine)
lancé via `docker run --rm` avec les contraintes de sécurité suivantes :

| Contrainte            | Valeur                  | Raison                                 |
| --------------------- | ----------------------- | -------------------------------------- |
| `--network=none`      | Pas de réseau           | Empêche toute exfiltration de données  |
| `--read-only`         | Filesystem immuable     | Empêche la modification du conteneur   |
| `--cap-drop=ALL`      | Zéro capabilities Linux | Pas de privilèges noyau                |
| `--memory=256m`       | Limite mémoire          | Protection contre les OOM              |
| `--cpus=0.5`          | Limite CPU              | Protection contre les boucles infinies |
| `--pids-limit=10`     | Limite processus        | Anti fork-bomb                         |
| `--user=sandbox`      | Non-root                | Pas d'accès root                       |
| `--no-new-privileges` | Pas d'escalade          | Bloque setuid/setgid                   |
| `--tmpfs /tmp:noexec` | Temp sans exec          | Pas d'exécution depuis /tmp            |

**Espace /tmp de session (#72)** : désactivé par défaut
(`SHELL_WORKSPACE_MAX_COUNT=0`). Une fois activé, pour une requête d'une session MCP
authentifiée, `/tmp` est un volume tmpfs (`size`, `nr_inodes`,
`mode=1777,nosuid,nodev,noexec`) propre au couple identifiant de session et
jeton validé. `AuthMiddleware` renseigne `scope["user"]` avec l'empreinte du
jeton : le SDK refuse en 404 une session présentée par un autre jeton. Le
conteneur d'appel reçoit `--ulimit fsize` : la taille d'un fichier, donc la
hauteur de l'index de ses pages, reste bornée ; `size_bytes` de 256 Mio couvre
au pire données, entrées et index (`tmpfs_layout`). La commande y tourne sous
un filtre seccomp ajouté qui refuse les attributs étendus, ACL comprises
(`XATTR_GUARD`). Un conteneur de
maintien sans réseau ni droit garde le volume monté entre deux appels ; il
s'arrête seul à l'âge maximal, plus le délai maximal d'un
appel et 60 s de marge. En fin d'appel, délai dépassé compris, un `docker ps`
vérifie que le maintien tourne ou est en pause. S'il manque, les fichiers
disparaissent avec le dernier conteneur d'appel qui monte encore le volume :
la réponse annonce `reason: lost` et l'espace n'est plus remis. L'appel suivant
de la session reçoit un espace neuf si la capacité le permet, sinon un refus
`capacity` jusqu'au retrait confirmé de l'ancien volume. mcp-tools retire l'espace après l'inactivité
ou l'âge maximal, et purge au démarrage les espaces de son instance. Un espace
reste compté dans la capacité jusqu'à ce que Docker confirme le retrait de
son volume ; tant que la purge du démarrage n'est pas confirmée, aucun espace
n'est créé. Capacité pleine : l'appel d'une session sans espace est refusé
sans exécuter la commande (`workspace.reason: capacity`). Bornes :
`SHELL_WORKSPACE_*` (`src/mcp_tools/config.py`). La table des espaces vit dans
le processus : mcp-tools reste mono-processus.

**Image sandbox** : `mcp-tools-sandbox` (Alpine 3.24 + bash, coreutils,
grep, sed, awk, jq, bc, curl, git, openssl, gnupg, python3, node).
Buildée par `docker compose up`.

**Prérequis** : le conteneur MCP Tools monte `/var/run/docker.sock` en
lecture/écriture pour pouvoir créer, attendre et supprimer les conteneurs
sandbox. C'est un accès hôte critique assumé et décrit dans l'audit ; le docker
CLI est inclus dans l'image MCP Tools (binaire statique).

**Fallback dev** : `SANDBOX_ENABLED=false` → exécution locale via subprocess
(pour le développement sans Docker).

### 2.2 Sandbox Docker réseau (tool network)

Le tool `network` utilise le **même conteneur éphémère** que `shell`, mais avec
un accès réseau (bridge) pour pouvoir exécuter ping, traceroute, dig, nslookup.

| Contrainte       | shell  | network            | Raison                             |
| ---------------- | ------ | ------------------ | ---------------------------------- |
| `--network`      | `none` | `bridge`           | Network a besoin du réseau         |
| `--cap-add`      | aucun  | `NET_RAW`          | Pour ICMP (ping)                   |
| `--read-only`    | ✅     | ✅                 | Identique                          |
| `--cap-drop=ALL` | ✅     | ✅                 | Identique (NET_RAW ajouté en plus) |
| `--user=sandbox` | ✅     | ✅                 | Identique                          |
| `--dns`          | —      | `8.8.8.8, 8.8.4.4` | DNS publics pour résolution        |

**Sécurité supplémentaire** :
- **Blocage RFC 1918** : les IPs privées (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16),
  loopback (127.0.0.0/8), link-local (169.254.0.0/16) sont **interdites** côté serveur
  avant exécution. Empêche le scan de l'infrastructure interne.
- **Validation du host** : regex stricte, seuls les caractères alphanumériques,
  points, tirets et deux-points (IPv6) sont autorisés. Bloque l'injection de commandes.
- **Commandes construites côté serveur** : le host est un paramètre, pas du code
  arbitraire. Les commandes sont passées via `subprocess_exec` (pas de shell).

### 2.3 Sandbox Docker HTTP (tool http)

Le tool `http` exécute les requêtes HTTP via **curl** dans un conteneur Docker
éphémère, avec une **protection anti-SSRF** complète :

| Contrainte         | Valeur              | Raison                                 |
| ------------------ | ------------------- | -------------------------------------- |
| `--network=bridge` | Accès réseau        | Nécessaire pour les requêtes HTTP      |
| `--read-only`      | Filesystem immuable | Empêche la modification du conteneur   |
| `--cap-drop=ALL`   | Zéro capabilities   | Pas de privilèges noyau                |
| `--memory=256m`    | Limite mémoire      | Protection contre les OOM              |
| `--cpus=0.5`       | Limite CPU          | Protection contre les boucles infinies |
| `--pids-limit=10`  | Limite processus    | Anti fork-bomb                         |
| `--user=sandbox`   | Non-root            | Pas d'accès root                       |
| `--dns=8.8.8.8`    | DNS publics         | Résolution DNS contrôlée               |

**Sécurité anti-SSRF** (avant lancement du conteneur) :
1. **Parse de l'URL** : extraction du hostname, validation du schéma (http/https uniquement)
2. **Si IP directe** → vérification RFC 1918 / loopback / link-local / metadata cloud
3. **Si hostname** → **résolution DNS côté serveur** (`socket.getaddrinfo`) puis vérification
   de toutes les IPs résolues. Bloque les hostnames pointant vers des IPs privées
4. **Blocage explicite** : 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8,
   169.254.0.0/16 (metadata cloud AWS/GCP), 0.0.0.0/8, ::1, fe80::/10, fc00::/7

**Sémantique du status** :
- `status: "success"` = une réponse HTTP a été reçue (même 404, 500...)
- `status: "error"` = erreur de transport uniquement (timeout, DNS, connexion refusée, SSRF bloqué)

**Auth helpers** intégrés (curl) :
- `basic` → `-u user:password`
- `bearer` → `-H "Authorization: Bearer token"`
- `api_key` → `-H "X-API-Key: key"`

**Fallback dev** : `SANDBOX_ENABLED=false` → httpx local avec la même validation anti-SSRF.

### 2.4 Sandbox Docker Python (tool calc)

Le tool `calc` évalue des expressions mathématiques Python dans un conteneur
sandbox éphémère **sans réseau** :

| Contrainte         | Valeur              | Raison                                 |
| ------------------ | ------------------- | -------------------------------------- |
| `--network=none`   | Pas de réseau       | Calcul pur, pas besoin de réseau       |
| `--read-only`      | Filesystem immuable | Empêche la modification du conteneur   |
| `--cap-drop=ALL`   | Zéro capabilities   | Pas de privilèges noyau                |
| `--memory=256m`    | Limite mémoire      | Protection contre les OOM              |
| `--cpus=0.5`       | Limite CPU          | Protection contre les boucles infinies |
| `--pids-limit=10`  | Limite processus    | Anti fork-bomb                         |
| `--user=sandbox`   | Non-root            | Pas d'accès root                       |

**Fonctionnement** :
1. L'expression est wrappée dans un script Python avec `import math, statistics`
2. `eval(expr)` exécute l'expression dans le conteneur isolé
3. Le résultat est parsé (int/float/texte) et retourné
4. **Sécurité par la sandbox** : pas de safe eval AST complexe — la sandbox Docker isole complètement (pas de réseau, pas de filesystem, non-root)

**Limite** : 10 000 caractères par défaut (`CALC_MAX_EXPRESSION_CHARS`, 1 à 20 000), annoncée dans le schéma ; script passé par l'entrée standard ; timeout 10s + 15s marge conteneur.
**Nommage conteneurs** : `calc-{uuid}`
**Fallback dev** : `SANDBOX_ENABLED=false` → subprocess python3 local.

### 2.5 Tool date (pure Python, pas de sandbox)

Le tool `date` manipule les dates/heures via la stdlib Python (`datetime` + `zoneinfo`).
Pas de sandbox nécessaire — c'est du calcul pur sans I/O externe.

**8 opérations** : now, today, parse, format, add, diff, week_number, day_of_week.
**Parsing flexible** : ISO 8601, DD/MM/YYYY, YYYYMMDD, etc. (12 formats).
**Fuseaux horaires** : `zoneinfo.ZoneInfo` (stdlib Python 3.9+).

### Matrice sandbox comparée

| Contrainte        | shell                | network                      | http                      | calc                |
| ----------------- | -------------------- | ---------------------------- | ------------------------- | ------------------- |
| `--network`       | `none`               | `bridge`                     | `bridge`                  | `none`              |
| `--cap-add`       | aucun                | `NET_RAW`                    | aucun                     | aucun               |
| Anti-SSRF         | N/A (pas de réseau)  | RFC 1918 (IP directe)        | RFC 1918 + résolution DNS | N/A (pas de réseau) |
| Exécutable        | bash/sh/python3/node | ping/dig/nslookup/traceroute | curl                      | python3             |
| Nommage conteneur | `sandbox-{uuid}`     | `network-{uuid}`             | `http-{uuid}`             | `calc-{uuid}`       |

### Matrice de communication (mise à jour)

MCP Tools est un **serveur passif** comme Live Memory, Graph Memory et Vault :

| Appelle →              |       MCP Tools        |
| ---------------------- | :--------------------: |
| **MCP Agent**          |       ✅ (tools)       |
| **Mission Controller** |           ❌           |
| **MCP Tools**          | — (n'appelle personne) |

---

## 2.6 Console d'administration Web (`/admin`)

MCP Tools inclut une **interface web d'administration** accessible sur `/admin`,
reprenant les codes graphiques de **Cloud Temple Live Memory** (dark theme, accent teal #41a890).

### Architecture

```
ActivityMiddleware (ASGI, outermost : trace sûre et corrélée)
    │
    └── AdminMiddleware
            │
            ├── GET /admin           → SPA HTML (admin.html)
            ├── GET /admin/static/*  → fichiers statiques (CSS, JS, images)
            └── */admin/api/*        → API REST (Bearer, droits selon route)
                    │
                    ├── GET  /admin/api/health   → état du serveur
                    ├── GET  /admin/api/tools    → catalogue dynamique + paramètres
                    ├── POST /admin/api/tools/run → exécuter un outil interactivement
                    ├── /admin/api/tokens*       → CRUD tokens S3 (admin)
                    ├── GET  /admin/api/audit    → journal métier (500 entrées)
                    ├── GET  /admin/api/logs     → journal HTTP (200 entrées)
                    └── GET  /admin/api/activity → appels corrélés, buffer configurable (5 000 événements par défaut)
```

### Pile middleware ASGI (ordre d'exécution)

```
ActivityMiddleware → AdminMiddleware → HealthCheckMiddleware → AuthMiddleware → LoggingMiddleware → MCPServer streamable_http_app
```

L'ordre est donné de l'extérieur vers l'intérieur. `ActivityMiddleware` ne
conserve ni payload ni secret : il ne journalise que le chemin, le type de
requête MCP, l'outil, l'acteur, les étapes et les métriques de réponse. Le
journal HTTP reçoit les appels MCP et Admin, avec le même `trace_id`; ses
propres routes de consultation sont exclues pour ne pas s'auto-alimenter.
`AdminMiddleware` intercepte les routes `/admin*` avant l'auth MCP. Les routes
de consultation générale respectent les droits du token ; la gestion des tokens
et les trois journaux requièrent un token administrateur.

### 4 vues

| Vue          | Description                                                                                          |
| ------------ | ---------------------------------------------------------------------------------------------------- |
| **Dashboard** | État du serveur (version, Python, sandbox, S3, Perplexity), stats tokens, actions rapides           |
| **Tools**    | Grille dynamique des 13 outils avec recherche. Clic = formulaire dynamique (select pour enums, inputs typés). Exécution interactive avec résultat JSON formaté |
| **Tokens**   | Table CRUD : créer (checkboxes tool_ids), info, révoquer. Token brut affiché une seule fois         |
| **Activité** | Trois onglets : appels corrélés avec étapes et verdict terminal, journal métier/audit (500) et journal HTTP (200), actualisés toutes les 5 s. Le buffer d'appels est borné par `ACTIVITY_MAX_EVENTS` et `ACTIVITY_MAX_AGE_SECONDS` ; ses évictions sont visibles. Aucun corps, argument ou secret n'est affiché |

### Fichiers

| Fichier                              | Rôle                                       |
| ------------------------------------ | ------------------------------------------ |
| `src/mcp_tools/admin/__init__.py`    | Module admin                               |
| `src/mcp_tools/admin/middleware.py`  | AdminMiddleware ASGI (static + API routing) |
| `src/mcp_tools/admin/api.py`        | REST API admin, catalogue dynamique et journaux |
| `src/mcp_tools/observability.py`    | Trace corrélée, redaction et buffer d'activité |
| `src/mcp_tools/static/admin.html`   | SPA HTML                                   |
| `src/mcp_tools/static/css/admin.css` | Styles (design Cloud Temple)               |
| `src/mcp_tools/static/js/*.js`      | Modules SPA (config, api, app, dashboard, tools, tokens, logs) |
| `src/mcp_tools/static/img/`         | Logo Cloud Temple SVG                      |

### Sécurité

- **Authentification admin** : seul le `ADMIN_BOOTSTRAP_KEY` ou un token S3 avec permission `admin` donne accès
- **HTML/CSS/JS publics** : la page de login est servie sans auth (l'auth se fait côté API)
- **CORS preflight** : OPTIONS géré pour les appels AJAX cross-origin
- **Path traversal** : protection contre les `../` dans les chemins statiques
- **Journaux** : les traces de diagnostic masquent mots de passe, tokens, clés, commandes, corps et en-têtes avant la mémoire ou `stderr`

---

## 3. Auth : Token → subset de tools

### Concept `tool_ids`

Le token d'accès contient un champ `tool_ids` qui liste les tools autorisés :

```json
{
  "client_name": "agent-sre",
  "permissions": ["access"],
  "tool_ids": ["ssh", "shell", "http", "network", "docker", "files", "date", "calc", "perplexity_search"],
  "email": "sre-team@cloudtemple.fr",
  "expires_at": "2026-06-01T00:00:00Z"
}
```

Un agent `doc-writer` aurait : `["pdf2text", "pdf_search", "files", "doc_scraper", "generate", "perplexity_doc"]`

### Sécurité fail-closed (§3.2 audit v0.2.1)

- **Token admin** : `tool_ids` vide = accès universel implicite (aucune restriction)
- **Token non-admin** : `tool_ids` vide = **ACCÈS REFUSÉ** (fail-closed). Le token doit lister explicitement les outils autorisés
- **Mot-clé `all`** : `tool_ids=["all"]` est résolu côté serveur en la liste complète des 13 outils (`ALL_TOOL_IDS` dans `token.py`)
- **Opération `update`** (v0.2.2) : modifie `tool_ids`, `permissions` et `email` d'un token existant sans le révoquer (le token brut est conservé)

### Opérations Token Manager (5)

| Opération  | Description | Paramètres |
|------------|-------------|------------|
| `create`   | Crée un nouveau token (affiché une seule fois) | client_name, permissions, tool_ids (["all"] accepté), expires_days, email |
| `list`     | Liste tous les tokens (sans valeur brute) | — |
| `info`     | Détails d'un token | client_name |
| `update`   | Modifie permissions/tool_ids/email sans révoquer | client_name, permissions?, tool_ids? (["all"] accepté), email? |
| `revoke`   | Supprime un token | client_name |

### Vérification

Chaque outil MCP vérifie que le tool est dans la whitelist du token avant exécution :

```python
@mcp.tool()
async def ssh(host: str, command: str, ...):
    check_tool_access("ssh")  # Vérifie tool_ids dans le token
    ...
```

---

## 4. Réutilisation vs développement

### Ce qu'on réutilise du starter-kit (identique à Live Memory)

| Composant        | Source                                  | Effort                                       |
| ---------------- | --------------------------------------- | -------------------------------------------- |
| Auth Middleware  | `auth/middleware.py` (starter-kit)      | Copie + ajout `tool_ids`                     |
| Token Service    | `core/tokens.py` (starter-kit)          | Copie + champ `tool_ids`                     |
| Access Control   | `auth/context.py` (starter-kit)         | Copie + `check_tool_access()`                |
| Storage S3       | `core/storage.py` (starter-kit)         | Copie directe                                |
| CLI client       | `scripts/cli/client.py` (starter-kit)   | Copie directe                                |
| CLI commands     | `scripts/cli/commands.py` (starter-kit) | Adapté (tools au lieu de spaces)             |
| Shell interactif | `scripts/cli/shell.py` (starter-kit)    | Adapté                                       |
| Display Rich     | `scripts/cli/display.py` (starter-kit)  | Copie directe                                |
| Config           | `config.py` (starter-kit)               | Adapté (ajout Perplexity, etc.)              |
| Dockerfile       | Starter-kit                             | Adapté (ajout libreoffice, ffmpeg si besoin) |

### Ce qu'on s'inspire de Dragonfly (réécriture Python propre)

| Tool            | Module Dragonfly          | Ce qu'on prend                        | Ce qu'on adapte                       |
| --------------- | ------------------------- | ------------------------------------- | ------------------------------------- |
| ssh             | `tools/_ssh_client/`      | Paramètres, auth types, SFTP          | Asyncio subprocess, intégration vault |
| shell           | `tools/_script/`          | Params (cwd, timeout, shell)          | Sandbox + forbidden_patterns          |
| http            | `tools/_http_client/`     | Auth types, retry, proxy              | httpx async, taille réponse limitée   |
| host_audit      | `tools/_host_audit/`      | Plans d'audit par service             | Output format adapté à nos personas   |
| git             | `tools/_git/`             | Opérations locales + GitHub API       | Async, pas de GitHub en v1            |
| files           | `tools/_file_editor/`     | Édition chirurgicale (search/replace) | Fichiers locaux (pas S3 scope)        |
| sqlite          | `tools/_sqlite_db/`       | CRUD, schemas                         | aiosqlite                             |
| script_executor | `tools/_script_executor/` | Sandbox Python                        | Whitelist tools adaptée               |
| date            | `tools/_date/`            | Toutes les opérations                 | Python natif (datetime, zoneinfo)     |
| calc            | `tools/_math/`            | Subset (stats, arithmétique)          | Pas besoin de SymPy complet           |
| ssh_diagnostics | `tools/_ssh_diagnostics/` | Opérations diagnostic                 | Async subprocess                      |
| email_send      | `tools/_email_send/`      | SMTP, pièces jointes                  | aiosmtplib                            |
| pdf2text        | `tools/_pdf2text/`        | Extraction par pages                  | PyPDF2 ou pdfplumber                  |
| pdf_search      | `tools/_pdf_search/`      | Recherche regex dans PDFs             | PyPDF2 + re                           |
| office_to_pdf   | `tools/_office_to_pdf/`   | Conversion via LibreOffice            | subprocess headless                   |
| doc_scraper     | `tools/_universal_doc/`   | Scraping multi-plateformes            | httpx + beautifulsoup4                |

### Ce qu'on s'inspire de perplexity-mcp (réécriture Python)

| Tool              | Source              | Ce qu'on prend             | Ce qu'on adapte                        |
| ----------------- | ------------------- | -------------------------- | -------------------------------------- |
| perplexity_search | `search`            | Prompt + detail_level      | httpx async (pas axios), pas de SQLite |
| perplexity_doc    | `get_documentation` | Prompt structuré doc/code  | ✅ httpx async — validé 3/3 tests      |

### Ce qu'on développe from scratch

| Tool         | Raison                                                                     |
| ------------ | -------------------------------------------------------------------------- |
| **network**  | Sandbox Docker réseau + blocage RFC 1918 (ping, traceroute, nslookup, dig) |
| **docker**   | Spécifique à notre infra (subprocess `docker` CLI)                         |
| **s3**       | Spécifique Cloud Temple (boto3, dual SigV2/V4)                             |
| **db**       | Client SQL universel (asyncpg, aiomysql)                                   |
| **generate** | Génération de fichiers depuis templates (Jinja2)                           |
| **mcp_call** | Appel MCP générique (SDK `streamablehttp_client`)                          |

---

## 5. Configuration (.env)

```env
# --- MCP Tools ---
MCP_SERVER_NAME=mcp-tools
MCP_SERVER_PORT=8050

# --- Auth ---
ADMIN_BOOTSTRAP_KEY=change_me_in_production

# --- S3 (tokens MCP) ---
S3_ENDPOINT_URL=https://your-endpoint.s3.fr1.cloud-temple.com
S3_ACCESS_KEY_ID=AKIA_YOUR_KEY
S3_SECRET_ACCESS_KEY=your_secret
S3_BUCKET_NAME=mcp-tools
S3_REGION_NAME=fr1

# --- Perplexity ---
PERPLEXITY_API_KEY=pplx_xxx
PERPLEXITY_MODEL=sonar-reasoning-pro
PERPLEXITY_TIMEOUT=600          # Timeout dédié Perplexity (sonar-reasoning-pro: 60-120s en detailed)

# --- Limites globales ---
TOOL_DEFAULT_TIMEOUT=600        # Timeout par défaut des outils (secondes)
TOOL_MAX_TIMEOUT=600            # Timeout maximum autorisé
TOOL_MAX_OUTPUT_CHARS=50000     # Troncature des outputs
TOOL_MAX_CONCURRENT=20          # Exécutions simultanées max

# --- Email (optionnel) ---
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=xxx
SMTP_PASSWORD=xxx
```

---

## 6. Structure fichiers

```
mcp-tools/
├── src/mcp_tools/
│   ├── __init__.py
│   ├── __main__.py
│   ├── server.py              # Outils système + create_app() + bannière
│   ├── config.py              # Config (S3, Perplexity, sandbox, limites)
│   ├── admin/                 # ✅ Console d'administration web (/admin)
│   │   ├── __init__.py
│   │   ├── middleware.py      # AdminMiddleware ASGI (static + API routing)
│   │   └── api.py             # REST API admin (7 endpoints + enum enrichment)
│   ├── static/                # ✅ Fichiers statiques admin (SPA)
│   │   ├── admin.html         # SPA HTML (login + 4 vues)
│   │   ├── css/admin.css      # Design Cloud Temple (dark theme #0f0f23)
│   │   ├── js/                # 7 modules JS (config, api, app, dashboard, tools, tokens, logs)
│   │   └── img/               # Logo Cloud Temple SVG
│   ├── auth/                  # Auth + Token Manager
│   │   ├── __init__.py
│   │   ├── middleware.py      # Bootstrap key + Token Store S3 lookup
│   │   ├── context.py         # check_tool_access() via ContextVar
│   │   └── token_store.py     # ✅ Token Store S3 + cache mémoire TTL 5min
│   └── tools/
│       ├── __init__.py        # register_all_tools(mcp)
│       ├── shell.py           # ✅ Shell sandbox Docker éphémère (--network=none)
│       ├── network.py         # ✅ Diagnostic réseau sandbox (--network=bridge, RFC 1918)
│       ├── http.py            # ✅ Client HTTP/REST
│       ├── perplexity.py      # ✅ Recherche + doc Perplexity AI (search + doc)
│       ├── ssh.py             # ✅ SSH exec/upload/download sandbox (--network=bridge, sshpass+key)
│       ├── docker.py          # 📐 Docker CLI
│       ├── files.py           # ✅ Fichiers S3 Dell ECS sandbox (--network=bridge, boto3 hybride SigV2/SigV4, versioning)
│       ├── date.py            # ✅ Date/heure/timezone (pure Python, 12 tests)
│       ├── calc.py            # ✅ Calculs math (sandbox Python Docker, 12 tests)
│       ├── token.py           # ✅ Token CRUD admin (create/list/info/revoke, 12 tests)
│       ├── generate.py        # 📐 Génération fichiers (Jinja2)
│       ├── mcp_call.py        # 📐 Appel MCP externe
│       ├── git.py             # 📐 Git local + GitHub
│       ├── s3.py              # 📐 Opérations S3
│       ├── db.py              # 📐 Client SQL (PostgreSQL/MySQL)
│       ├── host_audit.py      # 📐 Plans d'audit
│       ├── ssh_diagnostics.py # 📐 Diagnostic SSH
│       ├── sqlite.py          # 📐 SQLite local
│       ├── script_executor.py # 📐 Sandbox Python
│       ├── email_send.py      # 📐 SMTP
│       ├── pdf.py             # 📐 pdf2text + pdf_search
│       ├── office_to_pdf.py   # 📐 Conversion Office→PDF
│       ├── doc_scraper.py     # 📐 Scraping doc web
│       ├── imap.py            # 📐 Lecture emails
│       └── perplexity_ext.py  # 📐 find_apis + check_deprecated
├── sandbox/
│   └── Dockerfile             # ✅ Image Alpine sandbox (éphémère, --network=none)
├── scripts/
│   ├── test_service.py        # ✅ Recette E2E (--test NOM pour cibler)
│   └── cli/                   # CLI standard (starter-kit)
├── Dockerfile                 # ✅ Python 3.11 (digest épinglé) + docker CLI statique
├── docker-compose.yml         # ✅ sandbox + mcp-tools + waf + docker.sock
├── requirements.txt           # ✅ contrat de compatibilité (bornes hautes)
├── requirements.lock          # ✅ clôture transitive figée — c'est CE fichier qu'installe l'image
├── scripts/lock_requirements.sh  # ✅ régénère le lock DANS l'image cible
├── .github/workflows/build.yml   # ✅ build frais + healthcheck + scan CVE (hebdomadaire)
├── .env.example
└── VERSION
```

> ✅ = implémenté et testé | 📐 = design, non implémenté

---

## 7. Roadmap

| Phase       | Tools                                                                                                                           | Nombre | Effort  |
| ----------- | ------------------------------------------------------------------------------------------------------------------------------- | ------ | ------- |
| **Phase 1 (livrée v0.6)** | ssh, shell, http, network, files, date, calc, token, perplexity (×2), system_health, system_about, system_activity | 13 | Livrée |
| **Phase 2** | git, s3, db, host_audit, ssh_diagnostics, sqlite, script_executor, email_send, pdf2text, pdf_search, office_to_pdf, doc_scraper | 12     | 2-3 sem |
| **Phase 3** | imap, perplexity_api, perplexity_deprecated                                                                                     | 3      | 1 sem   |

---

## 8. Chaîne d'approvisionnement et reproductibilité (v0.6.0)

### Le problème résolu

Un tag applicatif immuable ne suffit pas : si le build résout ses dépendances au moment où il tourne, une majeure amont publiée après coup peut rendre ce tag **inexécutable**. C'est arrivé à la v0.4.1 — `mcp[cli]>=1.8.0` a résolu MCP SDK 2.0.0, qui supprime `mcp.server.fastmcp`, bloquant la recréation de l'unité Tools côté plateforme (issue #2).

La v0.6 réalise explicitement cette migration : le contrat autorise
`mcp[cli]>=2.1.1,<2.2`, le lock fige `mcp` et `mcp-types` en 2.1.1, et le code
utilise les API publiques `MCPServer`, `list_tools()` et `call_tool()`. La
compatibilité au niveau du transport avec un client MCP 1.28 a aussi été
vérifiée ; elle ne doit pas être interprétée comme un support SDK éternel de la
branche 1.x.

### Séparation contrat / verrou

| Fichier | Rôle | Édité par |
|---|---|---|
| `requirements.txt` | **Contrat de compatibilité** : ce que le code sait supporter. Borne haute obligatoire sur chaque ligne | l'humain |
| `requirements.lock` | **Verrou** : clôture transitive exacte, outillage `pip`/`setuptools`/`wheel` inclus. Installé par le `Dockerfile` | `scripts/lock_requirements.sh` |

Le lock est généré **dans** `python:3.11-slim` linux/amd64. Un `pip freeze` lancé sur un poste de développement résout d'autres versions et produit un lock faux.

### Les quatre sources de dérive, et leur verrou

| Source | Verrou |
|---|---|
| Dépendances Python directes | bornes hautes dans `requirements.txt` |
| Dépendances transitives | `requirements.lock` |
| Outillage de build (`pip`, `setuptools`, `wheel`) | `pip freeze --all` dans le lock — exclu par défaut, d'où l'oubli initial |
| Images de base | épinglage par **digest** (`python:3.11-slim`, `alpine:3.24`) |

### Périmètre des scanners — aucun ne suffit seul

- `pip-audit` n'audite **que** le Python déclaré. Il ne voit ni l'outillage exclu par `pip freeze`, ni la couche OS, ni les binaires non-Python
- Le Docker CLI statique embarque sa **propre bibliothèque standard Go** : une surface entière invisible pour `pip-audit` (18 CVE dont 2 critiques y ont été trouvées en v0.5.0)
- `docker scout` couvre l'image complète (OS + langages) et reste donc indispensable **en plus**

La CI (`.github/workflows/build.yml`) exécute les deux, sur les deux images, avec un passage hebdomadaire : c'est ce déclencheur qui détecte une dérive amont **avant** qu'elle ne bloque un déploiement.

### Risques résiduels assumés

- `perl-base` dans l'image de service : `Essential: yes`, livré par `python:3.11-slim`, 2 CVE critiques « not fixed » côté Debian. Le retirer casserait dpkg. Exploitabilité nulle — le service n'exécute jamais perl
- `msgpack` et `pkg_resources` vendorés dans `pip` : non upgradables séparément, jamais exécutés
- `jq` et `wget` dans la sandbox : sans correctif publié dans Alpine 3.24

---

*Document créé le 5 mars 2026 — Mis à jour le 29 août 2026 — MCP Tools v0.6.1*

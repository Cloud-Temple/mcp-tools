# =============================================================================
# WAF Dockerfile — Caddy + Coraza WAF + OWASP CRS + Rate Limiting
# =============================================================================
# Build multi-stage :
# 1. Compile Caddy 2.11.9 avec les plugins coraza-caddy et caddy-ratelimit via xcaddy
# 2. Image finale caddy:2.11.9-alpine avec le binaire custom
#
# Tout est épinglé (#76) : bases par tag ET empreinte, version de Caddy passée
# à xcaddy, version de chaque plugin. Un build du même commit donne le même
# binaire ; une montée de version passe par une modification de ce fichier.
# Une version de Caddy 2.8.x a été mesurée en train de couper parfois des
# réponses SSE MCP, défaut absent en 2.11.9.
# tests/test_waf_image_pins_76.py refuse une base, un xcaddy ou un plugin
# non épinglé.
# =============================================================================

# Stage 1 : Build Caddy avec plugins
FROM caddy:2.11.9-builder@sha256:409a9e515de42fb07fda78ac23b0c37f75d6a039858c399cad3de5c1c97eeeeb AS builder

# coraza-caddy v2.7.1 (CRS 4.31) attend tx.allowed_methods au format pipe : migration à part.
RUN xcaddy build v2.11.9 \
    --with github.com/corazawaf/coraza-caddy/v2@v2.6.2 \
    --with github.com/mholt/caddy-ratelimit@v0.1.0

# Stage 2 : Image finale
FROM caddy:2.11.9-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0

# Copier le binaire Caddy custom (avec Coraza + Rate Limit)
COPY --from=builder /usr/bin/caddy /usr/bin/caddy

# Le Caddyfile sera monté en volume depuis docker-compose

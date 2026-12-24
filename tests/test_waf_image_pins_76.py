"""Épinglage de l'image WAF (#76).

`waf/Dockerfile` construisait Caddy sur des bases flottantes
(`caddy:2-builder`, `caddy:2-alpine`) avec des plugins sans version : deux
builds du même commit pouvaient produire deux binaires différents. Une
version de Caddy 2.8.x a été mesurée en train de couper parfois des réponses
SSE MCP, défaut absent en 2.11.9.

Ces tests lisent le Dockerfile tel qu'il est construit et refusent :
- un `FROM` d'image externe sans empreinte `@sha256` ou avec un tag flottant ;
- un `xcaddy build` sans version explicite ;
- un `--with` de plugin sans version ;
- une version de Caddy antérieure à 2.11.9 ou des versions incohérentes
  entre la base de build, la base finale et `xcaddy build`.

Une montée de version passe donc par un changement de `waf/Dockerfile`, que
la revue voit.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

DOCKERFILE = Path(__file__).resolve().parent.parent / "waf" / "Dockerfile"

# Le défaut SSE a été mesuré en 2.8.x et n'existe plus en 2.11.9.
MIN_CADDY = (2, 11, 9)

# Plugins dont le Caddyfile utilise les directives (`coraza_waf`, `rate_limit`).
REQUIRED_PLUGINS = {
    "github.com/corazawaf/coraza-caddy/v2",
    "github.com/mholt/caddy-ratelimit",
}

DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
SEMVER = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")
# Version de module Go : tag semver, éventuellement pré-version ou
# pseudo-version. `latest`, une branche ou un SHA court ne sont pas des versions.
MODULE_VERSION = re.compile(r"^v\d+\.\d+\.\d+([-+][0-9A-Za-z.\-+]+)?$")

# Contenu de `waf/Dockerfile` avant #76. Sert à prouver que le détecteur
# voit chacun des défauts, et pas seulement qu'il accepte le fichier courant.
FLOATING_DOCKERFILE = """\
FROM caddy:2-builder AS builder

RUN xcaddy build \\
    --with github.com/corazawaf/coraza-caddy/v2 \\
    --with github.com/mholt/caddy-ratelimit

FROM caddy:2-alpine

COPY --from=builder /usr/bin/caddy /usr/bin/caddy
"""


def logical_lines(text: str) -> list[str]:
    """Instructions Dockerfile : commentaires retirés, continuations jointes."""
    lines: list[str] = []
    current = ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if not current and (not stripped or stripped.startswith("#")):
            continue
        if stripped.startswith("#"):
            # Commentaire au milieu d'une instruction continuée : Docker l'ignore.
            continue
        if stripped.endswith("\\"):
            current += stripped[:-1] + " "
            continue
        current += stripped
        lines.append(" ".join(current.split()))
        current = ""
    if current.strip():
        lines.append(" ".join(current.split()))
    return lines


def parse(text: str) -> dict:
    """Bases `FROM`, commandes `xcaddy build` et leurs plugins."""
    stages: set[str] = set()
    bases: list[str] = []
    builds: list[list[str]] = []
    for line in logical_lines(text):
        words = line.split()
        if words[0].upper() == "FROM":
            args = [w for w in words[1:] if not w.startswith("--")]
            image = args[0]
            if image.lower() not in stages:
                bases.append(image)
            if len(args) >= 3 and args[1].upper() == "AS":
                stages.add(args[2].lower())
        elif words[0].upper() == "RUN" and "xcaddy" in words:
            idx = words.index("xcaddy")
            if idx + 1 < len(words) and words[idx + 1] == "build":
                builds.append(words[idx + 2 :])
    return {"bases": bases, "builds": builds}


def violations(text: str) -> list[str]:
    """Liste des défauts d'épinglage ; vide si le Dockerfile est conforme."""
    found: list[str] = []
    parsed = parse(text)

    caddy_versions: list[tuple[int, int, int]] = []
    for image in parsed["bases"]:
        if not DIGEST.search(image):
            found.append(f"FROM {image} : sans empreinte @sha256")
        name_tag = image.split("@", 1)[0]
        name, _, tag = name_tag.rpartition(":")
        if not name:
            found.append(f"FROM {image} : sans tag")
            continue
        if name.rsplit("/", 1)[-1] == "caddy":
            m = re.match(r"^(\d+)\.(\d+)\.(\d+)(-[a-z]+)?$", tag)
            if not m:
                found.append(f"FROM {image} : tag Caddy flottant ({tag})")
                continue
            caddy_versions.append(tuple(int(g) for g in m.groups()[:3]))

    if not any(
        b.split("@", 1)[0].rpartition(":")[0].rsplit("/", 1)[-1] == "caddy"
        for b in parsed["bases"]
    ):
        found.append("aucune base FROM caddy")

    if not parsed["builds"]:
        found.append("aucun xcaddy build")

    for args in parsed["builds"]:
        version = args[0] if args and not args[0].startswith("-") else None
        m = SEMVER.match(version or "")
        if not m:
            found.append("xcaddy build sans version de Caddy explicite")
        else:
            caddy_versions.append(tuple(int(g) for g in m.groups()))

        plugins: set[str] = set()
        for i, word in enumerate(args):
            if word != "--with":
                continue
            spec = args[i + 1] if i + 1 < len(args) else ""
            module, sep, mod_version = spec.partition("@")
            # `--with module=chemin_local` remplace le module par un chemin :
            # aucune version n'y est vérifiable.
            if "=" in spec:
                found.append(f"--with {spec} : remplacement local non épinglé")
                continue
            plugins.add(module)
            if not sep or not MODULE_VERSION.match(mod_version):
                found.append(f"--with {spec} : plugin sans version")
        for missing in sorted(REQUIRED_PLUGINS - plugins):
            found.append(f"plugin requis absent du build : {missing}")

    if caddy_versions:
        if len(set(caddy_versions)) > 1:
            found.append(f"versions de Caddy incohérentes : {sorted(set(caddy_versions))}")
        if min(caddy_versions) < MIN_CADDY:
            found.append(
                f"Caddy {min(caddy_versions)} antérieur à {MIN_CADDY} (défaut SSE connu)"
            )
    return found


def test_waf_dockerfile_is_fully_pinned():
    problems = violations(DOCKERFILE.read_text())
    assert problems == [], "waf/Dockerfile n'est pas épinglé :\n- " + "\n- ".join(problems)


def test_detector_rejects_the_floating_dockerfile():
    problems = violations(FLOATING_DOCKERFILE)
    assert "FROM caddy:2-builder : sans empreinte @sha256" in problems
    assert "FROM caddy:2-alpine : sans empreinte @sha256" in problems
    assert "FROM caddy:2-builder : tag Caddy flottant (2-builder)" in problems
    assert "xcaddy build sans version de Caddy explicite" in problems
    assert "--with github.com/corazawaf/coraza-caddy/v2 : plugin sans version" in problems
    assert "--with github.com/mholt/caddy-ratelimit : plugin sans version" in problems


PINNED = DOCKERFILE.read_text()


@pytest.mark.parametrize(
    ("old", "new", "expected"),
    [
        # Empreinte retirée d'une seule base.
        (
            re.compile(r"(FROM caddy:[^@\s]+-alpine)@sha256:[0-9a-f]{64}"),
            r"\1",
            "sans empreinte @sha256",
        ),
        # Version de xcaddy retirée.
        (re.compile(r"xcaddy build v\S+"), "xcaddy build", "xcaddy build sans version"),
        # Plugin remis sur `latest`.
        (
            re.compile(r"caddy-ratelimit@\S+"),
            "caddy-ratelimit@latest",
            "caddy-ratelimit@latest : plugin sans version",
        ),
        # Retour à une version 2.8.x, empreinte comprise.
        (
            re.compile(r"xcaddy build v\S+"),
            "xcaddy build v2.8.4",
            "versions de Caddy incohérentes",
        ),
        # Plugin requis retiré du build.
        (
            re.compile(r"\s*--with github\.com/mholt/caddy-ratelimit@\S+"),
            "",
            "plugin requis absent du build : github.com/mholt/caddy-ratelimit",
        ),
    ],
    ids=["digest", "xcaddy-version", "plugin-latest", "caddy-2.8", "plugin-missing"],
)
def test_detector_catches_each_regression_of_the_pinned_file(old, new, expected):
    mutated, count = old.subn(new, PINNED)
    assert count >= 1, f"motif de mutation introuvable dans waf/Dockerfile : {old.pattern}"
    problems = violations(mutated)
    assert any(expected in p for p in problems), problems


def test_detector_enforces_the_caddy_floor():
    old = PINNED.replace("2.11.9", "2.8.4")
    problems = violations(old)
    assert any("antérieur à" in p for p in problems), problems

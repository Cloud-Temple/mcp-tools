# -*- coding: utf-8 -*-
"""
Outil: files — Opérations fichiers sur S3 Dell ECS (Cloud Temple).

Exécuté dans un conteneur Docker sandbox éphémère AVEC accès réseau
(--network=bridge) pour atteindre l'endpoint S3. Utilise boto3 avec
la configuration hybride SigV2/SigV4 requise par Dell ECS :
  - SigV2 pour les opérations sur données (PUT/GET/DELETE)
  - SigV4 pour les opérations métadonnées (HEAD/LIST)

Opérations :
  - list     : Lister les objets d'un préfixe S3
  - read     : Lire le contenu d'un objet S3
  - write    : Écrire du contenu dans un objet S3
  - delete   : Supprimer un objet S3
  - info     : Obtenir les métadonnées d'un objet (HEAD)
  - diff     : Comparer le contenu de 2 objets S3

Sécurité :
  - Conteneur éphémère (--rm), read-only, non-root, cap-drop=ALL
  - Credentials S3 ne sortent jamais du conteneur éphémère
  - Output tronqué via settings.tool_max_output_chars
  - Timeout configurable
"""

import asyncio
import json
import uuid
from typing import Annotated, Optional

from pydantic import Field, StrictInt
from mcp.server.mcpserver import MCPServer, Context
from ..auth.context import check_tool_access
from ..config import get_settings
from ..observability import bind_activity, record_activity, traced_tool
from ..storage.files_integrity import (
    decode_write_content,
    normalize_write_content,
    validate_write_checksum,
)
from .raw_text import RawText, RawValue


# =============================================================================
# Constantes
# =============================================================================

ALLOWED_OPERATIONS = ("list", "read", "write", "delete", "info", "diff", "versions", "enable_versioning", "concat", "metadata_batch", "operation_info", "reconcile")
FILES_MAX_TIMEOUT = 60
# Limite de contenu pour write (5 MB en texte)
FILES_MAX_CONTENT_SIZE = 5_000_000
# Nombre max d'objets retournés par list
FILES_MAX_KEYS = 1000
# Concaténation : même budget que write, sans faire transiter le contenu par MCP.
FILES_CONCAT_MAX_SOURCES = 64
FILES_CONCAT_MAX_SEPARATOR_SIZE = 65_536
# Lecture paginée : la base64 augmente les octets d'environ un tiers. La marge
# couvre l'enveloppe MCP et les clés S3 UTF-8 échappées dans le JSON.
FILES_READ_PAGE_DEFAULT_BYTES = 30_000
FILES_READ_PAGE_RESPONSE_OVERHEAD_CHARS = 8_192


# =============================================================================
# Helpers
# =============================================================================

def _truncate(text: str, max_chars: int) -> str:
    """Tronque le texte si nécessaire, avec indication."""
    if len(text) > max_chars:
        return text[:max_chars] + f"\n... [TRONQUÉ — {len(text)} chars, limite {max_chars}]"
    return text


def _validate_concat_inputs(path: Optional[str], paths: Optional[list[str]], separator: Optional[str]) -> str | None:
    """Valide le contrat public de concat avant de démarrer une sandbox.

    Les clés S3 restent opaques : aucune normalisation de chemin n'est appliquée.
    Le même contrôle est rejoué dans le script sandbox, qui reste la frontière
    effective avant toute lecture ou écriture distante.
    """
    if not path:
        return "Le paramètre 'path' est requis pour l'opération 'concat'."
    if not isinstance(paths, list) or not paths:
        return "Le paramètre 'paths' doit contenir entre 1 et 64 clés S3 pour l'opération 'concat'."
    if len(paths) > FILES_CONCAT_MAX_SOURCES or any(not isinstance(item, str) or not item for item in paths):
        return "Le paramètre 'paths' doit contenir entre 1 et 64 clés S3 non vides."
    if path in paths:
        return "La destination 'path' ne peut pas aussi être une source de concaténation."
    if not isinstance(separator, str):
        return "Le paramètre 'separator' doit être une chaîne de caractères."
    try:
        separator_size = len(separator.encode("utf-8"))
    except UnicodeEncodeError:
        return "Le paramètre 'separator' doit être encodable en UTF-8."
    if separator_size > FILES_CONCAT_MAX_SEPARATOR_SIZE:
        return f"Le séparateur est trop volumineux (max {FILES_CONCAT_MAX_SEPARATOR_SIZE} octets)."
    return None


def _effective_read_page_limit(max_output_chars: int) -> int:
    """Retourne le plafond d'octets dont la base64 tient dans une réponse MCP."""
    payload_budget = max(0, max_output_chars - FILES_READ_PAGE_RESPONSE_OVERHEAD_CHARS)
    return min(FILES_READ_PAGE_DEFAULT_BYTES, (payload_budget // 4) * 3)


def _validate_read_range_inputs(
    offset: Optional[int], limit: Optional[int], if_match: Optional[str], max_output_chars: int,
) -> str | None:
    """Valide le mode paginé ; l'absence des trois paramètres conserve read historique."""
    paged = offset is not None or limit is not None
    if if_match is not None and not paged:
        return "Le paramètre 'if_match' nécessite une lecture paginée ('offset' ou 'limit')."
    if not paged:
        return None
    if offset is not None and (type(offset) is not int or offset < 0):
        return "Le paramètre 'offset' doit être un entier en octets supérieur ou égal à 0."
    if limit is not None and type(limit) is not int:
        return "Le paramètre 'limit' doit être un entier en octets."
    effective_limit = _effective_read_page_limit(max_output_chars)
    if effective_limit < 1:
        return "TOOL_MAX_OUTPUT_CHARS est trop bas pour une lecture paginée."
    if limit is not None and not 1 <= limit <= effective_limit:
        return f"Le paramètre 'limit' doit être entre 1 et {effective_limit} octets."
    if if_match is not None and (not isinstance(if_match, str) or not if_match):
        return "Le paramètre 'if_match' doit être un ETag S3 non vide."
    return None


def _record_uncertain_concat_result(path: Optional[str], reason: str) -> None:
    """Trace une écriture concat possiblement acceptée mais non confirmée."""
    bind_activity(remote_result="uncertain")
    record_activity(
        "remote.result_uncertain",
        level="warning",
        message="Concaténation S3 interrompue : effet distant indéterminé",
        details={"operation": "concat", "path": path or "", "reason": reason},
    )


def _build_python_script(
    operation: str,
    endpoint: str,
    access_key: str,
    secret_key: str,
    bucket: str,
    region: str,
    path: Optional[str],
    path2: Optional[str],
    content: Optional[str],
    prefix: Optional[str],
    max_keys: int,
    max_output_chars: int,
    version_id: Optional[str] = None,
    offset: Optional[int] = None,
    limit: Optional[int] = None,
    if_match: Optional[str] = None,
    paths: Optional[list[str]] = None,
    separator: Optional[str] = None,
    expected_sha256: Optional[str] = None,
) -> tuple[str, bytes]:
    """
    Construit le script fixe et ses paramètres JSON destinés à stdin.

    Le script utilise boto3 avec la configuration hybride SigV2/SigV4
    requise par Dell ECS Cloud Temple.
    """
    # Sérialiser les paramètres en JSON pour éviter toute injection
    params = {
        "operation": operation,
        "endpoint": endpoint,
        "access_key": access_key,
        "secret_key": secret_key,
        "bucket": bucket,
        "region": region,
        "path": path or "",
        "path2": path2 or "",
        "content": content or "",
        "expected_sha256": expected_sha256,
        "prefix": prefix or "",
        "max_keys": max_keys,
        "max_output_chars": max_output_chars,
        "version_id": version_id or "",
        "read_paged": offset is not None or limit is not None,
        "read_offset": 0 if offset is None else offset,
        "read_limit": _effective_read_page_limit(max_output_chars) if limit is None else limit,
        "read_page_max": _effective_read_page_limit(max_output_chars),
        "if_match": if_match or "",
        "paths": paths if isinstance(paths, list) else [],
        "separator": "\n\n" if separator is None else separator,
        "concat_max_sources": FILES_CONCAT_MAX_SOURCES,
        "concat_max_output_bytes": FILES_MAX_CONTENT_SIZE,
        "concat_max_separator_bytes": FILES_CONCAT_MAX_SEPARATOR_SIZE,
    }
    params_json = json.dumps(params).encode("utf-8")

    # Aucun contenu ni credential dans argv : seul ce script fixe y passe.
    script = r'''
import codecs, hashlib, json, sys, tempfile, traceback

try:
    import boto3
    from botocore.config import Config as BotoConfig
except ImportError:
    print(json.dumps({"status": "error", "message": "boto3 non disponible dans la sandbox"}))
    sys.exit(0)

class ConcatResultUncertainError(Exception):
    pass

class ObjectChangedError(Exception):
    pass

def main():
    params = json.load(sys.stdin)
    op = params["operation"]
    endpoint = params["endpoint"]
    access_key = params["access_key"]
    secret_key = params["secret_key"]
    bucket = params["bucket"]
    region = params["region"]
    path = params["path"]
    path2 = params["path2"]
    content = params["content"]
    prefix = params["prefix"]
    max_keys = params["max_keys"]
    max_output = params["max_output_chars"]
    read_paged = params.get("read_paged", False)
    read_offset = params.get("read_offset", 0)
    read_limit = params.get("read_limit", 0)
    read_page_max = params.get("read_page_max", 0)
    if_match = params.get("if_match", "")
    paths = params.get("paths", [])
    separator = params.get("separator", "\n\n")

    # Client SigV2 pour opérations sur données (PUT/GET/DELETE)
    config_v2 = BotoConfig(
        region_name=region,
        signature_version='s3',
        s3={'addressing_style': 'path'},
        retries={'max_attempts': 3, 'mode': 'adaptive'},
        connect_timeout=10,
        read_timeout=30,
    )
    client_v2 = boto3.client(
        's3',
        endpoint_url=endpoint,
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        config=config_v2,
    )

    # Client SigV4 pour opérations métadonnées (HEAD/LIST)
    config_v4 = BotoConfig(
        region_name=region,
        signature_version='s3v4',
        s3={'addressing_style': 'path', 'payload_signing_enabled': False},
        retries={'max_attempts': 3, 'mode': 'adaptive'},
        connect_timeout=10,
        read_timeout=30,
    )
    client_v4 = boto3.client(
        's3',
        endpoint_url=endpoint,
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        config=config_v4,
    )

    result = {"status": "success", "operation": op, "bucket": bucket}

    if op == "list":
        kwargs = {"Bucket": bucket, "MaxKeys": max_keys}
        if prefix:
            kwargs["Prefix"] = prefix
        resp = client_v4.list_objects_v2(**kwargs)
        objects = []
        for obj in resp.get("Contents", []):
            objects.append({
                "key": obj["Key"],
                "size": obj["Size"],
                "last_modified": obj["LastModified"].isoformat(),
            })
        result["objects"] = objects
        result["count"] = len(objects)
        result["truncated"] = resp.get("IsTruncated", False)
        if prefix:
            result["prefix"] = prefix

    elif op == "versions":
        kwargs = {"Bucket": bucket, "MaxKeys": max_keys}
        if path:
            kwargs["Prefix"] = path
        resp = client_v4.list_object_versions(**kwargs)
        versions = []
        for v in resp.get("Versions", []):
            versions.append({
                "key": v["Key"],
                "version_id": v["VersionId"],
                "size": v["Size"],
                "last_modified": v["LastModified"].isoformat(),
                "is_latest": v["IsLatest"],
                "etag": v.get("ETag", ""),
            })
        delete_markers = []
        for dm in resp.get("DeleteMarkers", []):
            delete_markers.append({
                "key": dm["Key"],
                "version_id": dm["VersionId"],
                "last_modified": dm["LastModified"].isoformat(),
                "is_latest": dm["IsLatest"],
            })
        result["path"] = path
        result["versions"] = versions
        result["delete_markers"] = delete_markers
        result["count"] = len(versions)

    elif op == "read":
        version_id = params.get("version_id", "")
        if read_paged:
            # La pagination est en octets. Retourner de la base64 évite qu'une
            # plage S3 coupe une séquence UTF-8 et rende le morceau illisible.
            if type(read_offset) is not int or read_offset < 0:
                raise ValueError("Offset de lecture paginée invalide.")
            if type(read_limit) is not int or not 1 <= read_limit <= read_page_max:
                raise ValueError("Limite de lecture paginée invalide.")

            requested_version = version_id if version_id not in ("", "null") else ""
            # Une reprise ne doit jamais choisir la version devenue courante :
            # le client chaîne explicitement le VersionId ou l'ETag retourné
            # par sa page précédente.
            if read_offset and not requested_version and not if_match:
                raise ObjectChangedError("La reprise d'une lecture paginée exige le VersionId ou l'ETag de la page précédente.")
            head_kwargs = {"Bucket": bucket, "Key": path}
            if requested_version:
                head_kwargs["VersionId"] = requested_version
            head = client_v4.head_object(**head_kwargs)
            size = head.get("ContentLength")
            if type(size) is not int or size < 0:
                raise ValueError("Taille S3 invalide pour la lecture paginée.")
            etag = head.get("ETag", "")
            head_version = head.get("VersionId", "")
            pinned_version = requested_version or (
                head_version if isinstance(head_version, str) and head_version not in ("", "null") else ""
            )

            if not pinned_version and not etag:
                raise ValueError("La lecture paginée non versionnée exige un ETag S3.")

            # Une page vide est aussi une reprise : ne pas déclarer la fin sur
            # une nouvelle génération si le client n'a pas chaîné son ETag.
            if if_match and etag and if_match != etag:
                raise ObjectChangedError("L'objet a changé depuis la page précédente.")
            if read_offset > size:
                raise ValueError(f"Offset hors objet ({read_offset} > {size}).")
            if read_offset == size:
                result.update({
                    "path": path, "encoding": "base64", "content_base64": "",
                    "offset": read_offset, "returned_bytes": 0,
                    "next_offset": read_offset, "end": True, "size": size,
                    "etag": etag, "content_type": head.get("ContentType", ""),
                    "last_modified": head["LastModified"].isoformat(),
                })
                if head_version not in ("", "null"):
                    result["version_id"] = head_version
            else:
                # Sur un bucket non versionné, le client doit chaîner l'ETag
                # obtenu à la première page afin qu'une mutation échoue au lieu
                # de mélanger silencieusement deux générations.
                end_offset = min(size - 1, read_offset + read_limit - 1)
                get_kwargs = {"Bucket": bucket, "Key": path, "Range": f"bytes={read_offset}-{end_offset}"}
                if pinned_version:
                    get_kwargs["VersionId"] = pinned_version
                if if_match:
                    get_kwargs["IfMatch"] = if_match
                elif not pinned_version and etag:
                    get_kwargs["IfMatch"] = if_match or etag
                try:
                    resp = client_v2.get_object(**get_kwargs)
                except Exception as exc:
                    code = getattr(exc, "response", {}).get("Error", {}).get("Code")
                    if code in {"PreconditionFailed", "412"}:
                        raise ObjectChangedError("L'objet a changé pendant la lecture paginée.") from exc
                    raise
                expected_range = f"bytes {read_offset}-{end_offset}/{size}"
                if resp.get("ContentRange") != expected_range:
                    raise ValueError("Réponse S3 Range incohérente.")
                body = resp["Body"].read()
                expected_bytes = end_offset - read_offset + 1
                if len(body) != expected_bytes or resp.get("ContentLength") != expected_bytes:
                    raise ValueError("Réponse S3 Range incomplète.")
                import base64
                next_offset = read_offset + len(body)
                result.update({
                    "path": path, "encoding": "base64",
                    "content_base64": base64.b64encode(body).decode("ascii"),
                    "offset": read_offset, "returned_bytes": len(body),
                    "next_offset": next_offset, "end": next_offset == size,
                    "size": size, "etag": etag,
                    "content_type": head.get("ContentType", ""),
                    "last_modified": head["LastModified"].isoformat(),
                })
                if head_version not in ("", "null"):
                    result["version_id"] = head_version
        else:
            # Contrat historique : contenu texte ou fallback binaire, borné en
            # caractères et sans pagination implicite.
            get_kwargs = {"Bucket": bucket, "Key": path}
            if version_id:
                get_kwargs["VersionId"] = version_id
            resp = client_v2.get_object(**get_kwargs)
            body = resp["Body"].read()
            try:
                text = body.decode("utf-8")
            except UnicodeDecodeError:
                import base64
                text = "[BINAIRE — base64]\n" + base64.b64encode(body).decode("ascii")
            if len(text) > max_output:
                text = text[:max_output] + f"\n... [TRONQUÉ — {len(text)} chars, limite {max_output}]"
            result["path"] = path
            result["content"] = text
            result["size"] = resp["ContentLength"]
            result["content_type"] = resp.get("ContentType", "")
            result["last_modified"] = resp["LastModified"].isoformat()

    elif op == "write":
        body = content.encode("utf-8")
        checksum = hashlib.sha256(body).hexdigest()
        expected = params.get("expected_sha256")
        if expected is not None and (not isinstance(expected, str) or checksum != expected.lower()):
            print(json.dumps({"status": "error", "code": "content_checksum_mismatch",
                              "effect_state": "not_published"}))
            return
        client_v2.put_object(
            Bucket=bucket,
            Key=path,
            Body=body,
            ContentType="application/octet-stream",
        )
        result["path"] = path
        result["size"] = len(body)
        result["sha256"] = checksum
        result["message"] = f"Fichier écrit : {path} ({result['size']} octets)"

    elif op == "delete":
        client_v2.delete_object(Bucket=bucket, Key=path)
        result["path"] = path
        result["message"] = f"Fichier supprimé : {path}"

    elif op == "info":
        kwargs = {"Bucket": bucket, "Key": path}
        version_id = params.get("version_id", "")
        if version_id and version_id != "null":
            kwargs["VersionId"] = version_id
        resp = client_v4.head_object(**kwargs)
        result["path"] = path
        result["size"] = resp["ContentLength"]
        result["content_type"] = resp.get("ContentType", "")
        result["last_modified"] = resp["LastModified"].isoformat()
        result["etag"] = resp.get("ETag", "")
        if resp.get("VersionId") not in ("", "null"):
            result["version_id"] = resp["VersionId"]
        metadata = resp.get("Metadata", {})
        if metadata:
            result["metadata"] = metadata

    elif op == "enable_versioning":
        # Dell ECS nécessite SigV4 pour put_bucket_versioning
        client_v4.put_bucket_versioning(
            Bucket=bucket,
            VersioningConfiguration={'Status': 'Enabled'},
        )
        # Vérification
        resp = client_v4.get_bucket_versioning(Bucket=bucket)
        status_val = resp.get('Status', 'Unknown')
        result["versioning_status"] = status_val
        result["message"] = f"Versioning {'activé' if status_val == 'Enabled' else 'statut: ' + status_val} sur {bucket}"

    elif op == "diff":
        resp1 = client_v2.get_object(Bucket=bucket, Key=path)
        resp2 = client_v2.get_object(Bucket=bucket, Key=path2)
        text1 = resp1["Body"].read().decode("utf-8", errors="replace")
        text2 = resp2["Body"].read().decode("utf-8", errors="replace")

        import difflib
        diff_lines = list(difflib.unified_diff(
            text1.splitlines(keepends=True),
            text2.splitlines(keepends=True),
            fromfile=path,
            tofile=path2,
        ))
        diff_text = "".join(diff_lines)
        if not diff_text:
            diff_text = "(fichiers identiques)"
        if len(diff_text) > max_output:
            diff_text = diff_text[:max_output] + f"\n... [TRONQUÉ]"

        result["path"] = path
        result["path2"] = path2
        result["diff"] = diff_text
        result["identical"] = len(diff_lines) == 0

    elif op == "concat":
        # Rejouer les gardes MCP ici : le script sandbox est la frontière avant
        # tout accès S3. Les clés S3 sont opaques et comparées telles quelles.
        max_sources = params["concat_max_sources"]
        max_bytes = params["concat_max_output_bytes"]
        max_separator_bytes = params["concat_max_separator_bytes"]
        if not path:
            raise ValueError("Destination de concaténation absente.")
        if not isinstance(paths, list) or not 1 <= len(paths) <= max_sources:
            raise ValueError(f"Les sources de concaténation doivent être entre 1 et {max_sources} clés.")
        if any(not isinstance(source, str) or not source for source in paths):
            raise ValueError("Chaque source de concaténation doit être une clé S3 non vide.")
        if path in paths:
            raise ValueError("La destination ne peut pas aussi être une source de concaténation.")
        if not isinstance(separator, str):
            raise ValueError("Le séparateur doit être une chaîne de caractères.")
        try:
            separator_bytes = separator.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise ValueError("Le séparateur doit être encodable en UTF-8.") from exc
        if len(separator_bytes) > max_separator_bytes:
            raise ValueError("Le séparateur dépasse la taille autorisée.")

        # HEAD fixe la version source quand le bucket l'expose. Sans versioning,
        # une modification concurrente reste détectée par les bornes et reflétée
        # par le manifeste calculé sur les octets effectivement lus.
        source_headers = []
        declared_size = len(separator_bytes) * (len(paths) - 1)
        for source in paths:
            try:
                head = client_v4.head_object(Bucket=bucket, Key=source)
            except Exception as exc:
                raise ValueError(f"Source inaccessible : {source}") from exc
            size = head.get("ContentLength")
            if not isinstance(size, int) or size < 0:
                raise ValueError(f"Taille source invalide : {source}")
            declared_size += size
            source_headers.append({"path": source, "version_id": head.get("VersionId")})
        if declared_size > max_bytes:
            raise ValueError(f"Résultat trop volumineux ({declared_size} octets, max {max_bytes}).")

        # TemporaryFile est anonyme : une annulation qui tue le processus ne
        # peut pas laisser un fichier concaténé persistant dans /tmp.
        with tempfile.TemporaryFile(mode="w+b", dir="/tmp") as assembled:
                manifest = []
                output_size = 0
                for index, source_info in enumerate(source_headers):
                    if index:
                        if output_size + len(separator_bytes) > max_bytes:
                            raise ValueError("Résultat trop volumineux pendant la concaténation.")
                        assembled.write(separator_bytes)
                        output_size += len(separator_bytes)

                    source = source_info["path"]
                    get_kwargs = {"Bucket": bucket, "Key": source}
                    if isinstance(source_info["version_id"], str) and source_info["version_id"]:
                        get_kwargs["VersionId"] = source_info["version_id"]
                    try:
                        response = client_v2.get_object(**get_kwargs)
                    except Exception as exc:
                        raise ValueError(f"Source inaccessible : {source}") from exc
                    body = response["Body"]
                    source_offset = output_size
                    source_size = 0
                    source_hash = hashlib.sha256()
                    decoder = codecs.getincrementaldecoder("utf-8")("strict")
                    try:
                        while True:
                            chunk = body.read(65_536)
                            if not chunk:
                                break
                            try:
                                decoder.decode(chunk, final=False)
                            except UnicodeDecodeError as exc:
                                raise ValueError(f"Source non UTF-8 : {source}") from exc
                            source_size += len(chunk)
                            if output_size + len(chunk) > max_bytes:
                                raise ValueError("Résultat trop volumineux pendant la concaténation.")
                            source_hash.update(chunk)
                            assembled.write(chunk)
                            output_size += len(chunk)
                        try:
                            decoder.decode(b"", final=True)
                        except UnicodeDecodeError as exc:
                            raise ValueError(f"Source non UTF-8 : {source}") from exc
                    finally:
                        close = getattr(body, "close", None)
                        if callable(close):
                            close()
                    entry = {
                        "path": source,
                        "offset": source_offset,
                        "size": source_size,
                        "sha256": source_hash.hexdigest(),
                    }
                    if isinstance(source_info["version_id"], str) and source_info["version_id"]:
                        entry["version_id"] = source_info["version_id"]
                    manifest.append(entry)
                assembled.flush()
                assembled.seek(0)
                output_hash = hashlib.sha256()
                while True:
                    chunk = assembled.read(65_536)
                    if not chunk:
                        break
                    output_hash.update(chunk)
                assembled.seek(0)
                # Le PUT est volontairement le dernier effet distant : aucune
                # destination n'est modifiée si une source échoue ou est binaire.
                try:
                    response = client_v2.put_object(
                        Bucket=bucket,
                        Key=path,
                        Body=assembled,
                        ContentType="text/plain; charset=utf-8",
                    )
                except Exception as exc:
                    # Une panne pendant le PUT ne permet pas de conclure que S3
                    # n'a pas reçu l'objet. Le client doit relire la destination.
                    raise ConcatResultUncertainError("Écriture de destination indéterminée.") from exc
        result.update({
            "path": path,
            "size": output_size,
            "sha256": output_hash.hexdigest(),
            "parts": len(manifest),
            "sources": manifest,
            "separator_bytes": len(separator_bytes),
            "etag": response.get("ETag", ""),
        })
        version = response.get("VersionId")
        if version:
            result["version_id"] = version

    print(json.dumps(result, default=str))

try:
    main()
except ConcatResultUncertainError as e:
    print(json.dumps({"status": "error", "operation": "concat", "message": str(e), "remote_result": "uncertain"}))
except ObjectChangedError as e:
    print(json.dumps({"status": "error", "operation": "read", "code": "object_changed", "message": str(e)}))
except Exception as e:
    print(json.dumps({"status": "error", "message": str(e), "traceback": traceback.format_exc()}, default=str))
'''

    return script, params_json


# =============================================================================
# Exécution sandbox Docker
# =============================================================================

async def _kill_container(name: str) -> None:
    """Force-kill et supprime un conteneur Docker par son nom."""
    for cmd in [["docker", "kill", name], ["docker", "rm", "-f", name]]:
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await proc.wait()
        except Exception:
            pass


async def _run_in_sandbox(program: tuple[str, bytes], timeout: int, settings) -> dict:
    """Exécute le script Python dans un conteneur Docker éphémère avec réseau."""
    script, params_json = program
    container_name = f"files-{uuid.uuid4().hex[:12]}"

    docker_cmd = [
        "docker", "run", "--rm", "-i",
        f"--name={container_name}",
        "--network=bridge",
        "--read-only",
        "--cap-drop=ALL",
        f"--memory={settings.sandbox_memory}",
        f"--memory-swap={settings.sandbox_memory}",
        f"--cpus={settings.sandbox_cpus}",
        f"--pids-limit={settings.sandbox_pids_limit}",
        "--security-opt=no-new-privileges:true",
        f"--tmpfs=/tmp:nosuid,nodev,size={settings.sandbox_tmpfs_size}",
        "--user=sandbox:sandbox",
        *[f"--dns={d.strip()}" for d in settings.sandbox_dns.split(",") if d.strip()],
        settings.sandbox_image,
        "python3", "-c", script,
    ]

    # Timeout total = timeout + 15s marge (démarrage conteneur)
    container_timeout = timeout + 15
    record_activity("sandbox.starting", message="Création de la sandbox", details={"sandbox_id": container_name, "timeout": container_timeout})
    process = await asyncio.create_subprocess_exec(
        *docker_cmd,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    record_activity("sandbox.started", message="Sandbox démarrée", details={"sandbox_id": container_name})

    try:
        stdout, stderr = await asyncio.wait_for(
            process.communicate(input=params_json), timeout=container_timeout,
        )
    except asyncio.TimeoutError:
        record_activity("sandbox.timeout", level="warning", message="Délai de sandbox dépassé", details={"sandbox_id": container_name, "timeout": container_timeout})
        try:
            process.kill()
            await process.wait()
        except Exception:
            pass
        await _kill_container(container_name)
        raise
    except asyncio.CancelledError:
        record_activity("sandbox.cancelled", level="warning", message="Sandbox annulée et nettoyée", details={"sandbox_id": container_name})
        try:
            process.kill()
            await process.wait()
        except Exception:
            pass
        await _kill_container(container_name)
        raise

    stdout_text = stdout.decode(errors="replace").strip()
    stderr_text = stderr.decode(errors="replace").strip()
    record_activity("sandbox.completed", level="error" if process.returncode else "info", message="Sandbox terminée", details={"sandbox_id": container_name, "returncode": process.returncode})

    # Parser le JSON de sortie
    if not stdout_text:
        return {
            "status": "error",
            "message": stderr_text or "Pas de sortie du script S3",
            "sandbox": True,
            "remote_result": "uncertain",
        }

    try:
        result = json.loads(stdout_text)
        result["sandbox"] = True
        return result
    except json.JSONDecodeError:
        return {
            "status": "error",
            "message": f"Sortie non-JSON : {stdout_text[:500]}",
            "stderr": stderr_text[:500] if stderr_text else None,
            "sandbox": True,
            "remote_result": "uncertain",
        }


async def _run_local(program: tuple[str, bytes], timeout: int, settings) -> dict:
    """Fallback : exécution locale via subprocess (dev sans Docker)."""
    script, params_json = program
    process = await asyncio.create_subprocess_exec(
        "python3", "-c", script,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )

    try:
        stdout, stderr = await asyncio.wait_for(
            process.communicate(input=params_json), timeout=timeout + 5,
        )
    except asyncio.TimeoutError:
        try:
            process.kill()
            await process.wait()
        except Exception:
            pass
        raise
    except asyncio.CancelledError:
        # En développement local, le sous-processus peut encore lire les
        # sources ou appeler put_object après l'annulation du client. Le tuer
        # et attendre sa fin préserve la même garantie que la sandbox Docker.
        try:
            process.kill()
            await process.wait()
        except Exception:
            pass
        raise

    stdout_text = stdout.decode(errors="replace").strip()
    stderr_text = stderr.decode(errors="replace").strip()

    if not stdout_text:
        return {
            "status": "error",
            "message": stderr_text or "Pas de sortie du script S3",
            "sandbox": False,
            "remote_result": "uncertain",
        }

    try:
        result = json.loads(stdout_text)
        result["sandbox"] = False
        return result
    except json.JSONDecodeError:
        return {
            "status": "error",
            "message": f"Sortie non-JSON : {stdout_text[:500]}",
            "stderr": stderr_text[:500] if stderr_text else None,
            "sandbox": False,
            "remote_result": "uncertain",
        }


# =============================================================================
# Enregistrement MCP
# =============================================================================

def register(mcp: MCPServer) -> None:
    @mcp.tool()
    @traced_tool("files")
    async def files(
        operation: Annotated[str, Field(description="Opération files : list, read, write, delete, info, diff, versions, enable_versioning, concat ; catalogue : metadata_batch, operation_info, reconcile")],
        path: Annotated[Optional[str], Field(default=None, description="Chemin (clé) de l'objet S3 ; destination requise pour read, write, delete, info, diff et concat")] = None,
        content: Annotated[RawValue, Field(default=None, description="Texte à écrire dans l'objet S3 (requis pour write, max 5 MB). Passer une chaîne : elle est écrite telle quelle, octet pour octet, y compris un texte JSON. Un objet ou une liste JSON est toléré : il est écrit sous la forme json.dumps(ensure_ascii=False, indent=2), ordre des clés conservé, sans retour à la ligne final, et size, sha256 et expected_sha256 portent sur ce texte. Un nombre, un booléen ou null sont refusés.")] = None,
        path2: Annotated[Optional[str], Field(default=None, description="Second chemin S3 pour l'opération diff")] = None,
        paths: Annotated[Optional[list[str]], Field(default=None, description="Sources S3 ordonnées pour concat (1 à 64 clés ; leur contenu ne transite pas par MCP)")] = None,
        separator: Annotated[RawText, Field(default="\n\n", description="Séparateur UTF-8 inséré entre les sources de concat (max 65536 octets)")] = "\n\n",
        prefix: Annotated[Optional[str], Field(default=None, description="Préfixe pour filtrer le listing d'objets (opération list)")] = None,
        version_id: Annotated[Optional[str], Field(default=None, description="ID de version S3 pour lire une version spécifique")] = None,
        offset: Annotated[Optional[StrictInt], Field(default=None, description="Offset en octets pour une lecture paginée (read)")] = None,
        limit: Annotated[Optional[StrictInt], Field(default=None, description="Nombre d'octets à lire pour une lecture paginée (read)")] = None,
        if_match: Annotated[Optional[str], Field(default=None, description="ETag de la page précédente pour figer une lecture paginée non versionnée (read)")] = None,
        max_keys: Annotated[int, Field(default=100, description="Nombre max d'objets retournés par list (1-1000)")] = 100,
        endpoint: Annotated[Optional[str], Field(default=None, description="URL endpoint S3 (optionnel, défaut depuis config serveur)")] = None,
        access_key: Annotated[Optional[str], Field(default=None, description="Access key S3 (optionnel, défaut depuis config serveur)")] = None,
        secret_key: Annotated[Optional[str], Field(default=None, description="Secret key S3 (optionnel, défaut depuis config serveur)")] = None,
        bucket: Annotated[Optional[str], Field(default=None, description="Nom du bucket S3 (optionnel, défaut depuis config serveur)")] = None,
        region: Annotated[Optional[str], Field(default=None, description="Région S3 (optionnel, défaut depuis config serveur)")] = None,
        timeout: Annotated[int, Field(default=30, description="Timeout en secondes (max 60)")] = 30,
        cursor: Annotated[Optional[str], Field(default=None, description="Curseur opaque de catalogue list/versions (PostgreSQL)")] = None,
        operation_id: Annotated[Optional[str], Field(default=None, description="UUID de mutation ou journal ; retry = inspection, sans replay")] = None,
        expected_revision: Annotated[Optional[StrictInt], Field(default=None, description="CAS de destination du catalogue, facultatif")] = None,
        expected_sha256: Annotated[Optional[str], Field(default=None, description="write uniquement, facultatif. Ne le fournir que pour recopier une empreinte SHA-256 (64 hex) rendue par un outil ou par la source du contenu ; ne jamais la calculer ni l'estimer. Sans une telle empreinte, omettre ce paramètre : l'écriture fonctionne sans lui. Le serveur compare le SHA-256 des octets UTF-8 exacts de content et refuse l'écriture, sans rien publier, s'il diffère.")] = None,
        content_base64: Annotated[Optional[str], Field(default=None, description="Réservé à un appelant programmatique (CLI, plan figé) : base64 canonique standard du texte UTF-8 (max 5 MB décodés), produit par un encodeur ou recopié d'une réponse d'outil, jamais encodé par le modèle. Exclut content et exige un expected_sha256 de même provenance. Un modèle passe son texte dans content.")] = None,
        ctx: Optional[Context] = None,
    ) -> dict:
        """Opérations fichiers sur S3 Dell ECS dans un conteneur sandbox isolé. `write` écrit la chaîne content telle quelle ; un objet ou une liste JSON y est toléré et sérialisé avec une indentation de 2 espaces, et la réponse donne la taille et le SHA-256 des octets écrits. `concat` assemble des sources texte côté service et retourne un manifeste vérifiable, sans exposer leur contenu via MCP."""
        try:
            check_tool_access("files")
            serialized = operation == "write" and isinstance(content, (dict, list))
            content, content_error = normalize_write_content(operation, content)
            if content_error:
                return content_error
            content, transport_error = decode_write_content(operation, content, content_base64, expected_sha256)
            if transport_error:
                return transport_error
            integrity_error = validate_write_checksum(
                operation, content, expected_sha256, encoded=content_base64 is not None,
                serialized=serialized)
            if integrity_error:
                return integrity_error
            settings = get_settings()

            # Autorité unique choisie au démarrage. Aucun override credentials/cible en catalogue.
            backend = getattr(settings, "files_metadata_backend", "s3")
            if backend == "postgres":
                if any(v is not None for v in (endpoint, access_key, secret_key, bucket, region)):
                    try:
                        record_activity(
                            "files.failure", level="error", message="Échec Files",
                            details={"phase": "catalog_validate", "code": "s3_override_forbidden"},
                        )
                    except Exception:
                        pass
                    return {"status": "error", "message": "Override S3 interdit en mode catalogue"}
                from ..storage.files_service import _record_files_failure, get_files_service
                phase = "catalog_initialize"
                try:
                    service = get_files_service()
                    phase = "catalog_dispatch"
                    result = await service.dispatch(operation, {
                        "path": path, "path2": path2, "content": content, "paths": paths,
                        "separator": separator, "prefix": prefix, "version_id": version_id,
                        "offset": offset, "limit": limit, "if_match": if_match,
                        "max_keys": max(1, min(max_keys, FILES_MAX_KEYS)), "cursor": cursor,
                        "operation_id": operation_id, "expected_revision": expected_revision,
                        "timeout": timeout,
                        "expected_sha256": expected_sha256,
                    })
                except Exception as error:
                    _record_files_failure(phase, error)
                    raise
                return {"operation": operation, **result}
            if backend != "s3":
                return {"status": "error", "message": "Autorité fichiers invalide"}
            if operation in {"metadata_batch", "operation_info", "reconcile"} or cursor is not None or operation_id is not None or expected_revision is not None:
                return {"status": "error", "message": "Paramètres/opération réservés au catalogue PostgreSQL"}

            # --- Validation opération ---
            if operation not in ALLOWED_OPERATIONS:
                return {
                    "status": "error",
                    "message": f"Opération '{operation}' non supportée. Valides : {', '.join(ALLOWED_OPERATIONS)}",
                }

            # --- Résolution des paramètres S3 (tool params > config Settings) ---
            s3_endpoint = endpoint or settings.s3_endpoint_url
            s3_access_key = access_key or settings.s3_access_key_id
            s3_secret_key = secret_key or settings.s3_secret_access_key
            s3_bucket = bucket or settings.s3_bucket_name
            s3_region = region or settings.s3_region_name

            # Validation des credentials S3
            if not s3_endpoint:
                return {"status": "error", "message": "Endpoint S3 non configuré. Passez 'endpoint' ou configurez S3_ENDPOINT_URL."}
            if not s3_access_key:
                return {"status": "error", "message": "Access key S3 non configurée. Passez 'access_key' ou configurez S3_ACCESS_KEY_ID."}
            if not s3_secret_key:
                return {"status": "error", "message": "Secret key S3 non configurée. Passez 'secret_key' ou configurez S3_SECRET_ACCESS_KEY."}
            if not s3_bucket:
                return {"status": "error", "message": "Bucket S3 non configuré. Passez 'bucket' ou configurez S3_BUCKET_NAME."}

            # --- Validation params par opération ---
            if operation in ("read", "write", "delete", "info") and not path:
                return {"status": "error", "message": f"Le paramètre 'path' est requis pour l'opération '{operation}'."}

            if operation == "write" and (content is None or (not content and expected_sha256 is None)):
                return {"status": "error", "message": "Le paramètre 'content' est requis pour l'opération 'write'."}

            if operation == "diff":
                if not path:
                    return {"status": "error", "message": "Le paramètre 'path' est requis pour l'opération 'diff'."}
                if not path2:
                    return {"status": "error", "message": "Le paramètre 'path2' est requis pour l'opération 'diff'."}

            if operation == "concat":
                concat_error = _validate_concat_inputs(path, paths, separator)
                if concat_error:
                    return {"status": "error", "message": concat_error}

            if operation == "read":
                read_error = _validate_read_range_inputs(offset, limit, if_match, settings.tool_max_output_chars)
                if read_error:
                    return {"status": "error", "message": read_error}

            # --- Bornes de sécurité ---
            timeout = max(1, min(timeout, FILES_MAX_TIMEOUT))
            max_keys = max(1, min(max_keys, FILES_MAX_KEYS))

            if content and len(content) > FILES_MAX_CONTENT_SIZE:
                return {"status": "error", "message": f"Contenu trop volumineux ({len(content)} chars, max {FILES_MAX_CONTENT_SIZE})."}

            # --- Construction du script Python ---
            script = _build_python_script(
                operation=operation,
                endpoint=s3_endpoint,
                access_key=s3_access_key,
                secret_key=s3_secret_key,
                bucket=s3_bucket,
                region=s3_region,
                path=path,
                path2=path2,
                content=content,
                prefix=prefix,
                max_keys=max_keys,
                max_output_chars=settings.tool_max_output_chars,
                version_id=version_id,
                offset=offset,
                limit=limit,
                if_match=if_match,
                paths=paths,
                separator=separator,
                expected_sha256=expected_sha256,
            )

            # --- Exécution ---
            if settings.sandbox_enabled:
                result = await _run_in_sandbox(script, timeout, settings)
            else:
                result = await _run_local(script, timeout, settings)

            if operation == "concat" and result.get("remote_result") == "uncertain":
                _record_uncertain_concat_result(path, "sandbox_output_unusable")

            if operation == "read" and (offset is not None or limit is not None):
                record_activity(
                    "files.read_page", message="Lecture S3 paginée",
                    details={
                        "offset": offset if offset is not None else 0,
                        "limit": limit if limit is not None else _effective_read_page_limit(settings.tool_max_output_chars),
                        "returned_bytes": result.get("returned_bytes"),
                        "size": result.get("size"), "end": result.get("end"),
                        "version_pinned": bool(result.get("version_id") and result.get("version_id") != "null"),
                        "etag_guarded": bool(if_match),
                    },
                )

            return result

        except asyncio.TimeoutError:
            if operation == "concat":
                _record_uncertain_concat_result(path, "timeout")
                return {
                    "status": "error",
                    "message": f"Timeout de {timeout}s dépassé ; l'état de la destination est indéterminé.",
                    "remote_result": "uncertain",
                }
            return {"status": "error", "message": f"Timeout de {timeout}s dépassé."}
        except asyncio.CancelledError:
            # put/delete/versioning sont transmis au service S3 avant que la
            # sandbox locale ne puisse être arrêtée : ne jamais affirmer leur
            # résultat lors d'une annulation du client.
            if operation in {"write", "delete", "enable_versioning", "concat"}:
                bind_activity(remote_result="uncertain")
                record_activity(
                    "remote.result_uncertain", level="warning",
                    message="Opération S3 mutante annulée : effet distant indéterminé",
                    details={"operation": operation, **({"path": path} if operation == "concat" and path else {})},
                )
            raise
        except FileNotFoundError:
            return {"status": "error", "message": "Docker CLI non trouvé. Vérifiez que docker est installé et docker.sock monté."}
        except Exception as e:
            return {"status": "error", "message": str(e)}

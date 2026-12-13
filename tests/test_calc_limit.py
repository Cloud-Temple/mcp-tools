"""`calc` : longueur maximale d'une expression, réglable et annoncée au modèle.

À 1 000 caractères, des calculs légitimes (amortissement, statistiques sur 24 valeurs)
étaient refusés sans que le schéma le dise. La limite vient du réglage
`calc_max_expression_chars` ; son plafond (20 000) est tenu par l'argument unique
`python3 -c` (MAX_ARG_STRLEN), vérifié ici par une vraie exécution locale.
"""
import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from mcp.server.mcpserver import MCPServer
from pydantic import ValidationError

from src.mcp_tools import config
from src.mcp_tools.tools import calc


def settings(limit, *, sandbox_enabled=False):
    return SimpleNamespace(calc_max_expression_chars=limit, sandbox_enabled=sandbox_enabled)


def calc_handler(monkeypatch, limit, *, run_local=None):
    class Registry:
        def tool(self):
            def capture(handler):
                self.handler = handler
                return handler
            return capture
    registry = Registry()
    monkeypatch.setattr(calc, "traced_tool", lambda name: lambda handler: handler)
    monkeypatch.setattr(calc, "check_tool_access", Mock())
    monkeypatch.setattr(calc, "get_settings", lambda: settings(limit))
    if run_local is not None:
        monkeypatch.setattr(calc, "_run_local", run_local)
    calc.register(registry)
    return registry.handler


def test_reglage_par_defaut_et_bornes():
    field = config.Settings.model_fields["calc_max_expression_chars"]
    assert field.default == 10000
    with pytest.raises(ValidationError):
        config.Settings(calc_max_expression_chars=20001)
    with pytest.raises(ValidationError):
        config.Settings(calc_max_expression_chars=0)


def test_schema_annonce_la_limite(monkeypatch):
    monkeypatch.setattr(calc, "get_settings", lambda: settings(4321))
    server = MCPServer("calc-limit")
    calc.register(server)
    tool = next(t for t in asyncio.run(server.list_tools()) if t.name == "calc")
    assert "4321 caractères au plus" in tool.input_schema["properties"]["expr"]["description"]


def test_expression_au_dela_de_la_limite_refusee_sans_execution(monkeypatch):
    run = AsyncMock()
    handler = calc_handler(monkeypatch, 50, run_local=run)
    result = asyncio.run(handler("1+" * 25 + "1"))  # 51 caractères
    assert result == {"status": "error", "message": "Expression trop longue (51 chars, max 50)"}
    run.assert_not_awaited()


def test_expression_a_la_limite_acceptee(monkeypatch):
    run = AsyncMock(return_value={"status": "success", "result": 26})
    handler = calc_handler(monkeypatch, 51, run_local=run)
    assert asyncio.run(handler("1+" * 25 + "1"))["status"] == "success"
    run.assert_awaited_once()


def test_expression_de_1500_caracteres_calculee_en_vrai(monkeypatch):
    # Le cas réel refusé avant : une somme de plus de 1 000 caractères.
    handler = calc_handler(monkeypatch, 10000)
    expr = "+".join(["2"] * 750)  # 1 499 caractères
    result = asyncio.run(handler(expr))
    assert result["status"] == "success", result
    assert str(result["result"]) == "1500"


def test_plafond_pire_cas_repr_passe_par_l_entree_standard(monkeypatch):
    # Pire cas de repr() : un caractère non imprimable hors BMP s'échappe en \\UXXXXXXXX
    # (10 octets). 20 000 caractères donnent un script d'environ 200 Ko, au-delà de
    # MAX_ARG_STRLEN (131 072) : en argument `python3 -c`, l'appel échouait (E2BIG).
    handler = calc_handler(monkeypatch, 20000)
    inner = "\U000f0000" * (20000 - len("len('')"))
    expr = f"len('{inner}')"
    assert len(expr) == 20000 and len(repr(expr)) > 131072
    result = asyncio.run(handler(expr))
    assert result["status"] == "success", result
    assert str(result["result"]) == str(len(inner))


def test_sandbox_recoit_le_script_sur_l_entree_standard(monkeypatch):
    captured = {}

    class Process:
        returncode = 0

        async def communicate(self, input=None):
            captured["input"] = input
            return b"42\n", b""

    async def fake_exec(*cmd, **kwargs):
        captured["cmd"], captured["kwargs"] = cmd, kwargs
        return Process()

    monkeypatch.setattr(calc, "record_activity", lambda *a, **k: None)
    monkeypatch.setattr(calc.asyncio, "create_subprocess_exec", fake_exec)
    sandbox = SimpleNamespace(sandbox_memory="256m", sandbox_cpus="0.5", sandbox_pids_limit=10,
                              sandbox_tmpfs_size="32m", sandbox_image="img")
    result = asyncio.run(calc._run_sandbox("print(6*7)", "6*7", sandbox))
    assert result["status"] == "success"
    cmd = captured["cmd"]
    assert "-i" in cmd and cmd[-3:] == ("img", "python3", "-") and "-c" not in cmd
    assert captured["kwargs"]["stdin"] is calc.asyncio.subprocess.PIPE
    assert captured["input"] == b"print(6*7)"


def test_limite_appliquee_avant_la_sandbox(monkeypatch):
    run_sandbox = AsyncMock()
    monkeypatch.setattr(calc, "_run_sandbox", run_sandbox)
    monkeypatch.setattr(calc.shutil, "which", lambda name: "/usr/bin/docker")
    handler = calc_handler(monkeypatch, 10)
    monkeypatch.setattr(calc, "get_settings", lambda: settings(10, sandbox_enabled=True))
    result = asyncio.run(handler("1+" * 5 + "1"))  # 11 caractères
    assert result["message"] == "Expression trop longue (11 chars, max 10)"
    run_sandbox.assert_not_awaited()


def test_reglage_lu_depuis_l_environnement(monkeypatch):
    monkeypatch.setenv("CALC_MAX_EXPRESSION_CHARS", "1234")
    assert config.Settings().calc_max_expression_chars == 1234

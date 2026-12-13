"""`calc` : longueur maximale d'une expression, réglable et annoncée au modèle.

À 1 000 caractères, des calculs légitimes (amortissement, statistiques sur 24 valeurs)
étaient refusés sans que le schéma le dise. La limite vient du réglage
`calc_max_expression_chars` (plafond 20 000). Le script passe par l'entrée standard
(`python3 -`, `docker run -i`) : aucune limite d'argument (MAX_ARG_STRLEN), vérifié ici par
une vraie exécution locale du pire cas `repr()`.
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


# --- Chemins d'erreur après le passage par l'entrée standard (contre-relecture) ---

def test_erreur_python_rendue_par_calc_error(monkeypatch):
    """Vraie exécution locale : l'erreur levée par l'expression revient en `status: error`."""
    handler = calc_handler(monkeypatch, 100)
    result = asyncio.run(handler("1/0"))
    assert result["status"] == "error"
    assert "division by zero" in result["message"]
    assert result["sandbox"] is False


def test_code_de_retour_non_nul_rend_la_sortie_d_erreur():
    """Vraie exécution `python3 -` d'un script qui écrit sur stderr et sort en 2."""
    script = "import sys\nsys.stderr.write('boom')\nsys.exit(2)\n"
    result = asyncio.run(calc._run_local(script, "x", None))
    assert result == {"status": "error", "message": "boom", "sandbox": False}


def test_delai_depasse_tue_et_recolte_le_processus(monkeypatch):
    """Délai simulé sur `communicate` : le vrai processus `python3 -` est tué puis récolté."""
    lances = []
    vrai_exec = asyncio.create_subprocess_exec

    async def exec_trace(*args, **kwargs):
        process = await vrai_exec(*args, **kwargs)
        lances.append(process)
        return process

    async def delai(aw, timeout):
        aw.close()
        raise asyncio.TimeoutError

    monkeypatch.setattr(calc.asyncio, "create_subprocess_exec", exec_trace)
    monkeypatch.setattr(calc.asyncio, "wait_for", delai)
    async def scenario():
        result = await calc._run_local("print(1)", "1", None)
        # Lu dans la boucle, avant sa fermeture (qui récolterait le processus de toute façon).
        return result, [p.returncode for p in lances]

    result, codes = asyncio.run(scenario())
    assert result["status"] == "error" and result["message"].startswith("Timeout")
    assert len(codes) == 1 and codes[0] is not None  # tué et récolté au retour, pas de zombie

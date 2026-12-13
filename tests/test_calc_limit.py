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


def test_plafond_tient_dans_un_argument_python_c(monkeypatch):
    # Au plafond, avec des caractères de 4 octets UTF-8 : l'argument `python3 -c` doit
    # passer (MAX_ARG_STRLEN = 131072 octets) et le calcul aboutir.
    handler = calc_handler(monkeypatch, 20000)
    inner = "𝔸" * (20000 - len("len('')"))
    expr = f"len('{inner}')"
    assert len(expr) == 20000
    result = asyncio.run(handler(expr))
    assert result["status"] == "success", result
    assert str(result["result"]) == str(len(inner))

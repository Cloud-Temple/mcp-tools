"""Vrais processus et vrais octets : aucune connexion à un stockage.

Le client boto3 est remplacé par un adaptateur qui écrit un fichier local.
Le chemin Docker lance réellement la sandbox, sans réseau. Seuls son UID et
deux montages de test changent pour récupérer les octets après sa destruction.
"""
import asyncio
import hashlib
import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from src.mcp_tools.tools import files


@pytest.mark.parametrize("sandbox_enabled", [False, True], ids=["local", "docker"])
def test_write_accented_text_above_128k_is_byte_exact(monkeypatch, tmp_path, sandbox_enabled):
    text = ("Élève : déjà prêt, cœur, ça ! ' \\\r\n" * 6000)
    expected = text.encode('utf-8')
    assert len(expected) > 128 * 1024
    mods = tmp_path/'modules'; mods.mkdir()
    (mods/'boto3.py').write_text('''import os
from pathlib import Path
class Client:
 def put_object(self, **kw):
  Path(os.environ['TEST_WRITTEN_FILE']).write_bytes(kw['Body'])
  return {}
def client(*args, **kwargs): return Client()
''')
    (mods/'botocore').mkdir()
    (mods/'botocore/__init__.py').write_text('')
    (mods/'botocore/config.py').write_text('class Config:\n def __init__(self, **kw): pass\n')
    output = tmp_path/'output'; output.mkdir()
    monkeypatch.setenv('PYTHONPATH',str(mods))
    monkeypatch.setenv('TEST_WRITTEN_FILE',str(output/'written.bin'))
    real_exec = asyncio.create_subprocess_exec
    captured = []

    async def launch(*args, **kwargs):
        captured.append(args)
        if args[0] == 'docker':
            assert '--network=bridge' in args and '--user=sandbox:sandbox' in args
            args = list(args)
            args[args.index('--network=bridge')] = '--network=none'
            args[args.index('--user=sandbox:sandbox')] = f'--user={os.getuid()}:{os.getgid()}'
            index = args.index('banc-tools-sandbox:local')
            args[index:index] = ['-v',f'{mods}:/test-modules:ro', '-v',f'{output}:/test-output',
                                '-e','PYTHONPATH=/test-modules', '-e','TEST_WRITTEN_FILE=/test-output/written.bin']
        return await real_exec(*args, **kwargs)

    monkeypatch.setattr(files.asyncio, 'create_subprocess_exec', launch)
    monkeypatch.setattr(files, 'check_tool_access', Mock())
    monkeypatch.setattr(files, 'traced_tool', lambda name: lambda handler: handler)
    monkeypatch.setattr(files, 'record_activity', lambda *a, **k: None)
    monkeypatch.setattr(files, 'get_settings', lambda: SimpleNamespace(
        files_metadata_backend='s3', sandbox_enabled=sandbox_enabled,
        s3_endpoint_url='https://storage.invalid', s3_access_key_id='test',
        s3_secret_access_key='test', s3_bucket_name='test', s3_region_name='test',
        tool_max_output_chars=50_000, sandbox_memory='256m', sandbox_cpus='0.5',
        sandbox_pids_limit=32, sandbox_tmpfs_size='32m', sandbox_dns='',
        sandbox_image='banc-tools-sandbox:local'))

    class Registry:
        def tool(self):
            def capture(handler):
                self.handler = handler
                return handler
            return capture
    registry = Registry(); files.register(registry)
    result = asyncio.run(registry.handler(operation='write',path='guide.md',content=text))
    assert result['status'] == 'success', result
    assert (output/'written.bin').read_bytes() == expected
    assert result['size'] == len(expected)
    assert result['sha256'] == hashlib.sha256(expected).hexdigest()
    assert result['sandbox'] is sandbox_enabled
    command = captured[0]
    # Vérification du transport seulement après la preuve des octets écrits.
    assert max(len(os.fsencode(arg)) for arg in command) < 128 * 1024

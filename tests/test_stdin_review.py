"""Régressions A/B/C de la revue de e5705c5e, sans stockage ni réseau."""
import asyncio
import os
import subprocess
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from src.mcp_tools.tools import http, ssh, shell
from test_large_script_input import harness


@pytest.mark.parametrize(('name','sandbox'), [('http',True),('ssh',False),('ssh',True)], ids=['http-docker','ssh-local','ssh-docker'])
@pytest.mark.parametrize('output', [b'', b'===MCP_STDOUT===\npartial\n', b'===MCP_EXIT===\noops\n', b'===MCP_EXIT===\n'])
@pytest.mark.parametrize('returncode', [0, 137])
def test_invalid_exit_marker_is_error(monkeypatch, name, sandbox, output, returncode):
    module = http if name == 'http' else ssh
    secret='credential-canary-1234'
    private_key='key-canary-5678'
    header='header-canary-9876'
    diagnostic=f'launcher failed {secret} ' + (private_key if name=='ssh' else header) + ' ' + 'x'*1000
    class Process:
        async def communicate(self, input=None):return output, diagnostic.encode()
    process=Process();process.returncode=returncode
    async def launch(*args, **kw):return process
    monkeypatch.setattr(module.asyncio,'create_subprocess_exec',launch)
    monkeypatch.setattr(module,'record_activity',lambda *a,**kw:None)
    settings=SimpleNamespace(sandbox_memory='256m',sandbox_cpus='.5',sandbox_pids_limit=32,
                             sandbox_tmpfs_size='32m',sandbox_dns='',sandbox_image='test',tool_max_output_chars=120)
    if name=='http':
        call=http._run_in_sandbox('https://invalid.test','POST',{'Authorization':header},None,None,'bearer',secret,5,True,settings)
    else:
        fn=ssh._run_in_sandbox if sandbox else ssh._run_local
        call=fn('upload','invalid.test','user',22,'password',secret,private_key,None,False,'/destination','test',5,settings)
    result=asyncio.run(call)
    assert result['status']=='error',result
    assert f'returncode={returncode}' in result['message']
    assert 'launcher failed' in result['message']
    assert secret not in result['message']
    assert (private_key if name=='ssh' else header) not in result['message']
    assert len(result['message']) <= settings.tool_max_output_chars


def test_http_local_transport_failure_returns_error(monkeypatch):
    import httpx
    class Client:
        def __init__(self,**kw):pass
        async def __aenter__(self):return self
        async def __aexit__(self,*args):pass
        async def request(self,**kw):raise httpx.RemoteProtocolError('Server disconnected without sending a response')
    monkeypatch.setattr(httpx,'AsyncClient',Client)
    monkeypatch.setattr(http,'check_tool_access',Mock())
    monkeypatch.setattr(http,'_validate_url',lambda url:None)
    monkeypatch.setattr(http,'traced_tool',lambda name:lambda fn:fn)
    monkeypatch.setattr(http,'get_settings',lambda:SimpleNamespace(sandbox_enabled=False,tool_max_timeout=30,tool_max_output_chars=120))
    class Registry:
        def tool(self):
            def capture(fn):self.handler=fn;return fn
            return capture
    registry=Registry();http.register(registry)
    result=asyncio.run(registry.handler('https://invalid.test'))
    assert result['status']=='error'


def test_decode_failure_never_calls_curl(harness, monkeypatch):
    _, output, settings, launch, executable=harness
    launch(http)
    monkeypatch.setattr(http,'record_activity',lambda *a,**kw:None)
    executable('base64', '''import sys
sys.stdout.write('PARTIAL')
sys.stderr.write('decode failed\\n')
sys.exit(7)
''')
    executable('curl', '''import os
from pathlib import Path
Path(os.environ['TEST_OUTPUT'],'sent').write_text('sent')
print('200',end='')
''')
    result=asyncio.run(http._run_in_sandbox('https://invalid.test','POST',{},'é'*90000,None,None,None,10,True,settings))
    # Assertion sur l'effet en premier : un simple statut d'erreur ne suffit pas.
    assert not (output/'sent').exists(), 'un corps partiel a été envoyé'
    assert result['status']=='error',result
    assert 'returncode=7' in result['message']
    assert 'decode failed' in result['message']


@pytest.mark.parametrize('docker', [False,True], ids=['local','docker'])
def test_cwd_tempfile_cannot_hijack_launcher(monkeypatch,tmp_path,docker):
    trap=tmp_path/'trap';trap.mkdir()
    marker=tmp_path/'hijacked'
    (trap/'tempfile.py').write_text("from pathlib import Path\nPath("+repr(str(marker))+ ").write_text('hijacked')\nraise RuntimeError('HIJACKED')\n")
    code='# '+'é'*80000+'\nprintf OK'
    from src.mcp_tools.tools.script_input import interpreter_command
    args,data=interpreter_command('sh','-c',code)
    if docker:
        # Un marqueur sous le montage dédié reste observable après --rm.
        (trap/'tempfile.py').write_text("from pathlib import Path\nPath('/test-cwd/hijacked').write_text('hijacked')\nraise RuntimeError('HIJACKED')\n")
        args=['docker','run','--rm','-i','--network=none','--read-only',
              f'--user={os.getuid()}:{os.getgid()}','--tmpfs=/tmp:noexec,nosuid,nodev,size=32m',
              '-v',str(trap)+':/test-cwd','-w','/test-cwd','banc-tools-sandbox:local',*args]
    result=subprocess.run(args,input=data,cwd=trap,capture_output=True,timeout=20)
    assert not marker.exists() and not (trap/'hijacked').exists()
    assert result.returncode==0,result.stderr.decode()
    assert result.stdout==b'OK'


@pytest.mark.parametrize('name', ['http', 'ssh'])
def test_failed_launcher_is_not_hidden_by_success_marker(monkeypatch, name):
    module = http if name == 'http' else ssh
    class Process:
        returncode = 137
        async def communicate(self, input=None):
            return b'===MCP_STATUS===\n200\n===MCP_EXIT===\n0\n', b'launcher killed'
    async def launch(*args, **kw):return Process()
    monkeypatch.setattr(module.asyncio,'create_subprocess_exec',launch)
    monkeypatch.setattr(module,'record_activity',lambda *a,**kw:None)
    settings=SimpleNamespace(sandbox_memory='256m',sandbox_cpus='.5',sandbox_pids_limit=32,
                             sandbox_tmpfs_size='32m',sandbox_dns='',sandbox_image='test',tool_max_output_chars=120)
    if name=='http':
        call=http._run_in_sandbox('https://invalid.test','GET',{},None,None,None,None,5,True,settings)
    else:
        call=ssh._run_local('upload','invalid.test','user',22,'key',None,None,None,False,'/destination','test',5,settings)
    result=asyncio.run(call)
    assert result['status']=='error'
    assert 'returncode=137' in result['message']

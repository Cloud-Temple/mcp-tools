"""Grands scripts réellement exécutés, sans réseau ni stockage distant."""
import asyncio
import importlib
import os
import shutil
import subprocess
import types
from types import SimpleNamespace

import pytest
from src.mcp_tools.tools.script_input import interpreter_command


def module(name):
    if not os.environ.get('BASELINE_STDIN_TEST'):
        return importlib.import_module('src.mcp_tools.tools.' + name)
    code = subprocess.check_output(['git', 'show', '0f088f8:src/mcp_tools/tools/' + name + '.py'], text=True)
    mod = types.ModuleType('baseline_' + name)
    mod.__package__ = 'src.mcp_tools.tools'
    exec(compile(code, name + '.py', 'exec'), mod.__dict__)
    return mod


@pytest.fixture
def harness(monkeypatch, tmp_path):
    bins = tmp_path/'bins'; bins.mkdir()
    output = tmp_path/'output'; output.mkdir()
    monkeypatch.setenv('TEST_OUTPUT', str(output))
    monkeypatch.setenv('PATH', str(bins) + ':' + os.environ['PATH'])
    real_exec = asyncio.create_subprocess_exec
    def launch_with(adapter):
        async def launch(*args, **kw):
            args = list(args)
            if args[0] == 'docker':
                index = args.index('banc-tools-sandbox:local')
                args = [('--network=none' if a == '--network=bridge' else
                         f'--user={os.getuid()}:{os.getgid()}' if a == '--user=sandbox:sandbox' else a) for a in args]
                args[index:index] = ['-v', f'{bins}:/test-bins:ro', '-v', f'{output}:/test-output',
                                    '-e','TEST_OUTPUT=/test-output', '-e','PATH=/test-bins:/usr/local/bin:/usr/bin:/bin']
            return await real_exec(*args, **kw)
        monkeypatch.setattr(adapter.asyncio, 'create_subprocess_exec', launch)
    def executable(name, code):
        path = bins/name
        path.write_text('#!/usr/bin/env python3\n' + code)
        path.chmod(0o755)
    settings = SimpleNamespace(sandbox_memory='256m', sandbox_cpus='0.5',sandbox_pids_limit=32,
                              sandbox_tmpfs_size='32m', sandbox_dns='', sandbox_image='banc-tools-sandbox:local',
                              tool_max_output_chars=10000)
    return bins, output, settings, launch_with, executable


@pytest.mark.parametrize('docker', [False, True], ids=['local','docker'])
@pytest.mark.parametrize('interpreter', ['bash','sh','python3','node'])
def test_large_shell_script_and_stdin_eof(harness, monkeypatch, docker, interpreter):
    if not docker and not shutil.which(interpreter): pytest.skip('interpréteur absent')
    _, output, settings, launch, _ = harness
    shell = module('shell'); launch(shell)
    monkeypatch.setattr(shell, 'record_activity', lambda *a, **k:None)
    # Le programme lit stdin : le transport ne doit pas lui donner sa propre source.
    comment = '# ' + 'é' * 80000 + '\n'
    commands = {'bash': 'if IFS= read -r ignored || [ -n "$ignored" ]; then exit 9; fi; printf OK', 'sh':'if IFS= read -r ignored || [ -n "$ignored" ]; then exit 9; fi; printf OK',
                'python3': 'import sys; assert sys.stdin.read() == ""; print("OK")',
                'node': '// ' + 'é'*80000 + '\nconst fs=require("fs"); if(fs.readFileSync(0,"utf8")!=="") process.exit(9); console.log("OK");'}
    code = commands[interpreter] if interpreter=='node' else comment + commands[interpreter]
    result = asyncio.run(shell._run_in_sandbox(code,interpreter,15,settings) if docker else shell._run_local(code,interpreter,None,15,settings))
    assert result['status']=='success', result
    assert result['stdout'].strip()=='OK'


@pytest.mark.parametrize('docker', [False,True], ids=['local','docker'])
def test_large_ssh_upload_byte_exact(harness, monkeypatch, tmp_path, docker):
    _, output, settings, launch, executable = harness
    ssh = module('ssh'); launch(ssh)
    monkeypatch.setattr(ssh, 'record_activity', lambda *a, **k:None)
    executable('scp', '''import os, sys
from pathlib import Path
Path(os.environ['TEST_OUTPUT'], 'uploaded').write_bytes(Path(sys.argv[-2]).read_bytes())
''')
    build = ssh._build_ssh_script
    if not docker:
        monkeypatch.setattr(ssh,'_build_ssh_script',lambda **kw:build(**kw).replace('/tmp/',str(tmp_path)+'/'))
    text = "Élève déjà ' prêt \\\r\n" * 10000
    fn = ssh._run_in_sandbox if docker else ssh._run_local
    result = asyncio.run(fn('upload','invalid.test','test',22,'key',None,None,None,False,'/destination',text,15,settings))
    assert result['status']=='success',result
    assert (output/'uploaded').read_bytes() == text.encode()


def test_large_http_body_byte_exact(harness, monkeypatch):
    _,output,settings,launch,executable = harness
    http = module('http'); launch(http)
    monkeypatch.setattr(http,'record_activity',lambda *a,**k:None)
    executable('curl', '''import os,sys
from pathlib import Path
a=sys.argv
body=Path(a[a.index('--data-binary')+1][1:]).read_bytes() if '--data-binary' in a else a[a.index('-d')+1].encode()
Path(os.environ['TEST_OUTPUT'],'posted').write_bytes(body)
Path(a[a.index('-o')+1]).write_text('OK')
Path(a[a.index('-D')+1]).write_text('HTTP/1.1 200 OK\\n')
print('200',end='')
''')
    text="Élève ' \\\r\n"*20000
    result=asyncio.run(http._run_in_sandbox('https://invalid.test','POST',{},text,None,None,None,15,True,settings))
    assert result['status']=='success' and result['status_code']==200,result
    assert (output/'posted').read_bytes()==text.encode()


@pytest.mark.parametrize('name', ['http','ssh'])
def test_unsplittable_argument_has_explicit_error(name):
    mod=module(name)
    with pytest.raises(ValueError,match='trop volumineux'):
        if name=='http':mod._build_shell_script(mod._build_curl_command('https://invalid.test','GET',{'X-Test':'x'*140000},None,None,None,None,10,True))
        else:mod._build_ssh_script('exec','invalid.test','test',22,'key',None,None,'x'*140000,False,None,None,10)


def test_large_script_still_runs_under_workspace_guard(harness, monkeypatch):
    _, output, settings, launch, _ = harness
    shell = module('shell'); launch(shell)
    monkeypatch.setattr(shell, 'record_activity',lambda *a,**k:None)
    code = '# ' + 'é'*80000 + '\nprintf OK'
    # Même garde seccomp, vrais tmpfs et interpréteur ; pas de volume de session.
    result=asyncio.run(shell._run_in_sandbox(code,'sh',15,settings,
                     workspace_args=['--tmpfs=/tmp:noexec,nosuid,nodev,size=32m']))
    assert result['status']=='success',result
    assert result['stdout']=='OK'


def test_small_http_auth_value_does_not_shadow_body_option():
    http=module('http')
    script=http._build_shell_script(http._build_curl_command('https://invalid.test','POST',{},'é'*80000,None,'basic','-d',10,True))
    assert '-u -d' in script
    assert '--data-binary @/tmp/request-body' in script


@pytest.mark.parametrize('interpreter', ['bash', 'sh'])
@pytest.mark.parametrize('input_bytes', [b'line\n', b'partial', b'\n'])
def test_shell_eof_assertion_rejects_nonempty_input(interpreter, input_bytes):
    code = 'if IFS= read -r ignored || [ -n "$ignored" ]; then exit 9; fi; printf OK'
    result = subprocess.run([interpreter, '-c', code], input=input_bytes, capture_output=True, timeout=5)
    assert result.returncode == 9
    assert result.stdout == b''

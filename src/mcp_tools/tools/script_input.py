"""Transport des grands scripts sans argument dépassant MAX_ARG_STRLEN."""
import os

EXEC_ARG_BYTES = 32 * os.sysconf('SC_PAGE_SIZE')


def oversized_argument(value: str) -> bool:
    return len(os.fsencode(value)) + 1 > EXEC_ARG_BYTES


# Un fichier éphémère évite que « read »/input() consomme le texte du script.
# stdin du programme reste fermé, comme dans une sandbox sans docker -i.
_LAUNCHER = """
import os, sys, tempfile
with tempfile.TemporaryFile(prefix='mcp-script-') as stream:
    stream.write(sys.stdin.buffer.read())
    stream.flush()
    stream.seek(0)
    os.set_inheritable(stream.fileno(), True)
    with open(os.devnull, 'rb') as empty:
        os.dup2(empty.fileno(), 0)
    shell = sys.argv[1]
    if shell == 'node':
        args = [shell, '-e', "eval(require('fs').readFileSync(Number(process.argv[1]), 'utf8'))", str(stream.fileno())]
    else:
        args = [shell, '/proc/self/fd/' + str(stream.fileno())]
    os.execvp(shell, args)
"""


def interpreter_command(shell: str, flag: str, script: str) -> tuple[list[str], bytes | None]:
    """Les appels courts restent identiques ; les grands passent par stdin."""
    if not oversized_argument(script):
        return [shell, flag, script], None
    return ['python3', '-I', '-S', '-c', _LAUNCHER, shell], script.encode('utf-8')


def incomplete_output(returncode: int | None, stderr: bytes, max_chars: int,
                      secrets: list[str | None]) -> str:
    """Diagnostic borné du lanceur ; masquer les credentials avant troncature."""
    diagnostic = stderr.decode(errors="replace").strip()
    for value in sorted({value for value in secrets if value}, key=len, reverse=True):
        diagnostic = diagnostic.replace(value, "[redacted]")
    return (f"Sortie incomplète ou illisible (MCP_EXIT), returncode={returncode}; "
            f"stderr: {diagnostic}")[:max_chars]

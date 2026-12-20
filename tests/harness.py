"""Harness compartido minimo de tests (d07 seq 506/508/492, e08
seq 637/638/680).

Solo lo que evita la clase de defectos reintroducida al copiar el
harness viejo en archivos nuevos: directorio temporal SIEMPRE con
limpieza registrada y subprocess.run SIEMPRE con timeout real.
Uso: sys.path.insert(0, os.path.dirname(__file__)); import harness

638: con TMPDIR largo los sockets AF_UNIX de serve rompen por
sun_path (~107 bytes): tempdir/run usan base corta (/tmp) cuando
la de tempfile pasa de 60 caracteres, sin que el llamante tenga
que acordarse. La limpieza registrada sigue igual.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

_MAX_BASE = 60


def short_base():
    """Base temporal corta para sockets AF_UNIX, o None si la
    habitual ya es corta (entonces manda TMPDIR como siempre)."""
    base = tempfile.gettempdir()
    if len(base) <= _MAX_BASE:
        return None
    for cand in ("/tmp",):
        if len(cand) < len(base) and os.path.isdir(cand) \
                and os.access(cand, os.W_OK):
            return cand
    return None


def _rmtree(path):
    def _chmod_retry(func, p, _exc):
        try:
            os.chmod(os.path.dirname(p) or ".", 0o700)
            os.chmod(p, 0o700)
        except OSError:
            pass
        try:
            func(p)
        except OSError:
            pass
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, ignore_errors=True,
                      onexc=lambda f, p, e: _chmod_retry(f, p, e))
    else:
        shutil.rmtree(path, ignore_errors=True, onerror=_chmod_retry)


def tempdir(case, prefix="test-"):
    """mkdtemp con addCleanup: sin esto cada corrida fugaba dirs
    (86 dirs y 18 MB medidos en los archivos nuevos post-c13).
    Base corta automatica si TMPDIR es largo (638)."""
    d = tempfile.mkdtemp(prefix=prefix, dir=short_base())
    case.addCleanup(_rmtree, d)
    return d


def run(argv, timeout=60, **kw):
    """subprocess.run con timeout obligatorio y real (None no vale:
    un hijo colgado no debe quemar el timeout de CI entero).
    TMPDIR largo se acorta en el entorno del hijo (638)."""
    if timeout is None:
        raise ValueError("harness.run exige timeout real, no None")
    base = short_base()
    if base is not None:
        env = dict(kw.get("env") or os.environ)
        if len(env.get("TMPDIR", "")) > _MAX_BASE:
            env["TMPDIR"] = base
            kw["env"] = env
    return subprocess.run(argv, timeout=timeout, **kw)


# 680: ok/bad/runb compartidos para archivos nuevos (los viejos
# conservan su copia; no se reescriben en masa).
def runb(board_mod, db, *args):
    return board_mod.run_argv(["--db", db, *args])


def ok(case, board_mod, db, *args):
    text, code = runb(board_mod, db, *args)
    case.assertEqual(code, 0, f"{args}: {text}")
    try:
        return json.loads(text)
    except ValueError:
        return text


def bad(case, board_mod, db, *args, contiene=None):
    text, code = runb(board_mod, db, *args)
    case.assertNotEqual(code, 0, f"{args}: {text}")
    if contiene:
        case.assertIn(contiene, text)
    return text

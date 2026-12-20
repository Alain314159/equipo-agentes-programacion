"""Harness compartido minimo de tests (d07, seq 506/508/492).

Solo lo que evita la clase de defectos reintroducida al copiar el
harness viejo en archivos nuevos: directorio temporal SIEMPRE con
limpieza registrada y subprocess.run SIEMPRE con timeout. No es un
framework: ok/bad/runb de cada archivo siguen siendo suyos.
Uso: sys.path.insert(0, os.path.dirname(__file__)); import harness
"""
import os
import shutil
import subprocess
import sys
import tempfile


def _rmtree(path):
    def _chmod_retry(func, p, _exc):
        # Un dir/archivo sin permisos (p. ej. cache 0600) no debe
        # dejar la fuga que esto viene a evitar.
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
    (86 dirs y 18 MB medidos en los archivos nuevos post-c13)."""
    d = tempfile.mkdtemp(prefix=prefix)
    case.addCleanup(_rmtree, d)
    return d


def run(argv, timeout=60, **kw):
    """subprocess.run con timeout obligatorio (un hijo colgado no
    debe quemar el timeout de CI entero)."""
    return subprocess.run(argv, timeout=timeout, **kw)

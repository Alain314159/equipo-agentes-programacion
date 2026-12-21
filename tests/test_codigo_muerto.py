"""Guarda contra codigo muerto en scripts/: toda definicion,
constante de nivel superior e import debe tener un uso (en su propio
fichero, en otro script o en tests/). Nacio de la auditoria
2026-12-20 (z50 F5 / z15): cinco funciones de board.py sin llamantes.
Ampliada a constantes e imports en fix4-f09 (seq 726): buscar
cadaveres rendia 0 (0 defs, 0 constantes de 419, 0 imports muertos
salvo re-export), asi que la guarda es preventiva: que el proximo
cadaver no entre. Ruff F401 ya cubre imports en CI; esta guarda no
depende de ruff y cubre constantes, que ruff no mira.
Si una definicion es API deliberada para tests, el test que la usa es
su llamante; si es re-export deliberado, va a EXCEPCIONES con motivo.
"""
import ast
import collections
import pathlib
import re
import unittest

RAIZ = pathlib.Path(__file__).resolve().parent.parent

# (fichero, nombre): motivo. Solo re-exports deliberados sin uso en
# el propio fichero: borrarlos romperia la identidad del shim.
EXCEPCIONES = {
    ("pr_review.py", "scan_secrets"):
        "re-export del shim _escaner; identidad en "
        "test_escaner_bloque_comun.py",
    ("pr_review.py", "_privacy_message"):
        "re-export del shim _escaner; identidad en "
        "test_escaner_bloque_comun.py",
}

PALABRA = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def muertos(fichero, fuente, en_tests, en_ajenos):
    """Cadaveres de un script. en_tests/en_ajenos: Counter de palabras
    en tests/ y en tests/+otros scripts (sin este fichero)."""
    arbol = ast.parse(fuente)
    en_propio = collections.Counter(PALABRA.findall(fuente))
    # Definiciones por constante: reasignar no es usar.
    definiciones = collections.Counter()
    for nodo in arbol.body:
        if isinstance(nodo, (ast.Assign, ast.AnnAssign)):
            destinos = nodo.targets if isinstance(nodo, ast.Assign) \
                else [nodo.target]
            for destino in destinos:
                for sub in ast.walk(destino):
                    if isinstance(sub, ast.Name) \
                            and isinstance(sub.ctx, ast.Store):
                        definiciones[sub.id] += 1
    hallados = []

    def anota(nodo, nombre, clase):
        if (fichero, nombre) not in EXCEPCIONES:
            hallados.append(f"{fichero}:{nodo.lineno} {clase} {nombre}")

    for nodo in arbol.body:
        if isinstance(nodo, (ast.FunctionDef, ast.AsyncFunctionDef,
                             ast.ClassDef)):
            # >1 en el propio fichero = definicion + al menos un uso;
            # en tests basta 1 (la definicion no vive ahi).
            if en_propio[nodo.name] <= 1 and en_tests[nodo.name] == 0:
                anota(nodo, nodo.name, "definicion")
        elif isinstance(nodo, (ast.Assign, ast.AnnAssign)):
            destinos = nodo.targets if isinstance(nodo, ast.Assign) \
                else [nodo.target]
            for destino in destinos:
                for sub in ast.walk(destino):
                    # Dunder (__all__...) lo consume el sistema de
                    # imports: no es cadaver aunque nadie lo nombre.
                    if isinstance(sub, ast.Name) \
                            and isinstance(sub.ctx, ast.Store) \
                            and not (sub.id.startswith("__")
                                     and sub.id.endswith("__")) \
                            and en_propio[sub.id] <= definiciones[sub.id] \
                            and en_ajenos[sub.id] == 0:
                        anota(nodo, sub.id, "constante")

    # Imports: uso = nombre cargado o citado en un literal (anotaciones
    # en string, __all__). El uso en otro fichero no resucita un import:
    # cada script importa lo suyo; el re-export va a EXCEPCIONES.
    usados = set()
    for nodo in ast.walk(arbol):
        if isinstance(nodo, ast.Name) \
                and isinstance(nodo.ctx, ast.Load):
            usados.add(nodo.id)
        elif isinstance(nodo, ast.Constant) \
                and isinstance(nodo.value, str):
            usados.update(PALABRA.findall(nodo.value))
    for nodo in ast.walk(arbol):
        if isinstance(nodo, ast.Import):
            ligados = [(a.asname or a.name).split(".")[0]
                       for a in nodo.names]
        elif isinstance(nodo, ast.ImportFrom) \
                and nodo.module != "__future__":
            ligados = [a.asname or a.name for a in nodo.names
                       if a.name != "*"]
        else:
            continue
        for nombre in ligados:
            if nombre not in usados:
                anota(nodo, nombre, "import")
    return hallados


def _contador(rutas):
    return collections.Counter(PALABRA.findall("\n".join(
        p.read_text(encoding="utf-8") for p in rutas)))


class TestSinCodigoMuerto(unittest.TestCase):
    def test_sin_cadaveres_en_scripts(self):
        scripts = sorted((RAIZ / "scripts").glob("*.py"))
        tests = [p for p in sorted((RAIZ / "tests").glob("*.py"))
                 if p.name != pathlib.Path(__file__).name]
        en_tests = _contador(tests)
        total = en_tests + _contador(scripts)
        hallados = []
        for ruta in scripts:
            fuente = ruta.read_text(encoding="utf-8")
            en_ajenos = total - collections.Counter(
                PALABRA.findall(fuente))
            hallados += muertos(ruta.name, fuente, en_tests, en_ajenos)
        self.assertEqual(
            hallados, [],
            "codigo muerto (borrarlo o, si es re-export deliberado, "
            "declararlo en EXCEPCIONES con motivo): "
            + ", ".join(hallados))


if __name__ == "__main__":
    unittest.main()

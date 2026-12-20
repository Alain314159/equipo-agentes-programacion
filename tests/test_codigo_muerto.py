"""Guarda contra codigo muerto: toda definicion de nivel superior en
scripts/ debe tener al menos un llamante (en su propio fichero o en
tests/). Nacio de la auditoria 2026-12-20 (z50 F5 / z15): cinco
funciones de board.py sin llamantes, una divergente de pattern_match.
Si una definicion es API deliberada para tests, el test que la usa es
su llamante; si es copia gemela deliberada, va a EXCEPCIONES con motivo.
"""
import ast
import collections
import pathlib
import re
import unittest

RAIZ = pathlib.Path(__file__).resolve().parent.parent

# (fichero, nombre): motivo. Solo copias gemelas deliberadas: borrar una
# romperia la paridad del bloque duplicado entre scripts sueltos.
EXCEPCIONES = {
    # Sin excepciones: el escaner vive en _escaner.py (fuente
    # unica, fix3-e01) y _privacy_message se usa desde
    # gemini_worker.py y se comprueba en
    # test_escaner_bloque_comun.py.
}

PALABRA = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


class TestSinCodigoMuerto(unittest.TestCase):
    def test_toda_definicion_tiene_llamante(self):
        textos_tests = "\n".join(
            p.read_text(encoding="utf-8")
            for p in sorted((RAIZ / "tests").glob("*.py"))
            if p.name != pathlib.Path(__file__).name)
        en_tests = collections.Counter(PALABRA.findall(textos_tests))
        muertos = []
        for ruta in sorted((RAIZ / "scripts").glob("*.py")):
            fuente = ruta.read_text(encoding="utf-8")
            en_propio = collections.Counter(PALABRA.findall(fuente))
            for nodo in ast.parse(fuente).body:
                if not isinstance(nodo, (ast.FunctionDef,
                                         ast.AsyncFunctionDef,
                                         ast.ClassDef)):
                    continue
                if (ruta.name, nodo.name) in EXCEPCIONES:
                    continue
                # >1 en el propio fichero = definicion + al menos un uso;
                # en tests basta 1 (la definicion no vive ahi).
                if en_propio[nodo.name] <= 1 and en_tests[nodo.name] == 0:
                    muertos.append(
                        f"{ruta.name}:{nodo.lineno} {nodo.name}")
        self.assertEqual(
            muertos, [],
            "definiciones sin llamantes (borrarlas o, si son copia "
            "gemela deliberada, declararlas en EXCEPCIONES con motivo): "
            + ", ".join(muertos))


if __name__ == "__main__":
    unittest.main()

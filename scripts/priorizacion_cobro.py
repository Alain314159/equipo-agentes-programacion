#!/usr/bin/env python3
"""Priorizacion de programas por probabilidad de cobro (fase g08).

Codigo reproducible, sin red y sin modelo: la misma entrada produce
siempre la misma salida. No contiene datos de pago de ningun programa
real; todos los datos entran por el fichero de entrada.

Entrada (JSON): {"programas": [programa, ...]} donde cada programa es
{"nombre": str, <factor>: {"valor": ..., "procedencia": str}, ...}.
Factores: historial_pago, tiempo_respuesta_dias, tabla_real,
metodo_pago, kyc, coste_envio.

Reglas de honestidad:
- Un factor ausente, null o "desconocido" es DESCONOCIDO declarado.
- Un valor sin procedencia (fuente vacia o ausente) tambien se degrada
  a desconocido declarado: sin fuente no se puntua como si se supiera.
- Lo desconocido nunca se rellena con un valor inventado ni con la
  media: aporta 0 al minimo del intervalo y su peso entero al maximo.
  La puntuacion puntual solo existe si todos los factores se conocen;
  si falta alguno, puntuacion = "desconocido" y se da el intervalo
  [minimo, maximo] con la cobertura (peso conocido, en %).

Filtros duros de Alain (entrada, no negociables por la puntuacion):
- metodo_pago: solo vale si incluye "cripto" o "tarjeta_regalo".
- kyc: "documento" o "documento_selfie" excluyen.
- coste_envio: pagar por enviar (> 0) excluye.
Si un factor de filtro duro es desconocido, el programa queda
"no_verificable": no se declara elegible sin poder comprobar el filtro.

Orden de salida: elegibles por minimo del intervalo (desc), cobertura
(desc) y nombre (asc); despues no_verificables y excluidos, por nombre.
Ordenar por el minimo es conservador: premia lo demostrado, no lo
supuesto. Los pesos y subpuntuaciones son politica explicita de este
fichero (constantes abajo), no datos: cambiarlos cambia el orden de
forma reproducible y queda registrado en la salida ("politica").

Uso: priorizacion_cobro.py [entrada.json|-] [--salida salida.json]
Sin argumento o con "-" lee de stdin. Imprime JSON determinista.
Codigo de salida 2 si la entrada es invalida (valor fuera de catalogo,
tipo erroneo, nombre ausente o duplicado).
"""
import argparse
import json
import sys

DESCONOCIDO = "desconocido"

# Politica de puntuacion (pesos suman 100). Declarada, no un dato.
PESOS = {
    "historial_pago": 35,
    "tabla_real": 20,
    "tiempo_respuesta_dias": 20,
    "metodo_pago": 15,
    "kyc": 5,
    "coste_envio": 5,
}
FACTORES = tuple(PESOS)

SUBPUNTUACIONES = {
    "historial_pago": {
        "pagado_verificado": 1.0,
        "pagado_reportado": 0.7,
        "sin_pagos_conocidos": 0.3,
        "impago_reportado": 0.0,
    },
    "tabla_real": {
        "publicada_verificable": 1.0,
        "publicada_sin_verificar": 0.5,
        "sin_tabla": 0.0,
    },
    "kyc": {
        "sin_kyc": 1.0,
        "email_solo": 0.7,
        # documento / documento_selfie: filtro duro, no puntuan.
    },
}
METODOS_ACEPTADOS = ("cripto", "tarjeta_regalo")
KYC_EXCLUYENTE = ("documento", "documento_selfie")
KYC_CONOCIDOS = tuple(SUBPUNTUACIONES["kyc"]) + KYC_EXCLUYENTE
# Tramos de tiempo de respuesta: (dias maximos inclusive, subpuntuacion).
TRAMOS_TIEMPO = ((2, 1.0), (7, 0.8), (14, 0.6), (30, 0.4), (60, 0.2))


class EntradaInvalida(ValueError):
    """La entrada no cumple el formato o trae valores fuera de catalogo."""


def _es_numero(valor):
    return isinstance(valor, (int, float)) and not isinstance(valor, bool)


def _extraer_factor(programa, factor, nombre):
    """Devuelve (valor|None, procedencia|None, motivo_desconocido|None).

    valor None significa desconocido declarado, con su motivo.
    """
    bruto = programa.get(factor)
    if bruto is None or bruto == DESCONOCIDO:
        return None, None, "no declarado en la entrada"
    if not isinstance(bruto, dict) or "valor" not in bruto:
        return None, None, "sin procedencia: se exige {valor, procedencia}"
    valor = bruto["valor"]
    if valor is None or valor == DESCONOCIDO:
        return None, None, "declarado desconocido en la entrada"
    procedencia = bruto.get("procedencia")
    if not isinstance(procedencia, str) or not procedencia.strip():
        return None, None, "valor sin procedencia: no se puntua sin fuente"
    _validar_valor(factor, valor, nombre)
    return valor, procedencia.strip(), None


def _validar_valor(factor, valor, nombre):
    def invalido(detalle):
        raise EntradaInvalida(f"{nombre}: {factor} {detalle}: {valor!r}")

    if factor in ("historial_pago", "tabla_real"):
        if valor not in SUBPUNTUACIONES[factor]:
            invalido("fuera de catalogo " + str(sorted(SUBPUNTUACIONES[factor])))
    elif factor == "kyc":
        if valor not in KYC_CONOCIDOS:
            invalido("fuera de catalogo " + str(sorted(KYC_CONOCIDOS)))
    elif factor == "metodo_pago":
        if (not isinstance(valor, list) or not valor
                or not all(isinstance(m, str) and m.strip() for m in valor)):
            invalido("debe ser lista no vacia de metodos (texto)")
    elif factor in ("tiempo_respuesta_dias", "coste_envio"):
        if not _es_numero(valor) or valor < 0:
            invalido("debe ser un numero >= 0")


def _subpuntuacion(factor, valor):
    """Subpuntuacion 0..1 de un valor conocido, o None si el filtro
    duro lo excluye (ese factor no puntua: el programa sale)."""
    if factor in SUBPUNTUACIONES:
        return SUBPUNTUACIONES[factor].get(valor)
    if factor == "metodo_pago":
        return 1.0 if any(m in METODOS_ACEPTADOS for m in valor) else None
    if factor == "coste_envio":
        return 1.0 if valor == 0 else None
    if factor == "tiempo_respuesta_dias":
        for dias, sub in TRAMOS_TIEMPO:
            if valor <= dias:
                return sub
        return 0.0
    raise AssertionError(factor)  # FACTORES y esta funcion van a la par


def _filtros_duros(valores):
    """(motivos_exclusion, factores_no_verificables) con datos conocidos."""
    exclusion, no_verificable = [], []
    metodo = valores["metodo_pago"]
    if metodo is None:
        no_verificable.append("metodo_pago")
    elif not any(m in METODOS_ACEPTADOS for m in metodo):
        exclusion.append(
            "metodo_pago sin cripto ni tarjeta_regalo: " + ", ".join(metodo))
    kyc = valores["kyc"]
    if kyc is None:
        no_verificable.append("kyc")
    elif kyc in KYC_EXCLUYENTE:
        exclusion.append(f"kyc excluyente: {kyc}")
    coste = valores["coste_envio"]
    if coste is None:
        no_verificable.append("coste_envio")
    elif coste > 0:
        exclusion.append(f"pagar por enviar: coste_envio={coste}")
    return exclusion, no_verificable


def puntuar_programa(programa):
    if not isinstance(programa, dict):
        raise EntradaInvalida(f"programa no es un objeto: {programa!r}")
    nombre = programa.get("nombre")
    if not isinstance(nombre, str) or not nombre.strip():
        raise EntradaInvalida(f"programa sin nombre: {programa!r}")
    nombre = nombre.strip()
    sobran = sorted(set(programa) - {"nombre"} - set(FACTORES))
    if sobran:
        raise EntradaInvalida(f"{nombre}: campos no reconocidos {sobran}")

    valores, factores = {}, {}
    minimo = maximo = cobertura = 0.0
    for factor in FACTORES:
        valor, procedencia, motivo = _extraer_factor(programa, factor, nombre)
        valores[factor] = valor
        peso = PESOS[factor]
        if valor is None:
            factores[factor] = {
                "estado": DESCONOCIDO, "valor": None, "procedencia": None,
                "motivo": motivo, "peso": peso,
                "subpuntuacion": DESCONOCIDO,
                "aportacion_minima": 0.0, "aportacion_maxima": float(peso),
            }
            maximo += peso
        else:
            sub = _subpuntuacion(factor, valor)
            # sub None = filtro duro violado: no aporta ni cuenta cobertura.
            aportacion = round(peso * sub, 4) if sub is not None else 0.0
            factores[factor] = {
                "estado": "conocido", "valor": valor,
                "procedencia": procedencia, "motivo": None, "peso": peso,
                "subpuntuacion": sub,
                "aportacion_minima": aportacion,
                "aportacion_maxima": aportacion,
            }
            minimo += aportacion
            maximo += aportacion
            cobertura += peso

    exclusion, no_verificable = _filtros_duros(valores)
    if exclusion:
        estado, puntuacion, intervalo = "excluido", None, None
    elif no_verificable:
        estado, puntuacion = "no_verificable", DESCONOCIDO
        intervalo = [round(minimo, 4), round(maximo, 4)]
    else:
        estado = "elegible"
        intervalo = [round(minimo, 4), round(maximo, 4)]
        puntuacion = round(minimo, 4) if cobertura == 100 else DESCONOCIDO
    return {
        "nombre": nombre,
        "estado": estado,
        "puntuacion": puntuacion,
        "intervalo": intervalo,
        "cobertura_pct": cobertura,
        "motivos_exclusion": exclusion,
        "no_verificable_por": no_verificable,
        "factores": factores,
    }


def priorizar(entrada):
    if not isinstance(entrada, dict) or not isinstance(
            entrada.get("programas"), list):
        raise EntradaInvalida('se exige {"programas": [...]}')
    resultados = [puntuar_programa(p) for p in entrada["programas"]]
    nombres = [r["nombre"] for r in resultados]
    if len(set(nombres)) != len(nombres):
        raise EntradaInvalida(f"nombres duplicados: {sorted(nombres)}")

    def clave(r):
        grupo = {"elegible": 0, "no_verificable": 1, "excluido": 2}[r["estado"]]
        minimo = r["intervalo"][0] if r["intervalo"] else 0.0
        return (grupo, -minimo, -r["cobertura_pct"], r["nombre"])

    resultados.sort(key=clave)
    for posicion, resultado in enumerate(resultados, 1):
        resultado["posicion"] = posicion
    return {
        "politica": {
            "pesos": PESOS,
            "subpuntuaciones": SUBPUNTUACIONES,
            "tramos_tiempo_respuesta_dias": [list(t) for t in TRAMOS_TIEMPO],
            "filtros_duros": {
                "metodo_pago_aceptado": list(METODOS_ACEPTADOS),
                "kyc_excluyente": list(KYC_EXCLUYENTE),
                "coste_envio_maximo": 0,
            },
            "desconocido": "puntuacion desconocida declarada; intervalo "
                           "[minimo, maximo] sin rellenar valores",
            "orden": "elegibles por minimo desc, cobertura desc, nombre; "
                     "despues no_verificables y excluidos por nombre",
        },
        "programas": resultados,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Prioriza programas por probabilidad de cobro "
                    "con datos explicitos y procedencia.")
    parser.add_argument("entrada", nargs="?", default="-",
                        help="fichero JSON de entrada ('-' = stdin)")
    parser.add_argument("--salida", help="escribir el JSON aqui en vez de stdout")
    args = parser.parse_args(argv)
    try:
        if args.entrada == "-":
            texto = sys.stdin.read()
        else:
            with open(args.entrada, encoding="utf-8") as fh:
                texto = fh.read()
        salida = priorizar(json.loads(texto))
    except (OSError, json.JSONDecodeError, EntradaInvalida) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    texto_salida = json.dumps(salida, ensure_ascii=False, indent=2,
                              sort_keys=True) + "\n"
    if args.salida:
        with open(args.salida, "w", encoding="utf-8") as fh:
            fh.write(texto_salida)
    else:
        sys.stdout.write(texto_salida)
    return 0


if __name__ == "__main__":
    sys.exit(main())

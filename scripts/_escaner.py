#!/usr/bin/env python3
"""Escaner de secretos/PII: FUENTE UNICA (fix3-e01, seq 507/447).

Antes este bloque vivia duplicado byte a byte en dos scripts
(4.028 lineas x2) para que cada script viajara suelto. Ese diseno
se retira: la copia suelta de un script sin su hermano
_escaner.py deja de ser un modo soportado; la carpeta scripts/
viaja junta (ya viajaba: board.py, repo_map.py) y pr_review,
board (publish) y kit_ciego importan de aqui (g10: el worker
externo que tambien lo usaba se retiro; el escaner se queda,
fuente unica, y sigue detectando claves de cualquier proveedor,
incluidas las de Google/Gemini como secreto). Editar el escaner
es editar ESTE archivo; el corpus de
tests/test_escaner_bloque_comun.py prueba esta fuente y que
pr_review reexporta las mismas funciones (identidad).

scan_secrets(text) -> [{'tipo','linea'}] sin valores.
redact_secrets(text) -> (texto redactado, hallazgos).
"""
import functools
import re

_SECRET_PATTERNS = [
    ("token-github", re.compile(
        r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"
        r"|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("token-gitlab", re.compile(r"\bglpat-[A-Za-z0-9_-]{15,}\b")),
    # Stripe (sk_live_/rk_live_/whsec_) y claves sk- de OpenAI/
    # Anthropic, SendGrid, npm, PyPI, Docker Hub.
    ("clave-stripe", re.compile(
        r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"
        r"|\bwhsec_[A-Za-z0-9]{16,}\b")),
    ("clave-api", re.compile(
        # sk-ssh-.../sk-ecdsa-... es tipo de clave SSH publica
        # (con -cert-v01@openssh.com llega a 20+), no clave API.
        r"\bsk-(?!(?:ssh|ecdsa)-)(?:proj-|ant-|live-)?"
        r"[A-Za-z0-9_-]{20,}\b"
        r"|\bgsk_[A-Za-z0-9]{20,}\b|\bxai-[A-Za-z0-9]{20,}\b")),
    ("clave-sendgrid", re.compile(
        r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b")),
    ("token-npm", re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b")),
    ("token-pypi", re.compile(r"\bpypi-[A-Za-z0-9_-]{20,}\b")),
    ("token-docker", re.compile(r"\bdckr_pat_[A-Za-z0-9_-]{16,}\b")),
    ("clave-api-google", re.compile(r"\bAIza[0-9A-Za-z_-]{35,}\b")),
    ("clave-aws", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("token-slack", re.compile(
        r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"
        r"|\bxapp-[A-Za-z0-9-]{10,}\b")),
    # Telegram bot: <id numerico>:<35 caracteres>.
    ("token-telegram", re.compile(
        r"(?:(?<![\w:])|(?<=\bbot))\d{8,10}:[A-Za-z0-9_-]{30,}"
        r"(?![\w-])")),
    ("token-huggingface", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    # Supabase: sbp_ (personal access token) y sb_secret_.
    ("token-supabase", re.compile(
        r"\b(?:sbp|sb_secret)_[A-Za-z0-9]{20,}\b")),
    ("token-digitalocean", re.compile(r"\bdop_v1_[a-f0-9]{32,}\b")),
    ("token-shopify", re.compile(
        r"\b(?:shpat|shpss|shppa|shpca)_[a-fA-F0-9]{20,}\b")),
    ("token-linear", re.compile(r"\blin_api_[A-Za-z0-9]{20,}\b")),
    ("clave-age", re.compile(r"\bAGE-SECRET-KEY-1[0-9A-Z]{20,}\b")),
    # Twilio API key (SK+32hex; el SID AC+32hex es identificador),
    # Mailgun (key-+32hex; pubkey- es publica y no casa) y bot de
    # Discord (id.timestamp.hmac; tambien mfa.).
    ("token-twilio", re.compile(r"\bSK[0-9a-f]{32}\b")),
    ("clave-mailgun", re.compile(
        r"\bkey-[0-9a-f]{32}(?:-[0-9a-f]{8}-[0-9a-f]{8})?\b")),
    ("token-discord", re.compile(
        r"\b(?=[A-Za-z0-9_-]{0,64}?\d)[A-Za-z0-9_-]{24,64}\."
        r"[A-Za-z0-9_-]{6}\.(?=[A-Za-z0-9_-]{0,64}?\d)"
        r"[A-Za-z0-9_-]{27,64}\b|\bmfa\.[A-Za-z0-9_-]{60,200}\b")),
    # Telefono en enlace de WhatsApp: wa.me/<numero> es PII sola.
    # wa.me/(53)51234567: parentesis alrededor del prefijo; el
    # total sigue siendo 8-15 digitos (1-3 entre parentesis y
    # 7-12 despues). wa.me/message/<id> no casa.
    ("telefono-sensible", re.compile(
        r"(?i)\bwa\.me/(\(\+?\d{1,3}\)(?:[ .-]?\d){7,12})"
        r"(?![ .-]?\d)"
        # Punto como separador (wa.me/53.5123.4567) y plus
        # codificado (wa.me/%2B5351234567): mismo total 8-15.
        r"|\bwa\.me/((?:\+|%2b)?\d(?:[ .-]?\d){7,14})"
        r"(?![ .-]?\d)"
        r"|whatsapp\.com/send\?phone="
        r"((?:\+|%2b)?\d(?:[ .-]?\d){7,14})(?![ .-]?\d)")),
    ("webhook", re.compile(
        r"(?i)https?://hooks\.slack\.com/services/"
        r"([A-Za-z0-9/._~-]{10,})"
        r"|https?://(?:discord(?:app)?\.com)/api/webhooks/"
        r"(\d+/[A-Za-z0-9._~-]{10,})")),
    # Webhook generico: /webhook/, /webhooks/, /hook/ y /hooks/; se
    # redacta TODA la cola tras el segmento (token puede ir primero
    # y seguir ruta). Cola token-like: con digito y >=8, o mixta
    # mayus/minus y >=20; una ruta de docs (setup-guide) no casa.
    ("webhook", re.compile(
        r"(?i)\bhttps?://[^\s\"\'<>]{0,500}?/(?:webhooks?|hooks?)/"
        r"((?=[A-Za-z0-9._~%+/=-]*\d)[A-Za-z0-9._~%+/=-]{8,}"
        r"|(?=[A-Za-z0-9._~%+/=-]*[a-z])"
        r"(?=[A-Za-z0-9._~%+/=-]*[A-Z])"
        r"[A-Za-z0-9._~%+/=-]{20,})")),
    ("token-url", re.compile(
        r"(?i)[?&#](?:[a-z0-9]+[-_])*?"
        r"(?:access_token|refresh_token|api[_-]?key|apikey|"
        r"api[_-]?token|auth[_-]?token|session[_-]?id|"
        r"access[_-]?key|private[_-]?key|security[_-]?token|"
        r"client_secret|credentials?|secret|token|password|"
        # camelCase (accessToken/refreshToken/clientSecret/
        # sessionId/apiToken/privateKey) y nombres cortos de
        # credencial en query: session/cookie/jwt/otp/pwd/pass.
        r"accesstoken|refreshtoken|clientsecret|sessionid|"
        r"apitoken|privatekey|session|cookie|jwt|otp|pwd|pass|"
        r"passwd|auth|key|"
        r"signature|sig)"
        r"=([^&\s\"'<>#]{4,})")),
    # OAuth ?code=/?state= solo con valor token-like largo:
    # code=200 y state=CA son metadatos legitimos.
    ("token-url", re.compile(
        r"(?i)[?&#](?:code|state)="
        r"((?=[A-Za-z0-9._~%+/=-]*\d)[A-Za-z0-9._~%+/=-]{8,}"
        r"|(?=[A-Za-z0-9._~%+/=-]*[a-z])"
        r"(?=[A-Za-z0-9._~%+/=-]*[A-Z])"
        r"[A-Za-z0-9._~%+/=-]{20,})")),
    ("cookie", re.compile(
        r"(?i)\b(?:set-)?cookie\s*:\s*[^\n;]{0,200}?=\s*"
        r"([A-Za-z0-9._~+/=-]{12,})")),
    ("jwt", re.compile(
        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\."
        r"[A-Za-z0-9_-]{5,}\b"
        # alg=none: firma vacia o casi, pero cabecera y payload
        # son JSON base64 (eyJ...); el punto final es del token.
        r"|\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\."
        r"(?:[A-Za-z0-9_-]{2,})?(?![A-Za-z0-9_-])")),
    # Cabecera de autorizacion: el esquema tambien puede ser
    # ApiKey/API-Key (Authorization: ApiKey <valor>); X-Api-Key:
    # <valor> y ApiKey: <valor> caen por asignacion sensible.
    ("bearer", re.compile(
        r"(?i)\bBearer\s+([A-Za-z0-9._~+/=!\-]{8,})")),
    ("autorizacion", re.compile(
        r"(?i)\bauthorization\s*:\s*"
        r"(?:bearer|token|basic|bot|api[-_]?key)\s+"
        r"([A-Za-z0-9._~+/=!\-]{8,})")),
    ("autorizacion", re.compile(
        r"(?i)\bauthorization\s*:\s*signature\b[^\n]{0,300}?"
        r"\bsignature\s*=\s*\"?([A-Za-z0-9._~+/=!\-]{8,})")),
    # Digest: el secreto es response=/cnonce=, no username=.
    ("autorizacion-digest", re.compile(
        r"(?i)\bauthorization\s*:\s*digest\b[^\n]{0,500}?"
        r"\b(?:response|cnonce)\s*=\s*\"?"
        r"([A-Za-z0-9._~+/=-]{8,})")),
    # Token en el PATH: /session/<valor>, /token/<valor>,
    # /reset/<valor> y demas segmentos de credencial. El valor
    # debe parecer secreto (digito y 8+, o mixto largo), igual
    # que en webhook: /session/login y /reset/confirm pasan.
    ("token-url", re.compile(
        r"(?i)\bhttps?://[^\s\"'<>]{0,500}?/(?:session[-_]?id|"
        r"login[-_]?token|confirm[-_]email|verify[-_]email|"
        r"one[-_]time|session|token|reset|activation|confirm|"
        r"password[-_]?reset|reset[-_]?password|access[-_]?token|"
        r"refresh[-_]?token|api[-_]?token|auth|secret|credential|"
        r"invite|magic[-_]?link|verify|otp|recovery|unlock|login)/"
        r"((?=[A-Za-z0-9._~%+/=-]*\d)[A-Za-z0-9._~%+/=-]{8,}"
        r"|(?=[A-Za-z0-9._~%+/=-]*[a-z])"
        r"(?=[A-Za-z0-9._~%+/=-]*[A-Z])"
        r"[A-Za-z0-9._~%+/=-]{20,})")),
    # Credencial en URL, tambien con usuario vacio: la forma
    # canonica de Redis es redis://:<password>@host.
    ("credencial-url", re.compile(
        r"\b[a-z][a-z0-9+.-]{0,30}://[^\s/:@]{0,64}:([^\s/@]{3,2000})@"
        # Protocol-relative: //admin:<valor>@host tambien lleva
        # la credencial en claro aunque falte el esquema.
        r"|(?<![\w/:])//[^\s/:@]{0,64}:([^\s/@]{3,2000})@"
        r"|\b[^\s/:@]{1,64}:([^\s/@]{3,2000})@(?:tcp|unix)\("
        # Token como usuario sin contrasena (git https):
        # compacto mixto con digito de 12+, no un usuario.
        r"|\b[a-z][a-z0-9+.-]{0,30}://"
        r"((?=[A-Za-z0-9._~%+/=-]{0,1000}?\d)"
        r"(?=[A-Za-z0-9._~%+/=-]{0,1000}?[a-z])"
        r"(?=[A-Za-z0-9._~%+/=-]{0,1000}?[A-Z])"
        r"[A-Za-z0-9._~+/=-]{12,})@")),
    # Fecha de nacimiento etiquetada o en prosa (numerica o con el
    # mes en palabra: "nacio el 12 de marzo de 1990").
    # Mes abreviado EN/ES (12 Mar 1990, Mar 12, 1990, 12 mar
    # 1990, 12-mar-90) y etiqueta fecha_nac con ano de 2
    # digitos (12.03.90); sin etiqueta de nacimiento no casa.
    ("fecha-nacimiento", re.compile(
        r"(?i)\b(?:nacido|nacida|fecha[_ -]de[_ -]nacimiento|"
        r"fecha[_ -]nacimiento|fecha[_ -]?nac(?:imiento)?|"
        r"f[_ -]?nac|nacimiento|cumpleanos|cumpleaños|"
        r"naci[oó]|date[_ -]of[_ -]birth|birth[_ -]?date|"
        r"birthday|born|dob)\b[^\n]{0,24}?"
        r"(\d{4}[-.]\d{1,2}[-.]\d{1,2}|\d{1,2}/"
        r"\d{1,2}/\d{2,4}|\d{1,2}[-.]\d{1,2}[-.]\d{2,4}"
        r"|(?<!\d)\d{8}(?!\d)"
        r"|\d{1,2}[\s-]+(?:de\s+)?(?:enero|febrero|marzo|abril|"
        r"mayo|junio|julio|agosto|septiembre|setiembre|octubre|"
        r"noviembre|diciembre|ene|feb|mar|abr|may|jun|jul|ago|"
        r"sep|sept|oct|nov|dic)\.?[\s-]+(?:de\s+)?\d{2,4}"
        r"|(?:january|february|march|april|may|june|july|august|"
        r"september|october|november|december|jan|feb|mar|apr|"
        r"jun|jul|aug|sep|sept|oct|nov|dec)\.?"
        # Ordinal ingles: March 12th, 1990 / 12th March 1990.
        r"[\s-]+\d{1,2}(?:st|nd|rd|th)?,?[\s-]+\d{2,4}"
        r"|\d{1,2}(?:st|nd|rd|th)?[\s-]+"
        r"(?:january|february|march|april|may|june|"
        r"july|august|september|october|november|december|jan|"
        r"feb|mar|apr|jun|jul|aug|sep|sept|oct|nov|dec)\.?"
        r"[\s-]+\d{2,4})")),
    # Direccion postal etiquetada con calle/numero.
    ("direccion-sensible", re.compile(
        r"(?i)\b(?:direccion|dirección|domicilio|address)\b\s*[:=]?\s+"
        r"([^\n]{0,80}?(?:\bcalle\b|\bavenida\b|\bave\.?\b|"
        r"\bstreet\b|\bst\.|\broad\b|\brd\.|#\s*\d|\d+\s+[A-Za-zÁÉÍÓÚÑáéíóúñ]+)"
        r"[^\n]{0,60})")),
    # Nombre completo etiquetado como dato de persona.
    ("nombre-sensible", re.compile(
        r"(?i)\b(?:paciente|cliente|alumno|usuario|nombre completo|"
        r"full name)\s*[:=]\s*"
        r"([A-ZÁÉÍÓÚÑ][a-záéíóúñ]+(?:\s+[A-ZÁÉÍÓÚÑ][a-záéíóúñ]+)+)")),
    # Pasaporte etiquetado (valor con digito: "passport is
    # required" no casa) y SSN etiquetado.
    ("pasaporte", re.compile(
        r"(?i)\b(?:pasaporte|passport)\b\s*"
        r"(?:n[ºo.]?|number|num\.?)?\s*[:=#]?\s*"
        r"((?=[A-Za-z0-9]*\d)[A-Za-z0-9]{6,12})\b")),
    ("ssn", re.compile(
        r"(?i)\b(?:ssn|social security(?: number)?|seguro social)\b"
        r"[^\n\d]{0,20}?(\d{3}-\d{2}-\d{4}|\d{9})\b")),
    # Vault, clave ETH (0x+64hex; la direccion 0x+40 es publica),
    # WIF/xprv de wallet y hashes de contrasena en reposo
    # (bcrypt/argon2/crypt/apr1: material crackeable offline).
    ("token-vault", re.compile(r"\bhv[sb]\.[A-Za-z0-9_-]{20,}\b")),
    ("clave-eth", re.compile(r"\b0x[0-9a-fA-F]{64}\b")),
    ("clave-wallet", re.compile(
        r"\b[5KL][1-9A-HJ-NP-Za-km-z]{50,51}\b"
        r"|\b(?:xprv|yprv|zprv)[1-9A-HJ-NP-Za-km-z]{50,}\b")),
    ("hash-contrasena", re.compile(
        r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{50,60}"
        r"|\$argon2(?:id|i|d)\$[^\s\"']{10,}"
        r"|\$(?:1|5|6|7|y|apr1)\$[^\s:$\"']{1,64}\$[./A-Za-z0-9]{10,}")),
    # .pgpass (host:puerto:db:usuario:valor) y htpasswd pelado
    # usuario:valor-token en linea propia.
    ("credencial-archivo", re.compile(
        r"^[^:\s#]{1,128}:\d{2,5}:[^:\s]{1,64}:[^:\s]{1,64}:"
        r"([^\s:]{4,})$"
        # SHA256:<huella> es una huella publica, no un htpasswd.
        r"|^(?!(?i:sha-?\d+|md5|fingerprint|huella):)"
        r"[A-Za-z0-9._-]{2,32}:"
        r"((?=[A-Za-z0-9._~+=-]{0,200}?\d)"
        r"(?=[A-Za-z0-9._~+=-]{0,200}?[a-z])"
        r"(?=[A-Za-z0-9._~+=-]{0,200}?[A-Z])"
        r"[A-Za-z0-9._~+=-]{8,})$"
        # htdigest pelado usuario:realm:hash (md5 hex o token).
        r"|^[A-Za-z0-9._-]{1,64}:[^:\s]{1,64}:"
        r"([0-9a-fA-F]{32}"
        r"|(?=[A-Za-z0-9._~+=-]{0,200}?\d)"
        r"(?=[A-Za-z0-9._~+=-]{0,200}?[a-z])"
        r"(?=[A-Za-z0-9._~+=-]{0,200}?[A-Z])"
        r"[A-Za-z0-9._~+=-]{16,})$", re.M)),
    # DER base64 de clave privada sin cabecera PEM (prefijos
    # PKCS8/RSA/EC/OpenSSH conocidos; un certificado MII...
    # generico no casa).
    ("clave-privada-der", re.compile(
        r"\b(?:MIIEvQIBADAN|MIIEvgIBADAN|MIIEpAIBAAKC"
        r"|MIIBOgIBAAJ|MIIBVAIBADAN|MHQCAQEEI"
        r"|MIGHAgEAMBMGByqGSM49|b3BlbnNzaC1rZXktdjE)"
        r"[A-Za-z0-9+/=_-]{20,}")),
]
_PRIVATE_BEGIN_RE = re.compile(
    r"(?:-----)?BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY"
    r"(?: BLOCK)?(?:-----)?")
_PRIVATE_END_RE = re.compile(
    r"(?:-----)?END (?:[A-Z0-9 ]+ )?PRIVATE KEY"
    r"(?: BLOCK)?(?:-----)?")
# Comentario acotado entre nombre/separador/valor:
# password /* prod */ = "v", password = # prod\n"v".
_COMMENT_CORTO_RE = (r"(?:(?s:/\*.{0,200}?\*/)|//[^\n]{0,200}"
                     r"(?:\n|$)|#[^\n]{0,200}(?:\n|$))")
# Asignacion nombre[:=]valor. El nombre se captura ENTERO (con
# prefijos/sufijos: AWS_SECRET_ACCESS_KEY, MY_SECRET_VALUE) y la
# sensibilidad se decide por segmentos, no por \b tras la palabra.
# Parentesis de apertura opcional: password = ('sec' + 'ret').
_ASSIGN_RE = re.compile(
    r"(?<![\w.-])(?P<q>[\"'`]?)(?P<name>\.?[\wⓐ-ⓩⒶ-Ⓩᴀ-ᴢꜰꜱ]"
    r"[\w.\\@$\-\u00ad\u0300-\u036f\u0530-\u058f\u0590-\u05ff"
    r"\u0600-\u06ff\u0900-\u0dff\u0e00-\u0e7f\u1000-\u109f"
    r"\u10a0-\u10ff\u1780-\u17ff\u1800-\u18af\u3040-\u30ff"
    r"\u200b-\u200d\u202a-\u202e\u2060-\u2069"
    r"\ufeffⓐ-ⓩⒶ-Ⓩᴀ-ᴢꜰꜱ]{0,199}?)"
    r"(?P=q)(?P<paren>[ \t]*\([^()\n]{1,40}\))?"
    r"(?:[ \t]*" + _COMMENT_CORTO_RE + r")*"
    r"(?:[ \t]*\r?\n)?[ \t]*"
    r"(?P<sep>(?:<<-|<-|!==|!=|===|==|&&=|\|\|=|\?\?=|\?:=|\.=|&=|\|=|\^=|<<=|>>=|\+=|-=|\*=|\?=|::=|=:|:=|=>|->|⟹|⇒|↦|≔|⩴|~=|<=>|＝|：|⁚|⦂|ː|꞉|։|<<|>>|<=|>=|≫|↠|⇢|⟶|→|≈|≡|≃|≅|≜|···|…|‥|⁂|※|§|¶|\.\.\.?|[:=|/~@#;,\\]|--(?=[ \t])|(?:becomes|set[ \t]+to|vale|son|es|is|equals)(?=[ \t])))"
    r"(?:\s*" + _COMMENT_CORTO_RE + r")*\s*\(?\s*"
    r"(?:&[\w-]+\s+|!!?[\w-]+\s+)?"
    r"(?:\"(?P<dq>[^\"\n]{0,500})\""
    r"|'(?P<sq>[^'\n]{0,500})'"
    r"|`(?P<bq>[^`\n]{0,500})`"
    r"|(?P<uq>\{[^\s\"'{}]{1,500}\}"
    r"|(?![{\[])(?![^\W\d][\w.-]*:(?:\s|$))"
    r"(?!-(?:\s|$))(?![&*][\w-]+(?:\s|$))"
    r"[^\s,;)}\]}<>]{1,500}))")
# Nombre con espacios solo como frase sensible conocida o
# palabra sensible + hasta 2 palabras: un nombre generico con
# espacios y expansion perezosa era cuadratico en texto de
# palabras sueltas (cada palabra reintentaba 200 longitudes).
_PHRASE_ASSIGN_RE = re.compile(
    r"(?i)(?<![\w.-])(?P<q>[\"'`]?)"
    r"(?P<name>verification[ \t]+code"
    r"|codigo[ \t]+de[ \t]+acceso"
    r"|codigo[ \t]+de[ \t]+verificacion"
    r"|api[ \t]+key|access[ \t]+token|private[ \t]+key"
    r"|secret[ \t]+key|session[ \t]+id|auth[ \t]+token"
    r"|client[ \t]+secret|access[ \t]+code"
    r"|clave[ \t]+de[ \t]+acceso|clave[ \t]+secreta"
    r"|pass[ \t]+phrase|security[ \t]+code"
    r"|recovery[ \t]+code|one[ \t-]*time[ \t]+code"
    r"|magic[ \t]+link|seed[ \t]+phrase"
    r"|recovery[ \t]+phrase"
    r"|mot[ \t]+de[ \t]+passe|kata[ \t]+sandi"
    r"|kata[ \t]+laluan|cle[ \t]+secrete"
    r"|wachtwoord|haslo|heslo|jelszo|lozinka|parola"
    r"|adgangskode|salasana|losenord|sifre|geslo"
    r"|(?:password|passwd|passcode|secret|secreto|token|"
    r"clave|credential|credentials|auth|session|cookie|"
    r"private|mnemonic|csrf)"
    r"(?:[ \t]+[\w.-]{1,30}){1,2})"
    r"(?P=q)(?:[ \t]*" + _COMMENT_CORTO_RE + r")*"
    r"(?:[ \t]*\r?\n)?[ \t]*"
    r"(?P<sep>(?:<<-|<-|!==|!=|===|==|&&=|\|\|=|\?\?=|\?:=|\.=|&=|\|=|\^=|<<=|>>=|\+=|-=|\*=|\?=|::=|=:|:=|=>|->|⟹|⇒|↦|≔|⩴|~=|<=>|＝|：|⁚|⦂|ː|꞉|։|<<|>>|<=|>=|≫|↠|⇢|⟶|→|≈|≡|≃|≅|≜|···|…|‥|⁂|※|§|¶|\.\.\.?|[:=|/~@#;,\\]|--(?=[ \t])|(?:becomes|set[ \t]+to|vale|son|es|is|equals)(?=[ \t])))"
    r"(?:\s*" + _COMMENT_CORTO_RE + r")*\s*\(?\s*"
    r"(?:\"(?P<dq>[^\"\n]{0,500})\""
    r"|'(?P<sq>[^'\n]{0,500})'"
    r"|`(?P<bq>[^`\n]{0,500})`"
    r"|(?P<uq>[^\s,;)}\]}<>]{1,500}))")
# Nombre citado CON espacio (791): JSON pegado en detail con
# "master password" o la frase nativa (arabe/urdu/mongol/hindi)
# no casaba ninguna asignacion: el nombre de _ASSIGN_RE no admite
# espacio y _PHRASE_ASSIGN_RE solo lista frases conocidas. La
# puerta del bucle exige _sensitive_name: una clave citada con
# espacio sin sensibilidad ("build status") no bloquea.
_NOMBRE_MARCAS = (r"\w.\-\u0300-\u036f\u0530-\u058f\u0590-\u05ff"
                  r"\u0600-\u06ff\u0900-\u0dff\u0e00-\u0e7f"
                  r"\u1000-\u109f\u10a0-\u10ff\u1780-\u17ff"
                  r"\u1800-\u18af\u3040-\u30ff\u200b-\u200d\ufeff")
_QUOTED_PHRASE_ASSIGN_RE = re.compile(
    r"(?P<q>[\"'`])(?P<name>[^\W\d][" + _NOMBRE_MARCAS
    + r"]{0,60}?[ \t][" + _NOMBRE_MARCAS + r"]{0,60}?)"
    r"(?P=q)[ \t]*(?P<sep>[:=])[ \t]*"
    r"(?:\"(?P<dq>[^\"\n]{0,500})\""
    r"|'(?P<sq>[^'\n]{0,500})'"
    r"|`(?P<bq>[^`\n]{0,500})`"
    r"|(?P<uq>[^\s,;)}\]}<>]{1,500}))")
# Declaracion con tipo: val password: String = "secreto" (el valor
# tras el tipo tambien es asignacion del nombre sensible).
_TYPED_ASSIGN_RE = re.compile(
    r"(?<![\w.-])(?P<name>[^\W\d][\w.-]{0,199})\s*:\s*"
    r"[^\W\d][\w<>\[\]?.,]{0,60}?\s*=\s*\(?\s*"
    r"(?:\"(?P<dq>[^\"\n]{0,500})\""
    r"|\'(?P<sq>[^\'\n]{0,500})\'"
    r"|(?P<uq>(?![{\[])[^\s,;)\]}<>]{1,500}))")
# XML: la etiqueta se captura entera (api-token, client-secret,
# secretKey, access-code) y la sensibilidad la decide
# _sensitive_name por segmentos, igual que en asignaciones.
_XML_SECRET_RE = re.compile(
    r"<(?:[A-Za-z][\w.-]*:)?([A-Za-z0-9][\w.-]*)"
    r"(?:\s[^>]{0,1000})?>\s*(?:<!\[CDATA\[\s*)?([^<]{3,}?)"
    r"(?:\s*\]\]>)?\s*</(?:[A-Za-z][\w.-]*:)?\1>", re.I)
# <password value="..."/>: el elemento de nombre sensible lleva
# el valor en el atributo value (con o sin comillas).
_XML_ATTR_VALUE_RE = re.compile(
    r"<(?:[A-Za-z][\w.-]*:)?(?P<name>[A-Za-z0-9][\w.-]*)"
    r"\b[^>]{0,1000}?\bvalue\s*=\s*"
    r"(?:\"(?P<dq>[^\"\n]{0,500})\"|'(?P<sq>[^'\n]{0,500})'"
    r"|(?P<uq>[^\s/>]{1,500}))", re.I)
# Asignacion por corchete: config["password"] = "...",
# os.environ['API_TOKEN'] = '...', headers["Authorization"] = ...
_BRACKET_ASSIGN_RE = re.compile(
    r"\[\s*(?:(?P<q>[\"'`])(?P<name>[^\W\d][\w .\\-\u200b-\u200d\ufeff]{0,199}?)"
    r"(?P=q)|:(?P<name2>[^\W\d][\w.-]{0,199})"
    r"|(?P<name3>[^\W\d][\w.-]{0,199}))\s*\]"
    r"(?:[ \t]*" + _COMMENT_CORTO_RE + r")*[ \t]*"
    r"(?P<sep>(?:<<-|<-|!==|!=|===|==|&&=|\|\|=|\?\?=|\?:=|\.=|&=|\|=|\^=|<<=|>>=|\+=|-=|\*=|\?=|:=|=>|＝|：|[:=]))\s*\(?\s*"
    r"(?:\"(?P<dq>[^\"\n]{0,500})\""
    r"|'(?P<sq>[^'\n]{0,500})'"
    r"|`(?P<bq>[^`\n]{0,500})`"
    r"|(?P<uq>(?![{\[])[^\s,;)}\]}<>\"'`(]{1,500}))")
# Llamada con nombre sensible literal y valor literal:
# config.setdefault("password", "..."), os.putenv("API_TOKEN",
# "...") y el default de getenv/environ.get/config.get, que es
# un secreto de reserva escrito en el codigo.
_CALL_ASSIGN_RE = re.compile(
    r"(?<![\w.])(?:[^\W\d][\w.]*\s*\.\s*)?"
    r"(?:setdefault|putenv|setenv|getenv|get_env|getOrElse|fetch|"
    r"setItem|setitem|set|put|add|insert|store|append|define|get|"
    r"register|save|write|create|update|upsert|persist|configure|"
    r"assign|bind|seed|provision|inject|setHeader|addHeader|"
    r"set_header|add_header|header)"
    r"\s*\(\s*"
    r"(?P<q>[\"'])(?P<name>[^\W\d][\w .\\-\u200b-\u200d\ufeff]{0,199}?)(?P=q)"
    r"\s*,\s*\(?\s*"
    r"(?:\"(?P<dq>[^\"\n]{0,500})\""
    r"|\'(?P<sq>[^\'\n]{0,500})\'"
    r"|`(?P<bq>[^`\n]{0,500})`"
    r"|(?P<uq>(?![{\[])[^\s,;)\]}<>\"'`(]{1,500}))")
# Atributo key/name + value (.NET appSettings, JSON name/value):
# <add key="password" value="..."/> en cualquier orden.
_ATTR_KEY_VALUE_RE = re.compile(
    r"\b[\"'`]?(?:key|name|id)[\"'`]?\s*[:=]\s*(?P<q>[\"'`])"
    r"(?P<name>[^\W\d][\w .\\-\u200b-\u200d\ufeff]{0,199}?)(?P=q)"
    r"[^>{}]{0,300}?\b[\"'`]?"
    r"(?:value|content|select|default|text)[\"'`]?\s*[:=]\s*"
    r"(?:\"(?P<dq>[^\"\n]{0,500})\""
    r"|'(?P<sq>[^'\n]{0,500})'"
    r"|`(?P<bq>[^`\n]{0,500})`"
    r"|(?P<uq>[^\s/>]{1,500}))", re.I)
_ATTR_VALUE_KEY_RE = re.compile(
    r"\b[\"'`]?(?:value|content|select|default|text)[\"'`]?"
    r"\s*[:=]\s*"
    r"(?:\"(?P<dq>[^\"\n]{0,500})\""
    r"|'(?P<sq>[^'\n]{0,500})'"
    r"|`(?P<bq>[^`\n]{0,500})`"
    r"|(?P<uq>[^\s/>]{1,500}))"
    r"[^>{}]{0,300}?\b[\"'`]?(?:key|name|id)[\"'`]?"
    r"\s*[:=]\s*(?P<q>[\"'`])"
    r"(?P<name>[^\W\d][\w .\\-\u200b-\u200d\ufeff]{0,199}?)(?P=q)", re.I)
# Prosa ES/EN: "mi contrasena es <valor>", "the password is
# <valor>". El valor se valida en _scan_spans (placeholder y
# adjetivos comunes no bloquean).
_PROSA_ETIQUETA = (
    r"(?:verification code|codigo de acceso|código de acceso|"
    r"codigo de verificacion|código de verificación|"
    r"pass phrase|clave secreta|security code|access code|"
    r"recovery code|one[- ]time code|seed phrase|"
    r"recovery phrase|frase semilla|mnemonic|"
    r"mot de passe|kata sandi|kata laluan|"
    r"contraseña|contrasena|passwort|wachtwoord|hasło|heslo|"
    r"jelszó|lozinka|parola|adgangskode|salasana|lösenord|"
    r"şifre|geslo|segredo|senha|"
    r"clave|secreto|password|passwd|passcode|pin|cvv|cvc|otp|"
    r"token)")
_PROSA_VERBO = r"(?:es|is|é|est|ist|è|és|eh)"
# Tambien sin separador ("clave <valor> para entrar",
# "password <valor> for login"): el bucle exige valor con
# digito/simbolo en ese caso, la prosa comun no bloquea.
_PROSA_SECRET_RE = re.compile(
    r"(?i)(?:\b(?:mi|la|el|su|tu|the|my|your|a|o|le|das|"
    r"der|die|het|de)\s+"
    r"(" + _PROSA_ETIQUETA + r")"
    r"(\s+" + _PROSA_VERBO + r"\s*[:=]?\s+"
    r"|\s+[-–—]\s+|\s+)"
    r"|\b(" + _PROSA_ETIQUETA + r")"
    r"(\s+" + _PROSA_VERBO + r"\s*[:=]?\s+"
    r"|\s+[-–—]\s+)"
    r"|\b(" + _PROSA_ETIQUETA + r")([ \t]+))"
    r"[\"'`]?([^\s\"',;]{3,})")
_PROSA_NO_VALOR = {
    "required", "empty", "invalid", "incorrect", "correct",
    "missing", "optional", "changed", "expired", "wrong", "valid",
    "weak", "strong", "short", "long", "hidden", "visible",
    "obligatoria", "obligatorio", "vacia", "vacía", "incorrecta",
    "correcta", "invalida", "inválida", "valida", "válida",
    "importante", "necesaria", "necesario", "secreta", "secreto",
    "personal", "privada", "privado", "unica", "única", "nueva",
    "nuevo", "antigua", "antiguo", "debil", "débil", "fuerte",
    "corta", "corto", "larga", "largo", "oculta", "oculto",
    "length", "policy", "field", "label", "reset", "change",
    "expiry", "visibility", "strength", "requirements",
    "requirement", "format", "error", "message", "help",
    "longitud", "politica", "política", "campo", "etiqueta",
    "formato", "ayuda", "requisitos", "actual", "nueva",
}
_SENSITIVE_SEGMENTS = {
    "password", "passwd", "pass", "passcode", "pwd", "passphrase",
    "contrasena", "contraseña", "secret", "secreto", "token",
    "apikey", "credential", "credentials", "credencial",
    "credenciales", "private", "privada", "privado", "auth",
    "authorization", "session", "cookie", "key", "clave", "llave",
    "pin", "cvv",
    "cvc", "otp", "pasaporte", "passport", "ssn", "dni", "nie",
    # .dockerconfigjson es el secreto canonico de
    # imagePullSecrets; tls.crt/ca.crt no son sensibles.
    "dockerconfigjson", "requirepass", "bearer", "jwt", "creds",
    "psw", "pw", "csrf", "xsrf", "mnemonic", "psk", "sshpass",
    "passwort", "senha", "secreta", "rootpw", "masterauth",
    "keytab", "ha1", "htpasswd",
    # v14 F1: contrasena en otros idiomas (tras plegar
    # diacriticos en _norm_name: haslo/jelszo/sifre/losenord).
    "wachtwoord", "haslo", "heslo", "jelszo", "lozinka",
    "parola", "parole", "adgangskode", "salasana", "losenord",
    "geslo", "geheimnis", "segredo", "sifre", "passord",
    "parool", "slaptazodis", "contrasenya", "pasahitza",
    "contrasinal", "kodikos", "parol", "papol", "papola", "passe",
    "geheim", "tajne", "hesla", "lozinke", "senhas",
    # 791/704: material criptografico pelado y contrasena en
    # mas idiomas (forma plegada). seed/salt/pepper/nonce/
    # entropy son debiles: manda el valor (ver _WEAK_SEGMENTS).
    "seed", "salt", "pepper", "nonce", "entropy", "kennwort",
    "zugangsdaten", "credenziali", "credenciais",
    "inloggegevens", "nenosiri", "lykilord", "pasfhocal",
    "cyfrinair", "fjalekalim", "pasvorto", "sifra", "gizli",
    "sleutel", "avain", "nyckel", "nokkel", "kunci", "rahasia",
    "rahsia", "titkos", "kulcs", "klucz", "tajny", "tajni",
    "klic", "kljuc", "chiave", "hemmelig", "salainen",
    "hemlig", "geheimer", "schlussel", "schluessel",
    "anahtar", "parola", "kodikos", "passkey",
}
# Nombre debil: solo bloquea con valor tipo material (token,
# hex largo o frase); seed=42 / entropy=3.5 / salt=abc pasan.
_WEAK_SEGMENTS = {"seed", "salt", "pepper", "nonce", "entropy"}
# Estado, no valor: "secret: rotated ayer", "otp: enabled para
# admin" (794). Solo exime con prosa detras o tras ':'; un
# password=rotated compacto sigue siendo la contrasena debil.
_STATUS_WORDS = {
    "required", "rotated", "revoked", "enabled", "disabled",
    "expired", "changed", "reset", "missing", "optional",
    "present", "absent", "configured", "active",
    "inactive", "locked", "unlocked", "empty", "set", "unset",
    "activado", "activada", "desactivado", "desactivada",
    "rotado", "rotada", "revocado", "revocada", "requerido",
    "requerida", "caducado", "caducada", "cambiado", "cambiada",
    "presente", "ausente", "configurado", "configurada",
    "obligatoria", "obligatorio", "necesaria", "necesario",
    "importante", "vacia", "vacio", "expirado", "expirada",
}
_SENSITIVE_COMPOUNDS = (
    "apikey", "secretkey", "accesskey", "accountkey", "authtoken",
    "privatekey", "clientsecret", "passphrase", "password",
    "passwd", "contrasena", "contraseña", "accesstoken",
    "refreshtoken", "sessionkey", "sessionid", "signingkey",
    "encryptionkey", "masterkey", "clavedeacceso", "claveacceso",
    "sshkey", "gpgkey", "pgpkey", "deploykey", "claveprivada",
    "llaveprivada", "accesscode", "verificationcode",
    "recoverycode", "securitycode", "authcode", "mfacode",
    "seedphrase", "recoveryphrase", "securityanswer",
    "clientassertion", "magiclink", "snmpcommunity",
    "clavesecreta", "codigodeacceso", "codigoverificacion",
    "codigodeverificacion",
    # v14 F1: frases pegadas/con separador de otros idiomas.
    "motdepasse", "katasandi", "katalaluan", "matkhau",
    "clesecrete", "motdepasse", "wachtwoord", "adgangskode",
)
# *_code solo con prefijo de credencial (access/mfa/security/
# recovery/verification/auth/...): status_code y country_code
# son metadatos. En espanol al reves: codigo_verificacion.
_CODE_PREFIXES = {
    "access", "mfa", "security", "recovery", "verification",
    "auth", "login", "confirmation", "reset", "backup", "otp",
    "pin", "totp", "factor", "secret", "private", "2fa", "sms",
    "email", "phone", "whatsapp", "telegram", "authenticator",
    # Canal o accion de verificacion: verify/unlock/signal/duo/
    # push/voice/call_code son el codigo, no un metadato como
    # country/zip/status/error/language/currency/promo_code.
    "verify", "unlock", "signal", "duo", "push", "voice", "call",
    "activation", "pairing", "device", "magic", "signin",
    "invite", "one",
}
_CODIGO_SUFFIXES = {
    "acceso", "verificacion", "verificación", "seguridad",
    "recuperacion", "recuperación", "autenticacion",
    "autenticación", "confirmacion", "confirmación",
}
# Clave SSH PUBLICA: public_key/ssh_public_key/clave_publica con
# formato ssh-... es material publico y pasa; la misma forma con
# nombre private/privada sigue bloqueando, y un public_key con
# un valor que no es clave SSH publica tambien.
_SSH_PUBLIC_RE = re.compile(
    r"^(?:(?:ssh-rsa|ssh-dss|ssh-ed25519|"
    r"ecdsa-sha2-nistp(?:256|384|521)|sk-[a-z0-9-]+)"
    r"(?:-cert-v01@openssh\.com)?|sk-[a-z0-9-]+@openssh\.com)"
    r"\s+[A-Za-z0-9+/=]{8,}(?:\s+\S.*)?$", re.S)
_SSH_TIPO_RE = re.compile(
    r"^(?:(?:ssh-rsa|ssh-dss|ssh-ed25519|"
    r"ecdsa-sha2-nistp(?:256|384|521)|sk-[a-z0-9-]+)"
    r"(?:-cert-v01@openssh\.com)?|sk-[a-z0-9-]+@openssh\.com)$")
# Blob base64 de clave publica: el prefijo codifica el algoritmo
# (AAAAC3NzaC1=ssh-ed25519, AAAAB3NzaC1=ssh-rsa, AAAAE2VjZHNh=
# ecdsa); es material publico salvo nombre private/privada.
_SSH_BLOB_RE = re.compile(
    r"^(?:AAAAC3NzaC1|AAAAB3NzaC1|AAAAE2VjZHNh|AAAAGnNrLX)"
    r"[A-Za-z0-9+/=]{8,}$")
_GENERIC_SEGMENTS = {"key", "clave", "llave"}
_METADATA_SUFFIXES = {
    "length", "len", "count", "type", "field", "label", "text",
    "title", "hint", "placeholder", "required", "enabled", "visible",
    "policy", "header", "name", "id", "url", "uri", "endpoint",
    "format",
    "pattern", "rule", "rules", "error", "message", "msg", "icon",
    "class", "style", "autocomplete", "visibility", "strength",
    "score", "expiry", "expiration", "provider", "method", "store",
    "domain", "path", "file", "dir", "directory", "timeout", "ttl",
    "issuer", "question", "algorithm", "algo", "scheme", "protocol",
    "host", "port", "location", "min", "max", "limit", "attempts",
    "retries", "age", "days", "hours", "minutes", "seconds", "ms",
    "size", "bytes", "chars", "characters",
    # Config legitima: cookie_samesite, api_key_prefix,
    # token_audience, secret_manager, credential_helper,
    # auth_mode, session_backend y afines. Debiles (abajo):
    # con valor tipo secreto siguen bloqueando.
    "samesite", "prefix", "suffix", "audience", "manager",
    "helper", "mode", "backend", "strategy", "flow", "scope",
    "realm", "tenant", "expires",
    # 648: passport_photo / token_image son el archivo, no el
    # valor (con valor tipo secreto sigue bloqueando).
    "photo", "image", "picture", "avatar", "thumbnail", "scan",
    # 794: secret_ref / token_reference es la referencia
    # (vault://...), no el valor; con token pelado bloquea.
    "ref", "reference", "referencia", "uri", "arn",
}
_PLACEHOLDER_EXACT = {
    "", "example", "placeholder", "changeme", "change-me", "todo",
    "redacted", "fake", "dummy", "sample", "test", "testing",
    "demo", "default", "none", "null", "undefined", "bearer",
    "basic", "password", "secret", "token", "your-password",
    # Etiqueta i18n como valor ("password: Contraseña", 794):
    # la palabra-nombre no es el valor.
    "contraseña", "contrasena", "clave", "secreto", "passwort",
    "wachtwoord", "senha", "parola", "lozinka", "heslo",
    "your_password", "insert-here", "replace-me", "n/a", "na",
}
_PLACEHOLDER_SEGMENTS = {
    "example", "placeholder", "fake", "dummy", "sample", "your",
    "insert", "replace", "enter", "here", "changeme", "change",
    "me", "redacted", "todo", "test", "testing", "tests", "demo",
    "default", "bearer", "basic", "api", "key", "token", "password",
    "secret", "auth", "credential", "credentials", "private",
    "for", "the", "a", "my", "own", "local", "dev", "development",
    "xxx", "xxxx", "xxxxx", "value", "string", "put", "add", "fill",
    "this", "that", "some", "any", "valid", "yours", "passwd",
    "ejemplo", "ejemplos",
}
_TYPE_WORDS = {
    "string", "str", "int", "integer", "long", "short", "byte",
    "bool", "boolean", "float", "double", "number", "object",
    "any", "void", "unit", "char", "date", "datetime", "uuid",
    "token", "secret", "password", "credential", "credentials",
    "bytes", "void", "float", "double", "long",
    "varchar", "text", "blob", "timestamp", "decimal",
    "numeric", "serial", "json", "jsonb", "uuid", "citext",
    "clob", "datetime2", "nvarchar", "nchar", "real",
}
_KEYWORDS = {"true", "false", "null", "none", "undefined", "nil",
             "yes", "no", "on", "off", "this", "self"}
_EMAIL_RE = re.compile(
    r"(?<![\w.%+-])[\w.%+-]{1,64}@[\w-]{1,63}"
    r"(?:\.[\w-]{1,63})*\.[^\W\d]{2,24}\b")
_EMAIL_ROLE_LOCALS = {
    "soporte", "support", "ayuda", "help", "contacto", "contact",
    "info", "ventas", "sales", "noreply", "no-reply", "admin",
    "webmaster", "postmaster", "hello", "hola", "abuse", "security",
    "seguridad", "team", "equipo", "press", "prensa", "legal",
    "privacy", "privacidad", "root", "mailer-daemon",
    "notifications", "notificaciones", "newsletter", "marketing",
    "billing", "facturacion", "rrhh", "hr", "jobs", "empleo",
    "administrador", "office", "oficina", "service", "servicio",
    "atencion", "customerservice", "customer-service", "git",
}
_EMAIL_SAFE_DOMAINS = ("example.com", "example.org", "example.net",
                       "test.com", "invalid", "localhost",
                       "users.noreply.github.com",
                       "noreply.github.com")
_PHONE_LABEL_RE = re.compile(
    r"(?i)(?<![a-záéíóúñ])(?:telefono|teléfono|tel|tlf|phone|movil|"
    r"móvil|celular|cel|whatsapp|cliente|customer|paciente|patient|"
    r"usuario|user|alumno)(?![a-záéíóúñ])")
# Con etiqueta valen 8 digitos (movil Cuba 5xxxxxxx); sin etiqueta
# se exigen 9+ (_PHONE_RES) para no cazar fechas/ids pelados.
_PHONE_BROAD_RE = re.compile(r"(?<![\w.])\+?\d(?:[\s().-]*\d){7,14}(?![\w.])")
_PHONE_RES = [
    # Internacional: +53 6123 4567, +34 612 34 56 78
    re.compile(r"(?<![\w.])\+\d{1,3}(?:[\s().-]*\d){7,14}(?![\w.])"),
    # Agrupado: 612 345 678 / 555-123-4567 / 612.345.678 /
    # 612/345/678
    re.compile(r"(?<![\w.])\d{3}[\s./-]\d{3}[\s./-]\d{3,4}(?![\w.])"),
    # Agrupado 3-2-2-2: 612 34 56 78
    re.compile(r"(?<![\w.])\d{3}[\s.-]\d{2}[\s.-]\d{2}[\s.-]\d{2}"
               r"(?![\w.])"),
    re.compile(r"\(\d{3}\)\s*\d{3}[-. ]\d{4}"),
    # Movil ES pelado de 9 digitos empezando por 6/7.
    re.compile(r"(?<![\w.])[67]\d{8}(?![\w.])"),
]
# IBAN tambien en minusculas/mixto y con guiones; manda el mod-97.
_IBAN_RE = re.compile(
    r"(?<![A-Za-z0-9])[A-Za-z]{2}\d{2}(?:[ .-]?[A-Za-z0-9]{4}){2,7}"
    r"(?:[ .-]?[A-Za-z0-9]{1,3})?(?![A-Za-z0-9])")
_HEX_LONG_RE = re.compile(r"(?<![0-9A-Za-z])[0-9a-fA-F]{64,}(?![0-9A-Za-z])")
_HEX_SAFE_LABELS = ("sha256", "sha-256", "sha512", "sha-512",
                    "sha384", "sha224", "md5", "checksum",
                    "integrity", "hash", "digest",
                    "fingerprint", "huella")
# Hex40 generico: ambiguo, puede ser un SHA de git; solo bloquea
# con etiqueta de secreto en la misma linea antes del valor y sin
# etiqueta segura (commit/sha/hash...) que lo explique.
_HEX40_RE = re.compile(r"(?<![0-9A-Za-z])[0-9a-fA-F]{40}(?![0-9A-Za-z])")
_HEX40_SECRET_LABELS = ("clave", "secreto", "secret", "token",
                        "password", "passwd", "contrasena",
                        "contraseña", "credencial", "credential",
                        "api-key", "api_key", "apikey", "auth",
                        "firma", "signing", "private", "privada")
_HEX40_SAFE_LABELS = _HEX_SAFE_LABELS + ("commit", "sha1", "sha-1",
                                         "git", "revision", "rev")
# Tarjeta con espacios, guiones, puntos, barras o guion bajo;
# decide Luhn +
# contexto (grupos clasicos / IIN conocido / etiqueta).
_CARD_RE = re.compile(
    r"(?<![\w+.-])\d(?:[ ./_-]?\d){12,18}(?![\w.-])")
_CARD_LABELS = ("tarjeta", "card", "visa", "mastercard", "amex",
                "american express", "credito", "crédito", "debito",
                "débito", "pago", "payment")
# DNI (8 digitos+letra) y NIE (X/Y/Z+7 digitos+letra), con o sin
# separador; decide la letra de control oficial.
_DNI_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:\d{8}|\d{2}[. ]\d{3}[. ]\d{3}"
    r"|[XYZxyz][ -]?\d{7})[ -]?[A-Za-z](?![A-Za-z0-9])")
_DNI_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"
# Nombre completo + direccion postal juntos sin etiqueta: nombre y
# apellidos, calle con numero, codigo postal y ciudad. Cada parte
# sola no bloquea; juntas son PII. Tambien en orden inverso, en
# minusculas (exige codigo postal) y en formato US (123 Main St).
_NAME_TOKEN = r"[A-ZÁÉÍÓÚÑ][a-záéíóúñ]+"
_STREET = (r"(?:Calle|Avenida|Av\.|Plaza|Paseo|Camino|Carretera|"
           r"Ronda|Traves[ií]a|Urbanizaci[oó]n|Street|St\.|Road|"
           r"Rd\.|Avenue|Ave\.|Boulevard|Blvd\.)")
_NAME_ADDR_RE = re.compile(
    r"(?<![A-Za-zÁÉÍÓÚÑáéíóúñ])"
    + _NAME_TOKEN + r"(?:\s+(?:de\s+(?:la\s+|los\s+|las\s+)?|del\s+)?"
    + _NAME_TOKEN + r"){1,3}"
    r"\s*[,;]?\s+" + _STREET +
    r"\s+[^,\n]{1,60}?\d{1,5}[A-Za-z]?\b"
    r"(?:\s*[,;]\s*\d{5}\s+" + _NAME_TOKEN +
    r"(?:\s+" + _NAME_TOKEN + r")*)?")
_ADDR_NAME_RE = re.compile(
    r"(?<![A-Za-zÁÉÍÓÚÑáéíóúñ])" + _STREET +
    r"\s+[^,\n]{1,60}?\d{1,5}[A-Za-z]?\b"
    r"(?:\s*[,;]\s*\d{5}\s+" + _NAME_TOKEN +
    r"(?:\s+" + _NAME_TOKEN + r")*)?"
    r"\s*[,;]\s+" + _NAME_TOKEN +
    r"(?:\s+(?:de\s+(?:la\s+|los\s+|las\s+)?|del\s+)?"
    + _NAME_TOKEN + r"){1,3}")
# Minusculas: "juan perez garcia calle mayor 5 28013 madrid". Se
# exige codigo postal de 5 digitos tras el numero para no cazar
# prosa con una calle cualquiera.
_NAME_ADDR_LOW_RE = re.compile(
    r"(?<![A-Za-zÁÉÍÓÚÑáéíóúñ])"
    r"[a-záéíóúñ]{2,}(?:\s+[a-záéíóúñ]{2,}){1,3}"
    r"\s*[,;]?\s+(?:calle|avenida|av\.|plaza|paseo|camino|"
    r"carretera|ronda)\s+[a-záéíóúñ]+(?:\s+[a-záéíóúñ]+){0,3}?"
    r"\s+\d{1,5}[A-Za-z]?\s*[,;]?\s+\d{5}\s+[a-záéíóúñ]{2,}"
    r"(?:\s+[a-záéíóúñ]{2,})?")
# US: "John Smith 123 Main Street, Springfield" y al reves.
_NAME_ADDR_US_RE = re.compile(
    r"(?<![A-Za-z])" + _NAME_TOKEN
    + r"(?:\s+" + _NAME_TOKEN + r"){1,2}"
    r"\s*[,;]?\s+\d{1,6}\s+" + _NAME_TOKEN
    + r"(?:\s+" + _NAME_TOKEN + r"){0,2}\s+"
    r"(?:Street|St\.?|Avenue|Ave\.?|Road|Rd\.?|Boulevard|Blvd\.?|"
    r"Drive|Dr\.?|Lane|Ln\.?|Court|Ct\.?|Place|Pl\.?)\b"
    r"(?:\s*[,;]\s*" + _NAME_TOKEN
    + r"(?:\s+" + _NAME_TOKEN + r")*)?"
    r"(?:\s*[,;]?\s*[A-Z]{2}\s+\d{5}(?:-\d{4})?)?")
_ADDR_NAME_US_RE = re.compile(
    r"(?<![A-Za-z])\d{1,6}\s+" + _NAME_TOKEN
    + r"(?:\s+" + _NAME_TOKEN + r"){0,2}\s+"
    r"(?:Street|St\.?|Avenue|Ave\.?|Road|Rd\.?|Boulevard|Blvd\.?|"
    r"Drive|Dr\.?|Lane|Ln\.?|Court|Ct\.?|Place|Pl\.?)\b"
    r"(?:\s*[,;]\s*" + _NAME_TOKEN
    + r"(?:\s+" + _NAME_TOKEN + r")*)?"
    r"\s*[,;]\s+" + _NAME_TOKEN
    + r"(?:\s+" + _NAME_TOKEN + r"){1,2}")


def _is_placeholder(value):
    """Solo si TODO el valor es placeholder, no si lo contiene.

    El envoltorio (<...>, ${...}, {{...}}) solo exime si su
    contenido es placeholder puro o nombre de variable: un
    secreto entre llaves sigue siendo secreto. Una concatenacion
    pegada con password/passwd (testpassword, yourpassword) es
    una contrasena debil real, no documentacion; con separador
    y marcador inequivoco (your-password-here) si exime.
    """
    v = (value or "").strip().rstrip(".,;:")
    low = v.lower()
    if low in _PLACEHOLDER_EXACT:
        return True
    if len(v) > 200:
        return False
    m = re.fullmatch(
        r"<([^<>]*)>|\$\{([^{}]*)\}|\{\{([^{}]*)\}\}|"
        r"%([^\W\d][\w.]*)%|\{(\w+)\}|[xX*._-]{3,}", v)
    if m:
        inner = next((g for g in m.groups() if g is not None), "")
        if not inner:
            return True
        inner = inner.strip()
        if len(inner) >= 8 and any(c.isdigit() for c in inner) \
                and any(c.isupper() for c in inner) \
                and any(c.islower() for c in inner):
            return False  # <Zx9Qw8...>: token entre llaves
        if re.fullmatch(r"[A-Za-z_][\w.]*", inner):
            return True  # ${DB_PASSWORD}, <your_token>
        return _is_placeholder(inner)
    if any(c.isdigit() for c in v):
        return False
    if re.search(r"[^A-Za-z\s\-_./]", v):
        return False
    core = re.sub(r"[^A-Za-z]", "", v)
    if core and len(set(core.lower())) <= 2:
        return False
    segs = [s for s in re.split(r"[^a-z]+", low) if s]
    if not segs:
        return False
    # password/passwd dentro del valor: solo exime con separador
    # y marcador fuerte como segmento propio.
    if any(s in ("password", "passwd") for s in segs):
        fuertes = {"your", "example", "insert", "replace",
                   "enter", "changeme", "placeholder",
                   "redacted", "ejemplo"}
        if not any(s in fuertes for s in segs):
            return False
    elif "password" in low or "passwd" in low:
        return False  # pegado: testpassword, mysecretpassword

    def _parte(seg):
        alcanzable = {0}
        for i in range(len(seg)):
            if i in alcanzable:
                for palabra in _PLACEHOLDER_SEGMENTS:
                    if seg.startswith(palabra, i):
                        alcanzable.add(i + len(palabra))
        return len(seg) in alcanzable
    return all(_parte(seg) for seg in segs)


# Confusables cirilicos/griegos que se leen como latin: un nombre
# con homoglifo es el mismo nombre a efectos de sensibilidad.
_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
    "у": "y", "к": "k", "м": "m", "н": "h", "т": "t", "в": "b",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H",
    "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X",
    "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v", "ο": "o",
    "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "Α": "A", "Β": "B",
    "Ε": "E", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N",
    "Ο": "O", "Ρ": "P", "Τ": "T", "Χ": "X", "Ζ": "Z",
})


_SMALLCAPS = str.maketrans({
    "ᴀ": "a", "ʙ": "b", "ᴄ": "c", "ᴅ": "d", "ᴇ": "e", "ꜰ": "f",
    "ɢ": "g", "ʜ": "h", "ɪ": "i", "ᴊ": "j", "ᴋ": "k", "ʟ": "l",
    "ᴍ": "m", "ɴ": "n", "ᴏ": "o", "ᴘ": "p", "ꞯ": "q", "ʀ": "r",
    "ꜱ": "s", "ᴛ": "t", "ᴜ": "u", "ᴠ": "v", "ᴡ": "w", "ʏ": "y",
    "ᴢ": "z", "ł": "l", "Ł": "L", "ø": "o", "Ø": "O", "đ": "d",
    "Đ": "D", "æ": "ae", "Æ": "AE", "œ": "oe", "Œ": "OE",
    "ß": "ss", "þ": "th", "ð": "d", "ı": "i", "ŋ": "n",
    # Cirilico sin confusable visual: el resto de пароль.
    "б": "b", "г": "g", "д": "d", "ж": "zh", "з": "z",
    "и": "i", "й": "y", "л": "l", "п": "p", "ф": "f",
    "ц": "ts", "ч": "ch", "ш": "sh", "щ": "shch", "ъ": "",
    "ы": "y", "ь": "", "э": "e", "ю": "yu", "я": "ya",
    "Б": "B", "Г": "G", "Д": "D", "Ж": "Zh", "З": "Z",
    "И": "I", "Й": "Y", "Л": "L", "П": "P", "Ф": "F",
    "Ц": "Ts", "Ч": "Ch", "Ш": "Sh", "Щ": "Shch", "Ъ": "",
    "Ы": "Y", "Ь": "", "Э": "E", "Ю": "Yu", "Я": "Ya",
    # Griego fonetico: κωδικός -> kodikos.
    "β": "b", "γ": "g", "δ": "d", "ζ": "z", "η": "i",
    "θ": "th", "λ": "l", "μ": "m", "ξ": "x", "π": "p",
    "σ": "s", "ς": "s", "φ": "f", "ψ": "ps", "ω": "o",
    "Β": "B", "Γ": "G", "Δ": "D", "Θ": "Th", "Λ": "L",
    "Ξ": "X", "Π": "P", "Σ": "S", "Φ": "F", "Ψ": "Ps",
    "Ω": "O",
})


def _norm_name(name):
    """Nombre normalizado para decidir sensibilidad: escapes
    \\uXXXX decodificados, NFKC (fullwidth/circled = mismo
    identificador), sin formato (zero-width, word-joiner, bidi,
    isolates: categoria Cf), sin acentos, confusables a latin,
    small-cap y transliteracion cirilica/griega (v14 F1)."""
    import unicodedata
    s = name or ""
    if s.isascii() and "&" not in s and "%" not in s \
            and "\\" not in s and "/" not in s:
        return s  # ASCII sin marcadores: NFKC/confusables no-op
    # pass/**/word, pass&#119;ord, pass%77ord, pass&amp;#119;ord
    # (doble entidad): el nombre codificado es el mismo nombre.
    for _ in range(3):
        if "&amp;" not in s and "&AMP;" not in s:
            break
        s = re.sub(r"&amp;", "&", s, flags=re.I)
    s = re.sub(r"/\*.*?\*/", "", s, flags=re.S)
    s = re.sub(
        r"&#x([0-9a-fA-F]{1,6});?",
        lambda m: chr(int(m.group(1), 16))
        if int(m.group(1), 16) < 0x110000 else "", s)
    s = re.sub(
        r"&#(\d{1,7});?",
        lambda m: chr(int(m.group(1)))
        if int(m.group(1)) < 0x110000 else "", s)
    s = re.sub(r"%([0-9a-fA-F]{2})",
               lambda m: chr(int(m.group(1), 16)), s)
    s = re.sub(r"\\u([0-9a-fA-F]{4})",
               lambda m: chr(int(m.group(1), 16)), s)
    s = unicodedata.normalize("NFKC", s)
    s = "".join(c for c in s
                if unicodedata.category(c) != "Cf")
    s = s.translate(_CONFUSABLES)
    s = s.translate(_SMALLCAPS)
    s = unicodedata.normalize("NFKD", s)
    s = "".join(c for c in s
                if not unicodedata.combining(c))
    s = s.translate(_CONFUSABLES).translate(_SMALLCAPS)
    return s


def _name_segments(name):
    s = _norm_name(name)
    s = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", s)
    s = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", " ", s)
    return [p.lower() for p in re.split(r"[^A-Za-z0-9]+", s) if p]


_PLURAL_BASE = {
    "credenciales": "credencial", "claves": "clave",
    "llaves": "llave", "codigos": "codigo", "códigos": "codigo",
}


def _segment_base(seg):
    """Segmento base: token2/clave2 -> token/clave (los digitos
    finales no disfrazan; 2fa conserva su digito inicial) y
    plural de sensible -> singular (tokens/passwords/api_keys/
    recovery_codes/session_ids son el mismo contexto que el
    singular, tambien en coleccion)."""
    s = re.sub(r"\d+$", "", seg or "")
    if s in _PLURAL_BASE:
        return _PLURAL_BASE[s]
    if len(s) > 2 and s.endswith("s") and s[:-1] in (
            _SENSITIVE_SEGMENTS | _CODE_PREFIXES | _METADATA_SUFFIXES
            | {"code", "codigo", "id", "key", "clave", "llave"}):
        return s[:-1]
    return s


def _code_sensitive(bases, joined=""):
    """access_code/mfa_code/... y codigo de acceso/verificacion
    (el relleno de/of no rompe la frase)."""
    limpias = [b for b in bases if b not in ("de", "of", "the")]
    if limpias[-3:] in (["one", "time", "code"],
                        ["sign", "in", "code"]):
        return True
    for a, b in zip(limpias, limpias[1:]):
        if b == "code" and a in _CODE_PREFIXES:
            return True
        if a == "codigo" and b in _CODIGO_SUFFIXES:
            return True
    return any(c in joined for c in (
        "accesscode", "verificationcode", "recoverycode",
        "securitycode", "authcode", "mfacode", "invitecode"))


def _es_clave_publica_ssh(name, value):
    """Formato SSH publico por VALOR (ssh-.../sk-...@openssh.com
    o su blob base64) es material publico con cualquier nombre
    (ssh_key, authorized_keys, public_key) salvo private/
    privada, donde el mismo formato sigue bloqueando."""
    bases = [_segment_base(s) for s in _name_segments(name)]
    joined = "".join(bases)
    if any(s in ("private", "privada", "privado") for s in bases) \
            or "privatekey" in joined or "claveprivada" in joined \
            or "llaveprivada" in joined:
        return False
    v = (value or "").strip()
    return bool(_SSH_PUBLIC_RE.match(v) or _SSH_TIPO_RE.match(v)
                or _SSH_BLOB_RE.match(v))


def _valor_tipo_secreto(v, min_len=12):
    """Compacto, mixto y con digito: parece el valor, no un
    metadato. URL, ruta y texto con espacios no lo son aunque
    lleven un digito incidental (oauth2, puerto 8080)."""
    if len(v) < min_len or any(c.isspace() for c in v) \
            or "://" in v or "/" in v or "\\" in v:
        return False
    # Nombre de archivo (IMG_1234.jpg, 794): es la referencia
    # al fichero, no un token, aunque mezcle caja y digito.
    if re.fullmatch(
            r"[\w.-]+\.(?:jpg|jpeg|png|gif|webp|svg|pdf|txt|"
            r"md|json|ya?ml|toml|csv|mp4|mp3|wav|zip|tar|gz|"
            r"docx?|xlsx?|pptx?|html?|css|js|ts|py|sql|log)",
            v, re.I):
        return False
    if not (any(c.isdigit() for c in v)
            and any(c.isalpha() for c in v)):
        return False
    return (any(c.islower() for c in v)
            and any(c.isupper() for c in v)) or len(v) >= 32 \
        or any(not c.isalnum() and c not in "_-." for c in v)


def _token_fuerte(v):
    """Valor que por si solo parece credencial: 12+ compacto,
    mayus+minus+digito y entropia minima. UUID, hex de hash
    (32/40/64), URL/ruta/archivo y fecha no lo son. Es la
    red de contexto para nombre desconocido (idioma nuevo,
    791/704): no hace falta conocer la palabra si el valor
    asignado es indistinguible de un token."""
    v = (v or "").strip()
    if len(v) < 12 or any(c.isspace() for c in v) \
            or "://" in v or "/" in v or "\\" in v:
        return False
    if re.fullmatch(
            r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
            r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", v):
        return False
    if re.fullmatch(r"[0-9a-fA-F]+", v) \
            and len(v) in (32, 40, 56, 64, 96, 128):
        return False
    if not (any(c.isdigit() for c in v)
            and any(c.islower() for c in v)
            and any(c.isupper() for c in v)):
        return False
    if len(set(v)) < 8:
        return False
    return _valor_tipo_secreto(v, min_len=12) and bool(
        re.fullmatch(r"[A-Za-z0-9._~+/=-]+", v))


# Nombre cuyo valor token-like tiene explicacion legitima
# conocida (id/hash/etag/commit/version/color...): la red de
# nombre desconocido no lo caza; el nombre sensible si.
_NOMBRE_EXENTO_TOKEN = {
    "id", "uuid", "guid", "hash", "sha", "sha1", "sha256",
    "sha512", "md5", "checksum", "digest", "etag", "commit",
    "revision", "rev", "version", "color", "colour", "name",
    "nombre", "title", "titulo", "label", "etiqueta", "slug",
    "code", "codigo", "status", "estado", "type", "tipo",
    "format", "formato", "locale", "lang", "idioma", "theme",
    "tema", "mode", "modo", "level", "nivel", "role", "rol",
    "user", "usuario", "username", "host", "domain", "dominio",
    "path", "ruta", "file", "archivo", "url", "uri", "ref",
    "reference", "referencia", "branch", "rama", "tag",
    "image", "imagen", "photo", "foto", "icon", "icono",
    "trace", "span", "request", "correlation", "build",
    "release", "artifact", "package", "module", "class",
    "method", "function", "font", "fuente", "size", "tamano",
}


def _metadata_exempt(segs, value):
    """Sufijo metadato de config legitima (auth_provider,
    session_store, private_key_path, token_ttl, secret_question,
    session_cookie_name...): exime salvo id de sesion/cookie,
    id de credencial con valor mixto, o CUALQUIER metadato con
    valor compacto tipo secreto (una etiqueta/pista real no es
    un token mixto de 12+; password_hint="mi perro" pasa)."""
    if not segs:
        return False
    v = (value or "").strip()
    if segs[-2:] == ["secret", "santa"]:
        return not _valor_tipo_secreto(v)
    last = segs[-1]
    if last == "id":
        if any(s in ("session", "cookie") for s in segs):
            return False
        return not (len(v) >= 8 and any(c.isdigit() for c in v)
                    and any(c.isalpha() for c in v))
    if segs[-2:] in (["expires", "in"], ["expires", "at"]):
        return not _valor_tipo_secreto(v)
    # 648: password_changed_at / token_issued_at /
    # secret_created_at son marcas de tiempo, no el valor.
    if len(segs) >= 2 and segs[-1] == "at" and segs[-2] in (
            "changed", "issued", "created", "updated",
            "modified", "expired", "revoked", "rotated",
            "used", "accessed", "set", "reset"):
        if re.fullmatch(
                r"\d{4}-\d{2}-\d{2}([T ]\d{2}:\d{2}"
                r"(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?)?"
                r"|\d{9,13}", v):
            return True  # fecha ISO / epoch, no token
        return not _valor_tipo_secreto(v)
    if last in _METADATA_SUFFIXES:
        return not _valor_tipo_secreto(v)
    # Metadato pegado: passwordlabel, tokenname, authprovider.
    for sufijo in sorted(_METADATA_SUFFIXES, key=len,
                         reverse=True):
        if last.endswith(sufijo) and len(last) > len(sufijo) + 2:
            return not _valor_tipo_secreto(v)
    return False


def _effective_name(name, quoted_name=False):
    """Nombre entero: la sensibilidad se decide sobre TODOS los
    componentes (password.value, config.password, verification
    code, codigo de acceso) y la exencion de metadato solo por
    el sufijo final (auth.provider, password.label). Descartar
    la cabeza sensible dejaba pasar el valor."""
    return (name or "").strip()


# Tallos sensibles pegados sin separador ni camelCase:
# dbpass, sessiontoken, apisecret, secretvalue, masterauth.
# Excepciones donde el tallo es otra palabra.
_STEM_EXCEPTIONS = {
    "tokenizer", "tokenize", "tokenized", "tokenization",
    "secretary", "secretarial", "passage", "passenger",
    "passengers", "passing", "passion", "passive", "passover",
    "compass", "bypass", "surpass", "trespass", "author",
    "authority", "authentic", "authentication",
}
_SENSITIVE_STEMS = (
    "password", "passwd", "passphrase", "passcode", "secret",
    "token", "credential", "credencial", "authkey", "apikey",
    "privatekey", "pass", "auth", "clave", "csrf", "psk",
    # Raices multilingues: el compuesto nuevo (credenciais,
    # zugangsdaten, geheimer_schluessel, kunci_rahasia) cae
    # por raiz, no por lista de formas enteras (791/704).
    "creden", "zugang", "kennwort", "inlog", "geheim",
    "wacht", "nenosiri", "lykil", "cyfrin", "pasfho",
    "fjalekalim", "sleutel", "rahasia", "titkos", "hemmelig",
    "salainen", "hemlig", "schlussel", "schluessel",
)


def _stem_sensitive(base):
    if base in _STEM_EXCEPTIONS:
        return False
    # startswith/endswith con tupla (C) primero; el bucle de
    # longitudes solo corre si alguna raiz casa.
    if not (base.startswith(_SENSITIVE_STEMS)
            or base.endswith(_SENSITIVE_STEMS)):
        return False
    for stem in _SENSITIVE_STEMS:
        if (base.startswith(stem) or base.endswith(stem)) \
                and len(base) > len(stem) + 1:
            return True
    return False


_SENSITIVE_RAW = (
    "รหัสผ่าน", "รหัสผาน", "密码", "密碼", "パスワード", "ハスワート",
    "비밀번호", "סיסמה", "كلمةالسر", "كلمةالمرور", "पासवर्ड",
    "পাসওয়ার্ড", "கடவுச்சொல்", "գաղտնաբառ", "პაროლი",
    "گذرواژه", "پاسورڈ", "ពាក្យសម្ងាត់", "ລະຫັດຜ່ານ",
    "စကားဝှက်", "нууц", "รหัสลับ", "གསང་བའི",
)
_LEET = str.maketrans({"4": "a", "0": "o", "1": "l", "3": "e",
                       "5": "s", "7": "t", "8": "b", "@": "a",
                       "$": "s", "!": "i"})


@functools.lru_cache(maxsize=4096)
def _sensitive_name(name):
    """(sensible, generico). Generico = solo key/clave pelado.

    Sensible por segmento, compuesto, tallo pegado
    (dbpass/sessiontoken/apisecret), frase de codigo o par de
    contexto (wallet_seed, snmp_community, client_assertion,
    security_answer, seed_phrase). El nombre se normaliza antes
    (unicode/confusables/escapes)."""
    segs = _name_segments(name)
    bases = [_segment_base(s) for s in segs]
    joined = "".join(bases)
    hits = [b for b in bases if b in _SENSITIVE_SEGMENTS]
    hits += [x for x in segs
             if x in _SENSITIVE_SEGMENTS and x not in hits]
    compound = any(c in joined for c in _SENSITIVE_COMPOUNDS)
    code = _code_sensitive(bases, joined)
    stem = any(_stem_sensitive(b) for b in bases)
    pares = (
        ("seed" in bases and any(
            b in ("wallet", "recovery", "phrase", "mnemonic")
            for b in bases))
        or ("community" in bases and "snmp" in bases)
        or ("assertion" in bases and "client" in bases)
        or ("answer" in bases and "security" in bases)
        or ("link" in bases and "magic" in bases)
        or ("phrase" in bases and any(
            b in ("seed", "recovery", "pass") for b in bases)))
    if not hits and not compound and not code and not stem \
            and not pares:
        # v14 F1/651: nombre en escritura sin segmentos latinos
        # (thai/chino/japones/coreano/hebreo/arabe/hindi), leet
        # (p4ssw0rd) o rot13 (cnffjbeq) del vocabulario sensible:
        # la forma codificada es el mismo nombre.
        crudo = _norm_name(name).lower()
        compacto = re.sub(r"[^\w\u0300-\u036f\u0e00-\u0e7f\u3040-\u30ff]",
                          "", crudo, flags=re.UNICODE)
        # La grafia original tambien: _norm_name translitera el
        # cirilico (нууц үг -> hyyts g) y la raiz cruda mongola
        # de _SENSITIVE_RAW nunca casaba en la forma con
        # espacio (791).
        original = re.sub(
            r"[^\w\u0300-\u036f\u0e00-\u0e7f\u3040-\u30ff]", "",
            (name or "").lower(), flags=re.UNICODE)
        if any(x in compacto or x in original
               for x in _SENSITIVE_RAW):
            return True, False
        import codecs
        for variante in (joined.translate(_LEET),
                         codecs.decode(joined, "rot_13")
                         if joined.isalpha() and joined.isascii()
                         else ""):
            if variante and variante != joined and any(
                    c in variante for c in _SENSITIVE_COMPOUNDS):
                return True, False
        # Escritura no latina/griega/cirilica (CJK, arabe,
        # hebreo, indicas, caucasicas, jemer...): nombre que
        # no sabemos leer = generico debil, manda el valor
        # (791). No se enumeran idiomas: se deniega por
        # defecto lo ilegible con valor tipo material.
        if any(c.isalpha() and ord(c) > 0x250
               and not (0x370 <= ord(c) <= 0x52F)
               for c in (name or "")):
            return True, True
        # Typo/leet de la palabra sensible (pasword, pazzword,
        # p@ssw0rd, pa$$word, 704): distancia de edicion acotada
        # contra el nucleo; las excepciones conocidas
        # (passport, passage, secretary...) no caen.
        nucleo = ("password", "passwd", "passphrase", "secret",
                  "token", "credential", "contrasena", "apikey",
                  "privatekey", "passcode")
        for base in bases:
            if base in _STEM_EXCEPTIONS or base in (
                    "passport", "passports", "passage",
                    "passenger", "passion", "passive", "compass",
                    "bypass", "tokenizer", "secretary"):
                continue
            cand = base.translate(_LEET)
            if len(cand) < 6:
                continue
            for palabra in nucleo:
                if cand[:1] != palabra[:1]:
                    continue
                if abs(len(cand) - len(palabra)) > 2:
                    continue
                # Levenshtein acotado a 2, sin libreria.
                prev = list(range(len(palabra) + 1))
                for i, ca in enumerate(cand, 1):
                    cur = [i]
                    for j, cb in enumerate(palabra, 1):
                        cur.append(min(
                            prev[j] + 1, cur[j - 1] + 1,
                            prev[j - 1] + (ca != cb)))
                    prev = cur
                    if min(prev) > 2:
                        break
                limite = 1 if len(palabra) <= 6 else 2
                if prev[-1] <= limite and cand != palabra:
                    return True, False
        return False, False
    contexto = {"api", "ssh", "gpg", "pgp", "deploy", "signing",
                "encryption", "master", "access", "auth",
                "session", "cookie", "authorized"}
    generic = bool(hits) and all(
        s in _GENERIC_SEGMENTS for s in hits) \
        and not compound and not code and not stem and not pares \
        and not any(b in contexto for b in bases)
    return True, generic


def _unquoted_es_referencia(value):
    """Valor sin comillas que es una referencia de codigo.

    password = correcthorsebatterystaple (solo letras) SI es
    literal; token = get_token / os.environ / miPassword son
    referencias y no bloquean.
    """
    v = value.rstrip(".,;")
    # MY_SECRET_Xk9mQ2...: un segmento mixto con digito es el
    # token pegado a un prefijo tipo variable, no la variable.
    if any(any(c.isdigit() for c in parte)
           and any(c.islower() for c in parte)
           and any(c.isupper() for c in parte)
           for parte in v.split("_")):
        return False
    if v.lower() in ("getpass", "getenv", "environ", "prompt",
                     "input", "secrets", "hashlib"):
        return True
    if re.fullmatch(r"[^\W\d][\w]*(\.[^\W\d][\w]*)+", v):
        return True  # os.environ, settings.API_KEY
    if re.fullmatch(r"[A-Z][A-Z0-9]*(_[A-Z0-9]+)+", v):
        return True  # nombre de variable de entorno: DB_PASSWORD
    if "_" in v and re.fullmatch(r"[^\W\d][\w]*", v):
        return True  # snake_case: get_token, mi_password
    if re.fullmatch(r"[a-z]+(?:[A-Z][a-z0-9]*)+", v):
        return True  # camelCase: miPassword
    if re.fullmatch(r"[A-Z][a-z]+(?:[A-Z][a-z0-9]*)*", v):
        return True  # PascalCase: tipo/clase, no literal
    return False


def _token_compacto(v):
    """Valor compacto tipo token: abc.def.ghi, abc_def_ghi,
    ab12-cd34-ef56 o mixto con digito AbC123xYz (8+). Una
    referencia snake/camel de palabras (variable_name,
    miPassword) no lo es; en contexto compacto de config
    (password=<valor> sin espacios, CLI, ENV, shell, YAML)
    el valor es literal, no una variable."""
    if len(v) < 8:
        return False
    if re.fullmatch(r"[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)+", v):
        segs = re.split(r"[._-]", v)
        # Con digito es literal compacto aunque los segmentos
        # sean largos (MY_PASSWORD_IS_HUNTER2 en .env).
        return any(c.isdigit() for c in v) or all(
            len(s) <= 4 for s in segs)
    return bool(re.fullmatch(r"[A-Za-z0-9]+", v)
                and any(c.islower() for c in v)
                and any(c.isupper() for c in v)
                and any(c.isdigit() for c in v))


def _decodificar_valor(v):
    """Valor con entidades HTML / percent / escapes hex/unicode /
    octal decodificado, o None si no lleva marcadores. El
    valor codificado es el mismo secreto (793)."""
    v = (v or "").strip()
    # Octal pelado (704): tripletas con o sin espacio y sin
    # barra ("130 153 ..." / "130153...") tras la etiqueta
    # (encoded) o en asignacion. Solo si TODO el valor son
    # tripletas que decodifican a ASCII imprimible y el
    # resultado parece material (mezcla caja+digito) o la
    # forma lleva espacios (codificacion explicita): un numero
    # largo cualquiera no se reinterpreta.
    if re.fullmatch(r"[0-7]{3}(?:[ \t]+[0-7]{3}){3,}", v) or \
            re.fullmatch(r"(?:[0-7]{3}){4,}", v):
        tripletas = re.findall(r"[0-7]{3}", v)
        if all(int(x, 8) < 128 for x in tripletas):
            dec = "".join(chr(int(x, 8)) for x in tripletas)
            if all(32 <= ord(c) < 127 for c in dec) and (
                    " " in v or "\t" in v or (
                        any(c.isdigit() for c in dec)
                        and any(c.islower() for c in dec)
                        and any(c.isupper() for c in dec))):
                return dec
    if not re.search(r"&#x?[0-9a-fA-F]+;|%[0-9a-fA-F]{2}|"
                     r"\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|"
                     r"\\[0-7]{3}", v):
        return None
    import html as _html
    import urllib.parse as _up
    out = _html.unescape(v)
    out = _up.unquote(out)
    out = re.sub(r"\\x([0-9a-fA-F]{2})",
                 lambda m: chr(int(m.group(1), 16)), out)
    out = re.sub(r"\\u([0-9a-fA-F]{4})",
                 lambda m: chr(int(m.group(1), 16)), out)
    out = re.sub(r"\\([0-7]{3})",
                 lambda m: chr(int(m.group(1), 8)), out)
    return out if out != v else None


# Valor codificado sin comillas (704/793): la captura uq se
# corta en el ';' de la primera entidad (&#88) o en el espacio
# entre tripletas octales, y el fragmento nunca decodifica.
# Se extiende sobre las unidades codificadas contiguas.
_CODIFICADO_RE = re.compile(
    r"(?:&#x[0-9a-fA-F]+;?|&#\d+;?){2,}"
    r"|(?:\\[0-7]{3}[ \t]?){2,}"
    r"|[0-7]{3}(?:[ \t]+[0-7]{3}){3,}")


def _extender_codificado(text, start, end, value):
    """(value, end) extendidos si en start empieza una serie
    de entidades HTML u octal mas larga que lo capturado.
    Tope 512 como la captura uq: sin el, entidades repetidas
    (&#119; x5000) decodificaban el resto en cada match y el
    escaneo era cuadratico."""
    m = _CODIFICADO_RE.match(text, start)
    if not m or m.end() <= end:
        return value, end
    nuevo_end = min(m.end(), start + 512)
    if nuevo_end < m.end():
        semi = text.rfind(";", start, nuevo_end)
        if semi >= start + 10:
            nuevo_end = semi + 1
    while nuevo_end > start and text[nuevo_end - 1] in " \t":
        nuevo_end -= 1
    if nuevo_end <= end:
        return value, end
    return text[start:nuevo_end], nuevo_end


def _assign_is_secret(name, sep, value, quoted):
    sensitive, generic = _sensitive_name(name)
    v0 = (value or "").strip()
    decodificado = _decodificar_valor(v0)
    if decodificado is not None and _is_placeholder(
            decodificado):
        return False  # placeholder codificado = placeholder
    if decodificado is not None:
        if sensitive and len(decodificado) >= 4:
            return True
        if _token_fuerte(decodificado):
            return True
    if not sensitive:
        # Nombre desconocido (idioma no enumerado, 791/704) con
        # valor indistinguible de token en contexto de
        # asignacion/JSON/CLI: default-deny por contexto, no
        # por vocabulario. Id/hash/etag/version y demas
        # explicaciones legitimas conocidas eximen.
        segs0 = [_segment_base(x) for x in _name_segments(name)]
        _exento_final = {
            "id", "uuid", "guid", "hash", "sha", "sha1",
            "sha256", "sha512", "md5", "checksum", "digest",
            "etag", "commit", "revision", "rev", "version",
            "code", "codigo", "ref", "reference", "slug"}
        if segs0 and not all(x in _NOMBRE_EXENTO_TOKEN
                             for x in segs0) \
                and segs0[-1] not in _exento_final \
                and segs0[-1] not in _METADATA_SUFFIXES \
                and _token_fuerte(v0):
            return True
        return False
    # Debil (seed/salt/pepper/nonce/entropy pelados, 791):
    # manda el material, no la palabra: seed=42 y
    # entropy=3.5 pasan, el token/hex/frase bloquea.
    _segs_debil = [_segment_base(x) for x in _name_segments(name)]
    if _segs_debil and any(x in _WEAK_SEGMENTS
                           for x in _segs_debil) and not any(
            x in (_SENSITIVE_SEGMENTS - _WEAK_SEGMENTS
                  - _GENERIC_SEGMENTS)
            for x in _segs_debil):
        if _token_fuerte(v0) or _valor_tipo_secreto(v0, 12):
            return True
        if re.fullmatch(r"[0-9a-fA-F]{16,}", v0) or re.fullmatch(
                r"[A-Z2-7]{16,}", v0):
            return True
        if len(v0) >= 20 and " " in v0 \
                and not _is_placeholder(v0):
            return True
        if quoted and len(v0) >= 16 and any(
                c.isdigit() for c in v0) and any(
                c.isalpha() for c in v0):
            return True
        return False
    v = (value or "").strip()
    low = v.lower()
    if _is_placeholder(v) or low in _KEYWORDS:
        return False
    if not quoted and re.fullmatch(
            r"[a-z]+(?:\(\d+(?:,\d+)?\)?)?", low) and re.sub(
            r"\(.*", "", low) in _TYPE_WORDS:
        return False  # DDL: password VARCHAR(255) (794)
    # Estado, no valor (794): tras ':'/YAML/verbo, "api key:
    # revocada por seguridad" es el estado de la clave. Tras
    # '=' compacto la misma palabra sigue siendo la contrasena
    # debil (password=<redacted>). La exencion vive aqui y no
    # solo en el bucle de asignacion: nombre partido (api+key
    # en _r3_spans) y YAML llegan por esta puerta.
    if not quoted and sep in (":", "yaml", "is", "es", "son",
                               "vale", "becomes", "set to",
                               "equals"):
        palabras = low.split()
        if palabras and palabras[0].strip(".,;:") \
                in _STATUS_WORDS and all(
                    p.strip(".,;:").isalpha()
                    for p in palabras):
            return False
    if not quoted and low in (
            "required", "empty", "missing", "optional",
            "changed", "expired", "obligatoria", "obligatorio",
            "vacia", "vacía", "necesaria", "necesario",
            "importante", "invalid", "incorrect", "correct",
            "wrong", "valid", "weak", "strong"):
        return False  # estado, no valor (password = required)
    segs = [_segment_base(s) for s in _name_segments(name)]
    if _es_clave_publica_ssh(name, v):
        return False
    # Metadato de config legitima (password_label, token_url,
    # auth_provider, session_cookie_name...): ver
    # _metadata_exempt; id de sesion/cookie y valor tipo secreto
    # tras metadato debil siguen bloqueando.
    if _metadata_exempt(segs, v):
        return False
    # Codigos cortos: pin/cvv/cvc/otp y *_code de credencial
    # (access_code=987654, security_code="123") numericos de 3+
    # digitos o valor de 4+. Una referencia no es el codigo.
    if any(s in ("pin", "cvv", "cvc", "otp") for s in segs) \
            or _code_sensitive(segs, "".join(segs)):
        if quoted and re.fullmatch(
                r"[A-Z][A-Z0-9]*(_[A-Z0-9]+)+", v):
            return False  # nombre de variable, no el valor
        if not quoted and not v.isdigit() and (
                "(" in v or _unquoted_es_referencia(v)):
            return False
        return bool(re.fullmatch(r"\d{3,}", v)) or len(v) >= 4
    if generic:
        if sep in ("=compact", "cli", "env", "shell", "yaml",
                   "xml") and _token_compacto(v):
            return True
        # *_key identificador (cache_key="user-123", my_key,
        # primary_key): solo bloquea valor largo tipo secreto;
        # api_key/ssh_key/secret_key no son genericos.
        if len(segs) >= 2:
            # object_key="uploads/2026/photo.jpg", cache_key=
            # "user:123:profile" y primary_key="user_id_123456"
            # son identificadores: solo bloquea el valor
            # compacto tipo secreto (sin ruta ni separadores).
            return ":" not in v and _valor_tipo_secreto(
                v, min_len=16)
        # key="primary" es un identificador; clave=abc123 (corta
        # pero mezcla letra+digito) es credencial y se redacta.
        if len(v) >= 6 and any(c.isdigit() for c in v) \
                and any(c.isalpha() for c in v):
            return True
        if not quoted and len(v) >= 12 and v.isalpha() \
                and v.islower():
            return True  # clave=abcdefghijkl en config
        return len(v) >= 8 and (
            any(c.isdigit() for c in v)
            or (any(c.islower() for c in v)
                and any(c.isupper() for c in v))
            or len(v) >= 16
            or any(not c.isalnum() and c not in "_-" for c in v))
    if quoted:
        # Nombre de variable entre comillas, no el valor:
        # api_key = "API_TOKEN" no bloquea. Solo si TODO el
        # valor son palabras de credencial/entorno sin digitos:
        # "MY_PASSWORD_IS_HUNTER2" y "ADMIN_PASSWORD_2024" son
        # la contrasena, no una referencia.
        if re.fullmatch(r"[A-Z][A-Z0-9]*(_[A-Z0-9]+)+", v):
            partes = v.split("_")
            vocab = {"MY", "THE", "YOUR", "DB", "API", "APP",
                     "AUTH", "ACCESS", "REFRESH", "SESSION",
                     "CLIENT", "SECRET", "PRIVATE", "PASSWORD",
                     "PASSWD", "TOKEN", "KEY", "CREDENTIAL",
                     "CREDENTIALS", "ENV", "PROD", "PRODUCTION",
                     "STAGING", "DEV", "LOCAL", "TEST", "USER",
                     "ADMIN", "MASTER", "SIGNING", "ENCRYPTION",
                     "BEARER", "COOKIE", "JWT", "OTP", "PIN",
                     "AWS", "GCP", "AZURE", "GOOGLE", "GITHUB",
                     "GITLAB", "STRIPE", "TWILIO", "SENDGRID",
                     "SLACK", "DISCORD", "TELEGRAM", "SUPABASE",
                     "FIREBASE", "OPENAI", "ANTHROPIC", "GEMINI",
                     "SMTP", "MAIL", "FTP", "SSH", "GPG", "PGP",
                     "SSL", "TLS", "DATABASE", "POSTGRES",
                     "MYSQL", "REDIS", "MONGO", "MONGODB",
                     "SERVICE", "ACCOUNT", "WEBHOOK", "DEPLOY",
                     "RELEASE", "BUILD", "CI", "CD", "OAUTH",
                     "SAML", "LDAP", "VPN", "WIFI", "WPA"}
            if all(p in vocab for p in partes):
                return False
        min_len = 3 if any(s in ("password", "passwd", "pass",
                                  "passcode", "pwd", "passphrase",
                                  "pin", "cvv", "cvc", "otp")
                           for s in segs) else 4
        return len(v) >= min_len
    # Sin comillas: referencia a codigo no es literal secreto. Con
    # nombre MAYUSCULAS de entorno el valor SI es literal aunque
    # parezca identificador (DB_PASSWORD=sololetraslargas).
    env_name = bool(re.fullmatch(r"[A-Z][A-Z0-9_]{1,79}",
                                 (name or "").strip()))
    if ("(" in v or "[" in v or v.startswith(
            ("os.", "process.", "env.", "getenv", "${", "{{", "$", "@"))
            or low in _TYPE_WORDS):
        return False
    # Contexto literal (YAML en linea propia, ENV/ARG espacio,
    # default shell, flag CLI, atributo XML): el valor sin
    # comillas ES el literal aunque parezca identificador.
    # En asignacion compacta de config (password=<valor> sin
    # espacios) un token compacto tambien es literal; con
    # espacios (password = miPassword) sigue siendo referencia.
    # Valor sin comillas con segmento sensible y otro segmento
    # tipo token (MY_SECRET_Xk9mQ2..., MY_PASSWORD_IS_HUNTER2):
    # es el literal aunque el nombre lleve espacios al rededor
    # del separador; DB_PASSWORD pelado sigue siendo referencia.
    partes_valor = v.split("_")
    if len(partes_valor) >= 2 and any(
            parte.lower() in ("secret", "password", "passwd",
                              "token", "credential",
                              "credentials", "private", "auth")
            for parte in partes_valor) and any(
            (len(parte) >= 4
             and any(c.isdigit() for c in parte)
             and any(c.isalpha() for c in parte))
            or (len(parte) >= 6
                and any(c.islower() for c in parte)
                and any(c.isupper() for c in parte))
            for parte in partes_valor):
        return len(v) >= 8
    literal = sep in ("yaml", "env", "shell", "cli", "xml")
    if not env_name and _unquoted_es_referencia(v) and not literal \
            and not (sep == "=compact" and _token_compacto(v)):
        return False
    if sep == ":" or literal:
        # YAML/config: literal. Tipo anotado (password: String,
        # token: number) no es el valor.
        if low in _TYPE_WORDS or re.fullmatch(
                r"[A-Z][A-Za-z]*\??", v):
            return False
        return len(v) >= 4
    # Codigo ( = / := / => ): identificador pelado = referencia;
    # literal si es env MAYUSCULAS, PIN, o lleva digito/simbolo.
    if env_name:
        return len(v) >= 4
    if v.isdigit():
        return len(v) >= 4
    return len(v) >= 6 and (
        any(c.isdigit() for c in v)
        or any(not c.isalnum() and c not in "_-." for c in v)
        or len(v) >= 16
        or (len(v) >= 10 and any(c.islower() for c in v)
            and any(c.isupper() for c in v))
        # Literal todo-minusculas sin comillas (config/.env),
        # tambien segmento unico de 8-10 y con guion
        # (token=abcdefgh, password=correct-horse): una
        # referencia seria snake/camel/Pascal y ya salio arriba.
        # db_password=correcthorse, api_token=abcdefghijkl. Una
        # referencia seria snake_case/camelCase/PascalCase y ya
        # salio arriba; una palabra pelada larga con nombre
        # sensible compuesto es el valor, no una variable.
        or (v.isalpha() and v.islower() and len(v) >= 8)
        or (len(v) >= 8 and bool(
            re.fullmatch(r"[a-z]+(?:-[a-z]+)+", v)))
        or (sep == "=compact" and _token_compacto(v)))


def _iban_ok(candidate):
    s = re.sub(r"[\s.-]+", "", candidate).upper()
    if not 15 <= len(s) <= 34 or not re.fullmatch(
            r"[A-Z]{2}\d{2}[A-Z0-9]+", s):
        return False
    rearranged = s[4:] + s[:4]
    num = "".join(str(int(c, 36)) if c.isalpha() else c
                  for c in rearranged)
    return int(num) % 97 == 1


def _iban_span(candidate):
    """Longitud del prefijo IBAN valido mas largo, o None.

    En minusculas el regex puede tragar la palabra siguiente como
    grupo extra ("es91 ... 1332 para pagar"): se prueban los
    prefijos por frontera de grupo y solo cuenta el que pasa
    mod-97.
    """
    ends = [len(candidate)]
    ends += [m.start() for m in re.finditer(r"[ .-]", candidate)]
    for end in sorted(set(ends), reverse=True):
        sub = candidate[:end].rstrip(" .-")
        if _iban_ok(sub):
            return len(sub)
    return None


def _label_in(text_low, labels):
    """Etiqueta como palabra, no subcadena (visa en revisar no)."""
    return any(re.search(r"(?<![a-záéíóúñ])" + re.escape(lbl) +
                         r"(?![a-záéíóúñ])", text_low)
               for lbl in labels)


def _card_ok(candidate, line_low=""):
    """Tarjeta solo con Luhn y contexto que la distinga.

    Agrupada de 4 en 4 (espacio/guion/punto/barra), IIN conocido
    (Visa 4, Mastercard 51-55/2221-2720, Amex 34/37, Discover 6)
    o etiqueta de tarjeta/pago en la linea. Un numero compacto
    generico con Luhn valido (pedido, timestamp) no bloquea.
    """
    digits = re.sub(r"\D", "", candidate)
    if not 13 <= len(digits) <= 19 or len(set(digits)) <= 1:
        return False
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
        alt = not alt
    if total % 10 != 0:
        return False
    if re.fullmatch(r"\d{4}(?:[ ./_-]\d{4}){2,3}(?:[ ./_-]\d{1,4})?",
                    candidate) or \
            re.fullmatch(r"\d{4}[ ./_-]\d{6}[ ./_-]\d{5}", candidate):
        return True  # grupos clasicos 4-4-4-4 / Amex 4-6-5
    iin = digits[:1] in "46" or digits[:2] in (
        "34", "37", "51", "52", "53", "54", "55") or \
        2221 <= int(digits[:4]) <= 2720
    if iin and len(digits) in (13, 15, 16, 19):
        return True
    return _label_in(line_low, _CARD_LABELS)


def _dni_valido(candidate):
    """DNI/NIE solo con la letra de control oficial correcta."""
    s = re.sub(r"[ .-]", "", candidate or "").upper()
    m = re.fullmatch(r"(\d{8}|[XYZ]\d{7})([A-Z])", s)
    if not m:
        return False
    body = m.group(1)
    if body[0] in "XYZ":
        body = str("XYZ".index(body[0])) + body[1:]
    return _DNI_LETTERS[int(body) % 23] == m.group(2)


def _email_es_pii(email):
    local, _, domain = email.lower().partition("@")
    if domain == "openssh.com":
        return False  # tipo de clave SSH sk-...@openssh.com
    if domain in _EMAIL_SAFE_DOMAINS or domain.startswith(
            "example.") or domain.endswith(
            (".example", ".test", ".invalid", ".localhost",
             ".example.com", ".test.com")):
        return False
    if local.split("+", 1)[0] in _EMAIL_ROLE_LOCALS:
        return False
    return True


_PEM_BLANK_RE = re.compile(
    r"(?:\\n|\r?\n)[ \t]*(?:\\n|\r?\n)")
_PEM_BODY_RE = re.compile(
    r"(?:\\n|\r?\n)[+\- ]?"
    r"(?:[A-Za-z0-9+/=_-]{1,}(?=[ \t]*(?:\\n|\r?\n|$))"
    r"|[A-Za-z-]+: [^\n]{1,80})")


def _private_key_spans(text):
    """Bloque entero hasta END sin tope de tamano; sin END,
    cabecera + cuerpo base64 con lineas en blanco intermedias
    seguidas de mas cuerpo. Sin copiar el resto del texto por
    linea (eso era cuadratico en claves grandes)."""
    spans = []
    cubierto_hasta = -1
    for m in _PRIVATE_BEGIN_RE.finditer(text):
        if m.start() < cubierto_hasta:
            continue
        end_m = _PRIVATE_END_RE.search(text, m.end())
        if end_m and end_m.start() - m.end() > 200000:
            end_m = None
        if end_m:
            cuerpo = text[m.end():end_m.start()]
            if not all(
                    re.fullmatch(
                        r"[+\- ]?[A-Za-z0-9+/=_\\-]*"
                        r"|[A-Za-z-]+: .*", linea)
                    for linea in cuerpo.splitlines()):
                end_m = None
        if end_m:
            spans.append((m.start(), end_m.end(),
                          "clave-privada"))
            cubierto_hasta = end_m.end()
            continue
        pos = m.end()
        same = re.match(r"[ \t]?[A-Za-z0-9+/=_-]{1,}",
                        text[pos:pos + 10000])
        if same and not text[pos:pos + 1].isspace() or (
                same and re.search(r"\d", same.group(0))):
            pos += same.end()
        while True:
            nxt = _PEM_BODY_RE.match(text, pos)
            if nxt:
                pos = nxt.end()
                continue
            # Linea en blanco seguida de mas cuerpo base64.
            blanco = _PEM_BLANK_RE.match(text, pos)
            if blanco and _PEM_BODY_RE.match(
                    text, blanco.end() - 1):
                pos = blanco.end() - 1
                continue
            break
        if not m.group(0).startswith("-") and pos <= m.end():
            continue  # mencion en prosa sin cuerpo, no la clave
        spans.append((m.start(), pos, "clave-privada"))
        cubierto_hasta = pos
    return spans



# Continuacion de una cadena de literales (seq 352): operador
# + . || (PHP usa punto), tambien con el operador al inicio de la
# linea siguiente o el literal en la siguiente, parentesis
# alrededor de cada parte e implicita ('sec' 'ret', Python).
# Comentario entre literales/operador: "sec" /* nota */ + "ret",
# "sec" + // nota\n "ret", "sec" # nota\n + "ret" no cortan la
# cadena; la segunda parte sigue siendo el secreto.
_COMMENT_RE = (r"(?:(?s:/\*.{0,5000}?\*/)|//[^\n]{0,5000}"
               r"(?:\n|$)|#[^\n]{0,5000}(?:\n|$))")
_CONCAT_NEXT_RE = re.compile(
    r"(?:[ \t]*\)[ \t]*)?"
    r"(?:[ \t]*(?:" + _COMMENT_RE + r"[ \t]*)*"
    r"(?:\+|\|\||\.)[ \t]*(?:" + _COMMENT_RE + r"[ \t]*)*"
    r"(?:\r?\n[ \t]*)?(?:" + _COMMENT_RE + r"[ \t]*)*"
    r"|[ \t]*\r?\n[ \t]*(?:" + _COMMENT_RE + r"[ \t]*)*"
    r"(?:\+|\|\||\.)[ \t]*(?:" + _COMMENT_RE + r"[ \t]*)*"
    r"|[ \t]+(?:" + _COMMENT_RE + r"[ \t]*)*"
    r"|[ \t]*(?:" + _COMMENT_RE + r"[ \t]*)+)"
    r"\(?[ \t]*"
    r"(?:\"(?P<dq>[^\"\n]*)\"|\'(?P<sq>[^\'\n]*)\'"
    r"|`(?P<bq>[^`\n]*)`)")
# Implicita con salto de linea dentro de parentesis:
# password = ('sec'\n 'retvalue123'), tambien con comentarios.
_CONCAT_NL_RE = re.compile(
    r"(?:[ \t]*\r?\n[ \t]*|(?:" + _COMMENT_RE + r"[ \t]*)+)+"
    r"\(?[ \t]*"
    r"(?:\"(?P<dq>[^\"\n]*)\"|\'(?P<sq>[^\'\n]*)\'"
    r"|`(?P<bq>[^`\n]*)`)")
# "sec".concat("retvalue123") y .concat(parte, "retvalue123"):
# los argumentos literales son fragmentos del secreto.
_CONCAT_METHOD_RE = re.compile(r"[ \t]*\.\s*concat\s*\(")


_LITERAL_RE = re.compile(r"\"([^\"\n]*)\"|'([^'\n]*)'|`([^`\n]*)`")


def _concat_chain(text, start, end):
    """Cadena de literales "sec"+"ret..." desde el primer literal.

    Devuelve (valor_combinado, fin_contenido_ultimo_literal). La
    segunda parte de password="sec"+"retvalue123" es tan secreta
    como la primera; tambien si la primera es corta/placeholder
    (password="s"+"ecret123456"). Cubre + . ||, implicita,
    parentesis y operador/literal en la linea siguiente. Solo
    literales: + variable no extiende (la referencia no es el
    valor) y un placeholder puro concatenado sigue exento porque
    el valor combinado es placeholder.
    """
    parts = [text[start:end]]
    pos = end + 1  # tras la comilla de cierre del primer literal
    last_end = end
    # ¿Hay un parentesis abierto antes del primer literal en esta
    # sentencia? Solo entonces la implicita puede saltar de linea
    # sin tragarse el string de la sentencia siguiente.
    before = text[max(0, start - 300):start]
    sentencia = before.rsplit(";", 1)[-1]
    en_parentesis = sentencia.count("(") > sentencia.count(")")
    while True:
        mm = _CONCAT_METHOD_RE.match(text, pos)
        if mm:
            pos2, literales, fin = mm.end(), [], None
            while pos2 < len(text):
                salto = re.match(
                    r"(?:\s|" + _COMMENT_RE + r")+", text[pos2:])
                if salto:
                    pos2 += salto.end()
                lit = _LITERAL_RE.match(text, pos2)
                if lit:
                    literales.append(next(
                        g for g in lit.groups() if g is not None))
                    fin = lit.end(next(
                        i + 1 for i, g in enumerate(lit.groups())
                        if g is not None))
                    pos2 = lit.end()
                elif pos2 < len(text) and text[pos2] == ")":
                    pos2 += 1
                    break
                else:
                    otro = re.match(r"[^,()]+", text[pos2:])
                    if not otro:
                        break
                    pos2 += otro.end()
                salto = re.match(
                    r"(?:\s|" + _COMMENT_RE + r")+", text[pos2:])
                if salto:
                    pos2 += salto.end()
                if pos2 < len(text) and text[pos2] == ",":
                    pos2 += 1
                    continue
                if pos2 < len(text) and text[pos2] == ")":
                    pos2 += 1
                break
            if not literales:
                break
            parts.extend(literales)
            last_end = fin
            pos = pos2
            continue
        m = _CONCAT_NEXT_RE.match(text, pos)
        if not m and en_parentesis:
            m = _CONCAT_NL_RE.match(text, pos)
        if not m:
            break
        # La implicita con solo espacios no debe cruzar a un
        # literal que en realidad es otro argumento/statement:
        # exige que entre comillas no haya coma ni ; (el regex ya
        # no los admite). El hueco puede ser un comentario largo
        # si hay operador; sin operador el regex solo admite
        # espacios/comentarios pegados al literal siguiente.
        if m.end() - pos > 10000:
            break
        group = next(g for g in ("dq", "sq", "bq")
                     if m.group(g) is not None)
        parts.append(m.group(group))
        last_end = m.end(group)
        pos = m.end()
    return "".join(parts), last_end


# ''.join(['sec', 'retvalue123']) y f'sec{parte}retvalue123' en
# asignacion sensible: los fragmentos literales son el secreto
# aunque haya variables entre medias.
_CONCAT_TAIL = (r"(?P<tail>(?:[ \t]*\+[ \t]*"
                r"(?:\"[^\"\n]*\"|'[^'\n]*'|`[^`\n]*`))*)")
_JOIN_ASSIGN_RE = re.compile(
    r"(?<![\w.-])(?P<name>[^\W\d][\w.-]{0,199}?)\s*"
    r"(?:[:=]|:=|=>)\s*"
    r"(?P<sepq>[\"'])(?P<sep>[^\"'\n]{0,8})(?P=sepq)\s*\.\s*join\s*"
    r"\(\s*[\[(]\s*(?P<body>[^\])]{0,500})[\])]\s*\)"
    + _CONCAT_TAIL)
# Join inverso JS/Java: ["sec", "retvalue123"].join("") / .join("-")
_JOIN_INVERSO_RE = re.compile(
    r"(?<![\w.-])(?P<name>[^\W\d][\w.-]{0,199}?)\s*"
    r"(?:[:=]|:=|=>)\s*(?P<open>[\[(])\s*"
    r"(?P<body>[^\])]{0,500})[\])]\s*\.\s*join\s*"
    r"\(\s*(?P<sep>[^)]{0,40})\)" + _CONCAT_TAIL)
_FSTRING_ASSIGN_RES = [
    re.compile(
        r"(?<![\w.-])(?P<name>[^\W\d][\w.-]{0,199}?)\s*"
        r"(?:[:=]|:=|=>)\s*[fF]\""
        r"(?P<body>[^\"\n]{0,500})\"" + _CONCAT_TAIL),
    re.compile(
        r"(?<![\w.-])(?P<name>[^\W\d][\w.-]{0,199}?)\s*"
        r"(?:[:=]|:=|=>)\s*[fF]'"
        r"(?P<body>[^'\n]{0,500})'" + _CONCAT_TAIL),
]
# --- Expresion con nombre sensible (ronda 7, seq 642-656) -----
# Principio: nombre sensible en CUALQUIER contexto de asignacion/
# uso (asignacion, kwarg interior, coleccion, fallback tras
# getenv/env, llamada set/put/add/fetch, CLI, concat/format/join
# con variable entre medias) y los literales de la expresion son
# el secreto. No se parchea forma a forma: se localiza la cabeza
# (nombre sensible + separador/llamada/flag) y se analizan TODOS
# los literales de su expresion; placeholder combinado, metadato
# y clave SSH publica eximen igual que en asignacion simple.
_HEAD_ASSIGN_RE = re.compile(
    r"(?<![\w.-])(?P<q>[\"'`]?)(?P<name>\.?[\w]"
    r"[\w.\\@$\-\u200b-\u200d\ufeff]{0,199}?)"
    r"(?P=q)(?:[ \t]*\([^()\n]{1,40}\))?"
    r"(?:[ \t]*" + _COMMENT_CORTO_RE + r")*"
    r"(?:[ \t]*\r?\n)?[ \t]*"
    r"(?P<sep>(?:<<-|<-|!==|!=|===|==|&&=|\|\|=|\?\?=|\?:=|\.=|&=|\|=|\^=|<<=|>>=|\+=|-=|\*=|\?=|::=|=:|:=|=>|->|⟹|⇒|↦|≔|⩴|~=|<=>|＝|：|⁚|⦂|ː|꞉|։|<<|>>|<=|>=|≫|↠|⇢|⟶|→|≈|≡|≃|≅|≜|···|…|‥|⁂|※|§|¶|\.\.\.?|[:=|/~@#;,\\]|--(?=[ \t])|(?:becomes|set[ \t]+to|vale|son|es|is|equals)(?=[ \t])))"
    r"(?:\s*" + _COMMENT_CORTO_RE + r")*\s*")
_HEAD_BRACKET_RE = re.compile(
    r"\[\s*(?:(?P<q>[\"'`])(?P<name>[^\W\d][\w .\\-\u200b-\u200d\ufeff]{0,199}?)"
    r"(?P=q)|:(?P<name2>[^\W\d][\w.-]{0,199})"
    r"|(?P<name3>[^\W\d][\w.-]{0,199}))\s*\]"
    r"(?:[ \t]*" + _COMMENT_CORTO_RE + r")*[ \t]*"
    r"(?P<sep>(?:<<-|<-|!==|!=|===|==|&&=|\|\|=|\?\?=|\?:=|\.=|&=|\|=|\^=|<<=|>>=|\+=|-=|\*=|\?=|:=|=>|[:=]))\s*")
_HEAD_CALL_RE = re.compile(
    r"(?<![\w.])(?:[^\W\d][\w.]*\s*\.\s*)?"
    r"(?:setdefault|putenv|setenv|getenv|get_env|getOrElse|fetch|"
    r"setItem|setitem|set|put|add|insert|store|append|define|get|"
    r"register|save|write|create|update|upsert|persist|configure|"
    r"assign|bind|seed|provision|inject|setHeader|addHeader|"
    r"set_header|add_header|header)\s*\(\s*"
    r"(?P<q>[\"'])(?P<name>[^\W\d][\w .\\-\u200b-\u200d\ufeff]{0,199}?)(?P=q)"
    r"\s*,\s*")
_HEAD_CALL_KW_RE = re.compile(
    r"\(\s*(?:key|name)\s*=\s*(?P<q>[\"'])"
    r"(?P<name>[^\W\d][\w .\\-\u200b-\u200d\ufeff]{0,199}?)(?P=q)\s*,\s*"
    r"(?:default|value)\s*=\s*"
    r"|\(\s*(?:default|value)\s*=\s*"
    r"(?P<expr0>[^,()]{0,200}?)\s*,\s*(?:key|name)\s*=\s*"
    r"(?P<q2>[\"'])(?P<name2>[^\W\d][\w .\\-\u200b-\u200d\ufeff]{0,199}?)(?P=q2)")
_HEAD_SETATTR_RE = re.compile(
    r"(?<![\w.])(?:[^\W\d][\w.]*\s*\.\s*)?"
    r"(?:setattr|__setattr__)\s*\(\s*[^,()]{1,200}?,\s*"
    r"(?P<q>[\"'])(?P<name>[^\W\d][\w .\\-\u200b-\u200d\ufeff]{0,199}?)(?P=q)"
    r"\s*,\s*")
# Fallback tras acceso a entorno/config con nombre sensible
# literal o atributo, en cualquier lenguaje: os.getenv(...) or,
# process.env.X ||, ENV["X"] ??, PHP getenv(...) ?:/ ??,
# C# Environment.GetEnvironmentVariable(...) ??, Kotlin
# System.getenv(...) ?:, Swift environment["X"] ??,
# PowerShell $env:X ??, Rust env::var("X").unwrap_or(...),
# ternario con chequeo de nulo (Java) y continuacion de linea
# con barra invertida tras el operador. El literal de reserva
# escrito en el codigo es el secreto; sin default no hay span.
_CONT = r"(?:[ \t]*\\[ \t]*\r?\n[ \t]*)?"
_GETTER = (r"(?:(?<![\w.:])[^\W\d][\w.:]{0,80}?(?:getenv|get_env|"
           r"GetEnvironmentVariable|getEnvironmentVariable|"
           r"GetValue|GetSection|env::var(?:_os)?|get|fetch)"
           r"|(?<![\w.:])(?:getenv|get_env|fetch|env::var(?:_os)?)"
           r"|\[Environment\]::GetEnvironmentVariable)")
# Cadena tras el getter antes del literal de reserva: Rust
# .ok()/.map(|v| v) antes de unwrap_or, Scala/Java
# .getOrElse/.orElse/.orElseGet(() -> ...), C# .Value tras
# GetSection(...), y el operador pelado de siempre.
_FALLBACK_TAIL = (
    r"(?:\s*\.\s*Value)?" + _CONT
    + r"(?:\s*(?:\|\||\?\?|\?:|\bor\b|//|\{)"
    r"|\s*(?:\.\s*(?:(?:ok|cloned|as_deref|to_owned)"
    r"\s*\(\s*\)|map\s*\((?:[^()]|\([^()]*\))*\))\s*)*\.\s*"
    r"(?:unwrap_or(?:_else)?|getOrElse|orElseGet|orElse)"
    r"\s*\(\s*(?:\|[^|]*\|\s*|\(\)\s*->\s*)?)"
    + _CONT + r"\s*")
_HEAD_FALLBACK_RE = re.compile(
    r"(?i)" + _GETTER
    + r"\s*(?:<[^<>()]*>)?\s*\(\s*(?P<q>[\"'])"
    r"(?P<name>[^\W\d][\w.-]{0,199}?)"
    r"(?P=q)\s*\)" + _FALLBACK_TAIL
    # Optional.ofNullable(getter("X")).orElse("reserva") y
    # Optional.ofNullable(config.get("x")).orElseGet(...)
    + r"|Optional\.ofNullable\s*\(\s*" + _GETTER
    + r"\s*(?:<[^<>()]*>)?\s*\(\s*(?P<q7>[\"'])"
    r"(?P<name7>[^\W\d][\w .-]{0,199}?)"
    r"(?P=q7)\s*\)\s*\)\s*\.\s*"
    r"(?:orElseGet|orElse|getOrElse)\s*\(\s*"
    r"(?:\(\)\s*->\s*)?"
    r"|\b(?:process\.env|import\.meta\.env|Bun\.env)\."
    r"(?P<name2>[^\W\d][\w]*)\s*(?:\|\||\?\?|\?:)\s*"
    r"|\b[\w.]{0,80}environment\s*\[\s*"
    r"(?P<q3>[\"'])(?P<name3>[^\W\d][\w .-]{0,199}?)"
    r"(?P=q3)\s*\]\s*(?:\|\||\?\?|\?:|\bor\b)\s*"
    r"|\b(?:ENV|os\.environ|environ|process\.env)\s*\[\s*"
    r"(?P<q4>[\"'])(?P<name4>[^\W\d][\w .-]{0,199}?)"
    r"(?P=q4)\s*\]\s*(?:\|\||\?\?|\?:|\bor\b)\s*"
    r"|\$env:(?P<name5>[^\W\d][\w]*)\s*(?:\?\?|\?:)\s*"
    # Indice de entorno/config en otros lenguajes: PHP
    # $_ENV['X'] ?? / $_SERVER['X'] ?:, Perl $ENV{X} //,
    # C# Configuration["X"] ??, Swift environment["X",
    # default: "reserva"] y Julia get(ENV, "X", "reserva").
    # El nombre sensible manda; sin literal no hay span.
    r"|(?:\$_ENV|\$_SERVER|\$ENV|Configuration|config|"
    r"settings|[\w.]{0,80}environment|[\w.]{0,80}env)\s*(?:\[\s*|\{\s*)"
    r"(?P<q8>[\"']?)(?P<name8>[^\W\d][\w .-]{0,199}?)"
    r"(?P=q8)\s*(?:\]\s*(?:\|\||\?\?|\?:|\bor\b|//)\s*"
    r"|\}\s*(?:\|\||//|\?\?)\s*"
    r"|,\s*default\s*:\s*)"
    r"|\bget\s*\(\s*ENV\s*,\s*(?P<q9>[\"'])"
    r"(?P<name9>[^\W\d][\w .-]{0,199}?)"
    r"(?P=q9)\s*,\s*"
    # Ternario con chequeo de nulo: getenv("X") != null ?
    # getenv("X") : "reserva" (y == null ? "reserva" : ...).
    # La expresion abarca ambas ramas; el getter se enmascara
    # y el literal de reserva es el span.
    r"|" + _GETTER
    + r"\s*(?:<[^<>()]*>)?\s*\(\s*(?P<q6>[\"'])"
    r"(?P<name6>[^\W\d][\w .-]{0,199}?)"
    r"(?P=q6)\s*\)\s*(?:!==?|!=|===?|==)\s*"
    r"(?:null|nil|None|undefined)\s*\?\s*")
# Metodo sensible como cabeza (builder/setter): .password("..."),
# user.setPassword("..."), set_password(...), cfg.setApiToken,
# .apiToken(...), withPassword(...). Se filtra en _method_spans:
# prefijo set/with + nombre sensible, o metodo sensible tras
# punto. Un getter sin literal no produce span.
_HEAD_METHOD_RE = re.compile(
    r"(?:(?P<dot>\.|->)\s*|(?<![\w.]))(?P<name>[^\W\d][\w]*)"
    r"\s*\(\s*")
# Bloque HCL/Terraform con nombre sensible en la cabecera:
# variable "password" { default = "..." }, output "api_token"
# { value = "..." }.
_HEAD_HCL_RE = re.compile(
    r"\b(?:variable|output|module)?\s*\"(?P<name>[\w.-]+)\""
    r"\s*\{[^}]{0,2000}?\b(?:default|value)\s*=\s*")
# CLI: --password <valor> / --api-token=<valor>. El -p pelado es
# ambiguo (puerto/pagina) y queda como limite declarado; solo
# en herramientas donde -p ES la contrasena (sshpass/mysql).
# El nombre CLI admite marcas combinantes/escrituras (791:
# --पासवर्ड / --गुप्त-शब्द no casaban: las vocales indicas no
# son \w y el nombre se cortaba antes del valor).
_HEAD_CLI_RE = re.compile(
    r"(?<![\w-])-{1,2}(?P<name>[^\W\d]["
    + _NOMBRE_MARCAS + r"]{1,159})"
    r"(?:[ \t]*=[ \t]*(?:\\[ \t]*\r?\n[ \t]*)?"
    r"|[ \t]+(?:\\[ \t]*\r?\n[ \t]*)?(?!--[A-Za-z]))"
    # Entidades HTML sin comillas (793): el valor generico
    # excluye '&' y ni siquiera casaba --password=&#88;...
    r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'"
    r"|(?:&#x[0-9a-fA-F]+;?|&#\d+;?)+|[^\s;|&]+)")
_HEAD_CLI_P_RE = re.compile(
    r"(?i)\b(?:sshpass|mysql|mysqldump|mariadb|mariadb-dump|"
    r"mongosh|mongo|az\s+login|"
    r"(?:docker|podman)\s+login)\b"
    r"[^\n;]{0,300}?\s-p\s*(?P<value>\"[^\"\n]*\"|'[^'\n]*'"
    r"|[^\s;|&]+)")
# redis-cli -a <valor> es la contrasena (no un puerto).
_HEAD_CLI_A_RE = re.compile(
    r"(?i)\bredis-cli\b[^\n;]{0,300}?\s-a\s*"
    r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s;|&]+)")
# npm config set //registry/:_authToken <valor>, aws configure
# set aws_secret_access_key <valor>: nombre sensible + valor
# por espacio tras el verbo set de la herramienta.
_CLI_SET_RE = re.compile(
    r"(?i)\b(?:npm\s+config\s+set\s+(?:\S*?:)?|"
    r"aws\s+configure\s+set\s+|yarn\s+config\s+set\s+|"
    r"gcloud\s+config\s+set\s+|az\s+config\s+set\s+)"
    r"(?P<name>[^\W\d][" + _NOMBRE_MARCAS + r"]*)\s+"
    r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s;|&]+)")
# htpasswd -b <archivo> <usuario> <valor> (-nb sin archivo).
_HTPASSWD_RE = re.compile(
    r"(?i)\bhtpasswd\s+-(?P<flags>[A-Za-z]+)\s+"
    r"(?:\S+\s+)?\S+\s+"
    r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s;|&]+)")
_GETTER_REF_RE = re.compile(
    r"(?i)(?:(?<![\w.:])[\w.:]{0,80}|\[Environment\]::)"
    r"(?:getenv|get_env|GetEnvironmentVariable|GetValue|"
    r"GetSection|env::var(?:_os)?|get|fetch)"
    r"\s*(?:<[^<>()]*>)?\s*\(\s*"
    r"([\"'])[^\W\d][\w .-]*\1\s*\)"
    r"|\b[\w.]{0,80}environ\s*\[\s*([\"'])[\w .-]+\2\s*\]"
    r"|\b(?:process\.env|import\.meta\.env|Bun\.env)\.[\w]+"
    r"|(?:\$_ENV|\$_SERVER|\$ENV|Configuration|config|"
    r"settings|[\w.]{0,80}environment|[\w.]{0,80}env|ENV)"
    r"\s*(?:\[|\{)\s*([\"'])[\w .-]+\3\s*(?:\]|\})"
    r"|\$ENV\{\s*[^\W\d][\w]*\s*\}"
    r"|\bget\s*\(\s*ENV\s*,\s*([\"'])[\w .-]+\4")


def _expression_end(text, start, cap=20000):
    """Fin de la expresion: coma/;/salto a profundidad 0 (el
    salto continua si la linea acaba en operador o la siguiente
    empieza por operador), cierre que pertenece a fuera, tope.
    Triple comilla se salta entera (multilinea)."""
    depth, i, n = 0, start, min(len(text), start + cap)
    quote = None
    sensibles_cache = {}
    while i < n:
        c = text[i]
        if depth == 0 and not quote and i > start \
                and (c.isalpha() or c == "_") \
                and text[i - 1] in " \t\n=:(,;|&":
            id_m = re.match(r"[^\W\d][\w.-]{2,60}", text[i:n])
            if id_m:
                palabra = id_m.group(0)
                if palabra not in sensibles_cache:
                    sensibles_cache[palabra] = \
                        _sensitive_name(palabra)[0]
                if sensibles_cache[palabra] and re.match(
                        r"[ \t]*(?:[:=](?![=])|\()",
                        text[i + len(palabra):n]):
                    break
        if quote:
            if c == "\\" and quote != "`":
                i += 2
                continue
            if c == quote:
                quote = None
            elif c == "\n" and quote != "`":
                # Cola del literal en la linea siguiente solo
                # si parece fragmento del valor, no codigo.
                cierre = text.find(quote, i + 1,
                                   min(n, i + 5000))
                cola = text[i + 1:cierre] if cierre != -1 else ""
                if cierre == -1 or cola.count("\n") > 20 or \
                        not re.fullmatch(
                            r"[ \t]*[A-Za-z0-9._~+/=-]*"
                            r"(?:\n[ \t]*[A-Za-z0-9._~+/=-]*)*"
                            r"[ \t]*", cola):
                    quote = None
            i += 1
            continue
        if c in "\"'`":
            if text[i:i + 3] == c * 3 and c != "`":
                cierre = text.find(c * 3, i + 3, n)
                i = n if cierre == -1 else cierre + 3
                continue
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and c in ",;":
            break
        elif depth == 0 and c in " \t" and i > start:
            # Siguiente asignacion/flag en la misma linea: la
            # expresion acabo. Sin este corte, N asignaciones
            # repetidas escaneaban el resto cada una (792).
            if re.match(
                    r"[ \t]+(?:--[A-Za-z]|[^\W\d][\w.-]{1,60}"
                    r"[ \t]*=(?![=]))", text[i:n]):
                break
            i += 1
            continue
        elif depth == 0 and c == "\n":
            j = i - 1
            while j >= start and text[j] in " \t\r":
                j -= 1
            before = text[j] if j >= start else ""
            after = text[i + 1:i + 200].lstrip(" \t")
            if before and before in "+.%|\\" \
                    or after[:1] in ("+", ".") \
                    or re.match(r"(?:or\b|\|\||\?\?|\?:)", after):
                i += 1
                continue
            break
        i += 1
    return i


def _literal_spans(text, start, end):
    """[(inicio_contenido, fin_contenido, contenido)] de los
    literales entre comillas/backtick de text[start:end],
    incluida triple comilla multilinea."""
    out, i = [], start
    while i < end:
        c = text[i]
        if text[i:i + 2] == "[[":
            cierre = text.find("]]", i + 2, end)
            if cierre == -1:
                break
            out.append((i + 2, cierre, text[i + 2:cierre]))
            i = cierre + 2
            continue
        if c not in "\"'`":
            i += 1
            continue
        if c != "`" and text[i:i + 3] == c * 3:
            cierre = text.find(c * 3, i + 3, end)
            if cierre == -1:
                break
            out.append((i + 3, cierre, text[i + 3:cierre]))
            i = cierre + 3
            continue
        j = i + 1
        while j < end:
            if text[j] == "\\" and c != "`":
                j += 2
                continue
            if text[j] == c:
                break
            if text[j] == "\n" and c != "`":
                cierre = text.find(c, j + 1, end)
                cola = text[j + 1:cierre] if cierre != -1 else ""
                if cierre == -1 or cola.count("\n") > 20 or \
                        not re.fullmatch(
                            r"[ \t]*[A-Za-z0-9._~+/=-]*"
                            r"(?:\n[ \t]*[A-Za-z0-9._~+/=-]*)*"
                            r"[ \t]*", cola):
                    break
            j += 1
        if j < end and text[j] == c:
            out.append((i + 1, j, text[i + 1:j]))
            i = j + 1
        else:
            i = j + 1
    return out


_NUMERIC_RE = re.compile(
    r"(?:bytes|bytearray)\s*\(\s*\[([\d,\s]{3,})\]"
    r"|map\s*\(\s*chr\s*,\s*\[([\d,\s]{3,})\]"
    r"|((?:chr\(\d+\)\s*\+\s*){2,}chr\(\d+\))")


def _expression_spans(text, name, expr_start, sep="="):
    """Spans de los literales si la expresion tras un nombre
    sensible construye un valor secreto (coleccion, concat con
    variable, format/%, bytes/chr numericos, join con separador
    variable, fallback, llamada con el valor, literal
    multilinea). Placeholder combinado, metadato, SSH publica
    y referencia a getter/entorno eximen. Al superar el tope
    de expresion se redacta el resto de la sentencia
    (fail-closed: el tope no deja la cola en claro)."""
    sensitive, generic = _sensitive_name(name)
    if not sensitive:
        # Nombre desconocido con literal token-fuerte en la
        # expresion (coleccion/concat, 791/704): puerta barata
        # antes de analizar la expresion entera.
        ventana = text[expr_start:expr_start + 240]
        if not any(_token_fuerte(tok) for tok in re.findall(
                r"[A-Za-z0-9._~+/=-]{12,}", ventana)):
            return []
    end = _expression_end(text, expr_start)
    expr = text[expr_start:end]
    if re.match(r"(?i)(?:getpass|input|prompt|raw_input)\s*\(",
                expr.strip()):
        return []
    if (name or "").strip().lower() == "authorization" \
            and re.match(r"(?i)digest\b", expr.strip()):
        return []  # Digest: manda autorizacion-digest
    masked = _GETTER_REF_RE.sub(
        lambda m: " " * (m.end() - m.start()), expr)
    # 648: esquema JSON/OpenAPI asignado a nombre sensible
    # ({"password":{"type":"string","minLength":8}}): los pares
    # de vocabulario de esquema no son el valor. type/format
    # solo se enmascaran con valor de tipo/formato conocido y
    # description/title/$ref solo si no parecen token secreto;
    # default/example/const NO se enmascaran (ahi va el valor).
    def _mask_schema(m):
        clave = m.group(1).lower()
        valor = m.group(2)
        if clave in ("type", "format") and valor.lower() not in (
                _TYPE_WORDS | {"password", "date-time", "date",
                               "email", "uuid", "uri", "byte",
                               "binary", "int32", "int64",
                               "float", "double", "array",
                               # 794: securityScheme OpenAPI
                               # inline con llaves.
                               "apikey", "http", "oauth2",
                               "openidconnect", "mutualtls"}):
            return m.group(0)
        # 794: pares del securityScheme: in/scheme con su
        # vocabulario cerrado y name solo si es nombre de
        # cabecera (X-API-Key), no un valor.
        if clave == "in" and valor.lower() not in (
                "header", "query", "cookie"):
            return m.group(0)
        if clave == "scheme" and valor.lower() not in (
                "basic", "bearer", "digest", "negotiate",
                "ntlm"):
            return m.group(0)
        if clave == "name" and not re.fullmatch(
                r"(?i)x-[a-z0-9-]+|[a-z]+-key|authorization|"
                r"api[-_ ]?key|cookie", valor):
            return m.group(0)
        if _valor_tipo_secreto(valor, min_len=12):
            return m.group(0)
        return " " * (m.end() - m.start())
    masked = re.sub(
        r"[\"']?(type|format|title|description|\$ref|"
        r"\$schema|required|readOnly|writeOnly|nullable|"
        r"deprecated|additionalProperties|in|scheme|name|"
        r"bearerFormat)[\"']?\s*:\s*"
        r"[\"']([^\"'\n]{0,200})[\"']",
        _mask_schema, masked, flags=re.I)
    masked = re.sub(
        r"[\"']?(?:minLength|maxLength|minimum|maximum|"
        r"minItems|maxItems|multipleOf|exclusiveMinimum|"
        r"exclusiveMaximum)[\"']?\s*:\s*[\d.]+",
        lambda m: " " * (m.end() - m.start()), masked)
    parts = []
    for s, e, content in _literal_spans(masked, 0, len(masked)):
        c = re.sub(r"\$\{[^{}]*\}|\{[^{}]*\}", "", content)
        if re.fullmatch(r"[A-Z][A-Z0-9]*(_[A-Z0-9]+)+",
                        c.strip()):
            continue
        parts.append((expr_start + s, expr_start + e, c))
    # Fragmentos numericos: bytes([88,...]), map(chr,[...]),
    # chr(88)+chr(113)+... son el valor construido.
    for m in _NUMERIC_RE.finditer(masked):
        grupo = next(g for g in (1, 2, 3) if m.group(g))
        nums = [int(x) for x in re.findall(r"\d+", m.group(grupo))]
        if len(nums) >= 4 and all(9 <= x <= 0x10FFFF
                                  for x in nums):
            decodificado = "".join(chr(x) for x in nums)
            parts.append((expr_start + m.start(grupo),
                          expr_start + m.end(grupo),
                          decodificado))
    parts.sort()
    if not parts:
        # private_key=[12,34,...] (Solana/ed25519): la lista
        # numerica larga ES el material de clave.
        m_num = re.fullmatch(
            r"\s*[\[(]\s*(\d{1,3}(?:\s*,\s*\d{1,3})+)"
            r"\s*,?\s*[\])]\s*", expr)
        if m_num:
            nums = [int(x) for x in
                    re.findall(r"\d+", m_num.group(1))]
            segs_num = [_segment_base(x)
                        for x in _name_segments(name)]
            if len(nums) >= 16 and all(x <= 255 for x in nums) \
                    and (not generic or len(nums) >= 32) \
                    and not _metadata_exempt(
                        segs_num, "x" * 32):
                return [(expr_start + m_num.start(1),
                         expr_start + m_num.end(1),
                         "secreto-asignado")]
    combined = "".join(c for _s, _e, c in parts)
    if not combined.strip() or _is_placeholder(combined.strip()):
        return []
    segs = [_segment_base(s) for s in _name_segments(name)]
    if _metadata_exempt(segs, combined.strip()) \
            or _es_clave_publica_ssh(name, combined.strip()):
        return []
    if generic and not _assign_is_secret(
            name, sep, combined.strip(), True):
        return []
    # Debil/desconocido: manda _assign_is_secret sobre el
    # combinado (seed="hola" pasa, seed=[token] bloquea).
    _segs_expr = [_segment_base(x) for x in _name_segments(name)]
    if not sensitive or (any(x in _WEAK_SEGMENTS
                             for x in _segs_expr) and not any(
            x in (_SENSITIVE_SEGMENTS - _WEAK_SEGMENTS
                  - _GENERIC_SEGMENTS) for x in _segs_expr)):
        if not _assign_is_secret(name, sep, combined.strip(),
                                 True):
            return []
    if len(combined.strip()) < 3:
        return []
    out = [(s, e, "secreto-asignado")
           for s, e, c in parts if c.strip()]
    if end - expr_start >= 20000 and end < len(text):
        # Tope alcanzado con secreto confirmado: redactar el
        # resto de la sentencia, no solo hasta el tope.
        resto = _expression_end(text, expr_start, cap=200000)
        out.append((expr_start, resto, "secreto-asignado"))
    return out


_CLI_ARGV_RE = re.compile(
    r"([\"'])--(?P<name>[^\W\d][" + _NOMBRE_MARCAS
    + r"]{1,159})\1\s*,\s*"
    r"(?P<q>[\"'])(?P<value>[^\"'\n]*)(?P=q)"
    r"|([\"'])--(?P<name2>[^\W\d][" + _NOMBRE_MARCAS
    + r"]{1,159})="
    r"(?P<value2>[^\"'\n]+)\4")
# Flag con nombre de dos palabras (791): --गुप्त शब्द <valor>,
# --master password <valor>. Ambiguo con flag booleano +
# posicional: solo manda si el nombre compuesto es sensible
# y el valor es material (puerta en _cli_spans).
_CLI_PHRASE_RE = re.compile(
    r"(?<![\w-])-{1,2}(?P<n1>[^\W\d][" + _NOMBRE_MARCAS
    + r"]{0,60})[ \t]+(?P<n2>[^\W\d][" + _NOMBRE_MARCAS
    + r"]{0,60})"
    r"(?:[ \t]*=[ \t]*|[ \t]+)"
    r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'"
    r"|(?:&#x[0-9a-fA-F]+;?|&#\d+;?)+|[^\s;|&]+)")
_CLI_FLAG_VALUE_RE = re.compile(
    r"(?<![\w-])-(?P<flag>[pPawctkK])[ \t]*"
    r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s;|&]+)")
_CLI_TOOL_FLAGS = {
    "p": {"sshpass", "mysql", "mysqldump", "mariadb",
          "mariadb-dump", "mongosh", "mongo", "docker",
          "podman", "7z", "rar", "psexec", "useradd",
          "usermod", "az"},
    "P": {"sqlcmd", "osql", "bcp", "zip", "unzip"},
    "a": {"redis-cli"},
    # ldapsearch -w <valor> y snmpwalk -c <comunidad>: solo
    # en esas herramientas (-w/-c en otras es otra cosa).
    "w": {"ldapsearch", "ldapmodify", "ldapadd", "ldapdelete",
          "ldappasswd", "ldapwhoami"},
    "c": {"snmpwalk", "snmpget", "snmpbulkwalk", "snmpgetnext",
          "snmpset"},
    # 650: doctl auth init -t <token>, openssl enc -k/-K <clave>
    "t": {"doctl"},
    "k": {"openssl"},
    "K": {"openssl"},
}
_CLI_USER_SEP_RE = re.compile(
    r"(?<![\w-])(?:-u|-U|--user)(?:\s*=\s*|\s*)"
    r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s;|&]+)")


def _cli_value_span(m, value, quoted):
    s, e = m.span("value")
    return (s + 1 if quoted else s, e - 1 if quoted else e,
            "secreto-asignado")


def _cli_extend_adjacent(text, end):
    """Comillas adyacentes shell concatenan: --password="a""b"
    y --password=a"b" son un solo valor."""
    pos = end
    while pos < len(text) and text[pos] in "\"'":
        cierre = text.find(text[pos], pos + 1)
        if cierre == -1 or "\n" in text[pos:cierre]:
            break
        pos = cierre + 1
    return pos


def _cli_spans(text):
    """Flag sensible (--password/-password, tambien argv array
    y continuacion de linea), -p/-P/-a de herramientas donde
    ES la contrasena, usuario:clave de curl/etcdctl/lftp/
    smbclient y contextos posicionales (chpasswd, net user,
    schtasks /rp, db2 USING). El valor de un flag sensible es
    literal aunque empiece por guion; un flag booleano previo
    no consume el flag sensible como su valor."""
    out = []
    for m in _HEAD_CLI_RE.finditer(text):
        name = m.group("name")
        if not _sensitive_name(name)[0] and not _token_fuerte(
                m.group("value").strip("\"'")):
            continue
        value = m.group("value")
        quoted = value[:1] in "\"'"
        v = value[1:-1] if quoted and len(value) >= 2 else value
        # Valor que es otro flag conocido no es el secreto;
        # -Zx9... tras flag sensible si lo es.
        if re.fullmatch(r"--[A-Za-z][\w-]*(=[^\s]*)?", v):
            continue
        if _is_placeholder(v):
            continue
        # 793: entidades/octal sin comillas enteros, no el
        # fragmento hasta el ';' o el primer espacio.
        fin = m.end("value")
        if not quoted:
            v, fin = _extender_codificado(
                text, m.start("value"), fin, v)
        if _assign_is_secret(name, "cli", v, quoted):
            s, e, kind = _cli_value_span(m, value, quoted)
            e = max(e, fin)
            e = _cli_extend_adjacent(text, e)
            if quoted:
                e = max(e, m.end("value") - 1)
            out.append((s, e, kind))
    # 791: flag con nombre de dos palabras (--गुप्त शब्द <v>).
    for m in _CLI_PHRASE_RE.finditer(text):
        nombre = m.group("n1") + " " + m.group("n2")
        # Flag de una letra + archivo no es nombre compuesto
        # (curl -c cookies.txt <url>).
        if len(m.group("n1")) < 2 or "." in nombre \
                or not _sensitive_name(nombre)[0]:
            continue
        value = m.group("value")
        quoted = value[:1] in "\"'"
        v = value[1:-1] if quoted and len(value) >= 2 else value
        if re.fullmatch(r"--[A-Za-z][\w-]*(=[^\s]*)?", v) \
                or _is_placeholder(v):
            continue
        fin = m.end("value")
        if not quoted:
            v, fin = _extender_codificado(
                text, m.start("value"), fin, v)
        if _assign_is_secret(nombre, "cli", v, quoted):
            s, e, kind = _cli_value_span(m, value, quoted)
            out.append((s, max(e, fin), kind))
    for m in _CLI_ARGV_RE.finditer(text):
        name = m.group("name") or m.group("name2")
        grupo = "value" if m.group("value") is not None \
            else "value2"
        v = m.group(grupo)
        if _assign_is_secret(name, "cli", v, True):
            s, e = m.span(grupo)
            out.append((s, e, "secreto-asignado"))
    # usuario:clave generico --user y por herramienta -u/-U
    for m in _CLI_USER_SEP_RE.finditer(text):
        value = m.group("value")
        quoted = value[:1] in "\"'"
        v = value[1:-1] if quoted and len(value) >= 2 else value
        antes = text[max(0, m.start() - 300):m.start()].lower()
        herramienta = None
        for tool in ("curl", "wget", "etcdctl", "lftp",
                     "smbclient", "aria2c"):
            if re.search(r"\b" + tool + r"\b[^\n;|&]*$", antes):
                herramienta = tool
        generico = m.group(0).startswith("--user")
        if not herramienta and not generico:
            continue
        sep = None
        for candidato in (":", "%", ","):
            if candidato in v:
                sep = candidato
                break
        if not sep:
            continue
        if sep != ":" and herramienta not in ("lftp",
                                              "smbclient"):
            continue
        usuario, _s, clave = v.partition(sep)
        if not clave or len(clave) < 4 \
                or _is_placeholder(clave):
            continue
        s, e, kind = _cli_value_span(m, value, quoted)
        out.append((s + len(usuario) + 1, e, kind))
    # -p/-P/-a segun herramienta en ventana acotada hacia atras
    # (buscar el flag primero evita el ReDoS herramienta->flag).
    for m in _CLI_FLAG_VALUE_RE.finditer(text):
        flag = m.group("flag")
        # -pValor pegado o -p Valor: el regex captura ambos
        # porque el valor puede empezar tras espacio en el
        # grupo si hay separador; normalizar:
        value = m.group("value")
        quoted = value[:1] in "\"'"
        v = value[1:-1] if quoted and len(value) >= 2 else value
        if v.startswith("-") or _is_placeholder(v) \
                or len(v) < 4:
            continue
        antes = text[max(0, m.start() - 300):m.start()].lower()
        segmento = re.split(r"[;\n|&]", antes)[-1]
        tools = _CLI_TOOL_FLAGS.get(flag, set())
        if not any(re.search(r"\b" + re.escape(tool) + r"\b",
                             segmento) for tool in tools):
            # v14: ./app -p<valor> pegado y tipo token: -p8080
            # (puerto) y -prod no bloquean, el token mixto si.
            if not (flag == "p"
                    and text[m.start():m.start("value")] == "-p"
                    and _valor_tipo_secreto(v, min_len=8)):
                continue
        s, e, kind = _cli_value_span(m, value, quoted)
        out.append((s, e, kind))
    # Forma con espacio: herramienta ... -p valor (el flag
    # pelado lo captura el regex acotado de siempre).
    for regex in (_HEAD_CLI_P_RE, _HEAD_CLI_A_RE):
        for m in regex.finditer(text):
            value = m.group("value")
            quoted = value[:1] in "\"'"
            v = value[1:-1] if quoted and len(value) >= 2 \
                else value
            if v.startswith("-") or _is_placeholder(v) \
                    or len(v) < 4:
                continue
            s, e, kind = _cli_value_span(m, value, quoted)
            out.append((s, e, kind))
    for m in _CLI_SET_RE.finditer(text):
        value = m.group("value")
        quoted = value[:1] in "\"'"
        v = value[1:-1] if quoted and len(value) >= 2 else value
        if _assign_is_secret(m.group("name"), "cli", v, quoted):
            out.append(_cli_value_span(m, value, quoted))
    for m in _HTPASSWD_RE.finditer(text):
        if "b" not in m.group("flags").lower():
            continue
        value = m.group("value")
        quoted = value[:1] in "\"'"
        v = value[1:-1] if quoted and len(value) >= 2 else value
        if _is_placeholder(v) or len(v) < 4:
            continue
        out.append(_cli_value_span(m, value, quoted))
    # openssl passwd -apr1 <valor>: el valor es el ultimo
    # argumento, no la bandera (704).
    for m in re.finditer(
            r"(?i)\bopenssl\s+passwd\b"
            r"(?:[ \t]+-[A-Za-z0-9]+)*[ \t]+"
            r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s;|&]+)",
            text):
        value = m.group("value")
        quoted = value[:1] in "\"'"
        v = value[1:-1] if quoted and len(value) >= 2 else value
        if _is_placeholder(v) or len(v) < 4:
            continue
        out.append(_cli_value_span(m, value, quoted))
    # Herestring con etiqueta en comentario (704):
    # cmd <<< <valor> # password
    for m in re.finditer(
            r"<<<[ \t]*(?P<value>\"[^\"\n]*\"|'[^'\n]*'"
            r"|[^\s;|&]+)[^\n#]*#[^\n]*"
            r"(?i:password|passwd|secret|token|clave|secreto|"
            r"api[_-]?key|credential)", text):
        value = m.group("value")
        quoted = value[:1] in "\"'"
        v = value[1:-1] if quoted and len(value) >= 2 else value
        if _is_placeholder(v) or len(v) < 4:
            continue
        out.append(_cli_value_span(m, value, quoted))
    # consul kv put app/password <valor>: manda la ruta
    # sensible; az keyvault secret set --value <valor> y
    # ::add-mask::<valor> de GitHub Actions.
    for m in re.finditer(
            r"(?i)\bconsul\s+kv\s+put\s+(?:-\S+\s+)*"
            r"(?P<path>[^\s]+)\s+"
            r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s;|&]+)",
            text):
        ruta = m.group("path").replace("/", "_")
        if not _sensitive_name(ruta)[0]:
            continue
        value = m.group("value")
        quoted = value[:1] in "\"'"
        v = value[1:-1] if quoted and len(value) >= 2 else value
        if _assign_is_secret("password", "cli", v, quoted):
            out.append(_cli_value_span(m, value, quoted))
    # ipsec/strongswan: : PSK "<valor>" (comillas o token con
    # digito; "PSK required" es prosa).
    for m in re.finditer(
            r"(?im)(?::[ \t]*|\b)PSK[ \t]+"
            r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s;|&]+)",
            text):
        value = m.group("value")
        quoted = value[:1] in "\"'"
        v = value[1:-1] if quoted and len(value) >= 2 else value
        if _is_placeholder(v) or len(v) < 4:
            continue
        if not quoted and not (
                any(c.isdigit() for c in v)
                or _token_compacto(v)):
            continue
        out.append(_cli_value_span(m, value, quoted))
    # echo <valor> | pass insert <ruta> (printf igual, salvo
    # el formato '%s' que no es el valor).
    for m in re.finditer(
            r"(?i)\b(?:echo|printf)[ \t]+(?:-n[ \t]+)?"
            r"(?:(?:'[^'\n]*%[^'\n]*'|\"[^\"\n]*%[^\"\n]*\""
            r"|%[a-zA-Z])[ \t]+)?"
            r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s;|&]+)"
            r"[ \t]*\|[ \t]*(?:pass|gopass)[ \t]+insert\b",
            text):
        value = m.group("value")
        quoted = value[:1] in "\"'"
        v = value[1:-1] if quoted and len(value) >= 2 else value
        if _is_placeholder(v) or len(v) < 4 or "%" in v:
            continue
        out.append(_cli_value_span(m, value, quoted))
    # Posicionales canonicos.
    for regex in (
            # ::add-mask::<valor>
            re.compile(r"::add-mask::(?P<value>[^\s]+)"),
            # az keyvault secret set ... --value <valor>
            re.compile(
                r"(?i)\baz\s+keyvault\s+secret\s+set\b"
                r"[^\n;]{0,300}?--value(?:\s*=\s*|\s+)"
                r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'"
                r"|[^\s;|&]+)"),
            # echo "alice:valor" | chpasswd
            re.compile(
                r"[A-Za-z0-9._-]{1,64}:(?P<value>[^\s\"'|]{4,200})"
                r"[\"']?\s*\|\s*(?:sudo\s+)?chpasswd\b"),
            # net user alice valor /add
            re.compile(
                r"(?i)\bnet\s+user\s+(?!/)[^\s]+\s+"
                r"(?P<value>(?!/)[^\s;|&]{4,})"
                r"(?:\s+/|\s*$)"),
            # schtasks ... /rp valor
            re.compile(
                r"(?i)\bschtasks\b[^\n;]{0,300}?\s/rp\s+"
                r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s;|&]+)"),
            # db2 CONNECT TO x USER admin USING valor
            re.compile(
                r"(?i)\bconnect\s+to\b[^\n;]{0,200}?\busing\s+"
                r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s;|&]+)")):
        for m in regex.finditer(text):
            value = m.group("value")
            quoted = value[:1] in "\"'"
            v = value[1:-1] if quoted and len(value) >= 2 \
                else value
            if _is_placeholder(v) or len(v) < 4:
                continue
            out.append(_cli_value_span(m, value, quoted))
    # 650: valor por stdin/herestring/process-substitution con
    # contexto de secreto en la linea, y webhook generico.
    _bajo = text.lower()
    for regex, agujas in (
            # echo <v> | gcloud secrets versions add ... - / vault
            (re.compile(
                r"(?i)\b(?:echo|printf)[ \t]+(?:-n[ \t]+)?"
            r"(?:(?:'[^'\n]*%[^'\n]*'|\"[^\"\n]*%[^\"\n]*\""
            r"|%[a-zA-Z])[ \t]+)?"
                r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s;|&]+)"
                r"[ \t]*\|[ \t]*[^\n;]{0,200}"
                r"(?:secrets?\s+versions\s+add|vault\s+kv\s+put|"
                r"secretsmanager\s+put-secret-value|"
                r"secret\s+create|passwd\b[^\n;]*--stdin|"
                r"chpasswd\b|htpasswd\b[^\n;]*\s-i\b)"),
             ("echo", "printf")),
            # gcloud secrets ... --data-file=- <<< <v>
            (re.compile(
                r"(?i)[^\n;]{0,200}(?:secrets?\s+versions\s+add|"
                r"vault\s+kv\s+put|put-secret-value|"
                r"vault-password|password-file)"
                r"[^\n;]{0,200}<<<[ \t]*"
                r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s;|&]+)"),
             ("<<<",)),
            # ansible --vault-password-file <(echo <v>)
            (re.compile(
                r"(?i)--(?:vault-)?password-file[ \t]*=?[ \t]*"
                r"<\(\s*(?:echo|printf)[ \t]+(?:-n[ \t]+)?"
                r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s;)]+)"),
             ("password-file",)),
            # ConvertTo-SecureString "<v>" -AsPlainText (PS)
            (re.compile(
                r"(?i)ConvertTo-SecureString[ \t]+"
                r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s;|&]+)"),
             ("converttosecurestring", "convertto-securestring")),
            # webhook generico /services/.../<token>
            (re.compile(
                r"https?://[^\s/]+(?:/[^\s/]+)*?"
                r"/(?:services|webhook|webhooks|hooks)/"
                r"(?:[A-Za-z0-9_-]+/){0,2}"
                r"(?P<value>[A-Za-z0-9_-]{20,})"),
             ("/services/", "/webhook", "/hooks/"))):
        if not any(a in _bajo for a in agujas):
            continue
        for m in regex.finditer(text):
            value = m.group("value")
            quoted = value[:1] in "\"'"
            v = value[1:-1] if quoted and len(value) >= 2 \
                else value
            if _is_placeholder(v) or len(v) < 4 or "%" in v:
                continue
            if "/services/" in m.group(0) or "/webhook" in \
                    m.group(0) or "/hooks/" in m.group(0):
                if not (any(c.isdigit() for c in v)
                        and any(c.isalpha() for c in v)):
                    continue
            out.append(_cli_value_span(m, value, quoted))
    return out




def _call_args_end(text, start):
    """Indice del ) que cierra la llamada abierta antes de
    start (o fin de expresion si no cierra)."""
    depth, i, quote = 1, start, None
    while i < min(len(text), start + 20000):
        c = text[i]
        if quote:
            if c == "\\" and quote != "`":
                i += 2
                continue
            if c == quote or (c == "\n" and quote != "`"):
                quote = None
        elif c in "\"'`":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return i


def _method_spans(text):
    """Builder/setter con nombre sensible: .password("..."),
    setPassword/set_password/setApiToken/withPassword y
    .apiToken("..."). El literal del argumento es el valor;
    placeholder, metadato y SSH publica eximen como siempre
    via _expression_spans. Getter sin literal: sin span."""
    out = []
    for m in _HEAD_METHOD_RE.finditer(text):
        metodo = m.group("name")
        base = re.sub(r"^(?:set|with)(?=[A-Z_])", "", metodo)
        base = base.lstrip("_")
        if base != metodo:
            nombre = base
        elif m.group("dot"):
            nombre = metodo
        elif metodo.lower() in (
                "login", "signin", "sign_in", "authenticate",
                "pscredential"):
            # login("ana", "<v>"): el secreto es el 2o literal.
            fin = _call_args_end(text, m.end())
            literales = _literal_spans(text, m.end(), fin)
            if len(literales) >= 2:
                partes = literales[1:]
                combinado = "".join(c for _s, _e, c in partes)
                if _assign_is_secret("password", "=",
                                     combinado, True):
                    out.extend((s, e, "secreto-asignado")
                               for s, e, c in partes
                               if c.strip())
            continue
        elif metodo.lower() in (
                "password", "passwd", "passphrase", "passcode",
                "contrasena", "clave", "secreto", "secret",
                "credential", "credentials", "apikey",
                "api_key", "api_token", "access_token"):
            # 652: password("<v>") pelado.
            nombre = metodo
        else:
            continue
        if not _sensitive_name(nombre)[0]:
            continue
        if metodo.lower() == "auth" and m.group("dot"):
            # db.auth("admin", "valor"): el secreto es el
            # segundo literal; cortar en la coma redactaba el
            # usuario y dejaba el valor. Un solo literal con
            # coma detras es el usuario, sin coma es el valor.
            fin = _call_args_end(text, m.end())
            literales = _literal_spans(text, m.end(), fin)
            if len(literales) >= 2:
                partes = literales[1:]
                combinado = "".join(c for _s, _e, c in partes)
                if _assign_is_secret("password", "=", combinado,
                                     True):
                    out.extend((s, e, "secreto-asignado")
                               for s, e, c in partes if c.strip())
                continue
            if len(literales) == 1 and "," in text[
                    literales[0][1]:fin]:
                continue
        out.extend(_expression_spans(text, nombre, m.end()))
    # passwords.push("v") / secrets.append("v"): manda el
    # receptor sensible, no el metodo.
    for m in re.finditer(
            r"(?<![\w.])(?P<recv>[^\W\d][\w.]*)\s*\.\s*"
            r"(?:append|push|add|insert|extend|set|put|store|"
            r"save|update|assign|setValue)\s*\(\s*",
            text):
        receptor = m.group("recv").rsplit(".", 1)[-1]
        if _sensitive_name(receptor)[0]:
            out.extend(_expression_spans(
                text, receptor, m.end()))
    return out


# Contextos de asignacion con valor literal capturado:
# Dockerfile ENV/ARG NOMBRE valor (forma espacio), default de
# expansion shell ${NOMBRE:-valor} / ${NOMBRE:=valor} /
# ${NOMBRE-valor}, SQL WITH PASSWORD '...' / IDENTIFIED BY
# '...', R "..." -> nombre y default HCL sin comillas.
_ENV_SPACE_RE = re.compile(
    r"(?m)^[ \t]*(?:ENV|ARG)[ \t]+(?P<name>[^\W\d][\w.-]*)"
    r"[ \t]+(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s#]+)")
_SHELL_DEFAULT_RE = re.compile(
    r"\$\{(?P<name>[^\W\d][\w.-]*)(?::?[-=+])"
    r"(?P<value>\"[^\"\n}]*\"|'[^'\n}]*'|[^\s}]+)\}")
_SQL_PASSWORD_RE = re.compile(
    r"(?i)\b(?:with\s+(?:encrypted\s+)?password|"
    r"identified\s+(?:with\s+[\w\"]+\s+)?by)\s+"
    r"(?P<q>['\"])(?P<value>(?:[^'\"]|'')+)(?P=q)"
    r"|\b(?:create|alter)\s+(?:user|role)\b[^;\n]{0,500}?"
    r"\bpassword\s+(?P<q2>['\"])(?P<value2>(?:[^'\"]|'')+)(?P=q2)"
    # SET PASSWORD FOR 'admin'@'%' = PASSWORD('valor')
    r"|\bset\s+password\b[^;\n]{0,500}?\bpassword\s*\(\s*"
    r"(?P<q3>['\"])(?P<value3>(?:[^'\"]|'')+)(?P=q3)\s*\)"
    # Oracle: CREATE USER admin IDENTIFIED BY valor (sin
    # comillas); la prosa "identified by email" no casa.
    r"|\b(?:create|alter)\s+(?:user|role)\b[^;\n]{0,500}?"
    r"\bidentified\s+(?:with\s+[\w\"]+\s+)?by\s+"
    r"(?P<value4>(?!password\b|externally\b)[^\s;'\"]+)")
_R_ARROW_RE = re.compile(
    r"(?P<q>[\"'])(?P<value>[^\"\n]{0,500})(?P=q)"
    r"\s*-{1,2}>\s*(?P<name>[^\W\d][\w.-]*)")
_NETRC_RE = re.compile(
    r"(?im)^[ \t]*(?:machine[ \t]+\S+|default)\b[^\n]*?"
    r"\b(?P<name>password)[ \t]+"
    r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s#]+)")
_FISH_SET_RE = re.compile(
    r"(?m)^[ \t]*set[ \t]+(?:-[A-Za-z]+[ \t]+|--[a-z-]+[ \t]+)*"
    r"(?P<name>[^\W\d][\w.-]*)[ \t]+"
    r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s#;]+)")
_LISP_DEF_RE = re.compile(
    r"\(\s*(?:def|defvar|defparameter|defonce|setf|setq)\s+"
    r"(?P<name>[^\W\d][\w.-]*)\s+"
    r"(?P<value>\"[^\"\n]*\"|'[^'\n]*')")
_REQUIREPASS_RE = re.compile(
    r"(?im)(?:^[ \t]*|\bCONFIG[ \t]+SET[ \t]+)"
    r"(?P<name>requirepass)[ \t]+"
    r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s#;]+)")
_SERVICE_AUTH_RE = re.compile(
    r"(?im)^[ \t]*(?:redis-cli\b[^\n]{0,300}?\s)?AUTH[ \t]+"
    r"(?:(?P<user>[^\s\"']+)[ \t]+)?"
    r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s#;]+)[ \t]*$")
_RABBITMQ_RE = re.compile(
    r"(?i)\brabbitmqctl\s+(?:add_user|change_password)\s+"
    r"\S+\s+(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s;|&]+)")
_HCL_DEFAULT_UQ_RE = re.compile(
    r"\b(?:variable|output|module)?\s*\"(?P<name>[\w.-]+)\""
    r"\s*\{[^}]{0,2000}?\b(?:default|value)\s*=\s*"
    r"(?P<value>[^\s\"'}]+)")


# Contextos por espacio/DSL: el verbo o la forma canonica
# manda, el nombre sensible decide.
_VERB_SPACE_RE = re.compile(
    r"(?im)^[ \t]*(?:SetEnv|fastcgi_param|setx|setenv)[ \t]+"
    r"(?P<name>[^\W\d][\w.-]*)[ \t]+"
    r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s#;]+)")
_SPACE_NAME_RE = re.compile(
    r"(?im)^[ \t]*(?P<name>masterauth|rootpw|olcRootPW)"
    r"[ \t:]+(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s#;]+)")
_CMAKE_SET_RE = re.compile(
    r"\bset\s*\(\s*(?P<name>[^\W\d][\w.-]*)[ \t]+"
    r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s)#;]+)")
_MAP_PAIR_RE = re.compile(
    r"(?P<q>[\"'])(?P<name>[^\W\d][\w .-]*)(?P=q)"
    r"\s*(?:to|->)\s*"
    r"(?P<value>\"[^\"\n]*\"|'[^'\n]*')")
_BRACE_PAIR_RE = re.compile(
    r"\{\s*:?(?P<name>[^\W\d][\w.-]*)[\s,]+"
    r"(?P<value>\"[^\"\n]*\"|'[^'\n]*')\s*\}")
_NETRC_MULTI_RE = re.compile(
    r"(?im)^[ \t]*(?:machine[ \t]+\S+|default)[ \t]*\n"
    r"(?:[ \t]*(?:login|account|macdef)\b[^\n]*\n"
    r"|[ \t]+[^\n]*\n){0,5}?"
    r"[ \t]*(?P<name>password)[ \t]+"
    r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s#]+)")
_MULTIPART_RE = re.compile(
    r"(?i)\bname\s*=\s*[\"'](?P<name>[^\W\d][\w .-]*)[\"']"
    r"[^\n]*(?:\r?\n[^\n]*){0,4}?\r?\n\r?\n"
    r"(?P<value>[^\r\n]+)")
_REDIS_ACL_RE = re.compile(
    r"(?im)^[ \t]*user[ \t]+\S+[ \t]+on[ \t]+"
    r"(?:[^\n]*?[ \t])?>(?P<value>[^\s#;]+)")
_DSL_SPACE_RE = re.compile(
    r"(?m)^[ \t]*(?P<name>[^\W\d][\w.-]*)[ \t]+"
    r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'|[^\s#;]+)[ \t]*;?[ \t]*$")
_SQL_EXTRA_RES = [
    re.compile(
        r"(?i)\bpragma\s+rekey\s*=\s*"
        r"(?P<value>'(?:[^']|'')+'|\"[^\"]+\")"),
    re.compile(
        r"(?i)\battach\b[^\n;]{0,200}?\bkey\s+"
        r"(?P<value>'(?:[^']|'')+'|\"[^\"]+\")"),
    re.compile(
        r"(?i)\bsp_password\b\s+(?:null|'[^']*'|\"[^\"]*\")"
        r"\s*,\s*(?P<value>'(?:[^']|'')+'|\"[^\"]+\")"),
]


def _context_spans(text):
    """ENV/ARG espacio, default shell, SQL, R -> y HCL: el
    nombre sensible manda y el valor capturado es literal
    (referencia ${...}/$VAR y placeholder eximen)."""
    out = []
    for regex, sep in ((_ENV_SPACE_RE, "env"),
                       (_SHELL_DEFAULT_RE, "shell"),
                       (_NETRC_RE, "env"),
                       (_FISH_SET_RE, "env"),
                       (_LISP_DEF_RE, "env"),
                       (_REQUIREPASS_RE, "env"),
                       (_VERB_SPACE_RE, "env"),
                       (_SPACE_NAME_RE, "env"),
                       (_CMAKE_SET_RE, "env"),
                       (_MAP_PAIR_RE, "env"),
                       (_BRACE_PAIR_RE, "env"),
                       (_NETRC_MULTI_RE, "env"),
                       (_HCL_DEFAULT_UQ_RE, "env")):
        for m in regex.finditer(text):
            value = m.group("value")
            quoted = value[:1] in "\"'"
            v = value[1:-1] if quoted and len(value) >= 2 else value
            if _assign_is_secret(m.group("name"), sep, v, quoted):
                s, e = m.span("value")
                out.append((s + 1 if quoted else s,
                            e - 1 if quoted else e,
                            "secreto-asignado"))
    for m in _SQL_PASSWORD_RE.finditer(text):
        grupo = next(g for g in ("value", "value2", "value3",
                                 "value4")
                     if m.group(g) is not None)
        v = m.group(grupo)
        if _assign_is_secret("password", "env", v,
                             grupo != "value4"):
            s, e = m.span(grupo)
            out.append((s, e, "secreto-asignado"))
    for regex in (_SERVICE_AUTH_RE, _RABBITMQ_RE):
        for m in regex.finditer(text):
            value = m.group("value")
            quoted = value[:1] in "\"'"
            v = value[1:-1] if quoted and len(value) >= 2 \
                else value
            # AUTH sin valor / AUTH required / AUTH failed son
            # estado, no credencial (un solo argumento).
            if regex is _SERVICE_AUTH_RE \
                    and not m.group("user") and (
                        v.lower() in _PROSA_NO_VALOR or v.lower()
                        in ("failed", "failure", "ok", "success",
                            "error", "denied", "enabled",
                            "disabled", "mode", "type")):
                continue
            if _assign_is_secret("password", "env", v, quoted):
                s, e = m.span("value")
                out.append((s + 1 if quoted else s,
                            e - 1 if quoted else e,
                            "secreto-asignado"))
    for m in _DSL_SPACE_RE.finditer(text):
        value = m.group("value")
        quoted = value[:1] in "\"'"
        v = value[1:-1] if quoted and len(value) >= 2 else value
        # Forma espacio generica (.properties/Gradle): solo si
        # el valor parece literal, no prosa ("password
        # required" no bloquea).
        if v.lower() in _PROSA_NO_VALOR or not (
                quoted or _token_compacto(v)
                or any(c.isdigit() for c in v)
                or len(v) >= 12):
            continue
        if _assign_is_secret(m.group("name"), "env", v, quoted):
            s, e = m.span("value")
            out.append((s + 1 if quoted else s,
                        e - 1 if quoted else e,
                        "secreto-asignado"))
    for m in _MULTIPART_RE.finditer(text):
        v = m.group("value").strip()
        if _assign_is_secret(m.group("name"), "env", v, True):
            s = m.start("value") + m.group("value").index(v)
            out.append((s, s + len(v), "secreto-asignado"))
    for m in _REDIS_ACL_RE.finditer(text):
        v = m.group("value")
        if _assign_is_secret("password", "env", v, False):
            s, e = m.span("value")
            out.append((s, e, "secreto-asignado"))
    for regex in _SQL_EXTRA_RES:
        for m in regex.finditer(text):
            value = m.group("value")
            v = value[1:-1]
            if _assign_is_secret("password", "env", v, True):
                s, e = m.span("value")
                out.append((s + 1, e - 1, "secreto-asignado"))
    for m in _R_ARROW_RE.finditer(text):
        if _assign_is_secret(m.group("name"), "env",
                             m.group("value"), True):
            s, e = m.span("value")
            out.append((s, e, "secreto-asignado"))
    return out


# Asignacion interior tras ; " ' = : ? & : el match exterior
# (connectionString="Server=db;Password=...", --from-literal=
# password=..., -var="password=...") consumia el literal y el
# nombre sensible interior nunca se escaneaba. Esta pasada es
# independiente de los matches exteriores; la fusion de spans
# deduplica. Solo redacta el valor interior.
_INNER_ASSIGN_RE = re.compile(
    # 789: tras prefijo de log (note:/host app:/x|/user=ana|)
    # el match exterior consumia la asignacion interior. Esta
    # pasada independiente la caza tras cualquier delimitador
    # que no sea parte del nombre (inicio de token).
    r"(?<![\w.-])(?P<name>[^\W\d][\w.-]{0,80}?)"
    r"(?P<pre>[ \t]*)(?P<sep>[:=])(?P<post>[ \t]*)"
    r"(?P<value>\"[^\"\n]*\"|'[^'\n]*'"
    r"|\{[^\s\"'{}]{1,500}\}|[^\s;\"',|)\]}<>]+)")


def _inner_assign_spans(text):
    out = []
    pos = 0
    while pos < len(text):
        m = _INNER_ASSIGN_RE.search(text, pos)
        if not m:
            break
        value = m.group("value")
        quoted = value[:1] in "\"'"
        v = value[1:-1] if quoted and len(value) >= 2 else value
        secreto = not (
            m.group("sep") == ":" and v.lower() in _STATUS_WORDS
            and re.match(r"[ \t]+[^\W\d]",
                         text[m.end("value"):])) and \
            _assign_is_secret(
                m.group("name"),
                "=compact" if m.group("sep") == "="
                and not m.group("pre")
                and not m.group("post") else m.group("sep"),
                v, quoted)
        if secreto:
            s, e = m.span("value")
            out.append((s + 1 if quoted else s,
                        e - 1 if quoted else e,
                        "secreto-asignado"))
            pos = m.end()
        elif any(c in v for c in ";|="):
            # El match exterior (connectionString="...;Password=
            # <v>", note: password=<v>) no debe consumir la
            # asignacion interior: reentrar tras su inicio.
            pos = m.start() + 1
        else:
            pos = m.end()
    return out


# XML nombre/valor como contenido: <string name="api_token">
# valor</string>, <entry key="password">valor</entry>,
# <secret><value>valor</value></secret>, .NET <setting
# name="password"><value>valor</value></setting> y plist
# <key>apiToken</key><string>valor</string>. La etiqueta key
# pelada es el nombre (CFBundleIdentifier), no el valor.
_XML_NAME_CONTENT_RE = re.compile(
    r"<(?P<tag>[A-Za-z][\w.-]*)\b[^>]*?"
    r"\b(?:name|key)\s*=\s*(?P<q>[\"'])"
    r"(?P<name>[^\W\d][\w .-]*)(?P=q)[^>]*>\s*"
    r"(?P<value>[^<]{1,500}?)\s*</(?P=tag)>", re.I)
_XML_VALUE_CHILD_RE = re.compile(
    r"<(?P<tag>[A-Za-z][\w.-]*)\b(?P<attrs>[^>]*)>\s*"
    r"<value>\s*(?P<value>[^<]{1,500}?)\s*</value>", re.I)
_XML_PLIST_RE = re.compile(
    r"<key>\s*(?P<name>[^<]{1,80}?)\s*</key>\s*"
    r"<(?:string|data)>\s*(?P<value>[^<]{1,500}?)"
    r"\s*</(?:string|data)>", re.I)
_XML_ATTR_NAME_RE = re.compile(
    r"\b(?:name|key)\s*=\s*([\"'])([^\W\d][\w .-]*)\1", re.I)


def _xml_content_spans(text):
    out = []
    for m in _XML_NAME_CONTENT_RE.finditer(text):
        if _assign_is_secret(m.group("name"), "xml",
                             m.group("value").strip(), True):
            out.append((m.start("value"), m.end("value"),
                        "secreto-asignado"))
    for m in _XML_VALUE_CHILD_RE.finditer(text):
        attr = _XML_ATTR_NAME_RE.search(m.group("attrs"))
        nombre = attr.group(2) if attr else m.group("tag")
        if _assign_is_secret(nombre, "xml",
                             m.group("value").strip(), True):
            out.append((m.start("value"), m.end("value"),
                        "secreto-asignado"))
    for m in _XML_PLIST_RE.finditer(text):
        if _assign_is_secret(m.group("name").strip(), "xml",
                             m.group("value").strip(), True):
            out.append((m.start("value"), m.end("value"),
                        "secreto-asignado"))
    return out


# SQL INSERT: la columna sensible manda sobre su VALUES
# posicional (INSERT INTO users (username,password) VALUES
# ('admin','valor')) y el par (key,value) con nombre sensible
# en el primer literal. Sin columna sensible no hay span.
_SQL_INSERT_RE = re.compile(
    r"(?is)\binsert\s+into\s+[\w.\"]+\s*"
    r"\((?P<cols>[^()]*)\)\s*values\s*"
    r"(?P<rows>(?:\([^()]*(?:\([^()]*\)[^()]*)*\)\s*,?\s*)+)")


def _split_top(texto):
    """[(inicio, fin)] de trozos separados por coma a
    profundidad 0 y fuera de comillas."""
    out, depth, quote, ini = [], 0, None, 0
    for i, c in enumerate(texto):
        if quote:
            if c == quote:
                quote = None
        elif c in "\"'":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            out.append((ini, i))
            ini = i + 1
    out.append((ini, len(texto)))
    return out


def _sql_valor_spans(base, crudo):
    """[(s,e,contenido,quoted)] de un valor SQL: literal,
    CONCAT('a','b'), dollar-quoting $$v$$, N'v', numero."""
    valor = crudo.strip()
    if not valor:
        return []
    desplazamiento = crudo.index(valor)
    ini = base + desplazamiento
    m = re.match(r"\$[A-Za-z_]?\w*\$", valor)
    if m and valor.endswith(m.group(0)) \
            and len(valor) > 2 * len(m.group(0)):
        contenido = valor[len(m.group(0)):-len(m.group(0))]
        return [(ini + len(m.group(0)),
                 ini + len(m.group(0)) + len(contenido),
                 contenido, True)]
    literales = []
    for lm in re.finditer(
            r"'(?:[^']|'')*'|\"(?:[^\"]|\"\")*\"", valor):
        contenido = lm.group(0)[1:-1]
        literales.append((ini + lm.start() + 1,
                          ini + lm.end() - 1, contenido, True))
    if literales:
        return literales
    return [(ini, ini + len(valor), valor, False)]


def _sql_map_cols(cols, valores, out):
    """valores: lista por posicion de _sql_valor_spans."""
    for idx, col in enumerate(cols):
        if idx >= len(valores) or not valores[idx]:
            continue
        combinado = "".join(c for _s, _e, c, _q
                            in valores[idx])
        quoted = any(q for _s, _e, _c, q in valores[idx])
        if _assign_is_secret(col, "=", combinado, quoted):
            out.extend((s, e, "secreto-asignado")
                       for s, e, c, _q in valores[idx]
                       if c.strip())
    # Par (key,value)/(name,value) y al reves (value,key):
    # el nombre sensible va en un literal y el valor en otro.
    if len(cols) >= 2 and len(valores) >= 2:
        for idx_nombre, idx_valor in ((0, 1), (1, 0)):
            if cols[idx_nombre].lower() not in ("key", "name") \
                    or cols[idx_valor].lower() != "value":
                continue
            if not valores[idx_nombre] \
                    or not valores[idx_valor]:
                continue
            nombre = "".join(c for _s, _e, c, _q
                             in valores[idx_nombre])
            combinado = "".join(c for _s, _e, c, _q
                                in valores[idx_valor])
            if _assign_is_secret(nombre, "=", combinado, True):
                out.extend((s, e, "secreto-asignado")
                           for s, e, c, _q
                           in valores[idx_valor] if c.strip())


def _sql_insert_spans(text):
    out = []
    for m in _SQL_INSERT_RE.finditer(text):
        cols = [c.strip().strip("\"'`[]").rsplit(".", 1)[-1]
                for c in m.group("cols").split(",")]
        rows, base = m.group("rows"), m.start("rows")
        for ini, fin in _split_top(rows):
            trozo = rows[ini:fin].strip()
            if not (trozo.startswith("(")
                    and trozo.endswith(")")):
                continue
            cuerpo_ini = ini + rows[ini:fin].index("(") + 1
            cuerpo = rows[cuerpo_ini:ini + rows[ini:fin]
                          .rindex(")")]
            valores = [_sql_valor_spans(base + cuerpo_ini + vi,
                                        cuerpo[vi:vf])
                       for vi, vf in _split_top(cuerpo)]
            _sql_map_cols(cols, valores, out)
    # INSERT ... SELECT 'admin', 'v' [FROM ...]
    for m in re.finditer(
            r"(?is)\binsert\s+into\s+[\w.\"]+\s*"
            r"\((?P<cols>[^()]*)\)\s*select\s+"
            r"(?P<vals>.+?)(?:\bfrom\b|;|$)", text):
        cols = [c.strip().strip("\"'`[]").rsplit(".", 1)[-1]
                for c in m.group("cols").split(",")]
        vals, base = m.group("vals"), m.start("vals")
        valores = [_sql_valor_spans(base + vi, vals[vi:vf])
                   for vi, vf in _split_top(vals)]
        _sql_map_cols(cols, valores, out)
    return out


def _sql_copy_spans(text):
    """COPY t (cols) FROM STDIN; filas TSV/CSV hasta \\. :
    la columna sensible manda en cada fila (dump pg_dump)."""
    out = []
    for m in re.finditer(
            r"(?im)^[ \t]*copy\s+[\w.\"]+\s*"
            r"\((?P<cols>[^()]*)\)\s+from\s+stdin[^\n]*\n",
            text):
        cols = [c.strip().strip("\"'`[]").rsplit(".", 1)[-1]
                for c in m.group("cols").split(",")]
        sensibles = [i for i, c in enumerate(cols)
                     if _sensitive_name(c)[0]]
        if not sensibles:
            continue
        pos = m.end()
        while pos < len(text):
            fin = text.find("\n", pos)
            if fin == -1:
                fin = len(text)
            linea = text[pos:fin]
            if linea.strip() in ("\\.", ""):
                break
            sep = "\t" if "\t" in linea else ","
            campos = linea.split(sep)
            desplazamiento = 0
            for idx, campo in enumerate(campos):
                if idx in sensibles and _assign_is_secret(
                        cols[idx], "=", campo.strip(), True):
                    ini = pos + desplazamiento \
                        + (len(campo) - len(campo.lstrip()))
                    out.append((ini, ini + len(campo.strip()),
                                "secreto-asignado"))
                desplazamiento += len(campo) + 1
            pos = fin + 1
    return out



_YAML_KEY_RE = re.compile(
    r"^(?P<indent>[ \t]*)(?:(?P<item>-)\s+)?"
    r"(?P<q>[\"']?)(?P<name>\.?[^\W\d][\w.-]*)(?P=q)"
    r"\s*:\s*(?P<value>.*)$")
_YAML_ITEM_RE = re.compile(r"^(?P<indent>[ \t]*)-\s+(?P<value>.*)$")


def _yaml_valor_span(base, content, valor, nombre):
    """Span del valor YAML (con/sin comillas) si es secreto
    bajo nombre sensible; valor ya recortado de comentario."""
    v = valor.strip().rstrip(",")
    if not v:
        return None
    ini = content.find(v)
    quoted = len(v) >= 2 and v[0] in "\"'" and v[-1] == v[0]
    texto = v[1:-1] if quoted else v
    if not quoted and len(texto.split()) > 1 and texto.split(
            )[0].lower().strip(".,;:") in _STATUS_WORDS:
        return None  # estado con prosa, no passphrase (794)
    if not _assign_is_secret(nombre, "yaml", texto, quoted):
        return None
    s = base + ini + (1 if quoted else 0)
    return (s, s + len(texto), "secreto-asignado")


def _yaml_anchor_spans(text):
    """Anchor definido bajo clave no sensible pero usado bajo
    nombre sensible (o anchor de nombre sensible): el literal
    de la definicion es el secreto."""
    definiciones = {}
    usos_sensibles = set()
    offset = 0
    for raw in text.splitlines(True):
        linea = raw.rstrip("\r\n")
        base = offset
        offset += len(raw)
        m = re.search(r"&([\w-]+)[ \t]+(.+?)[ \t]*$", linea)
        if m:
            valor = m.group(2).strip()
            if valor and valor[0] not in "[{|>":
                definiciones[m.group(1)] = (
                    base + m.start(2), valor)
        km = _YAML_KEY_RE.match(linea)
        if km and _sensitive_name(km.group("name"))[0]:
            for alias in re.finditer(r"\*([\w-]+)",
                                     km.group("value")):
                usos_sensibles.add(alias.group(1))
    out = []
    for anchor, (ini, valor) in definiciones.items():
        if anchor not in usos_sensibles \
                and not _sensitive_name(anchor)[0]:
            continue
        v = valor.strip("\"'")
        if _assign_is_secret("password", "yaml", v, True):
            desplazamiento = valor.index(v) if v in valor else 0
            out.append((ini + desplazamiento,
                        ini + desplazamiento + len(v),
                        "secreto-asignado"))
    return out


_YAML_CHILD_NO_SECRET = {
    "username", "user", "login", "email", "host", "port",
    "url", "endpoint", "name", "key", "id", "type",
    "namespace", "labels", "annotations", "metadata",
    "kind", "apiversion",
}


def _yaml_spans(text):
    """YAML/config por lineas: la estructura manda.

    - Padre sensible: hijos genericos (value/data/primary),
      items, escalar plano y bloque |/> heredan sensibilidad;
      hijos metadato/usuario no.
    - kind: Secret: todo valor bajo data/stringData/binaryData
      es secreto sea cual sea la clave hija.
    - Par name/value en el mismo item, sin limite de lineas
      (comentarios/campos intermedios no lo rompen).
    - Flow [/{ multilinea, escalar plano/comillas multilinea
      (la cola tras el salto tambien se redacta) y bloque tras
      tag (!!binary |, !vault |).
    - Anchor usado bajo nombre sensible: ver
      _yaml_anchor_spans."""
    out = list(_yaml_anchor_spans(text))
    stack = []
    pend_name = None
    pend_value = None
    pend_complex = None
    kind_secret = False
    flow = None       # [nombre, cierre]
    cont = None       # [indent_clave, nombre, comilla_o_None]
    offset = 0
    for idx, raw in enumerate(text.splitlines(True)):
        linea = raw.rstrip("\r\n")
        base = offset
        offset += len(raw)
        content = linea
        if content.startswith("+") \
                and not content.startswith("++"):
            content = content[1:]
            base += 1
        if not content.strip() \
                or content.lstrip().startswith("#"):
            continue
        if content.strip() == "---":
            stack, pend_name, pend_value = [], None, None
            pend_complex = None
            kind_secret, flow, cont = False, None, None
            continue
        if re.match(r"kind\s*:\s*Secret\b", content.strip()):
            kind_secret = True
        # Clave compleja YAML: "? password" y en la linea
        # siguiente ": <valor>" (o todo en una linea).
        cm = re.match(
            r"[ \t]*\?[ \t]+(?:[\"'](?P<qname>[^\"']+)[\"']"
            r"|(?P<name>[^\W\d][\w.-]*))[ \t]*$",
            content)
        if cm:
            pend_complex = cm.group("qname") or cm.group("name")
            continue
        cm2 = re.match(
            r"[ \t]*\?[ \t]+(?:[\"'](?P<qname>[^\"']+)[\"']"
            r"|(?P<name>[^\W\d][\w.-]*))[ \t]*:[ \t]*"
            r"(?P<value>.+?)[ \t]*$",
            content)
        if cm2:
            nombre_c = cm2.group("qname") or cm2.group("name")
            span = _yaml_valor_span(
                base, content, cm2.group("value"), nombre_c)
            if span:
                out.append(span)
            pend_complex = None
            continue
        if pend_complex:
            vm = re.match(
                r"[ \t]*:[ \t]*(?P<value>.+?)[ \t]*$",
                content)
            if vm:
                span = _yaml_valor_span(
                    base, content, vm.group("value"),
                    pend_complex)
                if span:
                    out.append(span)
                pend_complex = None
                continue
            pend_complex = None
        indent = len(content) - len(content.lstrip(" \t"))
        item_m = _YAML_ITEM_RE.match(content)
        key_m = _YAML_KEY_RE.match(content)
        es_item = bool(item_m)
        if content.strip() in ("}", "]", "},", "],") \
                and not flow:
            pend_name = pend_value = None
            cont = None
            continue
        while stack and (indent < stack[-1][0] or (
                indent == stack[-1][0] and not es_item)):
            stack.pop()

        def padre_efectivo():
            for _i, n, _b in reversed(stack):
                if _sensitive_name(n)[0]:
                    return n
                if kind_secret and n.lower() in (
                        "data", "stringdata", "binarydata"):
                    return "password"
            return None

        padre = padre_efectivo()
        bloque = bool(stack and stack[-1][2]
                      and indent > stack[-1][0])
        # Continuacion de flow multilinea.
        if flow:
            cierre = flow[1]
            cuerpo = content
            fin_flow = cierre in cuerpo
            if fin_flow:
                cuerpo = cuerpo[:cuerpo.index(cierre)]
            for im in re.finditer(r"[^,\[\]{}]+", cuerpo):
                trozo = im.group(0).strip()
                if not trozo:
                    continue
                if ":" in trozo and cierre == "}":
                    trozo = trozo.split(":", 1)[1].strip()
                span = _yaml_valor_span(base, content, trozo,
                                        flow[0])
                if span:
                    out.append(span)
            if fin_flow:
                flow = None
            continue
        # Continuacion de escalar plano/comillas multilinea.
        if cont and indent > cont[0] and not es_item:
            trozo = content.strip()
            if cont[2]:
                if cont[2] in trozo:
                    trozo = trozo[:trozo.index(cont[2])]
                    if trozo.strip():
                        span = _yaml_valor_span(
                            base, content, trozo.strip(),
                            cont[1])
                        if span:
                            out.append(span)
                    cont = None
                    continue
            span = _yaml_valor_span(base, content, trozo,
                                    cont[1])
            if span:
                out.append(span)
            continue
        if cont and indent <= cont[0]:
            cont = None
        if key_m and not (bloque and not es_item):
            nombre = key_m.group("name")
            valor = key_m.group("value").strip()
            if valor and valor[0] not in "\"'[{|>":
                valor = valor.split(" #", 1)[0].strip()
            if nombre.lower() in ("authorization",
                                  "proxy-authorization",
                                  "cookie", "set-cookie"):
                continue
            if valor.startswith(("=", ":=")) or re.match(
                    r"[^\W\d][\w<>\[\]?.,]*\s*=", valor):
                continue
            if key_m.group("item"):
                pend_name = pend_value = None
            # Anchor y tag (!!str, !!binary, !vault) delante.
            while True:
                m_pref = re.match(
                    r"(?:&[\w-]+|!(?:![\w-]+|[\w-]+))"
                    r"(?:[ \t]+(.*))?$", valor)
                if not m_pref:
                    break
                valor = (m_pref.group(1) or "").strip()
            if not valor:
                stack.append((indent, nombre, False))
                continue
            if re.fullmatch(r"[|>][+-]?\d?", valor):
                stack.append((indent, nombre, True))
                continue
            if valor[0] in "[{":
                cierre = "]" if valor[0] == "[" else "}"
                cuerpo = valor[1:]
                if cierre in cuerpo:
                    cuerpo = cuerpo[:cuerpo.index(cierre)]
                else:
                    flow = [nombre if _sensitive_name(
                        nombre)[0] else (padre or nombre),
                        cierre]
                for im in re.finditer(r"[^,\[\]{}]+", cuerpo):
                    trozo = im.group(0).strip()
                    if ":" in trozo and valor[0] == "{":
                        trozo = trozo.split(":", 1)[1].strip()
                    span = _yaml_valor_span(
                        base, content, trozo,
                        nombre if _sensitive_name(nombre)[0]
                        else (padre or nombre))
                    if span:
                        out.append(span)
                continue
            limpio = valor.strip("\"'").rstrip(",")
            if nombre.lower() in ("name", "key"):
                if pend_value \
                        and _sensitive_name(limpio)[0]:
                    span = _yaml_valor_span(
                        pend_value[3], pend_value[4],
                        pend_value[5], limpio)
                    if span:
                        out.append(span)
                    pend_value = None
                pend_name = (indent, limpio, idx) \
                    if _sensitive_name(limpio)[0] else None
                continue
            if nombre.lower() == "value" and pend_name:
                span = _yaml_valor_span(
                    base, content, valor, pend_name[1])
                if span:
                    out.append(span)
                pend_name = None
                continue
            if nombre.lower() == "value":
                pend_value = (indent, None, idx, base,
                              content, valor)
                # value bajo padre sensible tambien manda.
                if padre:
                    span = _yaml_valor_span(
                        base, content, valor, padre)
                    if span:
                        out.append(span)
                continue
            span = _yaml_valor_span(base, content, valor, nombre)
            nombre_span = nombre
            # 794: securityScheme YAML bajo padre sensible
            # (ApiKeyAuth): in/scheme con vocabulario cerrado
            # son el esquema, no el valor heredado.
            _esquema_hijo = nombre.lower() in ("in", "scheme") \
                and valor.strip("\"'").lower() in (
                    "header", "query", "cookie", "basic",
                    "bearer", "digest", "negotiate", "ntlm")
            if not span and padre and not _esquema_hijo \
                    and nombre.lower() not in \
                    _YAML_CHILD_NO_SECRET and nombre.lower() \
                    not in _METADATA_SUFFIXES:
                span = _yaml_valor_span(
                    base, content, valor, padre)
                nombre_span = padre
            if span:
                out.append(span)
                # Escalar que puede seguir en la linea
                # siguiente indentada (plano o comilla sin
                # cerrar): la cola es parte del valor.
                if valor[0] in "\"'" and (
                        len(valor) < 2
                        or valor[-1] != valor[0]):
                    cont = [indent, nombre_span, valor[0]]
                elif valor[0] not in "[{|>&*!":
                    cont = [indent, nombre_span, None]
            continue
        if es_item:
            pend_name = pend_value = None
            valor = item_m.group("value").strip()
            # 649: lista compose `secrets: - db_password`: el
            # item es el NOMBRE del secreto (referencia), no su
            # valor; un token con digito/mixto si es el valor.
            if padre and re.fullmatch(
                    r"[a-z][a-z0-9]*(?:[_-][a-z0-9]+)+", valor) \
                    and _sensitive_name(valor)[0]:
                continue
            if padre and not _YAML_KEY_RE.match(
                    " " * (indent + 2) + valor):
                span = _yaml_valor_span(
                    base, content, valor, padre)
                if span:
                    out.append(span)
            continue
        if bloque and (padre or _sensitive_name(
                stack[-1][1])[0]):
            nombre_bloque = stack[-1][1] if _sensitive_name(
                stack[-1][1])[0] else padre
            span = _yaml_valor_span(
                base, content, content.strip(), nombre_bloque)
            if span:
                out.append(span)
        elif padre and stack and indent > stack[-1][0]:
            span = _yaml_valor_span(
                base, content, content.strip(), padre)
            if span:
                out.append(span)
    return out



# --- Cabeceras multi-valor, comparacion, unpack, heredoc ---
_COOKIE_ATTRS = {"path", "domain", "expires", "max-age",
                 "samesite", "secure", "httponly", "priority",
                 "partitioned", "version", "comment"}


def _header_spans(text):
    """Cookie/Set-Cookie: TODOS los pares nombre=valor de la
    cabecera (salvo atributos conocidos); Digest/Signature:
    todos los response/cnonce/signature. Un solo span por
    cabecera dejaba el segundo secreto en claro."""
    out = []
    for m in re.finditer(
            r"(?im)^[ \t]*(?:set-)?cookie[ \t]*:[ \t]*([^\n]*)",
            text):
        base = m.start(1)
        for par in re.finditer(
                r"([A-Za-z0-9._~-]+)\s*=\s*([^;\s]+)",
                m.group(1)):
            nombre, valor = par.group(1), par.group(2)
            if nombre.lower() in _COOKIE_ATTRS:
                continue
            v = valor.strip("\"'")
            if _is_placeholder(v):
                continue
            if len(v) >= 12 or (
                    _sensitive_name(nombre)[0]
                    and len(v) >= 4):
                out.append((base + par.start(2),
                            base + par.end(2), "cookie"))
    for m in re.finditer(
            r"(?im)^[ \t]*authorization[ \t]*:[ \t]*"
            r"(?:digest|signature)\b([^\n]*)", text):
        base = m.start(1)
        for par in re.finditer(
                r"\b(response|cnonce|signature)\s*=\s*"
                r"\"?([A-Za-z0-9._~+/=!\-]{4,})",
                m.group(1), re.I):
            if not _is_placeholder(par.group(2)):
                out.append((base + par.start(2),
                            base + par.end(2),
                            "autorizacion-digest"))
    return out


_COMPARE_METHOD_RE = re.compile(
    r"(?<![\w.])(?P<name>[\w.$]+)\s*\.\s*"
    r"(?:equals|equalsIgnoreCase|contentEquals|compareTo)"
    r"\s*\(\s*")
_COMPARE_FUNC_RE = re.compile(
    r"\b(?:strcmp|strncmp|strcasecmp|strncasecmp|"
    r"timingSafeEqual|compare_digest)\s*\(\s*")
_IN_LIST_RE = re.compile(
    r"(?<![\w.])(?P<name>[\w.$]+)\s+(?:not\s+)?in\s*[\[({]")


def _compare_spans(text):
    """El literal comparado con un nombre sensible es el mismo
    secreto: password.equals("v"), strcmp(password, "v"),
    password in ["v"]."""
    out = []
    for m in _COMPARE_METHOD_RE.finditer(text):
        nombre = m.group("name").rsplit(".", 1)[-1]
        out.extend(_expression_spans(text, nombre, m.end()))
    for m in _COMPARE_FUNC_RE.finditer(text):
        fin = _call_args_end(text, m.end())
        cuerpo = text[m.end():fin]
        args = _split_top(cuerpo)
        nombres = []
        for ini, fin_a in args:
            arg = cuerpo[ini:fin_a].strip()
            if re.fullmatch(r"[\w.$]+", arg):
                nombres.append(arg.rsplit(".", 1)[-1])
        sensible = next((n for n in nombres
                         if _sensitive_name(n)[0]), None)
        if not sensible:
            continue
        for ini, fin_a in args:
            arg = cuerpo[ini:fin_a]
            if re.fullmatch(r"\s*[\w.$]+\s*", arg):
                continue
            out.extend(_expression_spans(
                text, sensible, m.end() + ini))
    for m in _IN_LIST_RE.finditer(text):
        nombre = m.group("name").rsplit(".", 1)[-1]
        out.extend(_expression_spans(text, nombre, m.end()))
    return out


_UNPACK_RE = re.compile(
    r"(?m)^[ \t]*(?:(?:const|let|var|final)\s+)?"
    r"(?P<open>[\[(])?[ \t]*"
    r"(?P<names>[^\W\d][\w.]*(?:[ \t]*,[ \t]*"
    r"[^\W\d][\w.]*)*)"
    r"[ \t]*(?(open)[\])])[ \t]*=(?!=)[ \t]*")


def _unpack_spans(text):
    """(user, password) = ("admin", "v") y user, password =
    "admin", "v": el literal en la posicion del nombre
    sensible es el secreto."""
    out = []
    for m in _UNPACK_RE.finditer(text):
        nombres = [n.strip() for n in
                   m.group("names").split(",")]
        if not m.group("open") and len(nombres) < 2:
            continue
        if not any(_sensitive_name(n)[0] for n in nombres):
            continue
        resto = text[m.end():]
        if resto.lstrip()[:1] in "[(":
            fin = m.end() + _call_args_end(
                text, m.end() + resto.index(
                    resto.lstrip()[:1]) + 1) + 1
        else:
            fin = m.end() + len(resto.split("\n", 1)[0]
                                .split(";", 1)[0])
        cuerpo = text[m.end():fin].strip()
        base = m.end() + (len(text[m.end():fin])
                          - len(text[m.end():fin].lstrip()))
        if len(cuerpo) >= 2 and cuerpo[0] in "[(" \
                and cuerpo[-1] in "])":
            # Solo desenvolver si el cierre casa con la apertura
            profundidad = 0
            envuelve = True
            for i, c in enumerate(cuerpo):
                if c in "[(":
                    profundidad += 1
                elif c in "])":
                    profundidad -= 1
                    if profundidad == 0 and i < len(cuerpo) - 1:
                        envuelve = False
            if envuelve:
                cuerpo = cuerpo[1:-1]
                base += 1
        valores = _split_top(cuerpo)
        for idx, nombre in enumerate(nombres):
            if idx >= len(valores) \
                    or not _sensitive_name(nombre)[0]:
                continue
            ini, fin_v = valores[idx]
            out.extend(_expression_spans(
                text, nombre, base + ini))
            # Valor sin comillas en su posicion.
            trozo = cuerpo[ini:fin_v].strip()
            if trozo and trozo[0] not in "\"'`" and \
                    _assign_is_secret(nombre, "=", trozo,
                                      False):
                desplazamiento = cuerpo[ini:fin_v].index(trozo)
                out.append((base + ini + desplazamiento,
                            base + ini + desplazamiento
                            + len(trozo), "secreto-asignado"))
    return out


_HEREDOC_RE = re.compile(
    r"<<<[-~]?[ \t]*[\"']?(?P<tag1>[A-Za-z_]\w*)[\"']?"
    r"|<<[-~][ \t]*[\"']?(?P<tag2>[A-Za-z_]\w*)[\"']?"
    r"|<<[ \t]*[\"'](?P<tag3>[A-Za-z_]\w*)[\"']"
    r"|\$\([ \t]*cat[ \t]+<<[-~]?[ \t]*[\"']?"
    r"(?P<tag4>[A-Za-z_]\w*)[\"']?"
    r"|<<[-]?[ \t]*[\"']?(?P<tag5>[A-Za-z_]\w*)[\"']?")


def _heredoc_spans(text):
    """Heredoc tras nombre sensible (Ruby/PHP/bash): el cuerpo
    hasta el delimitador es el valor."""
    out = []
    for m in _HEREDOC_RE.finditer(text):
        tag = next(g for g in ("tag1", "tag2", "tag3", "tag4", "tag5")
                   if m.group(g))
        tag = m.group(tag)
        antes = text[max(0, m.start() - 200):m.start()]
        linea = antes.rsplit("\n", 1)[-1]
        nombre_m = re.search(
            r"([^\W\d][\w.-]*)\s*(?:=|:|=>)\s*[^=]*$", linea)
        if not nombre_m:
            continue
        nombre = nombre_m.group(1)
        if not _sensitive_name(nombre)[0]:
            continue
        cuerpo_ini = text.find("\n", m.end())
        if cuerpo_ini == -1:
            continue
        cuerpo_ini += 1
        pos = cuerpo_ini
        while pos < len(text):
            fin_linea = text.find("\n", pos)
            if fin_linea == -1:
                fin_linea = len(text)
            if re.fullmatch(re.escape(tag) + r"[;),]*",
                            text[pos:fin_linea].strip()):
                cuerpo = text[cuerpo_ini:pos]
                if cuerpo.strip() and not _is_placeholder(
                        cuerpo.strip()) and \
                        not _metadata_exempt(
                            [_segment_base(s) for s in
                             _name_segments(nombre)],
                            cuerpo.strip()):
                    out.append((cuerpo_ini,
                                cuerpo_ini + len(
                                    cuerpo.rstrip("\n")),
                                "secreto-asignado"))
                break
            pos = fin_linea + 1
            if pos - cuerpo_ini > 100000:
                break
    return out


def _bracket_concat_spans(text):
    """cfg["pass" + "word"] = "v": el nombre concatenado
    manda igual que el literal."""
    out = []
    patron = re.compile(
        r"\[\s*((?:\"[^\"\n]*\"|'[^'\n]*')"
        r"(?:\s*\+\s*(?:\"[^\"\n]*\"|'[^'\n]*'))+)\s*\]"
        r"\s*(?:<<-|<-|:=|=>|\+=|=)\s*")
    for m in patron.finditer(text):
        partes = [next(g for g in lit.groups()
                       if g is not None)
                  for lit in _LITERAL_RE.finditer(m.group(1))]
        nombre = "".join(partes)
        out.extend(_expression_spans(text, nombre, m.end()))
    return out



_XML_ATTR_PARSE_RE = re.compile(
    r"([A-Za-z_][\w:.-]*)\s*=\s*"
    r"(?:\"([^\"]*)\"|'([^']*)'|([^\s/>]+))")
_XML_VALUE_ATTRS = {"value", "content", "select", "default",
                    "text"}
_XML_NAME_ATTRS = {"key", "name", "id"}


def _xml_tag_spans(text):
    """Etiquetas XML/HTML parseadas por atributos (multilinea,
    cualquier orden/comilla): etiqueta sensible con atributo
    de valor, key/name/id sensible con value/content/select/
    default/text, type=password con value, y atributo de
    nombre sensible. El hueco entre atributos ya no rompe."""
    out = []
    pos = 0
    while True:
        ini = text.find("<", pos)
        if ini == -1:
            break
        fin = text.find(">", ini, ini + 10001)
        if fin == -1:
            if text.find(">", ini) == -1:
                break
            pos = ini + 1
            continue
        pos = fin + 1
        tag_m = re.match(r"<([A-Za-z][\w:.-]*)", text[ini:fin])
        if not tag_m:
            continue
        tag = tag_m.group(1).rsplit(":", 1)[-1]
        attrs = []
        for am in _XML_ATTR_PARSE_RE.finditer(
                text, ini + tag_m.end(), fin):
            valor = next(g for g in am.groups()[1:]
                         if g is not None)
            grupo = next(i + 2 for i, g in
                         enumerate(am.groups()[1:])
                         if g is not None)
            attrs.append((am.group(1).rsplit(":", 1)[-1].lower(),
                          valor, am.span(grupo)))
        nombre_clave = next(
            (v for n, v, _s in attrs if n in _XML_NAME_ATTRS),
            None)
        es_password = any(
            n == "type" and v.strip().lower() == "password"
            for n, v, _s in attrs)
        for nombre_attr, valor, (s, e) in attrs:
            v = valor.strip()
            # select="'v'" (XSLT): desenvolver comillas.
            if len(v) >= 2 and v[0] in "\"'" and v[-1] == v[0]:
                desplazamiento = valor.index(v)
                s, e, v = s + desplazamiento + 1, \
                    s + desplazamiento + len(v) - 1, v[1:-1]
            candidato = None
            if nombre_attr in _XML_VALUE_ATTRS:
                if es_password:
                    candidato = "password"
                elif nombre_clave and _sensitive_name(
                        nombre_clave)[0]:
                    candidato = nombre_clave
                elif _sensitive_name(tag)[0]:
                    candidato = tag
            elif _sensitive_name(nombre_attr)[0]:
                candidato = nombre_attr
            if candidato and _assign_is_secret(
                    candidato, "xml", v, True):
                out.append((s, e, "secreto-asignado"))
        # Etiqueta sensible con hijo/comentario/CDATA: todo el
        # contenido hasta su cierre es el valor.
        if tag.lower() != "key" and _sensitive_name(tag)[0] \
                and not text[ini:fin].rstrip().endswith("/"):
            cierre = re.search(
                r"</(?:[A-Za-z][\w.-]*:)?" + re.escape(tag)
                + r"\s*>", text[fin + 1:fin + 20001], re.I)
            if cierre:
                cuerpo = text[fin + 1:fin + 1 + cierre.start()]
                texto = re.sub(r"<!--.*?-->|<!\[CDATA\[|\]\]>"
                               r"|<[^>]*>", "", cuerpo,
                               flags=re.S).strip()
                if texto and _assign_is_secret(
                        tag, "xml", texto, True):
                    out.append((fin + 1,
                                fin + 1 + cierre.start(),
                                "secreto-asignado"))
    return out




def _long_name_spans(text):
    """Nombre de mas de 200 caracteres con tallo sensible: el
    tope de las regex principales no lo deja pasar."""
    out = []
    patron = re.compile(
        r"(?<![\w.-])(?:[\"'](?P<qname>[\w .-]{201,2000})[\"']"
        r"|(?P<name>[\w.-]{201,2000}))"
        r"\s*(?:<<-|<-|:=|=>|==|!=|[:=])\s*")
    for m in patron.finditer(text):
        nombre = m.group("qname") or m.group("name")
        if _sensitive_name(nombre)[0]:
            out.extend(_expression_spans(text, nombre,
                                         m.end()))
    return out


# --- R2: tablas, JWK, nombre codificado, auto-propiedad ---
def _celdas_tabla(linea, sep):
    """[(ini, fin, texto, quoted)] de una fila CSV/TSV/MD.

    Comillas dobles protegen el separador (CSV entrecomillado);
    en Markdown se pelan los pipes de los extremos. ini/fin
    apuntan al contenido ya recortado (sin comillas)."""
    if sep == "|":
        ini = 0
        while ini < len(linea) and linea[ini] in " \t":
            ini += 1
        if ini < len(linea) and linea[ini] == "|":
            ini += 1
        fin = len(linea)
        while fin > ini and linea[fin - 1] in " \t":
            fin -= 1
        if fin > ini and linea[fin - 1] == "|" \
                and (fin < 2 or linea[fin - 2] != "\\"):
            fin -= 1
        trozos = []
        pos = ini
        for i in range(ini, fin):
            if linea[i] == "|" and linea[i - 1] != "\\":
                trozos.append((pos, i))
                pos = i + 1
        trozos.append((pos, fin))
    else:
        trozos = []
        pos, i, en_comillas = 0, 0, False
        while i < len(linea):
            c = linea[i]
            if c == '"':
                if en_comillas and linea[i + 1:i + 2] == '"':
                    i += 2
                    continue
                en_comillas = not en_comillas
            elif c == sep and not en_comillas:
                trozos.append((pos, i))
                pos = i + 1
            i += 1
        trozos.append((pos, len(linea)))
    celdas = []
    for ini, fin in trozos:
        crudo = linea[ini:fin]
        texto = crudo.strip()
        if not texto:
            celdas.append((ini, ini, "", False))
            continue
        desplazamiento = crudo.index(texto)
        quoted = len(texto) >= 2 and texto[0] in "\"'" \
            and texto[-1] == texto[0]
        if quoted:
            celdas.append((ini + desplazamiento + 1,
                           ini + desplazamiento + len(texto) - 1,
                           texto[1:-1], True))
        else:
            celdas.append((ini + desplazamiento,
                           ini + desplazamiento + len(texto),
                           texto, False))
    return celdas


def _tabla_spans(text):
    """CSV/TSV/Markdown con cabecera sensible: la columna
    manda sobre cada fila (user,password / ana,<valor>).
    Cabecera = celdas tipo identificador con al menos una
    sensible; las filas siguen hasta linea en blanco, sin
    separador u otra cabecera. Metadato (password_hint) y
    placeholder eximen via _assign_is_secret."""
    out = []
    lineas = text.splitlines(True)
    bases = []
    offset = 0
    for raw in lineas:
        bases.append(offset)
        offset += len(raw)
    i = 0
    while i < len(lineas):
        linea = lineas[i].rstrip("\r\n")
        i += 1
        if len(linea) > 2000 or not linea.strip():
            continue
        sep = next((c for c in (",", ";", "\t", "|")
                    if c in linea), None)
        if not sep:
            # Tabla de ancho fijo / CSV por espacios:
            # cabecera de identificadores separados por 2+
            # espacios (o 1 con columna usuario/id conocida)
            # con una columna sensible; filas con las mismas
            # columnas por posicion.
            celdas_a = [(m.start(), m.end(), m.group(0), False)
                        for m in re.finditer(
                            r"\S+(?: \S+)*?(?=[ \t]{2,}|$)",
                            linea.strip())]
            # posiciones reales sobre la linea sin recortar
            desplazamiento = len(linea) - len(linea.lstrip())
            celdas_a = [(s + desplazamiento, e + desplazamiento,
                         texto, q)
                        for s, e, texto, q in celdas_a]
            if len(celdas_a) < 2 and re.fullmatch(
                    r"[A-Za-z_][\w.-]*(?: [A-Za-z_][\w.-]*)+",
                    linea.strip()):
                celdas_a = [(m.start(), m.end(), m.group(0),
                             False)
                            for m in re.finditer(r"\S+", linea)]
                nombres_a = [x[2] for x in celdas_a]
                if not any(n.lower() in (
                        "user", "usuario", "name", "nombre",
                        "id", "email", "username")
                        for n in nombres_a):
                    continue
            nombres_a = [x[2].strip("`*_ ") for x in celdas_a]
            if len(celdas_a) < 2 or not all(
                    re.fullmatch(r"[A-Za-z_][\w .-]{0,60}", n)
                    for n in nombres_a if n):
                continue
            sensibles_a = [idx for idx, n in enumerate(nombres_a)
                           if n and _sensitive_name(n)[0]]
            if not sensibles_a:
                continue
            j = i
            while j < len(lineas):
                fila = lineas[j].rstrip("\r\n")
                if not fila.strip() or re.fullmatch(
                        r"[+\-= ]+", fila.strip()):
                    break
                celdas_f = [(m.start(), m.end(), m.group(0),
                             False)
                            for m in re.finditer(
                                r"\S+(?: \S+)*?(?=[ \t]{2,}|$)",
                                fila.strip())]
                desp_f = len(fila) - len(fila.lstrip())
                if len(celdas_f) < len(celdas_a):
                    celdas_f = [(m.start() - desp_f,
                                 m.end() - desp_f, m.group(0),
                                 False)
                                for m in re.finditer(
                                    r"\S+", fila.strip())]
                if len(celdas_f) < len(celdas_a):
                    break
                for idx in sensibles_a:
                    s, e, valor, _q = celdas_f[idx]
                    valor = valor.strip("\"'")
                    if valor and _assign_is_secret(
                            nombres_a[idx], "env", valor, False):
                        ini = bases[j] + desp_f + s
                        desplazamiento_v = celdas_f[idx][2].find(
                            valor)
                        out.append(
                            (ini + desplazamiento_v,
                             ini + desplazamiento_v + len(valor),
                             "secreto-asignado"))
                j += 1
            if j > i:
                i = j
            continue
        celdas = _celdas_tabla(linea, sep)
        if len(celdas) < 2 and sep != "|":
            continue
        nombres = [texto.strip("`*_ ") for _s, _e, texto, _q
                   in celdas]
        if not all(re.fullmatch(r"[A-Za-z_][\w .-]{0,60}", n)
                   for n in nombres if n):
            continue
        sensibles = [idx for idx, n in enumerate(nombres)
                     if n and _sensitive_name(n)[0]]
        if not sensibles:
            continue
        j = i
        while j < len(lineas):
            fila = lineas[j].rstrip("\r\n")
            # Borde RST grid +---+---+ : se salta como el
            # separador Markdown.
            if re.fullmatch(r"[+\-= ]+", fila.strip()) \
                    and "+" in fila:
                j += 1
                continue
            if not fila.strip() or sep not in fila:
                break
            celdas_fila = _celdas_tabla(fila, sep)
            # Separador Markdown |---|---|: se salta.
            if sep == "|" and all(
                    re.fullmatch(r":?-{2,}:?", texto.strip())
                    for _s, _e, texto, _q in celdas_fila
                    if texto.strip()):
                j += 1
                continue
            # Otra cabecera: la procesa el bucle exterior.
            nombres_fila = [t.strip("`*_ ")
                            for _s, _e, t, _q in celdas_fila]
            if all(re.fullmatch(r"[A-Za-z_][\w .-]{0,60}", n)
                   for n in nombres_fila if n) and any(
                    _sensitive_name(n)[0]
                    for n in nombres_fila if n) and any(
                    n.lower() in ("user", "usuario", "name",
                                  "nombre", "id", "email",
                                  "username")
                    for n in nombres_fila):
                break
            for idx in sensibles:
                if idx >= len(celdas_fila):
                    continue
                s, e, valor, quoted = celdas_fila[idx]
                if valor and _assign_is_secret(
                        nombres[idx], "env", valor, quoted):
                    out.append((bases[j] + s, bases[j] + e,
                                "secreto-asignado"))
            j += 1
        if j > i:
            i = j
    return out


def _jwk_spans(text):
    """JWK privado: con kty en el objeto, los miembros
    d/k/p/q/dp/dq/qi son material privado (n/e/x/y publicos
    no). Sin kty, una clave "d" pelada no manda."""
    out = []
    for m in re.finditer(r"[\"']kty[\"']\s*:", text):
        ini = text.rfind("{", 0, m.start())
        if ini == -1 or m.start() - ini > 5000:
            continue
        profundidad, fin = 0, min(len(text), ini + 5000)
        for i in range(ini, fin):
            if text[i] == "{":
                profundidad += 1
            elif text[i] == "}":
                profundidad -= 1
                if profundidad == 0:
                    fin = i + 1
                    break
        cuerpo = text[ini:fin]
        for pm in re.finditer(
                r"[\"'](?:d|k|p|q|dp|dq|qi)[\"']\s*:\s*"
                r"[\"']([^\"']{8,})[\"']", cuerpo):
            if _is_placeholder(pm.group(1)):
                continue
            out.append((ini + pm.start(1), ini + pm.end(1),
                        "secreto-asignado"))
    return out


_NOMBRE_COD_RE = re.compile(
    r"(?<![\w.])(?P<q>[\"'`]?)"
    r"(?P<name>(?:[\w.-]|%[0-9a-fA-F]{2}"
    r"|&#x?[0-9a-fA-F]+;?|/\*[^*]{0,200}?\*/){1,200}?)"
    r"(?P=q)[ \t]*(?:\r?\n[ \t]*)?"
    r"(?P<sep>[:=]|＝|：)[ \t]*"
    r"(?:\"(?P<dq>[^\"]{0,500})\"|'(?P<sq>[^']{0,500})'"
    r"|(?P<uq>[^\s,;)\]}<>]{1,500}))")
_MARCADOR_COD_RE = re.compile(
    r"%[0-9a-fA-F]{2}|&#x?[0-9a-fA-F]+;?|/\*[^*]{0,200}?\*/")


def _nombre_codificado_spans(text):
    """Nombre con entidad HTML, percent-encoding o comentario
    dentro (pass&#119;ord=, pass%77ord=, pass/**/word= y la
    etiqueta XML equivalente): se decodifica antes de
    clasificar. Se busca desde el marcador en ventana acotada
    para no barrer el texto entero con la regex ancha."""
    out, vistos = [], set()
    cubierto_hasta = -1
    for mm in _MARCADOR_COD_RE.finditer(text):
        # Marcadores densos (%77%77...): la ventana anterior ya
        # cubre las asignaciones de los siguientes 700
        # caracteres; sin el salto era cuadratico.
        if mm.start() < cubierto_hasta:
            continue
        cubierto_hasta = mm.start() + 700
        ini = max(0, mm.start() - 160)
        ventana = text[ini:mm.start() + 1400]
        if not re.search(r"[:=＝：<]", ventana):
            continue
        for m in _NOMBRE_COD_RE.finditer(ventana):
            nombre_crudo = m.group("name")
            if not _MARCADOR_COD_RE.search(nombre_crudo):
                continue
            nombre = _norm_name(nombre_crudo)
            if not _sensitive_name(nombre)[0]:
                continue
            grupo = next((g for g in ("dq", "sq", "uq")
                          if m.group(g) is not None), None)
            if not grupo:
                continue
            sep = {"＝": "=", "：": ":"}.get(
                m.group("sep"), m.group("sep"))
            if not _assign_is_secret(
                    nombre, sep, m.group(grupo),
                    grupo != "uq"):
                continue
            s, e = ini + m.start(grupo), ini + m.end(grupo)
            if (s, e) not in vistos:
                vistos.add((s, e))
                out.append((s, e, "secreto-asignado"))
        for m in re.finditer(
                r"<(?P<tag>(?:[\w.-]|&#x?[0-9a-fA-F]+;?"
                r"|%[0-9a-fA-F]{2})+)(?:\s[^>]*)?>"
                r"(?P<valor>[^<]{3,}?)</(?P=tag)>", ventana):
            if not _MARCADOR_COD_RE.search(m.group("tag")):
                continue
            nombre = _norm_name(m.group("tag"))
            valor = m.group("valor").strip()
            if not _sensitive_name(nombre)[0] or not \
                    _assign_is_secret(nombre, "xml", valor,
                                      True):
                continue
            desplazamiento = m.group("valor").index(valor)
            s = ini + m.start("valor") + desplazamiento
            e = s + len(valor)
            if (s, e) not in vistos:
                vistos.add((s, e))
                out.append((s, e, "secreto-asignado"))
    return out


_AUTOPROP_RE = re.compile(
    r"(?<![\w.-])(?P<name>[^\W\d][\w.-]{0,80})"
    r"\s*\{[^{}]{0,120}?\}\s*=\s*")


def _autoprop_define_spans(text):
    """Auto-propiedad C# (Password { get; set; } = "<valor>"),
    macro Erlang -define(PASSWORD, "<valor>") y C
    #define PASSWORD "<valor>": el nombre sensible manda
    sobre el literal/token que sigue."""
    out = []
    cabezas = [(m.group("name"), m.end())
               for m in _AUTOPROP_RE.finditer(text)]
    cabezas += [(m.group("name"), m.end()) for m in re.finditer(
        r"-define\s*\(\s*(?P<name>[^\W\d][\w.-]*)\s*,\s*",
        text)]
    cabezas += [(m.group("name"), m.end()) for m in re.finditer(
        r"(?m)^[ \t]*#define[ \t]+"
        r"(?P<name>[^\W\d][\w.-]*)[ \t]+", text)]
    for nombre, inicio in cabezas:
        if not _sensitive_name(nombre)[0]:
            continue
        out.extend(_expression_spans(text, nombre, inicio))
        token = re.match(r"[^\s;)\]}>\"'`]+", text[inicio:])
        if token and _assign_is_secret(
                nombre, "env", token.group(0), False):
            out.append((inicio, inicio + token.end(),
                        "secreto-asignado"))
    return out


_MNEMONIC_STOP = {
    "the", "and", "for", "with", "this", "that", "from",
    "have", "will", "your", "para", "como", "pero", "esta",
    "este", "una", "los", "las", "del", "por", "con", "sin",
    "sobre", "entre", "hasta", "desde", "donde", "cuando",
    "tambien", "very", "just", "into", "over", "under",
    "after", "before", "about", "there", "their", "these",
    "those", "being", "been", "were", "are", "was", "que",
    "son", "sus", "mas", "muy", "sin", "tras", "ante",
    "uno", "dos", "tres", "cuatro", "cinco", "seis", "siete",
    "ocho", "nueve", "diez", "once", "doce", "trece",
    "catorce", "quince", "one", "two", "three", "four",
    "five", "six", "seven", "eight", "nine", "ten",
    "eleven", "twelve", "enero", "febrero", "marzo",
    "abril", "mayo", "junio", "julio", "agosto",
    "septiembre", "octubre", "noviembre", "diciembre",
    "january", "february", "march", "april", "june",
    "july", "august", "october", "november", "december",
    "lunes", "martes", "miercoles", "jueves", "viernes",
    "sabado", "domingo", "monday", "tuesday", "wednesday",
    "thursday", "friday", "saturday", "sunday",
}


def _pelados_spans(text):
    """Pelados con forma inequivoca: SSN con guiones y rangos
    validos, email [at]/[dot], codigos de respaldo listados
    tras su etiqueta y mnemonic BIP39 pelado (12/15/18/21/24
    palabras minusculas en linea propia sin palabras de
    prosa comun)."""
    out = []
    for m in re.finditer(r"(?<!\d)(\d{3})-(\d{2})-(\d{4})(?!\d)",
                         text):
        area, grupo, serial = (int(m.group(i))
                               for i in (1, 2, 3))
        if area in (0, 666) or area >= 900 or not grupo \
                or not serial:
            continue
        out.append((m.start(), m.end(), "ssn"))
    for m in re.finditer(
            r"(?i)(?<![\w.%+-])([\w.%+-]{1,64})\s*[\[({]\s*"
            r"(?:at|arroba)\s*[\])}]\s*([\w-]{1,63})\s*[\[({]\s*"
            r"(?:dot|punto)\s*[\])}]\s*([a-z]{2,24})\b", text):
        reconstruido = (m.group(1) + "@" + m.group(2)
                        + "." + m.group(3))
        if _email_es_pii(reconstruido):
            out.append((m.start(), m.end(), "email-sensible"))
    lineas = text.splitlines(True)
    bases, offset = [], 0
    for raw in lineas:
        bases.append(offset)
        offset += len(raw)
    for idx, raw in enumerate(lineas):
        linea = raw.rstrip("\r\n")
        if re.search(
                r"(?i)\b(?:backup|recovery|respaldo|"
                r"recuperaci[oó]n)[ \t_-]*"
                r"(?:codes?|c[oó]digos?)\b", linea):
            for j in range(idx + 1, min(len(lineas), idx + 21)):
                fila = lineas[j].strip()
                if not fila:
                    break
                codigos = list(re.finditer(
                    r"[A-Za-z0-9]{4,}(?:[- ][A-Za-z0-9]{4,})+"
                    r"|\b\d{6,8}\b"
                    r"|\b(?=[A-Za-z0-9]*\d)"
                    r"(?=[A-Za-z0-9]*[a-z])"
                    r"(?=[A-Za-z0-9]*[A-Z])[A-Za-z0-9]{8,}\b",
                    fila))
                resto = fila
                for cm in reversed(codigos):
                    resto = (resto[:cm.start()]
                             + resto[cm.end():])
                if not codigos or resto.strip(" ,;|-\t"):
                    break
                base_fila = bases[j] + lineas[j].index(fila)
                out.extend(
                    (base_fila + cm.start(),
                     base_fila + cm.end(), "secreto-asignado")
                    for cm in codigos)
        desnuda = linea.strip().strip("\"'`,;[]()")
        palabras = desnuda.split()
        if len(palabras) in (12, 15, 18, 21, 24) and all(
                re.fullmatch(r"[a-z]{3,8}", palabra)
                for palabra in palabras) and not any(
                palabra in _MNEMONIC_STOP
                for palabra in palabras) and \
                len(set(palabras)) >= 8:
            ini = bases[idx] + linea.index(desnuda)
            out.append((ini, ini + len(desnuda),
                        "secreto-asignado"))
    return out


def _r3_spans(text):
    """Contextos R3 (v01 646/651/652, v14 F1, 504): nombre
    partido/codificado, default shell con nombre exterior,
    mnemonic numerado/comas/lineas, recovery inline, CURP/RFC/
    IMEI etiquetados y TOTP base32. Cada patron valida con
    _sensitive_name/_assign_is_secret: el contexto manda, no
    la lista suelta."""
    out = []
    # export PASSWORD=${X:-<v>} / PASSWORD=${X:-<v>} ./app:
    # manda el nombre EXTERIOR, no la variable interior.
    for m in re.finditer(
            r"(?<![\w.-])(?P<name>[^\W\d][\w.-]{0,80})[ \t]*=[ \t]*"
            r"\$\{[^\W\d][\w.-]{0,80}(?::?[-=+?])"
            r"(?P<value>\"[^\"\n}]*\"|'[^'\n}]*'|[^\s}]+)\}",
            text):
        value = m.group("value")
        quoted = value[:1] in "\"'"
        v = value[1:-1] if quoted and len(value) >= 2 else value
        if _assign_is_secret(m.group("name"), "shell", v,
                             quoted):
            s, e = m.span("value")
            out.append((s + 1 if quoted else s,
                        e - 1 if quoted else e,
                        "secreto-asignado"))
    # Nombre partido: pass\tword / pass\nword / pass//x\nword /
    # pass#word / pass/word / p a s s w o r d. Se mira hacia
    # atras desde cada separador en ventana acotada (lineal).
    frag = r"[A-Za-z]{1,12}"
    sep_frag = (r"(?:[ \t]+|\r?\n[ \t]*"
                r"|//[^\n]*\n[ \t]*|#[^\n]*\n[ \t]*"
                r"|/\*[^*]{0,80}\*/|[/\\#])")
    secuencia_re = re.compile(
        r"(?<![\w.])(" + frag + r"(?:" + sep_frag + frag
        + r"){1,11})[ \t]*$")
    for m in re.finditer(r"[ \t]*[:=][ \t]*", text):
        if not re.search(r"[ \t\n#/\\]",
                         text[max(0, m.start() - 40):m.start()]):
            continue
        ini_ventana = max(0, m.start() - 90)
        ventana = text[ini_ventana:m.start()]
        sm = secuencia_re.search(ventana)
        if not sm:
            continue
        nombre = re.sub(r"[^A-Za-z]", "", sm.group(1))
        if len(nombre) > 24 or not _sensitive_name(nombre)[0]:
            continue
        resto = text[m.end():]
        vm = re.match(
            r"\"([^\"\n]{1,500})\"|'([^'\n]{1,500})'"
            r"|([^\s,;)\]}<>]{1,500})", resto)
        if not vm:
            continue
        grupo = next(g for g in (1, 2, 3) if vm.group(g))
        # Separador real (794: "api key: revocada" es estado
        # tras ':', no contrasena tras '=') y valor codificado
        # entero sin comillas (704/793).
        sep_real = ":" if ":" in m.group(0) else "="
        valor_r3, fin_r3 = vm.group(grupo), m.end() + vm.end(grupo)
        if grupo == 3:
            valor_r3, fin_r3 = _extender_codificado(
                text, m.end() + vm.start(grupo), fin_r3,
                valor_r3)
        if _assign_is_secret(nombre, sep_real, valor_r3,
                             grupo != 3):
            out.append((m.end() + vm.start(grupo), fin_r3,
                        "secreto-asignado"))
    # Template en el nombre: obj[`pass${'word'}`] = "<v>".
    for m in re.finditer(
            r"\[\s*`(?P<tpl>[^`\n]{0,80}?(?:`[^`\n]{0,40}`"
            r"[^`\n]{0,80}?)*)`\s*\]"
            r"\s*[:=]\s*"
            r"(?:\"(?P<dq>[^\"\n]{1,500})\""
            r"|'(?P<sq>[^'\n]{1,500})'"
            r"|(?P<uq>[^\s,;)\]}<>]{1,500}))", text):
        nombre = "".join(re.findall(r"[A-Za-z]+",
                                    m.group("tpl")))
        grupo = next(g for g in ("dq", "sq", "uq")
                     if m.group(g) is not None)
        if _sensitive_name(nombre)[0] and _assign_is_secret(
                nombre, "=", m.group(grupo), grupo != "uq"):
            out.append((m.start(grupo), m.end(grupo),
                        "secreto-asignado"))
    # Nombre en hex / doble entidad: 70617373... = "<v>",
    # pass&amp;#119;ord = "<v>".
    for m in re.finditer(
            r"(?<![\w.])(?P<name>[0-9a-fA-F]{8,64}"
            r"|(?:[A-Za-z]|&amp;#\d+;|&#\d+;"
            r"|%[0-9a-fA-F]{2}){3,40})"
            r"[ \t]*[:=][ \t]*"
            r"(?:\"(?P<dq>[^\"\n]{1,500})\""
            r"|'(?P<sq>[^'\n]{1,500})'"
            r"|(?P<uq>[^\s,;)\]}<>]{1,500}))", text):
        crudo = m.group("name")
        if re.fullmatch(r"[0-9a-fA-F]+", crudo) \
                and len(crudo) % 2 == 0 and "&" not in crudo \
                and "%" not in crudo:
            try:
                nombre = bytes.fromhex(crudo).decode("ascii")
            except (ValueError, UnicodeDecodeError):
                continue
            if not nombre.isalpha():
                continue
        else:
            if "&" not in crudo and "%" not in crudo:
                continue
            nombre = _norm_name(crudo)
        grupo = next(g for g in ("dq", "sq", "uq")
                     if m.group(g) is not None)
        if _sensitive_name(nombre)[0] and _assign_is_secret(
                nombre, "=", m.group(grupo), grupo != "uq"):
            out.append((m.start(grupo), m.end(grupo),
                        "secreto-asignado"))
    # Asignacion entera en base64: el token decodifica a
    # nombre_sensible=<valor> imprimible.
    import base64 as _b64
    for m in re.finditer(
            r"(?<![A-Za-z0-9+/=_-])"
            r"([A-Za-z0-9+/_-]{16,4000}={0,2})"
            r"(?![A-Za-z0-9+/=_-])", text):
        token = m.group(1)
        # Sin padding y/o urlsafe tambien es la asignacion
        # entera codificada (793).
        relleno = token.rstrip("=")
        try:
            decodificado = _b64.b64decode(
                relleno.translate(str.maketrans("-_", "+/"))
                + "=" * (-len(relleno) % 4),
                validate=True).decode("ascii")
        except Exception:
            continue
        am = re.search(
            r"([^\W\d][\w.-]{2,60})[ \t]*[:=][ \t]*"
            r"([^\s]{4,})", decodificado)
        if am and _sensitive_name(am.group(1))[0] and not \
                _is_placeholder(am.group(2)):
            out.append((m.start(1), m.end(1),
                        "secreto-asignado"))
    # Asignacion entera en hex (793) y JWT partido por saltos.
    for m in re.finditer(
            r"(?<![0-9A-Za-z])([0-9a-fA-F]{32,4000})"
            r"(?![0-9A-Za-z])", text):
        token = m.group(1)
        if len(token) % 2:
            continue
        try:
            decodificado = bytes.fromhex(token).decode("ascii")
        except Exception:
            continue
        am = re.search(
            r"([^\W\d][\w.-]{2,60})[ \t]*[:=][ \t]*"
            r"([^\s]{4,})", decodificado)
        if am and _sensitive_name(am.group(1))[0] and not \
                _is_placeholder(am.group(2)):
            out.append((m.start(1), m.end(1),
                        "secreto-asignado"))
    for m in re.finditer(
            r"\beyJ[A-Za-z0-9_-]{8,}(?:[ \t]*\r?\n[ \t]*"
            r"[A-Za-z0-9_-]+)*[ \t]*\r?\n?[ \t]*\."
            r"[ \t]*\r?\n?[ \t]*[A-Za-z0-9_-]{8,}"
            r"(?:[ \t]*\r?\n[ \t]*[A-Za-z0-9_-]+)*"
            r"[ \t]*\r?\n?[ \t]*\.[ \t]*\r?\n?[ \t]*"
            r"[A-Za-z0-9_-]{5,}", text):
        if "\n" in m.group(0):
            out.append((m.start(), m.end(), "jwt"))
    # Nombre codificado base64/UTF-7/punycode (793):
    # cGFzc3dvcmQ=<v>, +AHAAYQBz...-=<v>, xn--...=<v>. El
    # nombre decodificado manda aunque el valor sea debil.
    for m in re.finditer(
            r"(?<![\w+/=-])(?P<name>\+[A-Za-z0-9+/]+-|"
            r"xn--[A-Za-z0-9-]{4,60}|[A-Za-z0-9+/]{8,80}={0,2})"
            r"[ \t]*[:=][ \t]*"
            r"(?:\"(?P<dq>[^\"\n]{1,500})\""
            r"|'(?P<sq>[^'\n]{1,500})'"
            r"|(?P<uq>[^\s,;)\]}<>]{1,500}))", text):
        crudo = m.group("name")
        nombre = None
        try:
            if crudo.startswith("+"):
                import codecs as _codecs
                nombre = _codecs.decode(
                    crudo.encode("ascii"), "utf-7", "ignore")
                if isinstance(nombre, bytes):
                    nombre = nombre.decode("utf-8", "ignore")
            elif crudo.lower().startswith("xn--"):
                nombre = crudo.encode("ascii").decode("idna")
            else:
                relleno = crudo.rstrip("=")
                nombre = _b64.b64decode(
                    relleno + "=" * (-len(relleno) % 4),
                    validate=True).decode("ascii")
        except Exception:
            continue
        if not nombre or not nombre.isprintable() \
                or not _sensitive_name(nombre)[0]:
            continue
        grupo = next(g for g in ("dq", "sq", "uq")
                     if m.group(g) is not None)
        if _assign_is_secret(nombre, "=", m.group(grupo),
                             grupo != "uq"):
            out.append((m.start(grupo), m.end(grupo),
                        "secreto-asignado"))
    # Mnemonic 12/15/18/21/24: pelado (con «about», 504),
    # numerado, con comas o por lineas tras etiqueta (646).
    palabras = [(m.start(), m.end(), m.group(0))
                for m in re.finditer(
                    r"(?<![A-Za-z])[a-z]{3,8}(?![A-Za-z])",
                    text)]
    i = 0
    while i < len(palabras):
        j = i
        separadores = []
        while j + 1 < len(palabras):
            entre = text[palabras[j][1]:palabras[j + 1][0]]
            if not re.fullmatch(
                    r"[ \t]+|[ \t]*,[ \t]*"
                    r"|[ \t]*\r?\n[ \t]*"
                    r"|[ \t]+\d{1,2}\.[ \t]+", entre):
                break
            separadores.append(entre)
            j += 1
        corrida = palabras[i:j + 1]
        if len(corrida) >= 12:
            candidato = corrida[:24]
            textos = [w for _s, _e, w in candidato]
            paradas = [w for w in textos
                       if w in _MNEMONIC_STOP and w != "about"]
            antes = text[max(0, corrida[0][0] - 80):
                         corrida[0][0]].lower()
            etiquetado = bool(re.search(
                r"seed|mnemonic|recovery|frase semilla|"
                r"palabras semilla", antes))
            numerado = any(re.search(r"\d\.", s)
                           for s in separadores) or bool(
                re.search(r"\d{1,2}\.[ \t]*$", antes))
            con_comas = any("," in s for s in separadores)
            multilinea = any("\n" in s for s in separadores)
            if not paradas and len(set(textos)) >= 8 and (
                    etiquetado or numerado or con_comas
                    or not multilinea):
                out.append((candidato[0][0], candidato[-1][1],
                            "secreto-asignado"))
        i = j + 1
    # Recovery/backup codes inline tras etiqueta (646).
    for m in re.finditer(
            r"(?i)\b(?:recovery|backup|respaldo|"
            r"recuperaci[oó]n)[ \t_-]*"
            r"(?:codes?|c[oó]digos?)\b[ \t]*[:=]?[ \t]*"
            r"(?P<resto>[^\n]*)", text):
        resto, base = m.group("resto"), m.start("resto")
        codigos = list(re.finditer(
            r"[A-Za-z0-9]{4,}(?:-[A-Za-z0-9]{4,})+"
            r"|\b\d{6,8}\b"
            r"|\b(?=[A-Za-z0-9]*\d)(?=[A-Za-z0-9]*[a-z])"
            r"(?=[A-Za-z0-9]*[A-Z])[A-Za-z0-9]{8,}\b",
            resto))
        if len(codigos) >= 2 or (codigos and ":" in
                                 m.group(0)):
            out.extend((base + c.start(), base + c.end(),
                        "secreto-asignado") for c in codigos
                       if not _is_placeholder(c.group(0)))
    # CURP (forma inequivoca), RFC/IMEI etiquetados (652).
    for m in re.finditer(
            r"\b[A-Z]{4}\d{6}[HM][A-Z]{5}[A-Z0-9]\d\b",
            text):
        out.append((m.start(), m.end(), "curp"))
    for m in re.finditer(
            r"(?i)\bRFC\b[^A-Za-z0-9]{0,3}"
            r"([A-Z&Ñ]{3,4}\d{6}[A-Z0-9]{3})\b", text):
        out.append((m.start(1), m.end(1), "rfc"))
    for m in re.finditer(
            r"(?i)\bIMEI\b[^0-9]{0,3}(\d{15})\b", text):
        out.append((m.start(1), m.end(1), "imei"))
    # TOTP base32 etiquetado o pelado 16/32 con digito (652).
    for m in re.finditer(
            r"(?i)\b(?:totp|otp|2fa|authenticator)"
            r"(?:[ \t_-]*(?:secret|key|clave|secreto))?"
            r"[ \t]*[:=][ \t]*([A-Z2-7]{16,64})\b", text):
        out.append((m.start(1), m.end(1), "secreto-asignado"))
    for m in re.finditer(r"\b[A-Z2-7]{16}\b|\b[A-Z2-7]{32}\b",
                         text):
        token = m.group(0)
        if any(c.isdigit() for c in token) and \
                len(set(token)) >= 8 and not \
                _is_placeholder(token):
            out.append((m.start(), m.end(),
                        "secreto-asignado"))
    return out


def _scan_spans_raw(text):
    """[(inicio, fin, tipo, linea)] sin solapes; nunca el valor."""
    text = text or ""
    spans = list(_private_key_spans(text))
    for kind, pat in _SECRET_PATTERNS:
        for m in pat.finditer(text):
            # El secreto es el ultimo grupo que caso (webhook/url).
            group = next((i for i in range(len(m.groups()), 0, -1)
                          if m.group(i) is not None), None)
            if group and _is_placeholder(m.group(group).strip()):
                continue  # ?api_token=example, Bearer placeholder
            start, end = m.span(group) if group else m.span()
            spans.append((start, end, kind))
    for regex in (_ASSIGN_RE, _PHRASE_ASSIGN_RE,
                  _QUOTED_PHRASE_ASSIGN_RE,
                  _TYPED_ASSIGN_RE,
                  _BRACKET_ASSIGN_RE, _CALL_ASSIGN_RE,
                  _ATTR_KEY_VALUE_RE, _ATTR_VALUE_KEY_RE):
        for m in regex.finditer(text):
            quoted = next((g for g in ("dq", "sq", "bq")
                           if g in m.groupdict()
                           and m.group(g) is not None), None)
            value = m.group(quoted) if quoted else m.group("uq")
            sep = m.groupdict().get("sep") or "="
            sep = {"＝": "=", "：": ":"}.get(sep, sep)
            if value is None:
                continue
            if not quoted and re.match(r"[fF][\"']", value):
                continue  # f-string: decide _FSTRING_ASSIGN_RE
            start, end = m.span(quoted or "uq")
            if quoted:
                # El valor real puede ser la concatenacion entera.
                value, end = _concat_chain(text, start, end)
            # password=<valor> sin espacios es config compacta:
            # un token compacto es literal, no referencia.
            if sep == "=" and not quoted:
                entre = text[m.end("name"):start]
                if not re.search(r"\s", entre):
                    sep = "=compact"
            nombre = next(
                (m.groupdict().get(g) for g in
                 ("name", "name2", "name3")
                 if m.groupdict().get(g)), "")
            # 791: frase citada con espacio solo manda si el
            # nombre es sensible (segmento, compuesto o
            # escritura no latina); "build status" no.
            if regex is _QUOTED_PHRASE_ASSIGN_RE and not \
                    _sensitive_name(nombre)[0]:
                continue
            # 704/793: valor codificado sin comillas entero
            # (entidades/octal), no el fragmento hasta el ';'
            # o el primer espacio. Tras separador debil con
            # nombre no sensible no se extiende: entidades
            # repetidas (&#119; x5000, nombre 119 sep ';')
            # decodificaban en cada match.
            if not quoted and (
                    _sensitive_name(nombre)[0] or sep not in (
                        "/", "|", "..", "...", "~", "@", "#",
                        ";", ",", "\\", "<<", ">>", "<=", ">=",
                        "--", "···", "…", "‥", "⁂", "※", "§",
                        "¶", "≫", "↠", "⇢", "⟶", "→", "≈",
                        "≡", "≃", "≅", "≜")):
                value, end = _extender_codificado(
                    text, start, end, value)
            # 649: valor vacio a fin de linea (.env.example:
            # DB_PASSWORD= / API_KEY=) no consume la asignacion
            # de la linea siguiente como si fuera su valor.
            if not quoted and m.groupdict().get("sep") \
                    and "\n" in text[m.end("sep"):start] \
                    and re.match(
                        r"[^\W\d][\w.-]*[ \t]*[:=]",
                        value or ""):
                continue
            # 652: separador debil (/ o |: ruta o pipe de shell)
            # solo manda con valor tipo token; auth/login y
            # password | required son prosa/ruta, no el valor.
            # Separador debil (793/704): flecha/simbolo/tilde/
            # arroba/almohadilla/punto-y-coma/coma/barra/doble
            # guion solo manda con valor tipo token; la prosa
            # ("password; required", "password @login") pasa.
            if sep in ("/", "|", "..", "...", "~", "@", "#",
                       ";", ",", "\\", "<<", ">>", "<=", ">=",
                       "--", "···", "…", "‥", "⁂", "※", "§",
                       "¶", "≫", "↠", "⇢", "⟶", "→", "≈",
                       "≡", "≃", "≅", "≜") and not (
                    _valor_tipo_secreto(value or "", min_len=8)
                    or _token_compacto(value or "")
                    or _token_fuerte(value or "")
                    or _decodificar_valor(value or "")):
                continue
            # Etiqueta parentetica (704): password (encoded):
            # <valor> solo bloquea si el valor parece material
            # o lleva marcadores de codificacion.
            if m.groupdict().get("paren") and not (
                    _token_fuerte(value or "")
                    or _valor_tipo_secreto(value or "", 8)
                    or _decodificar_valor(value or "")
                    or (len(value or "") >= 16 and any(
                        c.isdigit() for c in value or "")
                        and any(c.isalpha()
                                for c in value or ""))):
                continue
            # Estado con prosa (794): "secret: rotated ayer"
            # no es el valor; password=rotated compacto si.
            if not quoted and sep in (
                    ":", "is", "es", "son", "vale", "becomes",
                    "set to", "equals") and (
                    value or "").lower().strip(".,;:") \
                    in _STATUS_WORDS and re.match(
                        r"[ \t]+[^\W\d][\w-]*",
                        text[end:].split("\n", 1)[0]):
                continue
            if sep in ("->", "equals") and (
                    (value or "").lower() in _PROSA_NO_VALOR
                    or _is_placeholder(value or "")):
                continue
            if not quoted:
                # Seed/mnemonic sin comillas de 12+ palabras:
                # el valor es la frase entera (hasta 24), no
                # la primera palabra.
                nombre_bajo = _norm_name(nombre).lower()
                if any(palabra in nombre_bajo for palabra in
                       ("mnemonic", "seed", "recovery")):
                    resto = text[end:]
                    cola_palabras = re.match(
                        r"(?:[ \t]+[a-z]{2,12})+", resto)
                    if cola_palabras:
                        total = 1 + len(
                            cola_palabras.group(0).split())
                        if total >= 12:
                            tomar = min(total, 24) - 1
                            fin_palabras = re.match(
                                r"(?:[ \t]+[a-z]{2,12}){"
                                + str(tomar) + r"}", resto)
                            end += fin_palabras.end()
                            value = text[start:end]
                # Cola tras ,;) en config compacta: el valor
                # puede llevar esos caracteres; extender si el
                # fragmento siguiente no es otro par nombre=.
                # Con espacio tras la coma (password=<s1>, <s2>)
                # el fragmento debe parecer token, no prosa.
                while end < len(text) and text[end] in ",;)":
                    frag = re.match(
                        r"[,;)]([ \t]*)"
                        r"([A-Za-z0-9._~+/=-]{2,})",
                        text[end:])
                    if not frag or "=" in frag.group(2):
                        break
                    if frag.group(1) and not (
                            _token_compacto(frag.group(2))
                            or (len(frag.group(2)) >= 8
                                and any(c.isdigit() for c in
                                        frag.group(2))
                                and any(c.isalpha() for c in
                                        frag.group(2)))):
                        break
                    value += text[end:end + frag.end()]
                    end += frag.end()
            # 647: passphrase/frase sin comillas tras = o : el
            # valor es la frase entera hasta fin de linea
            # (diceware), no la primera palabra. Asignacion a
            # nombre de contrasena con 3+ palabras peladas es
            # default-deny; referencia/tipo/placeholder y
            # palabras de estado (required...) eximen.
            multipalabra = False
            if not quoted and sep in ("=", "=compact", ":") \
                    and _sensitive_name(nombre)[0] and any(
                        s in ("password", "passwd", "passphrase",
                              "contrasena", "clave", "secreto",
                              "secret", "senha", "passwort",
                              "wachtwoord", "passe")
                        for s in _name_segments(nombre)):
                resto_linea = text[end:].split("\n", 1)[0]
                cola = re.match(
                    r"(?:[ \t]+[\w.-]+){2,}[ \t]*;?[ \t]*$",
                    resto_linea)
                if cola and not _is_placeholder(value or "") \
                        and (value or "").lower() \
                        not in _STATUS_WORDS and not \
                        _unquoted_es_referencia(value or ""):
                    value = text[start:end + cola.end()]
                    value = value.rstrip(" ;")
                    end = start + len(value)
                    multipalabra = len(value) >= 12
            if not multipalabra and not _assign_is_secret(
                    _effective_name(
                        nombre,
                        bool(m.groupdict().get("q"))),
                    sep, value, bool(quoted)):
                continue
            # 652: cola tras pipe/salto indentado: el segundo
            # token tipo secreto tambien es parte del valor.
            while True:
                cola_pipe = re.match(
                    r"[ \t]*\|[ \t]*"
                    r"([A-Za-z0-9._~+/=-]{8,})", text[end:])
                cola_salto = re.match(
                    r"\r?\n[ \t]+"
                    r"([A-Za-z0-9._~+/=-]{8,})[ \t]*"
                    r"(?:\r?\n|$)", text[end:])
                cola_m = cola_pipe or cola_salto
                if not cola_m or not (
                        _token_compacto(cola_m.group(1))
                        or _valor_tipo_secreto(
                            cola_m.group(1), min_len=8)):
                    break
                end += cola_m.end(1)
            if quoted:
                # password="<s1>", "<s2>": la segunda parte
                # entrecomillada tras la coma es cola del
                # valor si parece token y no es la clave
                # siguiente ("user": ...).
                cola_q = re.match(
                    r"[\"'`][ \t]*,[ \t]*"
                    r"([\"'`])([^\"'`\n]{4,})\1",
                    text[end:])
                if cola_q and text[
                        end + cola_q.end():
                        end + cola_q.end() + 10].lstrip()[:1] \
                        != ":" and (
                        _token_compacto(cola_q.group(2))
                        or (len(cola_q.group(2)) >= 8
                            and any(c.isdigit() for c in
                                    cola_q.group(2))
                            and any(c.isalpha() for c in
                                    cola_q.group(2)))):
                    end += cola_q.end() - 1
            spans.append((start, end, "secreto-asignado"))
    for m in _JOIN_ASSIGN_RE.finditer(text):
        if not _sensitive_name(m.group("name"))[0]:
            continue
        parts = [next(g for g in lit.groups() if g is not None)
                 for lit in _LITERAL_RE.finditer(m.group("body"))]
        cola = [next(g for g in lit.groups() if g is not None)
                for lit in _LITERAL_RE.finditer(m.group("tail"))]
        combinado = m.group("sep").join(parts) + "".join(cola)
        if len(combinado) >= 4 and not _is_placeholder(combinado):
            spans.append((m.start("sepq"), m.end(),
                          "secreto-asignado"))
    for m in _JOIN_INVERSO_RE.finditer(text):
        if not _sensitive_name(m.group("name"))[0]:
            continue
        parts = [next(g for g in lit.groups() if g is not None)
                 for lit in _LITERAL_RE.finditer(m.group("body"))]
        cola = [next(g for g in lit.groups() if g is not None)
                for lit in _LITERAL_RE.finditer(m.group("tail"))]
        sep_lit = _LITERAL_RE.fullmatch(m.group("sep").strip())
        sep = next((g for g in sep_lit.groups() if g is not None),
                   "") if sep_lit else ""
        combinado = sep.join(parts) + "".join(cola)
        if len(combinado) >= 4 and not _is_placeholder(combinado):
            spans.append((m.start("open"), m.end(),
                          "secreto-asignado"))
    for _fstring_re in _FSTRING_ASSIGN_RES:
     for m in _fstring_re.finditer(text):
         if not _sensitive_name(m.group("name"))[0]:
             continue
         # Solo los fragmentos literales fuera de {…}: f'{x}' y
         # f'Bearer {token}' no bloquean; f'sec{x}retvalue123' si,
         # y se redacta el f-string entero (la cola tras } tambien).
         literal = re.sub(r"\{[^{}]*\}", "", m.group("body"))
         literal += "".join(
             next(g for g in lit.groups() if g is not None)
             for lit in _LITERAL_RE.finditer(m.group("body")))
         cola = "".join(
             next(g for g in lit.groups() if g is not None)
             for lit in _LITERAL_RE.finditer(m.group("tail")))
         if len(literal + cola) >= 3 and not _is_placeholder(
                 literal + cola):
             spans.append((m.start("body"), m.end(),
                           "secreto-asignado"))
    # Cabezas con nombre sensible en cualquier contexto: la
    # expresion entera (coleccion/concat/format/join/fallback/
    # kwarg interior/llamada) aporta sus literales.
    cabezas_vistas = set()
    for regex in (_HEAD_ASSIGN_RE, _HEAD_BRACKET_RE,
                  _HEAD_CALL_RE, _HEAD_CALL_KW_RE,
                  _HEAD_SETATTR_RE,
                  _HEAD_FALLBACK_RE, _HEAD_HCL_RE):
        for m in regex.finditer(text):
            name = next((m.groupdict().get(g) for g in
                         ("name", "name2", "name3", "name4",
                          "name5", "name6", "name7", "name8",
                          "name9")
                         if m.groupdict().get(g)), None)
            if not name:
                continue
            if m.groupdict().get("expr0") is not None:
                # setdefault(default=<expr>, key="password")
                start = m.start("expr0")
            else:
                start = m.end()
            if (start, name) in cabezas_vistas:
                continue
            cabezas_vistas.add((start, name))
            spans.extend(_expression_spans(
                text, _effective_name(
                    name, bool(m.groupdict().get("q")
                               or m.groupdict().get("q2")
                               or m.groupdict().get("q3")
                               or m.groupdict().get("q7")
                               or m.groupdict().get("q8")
                               or m.groupdict().get("q9"))),
                start, {"＝": "=", "：": ":"}.get(
                    m.groupdict().get("sep"),
                    m.groupdict().get("sep") or "=")))
    spans.extend(_cli_spans(text))
    spans.extend(_header_spans(text))
    spans.extend(_compare_spans(text))
    spans.extend(_unpack_spans(text))
    spans.extend(_heredoc_spans(text))
    spans.extend(_bracket_concat_spans(text))
    spans.extend(_long_name_spans(text))
    spans.extend(_xml_tag_spans(text))
    spans.extend(_method_spans(text))
    spans.extend(_context_spans(text))
    spans.extend(_yaml_spans(text))
    spans.extend(_inner_assign_spans(text))
    spans.extend(_xml_content_spans(text))
    spans.extend(_sql_insert_spans(text))
    spans.extend(_sql_copy_spans(text))
    spans.extend(_tabla_spans(text))
    spans.extend(_jwk_spans(text))
    spans.extend(_nombre_codificado_spans(text))
    spans.extend(_autoprop_define_spans(text))
    spans.extend(_pelados_spans(text))
    spans.extend(_r3_spans(text))
    for m in _XML_ATTR_VALUE_RE.finditer(text):
        quoted = next((g for g in ("dq", "sq")
                       if m.group(g) is not None), None)
        valor = m.group(quoted) if quoted else m.group("uq")
        if valor is None or not _assign_is_secret(
                m.group("name"), "xml", valor, bool(quoted)):
            continue
        s, e = m.span(quoted or "uq")
        spans.append((s, e, "secreto-asignado"))
    for m in _XML_SECRET_RE.finditer(text):
        tag, valor = m.group(1), m.group(2).strip()
        if tag.lower() == "key" and re.fullmatch(
                r"[A-Za-z_][A-Za-z_.-]*", valor):
            continue  # plist: <key>CFBundleIdentifier</key>
            # lleva el nombre; <clave>valor</clave> si bloquea
        if not _sensitive_name(tag)[0] or _is_placeholder(valor):
            continue
        if not _assign_is_secret(tag, "=", valor, True):
            continue
        spans.append((m.start(2), m.end(2), "secreto-asignado"))
    for m in _PROSA_SECRET_RE.finditer(text):
        valor = m.group(7).rstrip(".,;:!?)]")
        low = valor.lower()
        etiqueta = (m.group(1) or m.group(3)
                    or m.group(5)).lower()
        separador = (m.group(2) or m.group(4)
                     or m.group(6) or "")
        # Sin separador ("mi password abc123XYZ9") solo bloquea
        # si el valor parece credencial: "mi contrasena actual"
        # es prosa, no un secreto.
        if "=" in valor:
            continue  # asignacion/atributo: decide otra pasada
        sin_separador = not re.search(
            r"\b(?:es|is|é|est|ist|è|és)\b|[-–—:=]",
            separador)
        if sin_separador and not (
                any(c.isdigit() for c in valor)
                or (any(c.isupper() for c in valor)
                    and any(c.islower() for c in valor)
                    and any(not c.isalnum()
                            and c not in "_-."
                            for c in valor))):
            continue
        # Passphrase con espacios tras es/is: "my password is
        # correct horse battery staple9" es el valor entero,
        # no el primer token. Sin palabras de frase comun.
        if re.search(r"\b(?:es|is|é|est|ist|è|és)\b",
                     separador):
            resto = text[m.start(7):].split("\n", 1)[0]
            frase = resto.strip().rstrip(".,;:!?)]")
            palabras = frase.split()
            comunes = {"for", "the", "to", "of", "a", "an",
                       "in", "on", "required", "please",
                       "login", "account", "para", "de", "la",
                       "el", "en", "una", "un", "que", "es"}
            if len(palabras) >= 3 and len(frase) >= 12 and \
                    not any(p.lower().strip(".,;:") in comunes
                            for p in palabras):
                spans.append((m.start(7),
                              m.start(7) + len(frase),
                              "secreto-asignado"))
                continue
        if low in _PROSA_NO_VALOR or _is_placeholder(valor) \
                or low in _STATUS_WORDS or (
                    re.fullmatch(r"[a-z]+(?:\(\d+(?:,\d+)?\)?)?",
                                 low) and re.sub(
                        r"\(.*", "", low) in _TYPE_WORDS):
            continue  # DDL/estado: password VARCHAR(255) (794)
        if any(c.isdigit() for c in valor) or any(
                not c.isalnum() and c not in "_-." for c in valor) \
                or (etiqueta in ("contraseña", "contrasena",
                                  "password", "passwd", "passcode",
                                  "clave secreta", "pass phrase",
                                  "senha", "passwort", "wachtwoord",
                                  "mot de passe", "hasło", "şifre",
                                  "lozinka", "parola", "salasana")
                    and len(valor) >= 6) \
                or len(valor) >= 12:
            spans.append((m.start(7), m.start(7) + len(valor),
                          "secreto-asignado"))
    for m in _IBAN_RE.finditer(text):
        largo = _iban_span(m.group(0))
        if largo:
            spans.append((m.start(), m.start() + largo, "iban"))
    for m in _CARD_RE.finditer(text):
        line_start = text.rfind("\n", 0, m.start()) + 1
        line_end = text.find("\n", m.end())
        line = text[line_start:line_end if line_end != -1
                    else len(text)]
        if _card_ok(m.group(0), line.lower()):
            spans.append((m.start(), m.end(), "tarjeta"))
    for m in _DNI_RE.finditer(text):
        if _dni_valido(m.group(0)):
            spans.append((m.start(), m.end(), "dni"))
    for pat in (_NAME_ADDR_RE, _ADDR_NAME_RE, _NAME_ADDR_LOW_RE,
                _NAME_ADDR_US_RE, _ADDR_NAME_US_RE):
        for m in pat.finditer(text):
            spans.append((m.start(), m.end(), "nombre-y-direccion"))
    # Hex40 solo con etiqueta de secreto en la linea y sin etiqueta
    # segura que lo explique como SHA/hash (limite declarado).
    for m in _HEX40_RE.finditer(text):
        line_start = text.rfind("\n", 0, m.start()) + 1
        before = text[line_start:m.start()].lower()
        if _label_in(before, _HEX40_SAFE_LABELS):
            continue
        if _label_in(before, _HEX40_SECRET_LABELS):
            spans.append((m.start(), m.end(), "hex40-etiquetado"))
    # Hex largo generico (>=64: clave de firma y similares), salvo
    # checksum/etiqueta de hash en la misma linea. Un SHA de git
    # (40 hex) no llega al umbral.
    for m in _HEX_LONG_RE.finditer(text):
        line_start = text.rfind("\n", 0, m.start()) + 1
        line_end = text.find("\n", m.end())
        line = text[line_start:line_end if line_end != -1
                    else len(text)]
        if any(lbl in line.lower() for lbl in _HEX_SAFE_LABELS):
            continue
        # Exactamente 64 hex pelado es la forma canonica de un
        # digest SHA-256: solo bloquea con etiqueta de secreto
        # en la linea (signing/clave/token...). Mas largo, o
        # asignado a nombre sensible, sigue bloqueando.
        if len(m.group(0)) == 64 and not _label_in(
                text[line_start:m.start()].lower(),
                _HEX40_SECRET_LABELS):
            continue
        if _is_placeholder(m.group(0)):
            continue
        spans.append((m.start(), m.end(), "hex-largo"))
    # PII sola tambien sale: email/telefono sin palabra-persona en
    # la linea. Solo se salvan buzones de rol publicos y dominios
    # de ejemplo/prueba.
    for m in _EMAIL_RE.finditer(text):
        # Dentro de la autoridad de una URL (mongodb+srv://
        # ana:<valor>@host, https://ana@host/ruta) el match
        # no es un email: manda credencial-url, que redacta
        # solo el valor y no se come host/ruta.
        corte = max(text.rfind(" ", 0, m.start()),
                    text.rfind("\n", 0, m.start()),
                    text.rfind("\t", 0, m.start()),
                    text.rfind('"', 0, m.start()),
                    text.rfind("'", 0, m.start()))
        antes = text[corte + 1:m.start()]
        if "://" in antes and "/" not in \
                antes.split("://", 1)[1]:
            continue
        if _email_es_pii(m.group(0)):
            spans.append((m.start(), m.end(), "email-sensible"))
    for pat in _PHONE_RES:
        for m in pat.finditer(text):
            digits = sum(c.isdigit() for c in m.group(0))
            if 9 <= digits <= 15:
                spans.append((m.start(), m.end(),
                              "telefono-sensible"))
    line_starts = [0] + [m.end() for m in re.finditer("\n", text)]
    for lineno, line in enumerate(text.splitlines()):
        if not _PHONE_LABEL_RE.search(line):
            continue
        for m in _PHONE_BROAD_RE.finditer(line):
            digits = sum(c.isdigit() for c in m.group(0))
            if 8 <= digits <= 15:
                base = line_starts[lineno]
                spans.append((base + m.start(), base + m.end(),
                              "telefono-sensible"))
    # Fusionar solapes por union: ningun rabo del secreto queda
    # fuera. A igual span manda el tipo especifico (hex40,
    # tarjeta…) sobre el generico secreto-asignado.
    _prioridad = {"clave-privada": 0, "hex40-etiquetado": 0,
                  "iban": 0, "tarjeta": 0, "dni": 0,
                  "secreto-asignado": 1, "hex-largo": 2}
    spans.sort(key=lambda s: (s[0], -(s[1] - s[0]),
                              _prioridad.get(s[2], 0)))
    kept = []
    for start, end, kind in spans:
        if kept and start < kept[-1][1]:
            if end > kept[-1][1]:
                kept[-1] = (kept[-1][0], end, kept[-1][2])
            continue
        kept.append((start, end, kind))
    import bisect
    return [(s, e, k, bisect.bisect_right(line_starts, s))
            for s, e, k in kept]


def _sombra(text):
    """(texto_sombra, inicios, fines) o (text, None, None).

    Normaliza lo que es el mismo glifo a efectos de lectura
    (704/792): formato Cf fuera (zero-width, bidi, tag,
    word-joiner), variation selectors y keycap fuera,
    encerrados/regional a su letra por nombre Unicode, y
    NFKC por caracter (fullwidth, matematico, ligaduras).
    Los spans de la sombra se mapean al original para
    redactar el tramo real. ASCII puro no paga el mapa."""
    if not text or text.isascii():
        return text, None, None
    import unicodedata
    out, inicios, fines = [], [], []
    for i, c in enumerate(text):
        o = ord(c)
        if unicodedata.category(c) == "Cf" or o == 0x20E3 \
                or 0xFE00 <= o <= 0xFE0F \
                or 0xE0100 <= o <= 0xE01EF:
            continue
        pieza = None
        if 0x1F1E6 <= o <= 0x1F1FF:
            pieza = chr(ord("A") + o - 0x1F1E6)
        elif 0x2460 <= o <= 0x24FF or 0x1F100 <= o <= 0x1F1FF:
            nombre_u = unicodedata.name(c, "")
            m = re.search(
                r"LATIN (CAPITAL|SMALL) LETTER ([A-Z])$",
                nombre_u)
            if m:
                pieza = m.group(2) if m.group(1) == "CAPITAL" \
                    else m.group(2).lower()
        if pieza is None:
            pieza = unicodedata.normalize("NFKC", c)
        for pc in pieza:
            if unicodedata.category(pc) == "Cf":
                continue
            out.append(pc)
            inicios.append(i)
            fines.append(i + 1)
    return "".join(out), inicios, fines


def _scan_spans(text):
    text = text or ""
    sombra, inicios, fines = _sombra(text)
    spans = _scan_spans_raw(sombra)
    if inicios is None:
        return spans
    return [(inicios[s], fines[e - 1], kind, line)
            if e > s else (inicios[s], fines[s], kind, line)
            for s, e, kind, line in spans]


def scan_secrets(text):
    """[{'tipo','linea'}] de posibles secretos/PII. Sin valores."""
    return [{"tipo": kind, "linea": line}
            for _s, _e, kind, line in _scan_spans(text or "")]


def redact_secrets(text):
    """(texto redactado, hallazgos). El secreto no sale ni se imprime."""
    text = text or ""
    spans = _scan_spans(text)
    out, prev = [], 0
    for start, end, kind, _line in spans:
        out.append(text[prev:start])
        out.append(f"[REDACTADO:{kind}]")
        prev = end
    out.append(text[prev:])
    findings = [{"tipo": k, "linea": ln} for _s, _e, k, ln in spans]
    return "".join(out), findings


def _privacy_message(findings, origen):
    detalle = ", ".join(f"{f['tipo']} (linea {f['linea']})"
                        for f in findings[:10])
    extra = (f" y {len(findings) - 10} mas"
             if len(findings) > 10 else "")
    return (f"privacidad: bloqueado antes de enviar ({origen}): "
            f"{len(findings)} posible(s) secreto/PII: {detalle}{extra}. "
            "Retira o redacta el valor y reintenta; el valor no se "
            "imprime ni ha salido a ningun modelo.")



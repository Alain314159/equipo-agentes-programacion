"""Fuente unica del escaner + corpus.

fix3-e01 (seq 507): el bloque duplicado byte a byte en dos
scripts se extrajo a scripts/_escaner.py (g10: el worker externo
se retiro y el escaner se quedo, fuente unica para pr_review,
board y kit_ciego). Este test comprueba la identidad de
importacion (mismas funciones, mismo modulo), ejecuta el corpus
contra la fuente unica y contra pr_review con el mismo oraculo,
y conserva las formas reales/residuales del escaneo que vivian
en la auditoria del worker retirado.
"""
import base64
import importlib.util
import sys
import pathlib
import time
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import corpus_secretos  # noqa: E402

RAIZ = pathlib.Path(__file__).resolve().parent.parent
S = "Zx9Qw8Er7Ty6Ui5"


def _cargar(nombre):
    ruta = RAIZ / "scripts" / (nombre + ".py")
    spec = importlib.util.spec_from_file_location(nombre, ruta)
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


PR = _cargar("pr_review")
ESCANER = sys.modules["_escaner"]
MODULOS = (PR,)


def tipos(text):
    return [f["tipo"] for f in ESCANER.scan_secrets(text)]

BLOQUEADOS = [
    # Nombre entero / frases / tallos pegados / vocabulario
    f'password.value = "{S}"',
    f'verification code = "{S}"',
    f'{{"codigo de acceso": "{S}"}}',
    f'dbpass = "{S}"',
    f'sessiontoken = "{S}"',
    f'apisecret = "{S}"',
    f'jwt = "{S}"',
    'seed_phrase = "legal winner thank year wave sausage"',
    f'csrf = "{S}"',
    f'psk = "{S}"',
    f'invite_code = "{S}"',
    f'security_answer = "{S}"',
    f'client_assertion = "{S}"',
    f'passwort = "{S}"',
    f'SSHPASS={S} sshpass -e ssh host',
    # Operadores, comentarios, corchete, comparacion, unpack
    f'if password != "{S}": pass',
    f'password /* prod */ = "{S}"',
    f'password = # prod\n"{S}"',
    f'config[:password] = "{S}"',
    f'config[password] = "{S}"',
    f'cfg["pass"+"word"] = "{S}"',
    f'if password.equals("{S}"): pass',
    f'if strcmp(password, "{S}") == 0: pass',
    f'if password in ["{S}"]: pass',
    f'(user, password) = ("admin", "{S}")',
    f'user, password = "admin", "{S}"',
    f'[password] = ["{S}"]',
    f'setattr(cfg, "password", "{S}")',
    f'passwords.push("{S}")',
    f'password .= "{S}";',
    f'PASSWORD ?= {S}',
    # Literales multilinea, heredoc, f-string, chr/bytes
    f'password = """\n{S}\n"""',
    f'password = "{S[:8]}\n{S[8:]}"',
    f'password = <<~EOS\n{S}\nEOS',
    f'$password = <<<EOT\n{S}\nEOT;',
    f"password = f\"{{'{S[:8]}'}}{{'{S[8:]}'}}\"",
    "password = ''.join(map(chr,[88,113,55,90,107,57,109]))",
    "password = bytes([88,113,55,90,107,57,109,80]).decode()",
    # Unicode/confusables/escapes en el nombre
    f'pаssword = "{S}"',
    f'ｐａｓｓｗｏｒｄ = "{S}"',
    'pass\u200bword = "' + S + '"',
    f'{{"pass\\u0077ord": "{S}"}}',
    # Placeholder envolvente / compuesto / referencia falsa
    f'password = "<{S}>"',
    f'password = "${{{S}}}"',
    'password = "testpassword"',
    'password = "MY_PASSWORD_IS_HUNTER2"',
    'password=MY_PASSWORD_IS_HUNTER2',
    # Metadato con valor tipo secreto
    f'password_label = "{S}{S}"',
    f'auth_provider = "{S}"',
    'token_name = "Xq7Zk9mP2wR8"',
    # XML/HTML
    f'<add key="password"\n value="{S}"/>',
    f'<input type="password" value="{S}">',
    f'<password><b>{S}</b></password>',
    f'<password>{S[:8]}<!--x-->{S[8:]}</password>',
    f'<key>password</key><data>{S}</data>',
    f'<xsl:variable name="password" select="\'{S}\'"/>',
    f'<input name="csrfmiddlewaretoken" value="{S}">',
    f'<meta name="csrf-token" content="{S}">',
    f'response.setHeader("X-Api-Key", "{S}")',
    # Cabeceras multi-valor y esquemas
    f'Cookie: session={S}; other={S}',
    f'Authorization: Digest response="{S}", cnonce="{S}"',
    f'Authorization: Bot {S}',
    f'Authorization: Signature keyId="k",signature="{S}"',
    f'Authorization: Bearer {S}!{S}',
    # PEM sin END con blanco
    f'-----BEGIN PRIVATE KEY-----\n\n{S}\n',
    # CLI
    f'app --verbose --password {S}',
    f'gpg --batch --passphrase {S} -c file',
    f'CMD ["app", "--password", "{S}"]',
    f'app --password \\\n  {S}',
    f'app --password -{S}',
    f'app --password="{S[:8]}""{S[8:]}"',
    f'sqlcmd -S db -U sa -P {S}',
    f'7z a -p{S} backup.7z files',
    f'keytool -storepass {S}',
    f'lftp -u admin,{S} ftp.example.test',
    f'smbclient //host/share -U admin%{S}',
    f'etcdctl --user root:{S} get /x',
    f'echo "alice:{S}" | chpasswd',
    f'net user alice {S} /add',
    f'schtasks /create /tn x /rp {S}',
    f'useradd -p {S} alice',
    # Contextos espacio/DSL
    f'machine db.example.test\n  login admin\n  password {S}',
    f'set --export PASSWORD {S}',
    f'SetEnv PASSWORD {S}',
    f'fastcgi_param PASSWORD {S};',
    f'env[PASSWORD] = {S}',
    f'masterauth {S}',
    f'user alice on >{S} allchannels +@all',
    f'olcRootPW: {S}',
    f'db.password {S}',
    f'set(DB_PASSWORD "{S}")',
    f'mapOf("password" to "{S}")',
    f'{{:password "{S}"}}',
    f'name="password"\r\n\r\n{S}',
    f'host:5432:db:admin:{S}',
    f'admin:{S}',
    # YAML
    f'secret:\n  value: {S}',
    f'passwords:\n  primary: {S}',
    f'defaults: &pw {S}\npassword: *pw',
    '- name: PASSWORD\n  # a\n  # b\n  # c\n  # d\n'
    f'  value: {S}',
    f'password: [\n  {S},\n  other\n]',
    f'password: {S[:8]}\n  {S[8:]}\nnext: x',
    f'password: "{S[:8]}\n  {S[8:]}"',
    f'password: !!binary |\n  {S}',
    f'kind: Secret\nstringData:\n  config.yaml: {S}',
    # SQL
    f"INSERT INTO users (username, password) "
    f"SELECT 'admin', '{S}';",
    f"COPY users (username, password) FROM STDIN;\n"
    f"admin\t{S}\n\\.",
    f"INSERT INTO config (value, key) VALUES ('{S}', "
    f"'password');",
    f"INSERT INTO users (username, password) VALUES "
    f"('admin', CONCAT('{S[:8]}', '{S[8:]}'));",
    f"INSERT INTO users (username, password) VALUES "
    f"('admin', $${S}$$);",
    f"CREATE USER admin IDENTIFIED BY '{S[:8]}''{S[8:]}';",
    f"PRAGMA rekey = '{S}';",
    f"EXEC sp_password NULL, '{S}', 'admin';",
    # Connection strings / DSN / token-usuario / ODBC
    f'admin:{S}@tcp(db.example.test:3306)/app',
    f'https://{S}@github.example.test/repo.git',
    f'Driver={{SQL Server}};Uid=sa;Pwd={{{S[:8]};{S[8:]}}};',
    # Formatos
    'https://api.telegram.org/bot123456789:AAE'
    + 'x' * 32 + '/sendMessage',
    'hvs.' + 'A1b2C3d4E5f6G7h8I9j0K1l2',  # partido: push protection
    '0x' + 'a1' * 32,
    'hash = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ'
    '$RdescudvJCsgt3ub+b+dWRWJTmaaJObG"',
    # Prosa y PII
    'your verification code is 987654',
    'tu código de acceso es 987654',
    'my password is correct horse battery staple9',
    'maría.pérez@correo.es',
    # Cola sin comillas y nombre largo
    f'password={S[:8]},{S[8:]}',
    'a' * 90 + f'password = "{S}"',
    'a' * 250 + f'password = "{S}"',
    # Caps de expresion/HCL
    f'variable "password" {{ description = "{"x" * 600}" '
    f'default = "{S}" }}',
    f'password = "ab" /*{"x" * 2100}*/ + "{S}"',
    # R2 v01/v19: tablas con cabecera sensible
    f"user,password\nana,{S}",
    f"user;password\nana;{S}",
    f"user\tpassword\nana\t{S}",
    f'"user","password"\n"ana","{S}"',
    f"password,user\n{S},ana",
    f"| user | password |\n|---|---|\n| ana | {S} |",
    f"id,user,password,role\n1,ana,{S},admin",
    # R2 v01: CLI/contextos nuevos
    f"::add-mask::{S}",
    f"ldapsearch -x -w {S} -b dc=example",
    f"consul kv put app/password {S}",
    f"az keyvault secret set --vault-name v --name s "
    f"--value {S}",
    f"snmpwalk -v2c -c {S} host",
    f'conn x\n  : PSK "{S}"',
    f"echo {S} | pass insert app/login",
    # R2 v01: JWK privado, bytes, keytab, ha1, htdigest
    '{"kty":"RSA","n":"abc","e":"AQAB","d":"' + S + S + '"}',
    '{"kty":"oct","k":"' + S + S + '"}',
    "private_key=[" + ",".join(
        str(i % 256) for i in range(64)) + "]",
    f"keytab_b64={S}{S}",
    f"ha1={S}{S}",
    f"ana:realm:{S}{S}",
    # R2 v01/v19: separador tras salto, fullwidth, nombre
    # codificado/comentado
    f"password\n= '{S}'",
    '{"password"\n: "' + S + '"}',
    f"password\r\n= '{S}'",
    f"password＝'{S}'",
    f"pass/**/word='{S}'",
    f"pass%77ord={S}",
    f'pass&#119;ord = "{S}"',
    f"<pass&#119;ord>{S}</pass&#119;ord>",
    # R2 v01: redaccion parcial (seed 24, cola tras coma)
    "seed phrase: " + " ".join(
        ["legal winner thank year wave sausage worth useful "
         "legal winner thank yellow"] * 2),
    f"password={S}, {S}",
    f'password="{S}", "{S}"',
    # R2 v01 residual 289 sin comillas
    f"password = MY_SECRET_{S}",
    "password = MY_PASSWORD_IS_HUNTER2",
    # R2 v01: pelados
    "backup codes:\n1234-5678\n2345-6789\n3456-7890",
    "123-45-6789",
    "legal winner thank year wave sausage worth useful "
    "legal winner thank yellow",
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" + S + S,
    "juan [at] correo [dot] es",
    # R2 v19 F4: YAML complejo, C#, Erlang, prosa sin separador
    f"? password\n: {S}",
    f'? "password"\n: {S}',
    f'public string Password {{ get; set; }} = "{S}";',
    f'public string Password {{ get; }} = "{S}";',
    f'-define(PASSWORD, "{S}").',
    f'#define PASSWORD "{S}"',
    f"usuario ana, clave {S} para entrar",
    f"password {S} for login",
    # R3 v01 646/504: mnemonic con about, numerado, comas,
    # por lineas con etiqueta; recovery inline.
    "abandon ability able about above absent absorb abstract "
    "absurd abuse access accident",
    "1. abandon 2. ability 3. able 4. about 5. above "
    "6. absent 7. absorb 8. abstract 9. absurd 10. abuse "
    "11. access 12. accident",
    "seed phrase:\nabandon\nability\nable\nabout\nabove\n"
    "absent\nabsorb\nabstract\nabsurd\nabuse\naccess\naccident",
    "abandon, ability, able, about, above, absent, absorb, "
    "abstract, absurd, abuse, access, accident",
    "recovery codes: ABCD-1234 EFGH-5678 IJKL-9012",
    # R3 v01 647: passphrase/frase sin comillas con =
    "passphrase = correct horse battery staple 9",
    "password = la casa de mi abuela 2024",
    # R3 v01 650: CLI/contextos
    f"doctl auth init -t {S}",
    f"openssl enc -aes-256-cbc -k {S} -in a -out b",
    f"echo {S} | gcloud secrets versions add s --data-file=-",
    f"gcloud secrets versions add s --data-file=- <<< {S}",
    f"ansible-playbook x --vault-password-file <(echo {S})",
    f"https://hooks.example.com/services/T000/B000/{S}{S}",
    # R3 v01 651: nombre partido/codificado
    f'pass\tword = "{S}"',
    f'pass\nword = "{S}"',
    'pass//x\nword = "' + S + '"',
    "obj[`pass${'word'}`] = \"" + S + "\"",
    f'p4ssw0rd = "{S}"',
    f'p a s s w o r d = "{S}"',
    f'cnffjbeq = "{S}"',
    f'70617373776f7264 = "{S}"',
    base64.b64encode(("password=" + S).encode()).decode(),
    f'pass&amp;#119;ord = "{S}"',
    # R3 v01 652: separadores, cola pipe, CURP/RFC/IMEI/TOTP
    f"password -> {S}",
    f"password equals {S}",
    f"password/{S}",
    f"password | {S}",
    f"password('{S}')",
    f"password: {S} | {S}2",
    "CURP: GODE561231HDFRRN09",
    "RFC: GODE561231GR8",
    "IMEI: 490154203237518",
    "JBSWY3DPEHPK3PXP",
    # R3 v14 F1: idiomas, unicode, tablas, metodos, default,
    # prosa multilingue, -p pegado
    f"mot_de_passe = {S}",
    f"wachtwoord = {S}",
    f"hasło = {S}",
    f"пароль = {S}",
    f"şifre = {S}",
    f"heslo = {S}",
    f"lozinka = {S}",
    f"adgangskode = {S}",
    f"salasana = {S}",
    f"ⓟⓐⓢⓢⓦⓞⓡⓓ = {S}",
    "ᴘᴀꜱꜱᴡᴏʀᴅ = " + S,
    "pass\u2060word = " + S,
    "pass\u202eword = " + S,
    "user     password\nana      " + S,
    "+------+----------+\n| user | password |\n"
    "+------+----------+\n| ana  | " + S + " |\n"
    "+------+----------+",
    "user password\nana " + S,
    f'password.set("{S}")',
    f'config.password.set("{S}")',
    f'login("ana", "{S}")',
    'New-Object PSCredential("ana",'
    '(ConvertTo-SecureString "' + S + '" -AsPlainText -Force))',
    "export PASSWORD=${X:-" + S + "}",
    "PASSWORD=${X:-" + S + "} ./app",
    f"La contraseña es: {S}",
    f"A senha é {S}",
    f"Le mot de passe est {S}",
    f"Das Passwort ist {S}",
    f"./app -p{S}",
    f"pass#word = {S}",
    f"pass/word = {S}",
    f"--mot-de-passe={S}",
    f"--wachtwoord {S}",
    f"password .. {S}",
    f"password ... {S}",
    f"รหัสผ่าน = {S}",
    f"κωδικός = {S}",
    f"парола = {S}",
]

LEGITIMOS = [
    'auth_provider = "google"',
    'password_hint = "mi perro"',
    'token_name = "session"',
    'object_key = "uploads/2026/photo-final.jpg"',
    'cache_key = "user:123:profile:v2"',
    'primary_key = "user_id_123456789"',
    'password = "${DB_PASSWORD}"',
    'password = "your-password-here"',
    'api_key = "AWS_SECRET_ACCESS_KEY"',
    "password = f'Bearer {token}'",
    'my password is required for login',
    'password required for login',
    'https://wa.me/message/abc123XYZ',
    '<dict><key>CFBundleIdentifier</key>'
    '<string>com.example.app</string></dict>',
    'credentials:\n  username: admin\n  host: db.example.test',
    'auth:\n  provider: google\n  type: oauth',
    'tokenizer = "bert-base-uncased"',
    'secretary = "Maria Garcia"',
    'compass = "north"',
    # R2: legitimos que no deben bloquear
    "user,password_hint\nana,mi perro",
    "user,password\nana,changeme",
    "| user | role |\n|---|---|\n| ana | admin |",
    "wget -w 5 https://example.com/file",
    "curl -c cookies.txt https://example.com",
    "consul kv put app/config produccion",
    "PSK required for this network",
    '{"kty":"RSA","n":"abc123def456","e":"AQAB"}',
    "private_key=[1,2,3,4]",
    "password = DB_PASSWORD",
    "password = MY_SECRET_VALUE",
    "password = miPassword",
    "la clave es importante para entrar",
    "SHA256:" + "aB3d" * 10,
    "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15"
    "d6c15b0f00a08",
    "https://ana@github.com/ana/repo.git",
    "git@github.com:ana/repo.git",
    "666-45-6789",
    "uno dos tres cuatro cinco seis siete ocho nueve diez "
    "once doce",
    'public string Name { get; set; } = "Ana";',
    "-define(TIMEOUT, 5000).",
    "? name\n: ana",
    # R3 v01 648: esquema JSON/OpenAPI y metadatos fecha/foto
    '{"password":{"type":"string","minLength":8}}',
    '{"type":"object","properties":{"password":'
    '{"type":"string","format":"password"}}}',
    'password_changed_at = "2026-01-01T00:00:00Z"',
    'token_issued_at = "2026-01-01"',
    'secret_created_at = "2026-01-01"',
    'passport_photo = "foto.jpg"',
    # R3 v01 649: vacio .env.example y lista compose
    "DB_PASSWORD=\nDB_HOST=localhost",
    "API_KEY=\nDEBUG=true",
    "secrets:\n  - db_password\n  - api_key",
    # R3: separador debil / estado / ruta no bloquean
    "auth/login",
    "password = required for login",
    "./app -p8080",
    "user     role\nana      admin",
]


class ScannerFormasRealesTest(unittest.TestCase):
    """Seq 32: formas reales que antes pasaban con scan_secrets=[]."""

    def test_tokens_de_proveedor(self):
        casos = [
            ("x='sk_live_" + "A1" * 20 + "'", "clave-stripe"),
            ("x='rk_live_" + "B2" * 20 + "'", "clave-stripe"),
            ("x='whsec_" + "C3" * 20 + "'", "clave-stripe"),
            ("bot='123456789:AA" + "B" * 33 + "'", "token-telegram"),
            ("x='SG." + "A" * 22 + "." + "B" * 43 + "'",
             "clave-sendgrid"),
            ("x='npm_" + "A" * 36 + "'", "token-npm"),
            ("x='hf_" + "A" * 34 + "'", "token-huggingface"),
            ("x='sbp_" + "a" * 40 + "'", "token-supabase"),
            ("x='sb_secret_" + "b" * 30 + "'", "token-supabase"),
        ]
        for texto, tipo in casos:
            with self.subTest(tipo=tipo):
                self.assertIn(tipo, tipos(texto))

    def test_password_sin_comillas_solo_letras(self):
        self.assertIn("secreto-asignado",
                      tipos("password = correcthorsebatterystaple"))
        self.assertIn("secreto-asignado",
                      tipos("DB_PASSWORD=sololetraslargas"))
        self.assertIn("secreto-asignado",
                      tipos("password: otraclavesincomillas"))

    def test_referencias_de_codigo_no_bloquean(self):
        for texto in ('password = os.environ["DB_PASSWORD"]',
                      "token = get_token()",
                      "api_key = settings.API_KEY",
                      "password = miPassword",
                      "token = getToken",
                      "password: String",
                      "tokenizer = 'un valor cualquiera largo'",
                      "secretary = 'un valor cualquiera largo'"):
            with self.subTest(texto=texto):
                self.assertEqual(ESCANER.scan_secrets(texto), [])

    def test_placeholder_solo_valor_completo(self):
        # Contener "Fake"/"EXAMPLE" como subcadena no exime.
        self.assertIn("secreto-asignado",
                      tipos('password = "Fake!RealPass123"'))
        self.assertIn("secreto-asignado", tipos(
            'aws_secret_access_key = '
            '"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"'))
        self.assertIn("clave-stripe", tipos(
            "key = 'sk_" "live_51H7exampleFakeNotReal1234567890abcd'"))
        # Valor completo placeholder si exime.
        for texto in ('api_key = "example-placeholder-key"',
                      'secret = "changeme"',
                      'api_key = "your-api-key-here"',
                      'token = "${API_TOKEN}"',
                      'password = "insert-password-here"'):
            with self.subTest(texto=texto):
                self.assertEqual(ESCANER.scan_secrets(texto), [])

    def test_secret_key_base_y_hex_generico(self):
        self.assertIn("secreto-asignado",
                      tipos('secret_key_base = "' + "a1" * 32 + '"'))
        self.assertIn("hex-largo",
                      tipos('signing = "' + "ab12" * 16 + '"'))
        # SHA de git (40) y checksum etiquetado no bloquean.
        self.assertEqual(ESCANER.scan_secrets("commit " + "ab12" * 10), [])
        self.assertEqual(
            ESCANER.scan_secrets("sha256: " + "ab12" * 16), [])

    def test_pii_sin_palabra_persona(self):
        self.assertIn("email-sensible", tipos(
            "contacto: maria.perez@" + "empresa.cu para facturas"))
        self.assertIn("telefono-sensible",
                      tipos("llama al +53 6123 4567 manana"))
        hallazgos = tipos(
            "Paciente: Juan Perez, nacido 1990-01-01, "
            "direccion Calle 27 #123")
        self.assertIn("nombre-sensible", hallazgos)
        self.assertIn("fecha-nacimiento", hallazgos)
        self.assertIn("direccion-sensible", hallazgos)

    def test_email_de_rol_y_ejemplo_no_es_pii(self):
        for texto in ('soporte = "ayuda@empresa.com"',
                      'contacto = "info@empresa.com"',
                      'usuario = "ana@example.com"'):
            with self.subTest(texto=texto):
                self.assertEqual(ESCANER.scan_secrets(texto), [])

    def test_iban_con_digito_de_control(self):
        self.assertIn("iban", tipos(
            "cuenta ES91 2100 0418 4502 0005 1332"))
        # Mismo IBAN con un digito cambiado: mod-97 invalido.
        self.assertNotIn("iban", tipos(
            "cuenta ES91 2100 0418 4502 0005 1333"))

class ScannerResidualSeq175Test(unittest.TestCase):
    """Seq 175: residuales que seguian con scan_secrets=[]."""

    def test_iban_minusculas_y_mixto(self):
        iban = "es91" + " 2100 0418 4502 0005 1332"
        self.assertIn("iban", tipos("cuenta " + iban))
        self.assertIn("iban", tipos(
            "cuenta " + iban.replace(" ", "")))          # compacto
        self.assertIn("iban", tipos(
            "cuenta " + iban.replace(" ", "-").title()
            + " para pagar"))                            # guiones+mixto
        self.assertIn("iban", tipos("cuenta " + iban + " para pagar"))
        # Mod-97 invalido en minusculas sigue sin bloquear.
        self.assertNotIn("iban", tipos("cuenta " + iban[:-1] + "3"))

    def test_nombre_y_direccion_sin_etiqueta(self):
        nombre = "Juan " + "Perez Garcia"
        direccion = "Calle " + "Mayor 5, 28013 Madrid"
        self.assertIn("nombre-y-direccion",
                      tipos(nombre + ", " + direccion))
        self.assertIn("nombre-y-direccion",
                      tipos(direccion + ", " + nombre))
        # Cada parte sola no es PII de una persona.
        self.assertEqual(ESCANER.scan_secrets(nombre + " vino ayer"), [])
        self.assertEqual(
            ESCANER.scan_secrets("la " + direccion.split(",")[0]
                            + " es peatonal"), [])

    def test_placeholder_con_digitos_o_simbolos_bloquea(self):
        for texto in ('password = "test' + '123456"',
                      'password = "changeme' + '123!"',
                      'password = "example-key' + '-1"',
                      'password = "111' + '111"'):
            with self.subTest(texto=texto):
                self.assertIn("secreto-asignado", tipos(texto))
        # Placeholder puro y email de rol siguen pasando.
        for texto in ('password = "your-password-here"',
                      'api_key = "example-placeholder-key"',
                      'secret = "changeme"',
                      'soporte = "ayuda@empresa.com"',
                      'contacto = "info@empresa.com"'):
            with self.subTest(texto=texto):
                self.assertEqual(ESCANER.scan_secrets(texto), [])

    def test_password_corta(self):
        self.assertIn("secreto-asignado", tipos('password = "a1b2c"'))
        self.assertIn("secreto-asignado", tipos("password = abc1234"))
        self.assertIn("secreto-asignado", tipos("password = abc123"))
        # Tipos anotados y referencias no bloquean con el umbral nuevo.
        for texto in ("password: string", "password: String",
                      "token: number", "password = getpass()",
                      "password = getpass",
                      "fun login(password: String, token: String) {}"):
            with self.subTest(texto=texto):
                self.assertEqual(ESCANER.scan_secrets(texto), [])

    def test_tarjeta_luhn(self):
        visa = "4111" + " 1111 1111 1111"
        self.assertIn("tarjeta", tipos("tarjeta " + visa))
        self.assertIn("tarjeta", tipos(visa.replace(" ", "-")))
        self.assertIn("tarjeta", tipos(visa.replace(" ", "")))
        self.assertIn("tarjeta", tipos("3782" + " 822463 10005"))
        # Luhn invalido, pedido y timestamp no bloquean.
        self.assertNotIn("tarjeta", tipos(visa[:-1] + "2"))
        self.assertEqual(ESCANER.scan_secrets("pedido 1234567812345678"),
                         [])
        self.assertEqual(ESCANER.scan_secrets("ts 1735689600000"), [])

    def test_dni_nie_letra_de_control(self):
        self.assertIn("dni", tipos("dni " + "12345678" + "Z"))
        self.assertIn("dni", tipos("12345678" + "-z"))
        self.assertIn("dni", tipos("nie " + "X1234567" + "L"))
        # Letra incorrecta: limite declarado, no bloquea.
        self.assertNotIn("dni", tipos("12345678" + "A"))

    def test_hex40_solo_con_etiqueta_de_secreto(self):
        hex40 = "ab12" * 10
        self.assertIn("hex40-etiquetado", tipos("clave: " + hex40))
        self.assertIn("hex40-etiquetado",
                      tipos("token de firma " + hex40))
        # Sin etiqueta puede ser un SHA de git: limite declarado.
        self.assertEqual(ESCANER.scan_secrets("commit " + hex40), [])
        self.assertEqual(ESCANER.scan_secrets(hex40), [])
        self.assertEqual(ESCANER.scan_secrets("hash " + hex40), [])


class IdentidadBloqueTest(unittest.TestCase):
    def test_fuente_unica_importacion(self):
        # Sin bloque duplicado en ningun script...
        for nombre in ("pr_review", "board", "kit_ciego"):
            texto = (RAIZ / "scripts" / (nombre + ".py")
                     ).read_text()
            self.assertNotIn("ESCANER-COMUN-INICIO", texto)
            self.assertIn("_escaner", texto)
        # ...y las funciones son EL MISMO objeto de _escaner.
        for modulo in MODULOS:
            self.assertIs(modulo.scan_secrets,
                          ESCANER.scan_secrets)
            self.assertIs(modulo.redact_secrets,
                          ESCANER.redact_secrets)
            self.assertIs(modulo._privacy_message,
                          ESCANER._privacy_message)
        self.assertEqual(ESCANER.scan_secrets.__module__,
                         "_escaner")


class CorpusCruzadoTest(unittest.TestCase):
    def test_bloqueados_en_ambos_sin_fuga(self):
        for modulo in MODULOS:
            for texto in BLOQUEADOS:
                with self.subTest(modulo=modulo.__name__,
                                  texto=texto[:60]):
                    redactado, hallazgos = \
                        modulo.redact_secrets(texto)
                    self.assertTrue(hallazgos, texto)
                    self.assertNotIn(S, redactado)
                    self.assertNotIn(S[8:], redactado)
                    self.assertNotIn("987654", redactado)
                    self.assertNotIn("staple9", redactado)
                    self.assertNotIn("HUNTER2", redactado)

    def test_legitimos_en_ambos(self):
        for modulo in MODULOS:
            for texto in LEGITIMOS:
                with self.subTest(modulo=modulo.__name__,
                                  texto=texto[:60]):
                    self.assertEqual(
                        modulo.scan_secrets(texto), [])


class CorpusEspejoTest(unittest.TestCase):
    """Seq 350-353, 455, 579-591 y 642-658: MISMO corpus.

    Antes este corpus vivia duplicado en dos auditorias.
    Los datos viven una sola vez en tests/corpus_secretos.py
    (e08) y se ejecutan aqui contra la fuente unica _escaner.py
    (e01; el test de identidad de arriba cubre pr_review).
    Secretos
    falsos por concatenacion; el valor no debe salir ni en
    redact ni en los hallazgos.
    """

    _MOD = ESCANER

    SECRETOS = corpus_secretos.SECRETOS

    LIMPIOS = corpus_secretos.LIMPIOS

    def test_secretos_detectados_y_redactados(self):
        for texto, secreto in self.SECRETOS:
            with self.subTest(texto=texto[:40]):
                redacted, findings = self._MOD.redact_secrets(texto)
                self.assertTrue(findings, texto)
                self.assertNotIn(secreto, redacted)
                self.assertNotIn(secreto, repr(findings))

    def test_legitimos_siguen_pasando(self):
        for texto in self.LIMPIOS:
            with self.subTest(texto=texto[:40]):
                self.assertEqual(self._MOD.scan_secrets(texto), [])


class SobreRedaccionTest(unittest.TestCase):
    def test_uri_credencial_no_se_come_host_ni_ruta(self):
        # R2 v01: mongodb+srv redactaba como email-sensible
        # comiendose host y ruta; manda credencial-url.
        for modulo in MODULOS:
            redactado, hallazgos = modulo.redact_secrets(
                "mongodb+srv://ana:" + S
                + "@cluster0.example.mongodb.net/app")
            self.assertEqual(
                [h["tipo"] for h in hallazgos],
                ["credencial-url"])
            self.assertIn(
                "@cluster0.example.mongodb.net/app", redactado)
            self.assertNotIn(S, redactado)


class RendimientoTest(unittest.TestCase):
    def test_sin_cuadratico(self):
        casos = [
            "a" * 20000,
            ("mysql " + "a " * 50) * 200,
            ("curl " + "a " * 50) * 200,
            "var x=1;" * 4000,
            "a." * 20000,
            "palabra " * 5000,
            "%77" * 10000,
            "&#119;" * 5000,
            "user,password\n" + "ana,valor123\n" * 2000,
            # 645: nombre sensible repetido sin valor era
            # cuadratico (password= x2000 = 19,9 s CPU).
            "password=" * 2000,
            "api_key=" * 2000,
            "password:" * 2000,
            "token=" * 2000,
        ]
        for texto in casos:
            for modulo in MODULOS:
                inicio = time.process_time()
                modulo.scan_secrets(texto)
                self.assertLess(
                    time.process_time() - inicio, 5.0,
                    texto[:30])


if __name__ == "__main__":
    unittest.main()

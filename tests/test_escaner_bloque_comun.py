"""Identidad del bloque escaner comun + corpus cruzado.

El bloque entre ESCANER-COMUN-INICIO/FIN debe ser identico
byte a byte en gemini_worker.py y pr_review.py: editar una
sola copia rompe este test. El corpus se ejecuta contra AMBOS
modulos con el mismo oraculo (el fragmento secreto no aparece
en redact_secrets y hay hallazgo; los legitimos no bloquean).
"""
import importlib.util
import pathlib
import time
import unittest

RAIZ = pathlib.Path(__file__).resolve().parent.parent
S = "Zx9Qw8Er7Ty6Ui5"


def _cargar(nombre):
    ruta = RAIZ / "scripts" / (nombre + ".py")
    spec = importlib.util.spec_from_file_location(nombre, ruta)
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


GW = _cargar("gemini_worker")
PR = _cargar("pr_review")
MODULOS = (GW, PR)

BLOQUEADOS = [
    # Nombre entero / frases / tallos pegados / vocabulario
    f'password.value = "{S}"',
    f'verification code = "{S}"',
    f'{{"codigo de acceso": "{S}"}}',
    f'dbpass = "{S}"',
    f'sessiontoken = "{S}"',
    f'apisecret = "{S}"',
    f'jwt = "{S}"',
    f'seed_phrase = "legal winner thank year wave sausage"',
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
    f'token_name = "Xq7Zk9mP2wR8"',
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
]


class IdentidadBloqueTest(unittest.TestCase):
    def test_bloque_identico_byte_a_byte(self):
        bloques = []
        for nombre in ("gemini_worker", "pr_review"):
            texto = (RAIZ / "scripts" / (nombre + ".py")
                     ).read_text()
            self.assertEqual(
                texto.count("# === ESCANER-COMUN-INICIO ==="), 1)
            self.assertEqual(
                texto.count("# === ESCANER-COMUN-FIN ==="), 1)
            ini = texto.index("# === ESCANER-COMUN-INICIO ===")
            fin = texto.index("# === ESCANER-COMUN-FIN ===")
            bloques.append(texto[ini:fin])
        self.assertEqual(bloques[0], bloques[1])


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

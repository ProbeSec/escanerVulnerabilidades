"""Pruebas con servidores falsos en 127.0.0.1 y una base de datos temporal."""
import contextlib
import io
import json
import os
import socket
import sqlite3
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.parse import parse_qsl, urlsplit

import requests

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from db import init_db
from utils import db as datos_db
from utils import scanner

os.environ["NO_PROXY"] = "127.0.0.1"

FORMULARIO = """
<form method="{metodo}" action="{accion}">
  <input type="hidden" name="token" value="abc">
  <input type="text" name="nombre" value="Ana">
  <input type="email" name="correo" value="ana@example.test">
  <textarea name="nota">hola</textarea>
  <select name="pais"><option value="es">ES</option><option value="pt" selected>PT</option></select>
  <input type="checkbox" name="avisos" checked>
  <input type="checkbox" name="publicidad">
  <input type="text" name="bloqueado" value="x" disabled>
  <input type="file" name="adjunto">
  <input type="submit" name="enviar" value="Enviar">
  <input type="submit" name="borrar" value="Borrar">
</form>
"""


class Manejador(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def responder(self):
        longitud = int(self.headers.get("Content-Length", 0))
        cuerpo = self.rfile.read(longitud).decode("utf-8")
        ruta = urlsplit(self.path)
        campos = parse_qsl(cuerpo or ruta.query, keep_blank_values=True)
        self.server.recibidas.append((self.command, ruta.path, campos))

        estado, cabeceras, texto = self.server.rutas[ruta.path](campos)
        cabeceras = {"Content-Type": "text/html; charset=utf-8", **cabeceras}
        self.send_response(estado)
        for nombre, valor in cabeceras.items():
            self.send_header(nombre, valor)
        self.end_headers()
        self.wfile.write(texto.encode("utf-8"))

    do_GET = do_POST = responder


def servidor():
    s = ThreadingHTTPServer(("127.0.0.1", 0), Manejador)
    s.rutas, s.recibidas = {}, []
    s.url = f"http://127.0.0.1:{s.server_port}"
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def puerto_libre():
    """Un puerto en el que no escucha nadie."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def pagina(texto):
    return lambda campos: (200, {}, texto)


def redirigir(destino, estado=302):
    return lambda campos: (estado, {"Location": destino}, "")


class BaseTemporal(unittest.TestCase):
    def setUp(self):
        carpeta = tempfile.TemporaryDirectory()
        self.addCleanup(carpeta.cleanup)
        self.ruta_db = os.path.join(carpeta.name, "scanner.db")
        for modulo in (init_db, datos_db, scanner):
            parche = mock.patch.object(modulo, "DB_PATH", self.ruta_db)
            parche.start()
            self.addCleanup(parche.stop)

    def consultar(self, sql):
        with contextlib.closing(sqlite3.connect(self.ruta_db)) as conexion:
            return conexion.execute(sql).fetchall()


class ConServidores(BaseTemporal):
    def setUp(self):
        super().setUp()
        init_db.init_db()
        self.local, self.ajeno = servidor(), servidor()
        for s in (self.local, self.ajeno):
            self.addCleanup(s.server_close)
            self.addCleanup(s.shutdown)
        self.ajeno.rutas["/x"] = pagina("you have an error in your sql syntax")
        self.url = self.local.url + "/"

    def montar(self, accion="/enviar", metodo="post", respuesta=None):
        self.local.rutas["/"] = pagina(FORMULARIO.format(metodo=metodo, accion=accion))
        self.local.rutas["/enviar"] = respuesta or pagina("ok")

    def simular(self, tipo="Ambos", confirmar=lambda plan: True):
        with contextlib.redirect_stdout(io.StringIO()) as salida:
            scanner.escanear_formularios(self.url)
            scanner.simular_ataques(self.url, tipo, confirmar=confirmar)
        return salida.getvalue()

    def envios(self):
        return [p for p in self.local.recibidas if p[1] != "/"]

    def ataques(self):
        return self.consultar("SELECT tipo_payload, campo_nombre, evidencia FROM ataques_detectados")


class Simulacion(ConServidores):

    def test_formulario_completo_cambiando_un_solo_campo(self):
        originales = [("token", "abc"), ("nombre", "Ana"), ("correo", "ana@example.test"),
                      ("nota", "hola"), ("pais", "pt"), ("avisos", "on"), ("enviar", "Enviar")]
        for metodo in ("post", "get"):
            with self.subTest(metodo=metodo):
                self.local.recibidas.clear()
                self.montar(metodo=metodo)
                self.simular("SQLi")
                cambiados = []
                referencia, *con_payload = self.envios()
                self.assertEqual(referencia[2], originales)
                for _, _, campos in con_payload:
                    self.assertEqual([n for n, _ in campos], [n for n, _ in originales])
                    distintos = [(n, v) for (n, v), (_, o) in zip(campos, originales) if v != o]
                    self.assertEqual(len(distintos), 1)
                    cambiados.extend(distintos)
                self.assertCountEqual(cambiados, [(n, c) for n in ("nombre", "correo", "nota") for c in ("'", '"')])

    def test_sin_confirmacion_no_se_envia_nada(self):
        self.montar()
        for confirmar in (None, lambda plan: False):
            self.simular(confirmar=confirmar)
        self.assertEqual(self.envios(), [])

    def test_resumen_para_confirmar(self):
        self.montar()
        planes = []
        self.simular(confirmar=lambda plan: planes.append(plan))
        self.assertEqual(planes[0]["host"], f"127.0.0.1:{self.local.server_port}")
        self.assertEqual(len(planes[0]["formularios"]), 1)
        self.assertEqual(planes[0]["peticiones"], 3 * 6 + 1)

    def test_accion_en_otro_origen(self):
        for accion in (self.ajeno.url + "/x",
                       f"http://localhost:{self.local.server_port}/enviar",
                       self.ajeno.url + "\\@127.0.0.1:%d/x" % self.local.server_port):
            with self.subTest(accion=accion):
                self.montar(accion=accion)
                salida = self.simular()
                self.assertIn("otro origen", salida)
                self.assertEqual(self.envios(), [])
                self.assertEqual(self.ajeno.recibidas, [])

    def test_redireccion_del_envio_a_otro_origen(self):
        for estado in (302, 307):
            with self.subTest(estado=estado):
                self.montar(respuesta=redirigir(self.ajeno.url + "/x", estado))
                salida = self.simular()
                self.assertIn("Redirección a otro origen omitida", salida)
                self.assertEqual(self.ajeno.recibidas, [])
                self.assertEqual(self.ataques(), [])

    def test_redireccion_en_el_mismo_origen(self):
        self.montar(respuesta=redirigir("/fin", 307))
        self.local.rutas["/fin"] = lambda campos: (200, {}, dict(campos)["nombre"])
        self.simular("XSS")
        self.assertIn(("XSS", "nombre", "Reflejo en respuesta"), self.ataques())

    def test_pagina_que_redirige_a_otro_origen(self):
        self.montar()
        self.simular(confirmar=lambda plan: False)  # deja la URL escaneada
        self.local.rutas["/"] = redirigir(self.ajeno.url + "/x")
        with contextlib.redirect_stdout(io.StringIO()) as salida:
            scanner.simular_ataques(self.url, confirmar=lambda plan: True)
        self.assertIn("redirige a otro origen", salida.getvalue())
        self.assertEqual(self.ajeno.recibidas, [])
        self.assertEqual(self.envios(), [])

    def test_sqli_reflejado_sin_error_no_cuenta(self):
        self.montar(respuesta=lambda campos: (200, {}, " ".join(v for _, v in campos)))
        self.simular("SQLi")
        self.assertEqual(self.ataques(), [])

    def test_sqli_con_error_de_base_de_datos(self):
        def respuesta(campos):
            roto = dict(campos)["nombre"] == "'"
            return 500 if roto else 200, {}, "You have an error in your SQL syntax" if roto else "ok"

        self.montar(respuesta=respuesta)
        self.simular("SQLi")
        self.assertEqual(self.ataques(), [("SQLi", "nombre", "Error SQL detectado")])

    def test_error_presente_sin_payload_no_cuenta(self):
        # El error sale al enviar el formulario tal cual, pero no en la página que lo contiene
        self.montar(respuesta=pagina("You have an error in your SQL syntax"))
        self.simular("SQLi")
        self.assertEqual(len(self.envios()), 7)
        self.assertEqual(self.ataques(), [])

    def test_sin_referencia_no_se_prueba_sqli(self):
        originales = lambda campos: dict(campos)["nombre"] == "Ana" and dict(campos)["nota"] == "hola" \
            and dict(campos)["correo"] == "ana@example.test"
        self.montar(respuesta=lambda campos: redirigir(self.ajeno.url + "/x")(campos)
                    if originales(campos) else (200, {}, "You have an error in your SQL syntax"))
        salida = self.simular("SQLi")
        self.assertIn("no se prueba SQLi", salida)
        self.assertEqual(len(self.envios()), 1)
        self.assertEqual(self.ajeno.recibidas, [])
        self.assertEqual(self.ataques(), [])

    def test_solo_xss_no_envia_referencia(self):
        self.montar()
        self.simular("XSS")
        self.assertEqual(len(self.envios()), 3 * 4)

    def test_xss_solo_si_la_respuesta_es_html(self):
        casos = (("text/html", True), ("application/xhtml+xml", True), ("Text/HTML; charset=utf-8", True),
                 ("text/plain", False), ("application/json", False), ("", False))
        for tipo, cuenta in casos:
            with self.subTest(tipo=tipo):
                with contextlib.closing(sqlite3.connect(self.ruta_db)) as conexion, conexion:
                    conexion.execute("DELETE FROM ataques_detectados")
                self.montar(respuesta=lambda campos: (200, {"Content-Type": tipo},
                                                      " ".join(v for _, v in campos)))
                self.simular("XSS")
                self.assertEqual(bool(self.ataques()), cuenta)


def consulta_sqlite(consulta):
    """Ruta que busca "nombre" en un SQLite real y muestra su error tal cual."""
    def responder(campos):
        with contextlib.closing(sqlite3.connect(":memory:")) as conexion:
            conexion.execute("CREATE TABLE usuarios (nombre TEXT)")
            try:
                consulta(conexion, dict(campos)["nombre"])
            except sqlite3.Error as e:
                return 500, {}, str(e)
        return 200, {}, "ok"

    return responder


class ErroresDeMotor(ConServidores):
    def payloads_detectados(self):
        return self.consultar("SELECT campo_nombre, payload FROM ataques_detectados")

    def test_sqlite_vulnerable(self):
        # La comilla que rompe la consulta depende de cuál rodee el valor. Concatenar es el fallo a detectar.
        for comilla in ("'", '"'):
            with self.subTest(comilla=comilla):
                with contextlib.closing(sqlite3.connect(self.ruta_db)) as conexion, conexion:
                    conexion.execute("DELETE FROM ataques_detectados")
                self.montar(respuesta=consulta_sqlite(lambda conexion, valor: conexion.execute(
                    f"SELECT * FROM usuarios WHERE nombre = {comilla}{valor}{comilla}")))
                salida = self.simular("SQLi")
                self.assertIn("Error detectado: unrecognized token", salida)
                self.assertEqual(self.payloads_detectados(), [("nombre", comilla)])

    def test_sqlite_con_consulta_parametrizada(self):
        self.montar(respuesta=consulta_sqlite(lambda conexion, valor: conexion.execute(
            "SELECT * FROM usuarios WHERE nombre = ?", (valor,))))
        self.simular("SQLi")
        self.assertEqual(self.ataques(), [])

    def test_postgresql_mensajes_simulados(self):
        # No hay un servidor PostgreSQL real: se copia la forma de sus mensajes
        for comilla, tipo in (("'", "string"), ('"', "identifier")):
            with self.subTest(comilla=comilla):
                with contextlib.closing(sqlite3.connect(self.ruta_db)) as conexion, conexion:
                    conexion.execute("DELETE FROM ataques_detectados")
                error = f"ERROR:  unterminated quoted {tipo} at or near ..."
                self.montar(respuesta=lambda campos: (500, {}, error)
                            if dict(campos)["nombre"] == comilla else (200, {}, "ok"))
                self.simular("SQLi")
                self.assertEqual(self.payloads_detectados(), [("nombre", comilla)])


class Cabeceras(BaseTemporal):
    def test_un_escaneo_con_error_no_se_guarda(self):
        init_db.init_db()
        self.assertFalse(datos_db.guardar_resultado_escaneo({"URL": "u", "Error": "sin respuesta"}))
        self.assertEqual(self.consultar("SELECT * FROM resultados_escaneos"), [])
        self.assertTrue(datos_db.guardar_resultado_escaneo({"URL": "u", "Cabeceras Ausentes": []}))


class CamposProbados(ConServidores):
    """Cuándo un campo sin hallazgos deja de estar "Por probar"."""

    def probados(self):
        return {campo for _, _, campo in datos_db.campos_probados()}

    def test_hacen_falta_los_dos_tipos(self):
        self.montar()
        self.simular("XSS")
        self.assertEqual(self.probados(), set())
        self.simular("SQLi")
        self.assertEqual(self.probados(), {"nombre", "correo", "nota"})

    def test_un_envio_fallido_u_omitido_deja_el_campo_por_probar(self):
        casos = (("redirigido fuera", redirigir(self.ajeno.url + "/x")), ("rechazado", lambda c: (403, {}, "no")))
        for nombre, fallo in casos:
            with self.subTest(nombre):
                self.montar()
                self.simular()
                self.assertEqual(self.probados(), {"nombre", "correo", "nota"})
                # un solo payload falla: el resultado limpio anterior ya no vale para ese campo
                self.montar(respuesta=lambda c: fallo(c) if dict(c)["correo"] == "'" else (200, {}, "ok"))
                self.simular()
                self.assertEqual(self.probados(), {"nombre", "nota"})

    def test_un_formulario_que_falla_sin_payload_queda_por_probar(self):
        for respuesta in (pagina("You have an error in your SQL syntax"), lambda c: (500, {}, "error")):
            self.montar(respuesta=respuesta)
            salida = self.simular()
            self.assertIn("ya da error sin ningún payload", salida)
            self.assertEqual(self.probados(), set())
            self.assertEqual(self.ataques(), [])

    def test_sin_referencia_sqli_no_se_dan_por_probados(self):
        self.montar(respuesta=redirigir(self.ajeno.url + "/x"))
        self.simular()
        self.assertEqual(self.probados(), set())

    def test_detener_a_medias(self):
        parada = threading.Event()

        def responder(campos):
            if dict(campos)["correo"] != "ana@example.test":
                parada.set()  # al llegar al segundo campo
            return 200, {}, "ok"

        self.montar(respuesta=responder)
        with contextlib.redirect_stdout(io.StringIO()):
            scanner.escanear_formularios(self.url)
            scanner.simular_ataques(self.url, confirmar=lambda plan: True, detener=parada)
        self.assertEqual(self.probados(), {"nombre"})


class EstadoYRiesgo(BaseTemporal):
    def setUp(self):
        super().setUp()
        init_db.init_db()

    def escaneo(self, url):
        datos_db.guardar_resultado_escaneo({"URL": url, "Cabeceras Ausentes": ["A", "B", "C", "D", "E"]})

    def riesgos(self):
        return dict(self.consultar("SELECT url, nivel_riesgo FROM resultados_escaneos"))

    def test_solo_cabeceras_ausentes_es_bajo(self):
        self.escaneo("u")
        self.assertEqual(self.riesgos(), {"u": "Bajo"})

    def test_un_hallazgo_confirmado_sube_a_alto(self):
        self.escaneo("antes")
        datos_db.guardar_ataque_detectado("antes", "GET", "a", "q", "XSS", "x", "Reflejo en respuesta")
        datos_db.guardar_ataque_detectado("despues", "GET", "a", "q", "SQLi", "'", "Error SQL detectado")
        self.escaneo("despues")
        self.assertEqual(self.riesgos(), {"antes": "Alto", "despues": "Alto"})

    def test_historial_guardado_se_recalcula(self):
        with contextlib.closing(sqlite3.connect(self.ruta_db)) as conexion, conexion:
            conexion.executemany("INSERT INTO resultados_escaneos (url, nivel_riesgo) VALUES (?, ?)",
                                 [("cabeceras", "Alto"), ("medio", "Medio"), ("reflejo", "Bajo"), ("real", "Bajo")])
            conexion.executemany("""INSERT INTO ataques_detectados (url, accion, campo_nombre, tipo_payload, evidencia)
                                    VALUES (?, 'a', 'q', 'SQLi', ?)""",
                                 [("reflejo", "Reflejo en respuesta"),
                                  ("real", "Reflejo en respuesta, Error SQL detectado")])
        init_db.init_db()
        self.assertEqual(self.riesgos(), {"cabeceras": "Bajo", "medio": "Bajo", "reflejo": "Bajo", "real": "Alto"})
        self.assertEqual(datos_db.campos_vulnerables(), {("real", "a", "q")})

    def test_la_exportacion_distingue_por_probar_de_vulnerable(self):
        for campo in ("q", "r"):
            datos_db.guardar_formulario("u", "GET", "a", campo, "text", True)
        datos_db.guardar_ataque_detectado("u", "GET", "a", "q", "XSS", "x", "Reflejo en respuesta")
        carpeta = os.path.dirname(self.ruta_db)
        with mock.patch.object(datos_db, "ruta_documentos_vulnerabilidades", lambda n: os.path.join(carpeta, n)):
            with open(datos_db.exportar_a_json(), encoding="utf-8") as f:
                estados = {c["campo_nombre"]: c["estado"] for c in json.load(f)["formularios"]}
        self.assertEqual(estados, {"q": "Vulnerable", "r": "Por probar"})


class Errores(BaseTemporal):
    def setUp(self):
        super().setUp()
        init_db.init_db()

    def test_puerto_sin_nada_escuchando(self):
        puerto = puerto_libre()
        url = f"http://127.0.0.1:{puerto}/"
        esperado = f"No hay nada escuchando en 127.0.0.1:{puerto}. ¿Está arrancada la web o falta el puerto?"
        resultado = scanner.escanear_cabeceras(url)
        self.assertEqual(resultado["Error"], esperado)
        self.assertTrue(resultado["Detalle"])
        with contextlib.redirect_stdout(io.StringIO()) as salida:
            scanner.escanear_formularios(url)
        self.assertIn(esperado + "\nDetalle técnico: ", salida.getvalue())

    def test_otros_errores(self):
        casos = (
            (requests.ConnectionError(socket.gaierror()), "No se encuentra el servidor a.test"),
            (requests.ReadTimeout(), "a.test:80 no ha respondido a tiempo"),
            (requests.exceptions.SSLError(), "conexión segura con a.test:80"),
            (requests.ConnectionError(ConnectionResetError()), "No se pudo completar la petición a a.test:80"),
        )
        for error, esperado in casos:
            with self.subTest(esperado=esperado):
                self.assertIn(esperado, scanner.explicar_error("http://a.test/", error))
        self.assertIn("empezar por http://", scanner.explicar_error("a.test", requests.exceptions.MissingSchema()))

    def test_hsts_solo_cuenta_por_https(self):
        for esquema, ausente in (("http", False), ("https", True)):
            respuesta = requests.Response()
            respuesta.url, respuesta.status_code = f"{esquema}://a.test/", 200
            with self.subTest(esquema=esquema), mock.patch.object(scanner.requests, "get", return_value=respuesta):
                resultado = scanner.escanear_cabeceras("http://a.test/")  # cuenta la URL final
                self.assertEqual("Strict-Transport-Security" in resultado["Cabeceras Ausentes"], ausente)


class Origen(unittest.TestCase):
    def test_subida_a_https(self):
        subida = scanner.es_subida_a_https
        self.assertTrue(subida("http://a.test/x", "https://a.test/y"))
        self.assertTrue(subida("http://a.test:80/", "https://a.test:443/"))
        self.assertFalse(subida("http://a.test/", "https://www.a.test/"))
        self.assertFalse(subida("http://a.test:8080/", "https://a.test/"))
        self.assertFalse(subida("http://a.test/", "https://a.test:8443/"))
        self.assertFalse(subida("https://a.test/", "http://a.test/"))

    def test_la_url_final_https_es_el_origen(self):
        def respuesta(url, estado, texto="", destino=None):
            r = requests.Response()
            r.url, r.status_code, r._content, r.encoding = url, estado, texto.encode(), "utf-8"
            if destino:
                r.headers["Location"] = destino
            return r

        sesion = mock.Mock()  # sin red: respuestas fabricadas
        sesion.request.side_effect = [
            respuesta("http://a.test/", 301, destino="https://a.test/"),
            respuesta("https://a.test/", 200,
                      '<form action="http://a.test/x"><input name="q"></form>'),
        ]
        with mock.patch.object(scanner.sqlite3, "connect") as conectar:
            conectar.return_value.cursor.return_value.fetchall.return_value = [("SQLi", "'")]
            plan = scanner.preparar_simulacion("http://a.test/", "Ambos", sesion)

        self.assertEqual(plan["origen"], ("https", "a.test", 443))
        self.assertEqual(plan["formularios"], [])  # la acción en http ya es otro origen
        self.assertEqual(len(plan["avisos"]), 1)


class Migracion(BaseTemporal):
    def test_patrones_de_error_nuevos(self):
        nuevos = ("unrecognized token", "unterminated quoted string", "unterminated quoted identifier")
        init_db.init_db()
        with contextlib.closing(sqlite3.connect(self.ruta_db)) as conexion, conexion:
            conexion.execute("DELETE FROM errores_sql WHERE patron IN (?, ?, ?)", nuevos)
        antes = datos_db.obtener_errores_sql()

        init_db.init_db()
        init_db.init_db()  # repetirla no duplica nada

        self.assertCountEqual(datos_db.obtener_errores_sql(), [*antes, *nuevos])

    def test_base_antigua(self):
        init_db.init_db()
        with contextlib.closing(sqlite3.connect(self.ruta_db)) as conexion, conexion:
            conexion.execute("DELETE FROM payloads WHERE tipo = 'SQLi'")
            conexion.executemany("INSERT INTO payloads (tipo, cadena) VALUES ('SQLi', ?)",
                                 [("' OR 1=1--",), ("'; DROP TABLE users;--",)])
            conexion.execute("DELETE FROM cabeceras_seguridad WHERE nombre_cabecera = 'X-Content-Type-Options'")
            conexion.execute("INSERT INTO cabeceras_seguridad (nombre_cabecera) VALUES ('X-XSS-Protection')")
            conexion.execute("INSERT INTO ataques_detectados (url, payload) VALUES ('u', ?)",
                             ("'; DROP TABLE users;--",))
            conexion.execute("INSERT INTO resultados_escaneos (url, vulnerabilidades) VALUES ('u', 'X-XSS-Protection')")

        init_db.init_db()
        init_db.init_db()  # repetirla no duplica nada

        sqli = self.consultar("SELECT cadena FROM payloads WHERE tipo = 'SQLi'")
        self.assertCountEqual(sqli, [("'",), ('"',)])
        self.assertEqual(self.consultar("SELECT COUNT(*) FROM payloads WHERE tipo = 'XSS'"), [(4,)])
        cabeceras = [c for c, in self.consultar("SELECT nombre_cabecera FROM cabeceras_seguridad")]
        self.assertNotIn("X-XSS-Protection", cabeceras)
        self.assertEqual(cabeceras.count("X-Content-Type-Options"), 1)
        self.assertEqual(self.consultar("SELECT payload FROM ataques_detectados"), [("'; DROP TABLE users;--",)])
        self.assertEqual(self.consultar("SELECT vulnerabilidades FROM resultados_escaneos"), [("X-XSS-Protection",)])


if __name__ == "__main__":
    unittest.main()

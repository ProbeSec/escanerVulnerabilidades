"""Pruebas con servidores falsos en 127.0.0.1 y una base de datos temporal."""
import contextlib
import io
import os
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


class Simulacion(BaseTemporal):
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


class Cabeceras(BaseTemporal):
    def test_un_escaneo_con_error_no_se_guarda(self):
        init_db.init_db()
        self.assertFalse(datos_db.guardar_resultado_escaneo({"URL": "u", "Error": "sin respuesta"}))
        self.assertEqual(self.consultar("SELECT * FROM resultados_escaneos"), [])
        self.assertTrue(datos_db.guardar_resultado_escaneo({"URL": "u", "Cabeceras Ausentes": []}))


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

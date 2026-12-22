"""Pruebas de la interfaz contra servidores falsos. Se omiten si no hay pantalla."""
import gc
import os
import threading
import time
import tkinter
import unittest
from unittest import mock

from test_scanner import BaseTemporal, FORMULARIO, init_db, pagina, puerto_libre, servidor

import main_gui


class Interfaz(BaseTemporal):
    def setUp(self):
        super().setUp()
        init_db.init_db()
        self.local = servidor()
        self.addCleanup(self.local.server_close)
        self.addCleanup(self.local.shutdown)
        self.local.rutas["/"] = pagina(FORMULARIO.format(metodo="post", accion="/enviar"))
        # el error de base de datos solo aparece cuando algún campo lleva una comilla
        self.local.rutas["/enviar"] = lambda campos: (200, {}, "you have an error in your sql syntax"
                                                      if {"'", '"'} & {v for _, v in campos} else "ok")
        try:
            self.app = main_gui.Aplicacion()
        except tkinter.TclError as e:
            self.skipTest(f"sin pantalla: {e}")
        self.addCleanup(gc.collect)
        self.addCleanup(self.app.destroy)
        self.app.withdraw()
        self.app.entrada_url.insert(0, self.local.url + "/")

    def esperar(self):
        limite = time.monotonic() + 20
        while str(self.app.boton_detener.cget("state")) != "disabled" or self.app.hilo.is_alive() \
                or not self.app.cola.empty():
            self.assertLess(time.monotonic(), limite, "la tarea no terminó")
            self.app.update()
            time.sleep(0.01)

    def envios(self):
        return [p for p in self.local.recibidas if p[1] == "/enviar"]

    def filas(self, tabla):
        return [tabla.item(i, "values") for i in tabla.get_children()]

    def simular(self, respuesta):
        self.app.escanear(False, True)
        self.esperar()
        hilos = []

        def preguntar(*args, **opciones):
            hilos.append(threading.current_thread())
            self.assertEqual(opciones["default"], "no")
            return respuesta

        with mock.patch.object(main_gui.messagebox, "askyesno", preguntar):
            self.app.simular()
            self.esperar()
        self.assertEqual(hilos, [threading.main_thread()])

    def test_escaneo_completo_rellena_las_tablas(self):
        self.app.escanear(True, True)
        self.esperar()
        self.assertEqual(len(self.filas(self.app.tabla_cabeceras)), 5)
        estados = {f[3]: f[5] for f in self.filas(self.app.tabla_formularios)}
        self.assertEqual(estados["nombre"], "Por probar")
        self.assertEqual(estados["token"], "")
        self.assertIn(("Strict-Transport-Security", "No aplica (http)"), self.filas(self.app.tabla_cabeceras))
        self.assertEqual(self.app.cifra_riesgo.cget("text"), "Bajo")
        self.app.mostrar("Historial")
        self.assertEqual(len(self.app.tabla_historial.get_children()), 1)

    def test_campos_sin_hallazgos_tras_simular(self):
        self.local.rutas["/enviar"] = pagina("ok")
        self.simular(True)
        estados = {f[3]: f[5] for f in self.filas(self.app.tabla_formularios)}
        self.assertEqual({estados[c] for c in ("nombre", "correo", "nota")}, {"Sin hallazgos"})
        self.assertEqual(estados["bloqueado"], "Por probar")  # desactivado: nunca se envía
        self.assertEqual(self.app.cifra_por_probar.cget("text"), "1")
        self.assertEqual(self.app.cifra_riesgo.cget("text"), "Bajo")

    def test_ataques_cuenta_payloads_distintos(self):
        self.simular(True)
        self.simular(True)  # la base guarda las repeticiones; la tabla no las cuenta
        self.assertEqual(self.consultar("SELECT COUNT(*) FROM ataques_detectados"), [(12,)])
        self.app.mostrar("Ataques")
        tabla = self.app.tabla_ataques
        self.assertEqual([f[1] for f in self.filas(tabla)], ["2 payloads"] * 3)
        for grupo in tabla.get_children():
            self.assertEqual(len(tabla.get_children(grupo)), 2)

    def test_accion_corta_y_url_completa_al_seleccionar(self):
        self.app.escanear(False, True)
        self.esperar()
        tabla = self.app.tabla_formularios
        fila = tabla.get_children()[0]
        self.assertEqual(tabla.item(fila, "values")[2], "/enviar")
        tabla.selection_set(fila)
        self.app.update()
        self.assertIn(f"{self.local.url}/enviar", tabla.detalle.get("1.0", "end"))

    def test_las_tablas_caben_sin_desplazamiento_horizontal(self):
        self.simular(True)
        self.app.geometry("1000x700")
        self.app.deiconify()
        for pagina, tabla in (("Escaneo", self.app.tabla_formularios), ("Simulación", self.app.tabla_hallazgos),
                              ("Historial", self.app.tabla_historial), ("Ataques", self.app.tabla_ataques)):
            with self.subTest(pagina=pagina):
                self.app.mostrar(pagina)
                self.app.update()
                self.assertEqual(tabla.xview(), (0.0, 1.0))

    def test_error_de_conexion_en_lenguaje_claro(self):
        self.app.entrada_url.delete(0, "end")
        self.app.entrada_url.insert(0, f"http://127.0.0.1:{puerto_libre()}/")
        self.app.escanear(True, True)
        self.esperar()
        self.assertIn("No hay nada escuchando en 127.0.0.1:", self.app.aviso_mensaje.cget("text"))
        self.assertIn("Detalle técnico:", self.app.aviso_detalle.cget("text"))
        self.assertEqual(self.app.aviso.winfo_manager(), "grid")

    def test_sin_confirmar_no_envia(self):
        self.simular(False)
        self.assertEqual(self.envios(), [])

    def test_hallazgos_y_contador(self):
        self.simular(True)
        self.assertEqual(len(self.envios()), 19)
        # seis payloads en tres campos: tres grupos desplegables, y las cifras cuentan campos
        self.assertEqual([f[1] for f in self.filas(self.app.tabla_hallazgos)], ["2 payloads"] * 3)
        for grupo in self.app.tabla_hallazgos.get_children():
            self.assertEqual(len(self.app.tabla_hallazgos.get_children(grupo)), 2)
        self.assertEqual(self.app.contador.cget("text"), "3")
        self.assertEqual(self.app.cifra_sqli.cget("text"), "3")
        # al confirmar hallazgos, los campos escaneados pasan a Vulnerable y el riesgo a Alto
        estados = {f[3]: f[5] for f in self.filas(self.app.tabla_formularios)}
        self.assertEqual({estados[c] for c in ("nombre", "correo", "nota")}, {"Vulnerable"})
        self.assertEqual(self.app.cifra_riesgo.cget("text"), "Alto")
        self.app.mostrar("Ataques")
        self.assertEqual(len(self.filas(self.app.tabla_ataques)), 3)

    def test_exportar_en_los_cuatro_formatos(self):
        carpeta = os.path.dirname(self.ruta_db)
        self.app.nombre_archivo.insert(0, "informe")
        with mock.patch.object(main_gui.base_datos, "DB_PATH", self.ruta_db), \
                mock.patch("utils.db.ruta_documentos_vulnerabilidades", lambda n: os.path.join(carpeta, n)), \
                mock.patch.object(main_gui, "abrir_carpeta_contenedora"), \
                mock.patch.object(main_gui.messagebox, "showinfo") as aviso:
            for que in ("escaneos", "ataques"):
                for formato in ("json", "csv"):
                    with self.subTest(que=que, formato=formato):
                        self.app.que_exportar.set(que)
                        self.app.formato.set(formato)
                        self.app.exportar()
                        ruta = os.path.join(carpeta, f"informe.{formato}")
                        self.assertTrue(os.path.getsize(ruta))
                        os.remove(ruta)
        self.assertEqual(aviso.call_count, 4)

    def test_detener_corta_los_envios(self):
        def detener_al_primer_envio(campos):
            self.app.detener.set()  # un Event: se puede activar desde cualquier hilo
            return 200, {}, "ok"

        self.local.rutas["/enviar"] = detener_al_primer_envio
        self.simular(True)
        self.assertEqual(len(self.envios()), 1)
        self.assertEqual(self.app.estado.cget("text"), "Detenido")


if __name__ == "__main__":
    unittest.main()

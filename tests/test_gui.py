"""Pruebas de la interfaz contra servidores falsos. Se omiten si no hay pantalla."""
import os
import threading
import time
import tkinter
import unittest
from unittest import mock

from test_scanner import BaseTemporal, FORMULARIO, init_db, pagina, servidor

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
        self.assertIn("nombre", [f[3] for f in self.filas(self.app.tabla_formularios)])
        self.app.mostrar("Historial")
        self.assertEqual(len(self.app.tabla_historial.get_children()), 1)

    def test_sin_confirmar_no_envia(self):
        self.simular(False)
        self.assertEqual(self.envios(), [])

    def test_hallazgos_y_contador(self):
        self.simular(True)
        self.assertEqual(len(self.envios()), 19)
        self.assertEqual(len(self.filas(self.app.tabla_hallazgos)), 6)
        self.assertEqual(self.app.contador.cget("text"), "Ataques detectados: 6")
        self.app.mostrar("Ataques")
        self.assertEqual(len(self.filas(self.app.tabla_ataques)), 6)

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

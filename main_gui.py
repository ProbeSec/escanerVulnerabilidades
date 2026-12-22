# Importaciones
import os, platform, queue, sqlite3, subprocess, threading
from tkinter import messagebox, font as tkfont
import ttkbootstrap as ttk
from utils.scanner import escanear_cabeceras, escanear_formularios, simular_ataques
from utils.db import guardar_resultado_escaneo, exportar_a_json, exportar_a_csv, exportar_ataques_a_json, exportar_ataques_a_csv
from db import init_db as base_datos


FUENTE = "Segoe UI"
COLORES = {
    "mal": "#ff7b72",     # riesgo alto, cabecera ausente, SQLi
    "aviso": "#e3b341",   # riesgo medio, campo vulnerable, XSS
    "bien": "#56d364",    # riesgo bajo, cabecera presente
}
COLOR_RIESGO = {"Alto": "mal", "Medio": "aviso", "Bajo": "bien"}
COLOR_ATAQUE = {"SQLi": "mal", "XSS": "aviso"}


# Consulta de solo lectura con su propia conexión
def consultar(sql, parametros=()):
    conexion = sqlite3.connect(base_datos.DB_PATH)
    try:
        return conexion.execute(sql, parametros).fetchall()
    finally:
        conexion.close()


# Método que abre la carpeta donde se ha guardado el archivo exportado, según el sistema operativo
def abrir_carpeta_contenedora(ruta_archivo):
    carpeta = os.path.dirname(os.path.abspath(ruta_archivo))
    sistema = platform.system()
    try:
        if sistema == "Windows":
            os.startfile(carpeta)
        elif sistema == "Darwin":  # macOS
            subprocess.Popen(["open", carpeta])
        else:  # Linux
            subprocess.Popen(["xdg-open", carpeta])
    except Exception as e:
        messagebox.showwarning("Error al abrir carpeta", f"No se pudo abrir la carpeta:\n{carpeta}\n\n{e}")


# Muestra la barra de desplazamiento solo cuando el contenido no cabe
def ajustar_barra(barra):
    def actualizar(inicio, fin):
        if float(inicio) <= 0 and float(fin) >= 1:
            barra.grid_remove()
        else:
            barra.grid()
        barra.set(inicio, fin)
    return actualizar


# Tabla con barras de desplazamiento. columnas: lista de (título, ancho)
def crear_tabla(padre, columnas, arbol=None, alto=6):
    marco = ttk.Frame(padre)
    marco.rowconfigure(0, weight=1)
    marco.columnconfigure(0, weight=1)

    ids = [f"c{i}" for i in range(len(columnas))]
    tabla = ttk.Treeview(marco, columns=ids, height=alto,
                         show="tree headings" if arbol else "headings")
    if arbol:
        tabla.heading("#0", text=arbol[0], anchor="w")
        tabla.column("#0", width=arbol[1], stretch=False)
    for identificador, (titulo, ancho) in zip(ids, columnas):
        tabla.heading(identificador, text=titulo, anchor="w")
        tabla.column(identificador, width=ancho, minwidth=60)
    for etiqueta, color in COLORES.items():
        tabla.tag_configure(etiqueta, foreground=color)

    vertical = ttk.Scrollbar(marco, orient="vertical", command=tabla.yview)
    horizontal = ttk.Scrollbar(marco, orient="horizontal", command=tabla.xview)
    tabla.configure(yscrollcommand=ajustar_barra(vertical), xscrollcommand=ajustar_barra(horizontal))
    tabla.grid(row=0, column=0, sticky="nsew")
    vertical.grid(row=0, column=1, sticky="ns")
    horizontal.grid(row=1, column=0, sticky="ew")
    return marco, tabla


def vaciar(tabla):
    tabla.delete(*tabla.get_children())


class Aplicacion(ttk.Window):
    def __init__(self):
        super().__init__(themename="darkly")
        self.title("Escáner de Vulnerabilidades Web")
        self.geometry("1120x720")
        self.minsize(900, 600)

        # Los hilos solo escriben en esta cola; los widgets se tocan desde el hilo principal
        self.cola = queue.Queue()
        self.detener = threading.Event()
        self.hilo = None
        self.botones_de_tarea = []

        altura = tkfont.nametofont("TkDefaultFont").metrics("linespace")
        ttk.Style().configure("Treeview", rowheight=int(altura * 1.7))

        self.columnconfigure(1, weight=1)
        self.rowconfigure(0, weight=1)
        self._crear_menu()
        self._crear_contenido()
        self.mostrar("Escaneo")

        self.protocol("WM_DELETE_WINDOW", self.cerrar)
        self.pendiente = self.after(100, self._atender_cola)

    # ---------- Estructura ----------

    def _crear_menu(self):
        menu = ttk.Frame(self, padding=(16, 20), bootstyle="dark")
        menu.grid(row=0, column=0, sticky="ns")

        ttk.Label(menu, text="Escáner\nWeb", font=(FUENTE, 20, "bold"),
                  bootstyle="inverse-dark").pack(anchor="w", pady=(0, 24))

        self.botones_menu = {}
        for nombre in ("Escaneo", "Simulación", "Historial", "Ataques", "Exportar"):
            boton = ttk.Button(menu, text=nombre, width=18, command=lambda n=nombre: self.mostrar(n))
            boton.pack(fill="x", pady=3)
            self.botones_menu[nombre] = boton

        ttk.Label(menu, text="2025 - Mauro Purriños Vento", font=(FUENTE, 8),
                  bootstyle="inverse-dark").pack(side="bottom", anchor="w")
        self.contador = ttk.Label(menu, font=(FUENTE, 10), bootstyle="inverse-dark")
        self.contador.pack(side="bottom", anchor="w", pady=8)
        self.actualizar_contador()

    def _crear_contenido(self):
        derecha = ttk.Frame(self, padding=20)
        derecha.grid(row=0, column=1, sticky="nsew")
        derecha.columnconfigure(0, weight=1)
        derecha.rowconfigure(2, weight=1)

        # Campo de URL común a todas las secciones
        barra = ttk.Frame(derecha)
        barra.grid(row=0, column=0, sticky="ew")
        barra.columnconfigure(1, weight=1)
        ttk.Label(barra, text="URL", font=(FUENTE, 11, "bold")).grid(row=0, column=0, padx=(0, 10))
        self.entrada_url = ttk.Entry(barra, font=(FUENTE, 11))
        self.entrada_url.grid(row=0, column=1, sticky="ew")
        self.boton_detener = ttk.Button(barra, text="Detener", command=self.pedir_detener,
                                        state="disabled", bootstyle="danger")
        self.boton_detener.grid(row=0, column=2, padx=(10, 0))

        estado = ttk.Frame(derecha)
        estado.grid(row=1, column=0, sticky="ew", pady=(10, 10))
        estado.columnconfigure(0, weight=1)
        self.progreso = ttk.Progressbar(estado, mode="determinate", bootstyle="info-striped")
        self.progreso.grid(row=0, column=0, sticky="ew")
        self.progreso.grid_remove()  # solo se ve mientras hay una tarea en marcha
        self.estado = ttk.Label(estado, text="Listo", width=24, anchor="e")
        self.estado.grid(row=0, column=1, padx=(10, 0))

        paginas = ttk.Frame(derecha)
        paginas.grid(row=2, column=0, sticky="nsew")
        paginas.columnconfigure(0, weight=1)
        paginas.rowconfigure(0, weight=1)

        self.paginas = {}
        for nombre, construir in (("Escaneo", self._pagina_escaneo), ("Simulación", self._pagina_simulacion),
                                  ("Historial", self._pagina_historial), ("Ataques", self._pagina_ataques),
                                  ("Exportar", self._pagina_exportar)):
            pagina = ttk.Frame(paginas)
            pagina.grid(row=0, column=0, sticky="nsew")
            pagina.columnconfigure(0, weight=1)
            construir(pagina)
            self.paginas[nombre] = pagina

    def mostrar(self, nombre):
        if nombre == "Historial":
            self.cargar_historial()
        elif nombre == "Ataques":
            self.cargar_ataques()
        self.paginas[nombre].tkraise()
        for otro, boton in self.botones_menu.items():
            boton.configure(bootstyle="primary" if otro == nombre else "secondary")

    def _titulo(self, padre, fila, texto):
        ttk.Label(padre, text=texto, font=(FUENTE, 12, "bold")).grid(row=fila, column=0, sticky="w", pady=(8, 4))

    def _boton_de_tarea(self, padre, texto, orden):
        boton = ttk.Button(padre, text=texto, command=orden, width=22)
        boton.pack(side="left", padx=(0, 8))
        self.botones_de_tarea.append(boton)

    def _registro(self, padre, fila, alto):
        self._titulo(padre, fila, "Registro")
        registro = ttk.Text(padre, height=alto, wrap="word", state="disabled", font=("Consolas", 9))
        registro.grid(row=fila + 1, column=0, sticky="nsew")
        padre.rowconfigure(fila + 1, weight=1)
        return registro

    def _pagina_escaneo(self, pagina):
        botones = ttk.Frame(pagina)
        botones.grid(row=0, column=0, sticky="w")
        self._boton_de_tarea(botones, "Escanear cabeceras", lambda: self.escanear(True, False))
        self._boton_de_tarea(botones, "Escanear formularios", lambda: self.escanear(False, True))
        self._boton_de_tarea(botones, "Escaneo completo", lambda: self.escanear(True, True))

        self._titulo(pagina, 1, "Cabeceras HTTP")
        marco, self.tabla_cabeceras = crear_tabla(pagina, [("Cabecera", 320), ("Estado", 160)], alto=5)
        marco.grid(row=2, column=0, sticky="nsew")

        self._titulo(pagina, 3, "Formularios")
        marco, self.tabla_formularios = crear_tabla(
            pagina, [("Nº", 40), ("Método", 60), ("Acción", 280), ("Campo", 110), ("Tipo", 80), ("Riesgo", 90)], alto=4)
        marco.grid(row=4, column=0, sticky="nsew")
        pagina.rowconfigure(4, weight=2)

        self.registro_escaneo = self._registro(pagina, 5, 4)

    def _pagina_simulacion(self, pagina):
        opciones = ttk.Frame(pagina)
        opciones.grid(row=0, column=0, sticky="w")
        self.tipo_ataque = ttk.StringVar(value="Ambos")
        ttk.Label(opciones, text="Tipo de ataque:").pack(side="left", padx=(0, 10))
        for texto, valor in (("Ambos", "Ambos"), ("Solo XSS", "XSS"), ("Solo SQLi", "SQLi")):
            ttk.Radiobutton(opciones, text=texto, variable=self.tipo_ataque, value=valor).pack(side="left", padx=(0, 12))
        self._boton_de_tarea(opciones, "Simular ataque", self.simular)

        ttk.Label(pagina, text="Escanea antes los formularios de la URL. No se envía nada sin tu confirmación.").grid(row=1, column=0, sticky="w", pady=(8, 0))

        self._titulo(pagina, 2, "Hallazgos de esta simulación")
        marco, self.tabla_hallazgos = crear_tabla(
            pagina, [("Tipo", 55), ("Campo", 90), ("Payload", 210), ("Método", 65), ("Acción", 260), ("Evidencia", 180)])
        marco.grid(row=3, column=0, sticky="nsew")
        pagina.rowconfigure(3, weight=1)

        self.registro_simulacion = self._registro(pagina, 4, 10)

    def _pagina_historial(self, pagina):
        self._titulo(pagina, 0, "Historial de escaneos por URL")
        marco, self.tabla_historial = crear_tabla(
            pagina, [("Detalle", 240), ("Tipo", 80), ("Riesgo", 90), ("Fecha", 140)], arbol=("URL", 310))
        marco.grid(row=1, column=0, sticky="nsew")
        pagina.rowconfigure(1, weight=1)

    def _pagina_ataques(self, pagina):
        self._titulo(pagina, 0, "Historial de ataques detectados")
        columnas = [("Fecha", 140), ("Tipo", 55), ("Campo", 80), ("Payload", 200), ("URL", 200),
                    ("Método", 65), ("Acción", 220), ("Evidencia", 180)]
        marco, self.tabla_ataques = crear_tabla(pagina, columnas)
        marco.grid(row=1, column=0, sticky="nsew")
        pagina.rowconfigure(1, weight=1)

        # Los valores largos se leen completos al seleccionar una fila
        detalle = ttk.Text(pagina, height=9, wrap="word", state="disabled", font=("Consolas", 9))
        detalle.grid(row=2, column=0, sticky="ew", pady=(10, 0))

        def mostrar_detalle(_evento):
            seleccion = self.tabla_ataques.selection()
            if seleccion:
                valores = self.tabla_ataques.item(seleccion[0], "values")
                texto = "\n".join(f"{titulo}: {valor}" for (titulo, _), valor in zip(columnas, valores))
                self._escribir(detalle, texto, reemplazar=True)

        self.tabla_ataques.bind("<<TreeviewSelect>>", mostrar_detalle)
        self.detalle_ataque = detalle

    def _pagina_exportar(self, pagina):
        self._titulo(pagina, 0, "Exportar resultados")
        ttk.Label(pagina, text="Nombre del archivo (sin extensión)").grid(row=1, column=0, sticky="w", pady=(8, 4))
        self.nombre_archivo = ttk.Entry(pagina, width=50)
        self.nombre_archivo.grid(row=2, column=0, sticky="w")

        self.que_exportar = ttk.StringVar(value="escaneos")
        self.formato = ttk.StringVar(value="json")
        for fila, titulo, variable, opciones in (
                (3, "¿Qué deseas exportar?", self.que_exportar,
                 (("Resultados de escaneos", "escaneos"), ("Ataques detectados", "ataques"))),
                (5, "Formato", self.formato, (("JSON", "json"), ("CSV", "csv")))):
            ttk.Label(pagina, text=titulo).grid(row=fila, column=0, sticky="w", pady=(16, 4))
            grupo = ttk.Frame(pagina)
            grupo.grid(row=fila + 1, column=0, sticky="w")
            for texto, valor in opciones:
                ttk.Radiobutton(grupo, text=texto, variable=variable, value=valor).pack(side="left", padx=(0, 16))

        ttk.Button(pagina, text="Exportar", width=22, command=self.exportar).grid(row=7, column=0, sticky="w", pady=24)

    # ---------- Tareas en segundo plano ----------

    def _url(self):
        url = self.entrada_url.get().strip()
        if not url:
            messagebox.showwarning("Campo vacío", "Por favor, introduce una URL.", parent=self)
        return url

    def _lanzar(self, trabajo, registro):
        if self.hilo and self.hilo.is_alive():
            return
        self.detener.clear()
        for boton in self.botones_de_tarea:
            boton.configure(state="disabled")
        self.boton_detener.configure(state="normal")
        self.progreso.configure(mode="indeterminate", value=0)
        self.progreso.grid()
        self.progreso.start(12)
        self.estado.configure(text="Trabajando…")
        self._escribir(registro, "", reemplazar=True)

        def envoltorio():
            try:
                trabajo()
            except Exception as e:
                self.cola.put(("registro", registro, f"Error inesperado: {e}"))
            finally:
                self.cola.put(("fin",))

        self.hilo = threading.Thread(target=envoltorio, daemon=True)
        self.hilo.start()

    def escanear(self, cabeceras, formularios):
        url = self._url()
        if not url:
            return
        vaciar(self.tabla_cabeceras)
        vaciar(self.tabla_formularios)
        registro = self.registro_escaneo
        cola, detener = self.cola, self.detener

        def anotar(texto):
            cola.put(("registro", registro, texto))

        def trabajo():
            if cabeceras:
                resultado = escanear_cabeceras(url)
                if detener.is_set():
                    anotar("Escaneo detenido.")
                    return
                guardar_resultado_escaneo(resultado)
                if "Error" in resultado:
                    anotar(f"Error al escanear las cabeceras: {resultado['Error']}")
                else:
                    anotar(f"Código de estado: {resultado['Código de Estado']}")
                    cola.put(("cabeceras", resultado))
            if formularios and not detener.is_set():
                filas = escanear_formularios(url, registrar=anotar, detener=detener)
                if filas:
                    cola.put(("formularios", filas))

        self._lanzar(trabajo, registro)

    def simular(self):
        url = self._url()
        if not url:
            return
        vaciar(self.tabla_hallazgos)
        registro = self.registro_simulacion
        tipo = self.tipo_ataque.get()
        cola, detener = self.cola, self.detener

        # Se llama desde el hilo: el diálogo lo abre el hilo principal y aquí se espera la respuesta
        def confirmar(plan):
            respuesta = queue.Queue()
            cola.put(("confirmar", plan, respuesta))
            return respuesta.get()

        def trabajo():
            simular_ataques(url, tipo, confirmar=confirmar, detener=detener,
                            registrar=lambda texto: cola.put(("registro", registro, texto)),
                            avanzar=lambda hechas, total: cola.put(("avance", hechas, total)),
                            hallazgo=lambda datos: cola.put(("hallazgo", datos)))

        self._lanzar(trabajo, registro)

    def pedir_detener(self):
        self.detener.set()
        self.boton_detener.configure(state="disabled")
        self.estado.configure(text="Deteniendo…")

    # Pide permiso antes de enviar nada; la respuesta por defecto es "No"
    def confirmar_envio(self, plan):
        avisos = "".join(f"\n- {a}" for a in plan["avisos"])
        return messagebox.askyesno(
            "Confirmar simulación",
            f"Host: {plan['host']}\n"
            f"Formularios: {len(plan['formularios'])}\n"
            f"Peticiones: {plan['peticiones']} (sin contar redirecciones)\n"
            f"{avisos}\n\n"
            "Estos envíos pueden crear o modificar datos en el objetivo.\n\n"
            "¿Confirmas que tienes autorización para probarlo y quieres continuar?",
            icon="warning", default="no", parent=self)

    # Aplica en el hilo principal lo que han enviado los hilos
    def _atender_cola(self):
        try:
            for _ in range(200):  # por tandas, para no bloquear la ventana
                self._aplicar(*self.cola.get_nowait())
        except queue.Empty:
            pass
        self.pendiente = self.after(100, self._atender_cola)

    def _aplicar(self, tipo, *datos):
        if tipo == "registro":
            self._escribir(*datos)
        elif tipo == "cabeceras":
            for clave, texto, color in (("Cabeceras Ausentes", "Ausente", "mal"),
                                        ("Cabeceras Presentes", "Presente", "bien")):
                for cabecera in datos[0][clave]:
                    self.tabla_cabeceras.insert("", "end", values=(cabecera, texto), tags=(color,))
        elif tipo == "formularios":
            for f in datos[0]:
                self.tabla_formularios.insert(
                    "", "end", tags=("aviso",) if f["potencial"] else (),
                    values=(f["formulario"], f["metodo"], f["accion"], f["campo"], f["tipo"],
                            "Vulnerable" if f["potencial"] else ""))
        elif tipo == "confirmar":
            plan, respuesta = datos
            respuesta.put(not self.detener.is_set() and self.confirmar_envio(plan))
        elif tipo == "avance":
            hechas, total = datos
            self.progreso.stop()
            self.progreso.configure(mode="determinate", maximum=total, value=hechas)
            if not self.detener.is_set():
                self.estado.configure(text=f"Envío {hechas} de {total}")
        elif tipo == "hallazgo":
            metodo, accion, campo, tipo_payload, payload, evidencia = datos[0]
            self.tabla_hallazgos.insert("", "end", tags=(COLOR_ATAQUE.get(tipo_payload, ""),),
                                        values=(tipo_payload, campo, payload, metodo, accion, evidencia))
            self.actualizar_contador()
        elif tipo == "fin":
            self.progreso.stop()
            self.progreso.grid_remove()
            for boton in self.botones_de_tarea:
                boton.configure(state="normal")
            self.boton_detener.configure(state="disabled")
            self.estado.configure(text="Detenido" if self.detener.is_set() else "Listo")
            self.actualizar_contador()

    def _escribir(self, caja, texto, reemplazar=False):
        caja.configure(state="normal")
        if reemplazar:
            caja.delete("1.0", "end")
        if texto:
            caja.insert("end", texto if reemplazar else texto + "\n")
        caja.configure(state="disabled")
        if not reemplazar:
            caja.see("end")

    # ---------- Consultas y exportación ----------

    def actualizar_contador(self):
        try:
            cantidad = consultar("SELECT COUNT(*) FROM ataques_detectados")[0][0]
        except sqlite3.Error:
            cantidad = 0
        self.contador.configure(text=f"Ataques detectados: {cantidad}")

    def cargar_historial(self):
        tabla = self.tabla_historial
        vaciar(tabla)
        urls = consultar("SELECT url FROM resultados_escaneos UNION SELECT url FROM formularios_detectados ORDER BY url")
        for url, in urls:
            escaneo = consultar("""SELECT fecha_escaneo, nivel_riesgo, vulnerabilidades
                                   FROM resultados_escaneos WHERE url = ?""", (url,))
            fecha, nivel, ausentes = escaneo[0] if escaneo else ("", "", "")
            etiquetas = (COLOR_RIESGO[nivel],) if nivel in COLOR_RIESGO else ()
            raiz = tabla.insert("", "end", text=url, open=True, values=("", "", nivel, fecha), tags=etiquetas)

            if escaneo:
                for cabecera in ausentes.split(", ") if ausentes else []:
                    tabla.insert(raiz, "end", text="Cabecera ausente", values=(cabecera, "Cabecera", "", ""))

            for metodo, accion, campo, tipo, vulnerable in consultar(
                    """SELECT metodo, accion, campo_nombre, campo_tipo, potencialmente_vulnerable
                       FROM formularios_detectados WHERE url = ?""", (url,)):
                tabla.insert(raiz, "end", text=f"{metodo} {accion}", tags=("aviso",) if vulnerable else (),
                             values=(f"{campo} ({tipo})", "Campo", "Vulnerable" if vulnerable else "", ""))

    def cargar_ataques(self):
        vaciar(self.tabla_ataques)
        ataques = consultar("""SELECT fecha, tipo_payload, campo_nombre, payload, url, metodo, accion, evidencia
                               FROM ataques_detectados ORDER BY url ASC, fecha DESC""")
        for fila in ataques:
            self.tabla_ataques.insert("", "end", values=fila, tags=(COLOR_ATAQUE.get(fila[1], ""),))
        self._escribir(self.detalle_ataque,
                       "Selecciona una fila para ver el detalle." if ataques else "No se han detectado ataques aún.",
                       reemplazar=True)

    def exportar(self):
        nombre = self.nombre_archivo.get().strip()
        if not nombre:
            messagebox.showwarning("Campo vacío", "Debes introducir un nombre de archivo.", parent=self)
            return

        formato = self.formato.get()
        exportadores = {
            ("escaneos", "json"): exportar_a_json, ("escaneos", "csv"): exportar_a_csv,
            ("ataques", "json"): exportar_ataques_a_json, ("ataques", "csv"): exportar_ataques_a_csv,
        }
        try:
            archivo = exportadores[self.que_exportar.get(), formato](f"{nombre}.{formato}")
        except (OSError, sqlite3.Error) as e:
            messagebox.showerror("Error al exportar", str(e), parent=self)
            return

        abrir_carpeta_contenedora(archivo)
        messagebox.showinfo("Exportación completada", f"Archivo guardado como:\n{archivo}", parent=self)

    def cerrar(self):
        self.detener.set()
        self.destroy()

    def destroy(self):
        self.after_cancel(self.pendiente)
        super().destroy()


def main():
    # Crea la base de datos si no existe
    base_datos.init_db()
    Aplicacion().mainloop()


if __name__ == "__main__":
    main()

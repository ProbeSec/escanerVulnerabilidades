# Importaciones
import os, platform, queue, sqlite3, subprocess, threading
from urllib.parse import urlsplit
from tkinter import messagebox, font as tkfont
import tkinter as tk
import ttkbootstrap as ttk
from ttkbootstrap.style import ThemeDefinition
from utils.scanner import escanear_cabeceras, escanear_formularios, simular_ataques, origen
from utils.db import (guardar_resultado_escaneo, exportar_a_json, exportar_a_csv, exportar_ataques_a_json,
                      exportar_ataques_a_csv, campos_vulnerables, campos_probados, nivel_riesgo, estado_campo)
from db import init_db as base_datos


# ---------- Apariencia ----------

FUENTE = "Segoe UI"
MONO = "Consolas"

FONDO = "#0d1220"       # fondo de la ventana
LATERAL = "#090d18"     # menú
TARJETA = "#151c2e"     # paneles
CAMPO = "#0f1526"       # entradas
BORDE = "#242e48"
TEXTO = "#e8ebf4"
SUAVE = "#8b95b0"
ACENTO = "#4f8cff"
ACENTO_CLARO = "#6ba0ff"
ROJO = "#ff6b6b"
AMBAR = "#f2b84b"
VERDE = "#3ddc97"

TEMA = {
    "primary": ACENTO, "secondary": "#2a3450", "success": VERDE, "info": ACENTO, "warning": AMBAR,
    "danger": ROJO, "light": TEXTO, "dark": LATERAL, "bg": TARJETA, "fg": TEXTO, "selectbg": "#2b4a80",
    "selectfg": "#ffffff", "border": BORDE, "inputfg": TEXTO, "inputbg": CAMPO, "active": "#1f2942",
}

COLORES = {"mal": ROJO, "aviso": AMBAR, "bien": VERDE, "neutro": TEXTO, "tenue": SUAVE}
COLOR_RIESGO = {"Alto": "mal", "Bajo": "bien"}
COLOR_ESTADO = {"Vulnerable": "mal", "Por probar": "neutro", "Sin hallazgos": "bien"}
COLOR_ATAQUE = {"SQLi": "mal", "XSS": "aviso"}

SUBTITULOS = {
    "Escaneo": "Cabeceras de seguridad y formularios de una página",
    "Simulación": "Payloads XSS y SQLi contra los campos por probar",
    "Historial": "Escaneos guardados, agrupados por URL",
    "Ataques": "Hallazgos de todas las simulaciones",
    "Exportar": "Guarda los resultados en JSON o CSV",
}


# Widget de tk con sus colores propios. Algunas versiones de ttkbootstrap los repintan
# salvo que se pida autostyle=False; las que no conocen esa opción la rechazan.
def plano(clase, padre, **opciones):
    try:
        return clase(padre, autostyle=False, **opciones)
    except tk.TclError:
        return clase(padre, **opciones)


def marco(padre, color=FONDO, **opciones):
    return plano(tk.Frame, padre, bg=color, **opciones)


def tarjeta(padre, **opciones):
    return marco(padre, TARJETA, highlightthickness=1, highlightbackground=BORDE,
                 highlightcolor=BORDE, **opciones)


def texto(padre, contenido="", color=TEXTO, fondo=FONDO, tam=10, peso="normal", **opciones):
    return plano(tk.Label, padre, text=contenido, fg=color, bg=fondo, font=(FUENTE, tam, peso), **opciones)


ESTILOS_BOTON = {
    "principal": (ACENTO, "#ffffff", ACENTO_CLARO),
    "secundario": ("#222c47", TEXTO, "#2d395a"),
    "peligro": ("#3a2030", "#ff9b9b", "#52293e"),
}


def boton(padre, contenido, orden, estilo="secundario", **opciones):
    color, letra, encima = ESTILOS_BOTON[estilo]
    widget = plano(tk.Button, padre, text=contenido, command=orden, bg=color, fg=letra, activebackground=encima,
                       activeforeground=letra, disabledforeground="#5d6683", relief="flat", bd=0,
                       font=(FUENTE, 10, "bold"), padx=18, pady=8, cursor="hand2", **opciones)
    widget.bind("<Enter>", lambda e: str(widget["state"]) != "disabled" and widget.configure(bg=encima))
    widget.bind("<Leave>", lambda e: widget.configure(bg=color))
    return widget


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


# En las tablas solo se muestra la ruta; el servidor, únicamente si no es el de la página
def ruta_corta(accion, pagina):
    if not origen(accion):
        return accion
    partes = urlsplit(accion)
    ruta = (partes.path or "/") + (f"?{partes.query}" if partes.query else "")
    return ruta if origen(accion) == origen(pagina) else partes.netloc + ruta


def caja_de_texto(padre, **opciones):
    return plano(tk.Text, padre, wrap="word", state="disabled", font=(MONO, 9), bg=TARJETA, fg="#c3cbe0",
                 relief="flat", bd=0, padx=12, pady=8, insertbackground=TEXTO,
                 selectbackground="#2b4a80", **opciones)


def escribir(caja, contenido, reemplazar=False):
    caja.configure(state="normal")
    if reemplazar:
        caja.delete("1.0", "end")
    if contenido:
        caja.insert("end", contenido if reemplazar else contenido + "\n")
    caja.configure(state="disabled")
    if not reemplazar:
        caja.see("end")


AYUDA_DETALLE = "Selecciona una fila para ver la URL completa."


# Tabla con filas alternas, mensaje cuando está vacía y, si se pide, detalle de la fila elegida.
# columnas: lista de (título, ancho)
def crear_tabla(padre, columnas, vacio, arbol=None, lineas_detalle=0):
    contenedor = marco(padre, TARJETA)
    contenedor.rowconfigure(0, weight=1)
    contenedor.columnconfigure(0, weight=1)

    ids = [f"c{i}" for i in range(len(columnas))]
    tabla = ttk.Treeview(contenedor, columns=ids, height=3, show="tree headings" if arbol else "headings")
    if arbol:
        tabla.heading("#0", text=arbol[0], anchor="w")
        tabla.column("#0", width=arbol[1], stretch=False)
    for identificador, (titulo, ancho) in zip(ids, columnas):
        tabla.heading(identificador, text=titulo, anchor="w")
        # Al maximizar crecen las columnas de contenido, no las estrechas
        estrecha = ancho <= 70
        tabla.column(identificador, width=ancho, minwidth=ancho if estrecha else 40, stretch=not estrecha)
    for etiqueta, color in COLORES.items():
        tabla.tag_configure(etiqueta, foreground=color)
    tabla.tag_configure("par", background="#1a2237")

    vertical = ttk.Scrollbar(contenedor, orient="vertical", command=tabla.yview)
    horizontal = ttk.Scrollbar(contenedor, orient="horizontal", command=tabla.xview)
    tabla.configure(yscrollcommand=ajustar_barra(vertical), xscrollcommand=ajustar_barra(horizontal))
    tabla.grid(row=0, column=0, sticky="nsew")
    vertical.grid(row=0, column=1, sticky="ns")
    horizontal.grid(row=1, column=0, sticky="ew")

    tabla.vacio = texto(contenedor, vacio, color=SUAVE, fondo=TARJETA)
    tabla.vacio.place(relx=0.5, rely=0.4, anchor="center")

    tabla.titulos = [titulo for titulo, _ in columnas]
    tabla.detalles, tabla.detalle = {}, None
    if lineas_detalle:
        tabla.detalle = caja_de_texto(contenedor, height=lineas_detalle)
        tabla.detalle.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(6, 0))
        escribir(tabla.detalle, AYUDA_DETALLE, reemplazar=True)

        def mostrar_detalle(_evento):
            seleccion = tabla.selection()
            if seleccion:
                escribir(tabla.detalle, tabla.detalles.get(seleccion[0], ""), reemplazar=True)

        tabla.bind("<<TreeviewSelect>>", mostrar_detalle)
    return contenedor, tabla


# La columna de evidencia se ajusta a su texto más largo y no se encoge
def ajustar_evidencia(tabla, columna, evidencia):
    ancho = tkfont.Font(family=FUENTE, size=10).measure(evidencia) + 20
    ancho = max(ancho, int(tabla.column(columna, "width")))
    tabla.column(columna, width=ancho, minwidth=ancho, stretch=False)


# Añade un hallazgo bajo el grupo de su campo y tipo
def agrupar_hallazgo(tabla, hallazgo, url, fecha=""):
    metodo, accion, campo, tipo_payload, payload, evidencia = hallazgo
    color = COLOR_ATAQUE.get(tipo_payload, "neutro")
    clave = (url, metodo, accion, campo, tipo_payload)
    base = f"Acción: {metodo} {accion}\nPágina: {url}\n"
    # La tabla de la sesión no tiene columna de página
    pagina = [urlsplit(url).netloc + urlsplit(url).path] if "Página" in tabla.titulos else []

    if clave not in tabla.grupos or not tabla.exists(tabla.grupos[clave][0]):
        nodo = insertar(tabla, (tipo_payload, "", *pagina, ruta_corta(accion, url), evidencia),
                        color, text=campo)
        tabla.grupos[clave] = (nodo, {})
    nodo, hijos = tabla.grupos[clave]

    # Un payload detectado en varias simulaciones ocupa una sola fila, con lo último que se vio
    if payload not in hijos:
        hijos[payload] = (insertar(tabla, ("", payload, *[""] * len(pagina), "", evidencia), color, nodo), evidencia)
    hijo = hijos[payload][0]
    hijos[payload] = (hijo, evidencia)
    tabla.set(hijo, tabla["columns"][-1], evidencia)
    tabla.detalles[hijo] = (f"{base}Payload: {payload}\n{campo} ({tipo_payload}) · {evidencia}"
                            + (f" · {fecha}" if fecha else ""))

    cantidad = len(hijos)
    cuantos = f"{cantidad} payload" + ("s" if cantidad != 1 else "")
    resumen = ", ".join(sorted({vista for _, vista in hijos.values()}))
    columnas = tabla["columns"]
    tabla.set(nodo, columnas[1], cuantos)
    tabla.set(nodo, columnas[-1], resumen)
    tabla.detalles[nodo] = f"{base}{campo} ({tipo_payload}) · {cuantos}. Despliega la fila para verlos."
    ajustar_evidencia(tabla, columnas[-1], resumen)


def insertar(tabla, valores, color="neutro", padre="", **opciones):
    etiquetas = [color] + (["par"] if len(tabla.get_children(padre)) % 2 else [])
    tabla.vacio.place_forget()
    return tabla.insert(padre, "end", values=valores, tags=etiquetas, **opciones)


def vaciar(tabla):
    tabla.delete(*tabla.get_children())
    tabla.vacio.place(relx=0.5, rely=0.4, anchor="center")
    tabla.detalles = {}
    if tabla.detalle:
        escribir(tabla.detalle, AYUDA_DETALLE, reemplazar=True)


class Aplicacion(ttk.Window):
    def __init__(self):
        super().__init__()
        self.style.register_theme(ThemeDefinition("escaner", TEMA, "dark"))
        self.style.theme_use("escaner")
        self.configure(bg=FONDO)
        self.title("Escáner de Vulnerabilidades Web")
        self.geometry("1180x760")
        self.minsize(1000, 680)

        # Los hilos solo escriben en esta cola; los widgets se tocan desde el hilo principal
        self.cola = queue.Queue()
        self.detener = threading.Event()
        self.hilo = None
        self.botones_de_tarea = []
        self.url_escaneada, self.filas_formularios = None, []
        self.vulnerables_sesion = {"XSS": set(), "SQLi": set()}

        self.columnconfigure(1, weight=1)
        self.rowconfigure(0, weight=1)
        self._crear_menu()
        self._crear_contenido()
        self._estilos()
        self.mostrar("Escaneo")
        self._barra_de_titulo_oscura()

        self.protocol("WM_DELETE_WINDOW", self.cerrar)
        self.pendiente = self.after(100, self._atender_cola)

    # Se aplican al final: ttkbootstrap crea cada estilo al construir el primer widget
    def _estilos(self):
        altura = tkfont.Font(family=FUENTE, size=10).metrics("linespace")
        estilo = ttk.Style()
        estilo.configure("Treeview", rowheight=int(altura * 1.9), font=(FUENTE, 10), background=TARJETA,
                         fieldbackground=TARJETA, borderwidth=0)
        estilo.configure("Treeview.Heading", font=(FUENTE, 9, "bold"), background=TARJETA,
                         foreground=SUAVE, relief="flat", padding=(8, 8))
        estilo.map("Treeview.Heading", background=[("active", "#1f2942")])
        estilo.configure("TNotebook", background=FONDO, borderwidth=0)
        estilo.configure("TNotebook.Tab", font=(FUENTE, 10), padding=(18, 8))

    def _barra_de_titulo_oscura(self):
        if platform.system() != "Windows":
            return
        try:
            import ctypes
            self.update_idletasks()
            ventana, activado = int(self.wm_frame(), 16), ctypes.c_int(1)
            ctypes.windll.dwmapi.DwmSetWindowAttribute(ventana, 20, ctypes.byref(activado), 4)
        except (OSError, ValueError, AttributeError):
            pass  # solo es estético

    # ---------- Estructura ----------

    def _crear_menu(self):
        menu = marco(self, LATERAL, width=220)
        menu.grid(row=0, column=0, sticky="ns")
        menu.pack_propagate(False)

        marca = marco(menu, LATERAL)
        marca.pack(fill="x", padx=20, pady=(24, 28))
        logo = plano(tk.Canvas, marca, width=34, height=38, bg=LATERAL, highlightthickness=0)
        logo.create_polygon(17, 1, 33, 7, 31, 24, 17, 37, 3, 24, 1, 7, fill=ACENTO, outline="")
        logo.create_line(10, 19, 15, 25, 25, 13, fill="#ffffff", width=3, capstyle="round", joinstyle="round")
        logo.pack(side="left")
        nombres = marco(marca, LATERAL)
        nombres.pack(side="left", padx=10)
        texto(nombres, "Escáner Web", fondo=LATERAL, tam=13, peso="bold").pack(anchor="w")
        texto(nombres, "Análisis de seguridad", SUAVE, LATERAL, 8).pack(anchor="w")

        self.botones_menu = {}
        for nombre in SUBTITULOS:
            fila = marco(menu, LATERAL)
            fila.pack(fill="x", pady=2)
            indicador = marco(fila, LATERAL, width=4)
            indicador.pack(side="left", fill="y")
            opcion = plano(tk.Button, fila, text=nombre, anchor="w", command=lambda n=nombre: self.mostrar(n),
                               relief="flat", bd=0, padx=18, pady=9, font=(FUENTE, 11), cursor="hand2",
                               bg=LATERAL, fg=SUAVE, activebackground=TARJETA, activeforeground=TEXTO)
            opcion.pack(side="left", fill="x", expand=True, padx=(8, 12))
            self.botones_menu[nombre] = (indicador, opcion)

        texto(menu, "2025 - Mauro Purriños Vento", SUAVE, LATERAL, 8).pack(side="bottom", pady=(0, 16))
        resumen = tarjeta(menu)
        resumen.pack(side="bottom", fill="x", padx=16, pady=12)
        texto(resumen, "Campos vulnerables", SUAVE, TARJETA, 9).pack(anchor="w", padx=14, pady=(10, 0))
        self.contador = texto(resumen, "0", fondo=TARJETA, tam=22, peso="bold")
        self.contador.pack(anchor="w", padx=14, pady=(0, 8))
        self.actualizar_contador()

    def _crear_contenido(self):
        derecha = marco(self)
        derecha.grid(row=0, column=1, sticky="nsew", padx=24, pady=18)
        derecha.columnconfigure(0, weight=1)
        derecha.rowconfigure(4, weight=1)

        cabecera = marco(derecha)
        cabecera.grid(row=0, column=0, sticky="ew")
        self.titulo_pagina = texto(cabecera, tam=19, peso="bold")
        self.titulo_pagina.pack(anchor="w")
        self.subtitulo_pagina = texto(cabecera, color=SUAVE)
        self.subtitulo_pagina.pack(side="left")
        self.estado = texto(cabecera, "Listo", SUAVE)
        self.estado.pack(side="right")

        # Campo de URL común a todas las secciones
        barra = tarjeta(derecha)
        barra.grid(row=1, column=0, sticky="ew", pady=(12, 0))
        barra.columnconfigure(1, weight=1)
        texto(barra, "URL", SUAVE, TARJETA, 10, "bold").grid(row=0, column=0, padx=(16, 10))
        self.entrada_url = ttk.Entry(barra, font=(FUENTE, 11))
        self.entrada_url.grid(row=0, column=1, sticky="ew", pady=10)
        self.boton_detener = boton(barra, "Detener", self.pedir_detener, "peligro", state="disabled")
        self.boton_detener.grid(row=0, column=2, padx=10)

        hueco = marco(derecha, height=6)
        hueco.grid(row=2, column=0, sticky="ew", pady=(4, 0))
        hueco.pack_propagate(False)
        self.progreso = ttk.Progressbar(hueco, mode="determinate", bootstyle="info")

        # Aviso de errores: mensaje claro y, debajo, el detalle técnico
        self.aviso = marco(derecha, "#2e1b2a", highlightthickness=1, highlightbackground="#7a3648")
        self.aviso_mensaje = texto(self.aviso, color="#ffb4b4", fondo="#2e1b2a", tam=11, peso="bold", justify="left", anchor="w")
        self.aviso_mensaje.pack(fill="x", padx=14, pady=(10, 2))
        self.aviso_detalle = texto(self.aviso, color="#c59aa6", fondo="#2e1b2a", tam=8, justify="left", anchor="w")
        self.aviso_detalle.pack(fill="x", padx=14, pady=(0, 10))
        self.aviso.bind("<Configure>", lambda e: [etiqueta.configure(wraplength=e.width - 32) for etiqueta in
                                                  (self.aviso_mensaje, self.aviso_detalle)])

        paginas = marco(derecha)
        paginas.grid(row=4, column=0, sticky="nsew", pady=(8, 0))
        paginas.columnconfigure(0, weight=1)
        paginas.rowconfigure(0, weight=1)

        self.paginas = {}
        for nombre, construir in (("Escaneo", self._pagina_escaneo), ("Simulación", self._pagina_simulacion),
                                  ("Historial", self._pagina_historial), ("Ataques", self._pagina_ataques),
                                  ("Exportar", self._pagina_exportar)):
            pagina = marco(paginas)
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
        self.titulo_pagina.configure(text=nombre)
        self.subtitulo_pagina.configure(text=SUBTITULOS[nombre])
        for otro, (indicador, opcion) in self.botones_menu.items():
            activo = otro == nombre
            indicador.configure(bg=ACENTO if activo else LATERAL)
            opcion.configure(bg=TARJETA if activo else LATERAL, fg=TEXTO if activo else SUAVE)

    def _boton_de_tarea(self, padre, contenido, orden, estilo="secundario"):
        widget = boton(padre, contenido, orden, estilo)
        widget.pack(side="left", padx=(0, 10))
        self.botones_de_tarea.append(widget)

    # Fila de cifras grandes. Devuelve las etiquetas de los valores
    def _indicadores(self, padre, fila, titulos):
        contenedor = marco(padre)
        contenedor.grid(row=fila, column=0, sticky="ew", pady=(12, 12))
        valores = []
        for i, titulo in enumerate(titulos):
            contenedor.columnconfigure(i, weight=1, uniform="cifras")
            caja = tarjeta(contenedor)
            caja.grid(row=0, column=i, sticky="ew", padx=(0 if i == 0 else 10, 0))
            texto(caja, titulo, SUAVE, TARJETA, 9).pack(anchor="w", padx=14, pady=(8, 0))
            valor = texto(caja, "–", fondo=TARJETA, tam=18, peso="bold")
            valor.pack(anchor="w", padx=14, pady=(0, 6))
            valores.append(valor)
        return valores

    def _pestanas(self, padre, fila):
        cuaderno = ttk.Notebook(padre)
        cuaderno.grid(row=fila, column=0, sticky="nsew")
        padre.rowconfigure(fila, weight=1)
        return cuaderno

    def _pestana_tabla(self, cuaderno, titulo, columnas, vacio, **opciones):
        hoja = tarjeta(cuaderno)
        contenedor, tabla = crear_tabla(hoja, columnas, vacio, **opciones)
        contenedor.pack(fill="both", expand=True, padx=8, pady=8)
        cuaderno.add(hoja, text=titulo)
        return tabla

    def _registro(self, cuaderno):
        hoja = tarjeta(cuaderno)
        registro = caja_de_texto(hoja, height=3)
        registro.pack(fill="both", expand=True)
        cuaderno.add(hoja, text="Registro")
        return registro

    def _pagina_escaneo(self, pagina):
        botones = marco(pagina)
        botones.grid(row=0, column=0, sticky="w")
        self._boton_de_tarea(botones, "Escaneo completo", lambda: self.escanear(True, True), "principal")
        self._boton_de_tarea(botones, "Solo cabeceras", lambda: self.escanear(True, False))
        self._boton_de_tarea(botones, "Solo formularios", lambda: self.escanear(False, True))

        self.cifra_riesgo, self.cifra_ausentes, self.cifra_formularios, self.cifra_por_probar = \
            self._indicadores(pagina, 1, ("Riesgo", "Cabeceras ausentes", "Formularios", "Campos por probar"))

        cuaderno = self._pestanas(pagina, 2)
        self.tabla_formularios = self._pestana_tabla(
            cuaderno, "Formularios",
            [("Nº", 40), ("Método", 70), ("Acción", 200), ("Campo", 110), ("Tipo", 80), ("Estado", 100)],
            "Escanea una URL para ver sus formularios", lineas_detalle=2)
        self.tabla_cabeceras = self._pestana_tabla(
            cuaderno, "Cabeceras", [("Cabecera", 340), ("Estado", 200)], "Escanea una URL para ver sus cabeceras")
        self.registro_escaneo = self._registro(cuaderno)

    def _pagina_simulacion(self, pagina):
        opciones = marco(pagina)
        opciones.grid(row=0, column=0, sticky="ew")
        self.tipo_ataque = ttk.StringVar(value="Ambos")
        self._boton_de_tarea(opciones, "Simular ataque", self.simular, "principal")
        selector = tarjeta(opciones)
        selector.pack(side="left", fill="y")
        for etiqueta, valor in (("Ambos", "Ambos"), ("Solo XSS", "XSS"), ("Solo SQLi", "SQLi")):
            ttk.Radiobutton(selector, text=etiqueta, variable=self.tipo_ataque,
                            value=valor).pack(side="left", padx=10)
        texto(pagina, "Escanea antes los formularios de la URL. No se envía nada sin tu confirmación.",
              SUAVE).grid(row=1, column=0, sticky="w", pady=(8, 0))

        self.cifra_envios, self.cifra_xss, self.cifra_sqli = \
            self._indicadores(pagina, 2, ("Envíos", "Campos vulnerables a XSS", "Campos vulnerables a SQLi"))

        cuaderno = self._pestanas(pagina, 3)
        self.tabla_hallazgos = self._pestana_tabla(
            cuaderno, "Hallazgos",
            [("Tipo", 50), ("Payloads", 185), ("Acción", 215), ("Evidencia", 150)],
            "Sin hallazgos en esta sesión", arbol=("Campo", 90), lineas_detalle=4)
        self.tabla_hallazgos.grupos = {}
        self.registro_simulacion = self._registro(cuaderno)

    def _pagina_historial(self, pagina):
        caja = tarjeta(pagina)
        caja.grid(row=0, column=0, sticky="nsew")
        pagina.rowconfigure(0, weight=1)
        contenedor, self.tabla_historial = crear_tabla(
            caja, [("Detalle", 165), ("Estado / riesgo", 105), ("Fecha", 140)],
            "Todavía no hay escaneos guardados", arbol=("URL", 280), lineas_detalle=3)
        contenedor.pack(fill="both", expand=True, padx=8, pady=8)

    def _pagina_ataques(self, pagina):
        caja = tarjeta(pagina)
        caja.grid(row=0, column=0, sticky="nsew")
        pagina.rowconfigure(0, weight=1)
        contenedor, self.tabla_ataques = crear_tabla(
            caja, [("Tipo", 50), ("Payloads", 90), ("Página", 105), ("Acción", 215), ("Evidencia", 150)],
            "No se han detectado ataques aún", arbol=("Campo", 85), lineas_detalle=4)
        contenedor.pack(fill="both", expand=True, padx=8, pady=8)
        self.tabla_ataques.grupos = {}

    def _pagina_exportar(self, pagina):
        caja = tarjeta(pagina, padx=24, pady=20)
        caja.grid(row=0, column=0, sticky="nw")

        texto(caja, "Nombre del archivo (sin extensión)", SUAVE, TARJETA).pack(anchor="w")
        self.nombre_archivo = ttk.Entry(caja, width=48, font=(FUENTE, 11))
        self.nombre_archivo.pack(anchor="w", pady=(6, 0))

        self.que_exportar = ttk.StringVar(value="escaneos")
        self.formato = ttk.StringVar(value="json")
        for titulo, variable, opciones in (
                ("¿Qué deseas exportar?", self.que_exportar,
                 (("Resultados de escaneos", "escaneos"), ("Ataques detectados", "ataques"))),
                ("Formato", self.formato, (("JSON", "json"), ("CSV", "csv")))):
            texto(caja, titulo, SUAVE, TARJETA).pack(anchor="w", pady=(18, 6))
            grupo = marco(caja, TARJETA)
            grupo.pack(anchor="w")
            for etiqueta, valor in opciones:
                ttk.Radiobutton(grupo, text=etiqueta, variable=variable, value=valor).pack(side="left", padx=(0, 18))

        boton(caja, "Exportar", self.exportar, "principal").pack(anchor="w", pady=(24, 0))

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
        for widget in self.botones_de_tarea:
            widget.configure(state="disabled")
        self.boton_detener.configure(state="normal")
        self.aviso.grid_remove()
        self.progreso.configure(mode="indeterminate", value=0)
        self.progreso.pack(fill="both", expand=True)
        self.progreso.start(12)
        self.estado.configure(text="Trabajando…", fg=ACENTO_CLARO)
        escribir(registro, "", reemplazar=True)

        def envoltorio():
            try:
                trabajo()
            except Exception as e:
                self.cola.put(("registro", registro, f"Error inesperado: {e}"))
                self.cola.put(("error", "Ha ocurrido un error inesperado.", str(e)))
            finally:
                self.cola.put(("fin",))

        self.hilo = threading.Thread(target=envoltorio, daemon=True)
        self.hilo.start()

    def escanear(self, cabeceras, formularios):
        url = self._url()
        if not url:
            return
        if cabeceras:
            vaciar(self.tabla_cabeceras)
            self.cifra_ausentes.configure(text="–")
        vaciar(self.tabla_formularios)
        self.url_escaneada, self.filas_formularios = url, []
        for cifra in (self.cifra_riesgo, self.cifra_formularios, self.cifra_por_probar):
            cifra.configure(text="–", fg=TEXTO)
        registro = self.registro_escaneo
        cola, detener = self.cola, self.detener

        def anotar(linea):
            cola.put(("registro", registro, linea))

        def fallo(mensaje, detalle):
            cola.put(("error", mensaje, detalle))

        def trabajo():
            if cabeceras:
                resultado = escanear_cabeceras(url)
                if detener.is_set():
                    anotar("Escaneo detenido.")
                    return
                guardar_resultado_escaneo(resultado)
                if "Error" in resultado:
                    anotar(f"{resultado['Error']}\nDetalle técnico: {resultado['Detalle']}")
                    fallo(resultado["Error"], resultado["Detalle"])
                    return  # sin conexión, los formularios fallarían igual
                anotar(f"Código de estado: {resultado['Código de Estado']}")
                cola.put(("cabeceras", resultado))
            if formularios and not detener.is_set():
                filas = escanear_formularios(url, registrar=anotar, detener=detener, fallo=fallo)
                if filas is not None:
                    cola.put(("formularios", filas))

        self._lanzar(trabajo, registro)

    def simular(self):
        url = self._url()
        if not url:
            return
        vaciar(self.tabla_hallazgos)
        self.url_simulada = url
        self.vulnerables_sesion = {"XSS": set(), "SQLi": set()}
        for cifra in (self.cifra_envios, self.cifra_xss, self.cifra_sqli):
            cifra.configure(text="–", fg=TEXTO)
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
                            registrar=lambda linea: cola.put(("registro", registro, linea)),
                            avanzar=lambda hechas, total: cola.put(("avance", hechas, total)),
                            hallazgo=lambda datos: cola.put(("hallazgo", datos)),
                            fallo=lambda mensaje, detalle: cola.put(("error", mensaje, detalle)))

        self._lanzar(trabajo, registro)

    def pedir_detener(self):
        self.detener.set()
        self.boton_detener.configure(state="disabled")
        self.estado.configure(text="Deteniendo…", fg=AMBAR)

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
            escribir(*datos)
        elif tipo == "error":
            self.aviso_mensaje.configure(text=datos[0])
            detalle = datos[1] if len(datos[1]) <= 220 else datos[1][:220] + "… (completo en Registro)"
            self.aviso_detalle.configure(text=f"Detalle técnico: {detalle}")
            self.aviso.grid(row=3, column=0, sticky="ew", pady=(4, 4))
        elif tipo == "cabeceras":
            resultado = datos[0]
            for clave, estado, color in (("Cabeceras Ausentes", "Ausente", "aviso"),
                                         ("Cabeceras Presentes", "Presente", "bien"),
                                         ("Cabeceras No Aplicables", "No aplica (http)", "tenue")):
                for cabecera in resultado[clave]:
                    insertar(self.tabla_cabeceras, (cabecera, estado), color)
            self.cifra_ausentes.configure(text=str(len(resultado["Cabeceras Ausentes"])))
            self._mostrar_riesgo()
        elif tipo == "formularios":
            self.filas_formularios = datos[0]
            self._pintar_formularios()
            self._mostrar_riesgo()
        elif tipo == "confirmar":
            plan, respuesta = datos
            respuesta.put(not self.detener.is_set() and self.confirmar_envio(plan))
        elif tipo == "avance":
            hechas, total = datos
            self.progreso.stop()
            self.progreso.configure(mode="determinate", maximum=total, value=hechas)
            self.cifra_envios.configure(text=f"{hechas} / {total}")
            for cifra in (self.cifra_xss, self.cifra_sqli):
                if cifra.cget("text") == "–":
                    cifra.configure(text="0")
            if not self.detener.is_set():
                self.estado.configure(text=f"Envío {hechas} de {total}")
        elif tipo == "hallazgo":
            metodo, accion, campo, tipo_payload = datos[0][:4]
            agrupar_hallazgo(self.tabla_hallazgos, datos[0], self.url_simulada)
            # Las cifras cuentan campos, no payloads
            campos = self.vulnerables_sesion.setdefault(tipo_payload, set())
            campos.add((accion, campo))
            cifra = self.cifra_sqli if tipo_payload == "SQLi" else self.cifra_xss
            cifra.configure(text=str(len(campos)), fg=COLORES[COLOR_ATAQUE.get(tipo_payload, "neutro")])
            self.actualizar_contador()
        elif tipo == "fin":
            self.progreso.stop()
            self.progreso.pack_forget()
            for widget in self.botones_de_tarea:
                widget.configure(state="normal")
            self.boton_detener.configure(state="disabled")
            detenido = self.detener.is_set()
            self.estado.configure(text="Detenido" if detenido else "Listo", fg=AMBAR if detenido else SUAVE)
            self.actualizar_contador()
            # Una simulación puede haber cambiado el estado de los campos escaneados
            if self.filas_formularios:
                self._pintar_formularios()
                self._mostrar_riesgo()

    def _pintar_formularios(self):
        vulnerables, probados = campos_vulnerables(), campos_probados()
        vaciar(self.tabla_formularios)
        for f in self.filas_formularios:
            estado = estado_campo((self.url_escaneada, f["accion"], f["campo"]), f["potencial"], vulnerables, probados)
            fila = insertar(self.tabla_formularios,
                            (f["formulario"], f["metodo"], ruta_corta(f["accion"], self.url_escaneada),
                             f["campo"], f["tipo"], estado), COLOR_ESTADO.get(estado, "tenue"))
            self.tabla_formularios.detalles[fila] = f"Acción: {f['metodo']} {f['accion']}"
        self.cifra_formularios.configure(text=str(len({f["formulario"] for f in self.filas_formularios})))
        por_probar = sum(self.tabla_formularios.set(i, "c5") == "Por probar"
                         for i in self.tabla_formularios.get_children())
        self.cifra_por_probar.configure(text=str(por_probar))

    def _mostrar_riesgo(self):
        nivel = nivel_riesgo(self.url_escaneada)
        self.cifra_riesgo.configure(text=nivel, fg=COLORES[COLOR_RIESGO[nivel]])

    # ---------- Consultas y exportación ----------

    def actualizar_contador(self):
        try:
            cantidad = len(campos_vulnerables())
        except sqlite3.Error:
            cantidad = 0
        self.contador.configure(text=str(cantidad), fg=ROJO if cantidad else TEXTO)

    def cargar_historial(self):
        tabla = self.tabla_historial
        vaciar(tabla)
        vulnerables, probados = campos_vulnerables(), campos_probados()
        urls = consultar("SELECT url FROM resultados_escaneos UNION SELECT url FROM formularios_detectados ORDER BY url")
        for url, in urls:
            escaneo = consultar("SELECT fecha_escaneo, vulnerabilidades FROM resultados_escaneos WHERE url = ?", (url,))
            fecha, ausentes = escaneo[0] if escaneo else ("", "")
            nivel = nivel_riesgo(url)
            raiz = insertar(tabla, ("", nivel, fecha), COLOR_RIESGO[nivel], text=url, open=True)
            tabla.detalles[raiz] = f"Página: {url}"

            for cabecera in ausentes.split(", ") if ausentes else []:
                fila = insertar(tabla, (cabecera, "", ""), "tenue", raiz, text="Cabecera ausente")
                tabla.detalles[fila] = f"Página: {url}\nCabecera ausente: {cabecera}"

            for metodo, accion, campo, tipo, potencial in consultar(
                    """SELECT metodo, accion, campo_nombre, campo_tipo, potencialmente_vulnerable
                       FROM formularios_detectados WHERE url = ?""", (url,)):
                estado = estado_campo((url, accion, campo), potencial, vulnerables, probados)
                fila = insertar(tabla, (f"{campo} ({tipo})", estado, ""),
                                COLOR_ESTADO.get(estado, "tenue"), raiz, text=f"{metodo} {ruta_corta(accion, url)}")
                tabla.detalles[fila] = f"Página: {url}\nAcción: {metodo} {accion}"

    def cargar_ataques(self):
        vaciar(self.tabla_ataques)
        for url, *hallazgo, fecha in consultar(
                """SELECT url, metodo, accion, campo_nombre, tipo_payload, payload, evidencia, fecha
                   FROM ataques_detectados ORDER BY url, campo_nombre, tipo_payload, id"""):
            agrupar_hallazgo(self.tabla_ataques, hallazgo, url, fecha)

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

# Importaciones
import requests, socket, sqlite3
from urllib.parse import urljoin, urlsplit, urlunsplit, urlencode
from urllib3.util import parse_url
from bs4 import BeautifulSoup
from db.init_db import DB_PATH
from utils.db import (guardar_formulario, obtener_cabeceras_seguridad, guardar_ataque_detectado, obtener_errores_sql,
                      anotar_prueba)

PUERTOS = {"http": 80, "https": 443}
TIPOS_EDITABLES = ("text", "search", "email", "password", "textarea")
MAX_REDIRECCIONES = 10

class OtroOrigen(Exception):
    pass

# Recorre una excepción y todo lo que la originó
def _causas(error):
    pendientes, vistas = [error], set()
    while pendientes:
        actual = pendientes.pop()
        if isinstance(actual, BaseException) and id(actual) not in vistas:
            vistas.add(id(actual))
            yield actual
            pendientes += [*actual.args, getattr(actual, "reason", None), actual.__cause__, actual.__context__]

# Traduce un error de requests a un mensaje en lenguaje claro
def explicar_error(url, error):
    peticion = getattr(error, "request", None)
    url = getattr(peticion, "url", None) or url
    destino = origen(url)
    servidor = f"{destino[1]}:{destino[2]}" if destino else url

    if isinstance(error, (requests.exceptions.MissingSchema, requests.exceptions.InvalidSchema,
                          requests.exceptions.InvalidURL)):
        return "La URL no es válida. Tiene que empezar por http:// o https://"
    if isinstance(error, requests.exceptions.ProxyError):
        return f"No se pudo conectar a través del proxy configurado para llegar a {servidor}."
    if isinstance(error, requests.exceptions.SSLError):
        return f"No se pudo establecer una conexión segura con {servidor}. ¿La web usa http en vez de https?"
    if isinstance(error, requests.Timeout):
        return f"{servidor} no ha respondido a tiempo."
    if isinstance(error, requests.TooManyRedirects):
        return f"{servidor} redirige en bucle."
    for causa in _causas(error):
        if isinstance(causa, ConnectionRefusedError):
            return f"No hay nada escuchando en {servidor}. ¿Está arrancada la web o falta el puerto?"
        if isinstance(causa, socket.gaierror) or type(causa).__name__ == "NameResolutionError":
            return f"No se encuentra el servidor {destino[1] if destino else url}. ¿Está bien escrita la dirección?"
    return f"No se pudo completar la petición a {servidor}."

# Avisa de un error: el mensaje claro y, debajo, el detalle técnico
def _informar(url, error, registrar, fallo):
    mensaje = explicar_error(url, error)
    registrar(f"{mensaje}\nDetalle técnico: {error}")
    if fallo:
        fallo(mensaje, str(error))

# Método que escanea la URL y devuelve las cabeceras ausentes y presentes
def escanear_cabeceras(url):
    try:
        respuesta = requests.get(url, timeout=5)
        cabeceras = respuesta.headers
        ausentes = []

        cabeceras_referencia = obtener_cabeceras_seguridad()

        # Los navegadores ignoran HSTS por http, así que ahí su ausencia no cuenta
        https = urlsplit(respuesta.url).scheme == "https"
        no_aplican = []

        for cabecera in cabeceras_referencia:
            if cabecera not in cabeceras:
                if cabecera == "Strict-Transport-Security" and not https:
                    no_aplican.append(cabecera)
                else:
                    ausentes.append(cabecera)

        return {
            "URL": url,
            "Código de Estado": respuesta.status_code,
            "Cabeceras Presentes": [c for c in cabeceras_referencia if c in cabeceras],
            "Cabeceras Ausentes": ausentes,
            "Cabeceras No Aplicables": no_aplican,
        }

    except requests.RequestException as e:
        return {
            "URL": url,
            "Error": explicar_error(url, e),
            "Detalle": str(e)
        }
     
# Método que escanea la URL y devuelve los formularios encontrados
def escanear_formularios(url, registrar=None, detener=None, fallo=None):
    """Devuelve una fila por campo encontrado, o None si no se pudo completar el escaneo."""
    registrar = registrar or print
    try:
        respuesta = requests.get(url, timeout=5)
        if detener is not None and detener.is_set():
            registrar("Escaneo detenido.")
            return None
        soup = BeautifulSoup(respuesta.text, "lxml")
        formularios = soup.find_all("form")

        if not formularios:

            # En caso de no encontrar formularios, se guarda un registro en la base de datos de todas formas
            guardar_formulario(
                url=url,
                metodo="N/A",
                accion="Ningún formulario encontrado",
                campo_nombre="-",
                campo_tipo="-",
                potencial=False
            )
            registrar("No se encontraron formularios en la página.")
            return []

        filas = []
        registrar(f"Se encontraron {len(formularios)} formulario(s) en {url}:\n")

        for i, formulario in enumerate(formularios, start=1):
            metodo = formulario.get("method", "GET").upper()
            # La misma acción que calculará la simulación, para poder relacionar sus hallazgos
            accion = leer_formulario(soup, formulario, respuesta.url)["accion"]

            registrar(f"Formulario {i}:")
            registrar(f"Método: {metodo}")
            registrar(f"Acción: {accion}")

            inputs = formulario.find_all(["input", "textarea"])

                    
            for input_tag in inputs:
                tipo = input_tag.get("type", "text")
                nombre = input_tag.get("name", "")
                potencial = tipo in ["text", "search", "email", "password"]

                filas.append({"formulario": i, "metodo": metodo, "accion": accion,
                              "campo": nombre, "tipo": tipo, "potencial": potencial})
                registrar(f"Campo: {nombre} (tipo: {tipo}) {'Por probar' if potencial else ''}")

                guardar_formulario(
                    url=url,
                    metodo=metodo,
                    accion=accion,
                    campo_nombre=nombre,
                    campo_tipo=tipo,
                    potencial=potencial
                )

            registrar("-" * 40)

        return filas

    except requests.RequestException as e:
        _informar(url, e, registrar, fallo)

# Origen (esquema, host y puerto) de una URL, interpretada igual que al enviarla
def origen(url):
    try:
        preparada = requests.Request("GET", url).prepare().url
        partes = parse_url(preparada)
        esquema = (partes.scheme or "").lower()
        if esquema not in PUERTOS or not partes.host:
            return None
        return esquema, partes.host.lower(), partes.port or PUERTOS[esquema]
    except (requests.RequestException, ValueError):
        return None

# Única redirección entre orígenes admitida al cargar la página: de http (80) a https (443) en el mismo host
def es_subida_a_https(desde, hacia):
    a, b = origen(desde), origen(hacia)
    return bool(a and b) and a[0] == "http" and a[2] == 80 and b == ("https", a[1], 443)

# Envía una petición siguiendo las redirecciones a mano, para validar cada destino antes de contactarlo
def pedir(sesion, metodo, url, permitido, **cuerpo):
    for _ in range(MAX_REDIRECCIONES + 1):
        respuesta = sesion.request(metodo, url, timeout=5, allow_redirects=False, **cuerpo)
        destino = respuesta.headers.get("Location")
        if respuesta.status_code not in (301, 302, 303, 307, 308) or not destino:
            return respuesta

        siguiente = urljoin(url, destino)
        if not permitido(url, siguiente):
            raise OtroOrigen(siguiente)

        # Igual que un navegador: 307 y 308 repiten método y cuerpo, el resto pasa a GET
        if respuesta.status_code not in (307, 308):
            metodo, cuerpo = "GET", {}
        url = siguiente

    raise requests.TooManyRedirects(f"Más de {MAX_REDIRECCIONES} redirecciones")

def _desactivado(elemento):
    return elemento.has_attr("disabled") or any(
        padre.has_attr("disabled") for padre in elemento.find_parents("fieldset"))

# Convierte un <form> en lo que enviaría el navegador: destino y todos sus campos con sus valores por defecto
def leer_formulario(soup, formulario, url_pagina):
    etiquetas = ["input", "textarea", "select", "button"]
    identificador = formulario.get("id")
    elementos = []
    for elemento in soup.find_all(etiquetas):
        propietario = elemento.get("form")
        if propietario is not None:
            if identificador and propietario == identificador:
                elementos.append(elemento)
        elif elemento.find_parent("form") is formulario:
            elementos.append(elemento)

    datos, editables, boton = [], [], None
    for elemento in elementos:
        if _desactivado(elemento):
            continue
        nombre = elemento.get("name", "")

        if elemento.name == "textarea":
            tipo, valor = "textarea", elemento.get_text()
        elif elemento.name == "select":
            opciones = [o for o in elemento.find_all("option") if not o.has_attr("disabled")]
            elegidas = [o for o in opciones if o.has_attr("selected")]
            if not elemento.has_attr("multiple"):
                elegidas = elegidas[-1:] or opciones[:1]
            if nombre:
                datos.extend((nombre, o.get("value", o.get_text().strip())) for o in elegidas)
            continue
        else:
            por_defecto = "submit" if elemento.name == "button" else "text"
            tipo = elemento.get("type", por_defecto).lower()
            valor = elemento.get("value", "")

        # Solo se envía el botón con el que se manda el formulario: el primero
        if tipo in ("submit", "image"):
            if boton is None:
                boton = elemento
                if tipo == "image":
                    prefijo = f"{nombre}." if nombre else ""
                    datos.extend([(prefijo + "x", "0"), (prefijo + "y", "0")])
                elif nombre:
                    datos.append((nombre, valor))
            continue
        if tipo in ("button", "reset", "file") or not nombre:
            continue
        if tipo in ("checkbox", "radio"):
            if not elemento.has_attr("checked"):
                continue
            valor = elemento.get("value", "on")

        if tipo in TIPOS_EDITABLES:
            editables.append(len(datos))
        datos.append((nombre, valor))

    # El botón de envío puede cambiar destino, método y codificación
    def atributo(nombre, por_defecto):
        if boton is not None and boton.has_attr("form" + nombre):
            return boton["form" + nombre]
        return formulario.get(nombre, por_defecto)

    accion = atributo("action", "").strip()
    base = soup.find("base", href=True)
    if accion:
        accion = urljoin(urljoin(url_pagina, base["href"]) if base else url_pagina, accion)
    else:
        accion = url_pagina

    metodo = atributo("method", "get").upper()
    return {
        "metodo": metodo if metodo in ("POST", "DIALOG") else "GET",
        "accion": accion,
        "enctype": atributo("enctype", "").lower(),
        "datos": datos,
        "editables": editables,
    }

# Envía el formulario con los datos indicados, sin salir del origen
def enviar_formulario(sesion, formulario, datos, origen_permitido):
    url, cuerpo = formulario["accion"], {}

    if formulario["metodo"] == "GET":
        url = urlunsplit(urlsplit(url)._replace(query=urlencode(datos), fragment=""))
    elif formulario["enctype"] == "multipart/form-data":
        cuerpo["files"] = [(nombre, (None, valor)) for nombre, valor in datos]
    elif formulario["enctype"] == "text/plain":
        cuerpo["data"] = "".join(f"{n}={v}\r\n" for n, v in datos).encode("utf-8")
        cuerpo["headers"] = {"Content-Type": "text/plain"}
    else:
        cuerpo["data"] = datos

    if origen(url) != origen_permitido:
        raise OtroOrigen(url)

    return pedir(sesion, formulario["metodo"], url,
                 lambda desde, hacia: origen(hacia) == origen_permitido, **cuerpo)

# Carga la página y calcula qué se enviaría, sin mandar todavía ningún payload
def preparar_simulacion(url, tipo, sesion):
    pagina = pedir(sesion, "GET", url,
                   lambda desde, hacia: origen(desde) == origen(hacia) or es_subida_a_https(desde, hacia))
    url_final = pagina.url
    origen_permitido = origen(url_final)
    soup = BeautifulSoup(pagina.text, "lxml")

    conexion = sqlite3.connect(DB_PATH)
    cursor = conexion.cursor()
    if tipo == "Ambos":
        cursor.execute("SELECT tipo, cadena FROM payloads")
    else:
        cursor.execute("SELECT tipo, cadena FROM payloads WHERE tipo = ?", (tipo,))
    payloads = cursor.fetchall()
    conexion.close()

    formularios, avisos = [], []
    for i, etiqueta in enumerate(soup.find_all("form"), start=1):
        formulario = leer_formulario(soup, etiqueta, url_final)
        if formulario["metodo"] == "DIALOG" or not formulario["editables"]:
            continue
        if origen(formulario["accion"]) != origen_permitido:
            avisos.append(f"Formulario {i} omitido: su acción está en otro origen ({formulario['accion']})")
            continue
        formularios.append(formulario)

    # Para SQLi cada formulario se envía además una vez sin modificar, como referencia
    referencias = len(formularios) if any(t == "SQLi" for t, _ in payloads) else 0

    return {
        "host": urlsplit(url_final).netloc.rsplit("@", 1)[-1],
        "origen": origen_permitido,
        "formularios": formularios,
        "payloads": payloads,
        "peticiones": sum(len(f["editables"]) for f in formularios) * len(payloads) + referencias,
        "avisos": avisos,
        "pagina_original": pagina.text.lower(),
    }

# El navegador solo ejecuta el reflejo como XSS si la respuesta se interpreta como HTML
def es_html(respuesta):
    tipo = respuesta.headers.get("Content-Type", "").split(";")[0].strip().lower()
    return tipo in ("text/html", "application/xhtml+xml")

# Método que simula ataques usando los payloads sobre una URL concreta.
# "confirmar" recibe el resumen de lo que se va a enviar; sin una respuesta afirmativa no se envía nada.
def simular_ataques(url, tipo="Ambos", confirmar=None, registrar=None, detener=None,
                    avanzar=None, hallazgo=None, fallo=None):
    registrar = registrar or print
    detenido = detener.is_set if detener is not None else (lambda: False)
    registrar(f"\n[Simulación de ataques en {url}]\n")

    # Solo se atacan URLs cuyos formularios ya se han escaneado
    conexion = sqlite3.connect(DB_PATH)
    escaneada = conexion.execute(
        "SELECT 1 FROM formularios_detectados WHERE url = ? AND potencialmente_vulnerable = 1", (url,)
    ).fetchone()
    conexion.close()

    if not escaneada:
        registrar("No hay campos por probar registrados para esta URL. Escanea antes sus formularios.")
        return

    sesion = requests.Session()
    try:
        plan = preparar_simulacion(url, tipo, sesion)
    except OtroOrigen as e:
        registrar(f"[!] La página redirige a otro origen ({e}). No se envía ningún payload.")
        return
    except requests.RequestException as e:
        _informar(url, e, registrar, fallo)
        return

    if detenido():
        registrar("Simulación detenida: no se ha enviado ningún payload.")
        return

    for aviso in plan["avisos"]:
        registrar(f"[!] {aviso}")

    if not plan["peticiones"]:
        registrar("No hay nada que enviar.")
        return

    if confirmar is None or not confirmar(plan):
        registrar("Simulación cancelada: no se ha enviado ningún payload.")
        return

    errores_sql = obtener_errores_sql()
    campos_vulnerables = set()
    incompletas = 0
    enviadas = 0

    # Cuenta cada petición antes de mandarla; False si se ha pedido detener
    def siguiente_envio():
        nonlocal enviadas
        if detenido():
            registrar(f"Simulación detenida tras {enviadas} de {plan['peticiones']} envíos. "
                      "Lo detectado hasta ahora queda guardado.")
            return False
        enviadas += 1
        if avanzar:
            avanzar(enviadas, plan["peticiones"])
        return True

    def enviar(formulario, datos, descripcion):
        nonlocal incompletas
        try:
            return enviar_formulario(sesion, formulario, datos, plan["origen"])
        except OtroOrigen as e:
            registrar(f"[!] Redirección a otro origen omitida ({descripcion}): {e}")
        except Exception as e:
            registrar(f"[X] Error al enviar a {formulario['accion']} ({descripcion}): "
                      f"{explicar_error(formulario['accion'], e)}\nDetalle técnico: {e}")
        incompletas += 1

    hay_sqli = any(tipo_payload == "SQLi" for tipo_payload, _ in plan["payloads"])
    tipos_pedidos = sorted({tipo_payload for tipo_payload, _ in plan["payloads"]})
    sin_probar = set()  # (acción, campo, tipo) con algún envío fallido u omitido

    for formulario in plan["formularios"]:
        metodo, accion = formulario["metodo"], formulario["accion"]
        payloads = plan["payloads"]

        # Referencia para SQLi: los errores que ya salen sin payload no prueban nada
        referencia = plan["pagina_original"]
        sqli_no_concluyente = False
        if hay_sqli:
            if not siguiente_envio():
                return
            respuesta = enviar(formulario, formulario["datos"], "valores por defecto")
            if respuesta is None:
                registrar(f"[!] Sin respuesta de referencia: no se prueba SQLi en {accion}")
                payloads = [p for p in payloads if p[0] != "SQLi"]
            else:
                referencia += respuesta.text.lower()
                # Si ya falla sin payload, no se puede saber si un payload provoca otro fallo
                sqli_no_concluyente = respuesta.status_code >= 400 or any(
                    error in respuesta.text.lower() for error in errores_sql)
                if sqli_no_concluyente:
                    registrar(f"[!] {accion} ya da error sin ningún payload: sus campos quedan por probar.")

        for indice in formulario["editables"]:
            campo_nombre = formulario["datos"][indice][0]
            empezados = set()
            if sqli_no_concluyente:
                sin_probar.add((accion, campo_nombre, "SQLi"))

            for tipo_payload, cadena in payloads:
                if not siguiente_envio():
                    return

                # Mientras se prueba, el resultado anterior deja de valer
                if tipo_payload not in empezados:
                    empezados.add(tipo_payload)
                    anotar_prueba(url, accion, campo_nombre, tipo_payload, False)

                # Se cambia un solo campo; el resto conserva su valor por defecto
                datos = list(formulario["datos"])
                datos[indice] = (campo_nombre, cadena)

                respuesta = enviar(formulario, datos, campo_nombre)
                if respuesta is None:
                    sin_probar.add((accion, campo_nombre, tipo_payload))
                    continue

                contenido = respuesta.text.lower()
                evidencia = None

                if tipo_payload == "SQLi":
                    # El reflejo no prueba SQLi: hace falta un error que no estuviera ya en la página
                    for error in errores_sql:
                        if error in contenido and error not in referencia:
                            evidencia = "Error SQL detectado"
                            registrar(f"[!] ERROR SQL detectado en respuesta -> posible SQLi")
                            registrar(f"- Error detectado: {error}")
                            break
                elif es_html(respuesta) and cadena.lower() in contenido:
                    evidencia = "Reflejo en respuesta"
                    registrar("-" * 50)
                    registrar(f"[!] POSIBLE VULNERABILIDAD DETECTADA ({tipo_payload})")

                if evidencia:
                    registrar(f"- Campo afectado: {campo_nombre}")
                    registrar(f"- Payload usado: {cadena}")
                    registrar(f"- Método: {metodo}")
                    registrar(f"- Acción: {accion}\n")
                    guardar_ataque_detectado(url, metodo, accion, campo_nombre, tipo_payload, cadena, evidencia)
                    campos_vulnerables.add((accion, campo_nombre))
                    if hallazgo:
                        hallazgo((metodo, accion, campo_nombre, tipo_payload, cadena, evidencia))
                elif respuesta.status_code >= 400:
                    # Rechazado o roto en el servidor: no se puede dar el campo por probado
                    registrar(f"[!] {campo_nombre}: el servidor respondió {respuesta.status_code}; "
                              "no cuenta como probado.")
                    sin_probar.add((accion, campo_nombre, tipo_payload))
                    incompletas += 1

            enviados = {tipo_payload for tipo_payload, _ in payloads}
            for tipo_payload in tipos_pedidos:
                completa = tipo_payload in enviados and (accion, campo_nombre, tipo_payload) not in sin_probar
                anotar_prueba(url, accion, campo_nombre, tipo_payload, completa)

    if incompletas:
        registrar(f"{incompletas} envío(s) sin completar: esos casos no se han comprobado.")

    if not campos_vulnerables:
        registrar("Simulación completada: no se detectaron vulnerabilidades con los payloads probados.")
    else:
        registrar(f"Simulación completada: {len(campos_vulnerables)} campo(s) vulnerable(s) detectado(s). Revisa 'Ataques' para más detalles.")

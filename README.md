# Escáner de Vulnerabilidades Web

Aplicación de escritorio en Python para reconocimiento y pruebas básicas de seguridad sobre aplicaciones web: análisis de cabeceras HTTP, enumeración de formularios y simulación de payloads XSS / SQLi sobre los campos detectados.

> *Desktop web vulnerability scanner in Python: HTTP security headers, form enumeration, and XSS/SQLi checks with explicit authorization prompts.*

El objetivo del proyecto es automatizar la fase de reconocimiento inicial en una auditoría web (las comprobaciones que cualquier pentester haría a mano al empezar) y dejar evidencia estructurada y exportable de lo encontrado.



> ⚠️ **Uso responsable:** esta herramienta envía payloads activos (XSS, SQLi) a los formularios que encuentra. Únicamente debe usarse contra objetivos para los que tengas autorización explícita (entornos propios, laboratorios como DVWA, testphp.vulnweb.com o programas de bug bounty con alcance autorizado). Lanzar estos payloads contra sistemas de terceros sin permiso es ilegal en España (Art. 197 bis y ss. del Código Penal).

![Ventana principal](screenshots/ventana_principal.png)

## Interfaz

Una sola ventana redimensionable, con un menú lateral y un campo de URL común:

- **Escaneo:** cabeceras, formularios o ambos, con los resultados en tablas coloreadas según el resultado.
- **Simulación:** hallazgos en una tabla a medida que aparecen y registro de lo que ocurre.
- **Historial** y **Ataques:** resultados guardados. Las tablas muestran la ruta de cada acción, y al seleccionar una fila, la URL completa.
- Los hallazgos se agrupan por campo y tipo, con el número de payloads distintos y una fila desplegable por cada uno, aunque se hayan detectado en varias simulaciones (la exportación conserva todas las detecciones). Las cifras de resumen cuentan campos vulnerables.
- **Errores:** un aviso bajo la URL explica qué ha pasado, con el detalle técnico debajo.
- **Exportar:** resultados de escaneos o ataques detectados, en JSON o CSV.

Los escaneos se ejecutan en segundo plano, con barra de progreso y botón **Detener**. Al detener una simulación no se inician más envíos, y lo ya detectado queda guardado.



## Funcionalidades

| Función | Qué hace | Categoría OWASP relacionada |
|---|---|---|
| Escaneo de cabeceras HTTP | Detecta ausencia de cabeceras de seguridad (`Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Strict-Transport-Security`, `Referrer-Policy`) | A05:2021 – Security Misconfiguration |
| Enumeración de formularios | Localiza formularios HTML y clasifica los campos por estado ("Por probar", "Sin hallazgos", "Vulnerable") | Reconocimiento / Mapeo de superficie de ataque |
| Simulación de XSS | Envía payloads XSS y comprueba si vuelven sin sanitizar en la respuesta | A03:2021 – Injection (XSS) |
| Simulación de SQLi | Envía una comilla simple o doble y exige un error de base de datos en la respuesta | A03:2021 – Injection (SQLi) |
| Registro de evidencia | Guarda método, acción, campo, payload y evidencia de cada hallazgo en SQLite | Trazabilidad para informe |
| Historial y exportación | Consulta resultados anteriores por URL; exporta a JSON/CSV | Reporting |

![Escaneo de cabeceras](screenshots/escaneo_cabeceras.png)
![Enumeración de formularios](screenshots/escaneo_formularios.png) ![Simulación de ataque](screenshots/simulacion_ataque.png)

Las capturas están tomadas contra un servidor de pruebas local.

## Cómo se hizo

- **Primera versión, hecha por mí (2025):** la idea, el escáner de cabeceras y formularios, la simulación de ataques, la base de datos, la exportación y la interfaz original.
- **Revisión con Claude Code (diciembre de 2026):** el agente escribió la nueva interfaz, las pruebas y las mejoras del motor. Yo decidí los cambios y los probé contra una web vulnerable local.

La revisión sacó a la luz errores importantes de la primera versión: incluía un payload `DROP TABLE` que podía borrar datos, enviaba peticiones a otros dominios y daba falsos positivos. Un escáner debe detectar un fallo, no causarlo.

---

## Cómo funciona (resumen técnico)

- **Cabeceras** (`escanear_cabeceras`): petición GET a la URL, compara las cabeceras presentes en la respuesta contra una lista de referencia almacenada en SQLite. `Strict-Transport-Security` solo cuenta como ausente si la página se sirve por `https`.
- **Formularios** (`escanear_formularios`): parsea el HTML con BeautifulSoup, localiza todos los `<form>` y sus campos (`<input>`, `<textarea>`), y marca como "Por probar" los de tipo `text`, `search`, `email` o `password` (los que normalmente aceptan input libre del usuario). Después de simular, cada campo queda así:
  - **Vulnerable:** una simulación encontró algo en él.
  - **Sin hallazgos:** se le enviaron todos los payloads de XSS y de SQLi (en una o varias simulaciones), todos obtuvieron respuesta y no se encontró nada. No significa que sea seguro.
  - **Por probar:** en cualquier otro caso: no se ha simulado, solo se probó un tipo, o algún envío falló, se omitió, se detuvo o recibió una respuesta 4xx o 5xx sin hallazgo, o el formulario ya da error de base de datos sin ningún payload.
- **Simulación de ataques** (`simular_ataques`): requiere haber escaneado antes los formularios de la URL. Vuelve a cargar la página, muestra el host, el número de formularios y de peticiones, y no envía nada hasta que confirmas que tienes autorización (por defecto, "No").
  - Envía cada formulario completo (campos ocultos y valores por defecto incluidos) cambiando un solo campo de texto, búsqueda, email, contraseña o `textarea` cada vez.
  - **XSS:** se marca si el payload aparece reflejado literalmente en una respuesta HTML.
  - **SQLi:** antes de los payloads, cada formulario se envía una vez con sus valores por defecto (cuenta en el número de peticiones que confirmas). Se marca solo si la respuesta contiene un error de base de datos conocido que no estaba ni en la página original ni en ese envío. Si el envío de referencia falla, no se prueba SQLi en ese formulario. Los únicos payloads son `'` y `"`.
- **Mismo origen:** los payloads solo se envían al esquema, host y puerto de la página analizada. Las acciones o redirecciones que salen de él se omiten con un aviso. La única excepción es al cargar la página: se acepta la redirección de `http` (puerto 80) a `https` (443) en el mismo host, y la URL final pasa a ser el origen.
- **Bases ya creadas:** al arrancar, la aplicación actualiza los payloads, los patrones de error SQL y las cabeceras de referencia de `db/scanner.db` sin borrar los resultados guardados.

## Nivel de riesgo

| Nivel | Criterio |
|---|---|
| **Alto** | Una simulación confirmó al menos un hallazgo en la URL (XSS reflejado en HTML, o SQLi con error de base de datos). |
| **Bajo** | Sin hallazgos confirmados, aunque falten cabeceras de seguridad. |

"Bajo" no significa que la web sea segura, solo que no se ha confirmado nada. Al arrancar, la aplicación aplica este criterio también a los escaneos ya guardados; un reflejo SQLi sin error, guardado por versiones antiguas, no cuenta.

## Limitaciones conocidas

Para que quede claro qué hace y qué no hace esta herramienta — no quiero venderla como algo que no es:

- **Envíos con efectos:** los formularios se envían de verdad, así que pueden crear o modificar datos (registros, comentarios, mensajes). Usa un entorno de pruebas.
- **XSS por reflejo simple:** si un payload aparece sin escapar en una respuesta HTML, se marca como posible vulnerabilidad; si la página lo escapa, no se marca. El falso positivo posible es que se refleje en un sitio donde no se ejecuta, como un comentario HTML o un `<textarea>`. No sustituye una validación manual ni un proxy de intercepción (Burp Suite).
- **No prueba SQLi por tiempo ni booleano avanzado** — solo detección por patrón de error visible en la respuesta (error-based), no blind SQLi.
- **Solo errores de SQL conocidos:** se reconocen algunos mensajes de MySQL, SQL Server, Oracle, SQLite y PostgreSQL, además de los genéricos de sintaxis. Si la web oculta el error, o el motor usa otro texto (o lo devuelve traducido), no se detecta. Lo de PostgreSQL solo se ha probado con mensajes simulados, no contra un servidor real.
- **No gestiona JavaScript dinámico:** si los formularios se generan o se envían vía JS (SPA, fetch/AJAX), BeautifulSoup no los detecta porque no ejecuta JS.
- **No gestiona autenticación:** no contempla login previo, por lo que no analiza páginas que requieran sesión iniciada. Solo conserva las cookies durante cada simulación; los tokens de un solo uso no se renuevan entre envíos.
- **Historial que no se revisa:** los hallazgos guardados no se retiran si la web se corrige, y las cabeceras de una URL ya escaneada no se actualizan.
- **CSV sin neutralizar:** los valores que empiecen por `=`, `+`, `-` o `@` se exportan tal cual, y una hoja de cálculo podría interpretarlos como fórmulas. Abre el CSV importando las columnas como texto.


## Tecnologías

- Python 3
- **Tkinter + ttkbootstrap** — interfaz gráfica de escritorio
- **SQLite3** — almacenamiento local de resultados, payloads y configuración
- **requests** — peticiones HTTP
- **BeautifulSoup4 + lxml** — parseo de HTML



## Estructura del proyecto

```
escanerVulnerabilidades/
├── main_gui.py              # Interfaz gráfica: ventana, tablas y tareas en segundo plano
├── db/
│   └── init_db.py           # Creación de tablas y carga inicial de payloads/cabeceras de referencia
├── utils/
│   ├── scanner.py           # Lógica de escaneo: cabeceras, formularios, simulación de ataques
│   └── db.py                # Acceso a datos: guardado, consulta y exportación (JSON/CSV)
├── tests/
│   ├── test_scanner.py      # Pruebas del escáner con servidores locales falsos
│   └── test_gui.py          # Pruebas de la interfaz (se omiten si no hay pantalla)
├── requirements.txt
└── README.md
```


## Instalación y uso

```bash
git clone https://github.com/ProbeSec/escanerVulnerabilidades.git
cd escanerVulnerabilidades
python -m venv venv
```

Activa el entorno virtual:

```bash
venv\Scripts\activate        # Windows
source venv/bin/activate     # Linux y macOS
```

Instala las dependencias y arranca la aplicación:

```bash
pip install -r requirements.txt
python main_gui.py
```

En Linux, además, hace falta Tkinter, que se instala aparte (en Debian y Ubuntu: `sudo apt install python3-tk`).

Las pruebas usan servidores en `127.0.0.1` y una base de datos temporal:

```bash
python -m unittest discover -s tests -v
```

La base de datos (`db/scanner.db`) se crea automáticamente la primera vez que se ejecuta, con los payloads y cabeceras de referencia precargados.

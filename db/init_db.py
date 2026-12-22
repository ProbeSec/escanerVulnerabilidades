# Importaciones
import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scanner.db")

# Un hallazgo está confirmado si es XSS o si es SQLi con error de base de datos.
# (Las versiones antiguas guardaban como SQLi el simple reflejo del payload.)
HALLAZGO_CONFIRMADO = "(tipo_payload != 'SQLi' OR evidencia LIKE '%Error SQL%')"

# Riesgo Alto solo con hallazgos confirmados en una simulación; las cabeceras ausentes no lo suben
SQL_ACTUALIZAR_RIESGO = f"""
    UPDATE resultados_escaneos SET nivel_riesgo = CASE
        WHEN url IN (SELECT url FROM ataques_detectados WHERE {HALLAZGO_CONFIRMADO}) THEN 'Alto'
        ELSE 'Bajo' END
"""

# Actualiza los datos de referencia de bases ya creadas, sin tocar los resultados guardados
def migrar_datos(cursor):
    # Las únicas cadenas SQLi admitidas provocan un error de sintaxis sin alterar datos
    cursor.execute("DELETE FROM payloads WHERE tipo = 'SQLi' AND cadena NOT IN (?, ?)", ("'", '"'))
    for cadena, descripcion in (("'", "Comilla simple sin cerrar"), ('"', "Comilla doble sin cerrar")):
        cursor.execute("""
            INSERT INTO payloads (tipo, cadena, descripcion)
            SELECT 'SQLi', ?, ? WHERE NOT EXISTS (SELECT 1 FROM payloads WHERE tipo = 'SQLi' AND cadena = ?)
        """, (cadena, descripcion, cadena))

    for patron, descripcion in (("unrecognized token", "SQLite: comilla sin cerrar"),
                                ("unterminated quoted string", "PostgreSQL: string mal cerrado"),
                                ("unterminated quoted identifier", "PostgreSQL: identificador mal cerrado")):
        cursor.execute("""
            INSERT INTO errores_sql (patron, descripcion)
            SELECT ?, ? WHERE NOT EXISTS (SELECT 1 FROM errores_sql WHERE patron = ?)
        """, (patron, descripcion, patron))

    cursor.execute("DELETE FROM cabeceras_seguridad WHERE nombre_cabecera = 'X-XSS-Protection'")
    cursor.execute("""
        INSERT INTO cabeceras_seguridad (nombre_cabecera, valor_recomendado, descripcion)
        SELECT 'X-Content-Type-Options', 'nosniff', 'Impide que el navegador adivine el tipo de contenido.'
        WHERE NOT EXISTS (SELECT 1 FROM cabeceras_seguridad WHERE nombre_cabecera = 'X-Content-Type-Options')
    """)

    # El historial guardado se recalcula con el criterio actual
    cursor.execute(SQL_ACTUALIZAR_RIESGO)

# Método que inicializa la base de datos y crea las tablas necesarias
def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    # Ejecuta el script para crear las tablas
    cursor.executescript("""
        CREATE TABLE IF NOT EXISTS resultados_escaneos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            fecha_escaneo TEXT,
            nivel_riesgo TEXT,
            vulnerabilidades TEXT
        );

        CREATE TABLE IF NOT EXISTS payloads (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tipo TEXT NOT NULL,
            cadena TEXT NOT NULL,
            descripcion TEXT
        );

        CREATE TABLE IF NOT EXISTS cabeceras_seguridad (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nombre_cabecera TEXT NOT NULL,
            valor_recomendado TEXT,
            descripcion TEXT
        );
                         
        CREATE TABLE IF NOT EXISTS formularios_detectados (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            metodo TEXT,
            accion TEXT,
            campo_nombre TEXT,
            campo_tipo TEXT,
            potencialmente_vulnerable INTEGER,
            id_resultado INTEGER,
            FOREIGN KEY (id_resultado) REFERENCES resultados_escaneos(id)
        );

        CREATE TABLE IF NOT EXISTS ataques_detectados (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            metodo TEXT,
            accion TEXT,
            campo_nombre TEXT,
            tipo_payload TEXT,
            payload TEXT,
            evidencia TEXT,
            fecha TEXT,
            id_resultado INTEGER,
            id_payload INTEGER,
            FOREIGN KEY (id_resultado) REFERENCES resultados_escaneos(id),
            FOREIGN KEY (id_payload) REFERENCES payloads(id)
        );

                         
        -- Campos en los que una simulación envió todos los payloads de un tipo y obtuvo respuesta
        CREATE TABLE IF NOT EXISTS campos_probados (
            url TEXT NOT NULL,
            accion TEXT NOT NULL,
            campo_nombre TEXT NOT NULL,
            tipo_payload TEXT NOT NULL,
            PRIMARY KEY (url, accion, campo_nombre, tipo_payload)
        );

        CREATE TABLE IF NOT EXISTS errores_sql (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            patron TEXT NOT NULL,
            descripcion TEXT
        );

    """)

    cursor.execute("SELECT COUNT(*) FROM cabeceras_seguridad")
    if cursor.fetchone()[0] == 0:
        cursor.executemany("""
            INSERT INTO cabeceras_seguridad (nombre_cabecera, valor_recomendado, descripcion)
            VALUES (?, ?, ?)
        """, [
            ("X-Frame-Options", "DENY", "Evita que la página se cargue dentro de un iframe."),
            ("X-Content-Type-Options", "nosniff", "Impide que el navegador adivine el tipo de contenido."),
            ("Strict-Transport-Security", "max-age=63072000; includeSubDomains", "Fuerza el uso de HTTPS."),
            ("Content-Security-Policy", "default-src 'self'", "Define políticas de carga de recursos."),
            ("Referrer-Policy", "no-referrer", "Controla la información enviada en el encabezado Referer.")
        ])

    cursor.execute("SELECT COUNT(*) FROM payloads")
    if cursor.fetchone()[0] == 0:
        cursor.executemany(
            "INSERT INTO payloads (tipo, cadena, descripcion) VALUES (?, ?, ?)",
            [
                ("XSS", "<script>alert(1)</script>", "Alerta básica de JavaScript"),
                ("XSS", "\"><svg/onload=alert(1)>", "XSS SVG con onload"),
                ("XSS", "<img src=x onerror=alert(1)>", "XSS por imagen maliciosa"),
                ("XSS", "<body onload=alert('XSS')>", "XSS usando body onload"),
                ("SQLi", "'", "Comilla simple sin cerrar"),
                ("SQLi", '"', "Comilla doble sin cerrar")
            ]
        )

    cursor.execute("SELECT COUNT(*) FROM errores_sql")
    if cursor.fetchone()[0] == 0:
        cursor.executemany("""
            INSERT INTO errores_sql (patron, descripcion)
            VALUES (?, ?)
        """, [
            ("you have an error in your sql syntax", "MySQL: error típico de sintaxis"),
            ("warning: mysql", "MySQL: advertencia general"),
            ("unclosed quotation mark", "SQL Server: comillas sin cerrar"),
            ("quoted string not properly terminated", "Oracle: string mal cerrado"),
            ("sql syntax error", "Genérico: error de sintaxis SQL"),
            ("ora-01756", "Oracle: string literal no cerrado"),
            ("mysql_fetch", "MySQL: error en fetch"),
            ("syntax error", "Genérico: error de sintaxis")
        ])



    migrar_datos(cursor)

    # Hace commit para guardar los cambios y cierra la conexión
    conn.commit()
    conn.close()

    # Ejecuta la función que crea la BD solo si se esta ejecutando directamente
if __name__ == "__main__":
    init_db()

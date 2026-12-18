from flask import Flask, render_template, request, session, redirect, url_for, jsonify
import mysql.connector

import os
from dotenv import load_dotenv
import uuid
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
import qrcode
import secrets
import io
import base64
import hashlib
import hmac
from datetime import datetime, timedelta

# CORREO DEL ADMINISTRADOR PRINCIPAL DE SICUA
load_dotenv()

ADMIN_PRINCIPAL_EMAIL = "admin@sicua.test"

app = Flask(__name__)

# CONFIGURACIÓN DE FOTOGRAFÍAS DE PERFIL

app.config["UPLOAD_FOLDER"] = os.path.join(
    app.root_path,
    "static",
    "uploads",
    "perfiles"
)

app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

EXTENSIONES_PERMITIDAS = {
    "jpg",
    "jpeg",
    "png",
    "webp"
}

def guardar_foto_perfil(archivo):

    if not archivo or not archivo.filename:
        return None

    nombre_original = secure_filename(archivo.filename)

    extension = os.path.splitext(nombre_original)[1].lower().replace(".", "")

    if extension not in EXTENSIONES_PERMITIDAS:
        raise ValueError(
            "Formato de imagen no permitido. "
            "Utiliza JPG, JPEG, PNG o WEBP."
        )

    os.makedirs(
        app.config["UPLOAD_FOLDER"],
        exist_ok=True
    )

    nombre_archivo = f"{uuid.uuid4().hex}.{extension}"

    ruta_completa = os.path.join(
        app.config["UPLOAD_FOLDER"],
        nombre_archivo
    )

    archivo.save(ruta_completa)

    return os.path.join(
        "uploads",
        "perfiles",
        nombre_archivo
    ).replace("\\", "/")

import os

app.secret_key = os.environ.get("SECRET_KEY")

if not app.secret_key:
    raise RuntimeError("Falta configurar la variable SECRET_KEY")




def conectar_bd():
    return mysql.connector.connect(
        host=os.environ.get("DB_HOST"),
        port=int(os.environ.get("DB_PORT", "4000")),
        user=os.environ.get("DB_USER"),
        password=os.environ.get("DB_PASSWORD"),
        database=os.environ.get("DB_NAME", "sicua"),
        ssl_ca=os.path.join(
            app.root_path,
            "certificados",
            "isrgrootx1.pem"
        ),
        ssl_verify_cert=True,
        ssl_verify_identity=True
    )




def asegurar_tabla_permisos():

    conexion = conectar_bd()
    cursor = conexion.cursor()

    try:

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS permisos_administrador (

                usuario_id INT NOT NULL,

                modulo VARCHAR(60) NOT NULL,

                accion VARCHAR(40) NOT NULL,

                permitido TINYINT(1) NOT NULL DEFAULT 0,

                actualizado_en TIMESTAMP
                    DEFAULT CURRENT_TIMESTAMP
                    ON UPDATE CURRENT_TIMESTAMP,

                PRIMARY KEY (
                    usuario_id,
                    modulo,
                    accion
                )

            ) ENGINE=InnoDB
            DEFAULT CHARSET=utf8mb4
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS solicitudes_administrador (

                id INT AUTO_INCREMENT PRIMARY KEY,

                usuario_id INT NOT NULL,

                estado VARCHAR(20) NOT NULL DEFAULT 'Pendiente',

                solicitado_en TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

                revisado_por INT NULL,

                revisado_en TIMESTAMP NULL,

                observacion TEXT NULL,

                INDEX idx_solicitudes_usuario (usuario_id),

                INDEX idx_solicitudes_estado (estado)

            ) ENGINE=InnoDB
            DEFAULT CHARSET=utf8mb4
        """)


        conexion.commit()

        print(
            "Tabla permisos_administrador "
            "verificada correctamente."
        )

    finally:

        cursor.close()
        conexion.close()


def obtener_permisos_administrador(usuario_id):

    conexion = conectar_bd()
    cursor = conexion.cursor(dictionary=True)

    try:

        cursor.execute("""
            SELECT modulo, accion, permitido
            FROM permisos_administrador
            WHERE usuario_id = %s
        """, (usuario_id,))

        registros = cursor.fetchall()

        permisos = {}

        for registro in registros:

            modulo = registro["modulo"]
            accion = registro["accion"]

            if modulo not in permisos:
                permisos[modulo] = {}

            permisos[modulo][accion] = bool(
                registro["permitido"]
            )

        return permisos

    finally:

        cursor.close()
        conexion.close()


def tiene_permiso(usuario, modulo, accion):

    if not usuario or not usuario.get("id"):
        return False

    # El administrador principal conserva acceso total.
    if es_administrador_principal(usuario):
        return True

    conexion = conectar_bd()
    cursor = conexion.cursor(dictionary=True)

    try:

        # Verificar que el usuario siga activo y sea administrador.
        cursor.execute("""
            SELECT id
            FROM usuarios
            WHERE id = %s
              AND LOWER(TRIM(tipo_usuario)) = 'administrador'
              AND LOWER(TRIM(estado)) = 'activo'
            LIMIT 1
        """, (usuario["id"],))

        administrador_activo = cursor.fetchone()

        if not administrador_activo:
            return False

        # Consultar el permiso específico.
        cursor.execute("""
            SELECT permitido
            FROM permisos_administrador
            WHERE usuario_id = %s
              AND modulo = %s
              AND accion = %s
            LIMIT 1
        """, (
            usuario["id"],
            modulo,
            accion
        ))

        permiso = cursor.fetchone()

        return bool(
            permiso and permiso["permitido"]
        )

    finally:

        cursor.close()
        conexion.close()


def guardar_permiso_administrador(
    usuario_id,
    modulo,
    accion,
    permitido
):

    conexion = conectar_bd()
    cursor = conexion.cursor()

    try:

        cursor.execute("""
            INSERT INTO permisos_administrador (
                usuario_id,
                modulo,
                accion,
                permitido
            )
            VALUES (%s, %s, %s, %s)

            ON DUPLICATE KEY UPDATE
                permitido = VALUES(permitido)
        """, (
            usuario_id,
            modulo,
            accion,
            1 if permitido else 0
        ))

        conexion.commit()

    finally:

        cursor.close()
        conexion.close()


def obtener_evento():

    conexion = conectar_bd()
    cursor = conexion.cursor(dictionary=True)

    consulta = """
        SELECT
            id,
            nombre,
            fecha,
            hora_inicio,
            hora_fin,
            cupo,
            estado
        FROM evento
        ORDER BY id ASC
        LIMIT 1
    """

    cursor.execute(consulta)

    evento = cursor.fetchone()

    cursor.close()
    conexion.close()

    return evento


def obtener_usuario_por_id(usuario_id):

    conexion = conectar_bd()
    cursor = conexion.cursor(dictionary=True)

    consulta = """
        SELECT
            id,
            nombre,
            documento,
            correo,
            codigo_estudiantil,
            carrera,
            semestre,
            tipo_usuario,
            estado,
            cargo,
            profesion,
            area,
            dependencia,
            correo_institucional,
            tipo_usuario_anterior,
            foto_perfil
        FROM usuarios
        WHERE id = %s
        LIMIT 1
    """

    cursor.execute(
        consulta,
        (usuario_id,)
    )

    usuario = cursor.fetchone()

    cursor.close()
    conexion.close()

    return usuario


def es_administrador(usuario):

    if not usuario:
        return False

    tipo_usuario = str(
        usuario.get("tipo_usuario", "")
    ).strip().lower()

    return tipo_usuario == "administrador"


# Cuenta designada como Administrador Principal de SICUA.
ADMIN_PRINCIPAL_EMAIL = "admin@sicua.test"


def es_administrador_principal(usuario):
    """
    Verifica en la base de datos que la sesión corresponda
    a la cuenta principal y que siga teniendo rol Administrador.
    """
    if not usuario or not usuario.get("id"):
        return False

    conexion = conectar_bd()
    cursor = conexion.cursor(dictionary=True)

    try:
        cursor.execute(
            """
            SELECT id, correo, tipo_usuario, estado
            FROM usuarios
            WHERE id = %s
            LIMIT 1
            """,
            (usuario["id"],)
        )
        cuenta = cursor.fetchone()
    finally:
        cursor.close()
        conexion.close()

    if not cuenta:
        return False

    return (
        str(cuenta.get("correo") or "").strip().lower()
        == ADMIN_PRINCIPAL_EMAIL
        and str(cuenta.get("tipo_usuario") or "").strip().lower()
        == "administrador"
        and str(cuenta.get("estado") or "").strip().lower()
        == "activo"
    )


def es_docente(usuario):

    if not usuario:
        return False

    tipo_usuario = str(
        usuario.get("tipo_usuario", "")
    ).strip().lower()

    return tipo_usuario == "docente"


def es_vigilante(usuario):

    if not usuario:
        return False

    tipo_usuario = str(
        usuario.get("tipo_usuario", "")
    ).strip().lower()

    return tipo_usuario == "vigilante"


def tiene_informacion_profesional(usuario):

    return (
        es_administrador(usuario)
        or es_docente(usuario)
    )


def actualizar_usuario_en_sesion(usuario_id):

    usuario_actualizado = obtener_usuario_por_id(
        usuario_id
    )

    if usuario_actualizado:

        session["usuario"] = usuario_actualizado

    return usuario_actualizado

def verificar_contrasena_usuario(contrasena_ingresada, contrasena_guardada):
    if not contrasena_guardada:
        return False, False

    try:
        if check_password_hash(contrasena_guardada, contrasena_ingresada):
            return True, False
    except (ValueError, TypeError):
        pass

    if hmac.compare_digest(
        str(contrasena_guardada),
        str(contrasena_ingresada)
    ):
        return True, True

    return False, False


# ==========================================================
# LOGIN
# ==========================================================



@app.route("/", methods=["GET", "POST"])
def inicio():

    mensaje = ""

    evento = obtener_evento()

    evento_activo = False

    if evento and evento["estado"] == "Activo":
        evento_activo = True

    if request.method == "POST":

        correo = request.form.get(
            "correo",
            ""
        ).strip().lower()

        identificador = correo or request.form.get(
            "identificador",
            ""
        ).strip()

        contrasena = request.form.get(
            "contrasena",
            ""
        )

        tipo_usuario_seleccionado = request.form.get(
            "tipo_usuario",
            "Estudiante"
        ).strip().lower()

        # INICIO DE SESIÓN DEL VISITANTE

        if tipo_usuario_seleccionado == "visitante":

            if not evento_activo:

                mensaje = "El evento no está activo. No puedes ingresar."

            else:

                conexion = conectar_bd()
                cursor = conexion.cursor(dictionary=True)

                consulta_visitante = """
                    SELECT
                        v.id,
                        v.evento_id,
                        v.nombre,
                        v.apellido,
                        v.institucion,
                        v.motivo,
                        v.correo,
                        v.contrasena,
                        v.codigo_acceso,
                        v.estado,
                        e.estado AS estado_evento
                    FROM visitantes_evento v
                    INNER JOIN evento e
                        ON e.id = v.evento_id
                    WHERE v.correo = %s
                    LIMIT 1
                """

                cursor.execute(
                    consulta_visitante,
                    (identificador,)
                )

                visitante = cursor.fetchone()

                cursor.close()
                conexion.close()

                if visitante:

                    if str(visitante["estado_evento"]).strip().lower() != "activo":

                        mensaje = "El evento ya finalizó. Tu acceso está bloqueado."

                    elif str(visitante["estado"]).strip().lower() != "registrado":

                        mensaje = "Tu registro de visitante no está activo."

                    elif check_password_hash(
                        visitante["contrasena"],
                        contrasena
                    ):

                        session.clear()

                        session["visitante"] = {
                            "id": visitante["id"],
                            "evento_id": visitante["evento_id"],
                            "nombre": visitante["nombre"],
                            "apellido": visitante["apellido"],
                            "institucion": visitante["institucion"],
                            "motivo": visitante["motivo"],
                            "correo": visitante["correo"],
                            "codigo_acceso": visitante["codigo_acceso"]
                        }

                        return redirect(
                            url_for("panel_visitante")
                        )

                    else:

                        mensaje = "Correo o contraseña incorrectos."

                else:

                    mensaje = "Correo o contraseña incorrectos."

        # INICIO DE SESIÓN DE LOS DEMÁS USUARIOS

        else:

            conexion = conectar_bd()
            cursor = conexion.cursor(dictionary=True)

            consulta = """
                SELECT
                    id,
                    nombre,
                    documento,
                    correo,
                    codigo_estudiantil,
                    carrera,
                    semestre,
                    tipo_usuario,
                    estado,
                    cargo,
                    profesion,
                    area,
                    dependencia,
                    correo_institucional,
                    tipo_usuario_anterior,
                    edad,
                    usuario_login,
                    creado_por,
                    `contraseña`
                FROM usuarios
                WHERE (
                    correo = %s
                    OR usuario_login = %s
                )
                LIMIT 1
            """

            cursor.execute(
                consulta,
                (
                    identificador,
                    identificador
                )
            )

            usuario = cursor.fetchone()

            cursor.close()

            if usuario:

                contrasena_correcta, contrasena_antigua = verificar_contrasena_usuario(
                    contrasena,
                    usuario["contraseña"]
                )

                if not contrasena_correcta:

                    mensaje = "Usuario, correo o contraseña incorrectos."

                else:

                    estado_bd = str(
                        usuario["estado"]
                    ).strip().lower()

                    tipo_bd = str(
                        usuario["tipo_usuario"]
                    ).strip().lower()

                    if estado_bd != "activo":

                        mensaje = "El usuario está inactivo."

                    elif tipo_bd != tipo_usuario_seleccionado:

                        mensaje = (
                            "El tipo de acceso seleccionado "
                            "no corresponde a esta cuenta."
                        )

                    else:

                        # Actualizar contraseñas antiguas a hash
                        if contrasena_antigua:

                            cursor = conexion.cursor()

                            nueva_contrasena = generate_password_hash(
                                contrasena
                            )

                            cursor.execute(
                                """
                                UPDATE usuarios
                                SET `contraseña` = %s
                                WHERE id = %s
                                """,
                                (
                                    nueva_contrasena,
                                    usuario["id"]
                                )
                            )

                            conexion.commit()
                            cursor.close()

                        usuario.pop("contraseña", None)

                        session.clear()
                        session["usuario"] = usuario

                        if tipo_bd == "administrador":

                            conexion.close()

                            return redirect(
                                url_for("admin")
                            )

                        if tipo_bd == "vigilante":

                            conexion.close()

                            return redirect(
                                url_for("vigilante")
                            )

                        conexion.close()

                        return redirect(
                            url_for("panel")
                        )

            else:

                mensaje = "Usuario, correo o contraseña incorrectos."

            conexion.close()

    return render_template(
        "login.html",
        mensaje=mensaje,
        evento_activo=evento_activo
    )


@app.route("/panel-visitante")
def panel_visitante():


    # Verificar que exista una sesión de visitante
    if "visitante" not in session:
        return redirect(url_for("inicio"))

    visitante_id = session["visitante"]["id"]

    conexion = conectar_bd()
    cursor = conexion.cursor(dictionary=True)

    cursor.execute(
        """
        SELECT
            v.id,
            v.estado,
            e.estado AS estado_evento
        FROM visitantes_evento v
        INNER JOIN evento e
            ON e.id = v.evento_id
        WHERE v.id = %s
        LIMIT 1
        """,
        (visitante_id,)
    )

    visitante = cursor.fetchone()

    cursor.close()
    conexion.close()

    # Verificar que el visitante exista
    if not visitante:
        session.clear()
        return redirect(url_for("inicio"))

    # Verificar que el evento siga activo
    if (
        str(visitante["estado_evento"]).lower() != "activo"
        or str(visitante["estado"]).lower() != "registrado"
    ):
        session.clear()
        return redirect(url_for("inicio"))

    return render_template(
    "panel_visitante.html",
    visitante=session["visitante"]
)

@app.route("/cerrar-sesion-visitante")
def cerrar_sesion_visitante():

    session.pop("visitante", None)

    return redirect(url_for("inicio"))


@app.route("/perfil-visitante")
def perfil_visitante():

    if "visitante" not in session:
        return redirect(url_for("inicio"))

    visitante_id = session["visitante"]["id"]

    conexion = conectar_bd()
    cursor = conexion.cursor(dictionary=True)

    try:
        cursor.execute(
            """
            SELECT
                v.id,
                v.nombre,
                v.apellido,
                v.correo,
                v.institucion,
                v.motivo,
                v.codigo_acceso,
                v.fecha_registro,
                v.estado,
                e.nombre AS nombre_evento,
                e.fecha AS fecha_evento,
                e.estado AS estado_evento
            FROM visitantes_evento v
            INNER JOIN evento e
                ON e.id = v.evento_id
            WHERE v.id = %s
            LIMIT 1
            """,
            (visitante_id,)
        )

        visitante = cursor.fetchone()

    finally:
        cursor.close()
        conexion.close()

    if not visitante:
        session.clear()
        return redirect(url_for("inicio"))

    if (
        str(visitante["estado"]).lower() != "registrado"
        or str(visitante["estado_evento"]).lower() != "activo"
    ):
        session.clear()
        return redirect(url_for("inicio"))

    return render_template(
        "perfil_visitante.html",
        visitante=visitante
    )

@app.route("/mi-qr-visitante")
def mi_qr_visitante():

    if "visitante" not in session:
        return redirect(url_for("inicio"))

    visitante_id = session["visitante"]["id"]

    conexion = conectar_bd()
    cursor = conexion.cursor(dictionary=True)

    try:
        cursor.execute(
            """
            SELECT
                v.id,
                v.nombre,
                v.apellido,
                v.codigo_acceso,
                v.estado,
                e.estado AS estado_evento
            FROM visitantes_evento v
            INNER JOIN evento e
                ON e.id = v.evento_id
            WHERE v.id = %s
            LIMIT 1
            """,
            (visitante_id,)
        )

        visitante = cursor.fetchone()

    finally:
        cursor.close()
        conexion.close()

    if not visitante:
        session.clear()
        return redirect(url_for("inicio"))

    if (
        str(visitante["estado_evento"]).lower() != "activo"
        or str(visitante["estado"]).lower() != "registrado"
    ):
        session.clear()
        return redirect(url_for("inicio"))

    return render_template(
        "qr_visitante.html",
        visitante=visitante
    )


@app.route("/historial-visitante")
def historial_visitante():

    if "visitante" not in session:
        return redirect(url_for("inicio"))

    visitante_id = session["visitante"]["id"]

    conexion = conectar_bd()
    cursor = conexion.cursor(dictionary=True)

    try:
        cursor.execute(
            """
            SELECT v.id
            FROM visitantes_evento v
            INNER JOIN evento e ON e.id = v.evento_id
            WHERE v.id = %s
              AND LOWER(v.estado) = 'registrado'
              AND LOWER(e.estado) = 'activo'
            LIMIT 1
            """,
            (visitante_id,)
        )

        visitante = cursor.fetchone()

        if not visitante:
            session.clear()
            return redirect(url_for("inicio"))

        cursor.execute(
            """
            SELECT
                id,
                codigo_acceso,
                tipo_usuario,
                tipo_movimiento,
                estado,
                fecha_hora
            FROM accesos
            WHERE visitante_id = %s
            ORDER BY fecha_hora DESC, id DESC
            """,
            (visitante_id,)
        )

        historial = cursor.fetchall()

    finally:
        cursor.close()
        conexion.close()

    return render_template(
        "historial_visitante.html",
        visitante=session["visitante"],
        historial=historial
    )


@app.route("/configuracion-visitante", methods=["GET", "POST"])
def configuracion_visitante():

    if "visitante" not in session:
        return redirect(url_for("inicio"))

    visitante_id = session["visitante"]["id"]
    mensaje = ""
    exito = False

    conexion = conectar_bd()
    cursor = conexion.cursor(dictionary=True)

    try:
        cursor.execute(
            """
            SELECT
                v.id,
                v.nombre,
                v.apellido,
                v.correo,
                v.contrasena,
                v.estado,
                e.estado AS estado_evento
            FROM visitantes_evento v
            INNER JOIN evento e ON e.id = v.evento_id
            WHERE v.id = %s
            LIMIT 1
            """,
            (visitante_id,)
        )

        visitante = cursor.fetchone()

        if not visitante:
            session.clear()
            return redirect(url_for("inicio"))

        if (
            str(visitante["estado"]).lower() != "registrado"
            or str(visitante["estado_evento"]).lower() != "activo"
        ):
            session.clear()
            return redirect(url_for("inicio"))

        if request.method == "POST":

            actual = request.form.get(
                "contrasena_actual", ""
            )

            nueva = request.form.get(
                "contrasena_nueva", ""
            )

            confirmar = request.form.get(
                "confirmar_contrasena", ""
            )

            if not actual or not nueva or not confirmar:
                mensaje = "Debes completar todos los campos."

            elif not check_password_hash(
                visitante["contrasena"], actual
            ):
                mensaje = "La contraseña actual es incorrecta."

            elif len(nueva) < 8:
                mensaje = "La nueva contraseña debe tener al menos 8 caracteres."

            elif nueva != confirmar:
                mensaje = "Las nuevas contraseñas no coinciden."

            elif actual == nueva:
                mensaje = "La nueva contraseña debe ser diferente de la actual."

            else:
                nuevo_hash = generate_password_hash(nueva)

                cursor.execute(
                    """
                    UPDATE visitantes_evento
                    SET contrasena = %s
                    WHERE id = %s
                    """,
                    (nuevo_hash, visitante_id)
                )

                conexion.commit()
                mensaje = "Tu contraseña fue actualizada correctamente."
                exito = True

    finally:
        cursor.close()
        conexion.close()

    return render_template(
        "configuracion_visitante.html",
        visitante=session["visitante"],
        mensaje=mensaje,
        exito=exito
    )



@app.route("/generar-qr-temporal-visitante", methods=["POST"])
def generar_qr_temporal_visitante():

    if "visitante" not in session:
        return jsonify({"error": "Sesión de visitante no válida."}), 401

    visitante_id = session["visitante"]["id"]

    conexion = conectar_bd()
    cursor = conexion.cursor(dictionary=True)

    try:
        # Comprobar que el visitante y su evento sigan activos
        cursor.execute(
            """
            SELECT v.id
            FROM visitantes_evento v
            INNER JOIN evento e
                ON e.id = v.evento_id
            WHERE v.id = %s
            AND LOWER(v.estado) = 'registrado'
            AND LOWER(e.estado) = 'activo'
            LIMIT 1
            """,
            (visitante_id,)
        )

        visitante = cursor.fetchone()

        if not visitante:
            session.clear()
            return jsonify({
                "error": "El evento o el registro del visitante ya no está activo."
            }), 403

        # Crear un token nuevo y seguro
        token = secrets.token_urlsafe(32)

        token_hash = hashlib.sha256(
            token.encode("utf-8")
        ).hexdigest()

        # Invalidar los QR anteriores del visitante
        cursor.execute(
            """
            UPDATE codigos_qr_temporales
            SET utilizado = 1
            WHERE visitante_id = %s
            AND utilizado = 0
            """,
            (visitante_id,)
        )

        # Guardar el nuevo QR con vigencia de 60 segundos
        cursor.execute(
            """
            INSERT INTO codigos_qr_temporales (
                usuario_id,
                visitante_id,
                token_hash,
                fecha_expiracion,
                utilizado
            )
            VALUES (
                NULL,
                %s,
                %s,
                DATE_ADD(NOW(), INTERVAL 60 SECOND),
                0
            )
            """,
            (visitante_id, token_hash)
        )

        cursor.execute(
            """
            SELECT UNIX_TIMESTAMP(fecha_expiracion) AS expira_en
            FROM codigos_qr_temporales
            WHERE token_hash = %s
            LIMIT 1
            """,
            (token_hash,)
        )

        registro = cursor.fetchone()

        conexion.commit()

        # Generar la imagen QR
        imagen_qr = qrcode.make(token)

        memoria = io.BytesIO()
        imagen_qr.save(memoria, format="PNG")

        qr_base64 = base64.b64encode(
            memoria.getvalue()
        ).decode("utf-8")

        return jsonify({
            "qr": "data:image/png;base64," + qr_base64,
            "expira_en": int(registro["expira_en"])
        })

    except Exception as error:
        conexion.rollback()

        print("Error al generar QR de visitante:", error)

        return jsonify({
            "error": "No fue posible generar el código QR."
        }), 500

    finally:
        cursor.close()
        conexion.close()


# ==========================================================
# REGISTRO DE NUEVO USUARIO
# ==========================================================

@app.route(
    "/registro",
    methods=["GET", "POST"]
)
def registro():

    mensaje = ""
    exito = ""

    if request.method == "POST":

        nombre = request.form.get(
            "nombre",
            ""
        ).strip()

        documento = request.form.get(
            "documento",
            ""
        ).strip()

        correo = request.form.get(
            "correo",
            ""
        ).strip()

        contrasena = request.form.get(
            "contrasena",
            ""
        )

        confirmar_contrasena = request.form.get(
            "confirmar_contrasena",
            ""
        )

        tipo_usuario = request.form.get(
            "tipo_usuario",
            "Estudiante"
        ).strip()

        codigo_estudiantil = request.form.get(
            "codigo_estudiantil",
            ""
        ).strip()

        carrera = request.form.get(
            "carrera",
            ""
        ).strip()

        semestre = request.form.get(
            "semestre",
            ""
        ).strip()

        cargo = request.form.get(
            "cargo",
            ""
        ).strip()

        profesion = request.form.get(
            "profesion",
            ""
        ).strip()

        area = request.form.get(
            "area",
            ""
        ).strip()

        dependencia = request.form.get(
            "dependencia",
            ""
        ).strip()

        correo_institucional = request.form.get(
            "correo_institucional",
            ""
        ).strip()

        # --------------------------------------------------
        # VALIDACIONES GENERALES
        # --------------------------------------------------

        if (
            not nombre
            or not documento
            or not correo
            or not contrasena
            or not confirmar_contrasena
        ):

            mensaje = (
                "Debes completar nombre, documento, "
                "correo y contraseña."
            )

        elif contrasena != confirmar_contrasena:

            mensaje = (
                "Las contraseñas no coinciden."
            )

        elif len(contrasena) < 4:

            mensaje = (
                "La contraseña debe tener "
                "al menos 4 caracteres."
            )

        elif tipo_usuario not in [
            "Estudiante",
            "Docente"
        ]:

            mensaje = (
                "El tipo de cuenta seleccionado "
                "no es válido."
            )

        else:

            # --------------------------------------------------
            # VALIDACIÓN SEGÚN EL TIPO
            # --------------------------------------------------

            if tipo_usuario == "Estudiante":

                if (
                    not codigo_estudiantil
                    or not carrera
                    or not semestre
                ):

                    mensaje = (
                        "Para una cuenta de estudiante "
                        "debes completar código estudiantil, "
                        "carrera y semestre."
                    )

                else:

                    try:

                        semestre_numero = int(
                            semestre
                        )

                        if semestre_numero <= 0:

                            raise ValueError

                    except ValueError:

                        mensaje = (
                            "El semestre debe ser "
                            "un número mayor que cero."
                        )

                    semestre = (
                        semestre_numero
                        if not mensaje
                        else None
                    )

            elif tipo_usuario == "Docente":

                if not cargo:

                    mensaje = (
                        "Para una cuenta docente "
                        "debes ingresar el cargo."
                    )

                else:

                    codigo_estudiantil = (
                        codigo_estudiantil
                        or "DOC-" + documento
                    )

                    carrera = None
                    semestre = None

            # --------------------------------------------------
            # CREAR CUENTA
            # --------------------------------------------------

            if not mensaje:

                conexion = conectar_bd()

                cursor = conexion.cursor(
                    dictionary=True
                )

                consulta = """
                    SELECT
                        id,
                        correo,
                        documento,
                        codigo_estudiantil
                    FROM usuarios
                    WHERE
                        correo = %s
                        OR documento = %s
                        OR codigo_estudiantil = %s
                    LIMIT 1
                """

                cursor.execute(
                    consulta,
                    (
                        correo,
                        documento,
                        codigo_estudiantil
                    )
                )

                existente = cursor.fetchone()

                if existente:

                    correo_existente = str(
                        existente["correo"] or ""
                    ).strip().lower()

                    documento_existente = str(
                        existente["documento"] or ""
                    ).strip()

                    codigo_existente = str(
                        existente["codigo_estudiantil"]
                        or ""
                    ).strip()

                    if (
                        correo_existente
                        == correo.lower()
                    ):

                        mensaje = (
                            "Ya existe una cuenta "
                            "con ese correo."
                        )

                    elif (
                        documento_existente
                        == documento
                    ):

                        mensaje = (
                            "Ya existe una cuenta "
                            "con ese documento."
                        )

                    elif (
                        codigo_estudiantil
                        and codigo_existente
                        == codigo_estudiantil
                    ):

                        mensaje = (
                            "Ya existe una cuenta "
                            "con ese código."
                        )

                else:

                    consulta_insert = """
                        INSERT INTO usuarios (
                            nombre,
                            documento,
                            correo,
                            `contraseña`,
                            tipo_usuario,
                            estado,
                            codigo_estudiantil,
                            carrera,
                            semestre,
                            cargo,
                            profesion,
                            area,
                            dependencia,
                            correo_institucional,
                            tipo_usuario_anterior
                        )
                        VALUES (
                            %s,
                            %s,
                            %s,
                            %s,
                            %s,
                            'Activo',
                            %s,
                            %s,
                            %s,
                            %s,
                            %s,
                            %s,
                            %s,
                            %s,
                            NULL
                        )
                    """

                    cursor.execute(
                        consulta_insert,
                        (
                            nombre,
                            documento,
                            correo,
                            generate_password_hash(contrasena),
                            tipo_usuario,
                            codigo_estudiantil,
                            carrera,
                            semestre,
                            cargo,
                            profesion,
                            area,
                            dependencia,
                            correo_institucional
                        )
                    )

                    conexion.commit()

                    exito = (
                        "Cuenta creada correctamente. "
                        "Ahora puedes iniciar sesión "
                        "con tu correo y contraseña."
                    )

                cursor.close()
                conexion.close()

    return render_template(
        "registro.html",
        mensaje=mensaje,
        exito=exito
    )
# ==========================================================
# REGISTRO DE VISITANTE
# ==========================================================

@app.route(
    "/visitante",
    methods=["GET", "POST"]
)
def visitante():

    evento = obtener_evento()

    mensaje = ""
    codigo_acceso = ""

    # ------------------------------------------------------
    # VERIFICAR QUE EXISTA UN EVENTO ACTIVO
    # ------------------------------------------------------

    if not evento or evento["estado"] != "Activo":

        mensaje = (
            "Actualmente no hay un evento activo "
            "para registrar visitantes."
        )

        return render_template(
            "visitante.html",
            evento=None,
            mensaje=mensaje,
            codigo_acceso=codigo_acceso
        )


    # ------------------------------------------------------
    # REGISTRAR VISITANTE
    # ------------------------------------------------------

    if request.method == "POST":

        nombre = request.form.get(
            "nombre",
            ""
        ).strip()

        apellido = request.form.get(
            "apellido",
            ""
        ).strip()

        institucion = request.form.get(
            "institucion",
            ""
        ).strip()

        motivo = request.form.get(
            "motivo",
            ""
        ).strip()


        motivo = request.form.get(
            "motivo",
            ""
        ).strip()

        correo = request.form.get(
            "correo",
            ""
        ).strip().lower()

        contrasena = request.form.get(
            "contrasena",
            ""
        )

        # --------------------------------------------------
        # VALIDAR CAMPOS
        # --------------------------------------------------

        if (
            not nombre
            or not apellido
            or not institucion
            or not motivo
            or not correo
            or not contrasena
        ):

            mensaje = "Debes completar todos los campos."

            return render_template(
                "visitante.html",
                evento=evento,
                mensaje=mensaje,
                codigo_acceso=codigo_acceso
            )

        if len(contrasena) < 8:

            mensaje = "La contraseña debe tener al menos 8 caracteres."

            return render_template(
                "visitante.html",
                evento=evento,
                mensaje=mensaje,
                codigo_acceso=codigo_acceso
            )

        # --------------------------------------------------
        # CONECTAR CON LA BASE DE DATOS
        # --------------------------------------------------

        conexion = conectar_bd()

        cursor = conexion.cursor(
            dictionary=True
        )

        # --------------------------------------------------
        # VERIFICAR SI EL CORREO YA EXISTE
        # --------------------------------------------------

        cursor.execute(
            """
            SELECT id
            FROM visitantes_evento
            WHERE correo = %s
            LIMIT 1
            """,
            (correo,)
        )

        visitante_existente = cursor.fetchone()

        cursor.execute(
            """
            SELECT id
            FROM usuarios
            WHERE correo = %s
            LIMIT 1
            """,
            (correo,)
        )

        usuario_existente = cursor.fetchone()

        if visitante_existente or usuario_existente:

            cursor.close()
            conexion.close()

            mensaje = "Este correo ya está registrado."

            return render_template(
                "visitante.html",
                evento=evento,
                mensaje=mensaje,
                codigo_acceso=codigo_acceso
            )

        # --------------------------------------------------
        # VERIFICAR CUPO DEL EVENTO
        # --------------------------------------------------

        consulta_cupo = """
            SELECT COUNT(*) AS total
            FROM visitantes_evento
            WHERE evento_id = %s
            AND estado IN (
                'Registrado',
                'Utilizado'
            )
        """

        cursor.execute(
            consulta_cupo,
            (evento["id"],)
        )

        resultado_cupo = cursor.fetchone()

        total_registrados = int(
            resultado_cupo["total"] or 0
        )

        if total_registrados >= int(evento["cupo"]):

            cursor.close()
            conexion.close()

            mensaje = "El cupo máximo del evento ya fue alcanzado."

            return render_template(
                "visitante.html",
                evento=evento,
                mensaje=mensaje,
                codigo_acceso=codigo_acceso
            )

        # --------------------------------------------------
        # PROTEGER CONTRASEÑA
        # --------------------------------------------------

        contrasena_hash = generate_password_hash(
            contrasena
        )

        # --------------------------------------------------
        # CREAR REGISTRO DEL VISITANTE
        # --------------------------------------------------

        consulta_insert = """
            INSERT INTO visitantes_evento (
                evento_id,
                nombre,
                apellido,
                institucion,
                motivo,
                correo,
                contrasena,
                codigo_acceso,
                estado
            )
            VALUES (
                %s,
                %s,
                %s,
                %s,
                %s,
                %s,
                %s,
                CONCAT(
                    'VIS-',
                    UPPER(
                        SUBSTRING(
                            REPLACE(UUID(), '-', ''),
                            1,
                            8
                        )
                    )
                ),
                'Registrado'
            )
        """

        cursor.execute(
            consulta_insert,
            (
                evento["id"],
                nombre,
                apellido,
                institucion,
                motivo,
                correo,
                contrasena_hash
            )
        )

        visitante_id = cursor.lastrowid

        # --------------------------------------------------
        # OBTENER EL CÓDIGO GENERADO
        # --------------------------------------------------

        cursor.execute(
            """
            SELECT codigo_acceso
            FROM visitantes_evento
            WHERE id = %s
            LIMIT 1
            """,
            (visitante_id,)
        )

        visitante_registrado = cursor.fetchone()

        codigo_acceso = visitante_registrado["codigo_acceso"]

        conexion.commit()

        cursor.close()
        conexion.close()

        mensaje = "Registro realizado correctamente."

    return render_template(
        "visitante.html",
        evento=evento,
        mensaje=mensaje,
        codigo_acceso=codigo_acceso
    )



# ==========================================================
# PANEL DEL VIGILANTE
# ==========================================================

@app.route("/vigilante")
def vigilante():

    if "usuario" not in session:

        return redirect(
            url_for("inicio")
        )

    usuario = session["usuario"]

    if not es_vigilante(usuario):

        return redirect(
            url_for("panel")
        )

    return render_template(
        "vigilante.html",
        usuario=usuario
    )

# ==========================================================
# GENERAR QR TEMPORAL DEL ESTUDIANTE
# ==========================================================

@app.route("/mi-qr")
def mi_qr():

    if "usuario" not in session:
        return redirect(url_for("inicio"))

    usuario = session["usuario"]

    tipo_usuario = str(
        usuario.get("tipo_usuario", "")
    ).strip().lower()

    if tipo_usuario != "estudiante":
        return redirect(url_for("panel"))

    token = secrets.token_urlsafe(32)

    token_hash = hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()

    conexion = conectar_bd()
    cursor = conexion.cursor()

    try:

        # Invalidar los QR anteriores del estudiante
        cursor.execute(
            """
            UPDATE codigos_qr_temporales
            SET utilizado = 1
            WHERE usuario_id = %s
            AND utilizado = 0
            """,
            (usuario["id"],)
        )

        # Guardar el nuevo QR con vigencia de 60 segundos
        cursor.execute(
            """
            INSERT INTO codigos_qr_temporales (
                usuario_id,
                token_hash,
                fecha_expiracion,
                utilizado
            )
            VALUES (
                %s,
                %s,
                DATE_ADD(NOW(), INTERVAL 60 SECOND),
                0
            )
            """,
            (
                usuario["id"],
                token_hash
            )
        )

        conexion.commit()

    except Exception:

        conexion.rollback()
        raise

    finally:

        cursor.close()
        conexion.close()

    # Crear la imagen QR
    imagen_qr = qrcode.make(token)

    memoria = io.BytesIO()
    imagen_qr.save(memoria, format="PNG")

    qr_base64 = base64.b64encode(
        memoria.getvalue()
    ).decode("utf-8")

    return render_template(
        "mi_qr.html",
        usuario=usuario,
        qr_base64=qr_base64
    )

# ==========================================================
# GENERAR Y RENOVAR QR TEMPORAL DESDE EL PERFIL
# ==========================================================

# ==========================================================
# GENERAR Y RENOVAR QR TEMPORAL PARA USUARIOS
# ==========================================================

@app.route("/generar-qr-temporal", methods=["POST"])
def generar_qr_temporal():

    if "usuario" not in session:
        return jsonify({
            "error": "Tu sesión ha terminado. Inicia sesión nuevamente."
        }), 401

    usuario = session["usuario"]

    tipo_usuario = str(
        usuario.get("tipo_usuario", "")
    ).strip().lower()

    roles_autorizados = [
        "estudiante",
        "docente",
        "administrador",
        "vigilante"
    ]

    if tipo_usuario not in roles_autorizados:
        return jsonify({
            "error": "Este tipo de usuario no tiene autorización para generar QR."
        }), 403

    estado = str(
        usuario.get("estado", "")
    ).strip().lower()

    if estado != "activo":
        return jsonify({
            "error": "Tu cuenta está inactiva."
        }), 403

    conexion = conectar_bd()
    cursor = conexion.cursor(dictionary=True)

    try:

        token = session.get("qr_token")

        # Comprobar si el QR anterior todavía está vigente
        registro = None

        if token and session.get("qr_usuario_id") == usuario["id"]:

            token_hash = hashlib.sha256(
                token.encode("utf-8")
            ).hexdigest()

            cursor.execute(
                """
                SELECT
                    UNIX_TIMESTAMP(fecha_expiracion) AS expira_en
                FROM codigos_qr_temporales
                WHERE usuario_id = %s
                AND token_hash = %s
                AND utilizado = 0
                AND fecha_expiracion > NOW()
                LIMIT 1
                """,
                (usuario["id"], token_hash)
            )

            registro = cursor.fetchone()

        # Si no existe un QR vigente, generar uno nuevo
        if not registro:

            token = secrets.token_urlsafe(32)

            token_hash = hashlib.sha256(
                token.encode("utf-8")
            ).hexdigest()

            cursor.execute(
                """
                UPDATE codigos_qr_temporales
                SET utilizado = 1
                WHERE usuario_id = %s
                AND utilizado = 0
                """,
                (usuario["id"],)
            )

            cursor.execute(
                """
                INSERT INTO codigos_qr_temporales (
                    usuario_id,
                    token_hash,
                    fecha_expiracion,
                    utilizado
                )
                VALUES (
                    %s,
                    %s,
                    DATE_ADD(NOW(), INTERVAL 60 SECOND),
                    0
                )
                """,
                (usuario["id"], token_hash)
            )

            conexion.commit()

            cursor.execute(
                """
                SELECT
                    UNIX_TIMESTAMP(fecha_expiracion) AS expira_en
                FROM codigos_qr_temporales
                WHERE token_hash = %s
                LIMIT 1
                """,
                (token_hash,)
            )

            registro = cursor.fetchone()

            session["qr_token"] = token
            session["qr_usuario_id"] = usuario["id"]

        # Crear la imagen QR con el mismo token vigente
        imagen_qr = qrcode.make(token)

        memoria = io.BytesIO()
        imagen_qr.save(memoria, format="PNG")

        qr_base64 = base64.b64encode(
            memoria.getvalue()
        ).decode("utf-8")

        return jsonify({
            "qr": "data:image/png;base64," + qr_base64,
            "expira_en": int(registro["expira_en"])
        })

    except Exception as error:

        conexion.rollback()

        print("Error al generar QR:", error)

        return jsonify({
            "error": "No fue posible generar el código QR."
        }), 500

    finally:

        cursor.close()
        conexion.close()

# ==========================================================
# PANEL
# ==========================================================

@app.route("/panel")
def panel():

    if "usuario" not in session:

        return redirect(
            url_for("inicio")
        )

    usuario = session["usuario"]

    if es_vigilante(usuario):

        return redirect(
            url_for("vigilante")
        )

    return render_template(
    "panel.html",
    usuario=usuario,
    puede_solicitar_administrador=not es_administrador(usuario),
    es_admin_principal=es_administrador_principal(usuario)
)


@app.route("/admin")
def admin():

    if "usuario" not in session:

        return redirect(
            url_for("inicio")
        )

    usuario = session["usuario"]

    if not es_administrador(usuario):

        return redirect(
            url_for("panel")
        )

    return render_template(
    "panel.html",
    usuario=usuario,
    puede_solicitar_administrador=False,
    es_admin_principal=es_administrador_principal(usuario)
)

# ==========================================================
# INFORMACIÓN PROFESIONAL
# ==========================================================

@app.route(
    "/profesional",
    methods=["GET", "POST"]
)
def profesional():

    if "usuario" not in session:

        return redirect(
            url_for("inicio")
        )

    usuario = session["usuario"]

    if not tiene_informacion_profesional(usuario):

        return redirect(
            url_for("panel")
        )

    mensaje = ""

    if request.method == "POST":

        nombre = request.form.get(
            "nombre",
            ""
        ).strip()

        cargo = request.form.get(
            "cargo",
            ""
        ).strip()

        profesion = request.form.get(
            "profesion",
            ""
        ).strip()

        area = request.form.get(
            "area",
            ""
        ).strip()

        dependencia = request.form.get(
            "dependencia",
            ""
        ).strip()

        correo_institucional = request.form.get(
            "correo_institucional",
            ""
        ).strip()

        if not nombre or not cargo:

            mensaje = (
                "Debes ingresar el nombre "
                "y el cargo."
            )

            return render_template(
                "profesional.html",
                usuario=usuario,
                mensaje=mensaje
            )

        conexion = conectar_bd()

        cursor = conexion.cursor()

        consulta = """
            UPDATE usuarios
            SET
                nombre = %s,
                cargo = %s,
                profesion = %s,
                area = %s,
                dependencia = %s,
                correo_institucional = %s
            WHERE id = %s
        """

        cursor.execute(
            consulta,
            (
                nombre,
                cargo,
                profesion,
                area,
                dependencia,
                correo_institucional,
                usuario["id"]
            )
        )

        conexion.commit()

        cursor.close()
        conexion.close()

        usuario = actualizar_usuario_en_sesion(
            usuario["id"]
        )

        mensaje = (
            "La información profesional "
            "se guardó correctamente."
        )

    return render_template(
        "profesional.html",
        usuario=usuario,
        mensaje=mensaje
    )


# ==========================================================
# ADMINISTRAR USUARIOS
# ==========================================================

@app.route(
    "/admin/usuarios",
    methods=["GET", "POST"]
)

def administrar_usuarios():

    if "usuario" not in session:

        return redirect(
            url_for("inicio")
        )

    administrador = session["usuario"]

    if not es_administrador(administrador):
        return redirect(url_for("panel"))

    if not tiene_permiso(
        administrador,
        "usuarios",
        "consultar"
    ):
        return redirect(url_for("panel"))

    usuarios = []
    mensaje = ""

    busqueda = request.form.get(
        "busqueda",
        ""
    ).strip()

    conexion = conectar_bd()

    cursor = conexion.cursor(
        dictionary=True
    )

    if busqueda:

        consulta = """
            SELECT
                id,
                nombre,
                documento,
                correo,
                codigo_estudiantil,
                tipo_usuario,
                tipo_usuario_anterior,
                estado,
                cargo,
                profesion,
                area
            FROM usuarios
            WHERE
                nombre LIKE %s
                OR correo LIKE %s
                OR documento LIKE %s
                OR codigo_estudiantil LIKE %s
            ORDER BY nombre ASC
        """

        patron = "%" + busqueda + "%"

        cursor.execute(
            consulta,
            (
                patron,
                patron,
                patron,
                patron
            )
        )

    else:

        consulta = """
            SELECT
                id,
                nombre,
                documento,
                correo,
                codigo_estudiantil,
                tipo_usuario,
                tipo_usuario_anterior,
                estado,
                cargo,
                profesion,
                area
            FROM usuarios
            ORDER BY nombre ASC
        """

        cursor.execute(consulta)

    usuarios = cursor.fetchall()

    cursor.close()
    conexion.close()

    if not usuarios:

        if busqueda:

            mensaje = (
                "No se encontraron usuarios "
                "con esa búsqueda."
            )

        else:

            mensaje = (
                "Todavía no hay usuarios registrados."
            )

    return render_template(
        "administrar_usuarios.html",
        usuario=administrador,
        usuarios=usuarios,
        busqueda=busqueda,
        mensaje=mensaje
    )


@app.route(
    "/admin/usuarios/<int:usuario_id>/informacion",
    methods=["GET"]
)
def informacion_usuario_admin(usuario_id):

    if "usuario" not in session:
        return jsonify({
            "error": "Tu sesión ha terminado."
        }), 401

    administrador = session["usuario"]

    if not es_administrador(administrador):
        return jsonify({
            "error": "No tienes autorización."
        }), 403

    if not tiene_permiso(
        administrador,
        "usuarios",
        "consultar"
    ):
        return jsonify({
            "error": "No tienes permiso para consultar usuarios."
        }), 403

    usuario_consultado = obtener_usuario_por_id(
        usuario_id
    )

    if not usuario_consultado:
        return jsonify({
            "error": "No se encontró el usuario."
        }), 404

    return jsonify(usuario_consultado)



# ==========================================================
# CREAR ADMINISTRADOR
# ==========================================================

@app.route(
    "/admin/usuarios/crear-administrador",
    methods=["GET", "POST"]
)
def crear_administrador():

    if "usuario" not in session:

        return redirect(
            url_for("inicio")
        )

    administrador = session["usuario"]

    if not es_administrador_principal(administrador):

        return redirect(
            url_for("panel")
        )

    mensaje = ""
    exito = ""

    if request.method == "POST":

        nombre = request.form.get(
            "nombre",
            ""
        ).strip()

        documento = request.form.get(
            "documento",
            ""
        ).strip()

        correo = request.form.get(
            "correo",
            ""
        ).strip()

        contrasena = request.form.get(
            "contrasena",
            ""
        )

        codigo_acceso = request.form.get(
            "codigo_acceso",
            ""
        ).strip()

        cargo = request.form.get(
            "cargo",
            "Administrador"
        ).strip()

        profesion = request.form.get(
            "profesion",
            ""
        ).strip()

        area = request.form.get(
            "area",
            ""
        ).strip()

        dependencia = request.form.get(
            "dependencia",
            ""
        ).strip()

        correo_institucional = request.form.get(
            "correo_institucional",
            ""
        ).strip()

        if (
            not nombre
            or not documento
            or not correo
            or not contrasena
            or not codigo_acceso
        ):

            mensaje = (
                "Debes completar nombre, documento, "
                "correo, contraseña y código de acceso."
            )

        elif len(contrasena) < 4:

            mensaje = (
                "La contraseña debe tener "
                "al menos 4 caracteres."
            )

        else:

            conexion = conectar_bd()

            cursor = conexion.cursor(
                dictionary=True
            )

            consulta = """
                SELECT
                    id,
                    correo,
                    documento,
                    codigo_estudiantil
                FROM usuarios
                WHERE
                    correo = %s
                    OR documento = %s
                    OR codigo_estudiantil = %s
                LIMIT 1
            """

            cursor.execute(
                consulta,
                (
                    correo,
                    documento,
                    codigo_acceso
                )
            )

            existente = cursor.fetchone()

            if existente:

                if existente["correo"] == correo:

                    mensaje = (
                        "Ya existe un usuario "
                        "con ese correo."
                    )

                elif existente["documento"] == documento:

                    mensaje = (
                        "Ya existe un usuario "
                        "con ese documento."
                    )

                elif (
                    existente["codigo_estudiantil"]
                    == codigo_acceso
                ):

                    mensaje = (
                        "Ya existe un usuario "
                        "con ese código de acceso."
                    )

            else:

                consulta_insert = """
                    INSERT INTO usuarios (
                        nombre,
                        documento,
                        correo,
                        `contraseña`,
                        tipo_usuario,
                        estado,
                        codigo_estudiantil,
                        carrera,
                        semestre,
                        cargo,
                        profesion,
                        area,
                        dependencia,
                        correo_institucional,
                        tipo_usuario_anterior
                    )
                    VALUES (
                        %s,
                        %s,
                        %s,
                        %s,
                        'Administrador',
                        'Activo',
                        %s,
                        NULL,
                        NULL,
                        %s,
                        %s,
                        %s,
                        %s,
                        %s,
                        NULL
                    )
                """

                cursor.execute(
                    consulta_insert,
                    (
                        nombre,
                        documento,
                        correo,
                        generate_password_hash(contrasena),
                        codigo_acceso,
                        cargo,
                        profesion,
                        area,
                        dependencia,
                        correo_institucional
                    )
                )

                conexion.commit()

                exito = (
                    "Administrador creado correctamente. "
                    "Ya puede iniciar sesión."
                )

            cursor.close()
            conexion.close()

    return render_template(
        "crear_administrador.html",
        usuario=administrador,
        mensaje=mensaje,
        exito=exito
    )




# ==========================================================
# SOLICITAR SER ADMINISTRADOR
# ==========================================================

@app.route(
    "/solicitar-administrador",
    methods=["POST"]
)
def solicitar_administrador():

    if "usuario" not in session:
        return redirect(url_for("inicio"))

    usuario = session["usuario"]

    if es_administrador(usuario):
        return redirect(url_for("panel"))

    conexion = conectar_bd()
    cursor = conexion.cursor(dictionary=True)

    try:

        cursor.execute("""
            SELECT id, tipo_usuario, estado
            FROM usuarios
            WHERE id = %s
            LIMIT 1
        """, (usuario["id"],))

        usuario_bd = cursor.fetchone()

        if not usuario_bd:
            return redirect(url_for("panel"))

        if str(usuario_bd["estado"]).strip().lower() != "activo":
            return redirect(url_for("panel"))

        if str(usuario_bd["tipo_usuario"]).strip().lower() == "administrador":
            return redirect(url_for("panel"))

        cursor.execute("""
            SELECT id
            FROM solicitudes_administrador
            WHERE usuario_id = %s
              AND estado = 'Pendiente'
            LIMIT 1
        """, (usuario["id"],))

        solicitud = cursor.fetchone()

        if not solicitud:

            cursor.execute("""
                INSERT INTO solicitudes_administrador (
                    usuario_id,
                    estado
                )
                VALUES (%s, 'Pendiente')
            """, (usuario["id"],))

            conexion.commit()

    except Exception:
        conexion.rollback()
        raise

    finally:
        cursor.close()
        conexion.close()

    return redirect(url_for("panel"))



# ==========================================================
# CONSULTAR SOLICITUDES DE ADMINISTRADOR
# ==========================================================

@app.route(
    "/admin/solicitudes-administrador",
    methods=["GET"]
)
def solicitudes_administrador():

    if "usuario" not in session:
        return redirect(url_for("inicio"))

    administrador = session["usuario"]

    if not es_administrador_principal(administrador):
        return redirect(url_for("panel"))

    conexion = conectar_bd()
    cursor = conexion.cursor(dictionary=True)

    try:

        cursor.execute("""
            SELECT
                s.id,
                s.usuario_id,
                s.estado,
                s.solicitado_en,
                u.nombre,
                u.documento,
                u.correo,
                u.tipo_usuario
            FROM solicitudes_administrador s
            INNER JOIN usuarios u
                ON u.id = s.usuario_id
            WHERE s.estado = 'Pendiente'
            ORDER BY s.solicitado_en DESC
        """)

        solicitudes = cursor.fetchall()

    finally:
        cursor.close()
        conexion.close()

    return render_template(
        "solicitudes_administrador.html",
        solicitudes=solicitudes
    )


# ==========================================================
# RECHAZAR SOLICITUD DE ADMINISTRADOR
# ==========================================================

@app.route(
    "/admin/solicitudes-administrador/<int:solicitud_id>/rechazar",
    methods=["POST"]
)
def rechazar_solicitud_administrador(solicitud_id):

    if "usuario" not in session:
        return redirect(url_for("inicio"))

    administrador = session["usuario"]

    if not es_administrador_principal(administrador):
        return redirect(url_for("panel"))

    conexion = conectar_bd()
    cursor = conexion.cursor()

    try:

        cursor.execute("""
            UPDATE solicitudes_administrador
            SET
                estado = 'Rechazada',
                revisado_por = %s,
                revisado_en = CURRENT_TIMESTAMP
            WHERE id = %s
              AND estado = 'Pendiente'
        """, (
            administrador["id"],
            solicitud_id
        ))

        conexion.commit()

    except Exception:
        conexion.rollback()
        raise

    finally:
        cursor.close()
        conexion.close()

    return redirect(
        url_for("solicitudes_administrador")
    )




# ==========================================================
# DAR ADMINISTRADOR
# ==========================================================

@app.route(
    "/admin/usuarios/<int:usuario_id>/dar-administrador",
    methods=["POST"]
)
def dar_administrador(usuario_id):

    if "usuario" not in session:
        return redirect(url_for("inicio"))

    administrador = session["usuario"]

    if not es_administrador_principal(administrador):
        return redirect(url_for("panel"))

    if administrador["id"] == usuario_id:
        return redirect(url_for("administrar_usuarios"))

    conexion = conectar_bd()
    cursor = conexion.cursor(dictionary=True)

    try:

        conexion.start_transaction()

        cursor.execute("""
            SELECT id, tipo_usuario, estado
            FROM usuarios
            WHERE id = %s
            LIMIT 1
            FOR UPDATE
        """, (usuario_id,))

        usuario_objetivo = cursor.fetchone()

        if not usuario_objetivo:
            conexion.rollback()
            return redirect(url_for("administrar_usuarios"))

        tipo_actual = str(
            usuario_objetivo["tipo_usuario"] or ""
        ).strip().lower()

        estado_actual = str(
            usuario_objetivo["estado"] or ""
        ).strip().lower()

        if tipo_actual == "administrador" or estado_actual != "activo":
            conexion.rollback()
            return redirect(url_for("administrar_usuarios"))

        cursor.execute("""
            SELECT id
            FROM solicitudes_administrador
            WHERE usuario_id = %s
              AND estado = 'Pendiente'
            ORDER BY id DESC
            LIMIT 1
            FOR UPDATE
        """, (usuario_id,))

        solicitud = cursor.fetchone()

        if not solicitud:
            conexion.rollback()
            return redirect(url_for("administrar_usuarios"))

        cursor.execute("""
            UPDATE usuarios
            SET
                tipo_usuario_anterior = tipo_usuario,
                tipo_usuario = 'Administrador'
            WHERE id = %s
              AND LOWER(estado) = 'activo'
        """, (usuario_id,))

        if cursor.rowcount != 1:
            conexion.rollback()
            return redirect(url_for("administrar_usuarios"))

        cursor.execute("""
            UPDATE solicitudes_administrador
            SET
                estado = 'Aprobada',
                revisado_por = %s,
                revisado_en = CURRENT_TIMESTAMP
            WHERE id = %s
              AND estado = 'Pendiente'
        """, (
            administrador["id"],
            solicitud["id"]
        ))

        if cursor.rowcount != 1:
            conexion.rollback()
            return redirect(url_for("administrar_usuarios"))

        conexion.commit()

    except Exception:
        conexion.rollback()
        raise

    finally:
        cursor.close()
        conexion.close()

    return redirect(url_for("administrar_usuarios"))


# ==========================================================
# QUITAR ADMINISTRADOR
# ==========================================================

@app.route(
    "/admin/usuarios/<int:usuario_id>/quitar-administrador",
    methods=["POST"]
)
def quitar_administrador(usuario_id):

    if "usuario" not in session:

        return redirect(
            url_for("inicio")
        )

    administrador = session["usuario"]

    if not es_administrador_principal(administrador):

        return redirect(
            url_for("panel")
        )

    if administrador["id"] == usuario_id:

        return redirect(
            url_for(
                "administrar_usuarios"
            )
        )

    conexion = conectar_bd()

    cursor = conexion.cursor(dictionary=True)

    consulta = """
        SELECT
            id,
            tipo_usuario,
            tipo_usuario_anterior
        FROM usuarios
        WHERE id = %s
        LIMIT 1
    """

    cursor.execute(
        consulta,
        (usuario_id,)
    )

    usuario_objetivo = cursor.fetchone()

    if usuario_objetivo:

        tipo_actual = str(
            usuario_objetivo["tipo_usuario"]
        ).strip().lower()

        tipo_anterior = str(
            usuario_objetivo["tipo_usuario_anterior"]
            or ""
        ).strip()

        if (
            tipo_actual == "administrador"
            and tipo_anterior
        ):

            consulta_update = """
                UPDATE usuarios
                SET
                    tipo_usuario = tipo_usuario_anterior,
                    tipo_usuario_anterior = NULL
                WHERE id = %s
            """

            cursor.execute(
                consulta_update,
                (usuario_id,)
            )

            conexion.commit()

    cursor.close()
    conexion.close()

    return redirect(
        url_for(
            "administrar_usuarios"
        )
    )


# ==========================================================
# CREAR EVENTO
# ==========================================================

@app.route(
    "/admin/evento/crear",
    methods=["GET", "POST"]
)
def crear_evento():

    if "usuario" not in session:
        return redirect(url_for("inicio"))

    usuario = session["usuario"]

    if not es_administrador(usuario):
        return redirect(url_for("panel"))

    # Verificar permisos para crear o consultar eventos
    if request.method == "POST":
        if not tiene_permiso(usuario, "eventos", "crear"):
            return redirect(url_for("panel"))
    else:
        if not tiene_permiso(usuario, "eventos", "consultar"):
            return redirect(url_for("panel"))

    mensaje = ""

    if request.method == "POST":

        nombre = request.form.get("nombre", "").strip()
        fecha = request.form.get("fecha", "").strip()
        hora_inicio = request.form.get("hora_inicio", "").strip()
        hora_fin = request.form.get("hora_fin", "").strip()
        cupo = request.form.get("cupo", "80").strip()

        if not nombre or not fecha or not cupo:

            mensaje = "Debes completar el nombre, la fecha y el cupo."

        else:

            try:
                cupo = int(cupo)

                if cupo <= 0:
                    raise ValueError

                conexion = conectar_bd()
                cursor = conexion.cursor()

                consulta = """
                    INSERT INTO evento (
                        nombre,
                        fecha,
                        hora_inicio,
                        hora_fin,
                        cupo,
                        estado
                    )
                    VALUES (%s, %s, %s, %s, %s, 'Inactivo')
                """

                cursor.execute(
                    consulta,
                    (
                        nombre,
                        fecha,
                        hora_inicio if hora_inicio else None,
                        hora_fin if hora_fin else None,
                        cupo
                    )
                )

                conexion.commit()

                cursor.close()
                conexion.close()

                return redirect(url_for("crear_evento"))

            except ValueError:

                mensaje = "El cupo debe ser un número mayor que cero."

    conexion = conectar_bd()
    cursor = conexion.cursor(dictionary=True)

    cursor.execute("""
        SELECT
            id,
            nombre,
            fecha,
            hora_inicio,
            hora_fin,
            cupo,
            estado
        FROM evento
        ORDER BY id DESC
    """)

    eventos = cursor.fetchall()

    cursor.close()
    conexion.close()

    return render_template(
        "crear_evento.html",
        usuario=usuario,
        evento=None,
        eventos=eventos,
        mensaje=mensaje
    )
@app.route(
    "/admin/evento/activar/<int:evento_id>",
    methods=["POST"]
)
def activar_evento(evento_id):

    if "usuario" not in session:
        return redirect(url_for("inicio"))

    usuario = session["usuario"]

    if not es_administrador(usuario):
        return redirect(url_for("panel"))
    
    if not tiene_permiso(usuario, "eventos", "activar"):
        return redirect(url_for("panel"))

    conexion = conectar_bd()
    cursor = conexion.cursor()

    cursor.execute("""
        UPDATE evento
        SET estado = 'Activo'
        WHERE id = %s
    """, (evento_id,))

    conexion.commit()

    cursor.close()
    conexion.close()

    return redirect(url_for("crear_evento"))


@app.route(
    "/admin/evento/desactivar/<int:evento_id>",
    methods=["POST"]
)
def desactivar_evento(evento_id):

    if "usuario" not in session:
        return redirect(url_for("inicio"))

    usuario = session["usuario"]

    if not es_administrador(usuario):
        return redirect(url_for("panel"))

    if not tiene_permiso(usuario, "eventos", "desactivar"):
        return redirect(url_for("panel"))

    conexion = conectar_bd()
    cursor = conexion.cursor()
    conexion = conectar_bd()
    cursor = conexion.cursor()

    cursor.execute("""
        UPDATE evento
        SET estado = 'Inactivo'
        WHERE id = %s
    """, (evento_id,))

    conexion.commit()

    cursor.close()
    conexion.close()

    return redirect(url_for("crear_evento"))

@app.route(
    "/admin/evento/eliminar/<int:evento_id>",
    methods=["POST"]
)
def eliminar_evento(evento_id):

    if "usuario" not in session:
        return redirect(url_for("inicio"))

    usuario = session["usuario"]

    if not es_administrador(usuario):
        return redirect(url_for("panel"))

    if not tiene_permiso(usuario, "eventos", "eliminar"):
        return redirect(url_for("panel"))
    
    conexion = conectar_bd()
    cursor = conexion.cursor()

    try:
        # Comprobar si el evento tiene visitantes registrados
        cursor.execute(
            """
            SELECT COUNT(*)
            FROM visitantes_evento
            WHERE evento_id = %s
            """,
            (evento_id,)
        )

        total_visitantes = cursor.fetchone()[0]

        # Proteger el historial de visitantes
        if total_visitantes > 0:
            return redirect(url_for("crear_evento"))

        # Eliminar solamente el evento seleccionado
        cursor.execute(
            """
            DELETE FROM evento
            WHERE id = %s
            """,
            (evento_id,)
        )

        conexion.commit()

    except Exception:
        conexion.rollback()
        raise

    finally:
        cursor.close()
        conexion.close()

    return redirect(url_for("crear_evento"))


@app.route(
    "/admin/evento/editar/<int:evento_id>",
    methods=["GET", "POST"]
)
def editar_evento(evento_id):

    if "usuario" not in session:
        return redirect(url_for("inicio"))

    usuario = session["usuario"]

    if not es_administrador(usuario):
        return redirect(url_for("panel"))

    if not tiene_permiso(usuario, "eventos", "editar"):
        return redirect(url_for("panel"))

    conexion = conectar_bd()
    conexion = conectar_bd()
    cursor = conexion.cursor(dictionary=True)

    if request.method == "POST":

        nombre = request.form.get("nombre", "").strip()
        fecha = request.form.get("fecha", "").strip()
        hora_inicio = request.form.get("hora_inicio", "").strip()
        hora_fin = request.form.get("hora_fin", "").strip()
        cupo = request.form.get("cupo", "").strip()

        try:
            cupo = int(cupo)

            if not nombre or not fecha or cupo <= 0:
                raise ValueError

            cursor.execute("""
                UPDATE evento
                SET nombre = %s,
                    fecha = %s,
                    hora_inicio = %s,
                    hora_fin = %s,
                    cupo = %s
                WHERE id = %s
            """, (
                nombre,
                fecha,
                hora_inicio or None,
                hora_fin or None,
                cupo,
                evento_id
            ))

            conexion.commit()

            cursor.close()
            conexion.close()

            return redirect(url_for("crear_evento"))

        except ValueError:
            mensaje = "Verifica los datos y el cupo ingresado."

    else:
        mensaje = ""

    cursor.execute("""
        SELECT *
        FROM evento
        WHERE id = %s
    """, (evento_id,))

    evento = cursor.fetchone()

    cursor.execute("""
        SELECT *
        FROM evento
        ORDER BY id DESC
    """)

    eventos = cursor.fetchall()

    cursor.close()
    conexion.close()

    if not evento:
        return redirect(url_for("crear_evento"))

    return render_template(
        "crear_evento.html",
        usuario=usuario,
        evento=evento,
        eventos=eventos,
        mensaje=mensaje
    )


@app.route("/perfil/foto", methods=["POST"])
def actualizar_foto_perfil():

    if "usuario" not in session:
        return redirect(url_for("inicio"))

    usuario = session["usuario"]

    archivo = request.files.get("foto")

    if not archivo or not archivo.filename:
        session["mensaje_foto"] = "Selecciona una fotografía."
        destino = "perfil_vigilante" if es_vigilante(usuario) else "perfil"
        return redirect(url_for(destino))

    ruta_nueva = None
    conexion = None
    cursor = None

    try:
        ruta_nueva = guardar_foto_perfil(archivo)

        conexion = conectar_bd()
        cursor = conexion.cursor(dictionary=True)

        cursor.execute(
            "SELECT foto_perfil FROM usuarios WHERE id = %s",
            (usuario["id"],)
        )

        registro = cursor.fetchone()

        if not registro:
            raise ValueError("No se encontró el usuario.")

        ruta_anterior = registro.get("foto_perfil")

        cursor.execute(
            """
            UPDATE usuarios
            SET foto_perfil = %s
            WHERE id = %s
            """,
            (ruta_nueva, usuario["id"])
        )

        conexion.commit()

        usuario = actualizar_usuario_en_sesion(usuario["id"])

        # Eliminar la fotografía anterior después de guardar la nueva.
        if ruta_anterior:
            ruta_segura = os.path.abspath(
                os.path.join(app.static_folder, ruta_anterior)
            )

            carpeta_perfiles = os.path.abspath(
                app.config["UPLOAD_FOLDER"]
            )

            if (
                os.path.commonpath([ruta_segura, carpeta_perfiles])
                == carpeta_perfiles
                and os.path.isfile(ruta_segura)
            ):
                os.remove(ruta_segura)

        session["mensaje_foto"] = "La fotografía se actualizó correctamente."

    except ValueError as error:
        if ruta_nueva:
            ruta_completa = os.path.join(
                app.static_folder,
                ruta_nueva
            )
            if os.path.isfile(ruta_completa):
                os.remove(ruta_completa)

        session["mensaje_foto"] = str(error)

    except Exception as error:
        if conexion:
            conexion.rollback()

        if ruta_nueva:
            ruta_completa = os.path.join(
                app.static_folder,
                ruta_nueva
            )
            if os.path.isfile(ruta_completa):
                os.remove(ruta_completa)

        print("Error al actualizar fotografía:", error)
        session["mensaje_foto"] = "No se pudo actualizar la fotografía."

    finally:
        if cursor:
            cursor.close()

        if conexion:
            conexion.close()

    destino = "perfil_vigilante" if es_vigilante(usuario) else "perfil"
    return redirect(url_for(destino))

@app.route("/perfil/foto/eliminar", methods=["POST"])
def eliminar_foto_perfil():

    if "usuario" not in session:
        return redirect(url_for("inicio"))

    usuario = session["usuario"]

    conexion = None
    cursor = None

    try:
        conexion = conectar_bd()
        cursor = conexion.cursor(dictionary=True)

        cursor.execute(
            """
            SELECT foto_perfil
            FROM usuarios
            WHERE id = %s
            """,
            (usuario["id"],)
        )

        registro = cursor.fetchone()

        if not registro:
            raise ValueError("No se encontró el usuario.")

        ruta_anterior = registro.get("foto_perfil")

        cursor.execute(
            """
            UPDATE usuarios
            SET foto_perfil = NULL
            WHERE id = %s
            """,
            (usuario["id"],)
        )

        conexion.commit()

        usuario = actualizar_usuario_en_sesion(usuario["id"])

        # Eliminar el archivo físico de la fotografía.
        if ruta_anterior:

            ruta_segura = os.path.abspath(
                os.path.join(
                    app.static_folder,
                    ruta_anterior
                )
            )

            carpeta_perfiles = os.path.abspath(
                app.config["UPLOAD_FOLDER"]
            )

            if (
                os.path.commonpath([
                    ruta_segura,
                    carpeta_perfiles
                ]) == carpeta_perfiles
                and os.path.isfile(ruta_segura)
            ):
                os.remove(ruta_segura)

        session["mensaje_foto"] = (
            "La fotografía se eliminó correctamente."
        )

    except Exception as error:

        if conexion:
            conexion.rollback()

        print("Error al eliminar fotografía:", error)

        session["mensaje_foto"] = (
            "No se pudo eliminar la fotografía."
        )

    finally:

        if cursor:
            cursor.close()

        if conexion:
            conexion.close()

    destino = (
        "perfil_vigilante"
        if es_vigilante(usuario)
        else "perfil"
    )

    return redirect(url_for(destino))

# ==========================================================
# PERFIL
# ==========================================================

@app.route(
    "/perfil",
    methods=["GET", "POST"]
)
def perfil():

    if "usuario" not in session:

        return redirect(
            url_for("inicio")
        )

    usuario = session["usuario"]

    if es_vigilante(usuario):

        return redirect(
            url_for("perfil_vigilante")
        )

    mensaje = ""

    if request.method == "POST":

        nombre = request.form.get(
            "nombre",
            ""
        ).strip()

        documento = request.form.get(
            "documento",
            ""
        ).strip()

        correo = request.form.get(
            "correo",
            ""
        ).strip()

        if not nombre or not documento or not correo:

            mensaje = (
                "Debes completar nombre, "
                "documento y correo."
            )

            return render_template(
                "perfil.html",
                usuario=usuario,
                mensaje=mensaje
            )

        conexion = conectar_bd()

        cursor = conexion.cursor()

        consulta = """
            UPDATE usuarios
            SET
                nombre = %s,
                documento = %s,
                correo = %s
            WHERE id = %s
        """

        cursor.execute(
            consulta,
            (
                nombre,
                documento,
                correo,
                usuario["id"]
            )
        )

        conexion.commit()

        cursor.close()
        conexion.close()

        usuario = actualizar_usuario_en_sesion(
            usuario["id"]
        )

        mensaje = (
            "La información personal "
            "se guardó correctamente."
        )

    return render_template(
        "perfil.html",
        usuario=usuario,
        mensaje=mensaje
    )
# ==========================================================
# CONFIGURACIÓN
# ==========================================================

@app.route(
    "/configuracion",
    methods=["GET", "POST"]
)
def configuracion():

    if "usuario" not in session:

        return redirect(
            url_for("inicio")
        )

    usuario = session["usuario"]

    mensaje = ""
    exito = ""

    if request.method == "POST":

        correo = request.form.get(
            "correo",
            ""
        ).strip()

        contrasena_actual = request.form.get(
            "contrasena_actual",
            ""
        )

        contrasena_nueva = request.form.get(
            "contrasena_nueva",
            ""
        )

        confirmar_contrasena = request.form.get(
            "confirmar_contrasena",
            ""
        )


        if not correo:

            mensaje = (
                "Debes ingresar un correo electrónico."
            )

        elif (
            contrasena_nueva
            or confirmar_contrasena
            or contrasena_actual
        ):

            if not contrasena_actual:

                mensaje = (
                    "Debes ingresar tu contraseña actual."
                )

            elif not contrasena_nueva:

                mensaje = (
                    "Debes ingresar una nueva contraseña."
                )

            elif not confirmar_contrasena:

                mensaje = (
                    "Debes confirmar la nueva contraseña."
                )

            elif contrasena_nueva != confirmar_contrasena:

                mensaje = (
                    "Las nuevas contraseñas no coinciden."
                )

            else:

                conexion = conectar_bd()

                cursor = conexion.cursor(
                    dictionary=True
                )

                consulta = """
                    SELECT
                        id
                    FROM usuarios
                    WHERE
                        id = %s
                        AND `contraseña` = %s
                    LIMIT 1
                """

                cursor.execute(
                    consulta,
                    (
                        usuario["id"],
                        contrasena_actual
                    )
                )

                cuenta = cursor.fetchone()

                if not cuenta:

                    mensaje = (
                        "La contraseña actual "
                        "no es correcta."
                    )

                else:

                    consulta_correo = """
                        SELECT
                            id
                        FROM usuarios
                        WHERE
                            correo = %s
                            AND id <> %s
                        LIMIT 1
                    """

                    cursor.execute(
                        consulta_correo,
                        (
                            correo,
                            usuario["id"]
                        )
                    )

                    correo_existente = (
                        cursor.fetchone()
                    )

                    if correo_existente:

                        mensaje = (
                            "Ese correo ya está "
                            "registrado en otra cuenta."
                        )

                    else:

                        consulta_actualizar = """
                            UPDATE usuarios
                            SET
                                correo = %s,
                                `contraseña` = %s
                            WHERE id = %s
                        """

                        cursor.execute(
                            consulta_actualizar,
                            (
                                correo,
                                contrasena_nueva,
                                usuario["id"]
                            )
                        )

                        conexion.commit()

                        usuario = (
                            actualizar_usuario_en_sesion(
                                usuario["id"]
                            )
                        )

                        exito = (
                            "Correo y contraseña "
                            "actualizados correctamente."
                        )

                cursor.close()
                conexion.close()

        else:

            conexion = conectar_bd()

            cursor = conexion.cursor(
                dictionary=True
            )

            consulta_correo = """
                SELECT
                    id
                FROM usuarios
                WHERE
                    correo = %s
                    AND id <> %s
                LIMIT 1
            """

            cursor.execute(
                consulta_correo,
                (
                    correo,
                    usuario["id"]
                )
            )

            correo_existente = (
                cursor.fetchone()
            )

            if correo_existente:

                mensaje = (
                    "Ese correo ya está "
                    "registrado en otra cuenta."
                )

            else:

                consulta_actualizar = """
                    UPDATE usuarios
                    SET correo = %s
                    WHERE id = %s
                """

                cursor.execute(
                    consulta_actualizar,
                    (
                        correo,
                        usuario["id"]
                    )
                )

                conexion.commit()

                usuario = (
                    actualizar_usuario_en_sesion(
                        usuario["id"]
                    )
                )

                exito = (
                    "Correo electrónico "
                    "actualizado correctamente."
                )

            cursor.close()
            conexion.close()


    return render_template(
        "configuracion.html",
        usuario=usuario,
        mensaje=mensaje,
        exito=exito
    )



# ==========================================================
# INFORMACIÓN ACADÉMICA
# ==========================================================

@app.route(
    "/academica",
    methods=["GET", "POST"]
)
def academica():

    if "usuario" not in session:

        return redirect(
            url_for("inicio")
        )

    usuario = session["usuario"]

    tipo_usuario = str(
        usuario.get("tipo_usuario", "")
    ).strip().lower()

    if tipo_usuario != "estudiante":

        return redirect(
            url_for("profesional")
        )

    mensaje = ""

    if request.method == "POST":

        nombre = request.form.get(
            "nombre",
            ""
        ).strip()

        documento = request.form.get(
            "documento",
            ""
        ).strip()

        correo = request.form.get(
            "correo",
            ""
        ).strip()

        codigo_estudiantil = request.form.get(
            "codigo_estudiantil",
            ""
        ).strip()

        carrera = request.form.get(
            "carrera",
            ""
        ).strip()

        semestre = request.form.get(
            "semestre",
            ""
        ).strip()

        if (
            not nombre
            or not documento
            or not correo
            or not codigo_estudiantil
            or not carrera
            or not semestre
        ):

            mensaje = (
                "Debes completar todos "
                "los campos académicos."
            )

            return render_template(
                "academica.html",
                usuario=usuario,
                mensaje=mensaje
            )

        try:

            semestre = int(semestre)

            if semestre <= 0:

                raise ValueError

        except ValueError:

            mensaje = (
                "El semestre debe ser "
                "un número mayor que cero."
            )

            return render_template(
                "academica.html",
                usuario=usuario,
                mensaje=mensaje
            )

        conexion = conectar_bd()

        cursor = conexion.cursor()

        consulta = """
            UPDATE usuarios
            SET
                nombre = %s,
                documento = %s,
                correo = %s,
                codigo_estudiantil = %s,
                carrera = %s,
                semestre = %s
            WHERE id = %s
        """

        cursor.execute(
            consulta,
            (
                nombre,
                documento,
                correo,
                codigo_estudiantil,
                carrera,
                semestre,
                usuario["id"]
            )
        )

        conexion.commit()

        cursor.close()
        conexion.close()

        usuario = actualizar_usuario_en_sesion(
            usuario["id"]
        )

        mensaje = (
            "La información académica "
            "se guardó correctamente."
        )

    return render_template(
        "academica.html",
        usuario=usuario,
        mensaje=mensaje
    )


# ==========================================================
# CONTROL DE ACCESO DEL VIGILANTE
# ==========================================================




def registrar_validacion_qr(
    cursor,
    usuario_id,
    vigilante_id,
    token_hash,
    codigo_acceso,
    tipo_usuario,
    estado,
    motivo,
    visitante_id=None
):
    cursor.execute(
        """
        INSERT INTO historial_validaciones_qr (
            usuario_id,
            visitante_id,
            vigilante_id,
            token_hash,
            codigo_acceso,
            tipo_usuario,
            estado,
            motivo
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (
            usuario_id,
            visitante_id,
            vigilante_id,
            token_hash,
            codigo_acceso,
            tipo_usuario,
            estado,
            motivo
        )
    )


@app.route("/validar-qr", methods=["POST"])
def validar_qr():

    if "usuario" not in session:
        return jsonify({
            "autorizado": False,
            "mensaje": "La sesión del vigilante ha terminado."
        }), 401

    vigilante = session["usuario"]

    if not es_vigilante(vigilante):
        return jsonify({
            "autorizado": False,
            "mensaje": "No tienes autorización para validar accesos."
        }), 403

    datos = request.get_json(silent=True) or {}

    token = str(datos.get("token", "")).strip()

    tipo_movimiento = str(
        datos.get("tipo_movimiento", "ENTRADA")
    ).strip().upper()

    if tipo_movimiento not in ("ENTRADA", "SALIDA"):
        return jsonify({
            "autorizado": False,
            "mensaje": "Tipo de movimiento no válido."
        }), 400

    token_hash = (
        hashlib.sha256(token.encode("utf-8")).hexdigest()
        if token else None
    )

    conexion = conectar_bd()
    cursor = conexion.cursor(dictionary=True)

    try:

        # -----------------------------------------
        # VALIDAR QUE SE HAYA RECIBIDO UN TOKEN
        # -----------------------------------------

        if not token:

            registrar_validacion_qr(
                cursor,
                None,
                vigilante["id"],
                None,
                None,
                None,
                "Denegado",
                "No se recibió información del código QR."
            )

            conexion.commit()

            return jsonify({
                "autorizado": False,
                "mensaje": "No se recibió información del código QR."
            }), 400

        # -----------------------------------------
        # BUSCAR EL QR TEMPORAL
        # -----------------------------------------

        cursor.execute(
            """
            SELECT
                id,
                usuario_id,
                visitante_id,
                utilizado,
                fecha_expiracion,
                (fecha_expiracion <= NOW()) AS vencido
            FROM codigos_qr_temporales
            WHERE token_hash = %s
            LIMIT 1
            FOR UPDATE
            """,
            (token_hash,)
        )

        qr = cursor.fetchone()

        if not qr:

            registrar_validacion_qr(
                cursor,
                None,
                vigilante["id"],
                token_hash,
                None,
                None,
                "Denegado",
                "QR no encontrado. El código no es válido."
            )

            conexion.commit()

            return jsonify({
                "autorizado": False,
                "mensaje": "QR no encontrado. El código no es válido."
            })

        usuario_id = qr["usuario_id"]
        visitante_id = qr["visitante_id"]

        # El QR debe pertenecer a un solo tipo de cuenta.
        if (
            (usuario_id is None and visitante_id is None)
            or (usuario_id is not None and visitante_id is not None)
        ):

            registrar_validacion_qr(
                cursor,
                usuario_id,
                vigilante["id"],
                token_hash,
                None,
                None,
                "Denegado",
                "El QR no tiene una cuenta válida asociada.",
                visitante_id
            )

            conexion.commit()

            return jsonify({
                "autorizado": False,
                "mensaje": "El QR no tiene una cuenta válida asociada."
            })

        if qr["utilizado"]:

            registrar_validacion_qr(
                cursor,
                usuario_id,
                vigilante["id"],
                token_hash,
                None,
                None,
                "Denegado",
                "QR ya utilizado.",
                visitante_id
            )

            conexion.commit()

            return jsonify({
                "autorizado": False,
                "mensaje": "QR ya utilizado. Solicita un código nuevo."
            })

        if qr["vencido"]:

            registrar_validacion_qr(
                cursor,
                usuario_id,
                vigilante["id"],
                token_hash,
                None,
                None,
                "Denegado",
                "QR vencido.",
                visitante_id
            )

            conexion.commit()

            return jsonify({
                "autorizado": False,
                "mensaje": "QR vencido. Solicita que se genere uno nuevo."
            })

        # -----------------------------------------
        # IDENTIFICAR AL VISITANTE O USUARIO
        # -----------------------------------------

        if visitante_id is not None:

            cursor.execute(
                """
                SELECT
                    v.id,
                    v.evento_id,
                    v.nombre,
                    v.apellido,
                    v.institucion,
                    v.motivo,
                    v.codigo_acceso,
                    v.estado,
                    v.correo,
                    e.nombre AS nombre_evento,
                    e.estado AS estado_evento
                FROM visitantes_evento v
                INNER JOIN evento e
                    ON e.id = v.evento_id
                WHERE v.id = %s
                LIMIT 1
                """,
                (visitante_id,)
            )

            persona = cursor.fetchone()

            if not persona:

                registrar_validacion_qr(
                    cursor,
                    None,
                    vigilante["id"],
                    token_hash,
                    None,
                    "Visitante",
                    "Denegado",
                    "El visitante asociado al QR no existe.",
                    visitante_id
                )

                conexion.commit()

                return jsonify({
                    "autorizado": False,
                    "mensaje": "El visitante asociado al QR no existe."
                })

            if str(persona["estado"]).strip().lower() != "registrado":

                registrar_validacion_qr(
                    cursor,
                    None,
                    vigilante["id"],
                    token_hash,
                    persona["codigo_acceso"],
                    "Visitante",
                    "Denegado",
                    "El registro del visitante no está activo.",
                    visitante_id
                )

                conexion.commit()

                return jsonify({
                    "autorizado": False,
                    "mensaje": "El registro del visitante no está activo."
                })

            if str(persona["estado_evento"]).strip().lower() != "activo":

                registrar_validacion_qr(
                    cursor,
                    None,
                    vigilante["id"],
                    token_hash,
                    persona["codigo_acceso"],
                    "Visitante",
                    "Denegado",
                    "El evento no está activo.",
                    visitante_id
                )

                conexion.commit()

                return jsonify({
                    "autorizado": False,
                    "mensaje": "El evento no está activo."
                })

            codigo = persona["codigo_acceso"]
            tipo = "Visitante"
            usuario_id_acceso = None

            cursor.execute(
                """
                SELECT tipo_movimiento
                FROM accesos
                WHERE visitante_id = %s
                  AND estado = 'Permitido'
                ORDER BY id DESC
                LIMIT 1
                """,
                (visitante_id,)
            )

        else:

            cursor.execute(
                """
                SELECT
                    id,
                    nombre,
                    documento,
                    codigo_estudiantil,
                    carrera,
                    semestre,
                    tipo_usuario,
                    estado,
                    cargo,
                    profesion,
                    area,
                    dependencia
                FROM usuarios
                WHERE id = %s
                LIMIT 1
                """,
                (usuario_id,)
            )

            persona = cursor.fetchone()

            if not persona:

                registrar_validacion_qr(
                    cursor,
                    usuario_id,
                    vigilante["id"],
                    token_hash,
                    None,
                    None,
                    "Denegado",
                    "La cuenta asociada al QR no existe."
                )

                conexion.commit()

                return jsonify({
                    "autorizado": False,
                    "mensaje": "La cuenta asociada al QR no existe."
                })

            estado_cuenta = str(
                persona.get("estado") or ""
            ).strip().lower()

            tipo = str(
                persona.get("tipo_usuario") or ""
            ).strip()

            tipo_normalizado = tipo.lower()

            codigo = (
                persona.get("codigo_estudiantil")
                or str(persona.get("documento") or "")
            )

            if estado_cuenta != "activo":

                registrar_validacion_qr(
                    cursor,
                    persona["id"],
                    vigilante["id"],
                    token_hash,
                    codigo,
                    tipo,
                    "Denegado",
                    "Cuenta inactiva."
                )

                conexion.commit()

                return jsonify({
                    "autorizado": False,
                    "mensaje": "Cuenta inactiva. No se permite el ingreso.",
                    "persona": persona
                })

            if tipo_normalizado not in [
                "estudiante",
                "docente",
                "administrador"
            ]:

                registrar_validacion_qr(
                    cursor,
                    persona["id"],
                    vigilante["id"],
                    token_hash,
                    codigo,
                    tipo,
                    "Denegado",
                    "Tipo de usuario no autorizado."
                )

                conexion.commit()

                return jsonify({
                    "autorizado": False,
                    "mensaje": "Tipo de usuario no autorizado para ingresar.",
                    "persona": persona
                })

            usuario_id_acceso = persona["id"]

            cursor.execute(
                """
                SELECT tipo_movimiento
                FROM accesos
                WHERE usuario_id = %s
                  AND estado = 'Permitido'
                ORDER BY id DESC
                LIMIT 1
                """,
                (usuario_id_acceso,)
            )

        # -----------------------------------------
        # COMPROBAR ENTRADA Y SALIDA
        # -----------------------------------------

        ultimo_acceso = cursor.fetchone()

        ultimo_movimiento = (
            str(ultimo_acceso["tipo_movimiento"]).upper()
            if ultimo_acceso else None
        )

        if (
            tipo_movimiento == "ENTRADA"
            and ultimo_movimiento == "ENTRADA"
        ):

            registrar_validacion_qr(
                cursor,
                usuario_id_acceso,
                vigilante["id"],
                token_hash,
                codigo,
                tipo,
                "Denegado",
                "Ya existe una entrada pendiente.",
                visitante_id
            )

            conexion.commit()

            return jsonify({
                "autorizado": False,
                "mensaje": "Esta persona ya tiene una entrada registrada. Debe registrar su salida primero."
            }), 400

        if (
            tipo_movimiento == "SALIDA"
            and ultimo_movimiento != "ENTRADA"
        ):

            registrar_validacion_qr(
                cursor,
                usuario_id_acceso,
                vigilante["id"],
                token_hash,
                codigo,
                tipo,
                "Denegado",
                "No existe una entrada pendiente para registrar la salida.",
                visitante_id
            )

            conexion.commit()

            return jsonify({
                "autorizado": False,
                "mensaje": "No se puede registrar la salida porque no existe una entrada pendiente."
            }), 400

        # -----------------------------------------
        # CONSUMIR EL QR
        # -----------------------------------------

        cursor.execute(
            """
            UPDATE codigos_qr_temporales
            SET utilizado = 1
            WHERE id = %s
              AND utilizado = 0
              AND fecha_expiracion > NOW()
            """,
            (qr["id"],)
        )

        if cursor.rowcount != 1:

            conexion.rollback()

            return jsonify({
                "autorizado": False,
                "mensaje": "El QR ya fue utilizado o ha vencido. Solicita uno nuevo."
            }), 409

        # -----------------------------------------
        # REGISTRAR EL ACCESO
        # -----------------------------------------

        cursor.execute(
            """
            INSERT INTO accesos (
                usuario_id,
                visitante_id,
                codigo_acceso,
                tipo_usuario,
                estado,
                vigilante_id,
                tipo_movimiento
            )
            VALUES (%s, %s, %s, %s, 'Permitido', %s, %s)
            """,
            (
                usuario_id_acceso,
                visitante_id,
                codigo,
                tipo,
                vigilante["id"],
                tipo_movimiento
            )
        )

        # -----------------------------------------
        # REGISTRAR EL HISTORIAL QR
        # -----------------------------------------

        registrar_validacion_qr(
            cursor,
            usuario_id_acceso,
            vigilante["id"],
            token_hash,
            codigo,
            tipo,
            "Permitido",
            f"Acceso autorizado. {tipo_movimiento.capitalize()} registrada correctamente.",
            visitante_id
        )

        conexion.commit()

        # Actualizar fecha de ingreso del visitante
        if visitante_id is not None and tipo_movimiento == "ENTRADA":
            cursor.execute(
                """
                UPDATE visitantes_evento
                SET fecha_ingreso = NOW()
                WHERE id = %s
                """,
                (visitante_id,)
            )
            conexion.commit()

        return jsonify({
            "autorizado": True,
            "mensaje": f"Acceso autorizado. {tipo_movimiento.capitalize()} registrada correctamente.",
            "persona": persona,
            "tipo_usuario": tipo
        })

    except Exception as error:

        conexion.rollback()

        print("Error al validar QR:", error)

        return jsonify({
            "autorizado": False,
            "mensaje": "Ocurrió un error al validar el QR. Intenta nuevamente."
        }), 500

    finally:

        cursor.close()
        conexion.close()

# ==========================================================
# CONTROL DE ACCESO DEL ADMINISTRADOR
# ==========================================================

@app.route("/control-administrador")
def control_administrador():

    if "usuario" not in session:

        return redirect(
            url_for("inicio")
        )

    usuario = session["usuario"]

    if not es_administrador(usuario):

        return redirect(
            url_for("panel")
        )

    return render_template(
        "control_administrador.html",
        usuario=usuario
    )


# ==========================================================
# PERFIL DEL VIGILANTE
# ==========================================================

@app.route("/perfil-vigilante", methods=["GET", "POST"])
def perfil_vigilante():

    if "usuario" not in session:

        return redirect(
            url_for("inicio")
        )

    usuario = session["usuario"]

    if not es_vigilante(usuario):

        return redirect(
            url_for("panel")
        )

    mensaje = ""

    if request.method == "POST":

        nombre = request.form.get("nombre", "").strip()
        edad = request.form.get("edad", "").strip()

        if not nombre or not edad:
            mensaje = "Debes completar el nombre y la edad."
        else:
            try:
                edad_numero = int(edad)
                if edad_numero <= 0:
                    raise ValueError
            except ValueError:
                mensaje = "La edad debe ser un número mayor que cero."

        if not mensaje:
            conexion = conectar_bd()
            cursor = conexion.cursor()

            consulta = """
                UPDATE usuarios
                SET
                    nombre = %s,
                    edad = %s,
                    cargo = 'Vigilante'
                WHERE id = %s
            """

            cursor.execute(
                consulta,
                (nombre, edad_numero, usuario["id"])
            )

            conexion.commit()
            cursor.close()
            conexion.close()

            usuario = actualizar_usuario_en_sesion(usuario["id"])
            mensaje = "El perfil se guardó correctamente."

    return render_template(
        "perfil_vigilante.html",
        usuario=usuario,
        mensaje=mensaje
    )


# ==========================================================
# CERRAR SESIÓN
# ==========================================================

@app.route("/logout")
def logout():

    session.clear()

    return redirect(
        url_for("inicio")
    )



# ==========================================================
# HISTORIAL GENERAL DE ACCESOS
# ==========================================================

@app.route("/historial")

@app.route("/historial")
def historial_general():
    if "usuario" not in session:
        return redirect(url_for("inicio"))

    usuario = session["usuario"]

    if not es_administrador(usuario):
        return redirect(url_for("panel"))

    if not tiene_permiso(usuario, "control", "consultar"):
        return redirect(url_for("panel"))
    
    # Obtener los filtros
    fecha = request.args.get("fecha", "").strip()
    tipo_usuario = request.args.get("tipo_usuario", "").strip()
    estado = request.args.get("estado", "").strip()

    conexion = conectar_bd()
    cursor = conexion.cursor(dictionary=True)

    try:
        consulta = """
            SELECT
                a.id,
                a.codigo_acceso,
                a.tipo_usuario,
                a.estado,
                DATE(a.fecha_hora) AS fecha,
                TIME(a.fecha_hora) AS hora,
                u.nombre AS nombre_usuario,
                u.documento,
                u.correo,
                v.nombre AS nombre_vigilante
            FROM accesos AS a
            LEFT JOIN usuarios AS u ON a.usuario_id = u.id
            LEFT JOIN usuarios AS v ON a.vigilante_id = v.id
            WHERE 1=1
        """

        parametros = []

        if fecha:
            consulta += " AND DATE(a.fecha_hora) = %s"
            parametros.append(fecha)

        if tipo_usuario:
            consulta += " AND a.tipo_usuario = %s"
            parametros.append(tipo_usuario)

        if estado:
            consulta += " AND a.estado = %s"
            parametros.append(estado)

        consulta += " ORDER BY a.fecha_hora DESC, a.id DESC"

        cursor.execute(consulta, parametros)
        historial = cursor.fetchall()

        return render_template(
            "historial_general.html",
            usuario=usuario,
            historial=historial,
            filtros={
                "fecha": fecha,
                "tipo_usuario": tipo_usuario,
                "estado": estado
            }
        )

    finally:
        cursor.close()
        conexion.close()




# ==========================================================
# HISTORIAL DE VALIDACIONES DEL VIGILANTE
# ==========================================================

@app.route("/historial-vigilante")
def historial_vigilante():

    if "usuario" not in session:
        return redirect(url_for("inicio"))

    usuario = session["usuario"]

    if not es_vigilante(usuario):
        return redirect(url_for("panel"))

    conexion = conectar_bd()
    cursor = conexion.cursor(dictionary=True)

    try:
        cursor.execute(
            """
            SELECT
                h.id,
                h.codigo_acceso,
                h.tipo_usuario,
                h.estado,
                h.motivo,
                DATE(h.fecha_hora) AS fecha,
                TIME(h.fecha_hora) AS hora,
                u.nombre AS nombre_usuario
            FROM historial_validaciones_qr AS h
            LEFT JOIN usuarios AS u
                ON h.usuario_id = u.id
            WHERE h.vigilante_id = %s
            ORDER BY h.fecha_hora DESC, h.id DESC
            """,
            (usuario["id"],)
        )

        historial = cursor.fetchall()

        return render_template(
            "historial_vigilante.html",
            usuario=usuario,
            historial=historial
        )

    finally:
        cursor.close()
        conexion.close()



# ==========================================================
# MIS ACCESOS
# ==========================================================

@app.route("/mis-accesos")
def mis_accesos():

    if "usuario" not in session:
        return redirect(
            url_for("inicio")
        )

    usuario = session["usuario"]

    tipo_usuario = str(
        usuario.get("tipo_usuario", "")
    ).strip().lower()

    if tipo_usuario not in [
        "estudiante",
        "docente"
    ]:
        return redirect(
            url_for("panel")
        )

    conexion = conectar_bd()

    cursor = conexion.cursor(
        dictionary=True
    )

    consulta = """
        SELECT
            a.id,
            a.codigo_acceso,
            DATE(a.fecha_hora) AS fecha,
            TIME(a.fecha_hora) AS hora,
            a.estado,
            v.nombre AS nombre_vigilante
        FROM accesos AS a
        LEFT JOIN usuarios AS v
            ON a.vigilante_id = v.id
        WHERE a.usuario_id = %s
        ORDER BY a.fecha_hora DESC
    """

    cursor.execute(
        consulta,
        (
            usuario["id"],
        )
    )

    accesos = cursor.fetchall()

    cursor.close()
    conexion.close()

    return render_template(
        "mis_accesos.html",
        usuario=usuario,
        accesos=accesos
    )

# ==========================================================
# ADMINISTRAR PERMISOS DE ADMINISTRADORES SECUNDARIOS
# ==========================================================

@app.route(
    "/admin/permisos",
    methods=["GET", "POST"]
)

def administrar_permisos():

    if "usuario" not in session:
        return redirect(url_for("inicio"))

    administrador = session["usuario"]

    # Solo el administrador principal puede gestionar permisos.
    if not es_administrador_principal(administrador):
        return redirect(url_for("panel"))

    modulos = {
        "usuarios": {
            "nombre": "Administración de usuarios",
            "acciones": {
                "consultar": "Consultar usuarios",
                "crear": "Crear usuarios",
                "editar": "Editar usuarios",
                "eliminar": "Eliminar usuarios"
            }
        },
        "eventos": {
            "nombre": "Administración de eventos",
            "acciones": {
                "consultar": "Consultar eventos",
                "crear": "Crear eventos",
                "editar": "Editar eventos",
                "activar": "Activar eventos",
                "desactivar": "Desactivar eventos",
                "eliminar": "Eliminar eventos"
            }
        },
        "control": {
            "nombre": "Control administrativo",
            "acciones": {
                "consultar": "Consultar control administrativo"
            }
        }
    }

    conexion = conectar_bd()
    cursor = conexion.cursor(dictionary=True)

    try:

        # Consultar todos los usuarios, excepto el administrador principal.
        cursor.execute("""
            SELECT
                id,
                nombre,
                correo,
                tipo_usuario
            FROM usuarios
            WHERE LOWER(correo) != %s
            ORDER BY nombre ASC
        """, (ADMIN_PRINCIPAL_EMAIL,))

        administradores = cursor.fetchall()

        administrador_id = request.values.get(
            "administrador_id",
            ""
        )

        permisos = {}

        if request.method == "POST":

            administrador_id = request.form.get(
                "administrador_id",
                ""
            )

            try:
                administrador_id = int(administrador_id)
            except (TypeError, ValueError):
                administrador_id = 0

            existe = any(
                int(a["id"]) == administrador_id
                for a in administradores
            )

            if not existe:
                return redirect(url_for("administrar_permisos"))

            for modulo, datos in modulos.items():

                for accion in datos["acciones"]:

                    clave = f"{modulo}_{accion}"

                    permitido = clave in request.form

                    guardar_permiso_administrador(
                        administrador_id,
                        modulo,
                        accion,
                        permitido
                    )

            return redirect(
                url_for(
                    "administrar_permisos",
                    administrador_id=administrador_id,
                    guardado=1
                )
            )

        try:
            administrador_id = int(administrador_id)
        except (TypeError, ValueError):
            administrador_id = 0

        if administrador_id:

            existe = any(
                int(a["id"]) == administrador_id
                for a in administradores
            )

            if existe:
                permisos = obtener_permisos_administrador(
                    administrador_id
                )
            else:
                administrador_id = 0

        mensaje = ""

        if request.args.get("guardado") == "1":
            mensaje = "Los permisos se guardaron correctamente."

        return render_template(
            "permisos_administrador.html",
            usuario=administrador,
            administradores=administradores,
            administrador_id=administrador_id,
            modulos=modulos,
            permisos=permisos,
            mensaje=mensaje
        )

    finally:
        cursor.close()
        conexion.close()


if __name__ == "__main__":

    asegurar_tabla_permisos()

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=True
    )


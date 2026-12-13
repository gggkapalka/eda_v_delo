import os
from datetime import datetime
from decimal import Decimal, InvalidOperation
from functools import wraps

import mysql.connector
from dotenv import load_dotenv
from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from mysql.connector import IntegrityError
from werkzeug.security import check_password_hash, generate_password_hash

from db import get_connection

load_dotenv()

app = Flask(__name__)
secret_key = os.getenv("SECRET_KEY")
if not secret_key:
    raise RuntimeError("Добавь SECRET_KEY в файл .env")

app.config.update(
    SECRET_KEY=secret_key,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)


# ---------- Общие вспомогательные функции ----------


def role_required(*allowed_roles):
    """Разрешает доступ только авторизованным пользователям нужных ролей."""

    def decorator(view_function):
        @wraps(view_function)
        def wrapped(*args, **kwargs):
            if "user_id" not in session:
                flash("Сначала войдите в аккаунт.", "warning")
                return redirect(url_for("login"))
            if session.get("role") not in allowed_roles:
                abort(403)
            return view_function(*args, **kwargs)

        return wrapped

    return decorator


def write_audit(cursor, actor_id, action, entity_type, entity_id=None):
    """Записывает важное действие пользователя в журнал."""
    cursor.execute(
        """INSERT INTO audit_logs
           (actor_id, action, entity_type, entity_id)
           VALUES (%s, %s, %s, %s)""",
        (actor_id, action, entity_type, entity_id),
    )


def close_db(connection, cursor):
    if cursor:
        cursor.close()
    if connection and connection.is_connected():
        connection.close()


def update_expired_batches(cursor):
    """Обновляет статусы партий и бронирований с истёкшим сроком годности."""
    cursor.execute("""
        UPDATE reservations AS r
        JOIN food_batches AS b ON b.id = r.batch_id
        SET r.status = 'expired'
        WHERE r.status = 'active'
          AND b.expires_at <= NOW()
    """)

    cursor.execute("""
        UPDATE reservations AS r
        JOIN food_batches AS b ON b.id = r.batch_id
        SET r.status = 'expired'
        WHERE r.status = 'awaiting_confirmation'
          AND b.expires_at <= NOW()
          AND (
              r.handover_at IS NULL
              OR r.handover_at >= b.expires_at
          )
    """)

    cursor.execute("""
        UPDATE food_batches AS b
        SET b.status = 'expired'
        WHERE b.status IN (
            'available', 'reserved', 'collected', 'awaiting_confirmation'
        )
          AND b.expires_at <= NOW()
          AND NOT EXISTS (
              SELECT 1
              FROM reservations AS r
              WHERE r.batch_id = b.id
                AND r.status = 'awaiting_confirmation'
                AND r.handover_at IS NOT NULL
                AND r.handover_at < b.expires_at
          )
    """)


# ---------- Главная страница ----------


@app.route("/")
def index():
    return render_template("index.html")


# ---------- Регистрация и вход ----------


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "")
        address = request.form.get("address", "").strip()

        if not name or not phone or not password:
            flash("Заполните все обязательные поля.", "danger")
            return render_template("register.html")

        if len(name) > 100 or len(phone) > 20 or len(address) > 255:
            flash("Проверьте длину введённых данных.", "danger")
            return render_template("register.html")

        if len(password) < 6:
            flash("Пароль должен содержать минимум 6 символов.", "danger")
            return render_template("register.html")

        if role not in ("shop", "volunteer", "recipient"):
            flash("Выберите корректную роль.", "danger")
            return render_template("register.html")

        if role == "recipient" and not address:
            flash("Для получателя необходимо указать адрес.", "danger")
            return render_template("register.html")

        connection = None
        cursor = None
        try:
            connection = get_connection()
            cursor = connection.cursor()
            password_hash = generate_password_hash(password)
            cursor.execute(
                """INSERT INTO users (name, phone, password_hash, role, address)
                   VALUES (%s, %s, %s, %s, %s)""",
                (name, phone, password_hash, role, address or None),
            )
            user_id = cursor.lastrowid
            write_audit(cursor, user_id, "register", "user", user_id)
            connection.commit()

            flash("Регистрация прошла успешно. Теперь войдите.", "success")
            return redirect(url_for("login"))

        except IntegrityError:
            if connection:
                connection.rollback()
            flash("Пользователь с таким телефоном уже зарегистрирован.", "danger")
        except mysql.connector.Error as error:
            if connection:
                connection.rollback()
            app.logger.exception("Ошибка регистрации: %s", error)
            flash("Не удалось выполнить регистрацию. Проверьте подключение к БД.", "danger")
        finally:
            close_db(connection, cursor)

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        phone = request.form.get("phone", "").strip()
        password = request.form.get("password", "")

        connection = None
        cursor = None
        try:
            connection = get_connection()
            cursor = connection.cursor(dictionary=True)
            cursor.execute(
                """SELECT id, name, phone, password_hash, role
                   FROM users WHERE phone = %s""",
                (phone,),
            )
            user = cursor.fetchone()

            if not user or not check_password_hash(user["password_hash"], password):
                flash("Неверный телефон или пароль.", "danger")
                return render_template("login.html")

            session.clear()
            session["user_id"] = user["id"]
            session["name"] = user["name"]
            session["role"] = user["role"]

            audit_cursor = connection.cursor()
            try:
                write_audit(audit_cursor, user["id"], "login", "user", user["id"])
                connection.commit()
            finally:
                audit_cursor.close()

            flash(f"Добро пожаловать, {user['name']}!", "success")
            return redirect(url_for("index"))

        except mysql.connector.Error as error:
            app.logger.exception("Ошибка входа: %s", error)
            flash("Не удалось выполнить вход. Проверьте подключение к БД.", "danger")
        finally:
            close_db(connection, cursor)

    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("Вы вышли из аккаунта.", "info")
    return redirect(url_for("index"))


# ---------- Каталог и публикация партий ----------


@app.route("/batches")
def batches():
    connection = None
    cursor = None
    try:
        connection = get_connection()
        cursor = connection.cursor(dictionary=True)
        update_expired_batches(cursor)
        connection.commit()

        cursor.execute("SELECT id, name FROM categories ORDER BY name")
        categories = cursor.fetchall()

        selected_category = request.args.get("category_id", "").strip()
        query = """
            SELECT b.id, b.title, b.description, b.weight_kg,
                   b.expires_at, b.pickup_address,
                   c.name AS category_name, u.name AS shop_name
            FROM food_batches AS b
            JOIN categories AS c ON c.id = b.category_id
            JOIN users AS u ON u.id = b.shop_id
            WHERE b.status = 'available' AND b.expires_at > NOW()
        """
        params = []

        if selected_category:
            try:
                selected_category_id = int(selected_category)
            except ValueError:
                selected_category_id = None
                selected_category = ""

            if selected_category_id is not None:
                query += " AND b.category_id = %s"
                params.append(selected_category_id)

        query += " ORDER BY b.created_at DESC"
        cursor.execute(query, tuple(params))
        batch_list = cursor.fetchall()

        recipients = []
        if session.get("role") == "volunteer":
            cursor.execute("""
                SELECT id, name, address
                FROM users
                WHERE role = 'recipient'
                  AND address IS NOT NULL
                  AND TRIM(address) <> ''
                ORDER BY name
            """)
            recipients = cursor.fetchall()

        return render_template(
            "batches.html",
            batches=batch_list,
            categories=categories,
            recipients=recipients,
            selected_category=selected_category,
        )
    except mysql.connector.Error as error:
        app.logger.exception("Ошибка загрузки партий: %s", error)
        flash("Не удалось загрузить список партий.", "danger")
        return render_template(
            "batches.html",
            batches=[],
            categories=[],
            recipients=[],
            selected_category="",
        )
    finally:
        close_db(connection, cursor)


@app.route("/batches/add", methods=["GET", "POST"])
@role_required("shop")
def add_batch():
    connection = None
    cursor = None
    try:
        connection = get_connection()
        cursor = connection.cursor(dictionary=True)
        cursor.execute("SELECT id, name FROM categories ORDER BY name")
        categories = cursor.fetchall()

        if request.method == "POST":
            title = request.form.get("title", "").strip()
            description = request.form.get("description", "").strip()
            category_raw = request.form.get("category_id", "")
            weight_raw = request.form.get("weight_kg", "")
            expires_raw = request.form.get("expires_at", "")
            pickup_address = request.form.get("pickup_address", "").strip()

            try:
                category_id = int(category_raw)
                weight = Decimal(weight_raw)
                expires_at = datetime.strptime(expires_raw, "%Y-%m-%dT%H:%M")
            except (ValueError, InvalidOperation):
                flash("Проверьте категорию, вес и срок годности.", "danger")
                return render_template("add_batch.html", categories=categories)

            if (
                not title
                or len(title) > 150
                or not pickup_address
                or len(pickup_address) > 255
                or weight <= 0
                or expires_at <= datetime.now()
            ):
                flash(
                    "Заполните поля корректно. Срок годности должен быть в будущем.",
                    "danger",
                )
                return render_template("add_batch.html", categories=categories)

            insert_cursor = connection.cursor()
            try:
                insert_cursor.execute(
                    """INSERT INTO food_batches
                       (shop_id, category_id, title, description, weight_kg,
                        expires_at, pickup_address)
                       VALUES (%s, %s, %s, %s, %s, %s, %s)""",
                    (
                        session["user_id"], category_id, title, description,
                        weight, expires_at, pickup_address,
                    ),
                )
                batch_id = insert_cursor.lastrowid
                write_audit(
                    insert_cursor, session["user_id"],
                    "batch_created", "food_batch", batch_id,
                )
                connection.commit()
                flash("Партия успешно опубликована.", "success")
                return redirect(url_for("my_batches"))
            except mysql.connector.Error as error:
                connection.rollback()
                app.logger.exception("Ошибка публикации партии: %s", error)
                flash("Не удалось сохранить партию. Проверьте введённые данные.", "danger")
            finally:
                insert_cursor.close()

        return render_template("add_batch.html", categories=categories)
    except mysql.connector.Error as error:
        app.logger.exception("Ошибка работы с категориями: %s", error)
        flash("Не удалось загрузить категории.", "danger")
        return redirect(url_for("batches"))
    finally:
        close_db(connection, cursor)


@app.route("/my-batches")
@role_required("shop")
def my_batches():
    connection = None
    cursor = None
    try:
        connection = get_connection()
        cursor = connection.cursor(dictionary=True)
        update_expired_batches(cursor)
        connection.commit()
        cursor.execute("""
            SELECT b.id, b.title, b.weight_kg, b.expires_at, b.status,
                   c.name AS category_name
            FROM food_batches AS b
            JOIN categories AS c ON c.id = b.category_id
            WHERE b.shop_id = %s
            ORDER BY b.created_at DESC
        """, (session["user_id"],))
        return render_template("my_batches.html", batches=cursor.fetchall())
    except mysql.connector.Error as error:
        app.logger.exception("Ошибка загрузки партий магазина: %s", error)
        flash("Не удалось загрузить ваши партии.", "danger")
        return render_template("my_batches.html", batches=[])
    finally:
        close_db(connection, cursor)


# ---------- Бронирование, получение и передача ----------


@app.route("/batches/<int:batch_id>/reserve", methods=["POST"])
@role_required("volunteer")
def reserve_batch(batch_id):
    recipient_raw = request.form.get("recipient_id", "")
    try:
        recipient_id = int(recipient_raw)
    except ValueError:
        flash("Выберите получателя с указанным адресом.", "warning")
        return redirect(url_for("batches"))

    connection = None
    cursor = None
    try:
        connection = get_connection()
        cursor = connection.cursor(dictionary=True)
        update_expired_batches(cursor)
        connection.commit()
        connection.start_transaction()

        # Блокируем партию, чтобы два волонтёра не забронировали её одновременно.
        cursor.execute("""
            SELECT id, status, expires_at
            FROM food_batches
            WHERE id = %s
            FOR UPDATE
        """, (batch_id,))
        batch = cursor.fetchone()

        if (
            not batch
            or batch["status"] != "available"
            or batch["expires_at"] <= datetime.now()
        ):
            connection.rollback()
            flash("Эта партия уже недоступна или срок её годности истёк.", "warning")
            return redirect(url_for("batches"))

        cursor.execute("""
            SELECT id FROM users
            WHERE id = %s AND role = 'recipient'
              AND address IS NOT NULL AND TRIM(address) <> ''
        """, (recipient_id,))
        recipient = cursor.fetchone()

        if not recipient:
            connection.rollback()
            flash("Получатель не найден или не указал адрес.", "warning")
            return redirect(url_for("batches"))

        cursor.execute("""
            INSERT INTO reservations (batch_id, volunteer_id, recipient_id)
            VALUES (%s, %s, %s)
        """, (batch_id, session["user_id"], recipient_id))
        cursor.execute(
            "UPDATE food_batches SET status = 'reserved' WHERE id = %s",
            (batch_id,),
        )
        write_audit(
            cursor, session["user_id"], "batch_reserved", "food_batch", batch_id,
        )
        connection.commit()
        flash("Партия забронирована и закреплена за выбранным получателем.", "success")
        return redirect(url_for("my_reservations"))

    except mysql.connector.Error as error:
        if connection:
            connection.rollback()
        app.logger.exception("Ошибка бронирования: %s", error)
        flash("Не удалось забронировать партию.", "danger")
        return redirect(url_for("batches"))
    finally:
        close_db(connection, cursor)


@app.route("/my-reservations")
@role_required("volunteer")
def my_reservations():
    connection = None
    cursor = None
    try:
        connection = get_connection()
        cursor = connection.cursor(dictionary=True)
        update_expired_batches(cursor)
        connection.commit()
        cursor.execute("""
            SELECT
                r.id AS reservation_id,
                r.status AS reservation_status,
                r.reserved_at, r.collected_at, r.handover_at, r.delivered_at,
                b.id AS batch_id, b.title, b.weight_kg,
                b.expires_at, b.pickup_address, b.status AS batch_status,
                recipient.name AS recipient_name,
                recipient.phone AS recipient_phone,
                recipient.address AS recipient_address
            FROM reservations AS r
            JOIN food_batches AS b ON b.id = r.batch_id
            LEFT JOIN users AS recipient ON recipient.id = r.recipient_id
            WHERE r.volunteer_id = %s
            ORDER BY r.reserved_at DESC
        """, (session["user_id"],))
        reservation_list = cursor.fetchall()

        cursor.execute("""
            SELECT b.id, b.title, b.weight_kg, b.expires_at,
                   c.name AS category_name, shop.name AS shop_name
            FROM food_batches AS b
            JOIN categories AS c ON c.id = b.category_id
            JOIN users AS shop ON shop.id = b.shop_id
            WHERE b.status = 'expired'
              AND NOT EXISTS (
                  SELECT 1
                  FROM reservations AS r
                  WHERE r.batch_id = b.id
              )
            ORDER BY b.expires_at DESC
        """)
        expired_batches = cursor.fetchall()

        return render_template(
            "my_reservations.html",
            reservations=reservation_list,
            expired_batches=expired_batches,
        )
    except mysql.connector.Error as error:
        app.logger.exception("Ошибка загрузки бронирований: %s", error)
        flash("Не удалось загрузить бронирования.", "danger")
        return render_template(
            "my_reservations.html",
            reservations=[],
            expired_batches=[],
        )
    finally:
        close_db(connection, cursor)


@app.route("/reservations/<int:reservation_id>/collect", methods=["POST"])
@role_required("volunteer")
def collect_reservation(reservation_id):
    connection = None
    cursor = None
    try:
        connection = get_connection()
        cursor = connection.cursor(dictionary=True)
        update_expired_batches(cursor)
        connection.commit()
        connection.start_transaction()
        cursor.execute("""
            SELECT r.id, r.status AS reservation_status, r.batch_id,
                   b.status AS batch_status, b.expires_at
            FROM reservations AS r
            JOIN food_batches AS b ON b.id = r.batch_id
            WHERE r.id = %s AND r.volunteer_id = %s
            FOR UPDATE
        """, (reservation_id, session["user_id"]))
        reservation = cursor.fetchone()

        if (
            not reservation
            or reservation["reservation_status"] != "active"
            or reservation["batch_status"] != "reserved"
            or reservation["expires_at"] <= datetime.now()
        ):
            connection.rollback()
            flash("Нельзя отметить получение этой партии.", "warning")
            return redirect(url_for("my_reservations"))

        cursor.execute(
            "UPDATE food_batches SET status = 'collected' WHERE id = %s",
            (reservation["batch_id"],),
        )
        cursor.execute(
            "UPDATE reservations SET collected_at = NOW() WHERE id = %s",
            (reservation_id,),
        )
        write_audit(
            cursor, session["user_id"], "batch_collected",
            "food_batch", reservation["batch_id"],
        )
        connection.commit()
        flash("Получение партии в магазине отмечено.", "success")

    except mysql.connector.Error as error:
        if connection:
            connection.rollback()
        app.logger.exception("Ошибка подтверждения получения: %s", error)
        flash("Не удалось изменить статус партии.", "danger")
    finally:
        close_db(connection, cursor)

    return redirect(url_for("my_reservations"))


@app.route("/reservations/<int:reservation_id>/deliver", methods=["POST"])
@role_required("volunteer")
def deliver_reservation(reservation_id):
    """Волонтёр сообщает о передаче; окончательно её подтверждает получатель."""
    connection = None
    cursor = None
    try:
        connection = get_connection()
        cursor = connection.cursor(dictionary=True)
        update_expired_batches(cursor)
        connection.commit()
        connection.start_transaction()
        cursor.execute("""
            SELECT r.id, r.status AS reservation_status, r.batch_id,
                   r.recipient_id, b.status AS batch_status, b.expires_at
            FROM reservations AS r
            JOIN food_batches AS b ON b.id = r.batch_id
            WHERE r.id = %s AND r.volunteer_id = %s
            FOR UPDATE
        """, (reservation_id, session["user_id"]))
        reservation = cursor.fetchone()

        if (
            not reservation
            or reservation["reservation_status"] != "active"
            or reservation["batch_status"] != "collected"
            or reservation["expires_at"] <= datetime.now()
            or not reservation["recipient_id"]
        ):
            connection.rollback()
            flash("Нельзя отметить передачу этой партии.", "warning")
            return redirect(url_for("my_reservations"))

        cursor.execute(
            "UPDATE food_batches SET status = 'awaiting_confirmation' WHERE id = %s",
            (reservation["batch_id"],),
        )
        cursor.execute("""
            UPDATE reservations
            SET status = 'awaiting_confirmation', handover_at = NOW()
            WHERE id = %s
        """, (reservation_id,))
        write_audit(
            cursor, session["user_id"], "handover_waiting_confirmation",
            "food_batch", reservation["batch_id"],
        )
        connection.commit()
        flash("Передача отмечена. Теперь получатель должен подтвердить получение.", "success")

    except mysql.connector.Error as error:
        if connection:
            connection.rollback()
        app.logger.exception("Ошибка отметки передачи: %s", error)
        flash("Не удалось отметить передачу продуктов.", "danger")
    finally:
        close_db(connection, cursor)

    return redirect(url_for("my_reservations"))


@app.route("/reservations/<int:reservation_id>/cancel", methods=["POST"])
@role_required("volunteer")
def cancel_reservation(reservation_id):
    connection = None
    cursor = None
    try:
        connection = get_connection()
        cursor = connection.cursor(dictionary=True)
        update_expired_batches(cursor)
        connection.commit()
        connection.start_transaction()
        cursor.execute("""
            SELECT r.id, r.status AS reservation_status, r.batch_id,
                   b.status AS batch_status, b.expires_at
            FROM reservations AS r
            JOIN food_batches AS b ON b.id = r.batch_id
            WHERE r.id = %s AND r.volunteer_id = %s
            FOR UPDATE
        """, (reservation_id, session["user_id"]))
        reservation = cursor.fetchone()

        if (
            not reservation
            or reservation["reservation_status"] != "active"
            or reservation["batch_status"] != "reserved"
        ):
            connection.rollback()
            flash("Это бронирование нельзя отменить.", "warning")
            return redirect(url_for("my_reservations"))

        new_batch_status = (
            "expired" if reservation["expires_at"] <= datetime.now() else "available"
        )
        cursor.execute(
            "UPDATE reservations SET status = 'cancelled' WHERE id = %s",
            (reservation_id,),
        )
        cursor.execute(
            "UPDATE food_batches SET status = %s WHERE id = %s",
            (new_batch_status, reservation["batch_id"]),
        )
        write_audit(
            cursor, session["user_id"], "reservation_cancelled",
            "food_batch", reservation["batch_id"],
        )
        connection.commit()
        flash("Бронирование отменено.", "success")

    except mysql.connector.Error as error:
        if connection:
            connection.rollback()
        app.logger.exception("Ошибка отмены бронирования: %s", error)
        flash("Не удалось отменить бронирование.", "danger")
    finally:
        close_db(connection, cursor)

    return redirect(url_for("my_reservations"))


# ---------- Кабинет получателя и подтверждение доставки ----------


@app.route("/my-deliveries", methods=["GET", "POST"])
@role_required("recipient")
def my_deliveries():
    connection = None
    cursor = None
    try:
        connection = get_connection()
        cursor = connection.cursor(dictionary=True)
        update_expired_batches(cursor)
        connection.commit()

        if request.method == "POST":
            address = request.form.get("address", "").strip()
            if not address or len(address) > 255:
                flash("Укажите адрес длиной не более 255 символов.", "danger")
            else:
                cursor.execute(
                    "UPDATE users SET address = %s WHERE id = %s AND role = 'recipient'",
                    (address, session["user_id"]),
                )
                write_audit(
                    cursor, session["user_id"], "recipient_address_updated",
                    "user", session["user_id"],
                )
                connection.commit()
                flash("Адрес сохранён.", "success")
            return redirect(url_for("my_deliveries"))

        cursor.execute(
            "SELECT address FROM users WHERE id = %s AND role = 'recipient'",
            (session["user_id"],),
        )
        user = cursor.fetchone()
        current_address = user["address"] if user else ""

        cursor.execute("""
            SELECT
                r.id AS reservation_id,
                r.status AS reservation_status,
                r.reserved_at, r.handover_at, r.delivered_at,
                b.title, b.weight_kg, b.expires_at, b.pickup_address,
                shop.name AS shop_name,
                volunteer.name AS volunteer_name,
                volunteer.phone AS volunteer_phone
            FROM reservations AS r
            JOIN food_batches AS b ON b.id = r.batch_id
            JOIN users AS shop ON shop.id = b.shop_id
            JOIN users AS volunteer ON volunteer.id = r.volunteer_id
            WHERE r.recipient_id = %s
              AND r.status IN ('awaiting_confirmation', 'completed', 'expired')
            ORDER BY COALESCE(r.handover_at, r.delivered_at, r.reserved_at) DESC
        """, (session["user_id"],))
        deliveries = cursor.fetchall()

        return render_template(
            "my_deliveries.html",
            address=current_address or "",
            deliveries=deliveries,
        )
    except mysql.connector.Error as error:
        if connection:
            connection.rollback()
        app.logger.exception("Ошибка загрузки передач получателя: %s", error)
        flash("Не удалось загрузить ваши передачи.", "danger")
        return render_template("my_deliveries.html", address="", deliveries=[])
    finally:
        close_db(connection, cursor)


@app.route("/reservations/<int:reservation_id>/confirm", methods=["POST"])
@role_required("recipient")
def confirm_delivery(reservation_id):
    connection = None
    cursor = None
    try:
        connection = get_connection()
        cursor = connection.cursor(dictionary=True)
        update_expired_batches(cursor)
        connection.commit()
        connection.start_transaction()
        cursor.execute("""
            SELECT r.id, r.status AS reservation_status, r.batch_id,
                   b.status AS batch_status
            FROM reservations AS r
            JOIN food_batches AS b ON b.id = r.batch_id
            WHERE r.id = %s AND r.recipient_id = %s
            FOR UPDATE
        """, (reservation_id, session["user_id"]))
        reservation = cursor.fetchone()

        if (
            not reservation
            or reservation["reservation_status"] != "awaiting_confirmation"
            or reservation["batch_status"] != "awaiting_confirmation"
        ):
            connection.rollback()
            flash("Эту передачу нельзя подтвердить.", "warning")
            return redirect(url_for("my_deliveries"))

        cursor.execute(
            "UPDATE food_batches SET status = 'delivered' WHERE id = %s",
            (reservation["batch_id"],),
        )
        cursor.execute("""
            UPDATE reservations
            SET status = 'completed', delivered_at = NOW()
            WHERE id = %s
        """, (reservation_id,))
        write_audit(
            cursor, session["user_id"], "delivery_confirmed_by_recipient",
            "food_batch", reservation["batch_id"],
        )
        connection.commit()
        flash("Получение подтверждено. Партия учтена в статистике.", "success")

    except mysql.connector.Error as error:
        if connection:
            connection.rollback()
        app.logger.exception("Ошибка подтверждения получателем: %s", error)
        flash("Не удалось подтвердить получение.", "danger")
    finally:
        close_db(connection, cursor)

    return redirect(url_for("my_deliveries"))


# ---------- Статистика ----------


@app.route("/statistics")
def statistics():
    connection = None
    cursor = None
    try:
        connection = get_connection()
        cursor = connection.cursor(dictionary=True)
        update_expired_batches(cursor)
        connection.commit()
        cursor.execute("""
            SELECT
                COUNT(*) AS total_batches,
                COUNT(CASE WHEN status = 'delivered' THEN 1 END) AS delivered_batches,
                COALESCE(
                    SUM(CASE WHEN status = 'delivered' THEN weight_kg ELSE 0 END),
                    0
                ) AS saved_kg
            FROM food_batches
        """)
        stats = cursor.fetchone()
        return render_template("statistics.html", stats=stats)
    except mysql.connector.Error as error:
        app.logger.exception("Ошибка получения статистики: %s", error)
        flash("Не удалось загрузить статистику.", "danger")
        return render_template(
            "statistics.html",
            stats={"total_batches": 0, "delivered_batches": 0, "saved_kg": 0},
        )
    finally:
        close_db(connection, cursor)


@app.errorhandler(403)
def forbidden(_error):
    return render_template(
        "error.html",
        message="У вас нет прав для выполнения этого действия.",
    ), 403


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=True)

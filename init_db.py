import os
import re

import mysql.connector
from dotenv import load_dotenv

load_dotenv()
DB_NAME = os.getenv("DB_NAME", "eda_v_delo")


def create_database():
    """Создаёт новую базу, пять таблиц и начальные категории продуктов."""
    if not re.fullmatch(r"[A-Za-z0-9_]+", DB_NAME):
        raise ValueError("DB_NAME может содержать только латинские буквы, цифры и _")

    connection = None
    cursor = None
    try:
        connection = mysql.connector.connect(
            host=os.getenv("DB_HOST", "localhost"),
            port=int(os.getenv("DB_PORT", "3306")),
            user=os.getenv("DB_USER", "root"),
            password=os.getenv("DB_PASSWORD", ""),
            charset="utf8mb4",
            connection_timeout=5,
        )
        cursor = connection.cursor()
        database_name = f"`{DB_NAME}`"
        cursor.execute(
            f"CREATE DATABASE IF NOT EXISTS {database_name} "
            "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
        )
        cursor.execute(f"USE {database_name}")

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                name VARCHAR(100) NOT NULL,
                phone VARCHAR(20) NOT NULL UNIQUE,
                password_hash VARCHAR(255) NOT NULL,
                role ENUM('shop', 'volunteer', 'recipient') NOT NULL,
                address VARCHAR(255) NULL,
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            ) ENGINE=InnoDB
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS categories (
                id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                name VARCHAR(100) NOT NULL UNIQUE
            ) ENGINE=InnoDB
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS food_batches (
                id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                shop_id INT UNSIGNED NOT NULL,
                category_id INT UNSIGNED NOT NULL,
                title VARCHAR(150) NOT NULL,
                description TEXT NULL,
                weight_kg DECIMAL(8,3) NOT NULL,
                expires_at DATETIME NOT NULL,
                pickup_address VARCHAR(255) NOT NULL,
                status ENUM(
                    'available', 'reserved', 'collected',
                    'awaiting_confirmation', 'delivered',
                    'expired', 'cancelled'
                ) NOT NULL DEFAULT 'available',
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
                    ON UPDATE CURRENT_TIMESTAMP,
                CONSTRAINT chk_food_batches_weight CHECK (weight_kg > 0),
                CONSTRAINT fk_food_batches_shop
                    FOREIGN KEY (shop_id) REFERENCES users(id)
                    ON DELETE RESTRICT,
                CONSTRAINT fk_food_batches_category
                    FOREIGN KEY (category_id) REFERENCES categories(id)
                    ON DELETE RESTRICT,
                INDEX idx_batches_status_expiration (status, expires_at),
                INDEX idx_batches_shop (shop_id),
                INDEX idx_batches_category (category_id)
            ) ENGINE=InnoDB
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS reservations (
                id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                batch_id INT UNSIGNED NOT NULL,
                volunteer_id INT UNSIGNED NOT NULL,
                recipient_id INT UNSIGNED NOT NULL,
                status ENUM(
                    'active', 'cancelled', 'awaiting_confirmation', 'completed', 'expired'
                ) NOT NULL DEFAULT 'active',
                reserved_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                collected_at DATETIME NULL,
                handover_at DATETIME NULL,
                delivered_at DATETIME NULL,
                CONSTRAINT fk_reservations_batch
                    FOREIGN KEY (batch_id) REFERENCES food_batches(id)
                    ON DELETE RESTRICT,
                CONSTRAINT fk_reservations_volunteer
                    FOREIGN KEY (volunteer_id) REFERENCES users(id)
                    ON DELETE RESTRICT,
                CONSTRAINT fk_reservations_recipient
                    FOREIGN KEY (recipient_id) REFERENCES users(id)
                    ON DELETE RESTRICT,
                INDEX idx_reservations_batch_status (batch_id, status),
                INDEX idx_reservations_volunteer (volunteer_id),
                INDEX idx_reservations_recipient_status (recipient_id, status)
            ) ENGINE=InnoDB
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                actor_id INT UNSIGNED NULL,
                action VARCHAR(100) NOT NULL,
                entity_type VARCHAR(50) NOT NULL,
                entity_id INT UNSIGNED NULL,
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                CONSTRAINT fk_audit_logs_user
                    FOREIGN KEY (actor_id) REFERENCES users(id)
                    ON DELETE SET NULL,
                INDEX idx_audit_logs_actor (actor_id),
                INDEX idx_audit_logs_action (action)
            ) ENGINE=InnoDB
        """)

        categories = [
            ("Овощи",),
            ("Фрукты",),
            ("Молочные продукты",),
            ("Хлебобулочные изделия",),
            ("Готовая еда",),
            ("Бакалея",),
        ]
        cursor.executemany(
            "INSERT IGNORE INTO categories (name) VALUES (%s)", categories
        )
        connection.commit()

        print(f"База данных '{DB_NAME}' готова.")
        print("Созданы или уже существуют таблицы:")
        cursor.execute("SHOW TABLES")
        for row in cursor.fetchall():
            print(f"- {row[0]}")
        print("Начальные категории добавлены.")

    except (mysql.connector.Error, ValueError) as error:
        if connection and connection.is_connected():
            connection.rollback()
        print(f"Ошибка создания базы данных: {error}")
        raise
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()


if __name__ == "__main__":
    create_database()

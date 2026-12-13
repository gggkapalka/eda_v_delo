import os

import mysql.connector
from dotenv import load_dotenv

load_dotenv()


def get_connection():
    """Создаёт подключение к базе данных MySQL."""

    required_settings = [
        "DB_USER",
        "DB_PASSWORD",
        "DB_NAME"
    ]

    for setting in required_settings:
        if not os.getenv(setting):
            raise RuntimeError(
                f"Не найдена настройка {setting} в файле .env"
            )

    connection = mysql.connector.connect(
        host=os.getenv("DB_HOST", "localhost"),
        port=int(os.getenv("DB_PORT", "3306")),
        database=os.getenv("DB_NAME"),
        user=os.getenv("DB_USER"),
        password=os.getenv("DB_PASSWORD"),
        charset="utf8mb4",
        connection_timeout=5
    )

    return connection
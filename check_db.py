from db import get_connection


def main():
    connection = None
    cursor = None

    try:
        connection = get_connection()
        cursor = connection.cursor()

        cursor.execute("SELECT DATABASE()")
        database_name = cursor.fetchone()[0]

        cursor.execute("SHOW TABLES")
        tables = cursor.fetchall()

        print("Подключение к MySQL успешно!")
        print(f"База данных: {database_name}")
        print("\nТаблицы:")

        for table in tables:
            print("-", table[0])

    except Exception as error:
        print("Ошибка подключения к MySQL:")
        print(error)

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()


if __name__ == "__main__":
    main()
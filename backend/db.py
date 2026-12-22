
import psycopg
from getpass import getpass


def get_connection(password=None):

    if password is None:
        password = getpass("NetGuard database password: ")

    return psycopg.connect(
        host="127.0.0.1",
        port=5432,
        dbname="netguard_db",
        user="netguard_app",
        password=password,
        connect_timeout=5
    )


def test_connection():

    with get_connection() as conn:

        with conn.cursor() as cursor:

            cursor.execute(
                "SELECT current_database(), current_user;"
            )

            database, user = cursor.fetchone()

            print("Database connection successful!")
            print(f"Database: {database}")
            print(f"User: {user}")


if __name__ == "__main__":

    try:
        test_connection()

    except psycopg.Error as error:
        print(f"Database error: {error}")

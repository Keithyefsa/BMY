
import os
import psycopg


def get_db_connection():
    """
    Connect to the existing Neon PostgreSQL database.
    The connection string must be supplied through DATABASE_URL.
    """

    database_url = os.getenv("DATABASE_URL")

    if not database_url:
        raise RuntimeError("DATABASE_URL environment variable is missing.")

    return psycopg.connect(
        database_url,
        connect_timeout=10
    )

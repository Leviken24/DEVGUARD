"""How DevGuard starts the demo app: with a throwaway data folder. Named in .devguard.toml."""
import sqlite3
import tempfile
from pathlib import Path

from demo_app.app import create_app


def app():
    data = Path(tempfile.mkdtemp())
    for name in ("files", "logs", "notes"):
        (data / name).mkdir()
    db = sqlite3.connect(data / "shop.db")
    db.executescript("""
        CREATE TABLE users (name TEXT, email TEXT, password TEXT);
        CREATE TABLE products (name TEXT, price INTEGER);
        CREATE TABLE orders (id INTEGER, item TEXT);
        INSERT INTO orders VALUES (1, 'pen');
    """)
    db.close()
    return create_app(data)

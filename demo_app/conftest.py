import sqlite3

import pytest

from demo_app.app import create_app

SECRET = "TOP-SECRET-VALUE"


@pytest.fixture
def client(tmp_path):
    for name in ("files", "logs", "notes"):
        (tmp_path / name).mkdir()
    (tmp_path / "files" / "readme.txt").write_text("hello\nworld\n")
    (tmp_path / "logs" / "app.log").write_text("started\n")
    (tmp_path / "notes" / "todo.txt").write_text("buy milk\n")
    (tmp_path / "secret.txt").write_text(SECRET)

    conn = sqlite3.connect(tmp_path / "shop.db")
    conn.executescript(
        f"""
        CREATE TABLE users (name TEXT, email TEXT, password TEXT);
        INSERT INTO users VALUES ('admin', 'admin@shop.test', '{SECRET}');
        INSERT INTO users VALUES ('asha', 'asha@shop.test', 'asha-pw');
        CREATE TABLE products (name TEXT, price INTEGER);
        INSERT INTO products VALUES ('pen', 10), ('book', 50);
        CREATE TABLE orders (id INTEGER, item TEXT);
        INSERT INTO orders VALUES (1, 'pen'), (2, 'private-order');
        """
    )
    conn.commit()
    conn.close()
    client = create_app(tmp_path).test_client()
    client.data_dir = tmp_path
    return client

"""Normal behaviour. A fix that breaks any of these is rejected."""
import base64
import hashlib
import hmac
import pickle


def test_find_user(client):
    assert client.get("/user?name=asha").json == [["asha", "asha@shop.test"]]
    assert client.get("/user?name=nobody").json == []


def test_login(client):
    ok = client.post("/login", data={"username": "asha", "password": "asha-pw"})
    assert ok.json == {"welcome": "asha"}
    assert client.post("/login", data={"username": "asha", "password": "no"}).status_code == 401


def test_search_products(client):
    assert client.get("/search?q=oo").json == [["book", 50]]
    assert len(client.get("/search").json) == 2


def test_get_order(client):
    assert client.get("/order?id=1").json == [[1, "pen"]]


def test_list_products(client):
    assert client.get("/products?sort=price").json == [["pen", 10], ["book", 50]]


def test_count_rows(client):
    assert client.get("/count?kind=people").json == {"count": 2}


def test_ping(client):
    assert client.get("/ping?host=example.com").text == "PING example.com\n"


def test_banner(client):
    assert client.get("/banner?text=welcome").text == "welcome\n"


def test_count_lines(client):
    assert client.get("/lines?file=readme.txt").text.split() == ["2", "readme.txt"]


def test_greet(client):
    assert client.get("/greet?name=Asha").text == "Hello Asha\n"


def test_download(client):
    assert client.get("/download?name=readme.txt").text == "hello\nworld\n"


def test_view_log(client):
    assert client.get("/log?name=app.log").text == "started\n"
    assert client.get("/log?name=missing.log").status_code == 404


def test_read_note(client):
    assert client.get("/note?name=todo.txt").text == "buy milk\n"


def test_avatar(client):
    assert client.get("/avatar?name=readme.txt").status_code == 200


def test_report(client):
    assert client.get("/report?name=readme.txt").status_code == 200


def test_hello(client):
    assert client.get("/hello?name=Asha").text == "<h1>Hello Asha</h1>"


def test_show_comment(client):
    assert client.get("/comment?text=nice+pen").text == "<p class='comment'>nice pen</p>"


def test_badge(client):
    assert client.get("/badge?label=new").text == "<span>new</span>"


def test_calculate(client):
    assert client.get("/calculate", query_string={"sum": "2+3"}).json == {"result": 5}
    assert client.get("/calculate", query_string={"sum": "10+20+3"}).json == {"result": 33}


def test_total(client):
    assert client.get("/total", query_string={"sum": "2+3"}).json == {"result": 5}


def test_import_settings(client):
    assert client.post("/settings", data="theme: dark\nsize: 3").json == {"theme": "dark"}


def test_load_session(client):
    data = pickle.dumps({"user": "asha"})
    signature = hmac.new(client.application.config["SIGNING_KEY"], data, hashlib.sha256).hexdigest()
    client.set_cookie("session", base64.b64encode(data).decode())
    client.set_cookie("signature", signature)
    assert client.get("/session").json == {"user": "asha"}

import pytest

from devguard.source import PatchError, function_at, replace_function

SRC = '"""Doc."""\nimport os\n\nX = 1\n\n\n@deco\ndef f(a):\n    return a\n\n\ndef g():\n    return f(1)\n'


def test_function_at_includes_decorator():
    assert [function_at(SRC, n) for n in (4, 7, 9, 13)] == [None, "f", "f", "g"]


def test_replace_keeps_everything_else():
    out = replace_function(SRC, "f", "@deco\ndef f(a):\n    return re.escape(a)", ["import re", "import os"])
    assert out == SRC.replace("return a\n", "return re.escape(a)\n").replace("import os\n", "import os\nimport re\n")


def test_accepts_code_fence():
    assert "return 2" in replace_function(SRC, "g", "```python\ndef g():\n    return 2\n```")


@pytest.mark.parametrize("code, imports", [
    ("def f(a):\n    return 1", []),                          # dropped the decorator
    ("@deco\ndef f(a, b):\n    return 1", []),               # changed the arguments
    ("@deco\ndef f(a):\n    return 1\nprint('extra')", []),  # code outside the function
    ("@deco\ndef f(a):\n    return (", []),                  # invalid Python
    ("@deco\ndef f(a):\n    return a", []),                  # no change
    ("@deco\ndef f(a):\n    return 1", ["os.system('x')"]),  # not an import
])
def test_unsafe_patches_are_refused(code, imports):
    with pytest.raises(PatchError):
        replace_function(SRC, "f", code, imports)


def test_answers_that_repeat_the_file_are_accepted():
    source = "import os\nX = 1\n\n\ndef f(a):\n    return a\n"
    answer = "import os\nimport html\nX = 2\n\ndef f(a):\n    return html.escape(a)"
    assert replace_function(source, "f", answer) == \
        "import os\nimport html\nX = 1\n\n\ndef f(a):\n    return html.escape(a)\n"


def test_forgotten_imports_and_sorting_by_a_constant_are_refused():
    source = "import re\n\n\ndef f(a):\n    return a\n"
    with pytest.raises(PatchError, match="html is used but not defined"):
        replace_function(source, "f", "def f(a):\n    return html.escape(a)")
    with pytest.raises(PatchError, match="nothing is sorted"):
        replace_function(source, "f", "def f(a):\n    return db.execute('SELECT 1 ORDER BY ?', a)")


@pytest.mark.parametrize("line, reason", [
    ("db.execute('SELECT 1 ORDER BY {a}')", "no f in front"),
    ("db.execute('SELECT 1 WHERE x IN (?)', a)", "one value only"),
    ("subprocess.run(['ls', a, '|', 'wc'])", "has no shell"),
    ("int(ast.literal_eval(a + '* 2'))", "cannot calculate"),
])
def test_common_mistakes_are_explained_at_once(line, reason):
    source = "import ast\ndb = None\n\n\ndef f(a):\n    return a\n"
    with pytest.raises(PatchError, match=reason):
        replace_function(source, "f", f"def f(a):\n    return {line}")


def test_a_fix_may_not_ignore_the_input():
    source = "def f():\n    a = request.args['a']\n    return eval(a)\n"
    with pytest.raises(PatchError, match="a is read from the request but no longer used"):
        replace_function(source, "f", "def f():\n    a = request.args['a']\n    return 9")
    assert "int(a)" in replace_function(source, "f", "def f():\n    a = request.args['a']\n    return int(a)")


def test_a_new_import_alone_is_not_a_fix():
    with pytest.raises(PatchError, match="did not change anything"):
        replace_function("def f(a):\n    return a\n", "f", "def f(a):\n    return a", ["import html"])

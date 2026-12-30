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

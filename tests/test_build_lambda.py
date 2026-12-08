"""The Lambda package: the same files give the same bytes, and only locked, hashed wheels go in."""

from __future__ import annotations

import importlib.util
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("build_lambda", ROOT / "scripts" / "build_lambda.py")
build_lambda = importlib.util.module_from_spec(spec)
sys.modules["build_lambda"] = build_lambda
spec.loader.exec_module(build_lambda)


def tree(root: Path) -> Path:
    (root / "pkg" / "__pycache__").mkdir(parents=True)
    (root / "pkg" / "__init__.py").write_text("x = 1\n")
    (root / "pkg" / "__pycache__" / "mod.cpython-313.pyc").write_bytes(b"stale")
    (root / "a.txt").write_text("a\n")
    return root


def test_the_same_files_zip_to_the_same_bytes(tmp_path):
    first, second = tmp_path / "one.zip", tmp_path / "two.zip"
    build_lambda.write_zip(tree(tmp_path / "src"), first)
    (tmp_path / "src" / "a.txt").touch()  # a newer mtime must not matter
    build_lambda.write_zip(tmp_path / "src", second)
    assert first.read_bytes() == second.read_bytes()
    with zipfile.ZipFile(first) as archive:
        assert archive.namelist() == ["a.txt", "pkg/__init__.py"]  # sorted, no bytecode


def test_the_build_installs_only_locked_hashed_wheels_for_the_runtime(tmp_path):
    calls = []
    out = build_lambda.build(tmp_path / "out.zip", run=lambda cmd, **kw: calls.append(cmd))
    install, check = calls
    for flag in ("--require-hashes", "--no-deps", "--only-binary"):
        assert flag in install
    assert install[install.index("--python-platform") + 1] == build_lambda.PLATFORM
    assert check[-1].startswith("import sys") and str(out.resolve()) in check[-1]
    with zipfile.ZipFile(out) as archive:
        assert "hubtriage/lambda_handler.py" in archive.namelist()


def test_every_locked_requirement_is_pinned_with_a_hash():
    lines = build_lambda.REQUIREMENTS.read_text().splitlines()
    pins = [line for line in lines if line and not line.startswith((" ", "#"))]
    assert pins and all("==" in line and line.endswith("\\") for line in pins)
    assert {"boto3", "witness-cli"} <= {line.split("==")[0] for line in pins}

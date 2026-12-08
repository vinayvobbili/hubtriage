#!/usr/bin/env python3
"""Build the Lambda function's package: the same bytes from the same commit, every time.

    python scripts/build_lambda.py lock     resolve lambda/requirements.in into requirements.txt
    python scripts/build_lambda.py build    write build/lambda/hubtriage-triage.zip

Needs uv. `build` installs the locked wheels for the function's runtime and
architecture (never this Mac's), with their hashes checked, adds src/hubtriage,
and zips the lot with sorted names, fixed timestamps and fixed permissions, so
Terraform's source_code_hash changes only when the code or a pin does. Nothing
built is committed: build/ is git-ignored.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REQUIREMENTS_IN = ROOT / "lambda" / "requirements.in"
REQUIREMENTS = ROOT / "lambda" / "requirements.txt"
PACKAGE = ROOT / "build" / "lambda" / "hubtriage-triage.zip"
# Keep these in step with runtime and architectures in terraform/10-security/function.tf.
PYTHON = "3.13"
PLATFORM = "aarch64-manylinux2014"
# 1980-01-01, the earliest time a zip entry can carry.
EPOCH = (1980, 1, 1, 0, 0, 0)
SKIP = {"__pycache__"}
SKIP_SUFFIXES = {".pyc", ".pyo"}


def lock_command() -> list[str]:
    return [
        "uv", "pip", "compile", str(REQUIREMENTS_IN), "--output-file", str(REQUIREMENTS),
        "--python-version", PYTHON, "--python-platform", PLATFORM, "--generate-hashes",
        "--no-header", "--quiet",
    ]


def install_command(target: Path) -> list[str]:
    return [
        "uv", "pip", "install", "--target", str(target), "--requirement", str(REQUIREMENTS),
        "--python-version", PYTHON, "--python-platform", PLATFORM, "--only-binary", ":all:",
        "--require-hashes", "--no-deps", "--no-compile", "--quiet",
    ]


def files(root: Path) -> list[Path]:
    """Every file to package, relative to `root`, in a fixed order. No bytecode: the runtime
    writes its own, and .pyc files carry the build's timestamps."""
    found = []
    for path in root.rglob("*"):
        rel = path.relative_to(root)
        if path.is_file() and not SKIP.intersection(rel.parts) and path.suffix not in SKIP_SUFFIXES:
            found.append(rel)
    return sorted(found, key=lambda p: p.as_posix())


def write_zip(root: Path, out: Path) -> None:
    """Zip `root` so that the same files give the same bytes."""
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for rel in files(root):
            info = zipfile.ZipInfo(rel.as_posix(), date_time=EPOCH)
            info.external_attr = 0o100644 << 16  # a regular file, rw-r--r--
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3  # Unix, whichever system built it
            archive.writestr(info, (root / rel).read_bytes(), compresslevel=9)


def add_source(target: Path) -> None:
    shutil.copytree(
        ROOT / "src" / "hubtriage", target / "hubtriage",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )


def source_code_hash(path: Path) -> str:
    """What Terraform's filebase64sha256 gives for the file."""
    return base64.b64encode(hashlib.sha256(path.read_bytes()).digest()).decode()


def import_check_command(package: Path) -> list[str]:
    """Import the handler from the zip alone, on the runtime's Python, isolated from this checkout."""
    code = (
        f"import sys; sys.path.insert(0, {str(package)!r}); import hubtriage.lambda_handler as h;"
        " assert h.__file__.startswith(sys.path[0]), h.__file__"
    )
    return ["uv", "run", "--no-project", "--python", PYTHON, "python", "-I", "-c", code]


def build(out: Path = PACKAGE, run=subprocess.run) -> Path:
    if not REQUIREMENTS.exists():
        raise SystemExit(f"no {REQUIREMENTS.relative_to(ROOT)}: run `lock` first")
    with tempfile.TemporaryDirectory(prefix="hubtriage-lambda-") as tmp:
        target = Path(tmp) / "package"
        run(install_command(target), check=True)
        add_source(target)
        write_zip(target, out)
        run(import_check_command(out.resolve()), check=True, cwd=tmp)
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("action", choices=["lock", "build"])
    ap.add_argument("--out", type=Path, default=PACKAGE)
    args = ap.parse_args(argv)
    if shutil.which("uv") is None:
        raise SystemExit("needs uv: https://docs.astral.sh/uv/")
    if args.action == "lock":
        subprocess.run(lock_command(), check=True)
        print(REQUIREMENTS.relative_to(ROOT))
        return 0
    out = build(args.out)
    print(f"{out}  {out.stat().st_size / 1e6:.1f} MB  source_code_hash {source_code_hash(out)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

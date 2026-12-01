#!/usr/bin/env python3
"""Refresh all Rust and example Python dependencies to current stable releases.

Requires Python 3.11+, Cargo and uv. Run with --check to inspect without writing,
or --sync to also install the locked example environment.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parent.parent
STABLE_RUST = re.compile(r"^\d+\.\d+\.\d+(?:\+[A-Za-z0-9.-]+)?$")
STABLE_PYTHON = re.compile(r"^\d+(?:\.\d+)*(?:\.post\d+)?$")


def request_json(url: str) -> dict:
    request = Request(
        url, headers={"User-Agent": "password-cracking-dependency-updater/1"}
    )
    with urlopen(request, timeout=30) as response:
        return json.load(response)


def rust_release(item: tuple[str, object]) -> tuple[str, str, str | None]:
    name, spec = item
    package = spec.get("package", name) if isinstance(spec, dict) else name
    data = request_json(f"https://crates.io/api/v1/crates/{package}")
    version = data["crate"]["max_stable_version"]
    if not version or not STABLE_RUST.fullmatch(version):
        raise RuntimeError(f"No stable version for Rust dependency {name}")
    release = next(v for v in data["versions"] if v["num"] == version)
    if release["yanked"]:
        raise RuntimeError(f"Latest stable release of {name} was yanked")
    return name, version, release.get("rust_version")


def python_release(name: str) -> tuple[str, str]:
    data = request_json(f"https://pypi.org/pypi/{name}/json")
    version = data["info"]["version"]
    if not STABLE_PYTHON.fullmatch(version) or not data["urls"] or all(
        f.get("yanked", False) for f in data["urls"]
    ):
        raise RuntimeError(f"No current non-yanked stable Python release for {name}")
    return name, version


def replace_rust_version(text: str, name: str, version: str) -> str:
    pattern = re.compile(
        rf'(^\s*{re.escape(name)}\s*=\s*(?:\{{\s*version\s*=\s*)?")[^"]+(")',
        re.MULTILINE,
    )
    updated, count = pattern.subn(lambda m: m[1] + version + m[2], text)
    if count != 1:
        raise RuntimeError(f"Expected one version requirement for {name}, found {count}")
    return updated


def version_key(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(args, cwd=ROOT, check=True, text=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="query versions without writing")
    parser.add_argument("--sync", action="store_true", help="install the locked example environment")
    parser.add_argument("--verify-msrv", action="store_true", help="install the declared minimum compiler and check all targets")
    parser.add_argument("--audit", action="store_true", help="refresh RustSec and audit the current lockfile")
    args = parser.parse_args()

    cargo_path = ROOT / "Cargo.toml"
    if args.verify_msrv:
        minimum = tomllib.loads(cargo_path.read_text())["package"]["rust-version"]
        run("rustup", "toolchain", "install", minimum, "--profile", "minimal")
        run("cargo", f"+{minimum}", "check", "--locked", "--all-targets", "--all-features")
        return 0
    if args.audit:
        run("cargo", "audit")
        return 0
    python_path = ROOT / "examples/pyproject.toml"
    cargo_text = cargo_path.read_text()
    python_text = python_path.read_text()
    cargo = tomllib.loads(cargo_text)
    examples = tomllib.loads(python_text)
    dependencies = dict(cargo.get("dependencies", {}))
    dependencies.update(cargo.get("dev-dependencies", {}))
    python_requirements = list(examples["project"]["dependencies"])
    for requirements in examples.get("dependency-groups", {}).values():
        python_requirements.extend(requirements)
    python_names = [
        re.match(r"^[A-Za-z0-9_.-]+", requirement)[0]
        for requirement in python_requirements
    ]

    with ThreadPoolExecutor(max_workers=4) as executor:
        rust_versions = list(executor.map(rust_release, dependencies.items()))
        python_versions = list(executor.map(python_release, python_names))

    new_cargo = cargo_text
    rust_minimum = cargo["package"]["rust-version"]
    for name, version, msrv in rust_versions:
        print(f"Rust {name}: {version}", flush=True)
        new_cargo = replace_rust_version(new_cargo, name, version)
        if msrv and version_key(msrv) > version_key(rust_minimum):
            rust_minimum = msrv
    new_cargo = re.sub(
        r'^rust-version = "[^"]+"',
        f'rust-version = "{rust_minimum}"',
        new_cargo,
        flags=re.MULTILINE,
    )
    new_python = python_text
    for name, version in python_versions:
        print(f"Python {name}: {version}", flush=True)
        pattern = rf'("{re.escape(name)}>=)[^"]+(")'
        new_python, count = re.subn(
            pattern, lambda m: m[1] + version + m[2], new_python
        )
        if count != 1:
            raise RuntimeError(f"Expected one Python requirement for {name}")

    changed = new_cargo != cargo_text or new_python != python_text
    if args.check:
        if changed:
            print("Dependency requirements need updating", file=sys.stderr)
        return int(changed)

    cargo_path.write_text(new_cargo)
    python_path.write_text(new_python)
    run("cargo", "update", "--ignore-rust-version")
    run("cargo", "fetch", "--locked")
    metadata = subprocess.run(
        ["cargo", "metadata", "--locked", "--offline", "--format-version", "1"],
        cwd=ROOT, check=True, capture_output=True, text=True,
    )
    packages = json.loads(metadata.stdout)["packages"]
    rust_minimum = max(
        [rust_minimum] + [p["rust_version"] for p in packages if p.get("rust_version")],
        key=version_key,
    )
    new_cargo = re.sub(
        r'^rust-version = "[^"]+"',
        f'rust-version = "{rust_minimum}"',
        cargo_path.read_text(),
        flags=re.MULTILINE,
    )
    cargo_path.write_text(new_cargo)
    run(
        "uv", "lock", "--directory", "examples", "--upgrade",
        "--prerelease", "disallow", "--no-python-downloads",
    )
    if args.sync:
        run(
            "uv", "sync", "--directory", "examples", "--locked",
            "--all-groups", "--prerelease", "disallow", "--no-python-downloads",
        )
    print(f"Dependencies refreshed; Rust minimum is {rust_minimum}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        print(f"Dependency update failed: {error}", file=sys.stderr)
        raise SystemExit(1)

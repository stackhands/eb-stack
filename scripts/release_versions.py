"""Check the actual package and lock versions before generating the release manual."""

import argparse
import json
from pathlib import Path
import tomllib


def check(path, expected, actual):
    if actual != expected:
        raise SystemExit(f"{path}: expected {expected}, found {actual}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version")
    parser.add_argument("python_manifest", type=Path)
    args = parser.parse_args()
    cargo = tomllib.loads(Path("Cargo.toml").read_text(encoding="utf-8"))["package"]
    check("Cargo.toml", args.version, cargo["version"])
    python = tomllib.loads(args.python_manifest.read_text(encoding="utf-8"))["project"]
    check(args.python_manifest, args.version, python["version"])
    for path in (Path("Cargo.lock"), Path("fuzz/Cargo.lock")):
        packages = tomllib.loads(path.read_text(encoding="utf-8"))["package"]
        versions = [
            item["version"]
            for item in packages
            if item["name"] == cargo["name"] and "source" not in item
        ]
        check(path, [args.version], versions)
    server = json.loads(Path("server.json").read_text(encoding="utf-8"))
    check("server.json", args.version, server["version"])
    published = [
        item["version"]
        for item in server["packages"]
        if item["registryType"] == "cargo" and item["identifier"] == cargo["name"]
    ]
    check("server.json cargo package", [args.version], published)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Install the retained license and attribution files from the build inputs."""

import argparse
import shutil
from pathlib import Path


NOTICE_NAMES = ("license", "notice", "copying", "copyright", "patents", "authors")


def copy_notices(source, destination):
    for path in sorted(source.rglob("*")):
        if path.is_file() and path.name.lower().split(".", 1)[0] in NOTICE_NAMES:
            target = destination / path.relative_to(source)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("vendor", type=Path)
    parser.add_argument("goroot", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    for line in (args.vendor / "modules.txt").read_text().splitlines():
        if not line.startswith("# "):
            continue
        module, _ = line[2:].split(maxsplit=1)
        if not any(path.is_file() and path.name.lower().startswith(("license", "copying"))
                   for path in (args.vendor / module).iterdir()):
            raise RuntimeError(f"missing upstream license for {module}")
    copy_notices(args.vendor, args.output / "vendor")
    runtime = args.output / "go"
    runtime.mkdir(parents=True, exist_ok=True)
    for name in ("LICENSE", "PATENTS"):
        shutil.copyfile(args.goroot / name, runtime / name)
    copy_notices(args.goroot / "src/vendor", runtime / "vendor")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Build a reproducible source release; private runtime files are never inputs."""
import hashlib
from pathlib import Path
import sys
import zipfile


ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "dist/vpn-cascade.zip"
FIXED_TIME = (2026, 11, 22, 0, 0, 0)


def source_files(root=None):
    root = ROOT if root is None else Path(root)
    paths = [root / name for name in ("vpn.sh", "README.md", ".gitignore")]
    for pattern in ("src/**/*.py", "remote/*.py", "server/*.py", "server/*.sh",
                    "scripts/**/*.py", "scripts/**/*.sh", "tests/*.py", "docs/*.md",
                    "docs/assets/**/*.png",
                    ".github/workflows/*.yml"):
        paths.extend(root.glob(pattern))
    for path in sorted(set(paths)):
        if not path.is_file() or path.is_symlink():
            raise ValueError("Expected regular source file: " + str(path))
        yield path


def build():
    OUTPUT.parent.mkdir(exist_ok=True)
    temporary = OUTPUT.with_suffix(".zip.tmp")
    try:
        with zipfile.ZipFile(temporary, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
            for path in source_files():
                relative = path.relative_to(ROOT)
                info = zipfile.ZipInfo("vpn-cascade/" + relative.as_posix(), date_time=FIXED_TIME)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.external_attr = (0o100755 if path.suffix == ".sh" else 0o100644) << 16
                archive.writestr(info, path.read_bytes())
        temporary.replace(OUTPUT)
    finally:
        if temporary.exists():
            temporary.unlink()
    digest = hashlib.sha256(OUTPUT.read_bytes()).hexdigest()
    (OUTPUT.parent / "SHA256SUMS").write_text(digest + "  " + OUTPUT.name + "\n", encoding="ascii")
    print(OUTPUT)
    print("SHA256: " + digest)
    return OUTPUT


if __name__ == "__main__":
    if len(sys.argv) != 1:
        raise SystemExit("Usage: bash vpn.sh --build")
    build()

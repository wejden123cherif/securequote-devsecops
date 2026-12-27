"""Download pinned release assets, verify hashes, and install only one binary.

No remote installation script is executed. Checksums are reviewed in tools.json.
"""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import tarfile
import urllib.request
import zipfile


def install(name: str, destination: Path) -> Path:
    manifest = json.loads(Path("security/tools.json").read_text(encoding="utf-8"))
    spec = manifest["binaries"][name]
    windows = platform.system() == "Windows"
    if platform.machine().lower() not in {"amd64", "x86_64"}:
        raise RuntimeError("Pinned binaries currently support x86-64 only")
    prefix = "windows_" if windows else ""
    url, expected = spec[prefix + "url"], spec[prefix + "sha256"]
    if not url.startswith(f"https://github.com/{spec['repository']}/releases/download/"):
        raise ValueError("Unexpected release download origin")
    with urllib.request.urlopen(url, timeout=120) as response:
        payload = response.read()
    if hashlib.sha256(payload).hexdigest() != expected:
        raise ValueError(f"Checksum mismatch: {name}")
    binary_name = name + (".exe" if windows else "")
    if url.endswith(".tar.gz"):
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
            members = [m for m in archive.getmembers() if m.isfile() and Path(m.name).name == binary_name]
            if len(members) != 1:
                raise ValueError("Expected exactly one binary in archive")
            stream = archive.extractfile(members[0])
            if stream is None:
                raise ValueError("Cannot read binary")
            payload = stream.read()
    elif url.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            names = [n for n in archive.namelist() if Path(n).name == binary_name]
            if len(names) != 1:
                raise ValueError("Expected exactly one binary in archive")
            payload = archive.read(names[0])
    destination.mkdir(parents=True, exist_ok=True)
    target = destination / binary_name
    target.write_bytes(payload)
    target.chmod(0o755)
    print(f"Verified and installed {name} {spec['version']}")
    return target


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tools", nargs="+")
    parser.add_argument("--destination", type=Path, default=Path(os.getenv("RUNNER_TEMP", ".venv")) / "ci-bin")
    args = parser.parse_args()
    for name in args.tools:
        install(name, args.destination)
    if os.getenv("GITHUB_PATH"):
        with open(os.environ["GITHUB_PATH"], "a", encoding="utf-8") as output:
            output.write(str(args.destination.resolve()) + "\n")


if __name__ == "__main__":
    main()

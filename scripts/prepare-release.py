"""Assemble the five native client archives, the three tray archives, the two
Linux server archives, installers and a SHA-256 manifest."""
from hashlib import sha256
from pathlib import Path
import re
from sys import argv
import tarfile
import zipfile


def main(tag: str, source: Path, dest: Path) -> None:
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        raise SystemExit("Expected a tag of the form vX.Y.Z")
    version = re.search(r'^version = "([^"]+)"$', Path("Cargo.toml").read_text(), re.M)
    if not version or "v" + version[1] != tag:
        raise SystemExit("Tag must match workspace.package.version")

    files = []
    for system in ("linux", "macos", "windows"):
        for arch in (("x86_64",) if system == "windows" else ("x86_64", "arm64")):
            name = f"outpost-{system}-{arch}"
            if system == "windows":
                path = source / name / (name + ".zip")
                with zipfile.ZipFile(path) as archive:
                    if sorted(archive.namelist()) != ["outpost-client.exe", "outpostd.exe"] or archive.testzip():
                        raise SystemExit(f"Invalid package: {path}")
            else:
                path = source / name / (name + ".tar.gz")
                with tarfile.open(path, "r:gz") as archive:
                    if sorted(archive.getnames()) != ["outpost-client", "outpostd"] or not all(
                        m.isfile() and m.size and m.mode & 0o111 for m in archive
                    ):
                        raise SystemExit(f"Invalid package: {path}")
            files.append(path)
    # The tray is a separate archive: released clients update only the two
    # programs above and reject any other member.
    for name in ("outpost-tray-macos-x86_64", "outpost-tray-macos-arm64"):
        path = source / name / (name + ".tar.gz")
        with tarfile.open(path, "r:gz") as archive:
            if archive.getnames() != ["outpost-tray"] or not all(
                m.isfile() and m.size and m.mode & 0o111 for m in archive
            ):
                raise SystemExit(f"Invalid package: {path}")
        files.append(path)
    path = source / "outpost-tray-windows-x86_64" / "outpost-tray-windows-x86_64.zip"
    with zipfile.ZipFile(path) as archive:
        if archive.namelist() != ["outpost-tray.exe"] or archive.testzip():
            raise SystemExit(f"Invalid package: {path}")
    files.append(path)
    server = ["outpost-gateway", "outpost-gateway.service", "outpost-server", "outpost-server.service"]
    for arch in ("x86_64", "arm64"):
        name = f"outpost-server-linux-{arch}"
        path = source / name / (name + ".tar.gz")
        with tarfile.open(path, "r:gz") as archive:
            members = {m.name: m for m in archive}
            if sorted(members) != server or not all(
                m.isfile() and m.size for m in members.values()
            ) or not all(members[n].mode & 0o111 for n in ("outpost-server", "outpost-gateway")):
                raise SystemExit(f"Invalid package: {path}")
        files.append(path)
    # The installers resolve the latest release themselves and carry no version.
    for name in ("install.sh", "install.ps1", "install-server.sh"):
        files.append(Path("web/public") / name)

    dest.mkdir(parents=True, exist_ok=False)
    with (dest / "SHA256SUMS").open("w", encoding="ascii", newline="\n") as manifest:
        for path in files:
            data = path.read_bytes()
            (dest / path.name).write_bytes(data)
            manifest.write(f"{sha256(data).hexdigest()}  {path.name}\n")


if __name__ == "__main__":
    main(argv[1], Path(argv[2]), Path(argv[3]))

#!/usr/bin/env python3
"""Run as the normal macOS user: python3 scripts/m1_sudo.py check|grant|revoke."""
import datetime as dt
import hashlib
import ipaddress
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve()
ROOT = HERE.parents[1]
ROLE = {"darwin": "mac", "linux": "arch"}[sys.platform]
VISUDO = "/usr/sbin/visudo" if ROLE == "mac" else "/usr/bin/visudo"
MARK = "# Managed by Outpost M1 for uid "
UTC = dt.timezone.utc


def run(*args, **kw):
    return subprocess.run(args, check=True, text=True, **kw)


def paths(uid):
    name = f"outpost-m1-{uid}"
    return Path("/opt", name, "client"), Path("/etc/sudoers.d", name)


def policy(uid, ip, digest, now):
    address = str(ipaddress.IPv4Address(ip)).replace(".", "[.]")
    expires = (now + dt.timedelta(hours=12)).strftime("%Y%m%d%H%M%SZ")
    binary, _ = paths(uid)
    return (
        f"{MARK}{uid}\n"
        f"#{uid} ALL=(root) NOTAFTER={expires} NOPASSWD: NOSETENV: "
        f"sha256:{digest} {binary} ^lab-tun {ROLE} {address}:51820 [A-Za-z0-9+/]{{43}}=$\n"
    )


def check_directory(path):
    st = path.lstat()
    if path.is_symlink() or not path.is_dir() or st.st_uid != 0 or st.st_mode & 0o022:
        raise SystemExit(f"Refusing unsafe directory: {path}")


def admin(action, ip, digest):
    # Only invoked once by the administrator. The grant never permits Python,
    # a shell, cargo, install, or this helper to run without authentication.
    uid = int(os.environ["SUDO_UID"])
    if uid <= 0 or os.geteuid() != 0 or action not in ("grant", "revoke"):
        raise SystemExit("Run from a normal user account.")
    os.environ.clear()
    os.environ.update(PATH="/usr/bin:/bin:/usr/sbin:/sbin", LC_ALL="C")
    binary, rule = paths(uid)
    check_directory(rule.parent)
    check_directory(binary.parent.parent)
    if binary.parent.exists():
        check_directory(binary.parent)
    if rule.is_symlink() or (rule.exists() and not rule.read_text().startswith(f"{MARK}{uid}\n")):
        raise SystemExit(f"Refusing unrelated policy: {rule}")
    if action == "revoke":
        if rule.exists():
            rule.unlink()
            binary.unlink(missing_ok=True)
            binary.parent.rmdir()
        print(f"{ROLE}: Outpost grant removed", flush=True)
        return

    if not re.fullmatch("[0-9a-f]{64}", digest):
        raise SystemExit("Invalid build digest")
    if rule.exists() or binary.parent.exists():
        raise SystemExit("Existing Outpost grant or directory. Run revoke before granting again.")
    run(VISUDO, "-c", "-q")
    text = policy(uid, ip, digest, dt.datetime.now(UTC))
    run(VISUDO, "-c", "-f", "-", input=text)
    binary.parent.mkdir(mode=0o755)
    staged = None
    installed = False
    try:
        with (ROOT / "target/debug/outpost-client").open("rb") as src, binary.open("xb") as dst:
            shutil.copyfileobj(src, dst)
        if hashlib.sha256(binary.read_bytes()).hexdigest() != digest:
            raise SystemExit("Client changed during installation")
        binary.chmod(0o755)
        # Files containing a dot are ignored by sudoers.d until publication.
        with tempfile.NamedTemporaryFile(mode="w", dir=rule.parent, prefix=".outpost-",
                                         delete=False) as fp:
            staged = Path(fp.name)
            fp.write(text)
            os.fchmod(fp.fileno(), 0o440)
        os.link(staged, rule)
        installed = True
        result = run(VISUDO, "-c", capture_output=True)
        if rule.name not in result.stdout:
            raise SystemExit(f"{rule} not included by sudoers, rolled back")
    except BaseException:
        if installed:
            rule.unlink()
        binary.unlink(missing_ok=True)
        binary.parent.rmdir()
        raise
    finally:
        if staged:
            staged.unlink(missing_ok=True)
    print(f"{ROLE}: active. UTC expiry and exact command:\n{text}", flush=True)


def on_host(action, ip):
    if os.geteuid() == 0:
        raise SystemExit("Run without sudo. The installer will request it when needed.")
    digest = "-"
    if action != "revoke":
        run("cargo", "build", "--locked", "-p", "outpost-client", cwd=ROOT,
            env={**os.environ, "CARGO_TARGET_DIR": str(ROOT / "target")})
        digest = hashlib.sha256((ROOT / "target/debug/outpost-client").read_bytes()).hexdigest()
        preview = policy(os.getuid(), ip, digest, dt.datetime.now(UTC))
        print(f"{ROLE} preview (UTC)\n{preview}", flush=True)
        run(VISUDO, "-c", "-f", "-", input=preview)
        if action == "check":
            return
    run("/usr/bin/sudo", "-k", "/usr/bin/python3", "-I", str(HERE), "_admin", action, ip, digest)


def arch(action, ip):
    remote = subprocess.check_output(
        ["ssh", "arch", "mktemp -d /tmp/outpost-auth.XXXXXXXX"], text=True
    ).strip()
    if not re.fullmatch(r"/tmp/outpost-auth\.[A-Za-z0-9]{8}", remote):
        raise SystemExit("Unexpected temporary directory")
    try:
        files = [HERE]
        if action != "revoke":
            files += [ROOT / "Cargo.toml", ROOT / "Cargo.lock"]
            files += list(ROOT.glob("crates/*/Cargo.toml"))
            files += list(ROOT.glob("crates/*/src/**/*.rs"))
        with tempfile.TemporaryFile() as buf:
            with tarfile.open(fileobj=buf, mode="w") as archive:
                for file in files:
                    if file.is_symlink():
                        raise SystemExit(f"Refusing symlink: {file}")
                    archive.add(file, arcname=str(file.relative_to(ROOT)), recursive=False)
            buf.seek(0)
            run("ssh", "arch", f"tar -xf - -C {remote}", stdin=buf)
        command = shlex.join(["/usr/bin/python3", "-I", f"{remote}/scripts/{HERE.name}",
                             "_host", action, ip])
        run("ssh", *(["-t"] if action != "check" else []), "arch", command)
    finally:
        run("ssh", "arch", f"rm -rf -- {remote}")


def main(args):
    if args[:1] == ["_admin"]:
        return admin(*args[1:])
    if args[:1] == ["_host"]:
        return on_host(*args[1:])
    if not args or args[0] not in ("check", "grant", "revoke") or args[1:] not in ([], ["mac"], ["arch"]):
        raise SystemExit(f"Usage: {HERE.name} check|grant|revoke [mac|arch]")
    if ROLE != "mac" or os.geteuid() == 0:
        raise SystemExit("Launch on the Mac as your normal user.")
    action = args[0]
    ip = "-"
    if action != "revoke":
        cfg = subprocess.check_output(["ssh", "-G", "vm"], text=True)
        ip = str(ipaddress.IPv4Address(next(s.split()[1] for s in cfg.splitlines()
                                           if s.startswith("hostname "))))
    failed = []
    for name in args[1:] or ["mac", "arch"]:
        try:
            (on_host if name == "mac" else arch)(action, ip)
        except (OSError, subprocess.CalledProcessError) as error:
            failed.append(name)
            print(f"{name}: {error}", file=sys.stderr)
            if action != "revoke":
                break
    if failed:
        raise SystemExit("Failed on " + ", ".join(failed) + ". Check previous output. Use revoke to undo grants.")


if __name__ == "__main__":
    main(sys.argv[1:])

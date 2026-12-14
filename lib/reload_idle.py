"""Local, explicit replacement of an idle, unhealthy Tor's bridge template."""
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import threading
from contextlib import closing

SOCKET = "/run/multitor-reload.sock"
ROOT = Path("/var/lib/multitor")
TEMPLATES = Path(__file__).resolve().parents[1] / "templates" / "tor"
MARKER = b"\n# MultiTor template "
NAME = re.compile(r"[A-Za-z0-9._-]+\.cfg")
MAX_SIZE = 16 << 20


def config_path(port):
    return ROOT / str(port) / f"{port}.torrc"


def template_name(port):
    with config_path(port).open("rb") as source:
        source.seek(max(0, os.fstat(source.fileno()).st_size - 512))
        _, marker, tail = source.read().rpartition(MARKER)
    if not marker:
        raise ValueError
    name = tail.split(b"\n", 1)[0].decode("ascii")
    if not NAME.fullmatch(name):
        raise ValueError
    return name


def stage(path, data):
    metadata = path.stat()
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        try:
            tmp.write(data)
            tmp.flush()
            os.fchown(tmp.fileno(), metadata.st_uid, metadata.st_gid)
            os.fchmod(tmp.fileno(), 0o400)
            os.fsync(tmp.fileno())
            return Path(tmp.name)
        except BaseException:
            os.unlink(tmp.name)
            raise


def reload_template(port, controller, requested):
    path = config_path(port)
    name = requested or template_name(port)
    if not NAME.fullmatch(name):
        return 1
    template = TEMPLATES / name
    if (path.is_symlink() or path.parent.is_symlink() or template.is_symlink()
            or not template.is_file() or template.stat().st_size > MAX_SIZE):
        return 1
    old = path.read_bytes()
    _, marker, tail = old.rpartition(MARKER)
    if not marker:
        return 1
    body = template.read_bytes()
    if MARKER in body:
        return 1
    data = body + marker + name.encode("ascii") + b"\n" + tail.split(b"\n", 1)[1]
    if data == old:
        return 3
    # Authenticate to the specific process, not merely a service on this port.
    expected = (path.parent / f"{port}.pid").read_text().strip()
    if (controller.get_info("process/pid") != expected
            or controller.get_conf("DataDirectory") != str(path.parent)
            or controller.get_info("config-file") != str(path)):
        return 1

    tmp = stage(path, data)
    try:
        stat = path.stat()
        subprocess.run(["tor", "--verify-config", "-f", str(tmp)], check=True,
                       user=stat.st_uid, group=stat.st_gid, extra_groups=[],
                       timeout=15, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        # LOADCONF is synchronous and all-or-nothing. Preserve the previous
        # on-disk config until Tor has actually accepted its replacement.
        controller.load_conf(data.decode())
        try:
            os.replace(tmp, path)
        except OSError:
            controller.load_conf(old.decode())
            raise
        return 0
    finally:
        tmp.unlink(missing_ok=True)


def listen(handle, stopping):
    with closing(socket.socket(socket.AF_UNIX)) as server:
        Path(SOCKET).unlink(missing_ok=True)
        server.bind(SOCKET)
        os.chmod(SOCKET, 0o600)
        server.listen(1)
        server.settimeout(1)
        while not stopping.is_set():
            try:
                client, _ = server.accept()
            except TimeoutError:
                continue
            with client:
                client.settimeout(1)
                try:
                    fields = client.recv(512).decode("ascii").split()
                    if len(fields) not in (1, 2) or not fields[0].isdigit():
                        raise ValueError
                    status = handle(int(fields[0]), fields[1] if len(fields) == 2 else "")
                except Exception:
                    status = 1
                try:
                    client.sendall(str(status).encode())
                except OSError:
                    pass


def start(handle, stopping):
    thread = threading.Thread(target=listen, args=(handle, stopping), daemon=True)
    thread.start()


if __name__ == "__main__":
    if (len(sys.argv) not in (2, 3) or not sys.argv[1].isdigit()
            or (len(sys.argv) == 3 and not NAME.fullmatch(sys.argv[2]))):
        sys.exit("Usage: reload_idle.py PORT [TEMPLATE.cfg]")
    try:
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(45)
            client.connect(SOCKET)
            client.sendall(" ".join(sys.argv[1:]).encode("ascii"))
            sys.exit(int(client.recv(10)))
    except (ValueError, OSError):
        sys.exit(1)

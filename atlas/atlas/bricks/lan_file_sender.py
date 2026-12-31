"""Send one file to a confirmed computer on your local network, with SHA-256 verification.

On the receiving computer: python lan_file_sender.py --receive --host 192.168.1.20
On the sending computer:   python lan_file_sender.py --file notes.txt --host 192.168.1.20
The connection is not encrypted. Use it only on a local network you trust.
"""
import argparse
import hashlib
import ipaddress
import json
import socket
import uuid
from pathlib import Path

# Tweak points
SEND_FILE = "notes.txt"
HOST = ""
PORT = 50505
TIMEOUT_S = 20
MAX_BYTES = 100 * 1024 * 1024
RECEIVE_DIR = "received"


def lan_address(host, port):
    if not host:
        raise ValueError("Choose the local IP address of the other computer.")
    address = ipaddress.ip_address(str(host).strip())
    local = address.is_loopback or address.is_link_local or (
        address.version == 4 and any(
            address in ipaddress.ip_network(net)
            for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
        )
    ) or (
        address.version == 6 and address in ipaddress.ip_network("fc00::/7")
    )
    if not local or address.is_unspecified or address.is_multicast:
        raise ValueError("Only local network IP addresses are allowed.")
    if not 1 <= int(port) <= 65535:
        raise ValueError("Port must be between 1 and 65535.")
    return str(address), int(port)


def confirm_action(expected, confirmed=None):
    if confirmed is not None:
        if str(confirmed).strip() != expected:
            raise PermissionError("Confirmation does not match the chosen host and port.")
        return
    try:
        answer = input(f"Type {expected} to confirm: ").strip()
    except EOFError as exc:
        raise PermissionError("No confirmation received. Transfer cancelled.") from exc
    if answer != expected:
        raise PermissionError("Transfer cancelled.")


def read_line(stream):
    line = stream.readline(8193)
    if not line or len(line) > 8192 or not line.endswith(b"\n"):
        raise ValueError("Invalid transfer message.")
    data = json.loads(line.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Invalid transfer message.")
    return data


def send_file(file_path=SEND_FILE, host=HOST, port=PORT, confirmed=None):
    address, port = lan_address(host, port)
    path = Path(file_path).expanduser()
    if path.is_symlink() or not path.is_file():
        raise FileNotFoundError(f"File not found or is a symbolic link: {path}")
    size = path.stat().st_size
    if size > MAX_BYTES:
        raise ValueError("File is larger than the transfer limit.")
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    expected = digest.hexdigest()
    endpoint = f"{address}:{port}" if ":" not in address else f"[{address}]:{port}"
    print(f"Send {path.name} to {endpoint}")
    confirm_action(endpoint, confirmed)
    with socket.create_connection((address, port), timeout=TIMEOUT_S) as conn:
        conn.settimeout(TIMEOUT_S)
        with conn.makefile("rwb") as stream:
            header = {"name": path.name, "size": size, "sha256": expected}
            stream.write((json.dumps(header) + "\n").encode("utf-8"))
            sent_hash = hashlib.sha256()
            sent = 0
            with path.open("rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    sent += len(chunk)
                    if sent > size:
                        raise OSError("File changed during transfer.")
                    sent_hash.update(chunk)
                    stream.write(chunk)
            stream.flush()
            reply = read_line(stream)
    if sent != size or sent_hash.hexdigest() != expected:
        raise OSError("File changed during transfer.")
    if reply.get("ok") is not True or reply.get("sha256") != expected:
        raise OSError(f"Receiver did not verify the file: {reply.get('error', 'SHA-256 mismatch')}")
    return {"sent": str(path), "host": address, "port": port, "bytes": sent, "sha256": expected, "verified": True}


def receive_file(host=HOST, port=PORT, receive_dir=RECEIVE_DIR, confirmed=None):
    address, port = lan_address(host, port)
    endpoint = f"{address}:{port}" if ":" not in address else f"[{address}]:{port}"
    print(f"Receive one file on {endpoint}")
    confirm_action(endpoint, confirmed)
    directory = Path(receive_dir).expanduser()
    if directory.is_symlink():
        raise ValueError("Receive folder cannot be a symbolic link.")
    directory.mkdir(parents=True, exist_ok=True)
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as server:
        server.settimeout(TIMEOUT_S)
        server.bind((address, port))
        server.listen(1)
        conn, _peer = server.accept()
        with conn:
            conn.settimeout(TIMEOUT_S)
            with conn.makefile("rwb") as stream:
                temporary = directory / f".incoming-{uuid.uuid4().hex}"
                try:
                    header = read_line(stream)
                    name = header.get("name")
                    size = header.get("size")
                    expected = header.get("sha256")
                    if not isinstance(name, str) or not name or name in (".", "..") or any(
                        ch in name for ch in ("/", "\\", ":", "\x00")
                    ) or name.startswith("."):
                        raise ValueError("Invalid file name.")
                    if not isinstance(size, int) or isinstance(size, bool) or size < 0 or size > MAX_BYTES:
                        raise ValueError("Invalid file size.")
                    if not isinstance(expected, str) or len(expected) != 64:
                        raise ValueError("Invalid SHA-256.")
                    target = directory / name
                    if target.exists() or target.is_symlink():
                        raise FileExistsError(f"File already exists: {target}")
                    digest = hashlib.sha256()
                    remaining = size
                    with temporary.open("xb") as fh:
                        while remaining:
                            chunk = stream.read(min(65536, remaining))
                            if not chunk:
                                raise OSError("Transfer ended before the whole file arrived.")
                            digest.update(chunk)
                            fh.write(chunk)
                            remaining -= len(chunk)
                    actual = digest.hexdigest()
                    if actual != expected:
                        raise ValueError("SHA-256 mismatch. File discarded.")
                    with temporary.open("rb") as source, target.open("xb") as dest:
                        for chunk in iter(lambda: source.read(65536), b""):
                            dest.write(chunk)
                    reply = {"ok": True, "sha256": actual}
                    stream.write((json.dumps(reply) + "\n").encode("utf-8"))
                    stream.flush()
                    return {"received": str(target), "bytes": size, "sha256": actual, "verified": True}
                except (OSError, ValueError) as exc:
                    try:
                        stream.write((json.dumps({"ok": False, "error": str(exc)}) + "\n").encode("utf-8"))
                        stream.flush()
                    except OSError:
                        pass
                    raise
                finally:
                    if temporary.exists():
                        temporary.unlink()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Send or receive one file on your local network.")
    parser.add_argument("--file", default=SEND_FILE)
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--receive", action="store_true")
    parser.add_argument("--receive-dir", default=RECEIVE_DIR)
    parser.add_argument("--confirm", default=None, help="Confirmed IP address and port, supplied after user approval.")
    args = parser.parse_args(argv)
    if args.receive:
        result = receive_file(args.host, args.port, args.receive_dir, args.confirm)
    else:
        result = send_file(args.file, args.host, args.port, args.confirm)
    print(json.dumps(result, indent=2))
    return result


if __name__ == "__main__":
    main()

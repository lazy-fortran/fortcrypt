"""Servers for test_tls.f90: servers.py FOLDER, where certificates.py has put its files.

Each case has a port of its own on 127.0.0.1. FOLDER/ports appears last, with a line "name=port" for each. The answer to
"N\n" are N bytes of a pattern, and the answer to "echo N\n" with N bytes behind it are these bytes. Then the server closes.
"""
import pathlib
import socket
import ssl
import subprocess
import sys
import threading

folder = pathlib.Path(sys.argv[1])
ports = {}


def pattern(n):
    return bytes((i * 7 + i // 256) % 256 for i in range(n))


def talk(stream):
    data = b""
    while b"\n" not in data:
        more = stream.recv(65536)
        if not more:
            return
        data += more
    line, rest = data.split(b"\n", 1)
    n = int(line.split()[-1])
    if line.startswith(b"echo"):
        while len(rest) < n:
            rest += stream.recv(65536)
        stream.sendall(rest)
    else:
        stream.sendall(pattern(n))


def serve(name, handle):
    listener = socket.create_server(("127.0.0.1", 0))
    ports[name] = listener.getsockname()[1]

    def one(connection):
        try:
            connection.settimeout(20)
            handle(connection)
        except (OSError, ValueError):       # a client that refuses the server is what most tests want
            pass
        finally:
            connection.close()

    def loop():
        while True:
            threading.Thread(target=one, args=(listener.accept()[0],), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()


def key_of(chain):
    """The key that belongs to the first certificate of the chain."""
    first = (folder / chain).read_text().split("-----END")[0]
    return next(path.with_name(path.name + ".key") for path in folder.glob("*.pem") if path.read_text().startswith(first))


def python_server(name, chain="chain1", version=None, ciphers=None, curve=None, protocols=None, ask=False, cut=False):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(folder / chain, key_of(chain))
    if version:
        context.minimum_version = context.maximum_version = version
    if ciphers:
        context.set_ciphers(ciphers)
    if curve:
        context.set_ecdh_curve(curve)
    if protocols:
        context.set_alpn_protocols(protocols)
    if ask:
        context.load_verify_locations(folder / "root.pem")
        context.verify_mode = ssl.CERT_OPTIONAL

    def handle(connection):
        with context.wrap_socket(connection, server_side=True) as stream:
            talk(stream)
            if not cut:
                stream.unwrap()

    serve(name, handle)


def openssl_server(name, *options, typed=None, chain="chain1"):
    """s_server, behind a socket of this program. With `typed` this is what its user types."""
    def handle(connection):
        with socket.create_server(("127.0.0.1", 0)) as probe:
            port = probe.getsockname()[1]
        words = ["openssl", "s_server", "-accept", f"127.0.0.1:{port}", "-cert", folder / chain, "-cert_chain", folder / chain,
                 "-key", key_of(chain), "-naccept", "1", *options] + ([] if typed else ["-rev"])
        with subprocess.Popen(words, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as run:
            line = b""
            while not line.startswith(b"ACCEPT"):
                line = run.stdout.readline()
                if not line:
                    return
            with socket.create_connection(("127.0.0.1", port)) as inner:
                threading.Thread(target=copy, args=(connection, inner), daemon=True).start()
                if typed:
                    threading.Thread(target=typing, args=(run,), daemon=True).start()
                copy(inner, connection)
            run.kill()

    def typing(run):
        for line in run.stdout:
            if line.startswith(b"CIPHER is") or b"Cipher    :" in line or line.startswith(b"start"):
                break
        for text in typed:
            run.stdin.write(text)
            run.stdin.flush()
            threading.Event().wait(0.2)

    serve(name, handle)


def copy(source, target):
    try:
        while data := source.recv(65536):
            target.sendall(data)
        target.shutdown(socket.SHUT_WR)
    except OSError:
        pass


NEW, OLD = ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_2
python_server("new", version=NEW)
python_server("old", version=OLD)
python_server("old-chacha", version=OLD, ciphers="ECDHE-ECDSA-CHACHA20-POLY1305")
python_server("old-aes128", version=OLD, ciphers="ECDHE-ECDSA-AES128-GCM-SHA256")
python_server("old-aes256", version=OLD, ciphers="ECDHE-ECDSA-AES256-GCM-SHA384")
python_server("old-curve", version=OLD, curve="secp384r1")
python_server("retry-256", version=NEW, curve="prime256v1")
python_server("retry-384", version=NEW, curve="secp384r1")
python_server("protocol", protocols=["http/1.1"])
python_server("old-protocol", version=OLD, protocols=["http/1.1"])
python_server("ask", version=NEW, ask=True)
python_server("old-ask", version=OLD, ask=True)
python_server("cut", version=NEW, cut=True)
python_server("old-cbc", version=OLD, ciphers="ECDHE-ECDSA-AES128-SHA256")
for line in (folder / "cases").read_text().splitlines():
    outcome, host, chain, trusted, title = line.split(" ", 4)
    if host == "site.test":
        for prefix, version in (("", NEW), ("old-", OLD)):
            try:
                python_server(prefix + chain, chain, version)
            except ssl.SSLError as error:       # OpenSSL does not even serve these
                if "TOO_SMALL" not in str(error) and "TOO_WEAK" not in str(error):
                    raise
for number, suite in enumerate(("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256")):
    openssl_server(f"suite{number}", "-tls1_3", "-ciphersuites", suite)
openssl_server("keys", "-tls1_3", typed=[b"K\n", b"one\n", b"k\n", b"two\n", b"K\n", b"three\n"])
openssl_server("stateless", "-tls1_3", "-stateless")
serve("text", lambda connection: connection.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n"))
serve("silent", lambda connection: threading.Event().wait(5))
(folder / "ports.new").write_text("".join(f"{name}={port}\n" for name, port in ports.items()))
(folder / "ports.new").rename(folder / "ports")
threading.Event().wait()

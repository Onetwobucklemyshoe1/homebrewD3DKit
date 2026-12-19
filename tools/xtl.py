#!/usr/bin/env python3
"""xtl.py -- the host side of the console's outbound channel.

Two jobs on one port, because the console shell's reply path loses replies from a session the host
did not just open:

  PULL <name>   the console asks for a file; the host serves PAYLOAD bytes and half-closes, then
                reads one status line from the console and logs it.
  anything else the console pushes a report; the host logs every line until the peer closes.

    python xtl.py --port 9009 --payload D:\\xsec\\xcube\\build\\xprobe.exe --log D:\\xsec\\xcube\\xtl.log
"""
import argparse
import os
import socket
import sys
import threading
import time

LOCK = threading.Lock()
LOG_PATH = "D:\\xsec\\xcube\\xtl.log"
PAYLOAD_DIR = "D:\\xsec\\xcube\\build"
PULLED_DIR = "D:\\xsec\\xcube\\pulled"


def log(msg):
    line = "%s %s" % (time.strftime("%H:%M:%S"), msg)
    with LOCK:
        print(line, flush=True)
        try:
            with open(LOG_PATH, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError:
            pass


def read_line(conn, timeout=10.0):
    conn.settimeout(timeout)
    data = b""
    while not data.endswith(b"\n") and len(data) < 4096:
        try:
            chunk = conn.recv(1)
        except socket.timeout:
            break
        except OSError:
            break
        if not chunk:
            break
        data += chunk
    return data.decode("utf-8", "replace").strip()


def handle(conn, addr):
    try:
        head = read_line(conn, 10.0)
        log("accept %s:%d head=%r" % (addr[0], addr[1], head[:80]))
        if head.upper().startswith("PULL"):
            name = head[4:].strip() or "xprobe.exe"
            path = PAYLOAD_DIR + "\\" + name
            try:
                data = open(path, "rb").read()
            except OSError as exc:
                log("  no payload %s (%s)" % (path, exc))
                conn.close()
                return
            conn.sendall(data)
            try:
                conn.shutdown(socket.SHUT_WR)
            except OSError:
                pass
            status = read_line(conn, 20.0)
            log("  served %s (%d bytes); console says %r" % (name, len(data), status[:200]))
            return
        if head.upper().startswith("FILE"):
            parts = head.split()
            name = parts[1] if len(parts) > 1 else "dump.bin"
            want = int(parts[2]) if len(parts) > 2 else -1
            name = name.replace("\\", "_").replace("/", "_")
            body = b""
            conn.settimeout(20.0)
            while want < 0 or len(body) < want:
                try:
                    chunk = conn.recv(65536)
                except socket.timeout:
                    break
                except OSError:
                    break
                if not chunk:
                    break
                body += chunk
            try:
                os.makedirs(PULLED_DIR, exist_ok=True)
                with open(PULLED_DIR + "\\" + name, "wb") as fh:
                    fh.write(body)
            except OSError as exc:
                log("  cannot save %s: %s" % (name, exc))
            log("  file %s: %d bytes (wanted %d)" % (name, len(body), want))
            return

        if head.upper().startswith("PUSH"):
            name = head[4:].strip() or "report.txt"
            name = name.replace("\\", "_").replace("/", "_")
            body = b""
            conn.settimeout(10.0)
            while len(body) < (4 << 20):
                try:
                    chunk = conn.recv(65536)
                except socket.timeout:
                    break
                except OSError:
                    break
                if not chunk:
                    break
                body += chunk
            try:
                os.makedirs(PULLED_DIR, exist_ok=True)
                with open(PULLED_DIR + "\\" + name, "wb") as fh:
                    fh.write(body)
            except OSError as exc:
                log("  cannot save %s: %s" % (name, exc))
            log("  pushed %s (%d bytes)" % (name, len(body)))
            for line in body.decode("utf-8", "replace").splitlines()[:400]:
                log("  | " + line)
            return

        # An unstructured report: everything until the peer closes.
        buf = head + "\n"
        conn.settimeout(5.0)
        while len(buf) < (1 << 20):
            try:
                chunk = conn.recv(65536)
            except socket.timeout:
                break
            except OSError:
                break
            if not chunk:
                break
            buf += chunk.decode("utf-8", "replace")
        for line in buf.splitlines():
            log("  | " + line)
    except OSError as exc:
        log("accept %s: %s" % (addr[0], exc))
    finally:
        try:
            conn.close()
        except OSError:
            pass


def main():
    global LOG_PATH, PAYLOAD_DIR
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=9009)
    ap.add_argument("--payload", default="D:\\xsec\\xcube\\build")
    ap.add_argument("--log", default="D:\\xsec\\xcube\\xtl.log")
    args = ap.parse_args()
    LOG_PATH = args.log
    PAYLOAD_DIR = args.payload

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", args.port))
    srv.listen(8)
    log("listening on 0.0.0.0:%d payload=%s" % (args.port, PAYLOAD_DIR))
    while True:
        conn, addr = srv.accept()
        threading.Thread(target=handle, args=(conn, addr), daemon=True).start()


if __name__ == "__main__":
    sys.exit(main())

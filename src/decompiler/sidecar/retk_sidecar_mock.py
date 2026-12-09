#!/usr/bin/env python3
"""Minimal JSONL protocol mock for RETK's decompiler sidecar.

This process does not analyse binaries and never executes code from them.
It exists so the native client can be integration-tested without Ghidra:
it answers the ADR-0001 v1 methods and declines decompilation honestly with
RETK_E_NOT_FOUND. Replace it with the PyGhidra sidecar for real use.

Transport: AF_UNIX stream socket, one JSON object per line, mode 0600.
"""

import argparse
import json
import os
import socket
import sys

MAX_LINE = 8 * 1024 * 1024


def reply(request_id, result=None, error=None):
    message = {"v": 1, "id": request_id}
    if error is not None:
        message["error"] = error
    else:
        message["result"] = result
    return json.dumps(message, separators=(",", ":")).encode("utf-8") + b"\n"


def handle(request):
    request_id = request.get("id")
    method = request.get("method")
    if method == "session.open":
        return reply(request_id, {
            "session_id": "mock",
            "ghidra_version": "protocol-mock",
            "jdk": "none",
        })
    if method == "capabilities":
        return reply(request_id, {
            "methods": ["session.open", "capabilities", "decompile.function",
                        "cancel", "session.close"],
            "version": 1,
            "limits": {"max_line": MAX_LINE},
        })
    if method == "decompile.function":
        return reply(request_id, error={
            "code": "RETK_E_NOT_FOUND",
            "message": "no pseudocode: protocol mock sidecar",
        })
    if method in ("cancel", "session.close"):
        return reply(request_id, {"ok": True})
    return reply(request_id, error={
        "code": "RETK_E_UNSUPPORTED",
        "message": "unknown method",
    })


def serve(path):
    old_umask = os.umask(0o177)
    try:
        if os.path.exists(path):
            os.unlink(path)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(path)
        os.chmod(path, 0o600)
        listener.listen(1)
    finally:
        os.umask(old_umask)

    with listener:
        connection, _ = listener.accept()
        with connection:
            buffer = b""
            while True:
                chunk = connection.recv(65536)
                if not chunk:
                    break
                buffer += chunk
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    if len(line) > MAX_LINE:
                        connection.sendall(reply(None, error={
                            "code": "RETK_E_IO",
                            "message": "line too large",
                        }))
                        return
                    try:
                        request = json.loads(line.decode("utf-8"))
                        response = handle(request)
                    except (ValueError, UnicodeDecodeError):
                        response = reply(None, error={
                            "code": "RETK_E_FORMAT",
                            "message": "invalid JSON",
                        })
                    connection.sendall(response)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--socket", required=True)
    args = parser.parse_args()
    try:
        serve(args.socket)
    except OSError as error:
        print("sidecar: %s" % error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

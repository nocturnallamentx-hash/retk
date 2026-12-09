#!/usr/bin/env python3
import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile

MAX_LINE = 8 * 1024 * 1024
DEFAULT_TIMEOUT = 300
MAX_OUTPUT = 1024 * 1024
DEFAULT_OUTPUT = MAX_OUTPUT


def reply(request_id, result=None, error=None):
    message = {"v": 1, "id": request_id}
    if error is None:
        message["result"] = result
    else:
        message["error"] = error
    return (json.dumps(message, separators=(",", ":")) + "\n").encode("utf-8")


def failure(code, message):
    return {"code": code, "message": message}


def parse_range(value):
    if value is None:
        return None, None
    if not isinstance(value, dict):
        return None, failure("RETK_E_INVALID_ARGUMENT", "range must be an object")
    start = value.get("start")
    end = value.get("end")
    if not isinstance(start, str) or not isinstance(end, str):
        return None, failure(
            "RETK_E_INVALID_ARGUMENT", "range start and end must be strings"
        )
    try:
        start_value = int(start, 16)
        end_value = int(end, 16)
    except ValueError:
        return None, failure("RETK_E_INVALID_ARGUMENT", "range is not hexadecimal")
    if start_value >= end_value:
        return None, failure("RETK_E_INVALID_ARGUMENT", "range end must exceed start")
    if end_value - start_value > 0x10000000:
        return None, failure("RETK_E_INVALID_ARGUMENT", "range exceeds 256 MiB")
    return (start, end), None


def decompile(binary, address, selected_range, command, timeout, output_limit):
    if not isinstance(binary, str) or not os.path.isfile(binary):
        return None, failure("RETK_E_NOT_FOUND", "binary path does not exist")
    if not isinstance(address, str):
        return None, failure("RETK_E_INVALID_ARGUMENT", "address must be a string")
    try:
        int(address, 16)
    except ValueError:
        return None, failure("RETK_E_INVALID_ARGUMENT", "address is not hexadecimal")
    parsed_range, error = parse_range(selected_range)
    if error is not None:
        return None, error
    with tempfile.TemporaryDirectory(prefix="retk-retdec-") as directory:
        output = os.path.join(directory, "decompiled.c")
        argv = [command, "-s", "--cleanup"]
        if parsed_range is not None:
            argv.extend(
                [
                    "--select-ranges",
                    "%s-%s" % (parsed_range[0], parsed_range[1]),
                ]
            )
        argv.extend(["-o", output, binary])
        try:
            completed = subprocess.run(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
                check=False,
            )
        except FileNotFoundError:
            return None, failure("RETK_E_UNSUPPORTED", "retdec-decompiler was not found")
        except subprocess.TimeoutExpired:
            return None, failure("RETK_E_TIMEOUT", "RetDec exceeded the sidecar timeout")
        if completed.returncode != 0:
            detail = completed.stderr.decode("utf-8", "replace").strip()
            if len(detail) > 1024:
                detail = detail[:1024]
            return None, failure(
                "RETK_E_IO",
                "RetDec failed with exit code %d: %s"
                % (completed.returncode, detail),
            )
        if not os.path.isfile(output):
            return None, failure("RETK_E_FORMAT", "RetDec did not produce C output")
        size = os.path.getsize(output)
        if size == 0 or size > output_limit:
            return None, failure("RETK_E_IO", "RetDec output exceeds sidecar limit")
        with open(output, "rb") as stream:
            pseudocode = stream.read(output_limit + 1).decode("utf-8", "replace")
        if len(pseudocode.encode("utf-8")) > output_limit:
            return None, failure("RETK_E_IO", "RetDec output exceeds sidecar limit")
    result = {
        "pseudocode": pseudocode,
        "name": "",
        "engine": "retdec-range" if parsed_range is not None else "retdec-whole-file",
        "confidence": 0.4 if parsed_range is not None else 0.25,
        "address": address,
    }
    if parsed_range is not None:
        result["range"] = {"start": parsed_range[0], "end": parsed_range[1]}
    return result, None


def handle(request, command, timeout, output_limit):
    request_id = request.get("id")
    method = request.get("method")
    params = request.get("params") or {}
    if method == "session.open":
        return reply(
            request_id,
            {
                "session_id": "retdec",
                "ghidra_version": "retdec",
                "engine": "retdec",
            },
        )
    if method == "capabilities":
        return reply(
            request_id,
            {
                "methods": [
                    "session.open",
                    "capabilities",
                    "decompile.function",
                    "cancel",
                    "session.close",
                ],
                "version": 1,
                "limits": {"max_line": MAX_LINE, "max_output": output_limit},
            },
        )
    if method == "decompile.function":
        result, error = decompile(
            params.get("binary"),
            params.get("address"),
            params.get("range"),
            command,
            timeout,
            output_limit,
        )
        if error is not None:
            return reply(request_id, error=error)
        return reply(request_id, result=result)
    if method in ("cancel", "session.close"):
        return reply(request_id, {"ok": True})
    return reply(
        request_id,
        error=failure("RETK_E_UNSUPPORTED", "unknown method"),
    )


def serve(path, command, timeout, output_limit):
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
                    return
                buffer += chunk
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    if len(line) > MAX_LINE:
                        connection.sendall(
                            reply(None, error=failure("RETK_E_IO", "line too large"))
                        )
                        return
                    try:
                        request = json.loads(line.decode("utf-8"))
                        response = handle(request, command, timeout, output_limit)
                    except (ValueError, UnicodeDecodeError):
                        response = reply(
                            None,
                            error=failure("RETK_E_FORMAT", "invalid JSON"),
                        )
                    connection.sendall(response)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--socket", required=True)
    parser.add_argument("--retdec", default="retdec-decompiler")
    parser.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT)
    parser.add_argument("--max-output", type=int, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    if args.timeout <= 0 or args.timeout > 86400:
        parser.error("--timeout must be between 1 and 86400")
    if args.max_output <= 0 or args.max_output > MAX_OUTPUT:
        parser.error("--max-output must be between 1 and 1048576")
    try:
        serve(args.socket, args.retdec, args.timeout, args.max_output)
    except OSError as error:
        print("sidecar: %s" % error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

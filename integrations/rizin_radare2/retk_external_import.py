import argparse
import hashlib
import json
import os
import re
import subprocess
import tempfile
import threading
from pathlib import Path


MAX_JSON_BYTES = 64 * 1024 * 1024
MAX_STDERR_BYTES = 1024 * 1024
ENGINE_COMMANDS = {
    "rizin": "rizin",
    "radare2": "radare2",
}


class ToolFailure(RuntimeError):
    pass


def read_stream(stream, destination, limit, overflow, process):
    while True:
        chunk = stream.read(65536)
        if not chunk:
            return
        remaining = limit - len(destination)
        if remaining > 0:
            destination.extend(chunk[:remaining])
        if len(chunk) > remaining and not overflow.is_set():
            overflow.set()
            process.kill()


def run_process(arguments, timeout_seconds, stdout_limit, stderr_limit):
    creation_flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    try:
        process = subprocess.Popen(
            arguments,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            creationflags=creation_flags,
        )
    except OSError as error:
        raise ToolFailure("could not start %s: %s" % (arguments[0], error))

    stdout_data = bytearray()
    stderr_data = bytearray()
    stdout_overflow = threading.Event()
    stderr_overflow = threading.Event()
    stdout_thread = threading.Thread(
        target=read_stream,
        args=(process.stdout, stdout_data, stdout_limit, stdout_overflow, process),
    )
    stderr_thread = threading.Thread(
        target=read_stream,
        args=(process.stderr, stderr_data, stderr_limit, stderr_overflow, process),
    )
    stdout_thread.start()
    stderr_thread.start()

    try:
        return_code = process.wait(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        stdout_thread.join()
        stderr_thread.join()
        raise ToolFailure("command timed out after %d seconds" % timeout_seconds)

    stdout_thread.join()
    stderr_thread.join()

    if stdout_overflow.is_set():
        raise ToolFailure("command output exceeded the configured byte limit")
    if return_code != 0:
        detail = stderr_data.decode("utf-8", errors="replace").strip()
        if not detail:
            detail = "exit code %d" % return_code
        raise ToolFailure("command failed: %s" % detail)

    return (
        stdout_data.decode("utf-8-sig", errors="replace"),
        stderr_data.decode("utf-8", errors="replace"),
        stderr_overflow.is_set(),
    )


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def parse_json_output(output, command):
    text = output.strip()
    if not text:
        raise ToolFailure("%s produced no JSON output" % command)
    try:
        return json.loads(text)
    except json.JSONDecodeError as error:
        raise ToolFailure(
            "%s produced invalid JSON at line %d column %d"
            % (command, error.lineno, error.colno)
        )


def maybe_integer(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError:
            return None
    return None


def run_engine_command(executable, binary, command, allow_strings,
                       timeout_seconds, output_limit):
    arguments = [executable, "-q", "-N"]
    if not allow_strings:
        arguments.append("-z")
    arguments.extend(["-c", command, str(binary)])
    output, _, _ = run_process(
        arguments,
        timeout_seconds,
        output_limit,
        MAX_STDERR_BYTES,
    )
    return parse_json_output(output, command)


def run_version(executable, timeout_seconds):
    output, _, _ = run_process(
        [executable, "-v"],
        timeout_seconds,
        1024 * 1024,
        MAX_STDERR_BYTES,
    )
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if not lines:
        raise ToolFailure("could not read the external tool version")
    version = lines[0]
    commit_match = re.search(r"commit:\s*([0-9a-fA-F]{7,40})", output)
    return {"version": version, "commit": commit_match.group(1) if commit_match else None}


def limited_records(value, maximum, normalize):
    if not isinstance(value, list):
        raise ToolFailure("expected a JSON array from the external tool")
    records = value[:maximum]
    return {
        "count_reported": len(value),
        "count_included": len(records),
        "truncated": len(value) > maximum,
        "items": [normalize(item) for item in records],
    }


def normalize_section(item):
    return {
        "name": item.get("name"),
        "virtual_address": maybe_integer(item.get("vaddr")),
        "file_offset": maybe_integer(item.get("paddr")),
        "virtual_size": maybe_integer(item.get("vsize")),
        "file_size": maybe_integer(item.get("size")),
        "permissions": item.get("perm"),
        "raw": item,
    }


def normalize_symbol(item):
    return {
        "name": item.get("realname") or item.get("name"),
        "address": maybe_integer(item.get("vaddr")),
        "file_offset": maybe_integer(item.get("paddr")),
        "size": maybe_integer(item.get("size")),
        "kind": item.get("type"),
        "is_imported": bool(item.get("is_imported", False)),
        "library": item.get("lib"),
        "raw": item,
    }


def normalize_string(item):
    return {
        "address": maybe_integer(item.get("vaddr")),
        "file_offset": maybe_integer(item.get("paddr")),
        "size": maybe_integer(item.get("size")),
        "encoding": item.get("type"),
        "section": item.get("section"),
        "value": item.get("string"),
        "raw": item,
    }


def normalize_function(item):
    address = item.get("offset", item.get("addr"))
    return {
        "name": item.get("name"),
        "entry_address": maybe_integer(address),
        "size": maybe_integer(item.get("size")),
        "raw": item,
    }


def atomic_write_json(path, value):
    temporary_name = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=str(path.parent),
            prefix="." + path.name + ".",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temporary_name = stream.name
            json.dump(value, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_name, path)
    except Exception:
        if temporary_name is not None:
            try:
                os.unlink(temporary_name)
            except FileNotFoundError:
                pass
        raise


def build_report(args, executable, binary, output):
    digest_before = sha256_file(binary)
    size_bytes = binary.stat().st_size
    version = run_version(executable, args.timeout_seconds)
    include_strings = args.include_strings
    include_functions = args.analyze
    commands = {
        "info": run_engine_command(
            executable, binary, "ij", False,
            args.timeout_seconds, MAX_JSON_BYTES,
        ),
        "sections": run_engine_command(
            executable, binary, "iSj", False,
            args.timeout_seconds, MAX_JSON_BYTES,
        ),
        "symbols": run_engine_command(
            executable, binary, "isj", False,
            args.timeout_seconds, MAX_JSON_BYTES,
        ),
    }
    if include_strings:
        commands["strings"] = run_engine_command(
            executable, binary, "izj", True,
            args.timeout_seconds, MAX_JSON_BYTES,
        )
    if include_functions:
        commands["functions"] = run_engine_command(
            executable, binary, "aa;aflj", False,
            args.timeout_seconds, MAX_JSON_BYTES,
        )

    digest_after = sha256_file(binary)
    if digest_before != digest_after:
        raise ToolFailure("binary changed while the import was running")

    external = {
        "engine": args.engine,
        "tool_path": str(Path(executable).resolve()),
        "tool_version": version,
        "analysis_enabled": include_functions,
        "string_scan_enabled": include_strings,
        "metadata": commands["info"],
        "sections": limited_records(commands["sections"], args.max_items, normalize_section),
        "symbols": limited_records(commands["symbols"], args.max_items, normalize_symbol),
    }
    if include_strings:
        external["strings"] = limited_records(
            commands["strings"], args.max_items, normalize_string
        )
    if include_functions:
        external["functions"] = limited_records(
            commands["functions"], args.max_items, normalize_function
        )

    return {
        "schema_version": "retk.external-analysis.bundle.v1",
        "binary": {
            "name": binary.name,
            "sha256": digest_after,
            "size_bytes": size_bytes,
        },
        "external_analysis": external,
        "output": str(output),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--engine", choices=tuple(ENGINE_COMMANDS), required=True)
    parser.add_argument("--tool")
    parser.add_argument("--binary", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--include-strings", action="store_true")
    parser.add_argument("--analyze", action="store_true")
    parser.add_argument("--max-items", type=int, default=100000)
    parser.add_argument("--timeout-seconds", type=int, default=120)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()

    if args.max_items < 1 or args.max_items > 1000000:
        raise ValueError("--max-items must be between 1 and 1000000")
    if args.timeout_seconds < 1 or args.timeout_seconds > 3600:
        raise ValueError("--timeout-seconds must be between 1 and 3600")

    binary = Path(args.binary).resolve(strict=True)
    if not binary.is_file():
        raise ValueError("binary path is not a file")
    output = Path(args.output).resolve()
    if output == binary:
        raise ValueError("output path must be different from the input binary")
    if output.exists() and not args.force:
        raise FileExistsError("output already exists; use --force to replace it")
    output.parent.mkdir(parents=True, exist_ok=True)

    executable = args.tool or ENGINE_COMMANDS[args.engine]
    report = build_report(args, executable, binary, output)
    atomic_write_json(output, report)
    print(str(output))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, ToolFailure, json.JSONDecodeError) as error:
        raise SystemExit("retk-external-import: %s" % error)

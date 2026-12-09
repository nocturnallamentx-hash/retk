import argparse
import hashlib
import json
import os
import tempfile
from pathlib import Path


MAX_REPORT_BYTES = 64 * 1024 * 1024


def read_json(path):
    file_path = Path(path)
    size = file_path.stat().st_size
    if size > MAX_REPORT_BYTES:
        raise ValueError("report exceeds the 64 MiB limit: %s" % file_path)
    with file_path.open("r", encoding="utf-8") as stream:
        value = json.load(stream)
    if not isinstance(value, dict):
        raise ValueError("report root must be a JSON object: %s" % file_path)
    return value


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        while True:
            block = stream.read(1024 * 1024)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def parse_hex(value):
    if not isinstance(value, str):
        return None
    try:
        return int(value, 16)
    except ValueError:
        return None


def correlate(retk_report, ghidra_report):
    if retk_report is None:
        return []
    retk_functions = retk_report.get("functions")
    ghidra_functions = ghidra_report.get("functions")
    if not isinstance(retk_functions, list) or not isinstance(ghidra_functions, list):
        return []

    ghidra_by_address = {}
    for index, function in enumerate(ghidra_functions):
        if not isinstance(function, dict):
            continue
        address = parse_hex(function.get("entry_offset"))
        if address is not None:
            ghidra_by_address.setdefault(address, []).append(index)

    matches = []
    for function in retk_functions:
        if not isinstance(function, dict):
            continue
        address = parse_hex(function.get("start"))
        indexes = ghidra_by_address.get(address, [])
        if address is None or len(indexes) != 1:
            continue
        matches.append({
            "address": "0x%x" % address,
            "retk_function_id": function.get("id"),
            "ghidra_function_index": indexes[0],
        })
    return matches


def validate_ghidra_report(report, digest, size_bytes):
    if report.get("schema_version") != "retk.ghidra.export.v1":
        raise ValueError("unsupported Ghidra report schema_version")
    binary = report.get("binary")
    if not isinstance(binary, dict) or binary.get("sha256") != digest:
        raise ValueError("Ghidra report SHA-256 does not match the supplied binary")
    if binary.get("size_bytes") != size_bytes:
        raise ValueError("Ghidra report size does not match the supplied binary")
    functions = report.get("functions")
    if not isinstance(functions, list):
        raise ValueError("Ghidra report functions must be an array")


def atomic_write_json(path, value):
    output = Path(path).absolute()
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary_name = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=str(output.parent),
            prefix="." + output.name + ".",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temporary_name = stream.name
            json.dump(value, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_name, output)
    except Exception:
        if temporary_name is not None:
            try:
                os.unlink(temporary_name)
            except FileNotFoundError:
                pass
        raise


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    parser.add_argument("--ghidra-report", required=True)
    parser.add_argument("--retk-report")
    parser.add_argument("--output", required=True)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()

    binary_path = Path(args.binary).resolve(strict=True)
    if not binary_path.is_file():
        raise ValueError("binary path is not a file")
    ghidra_path = Path(args.ghidra_report).resolve(strict=True)
    retk_path = Path(args.retk_report).resolve(strict=True) if args.retk_report else None
    output_path = Path(args.output).resolve()
    source_paths = [binary_path, ghidra_path]
    if retk_path is not None:
        source_paths.append(retk_path)
    if output_path in source_paths:
        raise ValueError("output path must be different from all input paths")
    if output_path.exists() and not args.force:
        raise FileExistsError("output already exists; use --force to replace it")
    digest = sha256_file(binary_path)
    size_bytes = binary_path.stat().st_size
    ghidra_report = read_json(ghidra_path)
    validate_ghidra_report(ghidra_report, digest, size_bytes)
    retk_report = read_json(retk_path) if retk_path is not None else None
    if retk_report is not None and not isinstance(retk_report.get("functions"), list):
        raise ValueError("RETK report functions must be an array")

    bundle = {
        "schema_version": "retk.analysis.bundle.v1",
        "binary": {
            "name": binary_path.name,
            "sha256": digest,
            "size_bytes": size_bytes,
        },
        "retk": retk_report,
        "ghidra": ghidra_report,
        "correlation": {
            "method": "exact_numeric_entry_address",
            "matches": correlate(retk_report, ghidra_report),
        },
    }
    atomic_write_json(output_path, bundle)
    print(str(output_path))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, json.JSONDecodeError) as error:
        raise SystemExit("retk-ghidra-merge: %s" % error)

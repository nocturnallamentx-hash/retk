#!/usr/bin/env python3
import argparse
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path


MAX_ITEMS = 1000000


def value_of(obj, name, default=None):
    if obj is None:
        return default
    try:
        value = getattr(obj, name)
    except (AttributeError, RuntimeError):
        return default
    if callable(value):
        try:
            return value()
        except (TypeError, RuntimeError):
            return default
    return value


def integer(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def text(value):
    if value is None:
        return None
    if isinstance(value, (str, int, float, bool)):
        return str(value)
    return str(value)


def enum_name(value):
    name = text(value)
    if name is None:
        return None
    return name.rsplit(".", 1)[-1]


def architecture_name(value):
    name = enum_name(value)
    if name is None:
        return None
    return {
        "AMD64": "x86_64",
        "I386": "x86",
        "AARCH64": "aarch64",
        "ARM64": "aarch64",
        "ARM": "arm",
    }.get(name.upper(), name.lower())


def endian_name(value):
    name = text(value)
    if name is None:
        return None
    upper = name.upper()
    if "LSB" in upper or "LITTLE" in upper:
        return "little"
    if "MSB" in upper or "BIG" in upper:
        return "big"
    return name


def collection(obj, name):
    value = value_of(obj, name, ())
    if value is None:
        return []
    try:
        return list(value)
    except TypeError:
        return []


def limited(items, maximum, normalize):
    included = items[:maximum]
    return {
        "count_reported": len(items),
        "count_included": len(included),
        "truncated": len(items) > maximum,
        "items": [normalize(item) for item in included],
    }


def normalize_section(item):
    section_size = integer(value_of(item, "size"))
    return {
        "name": text(value_of(item, "name")),
        "virtual_address": integer(
            value_of(item, "virtual_address", value_of(item, "rva"))
        ),
        "file_offset": integer(value_of(item, "offset")),
        "virtual_size": integer(
            value_of(item, "virtual_size", section_size)
        ),
        "file_size": integer(
            value_of(item, "original_size", section_size)
        ),
        "flags": text(
            value_of(
                item,
                "flags",
                value_of(item, "characteristics", value_of(item, "permissions")),
            )
        ),
    }


def normalize_symbol(item, kind=None, module=None):
    return {
        "name": text(value_of(item, "name")),
        "address": integer(
            value_of(item, "value", value_of(item, "virtual_address"))
        ),
        "size": integer(value_of(item, "size")),
        "kind": kind or text(value_of(item, "type")),
        "binding": text(value_of(item, "binding")),
        "module": module,
    }


def normalize_import(item, module):
    return {
        "module": module,
        "name": text(value_of(item, "name")),
        "address": integer(
            value_of(item, "iat_address", value_of(item, "address"))
        ),
        "ordinal": integer(value_of(item, "ordinal")),
    }


def normalize_string(item):
    return {
        "value": text(value_of(item, "string", value_of(item, "value"))),
        "file_offset": integer(value_of(item, "offset")),
        "address": integer(
            value_of(item, "virtual_address", value_of(item, "rva"))
        ),
        "size": integer(value_of(item, "size")),
    }


def normalize_function(item):
    return {
        "name": text(value_of(item, "name")),
        "entry_address": integer(
            value_of(item, "address", value_of(item, "virtual_address"))
        ),
        "size": integer(value_of(item, "size")),
    }


def image_list(parsed):
    if isinstance(parsed, (list, tuple)):
        return list(parsed)
    binaries = value_of(parsed, "binaries")
    if binaries is not None:
        try:
            return list(binaries)
        except TypeError:
            pass
    return [parsed]


def image_report(image, include_strings, include_functions, maximum):
    header = value_of(image, "header")
    imports = []
    for library in collection(image, "imports"):
        module = text(value_of(library, "name"))
        entries = collection(library, "entries")
        if not entries:
            entries = [library]
        imports.extend(normalize_import(entry, module) for entry in entries)
    symbols = [normalize_symbol(item) for item in collection(image, "symbols")]
    exports = [
        normalize_symbol(item, "export")
        for item in collection(image, "exported_functions")
    ]
    result = {
        "format": enum_name(value_of(image, "format", type(image).__name__)),
        "architecture": architecture_name(
            value_of(header, "machine_type", value_of(header, "machine"))
        ),
        "endianness": endian_name(
            value_of(header, "endianness", value_of(header, "identity_data"))
        ),
        "entrypoint": integer(value_of(image, "entrypoint")),
        "imagebase": integer(value_of(image, "imagebase")),
        "metadata": {
            "file_type": enum_name(value_of(header, "file_type")),
            "object_type": type(image).__name__,
        },
        "sections": limited(collection(image, "sections"), maximum,
                             normalize_section),
        "symbols": limited(symbols + exports, maximum, lambda item: item),
        "imports": {
            "count_reported": len(imports),
            "count_included": min(len(imports), maximum),
            "truncated": len(imports) > maximum,
            "items": imports[:maximum],
        },
    }
    if include_strings:
        result["strings"] = limited(
            collection(image, "strings"), maximum, normalize_string
        )
    if include_functions:
        result["functions"] = limited(
            collection(image, "functions"), maximum, normalize_function
        )
    return result


def sha256_file(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                return digest.hexdigest()
            digest.update(chunk)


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


def build_report(binary, include_strings, include_functions, maximum):
    try:
        import lief
    except ImportError as error:
        raise RuntimeError("Python module 'lief' is not installed") from error
    digest_before = sha256_file(binary)
    parsed = lief.parse(str(binary))
    if parsed is None:
        raise RuntimeError("LIEF could not parse the input binary")
    images = image_list(parsed)
    if not images:
        raise RuntimeError("LIEF returned no binary image")
    report = {
        "schema_version": "retk.external-analysis.bundle.v1",
        "binary": {
            "name": binary.name,
            "sha256": digest_before,
            "size_bytes": binary.stat().st_size,
        },
        "external_analysis": {
            "engine": "lief",
            "tool_version": text(value_of(lief, "__version__")),
            "analysis_enabled": include_functions,
            "string_scan_enabled": include_strings,
            "images": [
                image_report(image, include_strings, include_functions, maximum)
                for image in images
            ],
        },
    }
    digest_after = sha256_file(binary)
    if digest_before != digest_after:
        raise RuntimeError("binary changed while LIEF was running")
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--include-strings", action="store_true")
    parser.add_argument("--include-functions", action="store_true")
    parser.add_argument("--max-items", type=int, default=100000)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    if args.max_items < 1 or args.max_items > MAX_ITEMS:
        raise ValueError("--max-items must be between 1 and 1000000")
    binary = Path(args.binary).resolve(strict=True)
    if not binary.is_file():
        raise ValueError("binary path is not a file")
    output = Path(args.output).resolve()
    if output == binary:
        raise ValueError("output path must be different from the input binary")
    if output.exists() and not args.force:
        raise FileExistsError("output already exists; use --force to replace it")
    output.parent.mkdir(parents=True, exist_ok=True)
    report = build_report(
        binary, args.include_strings, args.include_functions, args.max_items
    )
    atomic_write_json(output, report)
    print(str(output))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, TypeError) as error:
        raise SystemExit("retk-lief-import: %s" % error)

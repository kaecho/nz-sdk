#!/usr/bin/env python3
"""Regenerate Python gRPC/Protobuf stubs from ../../proto/nezha.proto.

Always invokes ``python -m grpc_tools.protoc`` (never system ``/usr/bin/protoc``),
emits ``.pyi`` type stubs, and applies cross-version runtime compatibility fixups:
- Rewrites ``nezha_pb2`` import in ``nezha_pb2_grpc.py`` to a package-relative import.
- Strips the strict ``ValidateProtobufRuntimeVersion`` guard from ``nezha_pb2.py`` so
  the pure ``descriptor_pool`` + ``_builder`` stubs work cleanly across ``protobuf``
  4.25.x, 5.x, 6.x, and 7.x (e.g. Google Colab).
- Pins ``GRPC_GENERATED_VERSION = '1.63.0'`` in ``nezha_pb2_grpc.py`` (the version that
  introduced ``_registered_method=True``) so the stubs work across ``grpcio>=1.63.0``.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

MIN_GRPC_VERSION = "1.60.0"


def _patch_pb2(pb2_file: Path) -> None:
    text = pb2_file.read_text(encoding="utf-8")
    # Remove runtime_version import
    patched = re.sub(
        r"^from google\.protobuf import runtime_version as _runtime_version\n",
        "",
        text,
        flags=re.MULTILINE,
    )
    # Remove ValidateProtobufRuntimeVersion(...) call block
    patched = re.sub(
        r"^_runtime_version\.ValidateProtobufRuntimeVersion\([^)]*\)\n",
        "",
        patched,
        flags=re.MULTILINE | re.DOTALL,
    )
    if "ValidateProtobufRuntimeVersion" in patched or "_runtime_version" in patched:
        raise RuntimeError("failed to strip ValidateProtobufRuntimeVersion from nezha_pb2.py")
    pb2_file.write_text(patched, encoding="utf-8")


def _patch_pb2_grpc(grpc_file: Path) -> None:
    text = grpc_file.read_text(encoding="utf-8")
    fixed = re.sub(
        r"^import nezha_pb2 as nezha__pb2$",
        "from . import nezha_pb2 as nezha__pb2",
        text,
        flags=re.MULTILINE,
    )
    if "from . import nezha_pb2 as nezha__pb2" not in fixed:
        raise RuntimeError("failed to patch relative import in nezha_pb2_grpc.py")

    fixed, count = re.subn(
        r"^GRPC_GENERATED_VERSION = '[^']+'$",
        f"GRPC_GENERATED_VERSION = '{MIN_GRPC_VERSION}'",
        fixed,
        flags=re.MULTILINE,
    )
    if count != 1:
        raise RuntimeError("failed to patch GRPC_GENERATED_VERSION in nezha_pb2_grpc.py")

    # grpcio < 1.63 lacks grpc._utilities.first_version_is_lower; allow >= 1.60 gracefully
    fixed = fixed.replace(
        "except ImportError:\n    _version_not_supported = True",
        "except ImportError:\n    _version_not_supported = False",
    )

    # Strip _registered_method=True (introduced in grpcio 1.63) for broad grpcio>=1.60 compat
    fixed = re.sub(r",\n[ \t]*_registered_method=True\)", ")", fixed)
    if "_registered_method=True" in fixed:
        raise RuntimeError("failed to strip _registered_method=True from nezha_pb2_grpc.py")

    # Guard server.add_registered_method_handlers (introduced in grpcio 1.64)
    fixed, handler_count = re.subn(
        r"^    (server\.add_registered_method_handlers\([^\n]+\))$",
        r"    if hasattr(server, 'add_registered_method_handlers'):\n        \1",
        fixed,
        flags=re.MULTILINE,
    )
    if handler_count != 1:
        raise RuntimeError("failed to guard add_registered_method_handlers in nezha_pb2_grpc.py")

    grpc_file.write_text(fixed, encoding="utf-8")


def main() -> int:
    python_dir = Path(__file__).resolve().parents[1]
    repo_root = python_dir.parent
    proto_dir = repo_root / "proto"
    proto_file = proto_dir / "nezha.proto"
    out_dir = python_dir / "src" / "nz_sdk" / "_proto"

    if not proto_file.is_file():
        print(f"ERROR: proto file not found: {proto_file}", file=sys.stderr)
        return 1

    out_dir.mkdir(parents=True, exist_ok=True)

    cmd = [
        sys.executable,
        "-m",
        "grpc_tools.protoc",
        f"-I{proto_dir}",
        f"--python_out={out_dir}",
        f"--pyi_out={out_dir}",
        f"--grpc_python_out={out_dir}",
        str(proto_file),
    ]
    print("Running:", " ".join(cmd))
    subprocess.run(cmd, check=True)

    _patch_pb2(out_dir / "nezha_pb2.py")
    _patch_pb2_grpc(out_dir / "nezha_pb2_grpc.py")

    init_file = out_dir / "__init__.py"
    init_file.write_text(
        '"""Generated protobuf and gRPC stubs for proto/nezha.proto."""\n\n'
        "from . import nezha_pb2, nezha_pb2_grpc\n\n"
        '__all__ = ["nezha_pb2", "nezha_pb2_grpc"]\n',
        encoding="utf-8",
    )

    print(f"Generated stubs successfully in {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

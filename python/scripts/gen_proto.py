#!/usr/bin/env python3
"""Regenerate Python gRPC/Protobuf stubs from ../../proto/nezha.proto.

Always invokes ``python -m grpc_tools.protoc`` (never system ``/usr/bin/protoc``)
to guarantee gencode matches the installed ``protobuf`` runtime, emits ``.pyi``
type stubs, and rewrites the absolute ``nezha_pb2`` import inside
``nezha_pb2_grpc.py`` to a package-relative import.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path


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

    grpc_file = out_dir / "nezha_pb2_grpc.py"
    text = grpc_file.read_text(encoding="utf-8")
    fixed = re.sub(
        r"^import nezha_pb2 as nezha__pb2$",
        "from . import nezha_pb2 as nezha__pb2",
        text,
        flags=re.MULTILINE,
    )
    if fixed == text and "from . import nezha_pb2 as nezha__pb2" not in text:
        print("ERROR: failed to patch relative import in nezha_pb2_grpc.py", file=sys.stderr)
        return 1
    grpc_file.write_text(fixed, encoding="utf-8")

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

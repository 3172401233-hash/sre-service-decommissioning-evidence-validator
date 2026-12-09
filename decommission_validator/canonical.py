"""确定性的规范化 JSON 与指纹计算。

计划指纹必须在不同进程、不同运行之间保持稳定，因此所有参与指纹的
结构都经过排序键、紧凑分隔符和可复现的默认值处理。
"""

from __future__ import annotations

import hashlib
import json
from typing import Any


def _default(value: Any) -> Any:
    if hasattr(value, "to_dict"):
        return value.to_dict()
    if isinstance(value, (set, frozenset, tuple)):
        return sorted(value, key=repr)
    raise TypeError(f"对象不可规范化序列化: {type(value)!r}")


def canonical_json(obj: Any) -> str:
    """返回稳定的 canonical JSON 字符串（键排序、无空白、ensure_ascii）。"""
    return json.dumps(
        obj,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        default=_default,
    )


def content_fingerprint(obj: Any) -> str:
    """对任意可规范化内容计算 SHA-256 指纹（十六进制）。"""
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()

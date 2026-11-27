"""规范化编码与摘要。

所有签名、密钥封装的 AAD、名单哈希都基于同一套规范化规则，
避免字段顺序或空白差异导致核验失败。
"""
from __future__ import annotations

import base64
import hashlib
import json
from typing import Any


def canonical(obj: Any) -> bytes:
    """返回确定性的 UTF-8 字节表示。"""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def digest(obj: Any) -> str:
    """对规范化字节取 SHA-256，返回十六进制字符串。"""
    return hashlib.sha256(canonical(obj)).hexdigest()


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))

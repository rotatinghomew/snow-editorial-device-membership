"""编辑室加密交稿演练系统。

模块划分：

- canonical：规范化 JSON 与摘要
- identity：编辑室 CA、设备凭证、人员账号证明
- crypto：AEAD、ECDH 密钥封装、签名原语
- roster：从合作方来件构建带时间语义的授权名单
- envelope：发布信封、历史补封的构建与核验
- relay：只交接封装对象的中转端
- archive：素材台的受理、发布、历史授权与审计台账
- editor：编辑电脑端的本地稿库、交稿、同步领稿与续编
- scenario：把 data/observations.jsonl 的合成场景接入整套流程
"""

__all__ = [
    "canonical",
    "identity",
    "crypto",
    "roster",
    "envelope",
    "relay",
    "archive",
    "editor",
    "scenario",
]

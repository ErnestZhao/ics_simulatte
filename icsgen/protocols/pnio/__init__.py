"""PROFINET IO 协议族（西门子）—— 跑在**以太网二层**上（EtherType 0x8892）。

本包按层拆：`rt.py` 是 RT 层（frameID + RTCPDU，循环数据），`dcp.py` 是 DCP 层
（发现/命名），`rpc.py` 是 RPC/CM 层（UDP 34964 上的 DCE/RPC + NDR + AR/IOCR 块）。

⚠️ PROFINET **不是** TCP 流 —— 它跑在二层，帧的边界由以太网决定。
"""

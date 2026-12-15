"""IR 中间表示: 五工具互转的枢纽。

所有 reader 产出 IRDatabase, 所有 writer 消费 IRDatabase。
协议降级发生在 writer 端: reader 保留全部协议与字段, 不支持的协议由
writer 决定跳过并记录到 Report。
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field

# IR 支持的协议全集 (各工具 reader/writer 自行映射, 不认识的协议记 skip)
PROTOCOLS = {"ssh", "rdp", "vnc", "telnet", "serial", "local", "mosh",
             "ftp", "db", "spice", "et", "adb"}


@dataclass
class IRProxy:
    scheme: str          # socks5 / http
    host: str
    port: int
    username: str = ""
    password: str = ""
    password_available: bool = False


@dataclass
class IRTunnel:
    kind: str            # local / remote / dynamic
    bind_addr: str = "127.0.0.1"
    bind_port: int = 0
    host: str = ""       # local/remote 必填, dynamic 为空
    host_port: int = 0
    name: str = ""
    auto_start: bool = True

    def valid(self) -> bool:
        if self.bind_port <= 0:
            return False
        if self.kind == "dynamic":
            return True
        return bool(self.host) and self.host_port > 0


@dataclass
class IRConnection:
    id: str
    name: str
    protocol: str        # 见 PROTOCOLS
    host: str = ""
    port: int = 0
    username: str = ""
    auth_type: str = "password"   # password / key / agent / keyboard-interactive / none
    password: str = ""            # 可得明文; 不可得为 ""
    password_available: bool = False
    key_path: str = ""
    key_content: str = ""         # 内联私钥材料 (可导出为文件)
    domain: str = ""
    group: str = ""
    notes: str = ""
    tags: list[str] = field(default_factory=list)
    color: str = ""
    proxy: IRProxy | None = None
    tunnels: list[IRTunnel] = field(default_factory=list)
    jump_ref: str = ""            # 引用另一条 IR 连接 id (ssh 跳板)
    # 协议专属 blob: 键随源工具 (如 rdp_network/encoding/term_type),
    # writer 只取自己认识的键, 不认识的写入 notes/丢弃
    options: dict = field(default_factory=dict)
    source_tool: str = ""


@dataclass
class Report:
    """迁移过程的结构化报告。"""
    items: list[tuple[str, str]] = field(default_factory=list)

    def ok(self, msg: str) -> None:
        self.items.append(("ok", msg))

    def warn(self, msg: str) -> None:
        self.items.append(("warn", msg))

    def skip(self, msg: str) -> None:
        self.items.append(("skip", msg))

    def info(self, msg: str) -> None:
        self.items.append(("info", msg))

    def dump(self) -> str:
        return "\n".join(f"  {t.upper():4s} {m}" for t, m in self.items)


@dataclass
class IRDatabase:
    connections: list[IRConnection] = field(default_factory=list)
    report: Report = field(default_factory=Report)

    def add(self, conn: IRConnection) -> None:
        if not conn.id:
            conn.id = str(uuid.uuid4())
        conn.source_tool = conn.source_tool or "?"
        self.connections.append(conn)

    def group_names(self) -> list[str]:
        return sorted({c.group for c in self.connections if c.group})

"""uniTerm (Go) reader/writer: <UserConfigDir>/uniTerm/connections.json 明文 JSON。

格式依据 uniterm/backend/session/session.go (ConnectionConfig / ConnectionStoreData)、
backend/store/connection_store.go。密码为明文 JSON 字段。
"""

from __future__ import annotations

import json
import uuid
from pathlib import Path

from ir import IRConnection, IRDatabase, IRProxy

UNITERM_AUTH = {"password": "password", "key": "key", "publickey": "key",
                "agent": "agent", "keyboard-interactive": "keyboard-interactive"}
IR_AUTH_TO_UNITERM = {"password": "password", "key": "key", "agent": "agent",
                      "keyboard-interactive": "password"}


def _auth_type_from_uniterm(v: str) -> str:
    return UNITERM_AUTH.get((v or "password").lower(), "password")


def read_uniterm(path: str | Path) -> IRDatabase:
    """path = connections.json 或其所在目录。"""
    db = IRDatabase()
    rep = db.report
    p = Path(path)
    if p.is_dir():
        p = p / "connections.json"
    if not p.is_file():
        raise FileNotFoundError(f"找不到 {p}")
    doc = json.loads(p.read_text(encoding="utf-8"))
    groups = {g.get("id"): g.get("name", "") for g in doc.get("groups", [])}

    for c in doc.get("connections", []):
        cid = c.get("id") or ""
        name = c.get("name") or c.get("host") or cid
        ctype = (c.get("type") or "ssh").lower()
        if ctype not in ("ssh", "rdp", "vnc", "telnet", "serial", "local",
                         "mosh", "ftp", "db"):
            rep.skip(f"[{name}] uniTerm 类型 {ctype} 不识别, 跳过")
            continue
        gid = c.get("groupId")
        proxy = None
        # uniTerm 连接级代理为独立 ProxyStore; connections.json 内无代理字段
        conn = IRConnection(
            id=cid,
            name=name,
            protocol=ctype,
            host=c.get("host", ""),
            port=int(c.get("port", 0) or 0),
            username=c.get("user", ""),
            auth_type=_auth_type_from_uniterm(c.get("authType", "password")),
            password=c.get("password", "") or "",
            password_available=bool(c.get("password")),
            key_path=c.get("keyPath", "") or "",
            group=groups.get(gid, "") if gid else "",
            options={
                "rdp_width": c.get("rdpFixedWidth", 0),
                "rdp_height": c.get("rdpFixedHeight", 0),
                "rdp_smart_sizing": bool(c.get("rdpSmartSizing")),
                "shell_path": c.get("shellPath", ""),
                "db_type": c.get("dbType", ""),
                "db_name": c.get("dbName", ""),
                "post_login_script": c.get("postLoginScript", ""),
                "tunnel_ssh_conn_id": c.get("tunnelSSHConnId", ""),
                "ftp_encryption": c.get("ftpEncryption", ""),
                "ftp_passive": c.get("ftpPassive", True),
                "ftp_encoding": c.get("ftpEncoding", ""),
            },
            source_tool="uniterm",
        )
        if conn.protocol == "ssh" and conn.options["tunnel_ssh_conn_id"]:
            rep.warn(f"[{name}] uniTerm 经 SSH 隧道连接 (tunnelSSHConnId), 转换为跳板需在目标工具手工核对")
            conn.jump_ref = conn.options["tunnel_ssh_conn_id"]
        db.add(conn)
        rep.ok(f"[{name}] uniTerm {ctype} 会话已读入")
    return db


def write_uniterm(db: IRDatabase, output: str | Path) -> Path:
    """产出 uniTerm connections.json。支持 ssh/rdp/vnc/telnet/serial/local/mosh/ftp/db。"""
    rep = db.report
    connections: list[dict] = []
    groups: list[dict] = []
    group_ids: dict[str, str] = {}
    for c in db.connections:
        gid = None
        if c.group:
            gid = group_ids.get(c.group)
            if gid is None:
                gid = str(uuid.uuid4())
                group_ids[c.group] = gid
                groups.append({"id": gid, "name": c.group})
        auth_type = IR_AUTH_TO_UNITERM.get(c.auth_type, "password")
        if c.auth_type not in IR_AUTH_TO_UNITERM:
            rep.warn(f"[{c.name}] 认证类型 {c.auth_type} 无 uniTerm 对应, 按 password 处理")
        elif c.auth_type == "keyboard-interactive":
            rep.warn(f"[{c.name}] keyboard-interactive 按 password 处理")
        u: dict = {
            "id": c.id,
            "name": c.name,
            "type": c.protocol,
            "host": c.host,
            "port": c.port,
            "user": c.username,
            "authType": auth_type,
        }
        if c.password:
            u["password"] = c.password
        if c.key_path:
            u["keyPath"] = c.key_path
        if c.key_content:
            rep.warn(f"[{c.name}] 内联私钥无 uniTerm 字段, 请先导出为文件再设置 keyPath")
        if gid:
            u["groupId"] = gid
        if c.protocol == "rdp":
            w, h = c.options.get("rdp_width") or 0, c.options.get("rdp_height") or 0
            if w:
                u["rdpFixedWidth"] = int(w)
            if h:
                u["rdpFixedHeight"] = int(h)
            if c.options.get("rdp_smart_sizing"):
                u["rdpSmartSizing"] = True
            if c.domain:
                base_user = c.username.rsplit("\\", 1)[-1]
                u["user"] = f"{c.domain}\\{base_user}"
        if c.protocol == "local" and c.options.get("shell_path"):
            u["shellPath"] = c.options["shell_path"]
        if c.protocol == "db":
            if c.options.get("db_type"):
                u["dbType"] = c.options["db_type"]
            if c.options.get("db_name"):
                u["dbName"] = c.options["db_name"]
        if c.protocol == "ssh" and c.options.get("post_login_script"):
            u["postLoginScript"] = c.options["post_login_script"]
        if c.protocol == "ftp":
            if c.options.get("ftp_encryption"):
                u["ftpEncryption"] = c.options["ftp_encryption"]
            u["ftpPassive"] = bool(c.options.get("ftp_passive", True))
            if c.options.get("ftp_encoding"):
                u["ftpEncoding"] = c.options["ftp_encoding"]
        if c.proxy:
            rep.warn(f"[{c.name}] uniTerm connections.json 无代理字段, 代理未迁移")
        if c.jump_ref and c.protocol == "ssh":
            u["tunnelSSHConnId"] = c.jump_ref
        if c.notes:
            rep.warn(f"[{c.name}] uniTerm 无备注字段, 备注未迁移")
        connections.append(u)
        rep.ok(f"[{c.name}] -> uniTerm {c.protocol} {u['host']}:{u['port']}")

    # tunnelSSHConnId 悬空校验
    all_ids = {c.id for c in db.connections}
    for c, u in zip(db.connections, connections):
        if "tunnelSSHConnId" in u and u["tunnelSSHConnId"] not in all_ids:
            rep.warn(f"[{c.name}] 跳板 {u['tunnelSSHConnId']} 不在输出集合, 已丢弃 tunnelSSHConnId")
            del u["tunnelSSHConnId"]

    out_path = Path(output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    import os as _os
    import stat as _stat
    fd = _os.open(out_path, _os.O_WRONLY | _os.O_CREAT | _os.O_TRUNC, _stat.S_IRUSR | _stat.S_IWUSR)
    with _os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps({"groups": groups, "connections": connections},
                            indent=2, ensure_ascii=False) + "\n")
    return out_path

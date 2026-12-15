"""NyaTerm reader (只读): .nyaterm/nyaterm.redb 或便携快照 zip。

格式依据 nyaterm crates:
  nyaterm-store/src/storage/mod.rs     (表: connections/groups/credentials/tunnels/proxies)
  nyaterm-core/src/models/connection.rs (ConnectionType: serde tag "type", snake_case
       变体 ssh/mosh/et/telnet/serial/rdp/spice/vnc/ftp/adb/local_terminal)
  nyaterm-core/src/models/sessions.rs   (SavedConnection: id/name/config(flatten)/
       group_id/description/auth; ConnectionAuth.mode + password(透明字符串)/password_id/key_id)
  nyaterm-core/src/secret.rs            (SecretString serde 透明 -> redb 内为 JSON 字符串)

只读: 不向 NyaTerm 写入 (redb 写入需实现其加密信封, 风险高)。
凭据表密码如被主密码加密则无法导出, 标记 password_available=False。
"""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import redb_reader
from ir import IRConnection, IRDatabase

SUPPORTED_TYPES = {"ssh", "mosh", "et", "telnet", "local_terminal"}
KNOWN_TYPES = SUPPORTED_TYPES | {"rdp", "vnc", "serial", "spice", "ftp", "adb"}


def _extract_redb(path: Path) -> bytes:
    """直接读 .redb; 若是 zip 便携快照则解包取 redb payload。"""
    data = path.read_bytes()
    if data[:9] == redb_reader.REDB_MAGIC:
        return data
    if data[:2] == b"PK":
        with zipfile.ZipFile(path) as zf:
            for name in zf.namelist():
                with zf.open(name) as fh:
                    head = fh.read(9)
                    if head == redb_reader.REDB_MAGIC:
                        return zf.read(name)
        raise ValueError("zip 快照内未找到 redb payload (加密快照不受支持, 请用 GUI 导出未加密版本)")
    raise ValueError(f"不是 nyaterm.redb / 便携快照 zip: {path}")


def read_nyaterm(path: str | Path) -> IRDatabase:
    db = IRDatabase()
    rep = db.report
    p = Path(path)
    if p.is_dir():
        p = p / "nyaterm.redb"
    if not p.is_file():
        raise FileNotFoundError(f"找不到 {p}")
    payload = _extract_redb(p)
    rf = redb_reader.RedbFile.from_bytes(payload)
    tables = rf.tables()
    groups = {}
    for k, v in rf.iter_table("groups"):
        try:
            doc = json.loads(v)
            groups[doc.get("id") or k.decode("utf-8", "replace")] = doc.get("name", "")
        except Exception:
            pass
    creds = {}
    for k, v in rf.iter_table("credentials"):
        try:
            doc = json.loads(v)
            creds[doc.get("id") or k.decode("utf-8", "replace")] = doc
        except Exception:
            pass

    count = 0
    for k, v in rf.iter_table("connections"):
        if not k.decode("utf-8", "replace").startswith("connections/"):
            continue
        try:
            doc = json.loads(v)
        except Exception:
            rep.warn(f"连接记录 {k!r} JSON 损坏, 跳过")
            continue
        conn = _conn_from_doc(doc, groups, creds, rep)
        if conn is None:
            continue
        db.add(conn)
        count += 1
    rep.info(f"NyaTerm: 读取 {count} 条连接, 表清单 {tables}")
    return db

def _conn_from_doc(doc: dict, groups: dict, creds: dict, rep) -> IRConnection | None:
    ctype = doc.get("type", "")
    name = doc.get("name", "")
    if ctype == "local_terminal":
        host, port, username = "", 0, ""
    elif ctype in KNOWN_TYPES:
        host = doc.get("host", "")
        try:
            port = int(doc.get("port", 0) or 0)
        except (TypeError, ValueError):
            rep.warn(f"[{name}] 端口非法 ({doc.get('port')!r}), 按 0 处理")
            port = 0
        username = doc.get("username", "")
    else:
        rep.skip(f"[{name}] NyaTerm 类型 {ctype} 不识别, 跳过")
        return None
    if ctype in ("mosh", "et"):
        rep.info(f"[{name}] NyaTerm {ctype} 按 SSH (host/port/username) 迁移, mosh/et 专属设置丢失")

    auth = doc.get("auth") or {}
    pw = ""
    key_path = ""
    auth_type = "password"
    mode = (auth.get("mode") or "password").lower()
    if mode in ("key", "publickey", "ssh_key"):
        auth_type = "key"
        key_id = auth.get("key_id")
        if key_id and key_id in creds:
            key_path = creds[key_id].get("path", "") or key_path
    elif mode == "keyboard_interactive":
        auth_type = "keyboard-interactive"
    elif mode in ("none", "agent"):
        auth_type = mode
    inline_pw = auth.get("password") or ""
    if inline_pw:
        pw = inline_pw
    else:
        pid = auth.get("account_id") or auth.get("password_id")
        if pid and pid in creds:
            pw = creds[pid].get("password", "") or ""
            if creds[pid].get("encrypted"):
                pw = ""
        if not pw and pid:
            rep.info(f"[{name}] 引用凭据 {pid} 不在库内或已加密, 密码不可迁移")

    conn = IRConnection(
        id=doc.get("id") or "",
        name=name,
        protocol="ssh" if ctype in ("mosh", "et") else ctype.replace("local_terminal", "local"),
        host=host,
        port=port,
        username=username,
        auth_type=auth_type,
        password=pw,
        password_available=bool(pw),
        key_path=key_path,
        group=groups.get(doc.get("group_id"), "") or "",
        notes=doc.get("description", "") or "",
        tags=list(doc.get("tags", []) or []),
        options={
            "encoding": doc.get("encoding", ""),
            "x11": bool(doc.get("x11_forwarding")),
            "ssh_compatibility_mode": bool(doc.get("ssh_compatibility_mode")),
            "shell_path": doc.get("shell_path", ""),
            "shell_args": doc.get("shell_args", ""),
        },
        source_tool="nyaterm",
    )
    return conn

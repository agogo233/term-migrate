"""NyaTerm 读写: 读 .nyaterm/nyaterm.redb 或便携快照 zip; 写官方 session-import JSON。

格式依据 nyaterm crates:
  nyaterm-store/src/storage/session_import.rs   (commit_session_import: 准备好的
       连接落库, id 全部重映射 uuid, 凭据入加密 vault)
  nyaterm-core/src/session_import/nyaterm_json.rs (NyatermJsonImportFile v1:
       passwords/ssh_keys/groups/sessions; auth 仅 mode=password|key, key 只能
       key_ref 引用 ssh_keys[] 条目, 无 agent mode)
  nyaterm-core/src/models/connection.rs (ConnectionType: serde tag "type", snake_case
       变体 ssh/mosh/et/telnet/serial/rdp/spice/vnc/ftp/adb/local_terminal)
  nyaterm-core/src/models/sessions.rs   (SavedConnection: id/name/config(flatten)/
       group_id/description/auth; ConnectionAuth.mode + password(透明字符串)/password_id/key_id)
  nyaterm-core/src/secret.rs            (SecretString serde 透明 -> redb 内为 JSON 字符串)

写端产出官方迁移 JSON (docs-site/static/examples/session-import-sample.json), 不直写
redb (其带 CRC/版本/独占锁, 风险高); 导入: NyaTerm 连接页 -> 导入 -> 选择此 JSON。
读端凭据表密码如被主密码加密则无法导出, 标记 password_available=False。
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
            kd = creds[key_id]
            key_path = kd.get("path", "") or key_path
            if kd.get("encrypted"):
                rep.info(f"[{name}] 引用密钥 {key_id} 的口令被主密码加密, 口令不可迁移")
            else:
                pw = kd.get("passphrase", "") or ""   # IR 约定: key 认证时 password=口令
        elif key_id:
            rep.info(f"[{name}] 引用密钥 {key_id} 不在凭据表内, 口令不可迁移")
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


# ---------------------------------------------------------------- 写入

NYATERM_TYPES = {"ssh": "ssh", "telnet": "telnet", "serial": "serial",
                 "local": "local_terminal"}
DEFAULT_PORTS_N = {"ssh": 22, "telnet": 23, "serial": 115200}


def write_nyaterm(db: IRDatabase, output: str | Path) -> Path:
    """产出 NyaTerm 官方 session-import JSON v1 (GUI 内导入, 不直写 redb)。

    支持 ssh/telnet/serial/local; 密码内联 (auth.mode=password), 私钥提取到
    ssh_keys[] 按 key_ref 引用 (格式限制: auth 无内联私钥字段), passphrase 随条目;
    agent 无对应 auth mode, 留空由导入端手动选择。
    """
    rep = db.report
    p = Path(output)
    plan = [c for c in db.connections if c.protocol in NYATERM_TYPES]
    skipped_unsupported = 0
    for c in db.connections:
        if c.protocol not in NYATERM_TYPES:
            rep.skip(f"[{c.name}] 协议 {c.protocol} 无 NyaTerm 导入类型"
                     " (官方格式仅收 ssh/telnet/serial/local), 导入后需在 NyaTerm 手工创建")
            skipped_unsupported += 1
            continue
        if c.proxy or c.tunnels or c.jump_ref:
            rep.warn(f"[{c.name}] 代理/隧道/跳板不迁移")

    groups = [{"path": [g]} for g in db.group_names()]

    # 私钥按材料去重 -> ssh_keys[] 条目 (ref 重复会被 NyaTerm 导入端拒绝)
    keys: list[dict] = []
    key_refs: dict[str, tuple[str, dict]] = {}   # 材料指纹 -> (ref, 条目)
    key_cache: dict[str, str] = {}  # key_path -> PEM 内容
    sessions: list[dict] = []
    for c in plan:
        # NyaTerm 导入端 required_string 强校验: 一条坏记录会拒收整个文件
        if not c.name or (c.protocol in ("ssh", "telnet") and not c.host):
            rep.skip(f"[{c.name}] 会话缺名称或主机地址, 不迁移")
            continue
        s: dict = {"name": c.name, "type": NYATERM_TYPES[c.protocol]}
        if c.group:
            s["group_path"] = [c.group]
        if c.notes:
            s["description"] = c.notes
        if c.tags:
            s["tags"] = list(c.tags)
        if c.protocol == "serial":
            s["port_name"] = c.host
            s["baud_rate"] = c.port or DEFAULT_PORTS_N["serial"]
        elif c.protocol == "local":
            if c.options.get("shell_path"):
                s["shell_path"] = c.options["shell_path"]
                if c.options.get("shell_args"):
                    s["shell_args"] = c.options["shell_args"]
                sessions.append(s)
            else:
                rep.skip(f"[{c.name}] 本地会话无 shell_path, 不迁移"
                         " (NyaTerm 导入端必填)")
            continue
        else:  # ssh / telnet
            s["host"] = c.host
            s["port"] = c.port or DEFAULT_PORTS_N[c.protocol]
            # 缺省走导入端默认 (ssh "root"); 空串会被 required_string 拒收
            if c.username:
                s["username"] = c.username
        auth = _session_auth(c, key_refs, keys, key_cache, rep)
        if auth:
            s["auth"] = auth
        sessions.append(s)

    doc = {"version": 1, "passwords": [], "ssh_keys": keys,
           "groups": groups, "sessions": sessions}
    p.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n",
                 encoding="utf-8")
    summary = f"NyaTerm: 导出 {len(sessions)} 条会话, 私钥 {len(keys)} 条 -> {p}"
    if skipped_unsupported:
        summary += f"; 另 {skipped_unsupported} 条协议无导入类型, 需导入后手工创建"
    rep.info(summary)
    return p


def _session_auth(c: IRConnection, key_refs: dict[str, tuple[str, dict]],
                  keys: list[dict], key_cache: dict[str, str], rep) -> dict | None:
    """IR 认证 -> session auth; 无凭据可携带时返回 None。"""
    if c.auth_type == "key":
        material = c.key_content
        if not material and c.key_path:
            material = key_cache.get(c.key_path, "")
            if c.key_path not in key_cache:
                try:
                    material = Path(c.key_path).read_text(encoding="utf-8")
                except (OSError, UnicodeDecodeError):
                    material = ""
                key_cache[c.key_path] = material
        if not material:
            rep.warn(f"[{c.name}] 私钥不可得 (内联为空且 key_path 无法读取),"
                     " 导入后手动配置")
            return None
        ref = key_refs.get(material)
        if ref is None:
            ref = f"key-{len(keys) + 1}"
            entry: dict = {"ref": ref, "name": f"{c.name} key",
                           "private_key": material}
            if c.password:
                entry["passphrase"] = c.password
            keys.append(entry)
            key_refs[material] = (ref, entry)
        else:
            ref, entry = key_refs[material]
            if (entry.get("passphrase") or "") != c.password:
                rep.warn(f"[{c.name}] 同私钥已有不同口令条目, 以先出现者为准")
        return {"mode": "key", "key_ref": ref}
    if c.auth_type == "agent":
        rep.warn(f"[{c.name}] agent 认证无导入字段, 导入后手动选择 agent")
        return None
    if c.password:
        if c.auth_type == "keyboard-interactive":
            rep.warn(f"[{c.name}] keyboard-interactive 按 password 导入")
        return {"mode": "password", "password": c.password}
    return None

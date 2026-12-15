"""OxideTerm reader/writer。

reader 支持两种来源:
  connections.json  明文信封 (密码在 keystore/secrets 中, 不在此文件, 无法迁移)
  .oxide 档案包     GUI 导出 (勾选"包含已保存的服务器密码"), 需导出口令

writer 产出 connections.json (增量合并, 按 id 去重) + secrets_import.json
(SSH 密码注入清单, 可经 oxideterm CLI 导入)。

格式依据 oxideterm crates/oxideterm-connections (types.rs / encrypted_config.rs /
oxide_file/) 与 oxideterm-cli/src/secrets.rs。
"""

from __future__ import annotations

import base64
import json
import os
import struct
import uuid
from datetime import datetime, timezone
from pathlib import Path

from ir import IRConnection, IRDatabase, IRProxy, IRTunnel

OXIDE_CONNECTIONS_VERSION = 1
OXIDE_MAGIC = b"OXIDE"
OXIDE_PREFIX_LEN = 21 + 32 + 12  # header + salt + nonce = 65
OXIDE_TAG_LEN = 16
OXIDE_PURPOSE_ARCHIVE = 1
OXIDE_LOCAL_KEY_FLAG = 0x0100
OXIDE_KDF_PARAMS = {
    0: (262144, 4, 4),
    1: (262144, 4, 4),
    2: (524288, 6, 4),
}

OXA_ENCODING_TO_HUMAN = {
    "utf-8": "UTF-8", "gbk": "GBK", "gb18030": "GB18030", "big5": "Big5",
    "shift_jis": "Shift_JIS", "euc-jp": "EUC-JP", "euc-kr": "EUC-KR",
    "windows-1252": "Windows-1252",
}
HUMAN_ENCODING_TO_OXA = {v: k for k, v in OXA_ENCODING_TO_HUMAN.items() if v != "UTF-8"}
OXA_RDP_NETWORK = {"automatic": "auto", "lan": "lan", "broadband": "broadband-high",
                   "low-bandwidth": "broadband-low"}


def default_oxideterm_dir() -> Path:
    if os.name == "nt":
        return Path(os.environ["APPDATA"]) / "OxideTerm"
    return Path.home() / ".oxideterm"


def _now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# ---------------------------------------------------------------- .oxide 容器

def _argon2_key(passphrase: str, salt: bytes, kdf_version: int) -> bytes:
    import argon2
    m, t, p = OXIDE_KDF_PARAMS[kdf_version]
    return argon2.low_level.hash_secret_raw(
        passphrase.encode("utf-8"), salt, time_cost=t, memory_cost=m,
        parallelism=p, hash_len=32, type=argon2.low_level.Type.ID, version=0x13)


def decode_oxide(path: Path, passphrase: str) -> dict:
    """解码 .oxide 容器, 返回 EncryptedPayload dict (v2 当前 / v1 legacy)。"""
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    import msgpack

    data = path.read_bytes()
    if len(data) < OXIDE_PREFIX_LEN + OXIDE_TAG_LEN or data[:5] != OXIDE_MAGIC:
        raise ValueError(f"不是 .oxide 文件 (缺 OXIDE magic): {path}")
    version, flags, mlen, cdlen = struct.unpack_from("<IIII", data, 5)
    kdf = flags & 0xFF
    unknown = flags & ~0x00FF
    if unknown & OXIDE_LOCAL_KEY_FLAG:
        raise ValueError("本地副本 (LOCAL_KEY_FLAG), 非可迁移的档案包")
    if unknown:
        raise ValueError(f"未知 flags 位: {flags:#x}")
    if kdf not in OXIDE_KDF_PARAMS:
        raise ValueError(f"不支持的 KDF 版本: {kdf}")
    if version == 2 and mlen != 0:
        raise ValueError("v2 容器 metadata_length 必须为 0")
    key = _argon2_key(passphrase, data[21:53], kdf)
    nonce = data[53:65]

    plaintext = None
    if version == 2:
        if len(data) != OXIDE_PREFIX_LEN + cdlen + OXIDE_TAG_LEN:
            raise ValueError(f"文件长度与声明密文长度不符: {path}")
        try:
            plaintext = ChaCha20Poly1305(key).decrypt(nonce, data[OXIDE_PREFIX_LEN:], data[:OXIDE_PREFIX_LEN])
        except Exception:
            pass
    elif version == 1:
        off = OXIDE_PREFIX_LEN + mlen
        if len(data) != off + cdlen + OXIDE_TAG_LEN:
            raise ValueError(f"v1 文件长度不符: {path}")
        try:
            plaintext = ChaCha20Poly1305(key).decrypt(nonce, data[off:off + cdlen + OXIDE_TAG_LEN])
        except Exception:
            pass
    else:
        raise ValueError(f"未知容器版本: {version}")
    if plaintext is None:
        raise ValueError("解密失败 (口令错误、文件损坏或格式不符)")

    if version == 2:
        if plaintext[:1] != bytes([OXIDE_PURPOSE_ARCHIVE]):
            raise ValueError(f"非档案容器 (purpose byte = {plaintext[0] if plaintext else '空'})")
        body = plaintext[1:]
    else:
        body = plaintext
    obj = msgpack.unpackb(body, raw=False, strict_map_key=False)
    if isinstance(obj, (list, tuple)):
        for item in reversed(obj):
            if isinstance(item, dict) and "connections" in item:
                return item
        raise ValueError("msgpack 载荷中找不到 connections 段")
    if isinstance(obj, dict) and "connections" in obj:
        return obj
    raise ValueError("msgpack 载荷结构不符合预期")


# ---------------------------------------------------------------- IR 映射共用

def _oxide_auth_from_ox(auth: dict, payload: dict, rep, depth: int = 0) -> tuple[str, str, str, str]:
    """EncryptedAuth -> (auth_type, password, key_path, key_content)。"""
    if depth > 4:
        return "password", "", "", ""
    t = auth.get("type", "password")
    if t == "password":
        pw = auth.get("password", "") or ""
        return "password", ("" if auth.get("empty_password") or not pw else pw), "", ""
    if t in ("key", "certificate"):
        if t == "certificate":
            rep.warn("证书认证按私钥认证迁移, cert_path 无对应")
        return "key", auth.get("passphrase", "") or "", auth.get("key_path", "") or "", auth.get("embedded_key", "") or ""
    if t == "shared":
        cid = auth.get("credential_id", "")
        cred = next((c for c in payload.get("ssh_login_credentials", []) if c.get("id") == cid), None)
        if not cred:
            return "password", "", "", ""
        return _oxide_auth_from_ox(cred.get("auth", {}), payload, rep, depth + 1)
    if t == "keyboard_interactive":
        return "keyboard-interactive", "", "", ""
    if t == "agent":
        return "agent", "", "", ""
    if t == "kerberos_preferred":
        return _oxide_auth_from_ox(auth.get("fallback") or {}, payload, rep, depth + 1)
    return "password", "", "", ""


def _conn_to_ir(c: dict, payload: dict, rep, source: str) -> IRConnection:
    auth_type, pw, key_path, key_content = _oxide_auth_from_ox(c.get("auth", {}) or {}, payload, rep)
    opts = c.get("options", {}) or {}
    term = opts.get("terminal", {}) or {}
    upstream = c.get("upstream_proxy") or {}
    proxy = None
    if upstream.get("mode") == "custom":
        p = upstream.get("proxy", {})
        scheme = "socks5" if p.get("protocol", "socks5") == "socks5" else "http"
        a = p.get("auth") or {}
        proxy = IRProxy(scheme=scheme, host=p.get("host", ""), port=int(p.get("port", 0) or 0),
                        username=(a.get("username") or "") if a.get("type") == "password" else "",
                        password=a.get("password", "") or "",
                        password_available=bool(a.get("password")))
    enc = term.get("encoding", "")
    slp = term.get("session_log_policy", "")
    conn = IRConnection(
        id=c.get("source_connection_id") or c.get("id") or str(uuid.uuid4()),
        name=c.get("name") or c.get("host") or "",
        protocol="ssh",
        host=c.get("host", ""),
        port=int(c.get("port", 22) or 22),
        username=c.get("username", ""),
        auth_type=auth_type,
        password=pw,
        password_available=bool(pw),
        key_path=key_path,
        key_content=key_content,
        group=c.get("group", ""),
        notes=c.get("notes", ""),
        color=c.get("color", ""),
        proxy=proxy,
        tunnels=[IRTunnel(
            kind=f.get("forward_type", "local"),
            bind_addr=f.get("bind_address") or "127.0.0.1",
            bind_port=int(f.get("bind_port", 0) or 0),
            host=f.get("target_host", "") or "",
            host_port=int(f.get("target_port", 0) or 0),
            name=f.get("description") or "",
            auto_start=bool(f.get("auto_start", True)),
        ) for f in c.get("forwards", [])],
        jump_ref=(opts.get("jump_host") or ""),
        options={
            "term_type": opts.get("term_type", ""),
            "encoding": OXA_ENCODING_TO_HUMAN.get(enc, enc),
            "x11": bool((opts.get("x11_forwarding") or {}).get("enabled")),
            "session_log": {"automatic": "on", "disabled": "off"}.get(slp, "default"),
            "keepalive_interval": opts.get("keep_alive_interval", 30),
            "keepalive_max": opts.get("keep_alive_count_max", 3),
        },
        source_tool=source,
    )
    return conn


def _rdp_profile_to_ir(p: dict, rep) -> IRConnection:
    so = p.get("session_options", {}) or {}
    rdp_o = so.get("rdp", {}) or {}
    audio = so.get("audio", {}) or {}
    clip = so.get("clipboard", {}) or {}
    network = rdp_o.get("networkProfile", "automatic")
    conn = IRConnection(
        id=p.get("id") or str(uuid.uuid4()),
        name=p.get("name") or p.get("host") or "",
        protocol="rdp",
        host=p.get("host", ""),
        port=int(p.get("port", 3389) or 3389),
        username=p.get("username", ""),
        auth_type="password",
        password="",
        password_available=False,
        domain=p.get("domain", ""),
        group=p.get("group", ""),
        notes=p.get("notes", ""),
        color=p.get("color", ""),
        options={
            "rdp_network": OXA_RDP_NETWORK.get(network, network),
            "rdp_gfx": not rdp_o.get("disableGraphicsPipeline", False),
            "rdp_sound": bool(audio.get("playback", True)) or bool(audio.get("capture", False)),
            "rdp_clipboard": clip.get("text", True) or clip.get("images", True),
        },
        source_tool="oxideterm",
    )
    if conn.options["rdp_network"] not in OXA_RDP_NETWORK.values():
        rep.warn(f"[{conn.name}] RDP 网络档位 {network} 无对应")
    return conn


# ---------------------------------------------------------------- reader

def read_oxideterm(path: str | Path, passphrase: str | None = None) -> IRDatabase:
    """path: connections.json / .oxide 档案包 / 数据目录 (自动找 connections.json)。"""
    db = IRDatabase()
    rep = db.report
    p = Path(path)
    if p.is_dir():
        p = p / "connections.json"
    if p.suffix == ".oxide":
        if passphrase is None:
            raise ValueError(".oxide 档案包需要导出口令 (passphrase)")
        payload = decode_oxide(p, passphrase)
        _payload_to_ir(db, payload, "oxideterm-oxide")
        return db

    if not p.is_file():
        raise FileNotFoundError(f"找不到 {p}")
    doc = json.loads(p.read_text(encoding="utf-8"))
    if doc.get("format"):
        raise ValueError("connections.json 为加密信封, 需用 GUI 导出的 .oxide 档案包迁移")
    _payload_to_ir(db, doc, "oxideterm-connections")
    return db


def _payload_to_ir(db: IRDatabase, payload: dict, source: str) -> None:
    rep = db.report
    for c in payload.get("connections", []):
        db.add(_conn_to_ir(dict(c), payload, rep, source))
    for p in payload.get("remote_desktop_profiles", []):
        db.add(_rdp_profile_to_ir(p, rep))


# ---------------------------------------------------------------- writer

def _auth_from_ir(c: IRConnection) -> dict:
    if c.auth_type == "agent":
        return {"type": "agent"}
    if c.auth_type == "keyboard-interactive":
        return {"type": "keyboard_interactive"}
    if c.auth_type == "key":
        return {"type": "key", "key_path": c.key_path, "has_passphrase": bool(c.password)}
    if c.password:
        return {"type": "password"}
    return {"type": "password", "empty_password": True}


def _ir_to_oxide_conn(c: IRConnection, now_iso: str, export_dir: Path | None,
                      rep) -> tuple[dict | None, dict | None]:
    """IR -> (oxideterm 连接, secrets 注入条目)。ssh-only; RDP 走 _ir_to_rdp_profile。"""
    key_path = c.key_path
    if c.key_content and export_dir is not None:
        target = export_dir / f"{c.id}-key"
        target.parent.mkdir(parents=True, exist_ok=True)
        import stat as _stat
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, _stat.S_IRUSR | _stat.S_IWUSR)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(_pem_or_b64(c.key_content))
        key_path = key_path or str(target)
        rep.ok(f"[{c.name}] 内联私钥已导出到 {target}")
    elif c.key_content:
        rep.warn(f"[{c.name}] 内联私钥未导出 (请加 --export-keys <dir>)")
    options: dict = {}
    if c.jump_ref:
        options["jump_host"] = c.jump_ref
    term_type = c.options.get("term_type")
    if term_type and term_type != "xterm-256color":
        options["term_type"] = term_type
    if c.options.get("x11"):
        options["x11_forwarding"] = {"enabled": True}
    ka, kcm = c.options.get("keepalive_interval", 30), c.options.get("keepalive_max", 3)
    if ka not in (None, 0, 30):
        options["keep_alive_interval"] = ka
    if kcm not in (None, 3):
        options["keep_alive_count_max"] = kcm
    enc = c.options.get("encoding", "")
    if enc and enc != "UTF-8":
        ox_enc = HUMAN_ENCODING_TO_OXA.get(enc)
        if ox_enc:
            options["terminal"] = {"encoding": ox_enc}
            if c.options.get("session_log") in ("on", "off"):
                options["terminal"]["session_log_policy"] = "automatic" if c.options["session_log"] == "on" else "disabled"
    elif c.options.get("session_log") in ("on", "off"):
        options["terminal"] = {"session_log_policy": "automatic" if c.options["session_log"] == "on" else "disabled"}
    conn = {
        "id": c.id,
        "version": OXIDE_CONNECTIONS_VERSION,
        "name": c.name,
        "host": c.host,
        "port": c.port or 22,
        "username": c.username,
        "auth": _auth_from_ir(c),
        "options": options,
        "created_at": now_iso,
    }
    if c.tunnels:
        conn["forwards"] = [{
            "forward_type": t.kind,
            "bind_address": t.bind_addr,
            "bind_port": t.bind_port,
            "target_host": t.host,
            "target_port": t.host_port,
            "description": t.name,
            "auto_start": t.auto_start,
        } for t in c.tunnels if t.valid()]
    if c.group:
        conn["group"] = c.group
    if c.notes:
        conn["notes"] = c.notes
    if c.color:
        conn["color"] = c.color
    if c.proxy:
        auth = {"type": "none"}
        if c.proxy.username:
            auth = {"type": "password", "username": c.proxy.username}
        conn["upstream_proxy"] = {"mode": "custom", "proxy": {
            "protocol": "socks5" if c.proxy.scheme == "socks5" else "http_connect",
            "host": c.proxy.host, "port": c.proxy.port,
            "auth": auth, "remoteDns": True, "noProxy": ""}}
    injection = None
    if c.auth_type == "password" and c.password:
        injection = {"scope": "connection", "id": conn["id"], "key": "password", "value": c.password}
    elif c.auth_type == "key" and c.password:
        injection = {"scope": "connection", "id": conn["id"], "key": "passphrase", "value": c.password}
    return conn, injection


def _pem_or_b64(content: str) -> str:
    """.oxide embedded_key: PEM 原文直用; base64 编码块则解码 (格式依据 oxide_file)。"""
    content = content.strip()
    if content.startswith("-----BEGIN"):
        return content if content.endswith("\n") else content + "\n"
    try:
        decoded = base64.b64decode(content, validate=True)
        if decoded.lstrip().startswith(b"-----BEGIN"):
            text = decoded.decode("utf-8", "replace")
            return text if text.endswith("\n") else text + "\n"
    except Exception:
        pass
    return content + "\n"


def _ir_to_rdp_profile(c: IRConnection, now_iso: str, rep) -> dict | None:
    if not c.host:
        rep.skip(f"[{c.name}] RDP 会话无主机地址, 不迁移")
        return None
    try:
        port = int(c.port or 0)
    except (TypeError, ValueError):
        port = 0
    if not 0 < port < 65536:
        rep.warn(f"[{c.name}] RDP 端口 {c.port} 非法, 按 3389 迁移")
        port = 3389
    o = c.options
    notes: list[str] = []
    rdp_options: dict = {}
    ox_network = {"auto": "automatic", "lan": "lan",
                  "broadband-high": "broadband", "broadband-low": "low-bandwidth"}.get(
        o.get("rdp_network", "auto"), "automatic")
    if ox_network != "automatic":
        rdp_options["networkProfile"] = ox_network
    if not o.get("rdp_gfx", True):
        rdp_options["disableGraphicsPipeline"] = True
    session_options: dict = {"rdp": rdp_options}
    if not o.get("rdp_sound", False):
        session_options["audio"] = {"playback": False, "capture": False}
    if not o.get("rdp_clipboard", True):
        session_options["clipboard"] = {"text": False, "images": False, "files": False}
    if o.get("rdp_extra_args"):
        notes.append("附加参数未迁移")
    profile: dict = {
        "id": c.id,
        "name": c.name,
        "protocol": "rdp",
        "host": c.host,
        "port": port,
        "username": c.username,
        "session_options": session_options,
        "created_at": now_iso,
        "updated_at": now_iso,
    }
    if c.domain:
        profile["domain"] = c.domain
    if c.group:
        profile["group"] = c.group
    if c.color:
        profile["color"] = c.color
    if c.notes:
        notes.insert(0, c.notes)
    if notes:
        profile["notes"] = "; ".join(n for n in notes if n)
    return profile


def write_oxideterm(db: IRDatabase, target_dir: str | Path,
                    export_keys: str | Path | None = None,
                    inject: bool = False, oxideterm_bin: str = "oxideterm") -> None:
    """写入 connections.json (增量合并) + secrets_import.json; 可选 CLI 注入。"""
    rep = db.report
    odir = Path(target_dir)
    export_dir = Path(export_keys) if export_keys else None
    now_iso = _now_iso()

    conn_file = odir / "connections.json"
    existing: dict = {"version": OXIDE_CONNECTIONS_VERSION, "connections": []}
    if conn_file.is_file():
        existing = json.loads(conn_file.read_text(encoding="utf-8"))
        if existing.get("format"):
            raise ValueError("现有 connections.json 为加密信封, 只处理明文; 请在 GUI 中关闭加密存储或人工合并")
    existing.setdefault("connections", [])
    existing.setdefault("groups", [])
    existing.setdefault("remote_desktop_profiles", [])
    existing_ids = {c.get("id") for c in existing["connections"]}

    injections: list[dict] = []
    groups: set[str] = set(existing.get("groups", []))
    rd_ids = {p.get("id") for p in existing["remote_desktop_profiles"]}
    # 跳板校验范围: 已存在 id + 本批将写入的 id (不依赖写入顺序)
    will_add_ids = {c.id for c in db.connections if c.protocol == "ssh" and c.id not in existing_ids}
    appended = skipped = 0
    for c in db.connections:
        if c.protocol == "rdp":
            profile = _ir_to_rdp_profile(c, now_iso, rep)
            if profile is None:
                continue
            if profile["id"] in rd_ids:
                rep.skip(f"[{c.name}] RDP id 已存在于 OxideTerm, 保留原记录不覆盖")
                continue
            existing["remote_desktop_profiles"].append(profile)
            rd_ids.add(profile["id"])
            if c.group:
                groups.add(c.group)
            appended += 1
            rep.ok(f"[{c.name}] -> RDP {c.host}:{profile['port']} (口令未迁移, 首次连接时输入)")
            continue
        if c.protocol != "ssh":
            rep.skip(f"[{c.name}] OxideTerm 不支持 {c.protocol}, 跳过")
            continue
        if c.id in existing_ids:
            skipped += 1
            rep.skip(f"[{c.name}] id 已存在于 OxideTerm, 保留原记录不覆盖")
            continue
        if c.jump_ref and c.jump_ref not in (existing_ids | will_add_ids):
            rep.warn(f"[{c.name}] 跳板 {c.jump_ref} 不在本次迁移集合, 已丢弃 jump_host")
            c.jump_ref = ""
        conn, injection = _ir_to_oxide_conn(c, now_iso, export_dir, rep)
        existing["connections"].append(conn)
        existing_ids.add(conn["id"])
        if c.group:
            groups.add(c.group)
        if injection:
            injections.append(injection)
        appended += 1
        rep.ok(f"[{c.name}] -> {c.username}@{conn['host']}:{conn['port']} (auth={conn['auth']['type']})")

    existing["groups"] = sorted(groups)
    odir.mkdir(parents=True, exist_ok=True)
    tmp = conn_file.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(existing, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(conn_file)
    rep.info(f"connections.json: 新增 {appended} / 已存在 {skipped} -> {conn_file}")

    if injections:
        secrets_file = odir / "secrets_import.json"
        import stat as _stat
        secrets_file.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(secrets_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, _stat.S_IRUSR | _stat.S_IWUSR)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"secrets": injections}, ensure_ascii=False))
        rep.info(f"secrets_import.json: {len(injections)} 条密码 -> {secrets_file}")
        if inject:
            import subprocess
            r = subprocess.run([oxideterm_bin, "secrets", "import", str(secrets_file)])
            rep.info(f"CLI 注入退出码 {r.returncode}")
            if r.returncode == 0:
                secrets_file.unlink(missing_ok=True)
                rep.info("注入完成, secrets_import.json 已删除 (避免明文密码残留)")
        else:
            rep.info(f"下一步: {oxideterm_bin} secrets import {secrets_file} (导入后请删除该文件)")
    else:
        rep.info("secrets_import.json: 无待注入密码")

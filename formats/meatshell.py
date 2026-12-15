"""MeatShell (sessions.json + secret.key) reader/writer。

格式依据 meatshell/src/config/impls/config.rs (enc:v1: ChaCha20-Poly1305)、
src/config/struct/session.rs (Session/AuthMethod)。

writer 产出 MeatShell 导出格式 JSON (meatshell cli import 接收),
密码用固定导出密钥封装 (enc:exp:v1:)。
"""

from __future__ import annotations

import base64
import json
import os
import sys
from pathlib import Path
from urllib.parse import urlparse

from ir import IRConnection, IRDatabase, IRProxy, IRTunnel

MS_ENC_PREFIX = "enc:v1:"
MS_EXPORT_PREFIX = "enc:exp:v1:"
MS_EXPORT_KEY = b"meatshell.export.portable.key.01"  # 32B, 固定导出密钥
MS_TERM_TYPE_DEFAULT = "xterm-256color"

# MeatShell 编码名映射 (与 oxideterm 端共享语义)
OXA_ENCODING_TO_MS = {
    "utf-8": "UTF-8",
    "gbk": "GBK",
    "gb18030": "GB18030",
    "big5": "Big5",
    "shift_jis": "Shift_JIS",
    "euc-jp": "EUC-JP",
    "euc-kr": "EUC-KR",
    "windows-1252": "Windows-1252",
}

MEATSHELL_KINDS = {"ssh", "rdp", "telnet", "serial", "local"}


# ---------------------------------------------------------------- 密封/解封

def b64url_nopad_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_nopad_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def ms_decrypt_secret(value: str | None, key: bytes | None) -> str:
    """返回明文; 无法解密返回 ''。支持 enc:v1: / enc:exp:v1: / 明文。"""
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

    if not value:
        return ""
    prefix = MS_ENC_PREFIX
    if value.startswith(MS_EXPORT_PREFIX):
        prefix, k = MS_EXPORT_PREFIX, MS_EXPORT_KEY
    elif value.startswith(MS_ENC_PREFIX):
        k = key
    else:
        return value
    blob = b64url_nopad_decode(value[len(prefix):])
    if len(blob) < 13 or k is None:
        return ""
    try:
        return ChaCha20Poly1305(k).decrypt(blob[:12], blob[12:], None).decode("utf-8")
    except Exception:
        return ""


def ms_seal_export(plaintext: str) -> str:
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

    nonce = os.urandom(12)
    ct = ChaCha20Poly1305(MS_EXPORT_KEY).encrypt(nonce, plaintext.encode("utf-8"), None)
    return MS_EXPORT_PREFIX + b64url_nopad_encode(nonce + ct)


def default_meatshell_dir() -> Path:
    if os.name == "nt":
        return Path(os.environ["APPDATA"]) / "dev" / "meatshell" / "meatshell" / "config"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "dev.meatshell.meatshell"
    return Path.home() / ".config" / "meatshell"


# ---------------------------------------------------------------- reader

def _load_credential_map(doc: dict, key: bytes | None) -> dict:
    out = {}
    for cred in doc.get("credentials", []):
        cid = cred.get("id")
        if not cid:
            continue
        out[cid] = {
            "user": cred.get("user", ""),
            "auth": cred.get("auth", "password"),
            "pw": ms_decrypt_secret(cred.get("password"), key),
            "key_path": cred.get("private_key_path", ""),
            "inline_key": ms_decrypt_secret(cred.get("private_key_inline"), key),
        }
    return out


def _proxy_from_url(url: str, rep) -> IRProxy | None:
    parsed = urlparse(url)
    if parsed.scheme in ("socks5", "socks"):
        scheme = "socks5"
    elif parsed.scheme in ("http", "https"):
        scheme = "http"
    else:
        rep.warn(f"代理 {url.split('@')[-1]} scheme 无法映射, 已丢弃")
        return None
    host = parsed.hostname or ""
    try:
        port = parsed.port
    except ValueError:
        rep.warn("代理端口非法, 已丢弃")
        return None
    if not host or not port:
        rep.warn("代理缺 host/port, 已丢弃")
        return None
    return IRProxy(scheme=scheme, host=host, port=port,
                   username=parsed.username or "",
                   password=parsed.password or "",
                   password_available=bool(parsed.password))


MS_DEFAULT_PORTS = {"ssh": 22, "rdp": 3389, "telnet": 23, "serial": 115200, "local": 0}


def _safe_int(value, name: str, rep, default: int = 0) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        rep.warn(f"{name} 非法 ({value!r}), 按 {default} 处理")
        return default


def _tunnels_from_ms(forwards: list, name: str, rep) -> list[IRTunnel]:
    out = []
    for f in forwards:
        kind = f.get("kind", "local")
        bind_port = _safe_int(f.get("bind_port", 0), f"[{name}] 隧道 bind_port", rep)
        t = IRTunnel(
            kind=kind,
            bind_addr=f.get("bind_addr") or "127.0.0.1",
            bind_port=bind_port,
            host=f.get("host", "") if kind in ("local", "remote") else "",
            host_port=_safe_int(f.get("host_port", 0), f"[{name}] 隧道 host_port", rep)
            if kind in ("local", "remote") else 0,
            name=f.get("name", ""),
            auto_start=bool(f.get("auto_start", True)),
        )
        if not t.valid():
            rep.warn(f"[{name}] 隧道 {t.name or t.kind} (bind_port={bind_port}) 参数不完整, 保留但多数目标会跳过")
        out.append(t)
    return out


def read_meatshell(path: str | Path, secret_key: str | Path | None = None) -> IRDatabase:
    """path = sessions.json 或其所在目录; secret_key 缺省取同目录 secret.key。"""
    db = IRDatabase()
    rep = db.report
    p = Path(path)
    sessions_path = p if p.is_file() else p / "sessions.json"
    if not sessions_path.is_file():
        raise FileNotFoundError(f"找不到 {sessions_path}")
    doc = json.loads(sessions_path.read_text(encoding="utf-8"))

    key = None
    key_path = Path(secret_key) if secret_key else sessions_path.parent / "secret.key"
    if key_path.is_file():
        raw = key_path.read_bytes()
        if len(raw) == 32:
            key = raw
        else:
            rep.warn(f"{key_path} 长度 {len(raw)} != 32, enc:v1: 密码无法解密")
    elif doc.get("sessions"):
        rep.warn(f"未找到 {key_path.name}, enc:v1: 密码置空 (enc:exp:v1:/明文仍可迁移)")

    creds = _load_credential_map(doc, key)
    known_ids = {s.get("id") for s in doc.get("sessions", [])
                 if s.get("id") and s.get("kind", "ssh") == "ssh"}

    for s in doc.get("sessions", []):
        sid = s.get("id") or ""
        name = s.get("name") or s.get("host") or sid
        kind = s.get("kind", "ssh")
        if kind not in MEATSHELL_KINDS:
            rep.skip(f"[{name}] 会话类型 kind={kind} 不识别, 跳过")
            continue

        cred = creds.get(s.get("credential_id", "")) if s.get("credential_id") else None
        if cred:
            user, auth = cred["user"], cred["auth"]
            pw, key_path_v, inline_key = cred["pw"], cred["key_path"], cred["inline_key"]
        else:
            user = s.get("user", "")
            auth = s.get("auth", "password")
            pw = ms_decrypt_secret(s.get("password"), key)
            key_path_v = s.get("private_key_path", "")
            inline_key = ms_decrypt_secret(s.get("private_key_inline"), key)
            if s.get("credential_id"):
                rep.warn(f"[{name}] credential_id 引用不存在, 使用会话自带登录")

        jump = ""
        if kind == "ssh":
            jump = s.get("jump_session_id", "")
            jids = s.get("jump_session_ids", [])
            if jids:
                jump = jids[-1]
            if jump and jump not in known_ids:
                rep.warn(f"[{name}] 跳板 {jump} 不在迁移集合, 已丢弃 jump_ref")
                jump = ""

        proxy_url = ms_decrypt_secret(s.get("proxy"), key)
        proxy = _proxy_from_url(proxy_url, rep) if proxy_url else None

        conn = IRConnection(
            id=sid,
            name=name,
            protocol=kind,
            host=s.get("host", ""),
            port=_safe_int(s.get("port") or MS_DEFAULT_PORTS.get(kind, 0),
                           f"[{name}] 端口", rep, MS_DEFAULT_PORTS.get(kind, 0)),
            username=user,
            auth_type=auth,
            password=pw,
            password_available=bool(pw),
            key_path=key_path_v,
            key_content=inline_key,
            group=s.get("group", ""),
            notes=s.get("note", ""),
            color=s.get("color", ""),
            proxy=proxy,
            tunnels=_tunnels_from_ms(s.get("forwards", []), name, rep) if kind == "ssh" else [],
            jump_ref=jump,
            options={
                "term_type": s.get("term_type", ""),
                "encoding": s.get("encoding", ""),
                "x11": bool(s.get("x11_forwarding_enabled")),
                "session_log": s.get("session_log", "default"),
            },
            source_tool="meatshell",
        )
        if kind == "rdp":
            conn.options.update({
                "rdp_domain": s.get("rdp_domain", ""),
                "rdp_network": s.get("rdp_network", "auto"),
                "rdp_gfx": s.get("rdp_gfx", True),
                "rdp_sound": s.get("rdp_sound", False),
                "rdp_clipboard": s.get("rdp_clipboard", True),
                "rdp_fullscreen": s.get("rdp_fullscreen", False),
                "rdp_width": s.get("rdp_width", 1280),
                "rdp_height": s.get("rdp_height", 720),
                "rdp_use_system_client": s.get("rdp_use_system_client", False),
                "rdp_legacy_tls": s.get("rdp_legacy_tls", False),
                "rdp_admin": s.get("rdp_admin", False),
                "rdp_smart_sizing": s.get("rdp_smart_sizing", False),
                "rdp_avc444": s.get("rdp_avc444", False),
                "rdp_cert_policy": s.get("rdp_cert_policy", "ignore"),
                "rdp_extra_args": s.get("rdp_extra_args", ""),
            })
        db.add(conn)
        rep.ok(f"[{name}] MeatShell {kind} 会话已读入")
    return db


# ---------------------------------------------------------------- writer

def _proxy_to_url(p: IRProxy) -> str:
    userinfo = f"{p.username}:{p.password}@" if p.password else (f"{p.username}@" if p.username else "")
    return f"{p.scheme}://{userinfo}{p.host}:{p.port}"


def write_meatshell(db: IRDatabase, output: str | Path) -> Path:
    """产出 MeatShell 导出 JSON (meatshell cli import 接收)。"""
    rep = db.report
    sessions: list[dict] = []
    for c in db.connections:
        if c.protocol not in MEATSHELL_KINDS:
            rep.skip(f"[{c.name}] MeatShell 不支持 {c.protocol}, 跳过")
            continue
        s: dict = {
            "id": c.id,
            "name": c.name,
            "host": c.host,
            "port": c.port or MS_DEFAULT_PORTS.get(c.protocol, 0),
            "user": c.username,
            "auth": c.auth_type,
            "kind": c.protocol,
        }
        if c.password:
            s["password"] = ms_seal_export(c.password)
        if c.key_path:
            s["private_key_path"] = c.key_path
        if c.key_content:
            s["private_key_inline"] = ms_seal_export(c.key_content)
        if c.group:
            s["group"] = c.group
        if c.notes:
            s["note"] = c.notes
        if c.color:
            s["color"] = c.color
        if c.proxy:
            s["proxy"] = ms_seal_export(_proxy_to_url(c.proxy))
            if not c.proxy.password_available and c.proxy.username:
                rep.warn(f"[{c.name}] 代理密码未随数据取得, 连接时需手动补")
        if c.protocol == "ssh":
            if c.jump_ref:
                s["jump_session_id"] = c.jump_ref
            term = c.options.get("term_type")
            if term and term != MS_TERM_TYPE_DEFAULT:
                s["term_type"] = term
            enc = c.options.get("encoding")
            if enc and enc != "UTF-8":
                s["encoding"] = enc
            if c.options.get("x11"):
                s["x11_forwarding_enabled"] = True
            if c.options.get("session_log") in ("on", "off"):
                s["session_log"] = c.options["session_log"]
            if c.tunnels:
                s["forwards"] = [{
                    "kind": t.kind, "bind_addr": t.bind_addr, "bind_port": t.bind_port,
                    "host": t.host, "host_port": t.host_port, "name": t.name,
                    "auto_start": t.auto_start,
                } for t in c.tunnels if t.valid()]
        if c.protocol == "rdp":
            o = c.options
            for src, dst in (("rdp_domain", "rdp_domain"), ("rdp_network", "rdp_network"),
                             ("rdp_width", "rdp_width"), ("rdp_height", "rdp_height"),
                             ("rdp_extra_args", "rdp_extra_args"), ("rdp_cert_policy", "rdp_cert_policy")):
                if o.get(src):
                    s[dst] = o[src]
            for flag in ("rdp_fullscreen", "rdp_use_system_client", "rdp_legacy_tls",
                         "rdp_admin", "rdp_smart_sizing", "rdp_avc444"):
                if o.get(flag):
                    s[flag] = True
            for neg in ("rdp_gfx", "rdp_sound", "rdp_clipboard"):
                # MeatShell 默认值: gfx/clipboard 开, sound 关; 仅在偏离默认时落盘
                if neg == "rdp_sound" and o.get(neg):
                    s[neg] = True
                elif neg != "rdp_sound" and not o.get(neg, True):
                    s[neg] = False
        sessions.append(s)
        rep.ok(f"[{c.name}] -> MeatShell {s['kind']} {s['user']}@{s['host']}:{s['port']}")

    # 悬空跳板校验: 目标必须也在导出集合内
    export_ids = {s["id"] for s in sessions}
    for s in sessions:
        jump = s.get("jump_session_id")
        if jump and jump not in export_ids:
            rep.warn(f"[{s['name']}] 跳板 {jump} 不在导出集合, 已丢弃 jump_session_id")
            del s["jump_session_id"]

    out_path = Path(output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    import os as _os
    import stat as _stat
    fd = _os.open(out_path, _os.O_WRONLY | _os.O_CREAT | _os.O_TRUNC, _stat.S_IRUSR | _stat.S_IWUSR)
    with _os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps({"meatshell_export": 1, "sessions": sessions},
                            indent=2, ensure_ascii=False) + "\n")
    return out_path

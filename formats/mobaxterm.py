"""MobaXterm (MobaXterm.ini) reader/writer。

现代格式 (MobaXterm v10+): 会话在 [Bookmarks] / [Bookmarks_N] 段,
一行一个会话: `名字=#109#<字段0>%<字段1>%...%`, 文件夹由 SubRep 给出。
字段依据真实解析器交叉核实 (AstraTerm astraterm/importers.py,
xtonousou/mobaxterm_to_remmina):
  字段0 协议码: 0=ssh, 1=telnet, 4=rdp, 5=vnc; 其余跳过
  ssh: 1=host 2=port 3=login(用户名/[凭据名]/<default>) 5=X11(-1) 6=压缩(-1)
       7=启动命令 8/9/10=跳板(host/port/user, | 分隔) 14=私钥路径 19=代理
  rdp: 13/20=网关; vnc: 5=网关
转义: __PIPE__->| __DIEZE__-># __PTVIRG__->; __DBLQUO__->"
编码: UTF-16 LE (BOM) 为主, 兼容 UTF-8-sig / cp1252

密码: [Passwords] "proto:port:user@host=b64" 与 [Credentials] "name=user:enc";
AES-128-CFB8, key=SHA512(主密码)[0:32], IV=AES-ECB(key, 16x00);
MobaXterm 25.x 起为 `_@` 前缀 (每条独立 IV: value[2:18], 密文 value[20:])。
不解密时密码不可得 -> password_available=False。
"""

from __future__ import annotations

import configparser
import hashlib
import re
from pathlib import Path

from ir import IRConnection, IRDatabase

MOBA_PROTOCOLS = {"0": "ssh", "1": "telnet", "4": "rdp", "5": "vnc"}
IR_PROTOCOL_TO_MOBA = {"ssh": "0", "telnet": "1", "rdp": "4", "vnc": "5"}
MOBA_DEFAULT_PORT = {"ssh": 22, "telnet": 23, "rdp": 3389, "vnc": 5900}

_UNESCAPE = [("__PTVIRG__", ";"), ("__DBLQUO__", '"'), ("__PIPE__", "|"), ("__DIEZE__", "#")]
_ESCAPE = [(v, k) for k, v in _UNESCAPE]


def _unescape(value: str) -> str:
    for before, after in _UNESCAPE:
        value = value.replace(before, after)
    return value


def _escape(value: str) -> str:
    for before, after in _ESCAPE:
        value = value.replace(before, after)
    return value


def _decode_text(data: bytes) -> str:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16")
    try:
        return data.decode("utf-8-sig")
    except UnicodeError:
        return data.decode("cp1252")


# ---------------------------------------------------------------- 密码解密 (可选)

def _moba_decrypt(value: str, key: bytes) -> str:
    from cryptography.hazmat.primitives.ciphers import Cipher, modes

    if not value:
        return ""
    if value.startswith("_@"):
        if len(value) <= 20:
            return ""
        iv = value[2:18].encode("ascii")
        encoded = value[20:].replace("@", "+").replace("_", "/")
    else:
        cipher = Cipher(algorithms_aes(key), modes.ECB())
        enc = cipher.encryptor()
        iv = enc.update(b"\x00" * 16) + enc.finalize()
        encoded = value
    body = _b64decode(encoded)
    if not body:
        return ""
    dec = Cipher(algorithms_aes(key), _cfb8(iv)).decryptor()
    clear = dec.update(body) + dec.finalize()
    clear = clear.rstrip(b"\x00")
    try:
        return clear.decode("utf-8")
    except UnicodeDecodeError:
        return clear.decode("cp1252")


def algorithms_aes(key: bytes):
    from cryptography.hazmat.primitives.ciphers import algorithms
    return algorithms.AES(key)


def _cfb8(iv: bytes):
    from cryptography.hazmat.primitives.ciphers import modes
    try:
        from cryptography.hazmat.decrepit.ciphers.modes import CFB8
        return CFB8(iv)
    except ImportError:
        return modes.CFB8(iv)


def _b64decode(encoded: str) -> bytes:
    import base64
    try:
        return base64.b64decode(encoded + "=" * (-len(encoded) % 4))
    except Exception:
        return b""


def _moba_encrypt(plain: str, key: bytes) -> str:
    """legacy 零 IV 格式: b64(CFB8(零IV, plain+NUL)), 去 padding (与 reader 解密语义互逆)。"""
    import base64
    from cryptography.hazmat.primitives.ciphers import Cipher, modes

    ecb = Cipher(algorithms_aes(key), modes.ECB()).encryptor()
    iv = ecb.update(b"\x00" * 16) + ecb.finalize()
    enc = Cipher(algorithms_aes(key), _cfb8(iv)).encryptor()
    body = enc.update(plain.encode("utf-8") + b"\x00") + enc.finalize()
    return base64.b64encode(body).decode().rstrip("=")


def _password_entry_label(c: IRConnection) -> str | None:
    """[Passwords] 条目标签 proto:port:user@host; 以下情况无法安全编码, 返回 None 由调用方 warn:
    空 user/host; user 含 @ : = 空白; host 含 @ : = 空白 (含 IPv6 冒号, 真实 MobaXterm 解析无证据);
    user 为 <default>/<none> (读回时 reader 短路跳过查表, 条目成死代码)。"""
    u, h = c.username, c.host
    if not u or not h or u in ("<default>", "<none>"):
        return None
    if any(ch in u for ch in "@:=") or any(ch in h for ch in "@:="):
        return None
    if any(ch.isspace() for ch in (u + h)):
        return None
    port = c.port or MOBA_DEFAULT_PORT[c.protocol]
    return f"{c.protocol}:{port}:{u}@{h.lower()}"


def _master_key(master_password: str) -> bytes:
    return hashlib.sha512(master_password.encode("utf-8")).digest()[:32]


def _load_passwords(config: configparser.RawConfigParser, key: bytes | None):
    """返回 (endpoint_map, credential_map): {'proto:port:user@host': pw}, {'凭据名': pw}。"""
    endpoint_map: dict[str, str] = {}
    cred_map: dict[str, str] = {}
    if key is None:
        return endpoint_map, cred_map
    endpoint_re = re.compile(r"^(?:(ssh|rdp|vnc|telnet)(?::(\d+))?:)?([^@]+)@(.+)$", re.I)
    if config.has_section("Passwords"):
        for label, value in config.items("Passwords"):
            m = endpoint_re.match(label)
            if not m:
                continue
            proto, port, user, host = m.groups()
            pw = _moba_decrypt(value, key)
            if pw:
                endpoint_map[f"{(proto or 'ssh').lower()}:{int(port or MOBA_DEFAULT_PORT[(proto or 'ssh').lower()])}:{user}@{host.lower()}"] = pw
    if config.has_section("Credentials"):
        for label, value in config.items("Credentials"):
            user, sep, enc = value.partition(":")
            if not sep:
                continue
            pw = _moba_decrypt(enc, key)
            if pw:
                cred_map[label] = pw
    return endpoint_map, cred_map


# ---------------------------------------------------------------- reader

def read_mobaxterm(path: str | Path, master_password: str | None = None) -> IRDatabase:
    db = IRDatabase()
    rep = db.report
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"找不到 {p}")
    text = _decode_text(p.read_bytes())
    config = configparser.RawConfigParser(delimiters=("=",), strict=False)
    config.optionxform = str
    config.read_string(text)

    key = _master_key(master_password) if master_password else None
    endpoint_map, cred_map = _load_passwords(config, key)
    if master_password is None:
        rep.info("未提供 MobaXterm 主密码, 密码不迁移 (传 --moba-master-password 可解密)")

    bookmark_sections = [s for s in config.sections() if re.match(r"^\[?Bookmarks(_\d+)?\]?$", s)]
    if not bookmark_sections:
        rep.warn("未找到 [Bookmarks] 段; 本工具支持 v10+ Bookmarks 格式 (不含旧版 [Sxxxxx] 段)")

    for section in bookmark_sections:
        folder = ""
        for raw_name, raw_value in config.items(section):
            name = raw_name.strip()
            if name == "SubRep":
                folder = raw_value.strip().replace("\\", "/").strip("/")
                continue
            if name == "ImgNum":
                continue
            value = raw_value
            blocks = value.split("#")
            if len(blocks) < 3:
                rep.warn(f"[{name}] 会话记录损坏, 跳过")
                continue
            fields = blocks[2].split("%")

            def f(i: int, default: str = "") -> str:
                return _unescape(fields[i]) if len(fields) > i else default

            protocol = MOBA_PROTOCOLS.get(f(0))
            if protocol is None:
                rep.skip(f"[{name}] MobaXterm 类型码 {f(0)!r} 不支持, 跳过")
                continue
            try:
                port = int(f(2) or MOBA_DEFAULT_PORT[protocol])
            except ValueError:
                port = MOBA_DEFAULT_PORT[protocol]

            conn = IRConnection(
                id="",
                name=name,
                protocol=protocol,
                host=f(1),
                port=port,
                options={"source_fields": len(fields)},
                source_tool="mobaxterm",
            )
            login = f(3)
            pw = ""
            if login.startswith("[") and login.endswith("]"):
                cred_name = login[1:-1]
                conn.username = ""
                pw = cred_map.get(cred_name, "")
                conn.notes = f"MobaXterm 命名凭据: {cred_name}"
                rep.warn(f"[{name}] 使用命名凭据 [{cred_name}], 用户名需在目标工具补填")
            elif login not in ("<default>", "<none>"):
                conn.username = login
                if protocol in MOBA_DEFAULT_PORT:
                    pw = endpoint_map.get(f"{protocol}:{port}:{login}@{conn.host.lower()}", "")
            conn.password = pw
            conn.password_available = bool(pw)
            if login and not pw and (master_password is not None):
                rep.info(f"[{name}] 主密码已提供但 [Passwords]/[Credentials] 无匹配条目")

            if protocol == "ssh":
                conn.key_path = f(14)
                conn.options.update({
                    "x11": f(5) == "-1",
                    "compression": f(6) == "-1",
                })
                if f(7):
                    conn.options["post_login_script"] = f(7)
                    rep.info(f"[{name}] MobaXterm 启动命令已迁为 post-login 脚本, 连接前请核对")
                hosts, ports, users = (f(i).split("|") if f(i) else [] for i in (8, 9, 10))
                if hosts:
                    hop = hosts[0]
                    conn.options["jump_hint"] = (
                        f"{users[0]}@{hop}" if len(users) > 0 and users[0] else hop
                    ) + (f":{ports[0]}" if len(ports) > 0 and ports[0] else "")
                    rep.warn(f"[{name}] 跳板 {conn.options['jump_hint']} 无连接引用语义, 请在目标工具手工配置")
                if f(19):
                    rep.warn(f"[{name}] MobaXterm 代理需手工配置, 未迁移")
            if protocol == "rdp" and (f(13) or f(20)):
                rep.warn(f"[{name}] RDP 网关需手工配置, 未迁移")
            if protocol == "vnc" and f(5):
                rep.warn(f"[{name}] VNC 网关需手工配置, 未迁移")
            if conn.key_path.startswith(("_MyDocuments_", "_CurrentDrive_")):
                rep.warn(f"[{name}] 私钥路径为 MobaXterm 宏路径, 请改为本机实际路径")
            conn.group = folder
            db.add(conn)
            rep.ok(f"[{name}] MobaXterm {protocol} 会话已读入")
    return db


# ---------------------------------------------------------------- writer

def write_mobaxterm(db: IRDatabase, output: str | Path,
                    master_password: str | None = None) -> Path:
    rep = db.report
    by_folder: dict[str, list[IRConnection]] = {}
    for c in db.connections:
        proto = IR_PROTOCOL_TO_MOBA.get(c.protocol)
        if proto is None:
            rep.skip(f"[{c.name}] MobaXterm 不支持 {c.protocol}, 跳过")
            continue
        if c.password and not master_password:
            rep.warn(f"[{c.name}] 未提供 MobaXterm 主密码, 密码不写入; 首次连接时输入")
        by_folder.setdefault(c.group, []).append(c)

    # [Passwords] 段: legacy 零 IV 格式, MobaXterm 新旧版本均可读取
    pw_lines: list[str] = []
    if master_password:
        key = _master_key(master_password)
        seen: dict[str, str] = {}
        for conns in by_folder.values():
            for c in conns:
                if not c.password:
                    continue
                label = _password_entry_label(c)
                if label is None:
                    rep.warn(f"[{c.name}] 用户名/主机不满足 [Passwords] 条目编码, 密码未写入; 首次连接时输入")
                    continue
                if label in seen:
                    if seen[label] != c.password:
                        rep.warn(f"[{c.name}] 同端点已有不同密码条目, 以先出现者为准")
                    continue
                seen[label] = c.password
                pw_lines.append(f"{label}={_moba_encrypt(c.password, key)}")
        if pw_lines:
            rep.info(f"已写入 {len(pw_lines)} 条密码 (legacy 零 IV 加密); 导入端 MobaXterm 主密码须设为该值, 否则条目不可解")

    lines: list[str] = []
    folder_index = 0
    for folder, conns in by_folder.items():
        # 真实 MobaXterm 每个文件夹一个 section: [Bookmarks], [Bookmarks_1], [Bookmarks_2]...
        lines.append("[Bookmarks]" if folder_index == 0 else f"[Bookmarks_{folder_index}]")
        folder_index += 1
        lines.append(f"SubRep={folder}")
        lines.append("ImgNum=51")
        for c in conns:
            fields = ["0"] * 4
            fields[0] = IR_PROTOCOL_TO_MOBA[c.protocol]
            fields[1] = _escape(c.host)
            fields[2] = str(c.port or MOBA_DEFAULT_PORT[c.protocol])
            fields[3] = _escape(c.username) if c.username else "<default>"
            if c.protocol == "ssh":
                while len(fields) < 15:
                    fields.append("")
                if c.options.get("x11"):
                    fields[5] = "-1"
                if c.options.get("compression"):
                    fields[6] = "-1"
                if c.options.get("post_login_script"):
                    fields[7] = _escape(c.options["post_login_script"])
                if c.key_path:
                    fields[14] = _escape(c.key_path)
            value = "#109#" + "%".join(fields) + "%"
            lines.append(f"{_escape(c.name)}={value}")
        lines.append("")
    if pw_lines:
        lines.append("[Passwords]")
        lines.extend(pw_lines)
        lines.append("")
    elif not master_password:
        rep.info("MobaXterm 密码不写入 (加密需主密码); 未迁移的代理/网关见报告")
    else:
        rep.info("已提供主密码, 但无可写入的密码条目")

    out_path = Path(output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines), encoding="utf-8", newline="\r\n")
    return out_path

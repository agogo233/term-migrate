"""Navop reader/writer (基于 ConnectionBundle JSON v3 迁移包)。

reader: 读 navop 应用导出的迁移包 JSON (主页工具栏 -> 导出连接, 产物形如
navop-connections-*.json)。v3 加密包 (带 encrypted_credentials) 需要导出密码;
无加密的包直接按可见 params 读 (v2 旧包的密码是源主密钥 ENC: 密文, 无法解密,
置空并 warn)。

writer: 产出可被 navop「设置 -> 迁移 -> 导入连接」直接导入的迁移包 JSON。
有 export_password -> v3 + encrypted_credentials (Argon2id + AES-256-GCM,
与 navop 原生导出同一加密方案); 无 -> 明文 params 降级 (密码明文进包, warn)。

格式依据 (navop 仓库):
  crates/app_kit/src/import/bundle/mod.rs  ConnectionBundle v3 / CredentialsPayload v2
  crates/app_kit/src/import/mod.rs        导入约束: 密文覆盖全部连接 / 引用 id 必须在包内
  crates/core/src/crypto.rs                ENC: 自描述密文 (ENC:+b64(JSON), 标准 base64)
  crates/core/src/storage/models.rs       各协议 params schema 与脱敏规则

协议映射: ssh->SshSftp / rdp->Rdp / vnc->Vnc / telnet->Telnet /
serial->Serial / ftp->Ftp。telnet 无内联凭据字段, 凭据走包内钥匙串
(credentials + credential_reference)。jump/proxy/tunnels 不映射 (warn)。
"""

from __future__ import annotations

import base64
import json
import os
import time
from pathlib import Path

from ir import IRConnection, IRDatabase, Report

BUNDLE_VERSION = 3
PAYLOAD_VERSION = 2
CREDENTIALS_FORMAT = "navop-credentials-v1"
# Argon2id 参数 (memory_kib, iterations, parallelism), 与 navop 生产参数一致
NAVOP_KDF_PARAMS = (65536, 3, 1)
NAVOP_SALT_LEN = 16

IR_TO_NAVOP = {"ssh": "SshSftp", "rdp": "Rdp", "vnc": "Vnc",
               "telnet": "Telnet", "serial": "Serial", "ftp": "Ftp"}
NAVOP_TO_IR = {v: k for k, v in IR_TO_NAVOP.items()}
DEFAULT_PORTS = {"ssh": 22, "rdp": 3389, "vnc": 5900, "telnet": 23,
                 "ftp": 21, "serial": 115200}


# ---------------------------------------------------------------- 加密

def _navop_kdf(passphrase: str, salt: bytes) -> bytes:
    import argon2
    m, t, p = NAVOP_KDF_PARAMS
    return argon2.low_level.hash_secret_raw(
        passphrase.encode("utf-8"), salt, time_cost=t, memory_cost=m,
        parallelism=p, hash_len=32, type=argon2.low_level.Type.ID, version=0x13)


def _navop_seal(payload_json: str, passphrase: str) -> str:
    """navop crypto::encrypt_with_passphrase 等价实现 (Argon2id + AES-256-GCM)。"""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt = os.urandom(NAVOP_SALT_LEN)
    nonce = os.urandom(12)
    key = _navop_kdf(passphrase, salt)
    ct = AESGCM(key).encrypt(nonce, payload_json.encode("utf-8"), None)
    record = {"version": 2, "kdf": "argon2id", "memory_kib": NAVOP_KDF_PARAMS[0],
              "iterations": NAVOP_KDF_PARAMS[1], "parallelism": NAVOP_KDF_PARAMS[2],
              "salt": base64.b64encode(salt).decode(),
              "nonce": base64.b64encode(nonce).decode(),
              "ciphertext": base64.b64encode(ct).decode()}
    return "ENC:" + base64.b64encode(
        json.dumps(record, separators=(",", ":")).encode("utf-8")).decode()


def _navop_open(ciphertext: str, passphrase: str) -> str:
    """navop crypto::decrypt_with_passphrase 等价实现。"""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if not ciphertext.startswith("ENC:"):
        raise ValueError("navop 密文格式不识别 (非自描述 ENC: 密文, 无法跨设备解密)")
    record = json.loads(base64.b64decode(ciphertext[4:]))
    if record.get("version") != 2 or record.get("kdf") != "argon2id":
        raise ValueError("navop 密文版本/算法不支持")
    m, t, p = (record.get("memory_kib"), record.get("iterations"),
               record.get("parallelism"))
    # 镜像 navop KdfParams::is_valid, 防恶意参数触发超大内存分配
    if not all(isinstance(x, int) and not isinstance(x, bool)
               for x in (m, t, p)) or not (1 <= p <= 16 and 1 <= t <= 64
                                           and m >= 8 * p and m <= 1 << 20):
        raise ValueError("navop 密文 KDF 参数超出合法区间")
    key = _navop_kdf(passphrase, base64.b64decode(record["salt"]))
    try:
        plain = AESGCM(key).decrypt(base64.b64decode(record["nonce"]),
                                    base64.b64decode(record["ciphertext"]), None)
    except Exception as exc:
        raise ValueError("navop 包解密失败 (密码错误、文件损坏或格式不符)") from exc
    return plain.decode("utf-8")


# ---------------------------------------------------------------- 脱敏

_SENSITIVE_KEYS = {"password", "passphrase", "private_key", "private_key_content", "send"}
_SENSITIVE_SUFFIXES = ("_password", "_passphrase", "_private_key", "_private_key_content")


def _is_sensitive(key: str) -> bool:
    return (key in _SENSITIVE_KEYS or
            any(key.endswith(s) for s in _SENSITIVE_SUFFIXES))


def _redact(value):
    """镜像 navop redact_sensitive_value: 敏感键的字符串值置空, secrets 对象内字符串置空。"""
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if _is_sensitive(k):
                out[k] = "" if isinstance(v, str) else v
            elif k == "secrets" and isinstance(v, dict):
                out[k] = {sk: ("" if isinstance(sv, str) else sv) for sk, sv in v.items()}
            else:
                out[k] = _redact(v)
        return out
    if isinstance(value, list):
        return [_redact(v) for v in value]
    return value


def _params_json(d: dict) -> str:
    return json.dumps(d, ensure_ascii=False, separators=(",", ":"))


# ---------------------------------------------------------------- writer

def _ssh_params(conn: IRConnection) -> tuple[dict, list[str]]:
    """IR ssh 连接 -> navop SshParams; 返回 (params, warns)。"""
    warns: list[str] = []
    if conn.key_content:
        body = {"private_key": conn.key_content}
        if conn.password:
            body["passphrase"] = conn.password
        am = {"PrivateKeyContent": body}
    elif conn.key_path:
        body = {"key_path": conn.key_path}
        if conn.password:
            body["passphrase"] = conn.password
        am = {"PrivateKey": body}
    elif conn.auth_type == "agent":
        am = {"Agent": None}
    else:
        if conn.auth_type in ("none", "keyboard-interactive") and not conn.password:
            warns.append(f"[{conn.name}] {conn.auth_type or 'none'} 认证无密码可存, 留空")
        am = {"Password": {"password": conn.password}}
    params: dict = {"host": conn.host, "port": conn.port or DEFAULT_PORTS["ssh"],
                    "username": conn.username, "auth_method": am}
    if conn.auth_type == "keyboard-interactive":
        params["keyboard_interactive"] = True
    return params, warns


def _rdp_vnc_params(c: IRConnection, irp: str) -> dict:
    p: dict = {"protocol": "Vnc" if irp == "vnc" else "Rdp",
               "host": c.host, "port": c.port or DEFAULT_PORTS[irp]}
    if c.username:
        p["username"] = c.username
    if c.password:
        p["password"] = c.password
    if c.domain:
        p["domain"] = c.domain
    return p


def write_navop(db: IRDatabase, path: str | Path,
                export_password: str | None = None) -> str:
    """写出 navop 迁移包 JSON; 返回输出路径。

    有 export_password: v3 + encrypted_credentials (全部连接按 index 覆盖),
    导入端需同一密码。无: 明文 params 降级 (密码明文进包), 导入端无需密码。
    """
    plan: list[IRConnection] = []
    for c in db.connections:
        if c.protocol not in IR_TO_NAVOP:
            db.report.skip(f"[{c.name}] 协议 {c.protocol} 无 navop 对应类型, 跳过")
            continue
        if c.proxy or c.tunnels or c.jump_ref:
            db.report.warn(f"[{c.name}] 代理/隧道/跳板不迁移")
        plan.append(c)

    credentials: list[dict] = []
    bundle_connections: list[dict] = []
    full_params: list[str] = []
    for i, c in enumerate(plan):
        if c.protocol == "ssh":
            params, warns = _ssh_params(c)
            for w in warns:
                db.report.warn(w)
        elif c.protocol in ("rdp", "vnc"):
            params = _rdp_vnc_params(c, c.protocol)
        elif c.protocol == "telnet":
            if not (c.username or c.password):
                params = {"host": c.host, "port": c.port or DEFAULT_PORTS["telnet"]}
            elif export_password:
                cid = i + 1  # 包内唯一即可, 导入端重映射本地 id
                credentials.append({"id": cid, "name": c.name,
                                    "username": c.username or None,
                                    "password": c.password or None})
                params = {"host": c.host, "port": c.port or DEFAULT_PORTS["telnet"],
                          "credential_reference": {"credential_id": cid,
                                                    "username": bool(c.username),
                                                    "password": bool(c.password)}}
            else:
                # 降级模式没有密文载荷, 钥匙串条目无处安放: 改用连接内提示输入
                params = {"host": c.host, "port": c.port or DEFAULT_PORTS["telnet"],
                          "prompt_username": bool(c.username),
                          "prompt_password": bool(c.password)}
                db.report.warn(f"[{c.name}] 明文降级无法携带 telnet 凭据, "
                               "已设为连接时提示输入")
        elif c.protocol == "serial":
            if not c.host:
                db.report.warn(f"[{c.name}] serial 设备路径为空, 导入后需手工补全")
            params = {"port_name": c.host, "baud_rate": c.port or DEFAULT_PORTS["serial"]}
        else:  # ftp
            params = {"host": c.host or "127.0.0.1", "port": c.port or DEFAULT_PORTS["ftp"],
                      "username": c.username, "password": c.password,
                      "passive_mode": True, "use_tls": False}
        bundle_connections.append({
            "name": c.name,
            "connection_type": IR_TO_NAVOP[c.protocol],
            "params": _params_json(params if not export_password else _redact(params)),
            "workspace": c.group or None,
            "remark": c.notes or None,
            "sync_enabled": True,
        })
        full_params.append(_params_json(params))

    bundle: dict = {"version": BUNDLE_VERSION, "exported_at": int(time.time()),
                    "workspaces": [{"name": g} for g in db.group_names()],
                    "connections": bundle_connections}
    if export_password:
        # 导入端硬约束: payload 必须覆盖全部连接 (逐 index), 此处天然满足
        payload = {"version": PAYLOAD_VERSION,
                   "connections": [{"index": i, "params": p}
                                    for i, p in enumerate(full_params)],
                   "credentials": credentials}
        bundle["encrypted_credentials"] = {
            "format": CREDENTIALS_FORMAT,
            "ciphertext": _navop_seal(_params_json(payload), export_password)}
        db.report.ok(f"凭据已按导出密码加密 (Argon2id + AES-256-GCM, 覆盖 {len(full_params)} 条连接)")
    else:
        db.report.warn("未提供导出密码, 降级为明文 params (包内可见密码, 导入端无需密码, "
                       "请勿外传此文件)")

    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(bundle, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return str(out)


# ---------------------------------------------------------------- reader


def read_navop(path: str | Path, password: str | None = None) -> IRDatabase:
    """读 navop 迁移包 JSON -> IRDatabase (密码/私钥进 IR, 不认识的类型 skip)。"""
    p = Path(path)
    if p.is_dir():
        raise ValueError("navop 迁移包是应用内导出的单个 JSON 文件, 请填具体文件路径")
    raw = json.loads(p.read_text(encoding="utf-8"))
    version = raw.get("version", 0)
    if version > BUNDLE_VERSION:
        raise ValueError(f"navop 迁移包版本 {version} 高于支持的 {BUNDLE_VERSION}")

    payload_conns: dict[int, str] = {}
    vault: dict[int, dict] = {}
    cloud_vault: dict[str, dict] = {}
    enc = raw.get("encrypted_credentials")
    if enc:
        if not password:
            raise ValueError("navop 迁移包含加密凭据, 需密码导入 (缺 --navop-password)")
        if enc.get("format") != CREDENTIALS_FORMAT:
            raise ValueError(f"不支持的 navop 凭据格式: {enc.get('format')}")
        payload = json.loads(_navop_open(enc.get("ciphertext", ""), password))
        if payload.get("version", 0) > PAYLOAD_VERSION:
            raise ValueError(f"navop 凭据载荷版本 {payload.get('version')} 高于支持版本")
        for cc in payload.get("connections", []):
            payload_conns[int(cc["index"])] = cc.get("params", "")
        for e in payload.get("credentials", []):
            vault[int(e["id"])] = e
            if e.get("cloud_id"):
                cloud_vault[e["cloud_id"]] = e
    legacy_enc_warned = False

    db = IRDatabase()
    for idx, b in enumerate(raw.get("connections", [])):
        ctype = b.get("connection_type", "")
        irp = NAVOP_TO_IR.get(ctype)
        if irp is None:
            db.report.skip(f"[{b.get('name', '?')}] navop 类型 {ctype} 不支持, 跳过")
            continue
        p = json.loads(b.get("params") or "{}")
        if idx in payload_conns and payload_conns[idx]:
            p = json.loads(payload_conns[idx])
        c = IRConnection(id=str(idx), name=b.get("name", ""), protocol=irp,
                         group=b.get("workspace") or "", notes=b.get("remark") or "",
                         source_tool="navop")
        if irp == "ssh":
            _fill_ssh(c, p, vault, cloud_vault, db.report)
        elif irp in ("rdp", "vnc"):
            c.host, c.port = p.get("host", ""), p.get("port") or DEFAULT_PORTS[irp]
            c.username = p.get("username") or ""
            c.password = p.get("password") or ""
            c.domain = p.get("domain") or ""
            c.auth_type = "password"
            for k in ("read_only", "audio_playback", "proxy", "rdp"):
                if p.get(k) not in (None, False, {}):
                    c.options[f"navop_{k}"] = p[k]
        elif irp == "telnet":
            c.host, c.port = p.get("host", ""), p.get("port") or DEFAULT_PORTS["telnet"]
            _fill_ref(c, p, vault, cloud_vault, db.report)
            if p.get("login_script"):
                db.report.warn(f"[{c.name}] telnet 登录脚本未迁移 (navop 内重新配置)")
        elif irp == "serial":
            c.host = p.get("port_name", "")
            c.port = p.get("baud_rate") or DEFAULT_PORTS["serial"]
        else:  # ftp
            c.host = p.get("host", "")
            c.port = p.get("port") or DEFAULT_PORTS["ftp"]
            c.username = p.get("username") or ""
            c.password = p.get("password") or ""
            c.auth_type = "password"
            c.options["navop_passive_mode"] = p.get("passive_mode", True)
            c.options["navop_use_tls"] = p.get("use_tls", False)
        if p.get("sftp_account"):
            c.options["navop_sftp_account"] = _redact(p["sftp_account"])

        # v2 旧包: 可见 params 里密码是源主密钥 ENC: 密文, 无法解密
        for field in ("password", "key_content", "key_path"):
            v = getattr(c, field, "")
            if isinstance(v, str) and v.startswith("ENC:"):
                setattr(c, field, "")
                if not legacy_enc_warned:
                    db.report.warn("检测到 v2 旧包凭据 (源主密钥 ENC: 加密), 密码不可解密, "
                                   "相关字段已置空 (建议从 navop 重新导出 v3 包)")
                    legacy_enc_warned = True
        c.password_available = bool(c.password or c.key_content)
        db.add(c)
    return db


def _fill_ref(c: IRConnection, p: dict, vault: dict[int, dict],
              cloud_vault: dict[str, dict], rep: Report) -> None:
    ref = p.get("credential_reference") or {}
    entry = vault.get(int(ref["credential_id"])) if ref.get("credential_id") is not None else None
    if entry is None and ref.get("credential_cloud_id"):
        entry = cloud_vault.get(ref["credential_cloud_id"])
    if entry is None:
        if ref:
            rep.warn(f"[{c.name}] 凭据引用 (id={ref.get('credential_id')}) 不在包内, 密码不可得")
        return
    if entry.get("username"):
        c.username = entry["username"]
    if entry.get("password"):
        c.password = entry["password"]
    if entry.get("passphrase") and not c.password:
        c.password = entry["passphrase"]
    if entry.get("private_key_content"):
        c.key_content = entry["private_key_content"]
    if entry.get("private_key_path") and not c.key_path:
        c.key_path = entry["private_key_path"]
    c.auth_type = "key" if (c.key_content or c.key_path) else "password"


def _fill_ssh(c: IRConnection, p: dict, vault: dict[int, dict],
              cloud_vault: dict[str, dict], rep: Report, depth: int = 0) -> None:
    c.host = p.get("host", "")
    c.port = p.get("port") or DEFAULT_PORTS["ssh"]
    c.username = p.get("username") or ""
    am = p.get("auth_method")
    if isinstance(am, dict) and am:
        kind, body = next(iter(am.items()))
        body = body or {}
        if kind == "Password":
            c.auth_type = "password"
            c.password = body.get("password") or ""
        elif kind == "PrivateKey":
            c.auth_type = "key"
            c.key_path = body.get("key_path") or ""
            c.password = body.get("passphrase") or ""
        elif kind == "PrivateKeyContent":
            c.auth_type = "key"
            c.key_content = body.get("private_key") or ""
            c.password = body.get("passphrase") or ""
        elif kind in ("Agent", "Pageant"):
            c.auth_type = "agent"
        elif kind == "None":
            c.auth_type = "none"
        elif kind == "Chain":
            if depth > 4:
                rep.warn(f"[{c.name}] 多因素认证嵌套过深, 停止展开")
            else:
                rep.warn(f"[{c.name}] 多因素认证仅取首个因素")
                first = body[0] if isinstance(body, list) and body else None
                if first:
                    inner = dict(p)
                    inner["auth_method"] = first
                    _fill_ssh(c, inner, vault, cloud_vault, rep, depth + 1)
        else:
            rep.warn(f"[{c.name}] 未知 SSH 认证方式 {kind}")
    # 钥匙串引用补充 (navop 原生 vault 凭据)
    ref = p.get("credential_reference") or {}
    entry = vault.get(int(ref["credential_id"])) if ref.get("credential_id") is not None else None
    if entry is None and ref.get("credential_cloud_id"):
        entry = cloud_vault.get(ref["credential_cloud_id"])
    if entry:
        if entry.get("username") and not c.username:
            c.username = entry["username"]
        if entry.get("password") and not c.password:
            c.password = entry["password"]
        if entry.get("private_key_content") and not c.key_content:
            c.key_content = entry["private_key_content"]
            c.auth_type = "key"
    if p.get("keyboard_interactive"):
        c.auth_type = "keyboard-interactive"

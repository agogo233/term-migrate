"""term-migrate 内置回归测试: python3 tmigrate.py selftest。

覆盖:
  1. redb_reader: PageNumber 编码 + 合成 redb 数据库解析 + NyaTerm reader
  2. MeatShell: sessions.json 读取 -> IR -> 导出 -> 再读语义等价
  3. OxideTerm: connections.json 写/读往返 + .oxide v2 容器解码
  4. uniTerm: 写/读往返
  5. MobaXterm: 真实 Bookmarks 样例 (UTF-16LE + 密码加密) 解密读取 + 写/读往返
  6. Navop: 迁移包 JSON v3 加密/明文降级 写->读 往返 + 错密码/缺密码拒收 + v2 ENC: 置空
  7. NyaTerm 写入: 官方 session-import JSON (密码内联/私钥提 key_ref+去重/serial/local)
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import struct
import sys
import tempfile
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from formats import meatshell, mobaxterm, navop, nyaterm, oxideterm, uniterm
from ir import IRConnection, IRDatabase, IRProxy, IRTunnel
from redb_reader import PageNumber, RedbFile

FAILURES: list[str] = []


def check(label: str, cond: bool) -> None:
    print(f"  {'PASS' if cond else 'FAIL'}  {label}")
    if not cond:
        FAILURES.append(label)


# ---------------------------------------------------------------- 合成 redb

def build_leaf_page(pairs: list[tuple[bytes, bytes]], page_size: int = 4096) -> bytes:
    n = len(pairs)
    header = 4 + 8 * n
    keys = b"".join(k for k, _ in pairs)
    vals = b"".join(v for _, v in pairs)
    if header + len(keys) + len(vals) > page_size:
        raise ValueError("合成页溢出")
    page = bytearray(page_size)
    page[0] = 1  # LEAF
    struct.pack_into("<H", page, 2, n)
    off = header
    for i, (k, _) in enumerate(pairs):
        off += len(k)
        struct.pack_into("<I", page, 4 + 4 * i, off)
    for i, (_, v) in enumerate(pairs):
        off += len(v)
        struct.pack_into("<I", page, 4 + 4 * n + 4 * i, off)
    page[header:off] = keys + vals
    return bytes(page)


def btree_header_bytes(pn: PageNumber, length: int = 0) -> bytes:
    return pn.encode() + b"\x00" * 16 + struct.pack("<Q", length)


def table_def_bytes(root_pn: PageNumber | None, length: int = 0) -> bytes:
    b = bytearray()
    b.append(3)  # TableType::Normal
    b += struct.pack("<Q", length)
    if root_pn is None:
        b.append(0)
        return bytes(b)
    b.append(1)
    b += btree_header_bytes(root_pn)
    b.append(0)  # fixed_key_size = None
    b.append(0)  # fixed_value_size = None
    b += struct.pack("<I", 1)  # key_alignment
    b += struct.pack("<I", 1)  # value_alignment
    b += struct.pack("<I", 4) + b"&str"
    b += b"&[u8]"
    return bytes(b)


def build_redb(user_tables: dict[str, list[tuple[bytes, bytes]]]) -> bytes:
    """单 region 布局: page0=超级头, page1=region 头, page2+=数据页。

    user_root 与 system_root 各为一棵单叶树。数据页分配: 0=user 表定义叶,
    1=system 表定义叶, 2+=各表内容叶。
    """
    page_size = 4096
    region_header_pages = 1
    region_max = 64

    # 页面布局: 数据页从 index 0 开始 (地址 = 4096*2 + idx*page_size)
    def pn(idx: int) -> PageNumber:
        return PageNumber(0, idx, 0)

    user_def_leaf = build_leaf_page(
        [(name.encode(), table_def_bytes(pn(2 + i))) for i, name in enumerate(user_tables)])
    sys_def_leaf = build_leaf_page([(b".dummy", table_def_bytes(None))])

    pages: list[bytes] = [user_def_leaf, sys_def_leaf]
    for rows in user_tables.values():
        pages.append(build_leaf_page(rows))

    user_root = btree_header_bytes(pn(0), len(user_tables))
    system_root = btree_header_bytes(pn(1), 1)

    header = bytearray(page_size)
    header[:9] = b"redb\x1a\n\xa9\r\n"
    header[9] = 0  # primary slot 0
    struct.pack_into("<I", header, 12, page_size)
    struct.pack_into("<I", header, 16, region_header_pages)
    struct.pack_into("<I", header, 20, region_max)
    struct.pack_into("<I", header, 24, 0)   # num_full_regions
    struct.pack_into("<I", header, 28, len(pages))  # trailing data pages
    slot = bytearray(128)
    slot[0] = 1  # version
    slot[1] = 1  # user_root non-null
    slot[2] = 1  # system_root non-null
    slot[8:40] = user_root
    slot[40:72] = system_root
    header[64:192] = slot

    out = bytearray(header)
    out += b"\x00" * page_size  # region header page
    out += b"".join(pages)
    return bytes(out)


def build_branch_page(children: list[PageNumber], sep_keys: list[bytes], page_size: int = 4096) -> bytes:
    """分支页: mem[0]=2, num_keys@2, checksums@8(16B each), child pages, key offsets, keys。

    children = num_keys + 1, sep_keys = num_keys 个分隔键 (长度无意义, 只用于排序)。
    """
    num_keys = len(sep_keys)
    n_children = num_keys + 1
    assert len(children) == n_children
    checksums_base = 8
    pages_base = checksums_base + 16 * n_children
    key_off_base = pages_base + 8 * n_children
    key_section_start = key_off_base + 4 * num_keys
    keys = b"".join(sep_keys)
    key_ends = []
    off = key_section_start
    for k in sep_keys:
        off += len(k)
        key_ends.append(off)
    page = bytearray(page_size)
    page[0] = 2  # BRANCH
    struct.pack_into("<H", page, 2, num_keys)
    for i in range(n_children):
        page[checksums_base + 16 * i: checksums_base + 16 * i + 16] = b"\x00" * 16
        page[pages_base + 8 * i: pages_base + 8 * i + 8] = children[i].encode()
    for i, e in enumerate(key_ends):
        struct.pack_into("<I", page, key_off_base + 4 * i, e)
    page[key_section_start:off] = keys
    return bytes(page)


NYA_CONN_JSON = json.dumps({
    "id": "11111111-2222-3333-4444-555555555555",
    "name": "web-prod",
    "type": "ssh",
    "host": "10.1.1.5",
    "port": 2222,
    "username": "deploy",
    "encoding": "utf-8",
    "group_id": "g1",
    "description": "生产 Web 机",
    "auth": {"mode": "password", "password": "nya-pw", "has_password": True},
}).encode()

NYA_CONN2_JSON = json.dumps({
    "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    "name": "nas",
    "type": "telnet",
    "host": "192.168.1.1",
    "port": 23,
    "username": "admin",
    "auth": {"mode": "none"},
}).encode()

NYA_CONN3_JSON = json.dumps({
    "id": "cccccccc-dddd-eeee-ffff-000000000001",
    "name": "key-host",
    "type": "ssh",
    "host": "10.1.1.9",
    "port": 22,
    "username": "ops",
    "auth": {"mode": "key", "key_id": "k1"},
}).encode()

NYA_CONN4_JSON = json.dumps({
    "id": "cccccccc-dddd-eeee-ffff-000000000002",
    "name": "key-enc",
    "type": "ssh",
    "host": "10.1.1.10",
    "port": 22,
    "username": "ops",
    "auth": {"mode": "key", "key_id": "k2"},
}).encode()

NYA_GROUP_JSON = json.dumps({"id": "g1", "name": "生产"}).encode()
NYA_CRED_JSON = json.dumps({"id": "k1", "name": "id_rsa", "path": "/home/u/.ssh/id_rsa",
                            "passphrase": "key-pass"}).encode()
NYA_CRED2_JSON = json.dumps({"id": "k2", "name": "enc_key", "path": "/k/x",
                             "passphrase": "hidden", "encrypted": True}).encode()


def test_redb_and_nyaterm() -> None:
    print("== redb_reader / nyaterm ==")
    # PageNumber 编码往返
    for order, idx, region in ((0, 3, 5), (2, 7, 1), (0, 1, 0)):
        raw = PageNumber(region, idx, order).encode()
        got = PageNumber.decode(raw)
        check(f"PageNumber 往返 r{region} i{idx} o{order}",
              got == PageNumber(region, idx, order))

    redb_bytes = build_redb({
        "connections": [(b"connections/c1", NYA_CONN_JSON), (b"connections/c2", NYA_CONN2_JSON),
                        (b"connections/c3", NYA_CONN3_JSON), (b"connections/c4", NYA_CONN4_JSON)],
        "groups": [(b"groups/g1", NYA_GROUP_JSON)],
        "credentials": [(b"credentials/credential/k1", NYA_CRED_JSON),
                        (b"credentials/credential/k2", NYA_CRED2_JSON)],
    })
    with tempfile.TemporaryDirectory() as td:
        db_file = Path(td) / "nyaterm.redb"
        db_file.write_bytes(redb_bytes)
        rf = RedbFile(db_file)
        check("表清单", rf.tables() == ["connections", "credentials", "groups"])
        rows = rf.iter_table("connections")
        check("connections 行数", len(rows) == 4)

        db = nyaterm.read_nyaterm(db_file)
        check("NyaTerm 连接数", len(db.connections) == 4)
        c1 = next(c for c in db.connections if c.name == "web-prod")
        check("NyaTerm ssh 字段", c1.protocol == "ssh" and c1.host == "10.1.1.5"
              and c1.port == 2222 and c1.username == "deploy"
              and c1.password == "nya-pw" and c1.password_available
              and c1.group == "生产" and c1.notes == "生产 Web 机")
        c2 = next(c for c in db.connections if c.name == "nas")
        check("NyaTerm telnet/none", c2.protocol == "telnet" and c2.auth_type == "none")
        c3 = next(c for c in db.connections if c.name == "key-host")
        check("NyaTerm 密钥口令读取", c3.auth_type == "key"
              and c3.key_path == "/home/u/.ssh/id_rsa"
              and c3.password == "key-pass" and c3.password_available)
        c4 = next(c for c in db.connections if c.name == "key-enc")
        check("NyaTerm 加密口令置空+提示", c4.auth_type == "key" and c4.password == ""
              and not c4.password_available
              and any(t == "info" and "key-enc" in m and "口令" in m
                      for t, m in db.report.items))

        # zip 便携快照变体
        zip_file = Path(td) / "portable.zip"
        with zipfile.ZipFile(zip_file, "w") as zf:
            zf.writestr("nyaterm.redb", redb_bytes)
        db2 = nyaterm.read_nyaterm(zip_file)
        check("NyaTerm zip 快照", len(db2.connections) == 4)

    # 分支页 (BRANCH) 覆盖: 表定义树与 connections 表 root 均为分支页
    def pn_data(idx: int) -> PageNumber:
        return PageNumber(0, idx, 0)

    def_leaf_left = build_leaf_page(
        [(b"connections", table_def_bytes(pn_data(4)))])
    def_leaf_right = build_leaf_page([
        (b"credentials", table_def_bytes(pn_data(6))),
        (b"groups", table_def_bytes(pn_data(5))),
    ])
    conn_leaf_left = build_leaf_page([(b"connections/c1", NYA_CONN_JSON)])
    conn_leaf_right = build_leaf_page([(b"connections/c2", NYA_CONN2_JSON)])
    conn_branch = build_branch_page([pn_data(2), pn_data(3)], [b"m"])
    groups_leaf = build_leaf_page([(b"groups/g1", NYA_GROUP_JSON)])
    cred_leaf = build_leaf_page([(b"credentials/credential/k1", NYA_CRED_JSON)])
    def_branch = build_branch_page([pn_data(0), pn_data(1)], [b"b"])
    sys_leaf = build_leaf_page([(b".dummy", table_def_bytes(None))])

    pages = [def_leaf_left, def_leaf_right, conn_leaf_left, conn_leaf_right,
             conn_branch, groups_leaf, cred_leaf, def_branch, sys_leaf]
    user_root = btree_header_bytes(pn_data(7), 2)
    system_root = btree_header_bytes(pn_data(8), 1)
    header = bytearray(4096)
    header[:9] = b"redb\x1a\n\xa9\r\n"
    header[9] = 0
    struct.pack_into("<I", header, 12, 4096)
    struct.pack_into("<I", header, 16, 1)
    struct.pack_into("<I", header, 20, 64)
    struct.pack_into("<I", header, 24, 0)
    struct.pack_into("<I", header, 28, len(pages))
    slot = bytearray(128)
    slot[0] = 1
    slot[1] = 1
    slot[2] = 1
    slot[8:40] = user_root
    slot[40:72] = system_root
    header[64:192] = slot
    branch_redb = bytes(header) + b"\x00" * 4096 + b"".join(pages)

    with tempfile.TemporaryDirectory() as td:
        f = Path(td) / "branch.redb"
        f.write_bytes(branch_redb)
        db3 = nyaterm.read_nyaterm(f)
        check("redb 分支页遍历", len(db3.connections) == 2
              and {c.name for c in db3.connections} == {"web-prod", "nas"})


# ---------------------------------------------------------------- MeatShell

def test_meatshell() -> None:
    print("== meatshell ==")
    doc = {
        "sessions": [
            {"id": "ms-1", "name": "prod", "host": "h1", "port": 22, "user": "root",
             "auth": "password", "password": meatshell.ms_seal_export("s3cr3t"),
             "kind": "ssh", "group": "核心", "note": "n1",
             "forwards": [{"kind": "local", "bind_addr": "127.0.0.1", "bind_port": 8080,
                           "host": "db", "host_port": 5432, "name": "pg", "auto_start": True}],
             "encoding": "GBK", "term_type": "xterm", "x11_forwarding_enabled": True},
            {"id": "ms-2", "name": "win", "host": "h2", "port": 3389, "user": "admin",
             "kind": "rdp", "rdp_domain": "CORP", "rdp_network": "lan", "rdp_gfx": False,
             "rdp_sound": True, "rdp_clipboard": False, "rdp_width": 1920, "rdp_height": 1080},
        ],
    }
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "sessions.json"
        src.write_text(json.dumps(doc), encoding="utf-8")
        db = meatshell.read_meatshell(src)
        check("MeatShell 读入", len(db.connections) == 2
              and db.connections[0].password == "s3cr3t"
              and db.connections[0].tunnels[0].host == "db"
              and db.connections[0].options["encoding"] == "GBK")
        check("MeatShell RDP options", db.connections[1].options["rdp_domain"] == "CORP"
              and db.connections[1].options["rdp_gfx"] is False
              and db.connections[1].options["rdp_width"] == 1920)

        out = meatshell.write_meatshell(db, Path(td) / "export.json")
        doc2 = json.loads(out.read_text(encoding="utf-8"))
        s1 = doc2["sessions"][0]
        check("MeatShell 导出密码重封", s1["password"].startswith("enc:exp:v1:")
              and meatshell.ms_decrypt_secret(s1["password"], None) == "s3cr3t")
        check("MeatShell 导出隧道", s1["forwards"][0]["host"] == "db"
              and s1["forwards"][0]["host_port"] == 5432)
        s2 = doc2["sessions"][1]
        check("MeatShell 导出 RDP", s2["kind"] == "rdp" and s2["rdp_domain"] == "CORP"
              and s2["rdp_gfx"] is False and s2["rdp_width"] == 1920)

        db2 = meatshell.read_meatshell(out)
        c0 = db2.connections[0]
        check("MeatShell 语义等价", c0.password == "s3cr3t" and c0.group == "核心"
              and c0.tunnels[0].bind_port == 8080 and c0.options["encoding"] == "GBK")


# ---------------------------------------------------------------- OxideTerm

def test_oxideterm() -> None:
    print("== oxideterm ==")
    db = IRDatabase()
    db.add(IRConnection(id="ox-1", name="prod", protocol="ssh", host="h3", port=2200,
                        username="root", auth_type="password", password="p@ss",
                        group="grp", notes="n", color="red",
                        proxy=IRProxy(scheme="socks5", host="1.2.3.4", port=1080),
                        tunnels=[IRTunnel(kind="local", bind_port=9999, host="i", host_port=80)],
                        jump_ref="ox-2", source_tool="test"))
    db.add(IRConnection(id="ox-2", name="jump", protocol="ssh", host="b", port=22,
                        username="u", auth_type="key", key_path="/k", password="kpp",
                        options={"keepalive_interval": 60, "keepalive_max": 5},
                        source_tool="test"))
    db.add(IRConnection(id="ox-3", name="desktop", protocol="rdp", host="h4", port=3389,
                        username="adm", domain="DOM", group="grp",
                        options={"rdp_network": "lan", "rdp_gfx": False}, source_tool="test"))
    db.add(IRConnection(id="ox-4", name="ser", protocol="serial", host="", port=115200,
                        source_tool="test"))
    with tempfile.TemporaryDirectory() as td:
        oxideterm.write_oxideterm(db, td)
        doc = json.loads((Path(td) / "connections.json").read_text(encoding="utf-8"))
        check("Oxide 写入 ssh+rdp", len(doc["connections"]) == 2
              and len(doc["remote_desktop_profiles"]) == 1
              and doc["groups"] == ["grp"])
        secrets = json.loads((Path(td) / "secrets_import.json").read_text(encoding="utf-8"))
        check("Oxide secrets 注入", {s["key"] for s in secrets["secrets"]} == {"password", "passphrase"})
        prof = doc["remote_desktop_profiles"][0]
        check("Oxide RDP profile", prof["domain"] == "DOM"
              and prof["session_options"]["rdp"] == {"networkProfile": "lan",
                                                     "disableGraphicsPipeline": True})

        db2 = oxideterm.read_oxideterm(Path(td) / "connections.json")
        check("Oxide 读回无密码", db2.connections[0].password == ""
              and db2.connections[0].host == "h3" and db2.connections[0].proxy is not None)
        # options/forwards 往返保留 (oxideterm→oxideterm)
        d = json.loads((Path(td) / "connections.json").read_text(encoding="utf-8"))
        c0 = next(x for x in d["connections"] if x["id"] == "ox-1")
        c1 = next(x for x in d["connections"] if x["id"] == "ox-2")
        check("Oxide options 往返", c0["options"].get("jump_host") == "ox-2"
              and c1["options"].get("keep_alive_interval") == 60
              and c1["options"].get("keep_alive_count_max") == 5)
        check("Oxide forwards 往返", c0["forwards"][0]["forward_type"] == "local"
              and c0["forwards"][0]["bind_port"] == 9999
              and c0["forwards"][0]["target_host"] == "i")
        # 二次写入: 已存在 id 应跳过而非追加副本
        oxideterm.write_oxideterm(db, td)
        d2 = json.loads((Path(td) / "connections.json").read_text(encoding="utf-8"))
        check("Oxide 二次写入幂等", len(d2["connections"]) == 2
              and len(d2["remote_desktop_profiles"]) == 1)

    # .oxide v2 容器
    try:
        import argon2
        import msgpack
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    except ImportError:
        print("  SKIP  .oxide 容器用例 (缺 argon2-cffi/msgpack)")
        return
    payload = {"version": 2, "connections": [{
        "source_connection_id": "c1", "name": "prod", "host": "h", "port": 22,
        "username": "root", "auth": {"type": "password", "password": "pw1"},
        "group": "g", "notes": "nn",
        "options": {"jump_host": "c2", "term_type": "xterm",
                    "terminal": {"encoding": "gbk", "session_log_policy": "automatic"}},
    }], "ssh_login_credentials": []}
    body = bytes([oxideterm.OXIDE_PURPOSE_ARCHIVE]) + msgpack.packb([{"n": 1}, payload], use_bin_type=True)
    salt = os.urandom(32)
    m, t, p_ = oxideterm.OXIDE_KDF_PARAMS[1]
    key = argon2.low_level.hash_secret_raw(b"testpass", salt, time_cost=t, memory_cost=m,
                                           parallelism=p_, hash_len=32,
                                           type=argon2.low_level.Type.ID, version=0x13)
    nonce = os.urandom(12)
    header = oxideterm.OXIDE_MAGIC + struct.pack("<IIII", 2, 1, 0, len(body)) + salt + nonce
    with tempfile.TemporaryDirectory() as td:
        f = Path(td) / "bundle.oxide"
        f.write_bytes(header + ChaCha20Poly1305(key).encrypt(nonce, body, header))
        db3 = oxideterm.read_oxideterm(f, "testpass")
        c = db3.connections[0]
        check(".oxide 解码", c.id == "c1" and c.password == "pw1"
              and c.options["encoding"] == "GBK" and c.options["session_log"] == "on"
              and c.jump_ref == "c2")
        try:
            oxideterm.read_oxideterm(f, "wrong")
            check(".oxide 错误口令应失败", False)
        except ValueError:
            check(".oxide 错误口令应失败", True)


# ---------------------------------------------------------------- uniTerm

def test_uniterm() -> None:
    print("== uniterm ==")
    doc = {"groups": [{"id": "g1", "name": "业务"}], "connections": [
        {"id": "u1", "name": "app", "type": "ssh", "host": "10.0.0.9", "port": 22,
         "user": "svc", "authType": "password", "password": "upw", "groupId": "g1",
         "postLoginScript": "tmux a"},
        {"id": "u2", "name": "w2k", "type": "rdp", "host": "10.0.0.10", "port": 3389,
         "user": "adm", "authType": "password", "password": "rpw",
         "rdpFixedWidth": 2560, "rdpSmartSizing": True},
    ]}
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "connections.json"
        src.write_text(json.dumps(doc), encoding="utf-8")
        db = uniterm.read_uniterm(src)
        check("uniTerm 读入", len(db.connections) == 2
              and db.connections[0].password == "upw" and db.connections[0].group == "业务"
              and db.connections[0].options["post_login_script"] == "tmux a")

        out = uniterm.write_uniterm(db, Path(td) / "out.json")
        doc2 = json.loads(out.read_text(encoding="utf-8"))
        check("uniTerm 往返", doc2["connections"][0]["password"] == "upw"
              and doc2["connections"][1]["rdpFixedWidth"] == 2560
              and doc2["connections"][1]["rdpSmartSizing"] is True
              and len(doc2["groups"]) == 1)
        db2 = uniterm.read_uniterm(out)
        check("uniTerm 再读", db2.connections[0].group == "业务"
              and db2.connections[1].options["rdp_smart_sizing"] is True)

        # 勾选子集写入: 悬空 tunnelSSHConnId 被丢弃 + warn
        subset = IRDatabase(connections=[copy.deepcopy(db.connections[0])])
        subset.connections[0].jump_ref = "ghost-id"
        out3 = uniterm.write_uniterm(subset, Path(td) / "out3.json")
        doc3 = json.loads(out3.read_text(encoding="utf-8"))
        check("uniTerm 悬空跳板丢弃",
              "tunnelSSHConnId" not in doc3["connections"][0]
              and any(t == "warn" and "ghost-id" in m for t, m in subset.report.items))


# ---------------------------------------------------------------- MobaXterm

def _moba_encrypt(plain: str, master: str) -> str:
    from cryptography.hazmat.primitives.ciphers import Cipher, modes
    try:
        from cryptography.hazmat.decrepit.ciphers.modes import CFB8
    except ImportError:
        from cryptography.hazmat.primitives.ciphers.modes import CFB8
    key = hashlib.sha512(master.encode("utf-8")).digest()[:32]
    iv = Cipher(__import__("cryptography").hazmat.primitives.ciphers.algorithms.AES(key),
                modes.ECB()).encryptor().update(b"\x00" * 16)
    enc = Cipher(__import__("cryptography").hazmat.primitives.ciphers.algorithms.AES(key),
                 CFB8(iv)).encryptor()
    ct = enc.update(plain.encode("utf-8") + b"\x00") + enc.finalize()
    return base64.b64encode(ct).decode().rstrip("=")


MOBA_INI = """[Bookmarks]
SubRep=生产\\web
ImgNum=51
web1=#109#0%10.0.0.1%22%deploy%-1%-1%%ls -la%%%%%%%%%%%%%%%%%%%
db1=#109#0%10.0.0.2%2222%root%-1%-1%%%%%%%%%%%%%%%%%%%%%
old=#109#2%10.0.0.3%2323%cons%
legacy=#109#1%10.0.0.4%23%admin%
[Passwords]
ssh:22:deploy@10.0.0.1={pw1}
"""


def test_mobaxterm() -> None:
    print("== mobaxterm ==")
    master = "test-master"
    ini_text = MOBA_INI.replace("{pw1}", _moba_encrypt("webpw", master))
    with tempfile.TemporaryDirectory() as td:
        src = Path(td) / "MobaXterm.ini"
        src.write_bytes(b"\xff\xfe" + ini_text.encode("utf-16-le"))
        db = mobaxterm.read_mobaxterm(src, master)
        check("MobaXterm 读入条数", len(db.connections) == 3)
        c1 = next(c for c in db.connections if c.name == "web1")
        check("MobaXterm ssh+解密", c1.protocol == "ssh" and c1.host == "10.0.0.1"
              and c1.port == 22 and c1.username == "deploy"
              and c1.password == "webpw" and c1.group == "生产/web"
              and c1.options["post_login_script"] == "ls -la")
        c2 = next(c for c in db.connections if c.name == "db1")
        check("MobaXterm 非标端口", c2.port == 2222 and c2.password == "")
        check("MobaXterm 不支持类型跳过", all(c.name != "old" for c in db.connections))
        c4 = next(c for c in db.connections if c.name == "legacy")
        check("MobaXterm telnet", c4.protocol == "telnet" and c4.port == 23)

        out = mobaxterm.write_mobaxterm(db, Path(td) / "out.ini")
        db2 = mobaxterm.read_mobaxterm(out, master)
        b1 = next(c for c in db2.connections if c.name == "web1")
        check("MobaXterm 往返", b1.protocol == "ssh" and b1.host == "10.0.0.1"
              and b1.port == 22 and b1.username == "deploy"
              and b1.options["post_login_script"] == "ls -la" and b1.group == "生产/web")
        b1.key_path = "/keys/id_rsa"
        b2 = next(c for c in db2.connections if c.name == "legacy")
        out2 = mobaxterm.write_mobaxterm(
            IRDatabase(connections=[b1, IRConnection(id="", name="v1", protocol="vnc",
                                                     host="v", port=5900, group="test"),
                                    b2], report=db2.report),
            Path(td) / "out2.ini")
        out2_text = out2.open(encoding="utf-8", newline="").read()
        check("MobaXterm 多文件夹 section",
              "[Bookmarks]\r\nSubRep=生产/web" in out2_text
              and "[Bookmarks_1]\r\nSubRep=test" in out2_text)
        db3 = mobaxterm.read_mobaxterm(out2, master)
        check("MobaXterm 多文件夹往返",
              {c.name: c.group for c in db3.connections} == {
                  "web1": "生产/web", "v1": "test", "legacy": "生产/web"}
              and next(c for c in db3.connections if c.name == "web1").key_path == "/keys/id_rsa")

        # 带主密码写入: [Passwords] 段生成 + 自家 reader 读回密码等价
        b1.password = "webpw"  # out.ini 无密码段读回为空, 显式补上
        out3 = mobaxterm.write_mobaxterm(
            IRDatabase(connections=[b1, IRConnection(id="", name="v2", protocol="rdp",
                                                     host="r", port=3389, username="adm",
                                                     password="rdppw", group="t")],
                      report=db3.report),
            Path(td) / "out3.ini", master_password=master)
        out3_text = out3.open(encoding="utf-8", newline="").read()
        check("MobaXterm 密码段写入", "[Passwords]\r\nssh:22:deploy@10.0.0.1=" in out3_text
              and "\r\nrdp:3389:adm@r=" in out3_text)
        db4 = mobaxterm.read_mobaxterm(out3, master)
        b4 = next(c for c in db4.connections if c.name == "web1")
        r4 = next(c for c in db4.connections if c.name == "v2")
        check("MobaXterm 密码往返", b4.password == "webpw" and r4.password == "rdppw")
        # 不带主密码: 保持无密码行为
        out4 = mobaxterm.write_mobaxterm(
            IRDatabase(connections=[IRConnection(id="", name="w", protocol="ssh",
                                                 host="h", port=22, username="u",
                                                 password="p", group="g")], report=db4.report),
            Path(td) / "out4.ini")
        check("MobaXterm 无主密码不写密码", "[Passwords]" not in
              out4.open(encoding="utf-8", newline="").read())
        # 长度变体: 2 字符密码触发 b64 padding 路径; 空 username 被拒; 同端点冲突 warn
        db5 = IRDatabase(connections=[
            IRConnection(id="", name="p2", protocol="ssh", host="h2", port=22,
                         username="u2", password="ab", group="g"),
            IRConnection(id="", name="nouser", protocol="ssh", host="h3", port=22,
                         username="", password="xx", group="g"),
            IRConnection(id="", name="p2dup", protocol="ssh", host="h2", port=22,
                         username="u2", password="different", group="g")])
        out5 = mobaxterm.write_mobaxterm(db5, Path(td) / "out5.ini", master_password=master)
        out5_text = out5.open(encoding="utf-8", newline="").read()
        db6 = mobaxterm.read_mobaxterm(out5, master)
        check("MobaXterm 密码往返-短密码", next(
            c for c in db6.connections if c.name == "p2").password == "ab")
        check("MobaXterm label 拒绝+去重",
              "ssh:22:@h3" not in out5_text
              and out5_text.count("ssh:22:u2@h2=") == 1
              and any(t == "warn" and "不同密码" in m for t, m in db5.report.items))


# ---------------------------------------------------------------- navop

def test_navop() -> None:
    print("== navop ==")
    try:
        import argon2  # noqa: F401
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401
    except ImportError:
        print("  SKIP  navop (缺 argon2-cffi/cryptography)")
        return

    def mkdb() -> IRDatabase:
        db = IRDatabase()
        db.add(IRConnection(id="", name="pw", protocol="ssh", host="a", port=22,
                            username="root", password="P1", group="ops", notes="note-pw"))
        db.add(IRConnection(id="", name="keyc", protocol="ssh", host="b", port=22,
                            username="u", auth_type="key", key_content="FAKEKEY",
                            password="keypass", group="ops"))
        db.add(IRConnection(id="", name="keyp", protocol="ssh", host="b2", port=22,
                            username="u", auth_type="key", key_path="/k/ed25519",
                            password="kpass"))
        db.add(IRConnection(id="", name="agent", protocol="ssh", host="c", port=2222,
                            username="ag", auth_type="agent"))
        db.add(IRConnection(id="", name="w2k", protocol="rdp", host="d", port=3389,
                            username="adm", password="rpw", domain="CORP"))
        db.add(IRConnection(id="", name="v1", protocol="vnc", host="e", port=5900,
                            username="vu", password="vpw"))
        db.add(IRConnection(id="", name="tnet", protocol="telnet", host="f", port=23,
                            username="tu", password="tpw", group="ops"))
        db.add(IRConnection(id="", name="com1", protocol="serial", host="COM3",
                            port=115200))
        db.add(IRConnection(id="", name="ftps", protocol="ftp", host="g", port=21,
                            username="fu", password="fpw"))
        db.add(IRConnection(id="", name="loc", protocol="local"))
        db.add(IRConnection(id="", name="msh", protocol="mosh", host="h"))
        return db

    with tempfile.TemporaryDirectory() as td:
        # 加密包: 写 -> 读 (同密码)
        f1 = Path(td) / "n1.json"
        dbw = mkdb()
        navop.write_navop(dbw, f1, export_password="exp")
        raw1 = json.loads(f1.read_text(encoding="utf-8"))
        vis = [c for c in raw1["connections"]]
        ssh_pw = next(c for c in vis if c["name"] == "pw")
        check("Navop 加密包结构",
              "encrypted_credentials" in raw1
              and raw1["encrypted_credentials"]["format"] == navop.CREDENTIALS_FORMAT
              and raw1["version"] == 3)
        check("Navop 可见 params 脱敏",
              "P1" not in json.dumps(vis, ensure_ascii=False)
              and json.loads(ssh_pw["params"])["auth_method"]["Password"]["password"] == "")
        db2 = navop.read_navop(f1, "exp")
        by = {c.name: c for c in db2.connections}
        check("Navop ssh 密码往返", by["pw"].password == "P1" and by["pw"].group == "ops"
              and by["pw"].notes == "note-pw" and by["pw"].password_available)
        check("Navop 私钥+口令往返", by["keyc"].key_content == "FAKEKEY"
              and by["keyc"].password == "keypass" and by["keyc"].auth_type == "key")
        check("Navop key_path 往返", by["keyp"].key_path == "/k/ed25519"
              and by["keyp"].password == "kpass" and by["keyp"].auth_type == "key")
        check("Navop agent", by["agent"].auth_type == "agent" and by["agent"].port == 2222)
        check("Navop rdp/vnc", by["w2k"].domain == "CORP" and by["w2k"].password == "rpw"
              and by["v1"].protocol == "vnc" and by["v1"].password == "vpw")
        check("Navop telnet 钥匙串往返", by["tnet"].username == "tu"
              and by["tnet"].password == "tpw")
        check("Navop serial/ftp", by["com1"].host == "COM3" and by["com1"].port == 115200
              and by["ftps"].password == "fpw")
        check("Navop 协议 skip", "loc" not in by and "msh" not in by
              and any(t == "skip" for t, _ in dbw.report.items))
        try:
            navop.read_navop(f1, "wrong")
            check("Navop 错密码应失败", False)
        except ValueError:
            check("Navop 错密码应失败", True)
        try:
            navop.read_navop(f1, None)
            check("Navop 加密包缺密码应失败", False)
        except ValueError:
            check("Navop 加密包缺密码应失败", True)

        # 无密码: 明文降级 (telnet 凭据无法携带, 改为提示输入)
        f2 = Path(td) / "n2.json"
        dbw2 = mkdb()
        navop.write_navop(dbw2, f2)
        raw2 = json.loads(f2.read_text(encoding="utf-8"))
        pw_visible = next(c for c in raw2["connections"] if c["name"] == "pw")
        check("Navop 明文降级", "encrypted_credentials" not in raw2
              and json.loads(pw_visible["params"])["auth_method"]["Password"]["password"] == "P1")
        db4 = navop.read_navop(f2)
        by2 = {c.name: c for c in db4.connections}
        check("Navop 明文降级往返", by2["pw"].password == "P1"
              and by2["tnet"].password == ""
              and any(t == "warn" and "telnet 凭据" in m for t, m in dbw2.report.items))

        # v2 旧包: 密码是源主密钥 ENC: 密文, 不可解密 -> 置空 + warn
        legacy = {"version": 2, "exported_at": 0, "workspaces": [], "connections": [
            {"name": "old", "connection_type": "SshSftp",
             "params": json.dumps({"host": "z", "port": 22, "username": "ou",
                                   "auth_method": {"Password": {"password": "ENC:xxxx"}}}),
             "sync_enabled": True}]}
        f3 = Path(td) / "n3.json"
        f3.write_text(json.dumps(legacy), encoding="utf-8")
        db5 = navop.read_navop(f3)
        old = db5.connections[0]
        check("Navop v2 ENC: 置空+warn", old.password == "" and not old.password_available
              and any(t == "warn" and "v2" in m for t, m in db5.report.items))


# ---------------------------------------------------------------- nyaterm 写入

def test_nyaterm_write() -> None:
    print("== nyaterm 写入 ==")

    with tempfile.TemporaryDirectory() as td:
        key_file = Path(td) / "ed25519"
        key_file.write_text("FILEKEY", encoding="utf-8")
        db = IRDatabase()
        db.add(IRConnection(id="", name="pw", protocol="ssh", host="a", port=22,
                            username="root", password="P1", group="ops",
                            notes="note-pw", tags=["t1", "t2"]))
        db.add(IRConnection(id="", name="keyc", protocol="ssh", host="b", port=22,
                            username="u", auth_type="key", key_content="FAKEKEY",
                            password="keypass"))
        db.add(IRConnection(id="", name="keyp", protocol="ssh", host="b2", port=22,
                            username="u", auth_type="key", key_path=str(key_file),
                            password="kpass", group="ops"))
        db.add(IRConnection(id="", name="keyp2", protocol="ssh", host="b3", port=22,
                            username="u", auth_type="key", key_path=str(key_file)))
        db.add(IRConnection(id="", name="agent", protocol="ssh", host="c", port=22,
                            username="ag", auth_type="agent"))
        db.add(IRConnection(id="", name="tnet", protocol="telnet", host="f", port=23,
                            password="tpw"))
        db.add(IRConnection(id="", name="com1", protocol="serial", host="COM3",
                            port=115200))
        db.add(IRConnection(id="", name="loc", protocol="local",
                            options={"shell_path": "/bin/bash"}))
        db.add(IRConnection(id="", name="w2k", protocol="rdp", host="d", port=3389))
        db.add(IRConnection(id="", name="px", protocol="ssh", host="p", port=22,
                            username="pxu", password="ppw",
                            proxy=IRProxy(scheme="socks5", host="127.0.0.1", port=1080)))
        db.add(IRConnection(id="", name="nouser", protocol="ssh", host="nu", port=22))
        db.add(IRConnection(id="", name="noshell", protocol="local"))
        out = Path(td) / "import.json"
        nyaterm.write_nyaterm(db, out)
        raw = json.loads(out.read_text(encoding="utf-8"))
        sessions = {s["name"]: s for s in raw["sessions"]}
        check("NyaTerm 导入 JSON 结构",
              raw["version"] == 1 and len(raw["sessions"]) == 10
              and raw["groups"] == [{"path": ["ops"]}]
              and any(t == "skip" and "w2k" in m and "手工创建" in m
                      for t, m in db.report.items))
        check("NyaTerm 空用户名/缺 shell 防拒收",
              "username" not in sessions["nouser"]
              and "noshell" not in sessions
              and any(t == "skip" and "noshell" in m for t, m in db.report.items))
        check("NyaTerm 密码内联",
              sessions["pw"]["auth"] == {"mode": "password", "password": "P1"}
              and sessions["pw"]["group_path"] == ["ops"]
              and sessions["pw"]["description"] == "note-pw"
              and sessions["pw"]["tags"] == ["t1", "t2"]
              and sessions["tnet"]["port"] == 23)
        check("NyaTerm 无导入类型汇总提示",
              any(t == "info" and "1 条协议无导入类型" in m for t, m in db.report.items))
        keys = {k["ref"]: k for k in raw["ssh_keys"]}
        check("NyaTerm 内联私钥条目",
              len(raw["ssh_keys"]) == 2 and keys["key-1"]["private_key"] == "FAKEKEY"
              and keys["key-1"]["passphrase"] == "keypass")
        check("NyaTerm key_path 读取+去重",
              sessions["keyp"]["auth"] == {"mode": "key", "key_ref": "key-2"}
              and sessions["keyp2"]["auth"] == {"mode": "key", "key_ref": "key-2"}
              and keys["key-2"]["private_key"] == "FILEKEY"
              and keys["key-2"]["passphrase"] == "kpass")
        check("NyaTerm agent 留空+warn", "auth" not in sessions["agent"]
              and any(t == "warn" and "agent" in m and "px" not in m
                      for t, m in db.report.items))
        check("NyaTerm serial/local",
              sessions["com1"]["port_name"] == "COM3"
              and sessions["com1"]["baud_rate"] == 115200
              and "host" not in sessions["com1"]
              and sessions["loc"]["type"] == "local_terminal"
              and sessions["loc"]["shell_path"] == "/bin/bash")
        check("NyaTerm 代理 warn 不丢弃", sessions["px"]["auth"]["password"] == "ppw"
              and any(t == "warn" and "px" in m and "代理" in m
                      for t, m in db.report.items))


# ---------------------------------------------------------------- gui 去重与路径预检

def test_gui_singleton_and_paths() -> None:
    print("== gui 去重与路径预检 ==")
    import threading

    import tmigrate as tm
    import gui as g
    from formats import navop

    with tempfile.TemporaryDirectory() as td:
        d = Path(td)
        (d / "adir").mkdir()
        # 写前预检: 文件型目标填目录 -> 拒绝并给出示例文件名
        try:
            tm._check_target("navop", str(d / "adir"))
            check("目标目录拒绝 navop", False)
        except ValueError as exc:
            check("目标目录拒绝 navop", "navop-import.json" in str(exc))
        try:
            tm._check_target("uniterm", str(d / "adir"))
            check("目标目录拒绝 uniterm", False)
        except ValueError:
            check("目标目录拒绝 uniterm", True)
        try:
            tm._check_target("navop", str(d / "no-such-dir" / "x.json"))
            check("目标父目录不存在拒绝", False)
        except ValueError:
            check("目标父目录不存在拒绝", True)
        # oxideterm 目标语义是目录: 目录 OK, 已存在文件拒绝
        try:
            tm._check_target("oxideterm", str(d / "adir"))
            f = d / "afile"
            f.write_text("x", encoding="utf-8")
            tm._check_target("oxideterm", str(f))
            check("oxideterm 目录语义", False)
        except ValueError:
            check("oxideterm 目录语义", True)
        # 源端: navop 填目录 -> 友好报错 (Windows 下原为 errno 13 Permission denied)
        try:
            navop.read_navop(str(d / "adir"))
            check("navop 源目录报错", False)
        except ValueError as exc:
            check("navop 源目录报错", "单个 JSON" in str(exc))

    # 单实例去重: 特征探测 / raise 复用 / 续心跳 / 无关服务不误判
    server = ThreadingHTTPServer(("127.0.0.1", 0), g.Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    class _OtherHandler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            body = b'{"tool":"other"}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *a) -> None:  # 静音
            pass
    other = ThreadingHTTPServer(("127.0.0.1", 0), _OtherHandler)
    threading.Thread(target=other.serve_forever, daemon=True).start()
    try:
        check("ping 特征识别", g._probe_existing(server.server_port))
        check("无关服务不误判", not g._probe_existing(other.server_port))
        opened: list[str] = []
        orig_open = g.webbrowser.open
        g.webbrowser.open = lambda url: opened.append(url) or True
        try:
            ok = g._raise_existing(server.server_port)
            check("raise 复用实例开新页", ok and len(opened) == 1
                  and opened[0].endswith(f":{server.server_port}/"))
            with g._last_seen_lock:
                check("raise 续心跳", g._last_seen is not None)
        finally:
            g.webbrowser.open = orig_open
    finally:
        server.shutdown()
        other.shutdown()


def run() -> int:
    print("== selftest ==")
    test_redb_and_nyaterm()
    test_meatshell()
    test_oxideterm()
    test_uniterm()
    test_mobaxterm()
    test_navop()
    test_nyaterm_write()
    test_gui_singleton_and_paths()
    print()
    if FAILURES:
        print(f"selftest 失败 {len(FAILURES)} 项: {FAILURES}")
        return 1
    print("selftest 全部通过")
    return 0

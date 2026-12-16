#!/usr/bin/env python3
"""tmigrate: 终端工具会话库互转 CLI。

用法:
  tmigrate.py convert --from meatshell --from-path <目录或文件>
                      --to oxideterm  --to-path <目录或文件>
                      [--secret-key <secret.key>]      # MeatShell 解密密钥
                      [--oxide-passphrase <口令>]      # .oxide 档案包导出口令
                      [--moba-master-password <主密码>] # MobaXterm 密码解密
                      [--navop-password <密码>]        # Navop 迁移包密码 (读加密包/写加密包)
                      [--export-keys <目录>]           # 内联私钥导出目录
  tmigrate.py probe --format <fmt> --path <路径>        # 只读探测, 不写任何文件
  tmigrate.py selftest                                  # 内置回归测试
  tmigrate.py gui [--port 8765] [--no-browser]          # 本地 Web 图形界面

格式: meatshell / oxideterm / uniterm / mobaxterm / nyaterm / navop
  nyaterm 读端基于 .redb 直读, 写端产出官方 session-import JSON (GUI 内导入);
  navop 基于迁移包 JSON (读端需先在 navop 应用内导出)。

依赖: cryptography + argon2-cffi (加密格式解密封装, 含 .oxide 档案包与 navop 迁移包), msgpack (仅 .oxide 档案包)。
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from formats import meatshell, mobaxterm, navop, nyaterm, oxideterm, uniterm  # noqa: E402
from ir import IRDatabase  # noqa: E402

FORMATS = ("meatshell", "oxideterm", "uniterm", "mobaxterm", "nyaterm", "navop")

# oxideterm 的目标语义是目录 (输出 connections.json/secrets_import.json), 其余为单文件
DIR_TARGETS = {"oxideterm"}
FILE_TARGET_HINTS = {"meatshell": "sessions.json", "uniterm": "connections.json",
                     "mobaxterm": "MobaXterm.ini", "nyaterm": "nyaterm-import.json",
                     "navop": "navop-import.json"}


def _check_target(fmt: str, path: str) -> None:
    """写前统一预检: 目录/文件语义校验 + 权限错误友好化 (Windows 填目录 -> errno 13)。"""
    p = Path(path)
    if fmt in DIR_TARGETS:
        if p.exists() and not p.is_dir():
            raise ValueError(f"目标路径 {p} 已存在且不是目录 (OxideTerm 目标应为目录)")
        return
    if p.is_dir():
        raise ValueError(f"目标路径 {p} 是目录, 请填输出文件完整路径"
                         f" (示例: {p / FILE_TARGET_HINTS[fmt]})")
    if not p.parent.is_dir():
        raise ValueError(f"目标目录 {p.parent} 不存在, 请先创建或更换路径")


def do_read(fmt: str, path: str, args: argparse.Namespace) -> IRDatabase:
    if fmt == "meatshell":
        return meatshell.read_meatshell(path, args.secret_key)
    if fmt == "oxideterm":
        return oxideterm.read_oxideterm(path, args.oxide_passphrase)
    if fmt == "uniterm":
        return uniterm.read_uniterm(path)
    if fmt == "mobaxterm":
        return mobaxterm.read_mobaxterm(path, args.moba_master_password)
    if fmt == "nyaterm":
        return nyaterm.read_nyaterm(path)
    if fmt == "navop":
        return navop.read_navop(path, args.navop_password)
    raise ValueError(f"未知格式: {fmt}")


def do_write(fmt: str, db: IRDatabase, path: str, args: argparse.Namespace) -> None:
    _check_target(fmt, path)
    try:
        _do_write(fmt, db, path, args)
    except PermissionError as exc:
        raise ValueError(f"目标路径无写入权限: {exc}") from exc


def _do_write(fmt: str, db: IRDatabase, path: str, args: argparse.Namespace) -> None:
    if fmt == "meatshell":
        out = meatshell.write_meatshell(db, path)
        db.report.info(f"输出: {out}  下一步: meatshell cli import {out} --dry-run")
    elif fmt == "oxideterm":
        oxideterm.write_oxideterm(db, path, export_keys=args.export_keys)
    elif fmt == "uniterm":
        out = uniterm.write_uniterm(db, path)
        db.report.info(f"输出: {out}  替换 uniTerm connections.json 前请先备份")
    elif fmt == "mobaxterm":
        out = mobaxterm.write_mobaxterm(db, path, master_password=args.moba_master_password)
        out_info = f"输出: {out}  导入方式: MobaXterm 会话管理器 -> 导入 ini"
        if args.moba_master_password:
            out_info += "  (已提供主密码, 密码条目加密写入情况见上方报告; 导入端主密码须设为该值)"
        db.report.info(out_info)
    elif fmt == "nyaterm":
        out = nyaterm.write_nyaterm(db, path)
        db.report.info(f"输出: {out}  导入方式: NyaTerm 连接页 -> 导入 -> 选择此 JSON"
                       "  (凭据内联/私钥入导入端加密 vault, 不覆盖现有连接)")
    elif fmt == "navop":
        out = navop.write_navop(db, path, export_password=args.navop_password)
        extra = ("  (加密包: 导入时填同一密码; 目标端需已设主密钥)"
                 if args.navop_password else "  (明文降级: 导入端无需密码)")
        db.report.info(f"输出: {out}  导入方式: navop 设置 -> 迁移 -> 导入连接, 选择此 JSON{extra}")
    else:
        raise ValueError(f"未知格式: {fmt}")


def cmd_convert(args: argparse.Namespace) -> int:
    try:
        db = do_read(args.frm, args.from_path, args)
        if not db.connections:
            print("错误: 源中没有可迁移的连接", file=sys.stderr)
            print(db.report.dump(), file=sys.stderr)
            return 2
        do_write(args.to, db, args.to_path, args)
    except (ValueError, FileNotFoundError) as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 2
    print("\n== 迁移报告 ==")
    print(db.report.dump())
    return 0


def cmd_probe(args: argparse.Namespace) -> int:
    try:
        db = do_read(args.format, args.path, args)
    except (ValueError, FileNotFoundError) as exc:
        print(f"错误: {exc}", file=sys.stderr)
        return 2
    print(f"{args.format}: 读入 {len(db.connections)} 条连接")
    print(db.report.dump())
    return 0


def cmd_selftest(_: argparse.Namespace) -> int:
    from selftest import run
    return run()


def cmd_gui(args: argparse.Namespace) -> int:
    import gui
    return gui.main(port=args.port, no_browser=args.no_browser)


def main() -> int:
    parser = argparse.ArgumentParser(description="终端工具会话库互转")
    sub = parser.add_subparsers(dest="cmd", required=True)

    pc = sub.add_parser("convert", help="格式间转换")
    pc.add_argument("--from", dest="frm", required=True, choices=FORMATS)
    pc.add_argument("--from-path", required=True)
    pc.add_argument("--to", dest="to", required=True, choices=FORMATS)
    pc.add_argument("--to-path", required=True)
    pc.add_argument("--secret-key", default=None, help="MeatShell secret.key (默认自动查找)")
    pc.add_argument("--oxide-passphrase", default=None, help=".oxide 档案包导出口令")
    pc.add_argument("--moba-master-password", default=None, help="MobaXterm 主密码 (读写共用; 源/目标同口令, 导入端须设为同一个)")
    pc.add_argument("--navop-password", default=None, help="Navop 迁移包密码 (读: 解 v3 加密包; 写: 加密导出密码, 缺省明文降级)")
    pc.add_argument("--export-keys", default=None, help="内联私钥导出目录")
    pc.set_defaults(func=cmd_convert)

    pp = sub.add_parser("probe", help="只读探测源文件")
    pp.add_argument("--format", required=True, choices=FORMATS)
    pp.add_argument("--path", required=True)
    pp.add_argument("--secret-key", default=None)
    pp.add_argument("--oxide-passphrase", default=None)
    pp.add_argument("--moba-master-password", default=None)
    pp.add_argument("--navop-password", default=None)
    pp.set_defaults(func=cmd_probe)

    ps = sub.add_parser("selftest", help="内置回归测试")
    ps.set_defaults(func=cmd_selftest)

    pg = sub.add_parser("gui", help="本地 Web 图形界面")
    pg.add_argument("--port", type=int, default=8765)
    pg.add_argument("--no-browser", action="store_true")
    pg.set_defaults(func=cmd_gui)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

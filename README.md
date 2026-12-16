# term-migrate

终端/SSH 工具会话库互转: MeatShell / OxideTerm / uniTerm / NyaTerm / MobaXterm / Navop。

架构: IR 中间表示 + 各工具 reader/writer 适配器。协议降级发生在 writer 端
(不支持的协议跳过并记录到报告)。NyaTerm 读端直读 .redb, 写端产出官方
session-import JSON (NyaTerm 连接页 → 导入 → 选择此 JSON); Navop 基于其原生
迁移包 JSON (读端需先在 navop 应用内「导出连接」, 写端产物经
navop「设置 → 迁移 → 导入连接」入库)。

## CLI 用法

```bash
python3 tmigrate.py convert --from meatshell --from-path <目录或文件> \
                            --to   oxideterm  --to-path   <目录或文件>
python3 tmigrate.py probe  --format nyaterm --path <nyaterm.redb>
python3 tmigrate.py selftest
```

可选参数: `--secret-key <secret.key>` (MeatShell 解密)、`--oxide-passphrase <口令>`
(.oxide 档案包)、`--moba-master-password <主密码>` (MobaXterm 密码解密)、
`--navop-password <密码>` (Navop 迁移包密码: 读 v3 加密包 / 写加密包, 缺省明文降级)、
`--export-keys <目录>` (内联私钥导出)。

Navop 读写均面向其原生「迁移包 JSON」: 读端路径填 navop 应用内
(主页工具栏 → 导出连接) 导出的 JSON; 写端产物填 navop「设置 → 迁移 → 导入连接」
(加密包需填同一密码, 目标端须已设置主密钥; 导入到全量 navop 或 navop-shell,
navop-data 不收终端类型)。

## 图形界面 (GUI)

```bash
python3 tmigrate.py gui            # 启动本地 Web UI 并自动打开浏览器
python3 tmigrate.py gui --no-browser --port 8765
```

仅监听 127.0.0.1, 凭据仅在页面与本机服务间传输。

## 格式支持

| 工具 | 读 | 写 | 说明 |
|---|---|---|---|
| MeatShell | ✓ | ✓ | sessions.json + secret.key (ChaCha20-Poly1305) |
| OxideTerm | ✓ | ✓ | connections.json; .oxide 档案包只读 |
| uniTerm | ✓ | ✓ | connections.json (明文密码) |
| NyaTerm | ✓ | ✓ | 读 nyaterm.redb / 便携 zip 快照; 写官方 session-import JSON (密码内联, 私钥提 ssh_keys[] 按 key_ref 引用) |
| MobaXterm | ✓ | ✓ | MobaXterm.ini [Bookmarks]; 读/写密码需 `--moba-master-password` (legacy 零 IV 加密写入 [Passwords] 段) |
| Navop | ✓ | ✓ | 原生迁移包 JSON (v3); 加密包需 `--navop-password` (Argon2id + AES-256-GCM), 无密码明文降级; telnet 凭据走包内钥匙串 |

## 依赖

`cryptography` (必需); `argon2-cffi` (.oxide 档案包与 navop 迁移包需要);
`msgpack` (仅 .oxide 档案包)。三者缺失时对应格式用例自动 SKIP。

## Windows 单文件版

GitHub Actions (`.github/workflows/gui.yml`) 在 windows-latest 上用
PyInstaller 打包 `tmigrate-gui.exe`, 在 Actions artifact 中下载 (无需安装
Python)。`--noconsole` 启动, 日志见 `%TEMP%\tmigrate-gui.log`。

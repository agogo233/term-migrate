# term-migrate

终端/SSH 工具会话库互转: MeatShell / OxideTerm / uniTerm / NyaTerm / MobaXterm。

架构: IR 中间表示 + 各工具 reader/writer 适配器。协议降级发生在 writer 端
(不支持的协议跳过并记录到报告), NyaTerm 仅支持作为源 (只读)。

## CLI 用法

```bash
python3 tmigrate.py convert --from meatshell --from-path <目录或文件> \
                            --to   oxideterm  --to-path   <目录或文件>
python3 tmigrate.py probe  --format nyaterm --path <nyaterm.redb>
python3 tmigrate.py selftest
```

可选参数: `--secret-key <secret.key>` (MeatShell 解密)、`--oxide-passphrase <口令>`
(.oxide 档案包)、`--moba-master-password <主密码>` (MobaXterm 密码解密)、
`--export-keys <目录>` (内联私钥导出)。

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
| NyaTerm | ✓ | ✗ | nyaterm.redb / 便携 zip 快照, 只读源 |
| MobaXterm | ✓ | ✓ | MobaXterm.ini [Bookmarks]; 读/写密码需 `--moba-master-password` (legacy 零 IV 加密写入 [Passwords] 段) |

## 依赖

`cryptography` (必需); `argon2-cffi` + `msgpack` (仅读 .oxide 档案包需要)。

## Windows 单文件版

GitHub Actions (`.github/workflows/gui.yml`) 在 windows-latest 上用
PyInstaller 打包 `tmigrate-gui.exe`, 在 Actions artifact 中下载 (无需安装
Python)。`--noconsole` 启动, 日志见 `%TEMP%\tmigrate-gui.log`。

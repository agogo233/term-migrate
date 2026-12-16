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

- 仅监听 127.0.0.1, 凭据仅在页面与本机服务间传输。
- **单实例去重**: 已有实例运行时再次启动 (如 Windows exe 二次双击), 不会开新进程,
  而是在已有实例上打开新的浏览器页面; 原进程继续服务。
- 心跳跑在 Web Worker 中, 页面切后台/最小化不会被浏览器节流误杀;
  页面关闭 30s 后服务自动退出 (也可页面内点退出按钮)。
- 目标路径统一预检: 文件型目标 (MeatShell/uniTerm/MobaXterm/NyaTerm/Navop)
  填了目录会提示补全文件名; OxideTerm 目标为目录语义。

## 格式支持

| 工具 | 读 | 写 | 说明 |
|---|---|---|---|
| MeatShell | ✓ | ✓ | sessions.json + secret.key (ChaCha20-Poly1305) |
| OxideTerm | ✓ | ✓ | connections.json; .oxide 档案包只读 |
| uniTerm | ✓ | ✓ | connections.json (明文密码) |
| NyaTerm | ✓ | ✓ | 读 nyaterm.redb / 便携 zip 快照 (密钥口令可读, 主密码加密的除外); 写官方 session-import JSON (密码内联, 私钥提 ssh_keys[] 按 key_ref 引用, 口令随条目) |
| MobaXterm | ✓ | ✓ | MobaXterm.ini [Bookmarks]; 读/写密码需 `--moba-master-password` (legacy 零 IV 加密写入 [Passwords] 段) |
| Navop | ✓ | ✓ | 原生迁移包 JSON (v3); 加密包需 `--navop-password` (Argon2id + AES-256-GCM), 无密码明文降级; telnet 凭据走包内钥匙串 |

### NyaTerm 写入说明

写端产出 NyaTerm 官方「会话导入 JSON」(session-import v1), 在 NyaTerm
**连接页 → 导入 → 选择此 JSON** 入库; 导入端自动重映射 id (不覆盖现有连接),
凭据入 NyaTerm 自身加密 vault。

- 支持协议: ssh / telnet / serial / local (rdp/vnc/ftp/mosh/et 无对应类型, skip)
- 凭据: 密码内联 (`auth.mode=password`); 私钥提取到 `ssh_keys[]` 条目并按
  `key_ref` 引用 (同材料自动去重, passphrase 随条目; `key_path` 会读取文件内联
  PEM, 读不到则降级为无凭据 + warn); agent 认证无导入字段, 留空 + warn
- 防拒收: 导入端对 name/host/username/shell_path 有必填强校验, 空值会拒收
  **整个文件**——写端对这类会话 (空用户名、缺 shell_path 的本地会话等)
  自动 skip 并在报告中说明, 绝不产出会被整文件拒收的包
- 代理/跳板/隧道: 导入 JSON 无对应字段, 不迁移 (warn)

### 密钥口令 (passphrase) 迁移

IR 约定 key 认证时 `password` 字段承载口令。MeatShell / OxideTerm / uniTerm /
Navop / NyaTerm(源) 均可读出; OxideTerm / uniTerm / MeatShell / NyaTerm / Navop
均可写入。例外: **MobaXterm 相关链路暂不支持口令** (ini 槽位待真实样例定稿)。

## 依赖

`cryptography` (必需); `argon2-cffi` (.oxide 档案包与 navop 迁移包需要);
`msgpack` (仅 .oxide 档案包)。三者缺失时对应格式用例自动 SKIP。

## Windows 单文件版

GitHub Actions (`.github/workflows/gui.yml`) 在 windows-latest 上用
PyInstaller 打包 `tmigrate-gui.exe`, 在 Actions artifact 中下载 (无需安装
Python)。`--noconsole` 启动, 日志见 `%TEMP%\tmigrate-gui.log`。

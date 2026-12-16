#!/usr/bin/env python3
"""tmigrate GUI: 本地 Web 图形界面。

仅监听 127.0.0.1, 凭据只在页面与本机服务间传输, 不落日志不回显。
API: /api/browse (目录浏览) / /api/scan (读入预览) / /api/convert (勾选迁移)
     /api/heartbeat (页面存活心跳) / /api/shutdown (退出)。
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import string
import sys
import tempfile
import threading
import time
import webbrowser
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

if not getattr(sys, "frozen", False):  # onefile exe 下 __file__ 指向临时解压目录, 跳过
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from ir import IRDatabase, Report  # noqa: E402
from tmigrate import FORMATS, do_read, do_write  # noqa: E402

# 各 writer 支持的协议集 (用于前端标记"目标不支持"; 最终以 writer 报告为准)
WRITER_PROTOCOLS = {
    "meatshell": {"ssh", "rdp", "telnet", "serial", "local"},
    "oxideterm": {"ssh", "rdp"},
    "uniterm": {"ssh", "rdp", "vnc", "telnet", "serial", "local", "mosh", "ftp", "db"},
    "mobaxterm": {"ssh", "telnet", "rdp", "vnc"},
    "navop": {"ssh", "rdp", "vnc", "telnet", "serial", "ftp"},
    "nyaterm": {"ssh", "telnet", "serial", "local"},
}
BODY_LIMIT = 10 * 1024 * 1024
LOG_FILE = Path(tempfile.gettempdir()) / "tmigrate-gui.log"

# 心跳看门狗: 页面存活期间每 5s ping 一次; 超过 30s 无心跳视为页面已关闭, 自动退出。
# 首个心跳到达前不计时 (浏览器尚未打开时不误关)。
HEARTBEAT_TIMEOUT = 30.0
_last_seen: float | None = None
_last_seen_lock = threading.Lock()
_shutdown_started = threading.Event()


def _touch_heartbeat() -> None:
    global _last_seen
    with _last_seen_lock:
        _last_seen = time.monotonic()


def _trigger_shutdown(server: ThreadingHTTPServer) -> None:
    """幂等: 只允许触发一次 shutdown (按钮路径与看门狗路径共用)。"""
    with _last_seen_lock:  # 复用同一把锁保证 check-and-set 原子
        if _shutdown_started.is_set():
            return
        _shutdown_started.set()
    threading.Thread(target=server.shutdown, daemon=True).start()


def _win_drives() -> list[dict]:
    return [{"name": f"{d}:\\", "path": f"{d}:\\", "is_dir": True}
            for d in string.ascii_uppercase if os.path.exists(f"{d}:\\")]


class Handler(BaseHTTPRequestHandler):
    server_version = "tmigrate-gui/1.0"

    def log_message(self, *args) -> None:  # 静默: 请求行可能含路径凭据参数
        pass

    # ------------------------------------------------------------ 基础设施
    def _send_json(self, obj: dict, status: int = 200) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self) -> dict:
        length = max(0, int(self.headers.get("Content-Length") or 0))
        if length > BODY_LIMIT:
            raise ValueError("请求体过大")
        return json.loads(self.rfile.read(length).decode("utf-8")) if length else {}

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").lower()
        port = self.server.server_port
        return host in (f"127.0.0.1:{port}", f"localhost:{port}")

    def do_GET(self) -> None:  # noqa: N802
        if not self._host_ok():
            self._send_json({"error": "forbidden"}, 403)
            return
        if self.path == "/":
            body = _HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/api/ping":
            self._send_json({"tool": "tmigrate-gui"})
        else:
            self._send_json({"error": "not found"}, 404)

    def do_POST(self) -> None:  # noqa: N802
        if not self._host_ok():
            self._send_json({"error": "forbidden"}, 403)
            return
        # 仅接受 application/json (封死 text/plain 表单 CSRF 简单请求)
        if "application/json" not in (self.headers.get("Content-Type") or "").lower():
            self._send_json({"error": "需要 application/json"}, 415)
            return
        try:
            req = self._read_body()
            if self.path == "/api/browse":
                self._send_json(self.api_browse(req))
            elif self.path == "/api/scan":
                self._send_json(self.api_scan(req))
            elif self.path == "/api/convert":
                self._send_json(self.api_convert(req))
            elif self.path == "/api/heartbeat":
                self._send_json(self.api_heartbeat(req))
            elif self.path == "/api/raise":
                self._send_json(self.api_raise(req))
            elif self.path == "/api/shutdown":
                self._send_json(self.api_shutdown(req))
            else:
                self._send_json({"error": "not found"}, 404)
        except Exception as exc:  # 含 RedbError/BadZipFile 等源文件损坏场景
            self._send_json({"error": str(exc) or type(exc).__name__}, 400)

    # ------------------------------------------------------------ API
    def api_heartbeat(self, req: dict) -> dict:
        _touch_heartbeat()
        return {"ok": True}

    def api_raise(self, req: dict) -> dict:
        """单实例去重: 第二次启动时在已有实例上打开新页面 (顺带续心跳, 覆盖自杀窗口)。"""
        _touch_heartbeat()
        url = f"http://127.0.0.1:{self.server.server_port}/"
        threading.Thread(target=webbrowser.open, args=(url,), daemon=True).start()
        return {"ok": True}

    def api_shutdown(self, req: dict) -> dict:
        _trigger_shutdown(self.server)  # 先回响应, 线程内再 shutdown
        return {"ok": True}

    def api_browse(self, req: dict) -> dict:
        raw = (req.get("path") or "").strip()
        if not raw:
            entries = _win_drives() if os.name == "nt" else []
            if not entries:
                raw = "/"
            else:
                return {"path": "", "parent": "", "entries": entries}
        p = Path(os.path.expandvars(raw)).expanduser()
        if not p.exists():
            raise ValueError(f"路径不存在: {p}")
        if not p.is_dir():
            p = p.parent
        entries = []
        try:
            it = sorted(p.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower()))
        except PermissionError as exc:
            raise ValueError(f"无权限读取目录: {p}") from exc
        for e in it:
            if e.name.startswith("$"):  # Windows 卷影/回收站类伪目录
                continue
            is_dir = e.is_dir()
            if not is_dir and e.suffix.lower() not in (
                    ".json", ".ini", ".redb", ".zip", ".key", ".oxide", ".cfg"):
                continue  # 只列目录与候选数据文件
            entries.append({"name": e.name + ("/" if is_dir else ""),
                            "path": str(e), "is_dir": is_dir})
        parent = str(p.parent) if p.parent != p else ""
        return {"path": str(p), "parent": parent, "entries": entries}

    def api_scan(self, req: dict) -> dict:
        fmt, path = req.get("format", ""), (req.get("path") or "").strip()
        if fmt not in FORMATS:
            raise ValueError(f"未知格式: {fmt}")
        if not path:
            raise ValueError("路径为空")
        ns = argparse.Namespace(
            secret_key=(req.get("secret_key") or "").strip() or None,
            oxide_passphrase=(req.get("oxide_passphrase") or "").strip() or None,
            moba_master_password=(req.get("moba_master_password") or "").strip() or None,
            navop_password=(req.get("navop_password") or "").strip() or None,
            export_keys=None)
        db = do_read(fmt, path, ns)
        conns = [{"id": c.id, "name": c.name, "protocol": c.protocol,
                  "host": c.host, "port": c.port, "username": c.username,
                  "auth_type": c.auth_type, "group": c.group,
                  "jump_ref": c.jump_ref, "password_available": c.password_available,
                  "has_key": bool(c.key_content or c.key_path),
                  "proxy": c.proxy is not None, "tunnels": len(c.tunnels)}
                 for c in db.connections]
        return {"connections": conns, "report": [list(t) for t in db.report.items],
                "writer_protocols": {k: sorted(v) for k, v in WRITER_PROTOCOLS.items()}}

    def api_convert(self, req: dict) -> dict:
        fmt, path = req.get("format", ""), (req.get("path") or "").strip()
        target = req.get("target", "")
        target_path = (req.get("target_path") or "").strip()
        ids = set(req.get("ids") or [])
        if fmt not in FORMATS or target not in WRITER_PROTOCOLS:
            raise ValueError("未知格式")
        if not path or not target_path:
            raise ValueError("源/目标路径为空")
        if not ids:
            raise ValueError("未勾选任何连接")
        ns = argparse.Namespace(
            secret_key=(req.get("secret_key") or "").strip() or None,
            oxide_passphrase=(req.get("oxide_passphrase") or "").strip() or None,
            # 目标侧主密码 (gui 传 target_moba_master_password) 与源侧共用同一语义
            moba_master_password=(req.get("moba_master_password")
                                  or req.get("target_moba_master_password") or "").strip() or None,
            # Navop 同语义: 源侧读加密包密码 + 目标侧加密导出密码, 共用单字段
            navop_password=(req.get("navop_password")
                            or req.get("target_navop_password") or "").strip() or None,
            export_keys=(req.get("export_keys") or "").strip() or None)
        db = do_read(fmt, path, ns)
        picked = [copy.deepcopy(c) for c in db.connections if c.id in ids]
        if not picked:
            raise ValueError("勾选的连接在源中不存在")
        ndb = IRDatabase(connections=picked, report=Report(list(db.report.items)))
        do_write(target, ndb, target_path, ns)
        return {"report": [list(t) for t in ndb.report.items], "picked": len(picked)}


# ------------------------------------------------------------ 内嵌前端
_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>tmigrate 会话迁移</title>
<style>
:root{--bg:#f5f5f7;--card:#fff;--fg:#1d1d1f;--mut:#6e6e73;--line:#e0e0e3;
--acc:#0a66d0;--ok:#1a7f37;--warn:#b06000;--err:#c0392b;--skip:#8a8a8f}
@media(prefers-color-scheme:dark){:root{--bg:#161618;--card:#232326;--fg:#e8e8ea;
--mut:#98989d;--line:#3a3a3e;--acc:#4a9eff;--ok:#4cc06a;--warn:#e0a040;--err:#ef6a5a;--skip:#77777c}}
*{box-sizing:border-box}
body{margin:0;font:14px/1.5 system-ui,"Segoe UI","Microsoft YaHei",sans-serif;
background:var(--bg);color:var(--fg)}
.wrap{max-width:980px;margin:0 auto;padding:20px}
h1{font-size:20px;margin:0 0 4px}
.sub{color:var(--mut);font-size:12px;margin-bottom:18px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;
padding:16px;margin-bottom:14px}
.card h2{font-size:14px;margin:0 0 12px;color:var(--mut);font-weight:600}
label{font-size:12px;color:var(--mut);display:block;margin:8px 0 3px}
input,select{width:100%;padding:7px 9px;border:1px solid var(--line);border-radius:7px;
background:var(--bg);color:var(--fg);font-size:13px}
input:focus,select:focus{outline:1px solid var(--acc)}
.row{display:flex;gap:8px}
.row>*{flex:1}
button{padding:8px 16px;border:0;border-radius:7px;background:var(--acc);
color:#fff;font-size:13px;cursor:pointer}
button:disabled{opacity:.45;cursor:default}
button.ghost{background:transparent;color:var(--acc);border:1px solid var(--acc)}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line)}
th{color:var(--mut);font-weight:600;font-size:12px}
.badge{display:inline-block;padding:1px 7px;border-radius:9px;font-size:11px;
border:1px solid var(--line);color:var(--mut)}
.badge.warn{color:var(--warn);border-color:var(--warn)}
.badge.no{color:var(--err);border-color:var(--err)}
.rep{font-family:Consolas,monospace;font-size:12px;white-space:pre-wrap;word-break:break-all}
.t-ok{color:var(--ok)}.t-warn{color:var(--warn)}.t-skip{color:var(--skip)}.t-err,.t-info{color:var(--acc)}
#browseDlg{position:fixed;inset:0;background:rgba(0,0,0,.4);display:none;
align-items:center;justify-content:center}
#browseDlg.on{display:flex}
#browseBox{background:var(--card);border-radius:10px;width:min(560px,92vw);
max-height:70vh;display:flex;flex-direction:column;padding:14px}
#bList{overflow:auto;flex:1;margin:8px 0}
#bList div{padding:6px 8px;border-radius:6px;cursor:pointer}
#bList div:hover{background:var(--bg)}
#msg{color:var(--err);font-size:12px;min-height:16px;margin:6px 0}
.step{opacity:.4;pointer-events:none}
.step.on{opacity:1;pointer-events:auto}
.hint{font-size:12px;color:var(--warn)}
</style>
</head>
<body>
<div class="wrap">
<h1>tmigrate 会话迁移</h1>
<div class="sub">MeatShell / OxideTerm / uniTerm / NyaTerm / MobaXterm / Navop · 仅监听 127.0.0.1</div>

<div class="card" id="s1">
  <h2>① 选择源</h2>
  <label>源格式</label>
  <select id="fmt">
    <option value="meatshell">MeatShell</option>
    <option value="oxideterm">OxideTerm</option>
    <option value="uniterm">uniTerm</option>
     <option value="nyaterm">NyaTerm (redb / 便携快照)</option>
     <option value="mobaxterm">MobaXterm (ini)</option>
     <option value="navop">Navop (迁移包 JSON)</option>
   </select>
  <label>路径</label>
  <div class="row"><input id="srcPath" placeholder="目录或文件路径">
  <button class="ghost" style="flex:0 0 auto" onclick="browse()">浏览</button></div>
  <div id="credBox"></div>
  <div id="msg1"></div>
  <button onclick="scan()">读入预览</button>
</div>

<div class="card step" id="s2">
  <h2>② 预览与勾选 → 选择目标</h2>
  <div id="scanMsg"></div>
  <div style="max-height:340px;overflow:auto">
  <table id="tbl"><thead><tr>
    <th><input type="checkbox" id="all" onchange="toggleAll()"></th>
    <th>名称</th><th>协议</th><th>地址</th><th>用户</th><th>分组</th><th>凭据</th>
  </tr></thead><tbody id="tbody"></tbody></table></div>
  <div class="row" style="margin-top:12px">
    <div><label>目标格式</label><select id="tgt" onchange="refilter();tgtHint()">
      <option value="meatshell">MeatShell</option>
      <option value="oxideterm">OxideTerm</option>
       <option value="uniterm">uniTerm</option>
       <option value="mobaxterm">MobaXterm (ini)</option>
       <option value="navop">Navop (迁移包 JSON)</option>
       <option value="nyaterm">NyaTerm (导入 JSON)</option>
     </select></div>
    <div><label>目标路径</label><input id="dstPath"></div>
  </div>
  <div id="tgtCreds"></div>
  <label>私钥导出目录 (可选, OxideTerm 目标)</label>
  <input id="expKeys" placeholder="留空则私钥写入 secrets_import.json">
  <div id="msg2"></div>
  <div style="margin-top:10px"><button onclick="convert()">执行迁移</button></div>
</div>

<div class="card step" id="s3">
  <h2>③ 迁移报告</h2>
  <div class="rep" id="rep"></div>
</div>

<div style="text-align:right;margin:6px 0 18px">
  <button class="ghost" onclick="quitApp()">退出程序</button>
</div>
</div>

<div id="browseDlg" onclick="if(event.target===this)closeBrowse()">
<div id="browseBox">
  <div class="row"><input id="bPath" readonly style="flex:1">
  <button class="ghost" style="flex:0 0 auto" onclick="bUp()">上级</button></div>
  <div id="bList"></div>
  <div class="row"><button style="flex:1" onclick="closeBrowse()">取消</button>
  <button style="flex:1" id="bSel" onclick="pickDir()">选择当前目录</button></div>
</div></div>

<script>
const $=id=>document.getElementById(id);
let SCAN=null,WP={},CHECKED=new Set(),BROWSING='src';
const CREDS={
  meatshell:[['secret_key','secret.key 路径 (可选, 缺失时加密密码置空)']],
  oxideterm:[['oxide_passphrase','.oxide 档案包口令 (可选)']],
  mobaxterm:[['moba_master_password','MobaXterm 主密码 (可选, 用于解密密码)']],
  navop:[['navop_password','Navop 迁移包密码 (加密包必填; 无加密包留空)']]};
function credsHtml(){
  return (CREDS[$('fmt').value]||[]).map(([k,l])=>
    `<label>${l}</label><input type="password" id="${k}">`).join('');
}
$('fmt').onchange=()=>{
  $('credBox').innerHTML=credsHtml();$('msg1').textContent='';
  SCAN=null;CHECKED=new Set();$('tbody').innerHTML='';$('scanMsg').innerHTML='';
  $('s2').classList.remove('on');$('s3').classList.remove('on');
  tgtHint();
};
$('credBox').innerHTML=credsHtml();
async function post(url,req){
  let r;
  try{r=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify(req)});}
  catch(e){throw new Error('无法连接本地服务 (进程可能已退出), 请重新启动 tmigrate');}
  const j=await r.json();
  if(!r.ok)throw new Error(j.error||('HTTP '+r.status));
  return j;
}
async function browse(){
  BROWSING='src';openBrowse($('srcPath').value);
}
async function openBrowse(path){
  try{
    const j=await post('/api/browse',{path:path||''});
    $('bPath').value=j.path||'(盘符根)';
    $('bSel').disabled=!j.path;
    $('bList').innerHTML=j.entries.map(e=>
      `<div data-p="${e.path.replace(/"/g,'&quot;')}" data-d="${e.is_dir?1:0}">${esc(e.name)}</div>`).join('')
      ||'<div style="color:var(--mut)">(空目录)</div>';
    for(const d of $('bList').children)d.onclick=()=>bEnter(d.dataset.p,d.dataset.d==='1');
    $('browseDlg').classList.add('on');
  }catch(err){alert(err.message);}
}
function bEnter(p,isDir){ if(isDir)openBrowse(p); else {closeBrowse();$(BROWSING+'Path').value=p;} }
function bUp(){const c=$('bPath').value;
  if(!c||c==='(盘符根)'){openBrowse('');return;}
  fetch('/api/browse',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({path:c})}).then(r=>r.json())
    .then(j=>openBrowse(j.parent||'')).catch(()=>openBrowse('')); }
function closeBrowse(){$('browseDlg').classList.remove('on');}
function pickDir(){const p=$('bPath').value;
  if(p&&p!=='(盘符根)')$(BROWSING+'Path').value=p;closeBrowse();}
async function scan(){
  $('msg1').textContent='';$('msg1').style.color='var(--err)';
  try{
    const j=await post('/api/scan',{format:$('fmt').value,path:$('srcPath').value,
      secret_key:$('secret_key')?.value,oxide_passphrase:$('oxide_passphrase')?.value,
      moba_master_password:$('moba_master_password')?.value,
      navop_password:$('navop_password')?.value});
    SCAN=j;WP=j.writer_protocols;CHECKED=new Set(j.connections.map(c=>c.id));
    $('s2').classList.add('on');
    tgtHint();
    const warns=j.report.filter(t=>t[0]==='warn').map(t=>t[1]);
    $('scanMsg').innerHTML=warns.length?`<div class="hint">${warns.map(esc).join('<br>')}</div>`:'';
    refilter();window.scrollTo({top:$('s2').offsetTop,behavior:'smooth'});
  }catch(err){$('msg1').textContent=err.message;}
}
function esc(s){const d=document.createElement('div');d.textContent=s;return d.innerHTML;}
function tgtHint(){
  if($('tgt').value==='mobaxterm'&&$('fmt').value!=='mobaxterm'){
    $('tgtCreds').innerHTML='<label>MobaXterm 主密码 (填入则密码加密迁移; 导入端须设为同一主密码)</label>'
      +'<input type="password" id="target_moba_master_password">';
  }else if($('tgt').value==='navop'&&$('fmt').value!=='navop'){
    $('tgtCreds').innerHTML='<label>Navop 导出密码 (可选; 填入则凭据加密, 导入时填同一密码; 留空则明文降级写入)</label>'
      +'<input type="password" id="target_navop_password">';
  }else{$('tgtCreds').innerHTML='';}
}
function refilter(){
  if(!SCAN)return;
  const tgt=$('tgt').value,ok=new Set(WP[tgt]||[]);
  $('tbody').innerHTML=SCAN.connections.map(c=>{
    const sup=ok.has(c.protocol);
    if(!sup)CHECKED.delete(c.id);
    const cred=c.password_available?'<span class="badge">密码</span>':''
      +(c.has_key?'<span class="badge">密钥</span>':'')
      +(!c.password_available&&!c.has_key?'<span class="badge no">无凭据</span>':'');
    const extra=[c.proxy?'代理':'',c.tunnels?'隧道×'+c.tunnels:'',c.jump_ref?'跳板→'+esc(c.jump_ref):'']
      .filter(Boolean).map(x=>`<span class="badge">${x}</span>`).join(' ');
    return `<tr><td><input type="checkbox" data-id="${esc(c.id)}"
      ${CHECKED.has(c.id)?'checked':''} ${sup?'':'disabled'}></td>
      <td>${esc(c.name)}${sup?'':' <span class="badge warn">目标不支持'+esc(c.protocol)+'</span>'}</td>
      <td><span class="badge">${esc(c.protocol)}</span></td>
      <td>${esc(c.host)}:${c.port}</td><td>${esc(c.username)}</td>
      <td>${esc(c.group)}</td><td>${cred} ${extra}</td></tr>`;
  }).join('');
}
$('tbody').addEventListener('change',e=>{
  if(e.target.matches('input[type=checkbox][data-id]'))
    e.target.checked?CHECKED.add(e.target.dataset.id):CHECKED.delete(e.target.dataset.id);
});
function toggleAll(){
  const tgt=$('tgt').value,ok=new Set(WP[tgt]||[]);
  for(const c of SCAN.connections)if(ok.has(c.protocol))
    $('all').checked?CHECKED.add(c.id):CHECKED.delete(c.id);
  refilter();}
async function convert(){
  $('msg2').textContent='';
  if(!CHECKED.size){$('msg2').textContent='未勾选任何连接';$('msg2').style.color='var(--err)';return;}
  const names=SCAN.connections.filter(c=>CHECKED.has(c.id)&&c.jump_ref
    &&!CHECKED.has(c.jump_ref)).map(c=>c.name);
  if(names.length&&!confirm('以下会话的跳板目标未勾选, 跳板将被丢弃:\n'+names.join(', ')+'\n\n继续?'))return;
  try{
    const j=await post('/api/convert',{format:$('fmt').value,path:$('srcPath').value,
      target:$('tgt').value,target_path:$('dstPath').value,
      secret_key:$('secret_key')?.value,oxide_passphrase:$('oxide_passphrase')?.value,
      moba_master_password:$('moba_master_password')?.value,
      target_moba_master_password:$('target_moba_master_password')?.value,
      navop_password:$('navop_password')?.value,
      target_navop_password:$('target_navop_password')?.value,
      export_keys:$('expKeys').value,ids:[...CHECKED]});
    $('s3').classList.add('on');
    $('rep').innerHTML=j.report.map(([t,m])=>`<span class="t-${t}">${t.toUpperCase().padEnd(4)} ${esc(m)}</span>`).join('\n');
    window.scrollTo({top:$('s3').offsetTop,behavior:'smooth'});
  }catch(err){$('msg2').textContent=err.message;$('msg2').style.color='var(--err)';}
}
// 页面存活心跳: 服务端 30s 无心跳自动退出 (关标签页/崩溃场景); 刷新时新页面接管心跳, 不误退。
// 心跳跑在 Web Worker 里: 后台/最小化标签页的 setInterval 会被浏览器节流到 1/min 导致误杀,
// worker 定时器不被节流; 关页面 -> worker 随页面销毁 -> 心跳停止 -> 30s 自杀语义不变。
const HB=(()=>{const src=`setInterval(()=>{fetch('/api/heartbeat',{method:'POST',
  headers:{'Content-Type':'application/json'},body:'{}'}).catch(()=>{});},5000);`;
  const w=new Worker(URL.createObjectURL(new Blob([src],{type:'application/javascript'})));
  return w;})();
async function quitApp(){
  if(!confirm('确定退出 tmigrate 界面程序吗?'))return;
  HB.terminate();
  try{await post('/api/shutdown',{});}catch(e){}
  document.body.innerHTML='<div style="max-width:560px;margin:15vh auto;text-align:center;'
    +'font-family:system-ui,&quot;Microsoft YaHei&quot;,sans-serif">'
    +'<h2>程序已退出</h2><p style="color:var(--mut)">可以关闭此页面了。</p></div>';
}
</script>
</body>
</html>
"""


def _watchdog(server: ThreadingHTTPServer, interval: float = 2.0) -> None:
    """页面心跳中断超过 HEARTBEAT_TIMEOUT 则自动退出 (关标签页/崩溃场景)。"""
    while not _shutdown_started.is_set():
        time.sleep(interval)
        with _last_seen_lock:
            last = _last_seen
        if last is not None and time.monotonic() - last > HEARTBEAT_TIMEOUT:
            _trigger_shutdown(server)
            return


def _probe_existing(port: int) -> bool:
    """探测目标端口上是否已有 tmigrate GUI 实例 (特征响应, 无关程序占用不误判)。"""
    try:
        with urllib.request.urlopen(
                f"http://127.0.0.1:{port}/api/ping", timeout=0.5) as resp:
            return "tmigrate-gui" in resp.read(200).decode("utf-8", "replace")
    except OSError:
        return False


def _raise_existing(port: int) -> bool:
    """通知已有实例打开新浏览器页面; 失败 (实例恰在自杀窗口内退出) 返回 False。"""
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{port}/api/raise",
                                     data=b"{}", method="POST",
                                     headers={"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=2).read()
        return True
    except OSError:
        return False


def main(port: int = 8765, no_browser: bool = False) -> int:
    if _probe_existing(port):
        url = f"http://127.0.0.1:{port}/"
        if no_browser:
            print(f"已有 tmigrate GUI 实例运行于 {url}")
            return 0
        if _raise_existing(port):
            print(f"已有 tmigrate GUI 实例运行, 已在其上打开新页面: {url}")
            return 0
        # raise 失败 (实例恰在自杀窗口内退出) -> 落回正常自启动
    server = None
    for p in (port, 0):  # 占用时退回随机端口
        try:
            server = ThreadingHTTPServer(("127.0.0.1", p), Handler)
            break
        except OSError:
            continue
    assert server is not None
    threading.Thread(target=_watchdog, args=(server,), daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}/"
    print(f"tmigrate GUI: {url}  (页面关闭 30s 后自动退出; 页面内可点退出按钮; Ctrl-C 退出)")
    if not no_browser and not webbrowser.open(url):
        print("未能自动打开浏览器, 请手动访问上述地址")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


def _cli() -> int:
    parser = argparse.ArgumentParser(description="tmigrate 本地图形界面")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args()
    return main(port=args.port, no_browser=args.no_browser)


def run() -> int:
    try:
        return _cli()
    except Exception as exc:  # --noconsole 下兜底可见
        try:
            LOG_FILE.write_text(f"{type(exc).__name__}: {exc}\n", encoding="utf-8")
            if os.name == "nt":
                import ctypes
                ctypes.windll.user32.MessageBoxW(
                    None, f"tmigrate 启动失败, 已写日志:\n{LOG_FILE}\n\n{exc}",
                    "tmigrate-gui", 0x10)
            else:
                print(f"错误: {exc}", file=sys.stderr)
        except Exception:
            pass
        return 1


if __name__ == "__main__":
    sys.exit(run())

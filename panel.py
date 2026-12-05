#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
fwpanel2 — 简易VPS管理面板2.0（适配 Debian 13 / nftables）
================================================================
零第三方依赖：仅使用 Python 标准库 + 系统 nft 命令。

功能：
  * Web 管理界面（浏览器访问）
  * 端口放行/拒绝、IP 白名单/黑名单
  * 服务模板快捷开关（SSH/HTTP/HTTPS/DNS/Mail）
  * 宽松/严格两种模式（严格模式默认拒绝，需显式放行）
  * 防锁死：SSH 放行规则永远存在且不可删除
  * 登录认证：pbkdf2 密码哈希 + session token + 失败锁定
  * nftables 规则原子应用，失败自动回滚

目录结构：
  /etc/fwpanel/config.json     配置（含密码哈希，权限 600）
  /etc/fwpanel/rules.json      规则清单
  /etc/fwpanel/firewall.nft    生成的 nftables 规则文件
  /etc/fwpanel/firewall.nft.bak 上次成功应用的备份

用法：
  fwpanel serve [--port N] [--bind IP]    启动面板（默认）
  fwpanel reset-password                  重置面板密码（交互式）
  fwpanel reset-account                    修改面板用户名和/或密码（交互式，回车=不改）
  fwpanel apply                           仅应用规则（供 systemd 启动时调用）
"""

import argparse
import base64
import datetime
import hashlib
import io
import hmac
import ipaddress
import json
import os
import re
import secrets
import tarfile
import select
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import functools
import threading
import time
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

# ------------------------------- 常量与路径 -------------------------------
CURRENT_VERSION = "3.3.38"
PANEL_START_TS = time.time()   # 进程启动时间（/api/version 用来判断"是否刚重启"）

# 面板进程的时间一律跟随**系统时区**（/etc/localtime）。
# 两个坑（用户实测 sg1/sg2：面板里"时区写着 Asia/Shanghai、时间却是 UTC，差 8 小时"）：
#   1) 进程可能带着 TZ=UTC 的环境启动（镜像/kernel cmdline/systemd 环境里带的）；
#   2) glibc 会缓存时区，运行中改了 /etc/localtime（例如在面板里改时区）不会自动重读。
# 所以启动先丢掉 TZ 再 tzset()，改时区时（set_timezone）再补一次。
os.environ.pop("TZ", None)
try:
    time.tzset()
except Exception:
    pass


def system_local_time(fmt="%Y-%m-%d %H:%M:%S"):
    """按**系统时区**格式化当前时间：临时丢掉 TZ 再 tzset()，保证不受进程环境变量影响。"""
    old = os.environ.pop("TZ", None)
    try:
        time.tzset()
        return time.strftime(fmt)
    finally:
        if old is not None:
            os.environ["TZ"] = old
            time.tzset()
# 主题清单：必须与 static/index.html 里的 THEMES 一致（单测会比对两边，避免漂移）
THEME_IDS = ("dark", "light", "cream-light", "cream-dark",
             "vibes-light", "vibes-dark", "pixel-light", "pixel-dark")
THEME_DEFAULT = "dark"


def atomic_install(src, dst, mode=0o644):
    """把 src 覆盖到 dst：先写同目录临时文件，再 os.replace 原子替换。

    ⚠ 不要用 shutil.copy2 / cp 直接覆盖运行中的静态文件：那是"先截断再写"，
    升级过程中正好打开面板，就会拿到半截 index.html —— 内联主脚本语法错误，
    登录页弹"页面加载受阻"（用户实测）。原子替换后，读到的要么是旧完整版、要么是新完整版。
    """
    d = os.path.dirname(dst) or "."
    os.makedirs(d, exist_ok=True)
    tmp = os.path.join(d, ".%s.new-%d" % (os.path.basename(dst), os.getpid()))
    try:
        shutil.copyfile(src, tmp)
        os.chmod(tmp, mode)
        os.replace(tmp, dst)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def _safe_theme_name(raw, fallback):
    """注入到 <script> 字符串里的主题名必须做白名单校验：
    值里带引号/换行会把 window.__SERVER_THEME__ = "..."; 这行搞成语法错误，
    整段内联主脚本都跑不起来（表现同样是登录页"页面加载受阻"）。"""
    v = (raw or "").strip()
    if v and re.fullmatch(r"[A-Za-z0-9_-]{1,32}", v):
        return v
    return fallback


def get_theme(config):
    """当前主题：存在 config.json 里 → 换浏览器/清缓存/换设备都一致（用户要求固定）"""
    t = (config.get("theme") or "").strip()
    return t if t in THEME_IDS else THEME_DEFAULT
# 测试时用环境变量覆盖配置目录（单测/冒烟测试）
BASE_DIR = os.environ.get("FW_TEST_DIR", "/etc/fwpanel")
APP_DIR = os.environ.get("FW_APP_DIR", "/usr/local/lib/fwpanel")
CONFIG_FILE = os.path.join(BASE_DIR, "config.json")
RULES_FILE = os.path.join(BASE_DIR, "rules.json")
NFT_FILE = os.path.join(BASE_DIR, "firewall.nft")
NFT_BACKUP = os.path.join(BASE_DIR, "firewall.nft.bak")
# v1.25.9：规则文件读写锁（watch 清理线程 / 防爆破线程 / API 并发写 rules.json 防竞态）
_RULES_LOCK = threading.Lock()
# v3.3.36：config.json 读-改-写锁（避免并发 set 时整份配置互相覆盖）
_CONFIG_LOCK = threading.Lock()
STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")

DRY_RUN = "--dry-run" in sys.argv or os.environ.get("FW_DRY_RUN") == "1"

DEFAULT_PORT = 17890
SSH_PORT_DEFAULT = 22
TOKEN_TTL = 24 * 3600          # token 有效期 24 小时
LOCK_MAX_FAIL = 5              # 连续失败次数
LOCK_SECONDS = 300             # 锁定 5 分钟
# v3.3.20：按 IP 锁定之外再留一层**高阈值**的全局兜底（防分布式猜密码把面板拖死），
# 阈值取高、锁定取短，避免单点就能把主人锁在门外。
GLOBAL_LOCK_MAX_FAIL = 50      # 窗口内失败总次数（跨 IP）
GLOBAL_LOCK_SECONDS = 60       # 全局兜底锁定时长

# ------------------------------- 长任务后台执行（v2.1.18） -------------------------------
# 动机：nginx 网关 proxy_read_timeout 默认 60s，安装/拉取/证书等长任务经反代访问会 504
# （用户实测主控机装 Docker 报 HTTP 504，刷新后发现已装好——任务实际在跑，只是网关先断）。
# 方案：长任务接口立即返回 task_id，后端起线程执行，前端轮询 /api/tasks/<id>。
# 任务状态落盘 BASE_DIR/tasks.json——面板重启不丢结果（用户要求持久化）。
TASKS_FILE = os.path.join(BASE_DIR, "tasks.json")
_TASKS_LOCK = threading.Lock()
_tasks = {}          # task_id -> {action, status, ok, msg, started, finished, done}
_tasks_loaded = False
MAX_TASKS_KEEP = 200  # 磁盘最多保留条数（滚动清理最旧已完成）


def _tasks_load():
    """面板启动时从磁盘加载任务记录；running 状态（上次进程中断）标记为 error"""
    global _tasks, _tasks_loaded
    with _TASKS_LOCK:
        if _tasks_loaded:
            return
        _tasks = {}
        try:
            if os.path.exists(TASKS_FILE):
                with open(TASKS_FILE, encoding="utf-8") as f:
                    data = json.load(f)
                if isinstance(data, dict):
                    _tasks = data.get("tasks", {}) or {}
        except (OSError, ValueError):
            _tasks = {}
        # 上次进程遗留的 running → error（线程已随进程消失，任务实际中断）
        for t in _tasks.values():
            if t.get("status") == "running" and not t.get("done"):
                t["status"] = "error"
                t["ok"] = False
                t["msg"] = "面板重启导致任务中断，请重新执行"
                t["finished"] = time.time()
        _tasks_loaded = True


def _tasks_save():
    """任务表落盘（原子写）。仅保留最近 MAX_TASKS_KEEP 条已完成/失败的记录"""
    try:
        os.makedirs(BASE_DIR, exist_ok=True)
        kept = {}
        # 保留全部 running（不能丢），已完成只留最近 MAX_TASKS_KEEP 条
        running = {k: v for k, v in _tasks.items() if v.get("status") == "running"}
        done_items = [(k, v) for k, v in _tasks.items() if v.get("status") != "running"]
        done_items.sort(key=lambda kv: kv[1].get("finished") or 0, reverse=True)
        for k, v in done_items[:MAX_TASKS_KEEP]:
            kept[k] = v
        kept.update(running)
        tmp = TASKS_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"tasks": kept}, f, ensure_ascii=False, indent=1)
        os.chmod(tmp, 0o600)
        os.replace(tmp, TASKS_FILE)
    except Exception:
        pass


# v3.1.1：长任务内部上报进度（用户实测「部署应用一直显示执行中，不知道卡住还是完成」——
# 根因是任务体内部没有回传进度，前端只能看到创建时那句"执行中..."）
_TASK_CTX = threading.local()


def task_progress(msg="", log_line="", **fields):
    """从长任务体内部上报进度：写进任务记录的 msg / log，前端轮询即可看到。
    没有任务上下文时（例如同步调用）静默忽略。"""
    tid = getattr(_TASK_CTX, "tid", "")
    if not tid:
        return
    with _TASKS_LOCK:
        t = _tasks.get(tid)
        if not t:
            return
        if msg:
            t["msg"] = msg
        if log_line:
            log = t.setdefault("log", [])
            log.append(time.strftime("%H:%M:%S ") + str(log_line)[:300])
            t["log"] = log[-60:]
        for k, v in fields.items():
            t[k] = v
        _tasks_save()


def start_task(action, fn, *args):
    """启动后台长任务：记录 running 并落盘 → 线程执行 → 更新结果。
    返回 task_id（前端轮询 /api/tasks/<id>）"""
    _tasks_load()
    tid = secrets.token_hex(8)
    with _TASKS_LOCK:
        _tasks[tid] = {
            "action": action, "status": "running", "ok": False,
            "msg": "执行中...", "started": time.time(),
            "finished": None, "done": False, "log": [],
        }
        _tasks_save()

    def _worker():
        _TASK_CTX.tid = tid
        try:
            ok, msg = fn(*args)
        except Exception as e:
            ok, msg = False, f"任务异常: {e}"
        finally:
            _TASK_CTX.tid = ""
        with _TASKS_LOCK:
            t = _tasks.get(tid)
            if t is not None:
                t["status"] = "ok" if ok else "error"
                t["ok"] = ok
                t["msg"] = msg
                t["finished"] = time.time()
                t["done"] = True
                if not ok:
                    t.setdefault("log", []).append(time.strftime("%H:%M:%S ") + "失败：" + str(msg)[:300])
                _tasks_save()

    threading.Thread(target=_worker, daemon=True).start()
    return tid


def get_task(tid):
    """查询任务：磁盘已加载则查内存；未加载先加载（重启后内存空，从磁盘恢复）"""
    _tasks_load()
    with _TASKS_LOCK:
        t = _tasks.get(tid)
        if t is None:
            return None
        return dict(t)



# 升级源（国内友好优先）：jsDelivr → GitHub raw → ghproxy.net → ghfast.top → gh-proxy.com
# ⚠ ghproxy.com 已废弃（返回 200 但内容为 HTML 错误页），不可用；后三个镜像 2026-08 实测返回真实文件
UPGRADE_SOURCES = [
    "https://cdn.jsdelivr.net/gh/jacksonchowspare/fwpanel2@{tag}/{path}",
    "https://raw.githubusercontent.com/jacksonchowspare/fwpanel2/{tag}/{path}",
    "https://ghproxy.net/https://raw.githubusercontent.com/jacksonchowspare/fwpanel2/{tag}/{path}",
    "https://ghfast.top/https://raw.githubusercontent.com/jacksonchowspare/fwpanel2/{tag}/{path}",
    "https://gh-proxy.com/https://raw.githubusercontent.com/jacksonchowspare/fwpanel2/{tag}/{path}",
]

# 服务模板：名称 -> (协议, 端口)
SERVICES = {
    "ssh":   ("tcp", 22),
    "http":  ("tcp", 80),
    "https": ("tcp", 443),
    "dns":   ("udp", 53),
}

VALID_PROTOS = ("tcp", "udp", "both")

# SSH 端口切换时的临时放行规则注释（确认新端口可用后手动删除）
SSH_OLD_PORT_COMMENT = "旧SSH端口-切换保护"

# 严格模式下面板端口自动放行规则的注释（防止面板自身被锁死）
PANEL_PORT_COMMENT = "面板端口-严格模式"

# ------------------------------- 基础工具 -------------------------------

def log(msg):
    print(f"[fwpanel] {system_local_time()} {msg}", flush=True)


def sha256_hex(s):
    return hashlib.sha256(s.encode()).hexdigest()


def hash_password(password, salt=None):
    """pbkdf2 哈希；返回 salt$hash 字符串"""
    if salt is None:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 120_000)
    return f"{salt}${dk.hex()}"


def verify_password(password, stored):
    try:
        salt, _ = stored.split("$", 1)
    except ValueError:
        return False
    return hmac.compare_digest(hash_password(password, salt), stored)


def is_ipv6(ip):
    return ":" in ip


def detect_distro():
    """自动识别系统发行版（读 /etc/os-release），如 'Debian 13'、'Ubuntu 26.04'、'Arch Linux'"""
    try:
        info = {}
        with open("/etc/os-release") as f:
            for line in f:
                if "=" in line:
                    k, v = line.strip().split("=", 1)
                    info[k] = v.strip('"')
        name = info.get("NAME", "").split()[0] if info.get("NAME") else info.get("ID", "Linux")
        ver = info.get("VERSION_ID", "").strip()
        return f"{name} {ver}".strip() if ver else name
    except Exception:
        return "Linux"


def is_valid_ip_or_net(s):
    """校验 IP 目标：单个 IP / CIDR 网段 / 范围，如 1.2.3.4、1.2.3.0/24、
    1.2.3.1-1.2.3.50、2001:db8::/32（IPv4/IPv6 均可）"""
    s = str(s).strip()
    # 范围格式：start-end（两端同版本且 start <= end）
    if "-" in s:
        if s.count("-") != 1:
            return False
        a, b = (x.strip() for x in s.split("-", 1))
        try:
            ia, ib = ipaddress.ip_address(a), ipaddress.ip_address(b)
        except ValueError:
            return False
        return ia.version == ib.version and int(ia) <= int(ib)
    # 单个 IP 或 CIDR
    try:
        ipaddress.ip_network(s, strict=False)
        return True
    except ValueError:
        return False


# ------------------------------- 配置管理 -------------------------------

class Config:
    def __init__(self):
        self.data = self._load()
        self._dirty = set()          # 本进程通过 set() 改过的字段（v3.3.36）

    def _load(self):
        if os.path.exists(CONFIG_FILE):
            with open(CONFIG_FILE) as f:
                return json.load(f)
        return {}

    def save(self):
        os.makedirs(BASE_DIR, exist_ok=True)
        tmp = CONFIG_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.data, f, indent=2, ensure_ascii=False)
        os.chmod(tmp, 0o600)
        os.replace(tmp, CONFIG_FILE)

    def get(self, key, default=None):
        return self.data.get(key, default)

    def set(self, key, value):
        """改单个字段并落盘。

        v3.3.36：改为「先重读磁盘 → 只覆盖本次要改的字段 → 原子写回」。
        旧实现把内存里的整份配置写回磁盘，于是任何一次设置保存（主题/防爆破/SSH 端口/
        证书…）都会把磁盘上被别人改过的字段悄悄盖回旧值——联邦令牌就这样被"还原"过。
        现在：进程启动时载入过的字段以内存为准（它们是本进程写的），
        其余（外部新增/修改过的）一律以磁盘为准。
        """
        with _CONFIG_LOCK:
            dirty = getattr(self, "_dirty", None)
            try:
                disk = self._load()
            except Exception:
                disk = None
            if isinstance(disk, dict) and isinstance(dirty, set):
                merged = dict(disk)
                # 本进程新增的字段（磁盘上没有）先落地，防止丢失
                for k, v in self.data.items():
                    if k not in disk:
                        merged[k] = v
                # 本进程 set() 过的字段以内存为准，其余一律以磁盘为准
                for k in dirty:
                    if k in self.data:
                        merged[k] = self.data[k]
                merged[key] = value
                self.data = merged
                dirty.add(key)
            else:
                self.data[key] = value
            self.save()


# ------------------------------- 规则存储与渲染 -------------------------------

class RuleStore:
    """规则清单持久化 + nftables 规则渲染"""

    RULE_TYPES = ("port_allow", "port_deny", "ip_allow", "ip_deny")

    def __init__(self):
        self.rules = self._load()

    def _load(self):
        with _RULES_LOCK:
            if os.path.exists(RULES_FILE):
                try:
                    with open(RULES_FILE) as f:
                        return json.load(f)
                except (json.JSONDecodeError, OSError):
                    return []
            return []

    def save(self):
        # v1.25.9：加锁防并发写文件交错（watch 清理线程与防爆破线程并发 save 实测竞态）
        with _RULES_LOCK:
            os.makedirs(BASE_DIR, exist_ok=True)
            tmp = RULES_FILE + ".tmp"
            with open(tmp, "w") as f:
                json.dump(self.rules, f, indent=2, ensure_ascii=False)
            os.replace(tmp, RULES_FILE)

    def add(self, rule):
        rule = dict(rule)
        rule["id"] = secrets.token_hex(6)
        rule.setdefault("comment", "")
        self.rules.append(rule)
        self.save()
        return rule

    def remove(self, rule_id):
        for r in self.rules:
            if r["id"] == rule_id:
                if r.get("protected"):
                    return False, "SSH 保护规则不可删除（可在配置中修改 ssh_port 后重建）"
                self.rules.remove(r)
                self.save()
                return True, "ok"
        return False, "规则不存在"

    def get(self, rule_id):
        for r in self.rules:
            if r["id"] == rule_id:
                return r
        return None

    def render(self, config):
        """生成 nftables 规则文本。config 提供模式与 ssh_port"""
        mode = config.get("mode", "permissive")   # permissive 宽松 / strict 严格
        ssh_port = int(config.get("ssh_port", SSH_PORT_DEFAULT))
        lines = []
        lines.append("#!/usr/sbin/nft -f")
        lines.append("table inet fwpanel {")
        lines.append("    chain input {")
        if mode == "strict":
            lines.append("        type filter hook input priority filter; policy drop;")
        else:
            lines.append("        type filter hook input priority filter; policy accept;")
        # 基础放行：已建立连接 + 本机回环 + ICMP
        lines.append("        ct state established,related accept")
        lines.append('        iifname "lo" accept')
        lines.append("        ip protocol icmp accept")
        lines.append("        ip6 nexthdr icmpv6 accept")
        # ⚠ 黑名单规则优先：拒绝类规则（ip_deny/port_deny）必须放在所有 accept 之前，
        #   否则 SSH 保护等 accept 规则会先命中，封禁对 SSH 端口失效
        for r in self.rules:
            if r.get("type") in ("ip_deny", "port_deny"):
                for line in self._render_one(r):
                    lines.append(line)
        # SSH 保护规则（永远存在，防锁死；支持白名单模式：仅允许列表 IP 访问）
        allow_ips = config.get("ssh_allow_ips") or []
        if allow_ips:
            v4 = [ip for ip in allow_ips if ":" not in ip]
            v6 = [ip for ip in allow_ips if ":" in ip]
            if v4:
                lines.append(f"        ip saddr {{{', '.join(v4)}}} tcp dport {ssh_port} accept   # SSH 白名单")
            if v6:
                lines.append(f"        ip6 saddr {{{', '.join(v6)}}} tcp dport {ssh_port} accept   # SSH 白名单")
            lines.append(f"        tcp dport {ssh_port} drop   # SSH 保护(仅白名单 IP 可访问)")
        else:
            lines.append(f"        tcp dport {ssh_port} accept   # SSH 保护(不可删除)")
        # 用户规则（放行/拒绝之外的部分）
        for r in self.rules:
            if r.get("type") not in ("ip_deny", "port_deny"):
                for line in self._render_one(r):
                    lines.append(line)
        lines.append("    }")
        # ⚠ v1.24.27：PREROUTING 拦截链（priority -200，在 Docker DNAT 之前）——
        #   Docker 端口映射（-p 8807:8080）的流量在 PREROUTING 被 DNAT 后走 FORWARD 链进容器，
        #   永远不会经过 input 链，input 链的 port_deny drop 对 Docker 端口完全无效。
        #   这里用 filter hook prerouting priority -200（早于 Docker 的 dstnat -100），
        #   公网直连目标端口在 DNAT 前直接 drop；iifname != "lo" 保证 nginx 本机反代不受影响。
        deny_ports = [r for r in self.rules if r.get("type") == "port_deny"]
        if deny_ports:
            lines.append("    chain prerouting_drop {")
            lines.append("        type filter hook prerouting priority -200; policy accept;")
            for r in deny_ports:
                if r.get("proto") == "both":
                    lines.append(f'        iifname != "lo" tcp dport {r["port"]} drop   # 禁止公网直连(Docker端口)')
                    lines.append(f'        iifname != "lo" udp dport {r["port"]} drop   # 禁止公网直连(Docker端口)')
                else:
                    proto = r.get("proto", "tcp")
                    lines.append(f'        iifname != "lo" {proto} dport {r["port"]} drop   # 禁止公网直连(Docker端口)')
            lines.append("    }")
        lines.append("}")
        return "\n".join(lines) + "\n"

    @staticmethod
    def _render_one(r):
        """单条规则 → nft 规则行列表（proto=both 生成 TCP+UDP 两行）"""
        t = r.get("type")
        comment = r.get("comment", "")
        tag = f"  # {comment}" if comment else ""
        if t in ("port_allow", "port_deny"):
            action = "accept" if t == "port_allow" else "drop"
            # 拒绝类规则排除本机回环：只挡外部流量，不挡 nginx 本机转发（反代目标端口场景）
            prefix = 'iifname != "lo" ' if t == "port_deny" else ""
            if r.get("proto") == "both":
                return [f"        {prefix}tcp dport {r['port']} {action}{tag}",
                        f"        {prefix}udp dport {r['port']} {action}{tag}"]
            proto = r.get("proto", "tcp")
            return [f"        {proto} dport {r['port']} {action}{tag}"]
        if t in ("ip_allow", "ip_deny"):
            action = "accept" if t == "ip_allow" else "drop"
            ip = r["ip"]
            key = "ip6 saddr" if is_ipv6(ip) else "ip saddr"
            return [f"        {key} {ip} {action}{tag}"]
        return []


# ------------------------------- nftables 执行 -------------------------------

class NFTManager:
    """应用规则：备份 -> 原子加载 -> 失败回滚"""

    def __init__(self, store, config):
        self.store = store
        self.config = config

    def apply(self):
        text = self.store.render(self.config)
        os.makedirs(BASE_DIR, exist_ok=True)
        with open(NFT_FILE, "w") as f:
            f.write(text)
        if DRY_RUN:
            log("[dry-run] 生成规则文件，跳过 nft -f 执行")
            log("---- 规则内容 ----")
            for line in text.splitlines():
                print("  " + line)
            log("---- 规则内容结束 ----")
            return True, "dry-run"

        # 备份当前生效规则
        try:
            subprocess.run(["nft", "list", "ruleset"], capture_output=True, text=True, check=True)
            with open(NFT_BACKUP, "w") as f:
                subprocess.run(["nft", "list", "ruleset"], stdout=f, check=True)
        except (subprocess.CalledProcessError, FileNotFoundError):
            log("无法读取当前规则集（可能为空），跳过备份")

        # 幂等重建：先删除旧表再加载。
        # ⚠ nft -f 对已存在的 chain 是追加语义（规则累积），不删表会导致规则爆炸 + 旧端口残留
        subprocess.run(["nft", "delete", "table", "inet", "fwpanel"],
                       capture_output=True, text=True)

        # 加载
        try:
            result = subprocess.run(
                ["nft", "-f", NFT_FILE], capture_output=True, text=True, timeout=15
            )
        except (subprocess.CalledProcessError, FileNotFoundError) as e:
            return False, f"nft 执行失败: {e}"
        if result.returncode != 0:
            # 回滚
            if os.path.exists(NFT_BACKUP):
                subprocess.run(["nft", "-f", NFT_BACKUP], capture_output=True, text=True)
                log("规则加载失败，已回滚备份")
            return False, f"nft 报错: {result.stderr.strip()[:300]}"
        log(f"规则已应用（{len(self.store.rules)} 条用户规则，模式 {self.config.get('mode', 'permissive')}）")
        return True, "ok"

    def disable(self):
        """关闭防火墙：删除 fwpanel 表（rules.json 保留，重新开启时恢复）"""
        if DRY_RUN:
            log("[dry-run] 删除 fwpanel 表（跳过 nft 执行）")
            return True, "dry-run"
        try:
            r = subprocess.run(["nft", "delete", "table", "inet", "fwpanel"],
                               capture_output=True, text=True, timeout=10)
            if r.returncode != 0:
                return False, r.stderr.strip()[:200]
            return True, "ok"
        except FileNotFoundError:
            return False, "nft 不可用"

    def status(self):
        """返回面板管理的规则是否已加载"""
        try:
            r = subprocess.run(["nft", "list", "table", "inet", "fwpanel"],
                               capture_output=True, text=True, timeout=10)
            return r.returncode == 0
        except FileNotFoundError:
            return False


# ------------------------------- 认证管理 -------------------------------

class Auth:
    def __init__(self, config):
        self.config = config
        self.tokens = {}            # token -> expiry
        self.lock = threading.Lock()
        self.fail_count = 0
        self.lock_until = 0
        # v3.3.20：按来源 IP 计数（{ip: [失败数, 锁定到期] }）+ 全局兜底
        # ⚠ ak 实机（2026-09-19）：原来 fail_count/lock_until 记在单例上 → **全局锁**：
        #   任何人（含扫描器）试 5 次错密码，面板登录口整体锁 5 分钟，主人自己也进不去，
        #   日志却写「IP 已锁定」（误导排查）。
        self.ip_fails = {}
        self.global_fail_count = 0
        self.global_fail_since = 0.0

    def check_locked(self, ip=None):
        now = time.time()
        if ip:
            rec = self.ip_fails.get(ip)
            if rec and rec[1] > now:
                return True
        elif any(v[1] > now for v in self.ip_fails.values()):
            # 不指定 IP（旧调用）：任意一把锁在生效就算锁定
            return True
        if self.lock_until > now:
            return True
        return False

    def _lock_seconds_left(self, ip=None):
        now = time.time()
        left = 0
        if ip:
            rec = self.ip_fails.get(ip)
            if rec and rec[1] > now:
                left = int(rec[1] - now)
        if self.lock_until > now:
            left = max(left, int(self.lock_until - now))
        return left

    def login(self, username, password, ip=""):
        # 不传 IP 的调用（脚本/单测）落到同一个匿名桶，行为与「某个来源 IP」一致
        key = (ip or "").strip() or "-"
        with self.lock:
            if self.check_locked(key):
                left = self._lock_seconds_left(key)
                if self.lock_until > time.time():
                    return None, f"登录失败次数过多，面板已临时锁定（{left} 秒后可再试）"
                who = "该 IP" if key != "-" else "本机"
                return None, f"{who} 登录失败次数过多，已临时锁定（{left} 秒后可再试）"
            stored_user = self.config.get("username")
            stored_pass = self.config.get("password_hash")
            if not stored_user or not stored_pass:
                return None, "面板未初始化，请运行安装脚本"
            if hmac.compare_digest(username, stored_user) and verify_password(password, stored_pass):
                self.ip_fails.pop(key, None)
                self.fail_count = 0
                self.global_fail_count = 0
                token = secrets.token_urlsafe(32)
                self.tokens[token] = time.time() + TOKEN_TTL
                return token, "ok"
            # 失败：按 IP 计数 + 全局兜底计数
            now = time.time()
            rec = self.ip_fails.get(key) or [0, 0.0]
            rec[0] += 1
            if rec[0] >= LOCK_MAX_FAIL:
                rec = [0, now + LOCK_SECONDS]
                log(f"登录失败次数过多：{('IP ' + key) if key != '-' else '本机'} 已锁定 {LOCK_SECONDS}s")
            self.ip_fails[key] = rec
            if len(self.ip_fails) > 512:          # 防止表无限增长
                for k in [k for k, v in self.ip_fails.items() if v[1] < now and (now - v[1]) > LOCK_SECONDS][:256]:
                    self.ip_fails.pop(k, None)
            self.fail_count += 1
            if now - self.global_fail_since > LOCK_SECONDS:
                self.global_fail_since = now
                self.global_fail_count = 0
            self.global_fail_count += 1
            if self.global_fail_count >= GLOBAL_LOCK_MAX_FAIL:
                self.global_fail_count = 0
                self.global_fail_since = now
                self.lock_until = now + GLOBAL_LOCK_SECONDS
                log(f"登录失败次数异常（{GLOBAL_LOCK_MAX_FAIL} 次/窗口，疑似分布式尝试），"
                    f"面板登录全局兜底锁定 {GLOBAL_LOCK_SECONDS}s")
            return None, "用户名或密码错误"

    def check(self, token):
        expiry = self.tokens.get(token, 0)
        if expiry > time.time():
            return True
        self.tokens.pop(token, None)
        return False

    def logout(self, token):
        self.tokens.pop(token, None)

    # ---------- 联邦令牌（2.0 多机管理：节点接受 X-Fwpanel-Token） ----------
    def fed_enabled(self):
        return bool(self.config.get("fed_hash"))

    def check_fed(self, fed_token):
        stored = self.config.get("fed_hash")
        if not stored or not fed_token:
            return False
        return hmac.compare_digest(sha256_hex(fed_token), stored)

    def set_fed_token(self, raw_token):
        """开启/更新联邦令牌（存哈希，明文仅生成时返回一次）"""
        self.config.set("fed_hash", sha256_hex(raw_token))

    def clear_fed_token(self):
        self.config.set("fed_hash", "")


def _probe_fetch_script(url, timeout=30):
    """取 iProbe 的 install-agent.sh 文本（单独抽出来便于测试打桩）"""
    req = urllib.request.Request(url, headers={"User-Agent": "fwpanel2"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", "replace")


# ------------------------------- 联邦存储（主面板侧节点配置） -------------------------------

FED_NODES_FILE = os.path.join(BASE_DIR, "fed_nodes.json")
FED_HEADER = "X-Fwpanel-Token"

# 联邦代理转发超时分档：长任务端点放宽（节点端安装/拉取/续期等可能数分钟，
# 25s 会误报"节点不可达"——用户实测远程装 Docker 报 TimeoutError 但实际装完）。
# 前缀匹配 rest 路径（节点侧 API），命中即用长超时（600s > 节点端任何 subprocess 上限）
FED_LONG_TASK_PREFIXES = (
    "/api/docker/install", "/api/docker/uninstall",
    "/api/docker/pull", "/api/docker/create", "/api/docker/rmi",
    "/api/docker/compose/up", "/api/docker/compose/upgrade",
    "/api/docker/data-root",
    "/api/proxy/install", "/api/proxy/",
    "/api/cert/", "/api/upgrade",
    "/api/sites/",                       # v3.0.0：网站文件上传/解压可能较慢
    "/api/backup/",                      # v3.3.0：备份/恢复可能很久（否则主控 25s 假超时）
    "/api/backup",
    "/api/probe/install",                # v3.3.31：在节点上装 iProbe 探针（下载+装服务，可能一两分钟）
    "/api/probe/uninstall",
)


def fed_proxy_timeout(rest):
    """按节点侧目标路径分档：长任务 600s，其余 25s"""
    if any(rest.startswith(p) for p in FED_LONG_TASK_PREFIXES):
        return 600
    return 25


def _load_fed_nodes():
    try:
        with open(FED_NODES_FILE) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_fed_nodes(nodes):
    os.makedirs(BASE_DIR, exist_ok=True)
    tmp = FED_NODES_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(nodes, f, indent=2, ensure_ascii=False)
    os.chmod(tmp, 0o600)
    os.replace(tmp, FED_NODES_FILE)


def _gen_fed_token():
    return secrets.token_urlsafe(24)


def _http_fed_probe(url, tok):
    """主面板 → 节点探活：请求节点 /api/fed，令牌有效返回节点信息 dict，否则 None"""
    try:
        req = urllib.request.Request(url.rstrip("/") + "/api/fed", method="GET")
        req.add_header(FED_HEADER, tok)
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read()
            return json.loads(raw) if raw else {}
    except Exception:
        return None


# -------------------- 联邦令牌指纹 / 配对码（v3.3.36） --------------------
# 背景：令牌只有一个 sha256，两边不一致时界面只能笼统报「离线或令牌失效」，
# 且长令牌只显示一次、抄错/丢失后只能两边来回倒。指纹让"是不是令牌不一致"一眼可见，
# 配对码让节点侧重新生成令牌后主面板无需人工复制 32 位长串即可自愈。

def fed_fp(token):
    """令牌指纹 = sha256(明文) 前 8 位；节点侧等价于 fed_hash[:8]（不含明文）"""
    return sha256_hex(token)[:8] if token else ""


def _fed_identity(url, timeout=10):
    """主面板 → 节点身份探活（无需令牌）：GET /api/fed/id

    返回 (state, info)：
      ("ok", {...})        节点 3.3.36+，info 含 fp/version/fed_enabled
      ("legacy", {})       节点版本过低（无此端点，404）
      ("unreachable", {})  超时 / DNS / TLS / 其它错误
    """
    try:
        req = urllib.request.Request(url.rstrip("/") + "/api/fed/id", method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return "ok", (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        # 老版本面板没有 /api/fed/id：要么 404，要么被 /api/fed/<id> 的"仅本机"代理接住回 401/403
        # —— 都按 legacy 处理，否则老节点会被误判成"不可达"
        if e.code in (401, 403, 404):
            return "legacy", {}
        return "unreachable", {"error": "HTTP %d" % e.code}
    except Exception as e:
        return "unreachable", {"error": type(e).__name__}


FED_PAIR_TTL = 600              # 配对码有效期（秒）
FED_PAIR_MAX_FAILS = 5          # 每 IP 每窗口允许的失败次数
FED_PAIR_WINDOW = 600           # 失败计数窗口（秒）
_FED_PAIR = {"code": "", "expires": 0.0}
_FED_PAIR_FAILS = {}            # ip -> [count, window_start]
_FED_PAIR_LOCK = threading.Lock()


def fed_pair_new_code():
    """生成一次性 6 位配对码（同时只保留一个，旧码立即失效）"""
    with _FED_PAIR_LOCK:
        code = "%06d" % secrets.randbelow(1000000)
        _FED_PAIR["code"] = code
        _FED_PAIR["expires"] = time.time() + FED_PAIR_TTL
        return code


def fed_pair_state():
    """当前配对码剩余秒数（0 = 无有效码）"""
    with _FED_PAIR_LOCK:
        left = int(_FED_PAIR.get("expires", 0) - time.time())
        return max(0, left) if _FED_PAIR.get("code") else 0


def fed_pair_consume(code, ip):
    """校验并消费配对码 → (ok, 错误说明)

    防爆破：每 IP 每 10 分钟最多 5 次失败；成功即作废该码。
    """
    code = (code or "").strip().replace(" ", "")
    now = time.time()
    with _FED_PAIR_LOCK:
        cnt, start = _FED_PAIR_FAILS.get(ip, [0, now])
        if now - start > FED_PAIR_WINDOW:
            cnt, start = 0, now
        if cnt >= FED_PAIR_MAX_FAILS:
            _FED_PAIR_FAILS[ip] = [cnt, start]
            return False, "尝试次数过多，请稍后再试", 429
        active = _FED_PAIR.get("code") or ""
        exp = _FED_PAIR.get("expires", 0)
        if not active or now > exp:
            _FED_PAIR_FAILS[ip] = [cnt + 1, start]
            return False, "节点侧没有有效配对码（请在节点面板点「生成配对码」）", 403
        if code != active:
            _FED_PAIR_FAILS[ip] = [cnt + 1, start]
            return False, "配对码不正确", 403
        # 成功：作废配对码 + 清该 IP 失败计数
        _FED_PAIR["code"] = ""
        _FED_PAIR["expires"] = 0.0
        _FED_PAIR_FAILS.pop(ip, None)
        return True, "", 200


def _fed_pair_post(url, code, timeout=15):
    """主面板 → 节点：用配对码换新令牌。返回 (ok, token|错误说明, 状态码)"""
    try:
        body = json.dumps({"code": code}).encode()
        req = urllib.request.Request(url.rstrip("/") + "/api/fed/pair",
                                     data=body, method="POST")
        req.add_header("Content-Type", "application/json")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            d = json.loads(resp.read() or b"{}")
            tok = d.get("token") or ""
            return (bool(tok), tok or "节点未返回令牌", 200)
    except urllib.error.HTTPError as e:
        msg = ""
        try:
            msg = json.loads(e.read() or b"{}").get("error", "")
        except Exception:
            msg = ""
        return False, msg or ("HTTP %d" % e.code), e.code
    except Exception as e:
        return False, "节点不可达（%s）" % type(e).__name__, 0


# ------------------------------- 升级功能 -------------------------------

def restart_service():
    """重启 fwpanel 服务（由修改端口/升级等操作延迟调用）"""
    subprocess.run(["systemctl", "restart", "fwpanel"], capture_output=True)


def port_in_use_py(port):
    """Python 侧端口占用检测（bind 测试）

    ⚠ v3.0.1：必须设 SO_REUSEADDR。端口上存在 TIME_WAIT 残留连接（默认存活 60 秒）时，
    不设该选项 bind 会报 EADDRINUSE → 误判「端口已被占用」——实测现象：把面板端口从 A 改成 B 后
    想改回 A 会被拒（明明没人监听），另一个只是"最近有过连接"的端口也会被误判。
    SO_REUSEADDR 只忽略 TIME_WAIT，不会放过真正在 LISTEN 的端口。"""
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", port))
        return False
    except OSError:
        return True
    finally:
        s.close()


def http_get_json(url, timeout=8):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return json.loads(r.read())
    except Exception:
        return None


def http_download(url, dest, timeout=15, expect=None):
    """下载文件到 dest；expect 为 bytes 前缀（如 b"#!" / b'<!DOCTYPE html>\\n<html lang="zh-CN">'），
    内容不匹配视为失败——防止镜像源返回 HTTP 200 的 HTML 错误页被当成真实文件"""
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            data = r.read()
        if not data:
            return False
        if expect is not None and not data.startswith(expect):
            return False
        with open(dest, "wb") as f:
            f.write(data)
        return True
    except Exception:
        return False


def version_tuple(v):
    return tuple(int(x) for x in str(v).split("."))


def version_gt(a, b):
    """a > b（语义化版本比较，处理 1.10.0 > 1.9.0）"""
    return version_tuple(a) > version_tuple(b)


def get_latest_version():
    """查询 GitHub 最新正式版（prerelease=false）。仓库无正式版时返回 None。

    releases/latest 只含正式版但可能 404；改走 releases 列表实时过滤，
    避免把测试版误报为正式版；jsDelivr / gh-proxy 仅作 GitHub 网络不可达时的兜底。
    """
    # 1) GitHub 最新正式版
    d = http_get_json("https://api.github.com/repos/jacksonchowspare/fwpanel2/releases/latest", timeout=15)
    if d and d.get("tag_name"):
        return d["tag_name"].lstrip("v")
    # 2) releases 列表实时过滤(prerelease=false 的最新;全 beta 仓库 → None)
    d = http_get_json("https://api.github.com/repos/jacksonchowspare/fwpanel2/releases?per_page=10", timeout=15)
    if isinstance(d, list):
        for x in d:
            if x.get("tag_name") and not x.get("prerelease"):
                return str(x["tag_name"]).lstrip("v")
        return None   # 列表已拿到且无正式版,不继续尝试其它源
    # 3) 网络兜底:jsDelivr data API → gh-proxy 列表
    d = http_get_json("https://data.jsdelivr.com/v1/package/gh/jacksonchowspare/fwpanel2", timeout=15)
    if d and d.get("versions"):
        return d["versions"][0]
    d = http_get_json("https://gh-proxy.com/https://api.github.com/repos/jacksonchowspare/fwpanel2/releases?per_page=10", timeout=15)
    if isinstance(d, list):
        for x in d:
            if x.get("tag_name") and not x.get("prerelease"):
                return str(x["tag_name"]).lstrip("v")
    return None


def get_latest_prerelease():
    """查询最新测试版（GitHub prerelease）版本号。

    ⚠ jsDelivr data API 不含 prerelease 信息，只能走 GitHub API 列表
    （主源重试 3 次 → gh-proxy.com 代理兜底）。无测试版返回 None。"""
    def _pick(entries):
        if not isinstance(entries, list):
            return None
        tags = [str(x["tag_name"]).lstrip("v") for x in entries
                if x.get("prerelease") and x.get("tag_name")]
        if not tags:
            return None
        return max(tags, key=lambda v: tuple(int(p) for p in v.split(".") if p.isdigit()))
    for attempt in (1, 2, 3):
        d = http_get_json("https://api.github.com/repos/jacksonchowspare/fwpanel2/releases?per_page=10", timeout=20)
        if isinstance(d, list):
            return _pick(d)   # 列表已拿到，无 prerelease 就是确实没有
        if attempt < 3:
            time.sleep(2)
    d = http_get_json("https://gh-proxy.com/https://api.github.com/repos/jacksonchowspare/fwpanel2/releases?per_page=10", timeout=20)
    return _pick(d)


def download_panel_files(tag, tmpdir):
    """按版本号下载 panel.py / index.html / github-logo.png / favicon.ico 到临时目录；
    带内容头校验（expect 前缀），镜像返回错误页时跳过该源；
    返回 (py_path, html_path, logo_path 或 None, ico_path 或 None) 或 None"""
    ok, py_path = False, os.path.join(tmpdir, "panel.py")
    for tpl in UPGRADE_SOURCES:
        if http_download(tpl.format(tag=tag, path="panel.py"), py_path, expect=b"#!"):
            ok = True
            break
    if not ok:
        return None
    ok, html_path = False, os.path.join(tmpdir, "index.html")
    for tpl in UPGRADE_SOURCES:
        if http_download(tpl.format(tag=tag, path="static/index.html"), html_path,
                         expect=b'<!DOCTYPE html>\n<html lang="zh-CN">'):
            ok = True
            break
    if not ok:
        return None
    logo_path = os.path.join(tmpdir, "github-logo.png")
    ok = False
    for tpl in UPGRADE_SOURCES:
        if http_download(tpl.format(tag=tag, path="static/github-logo.png"), logo_path,
                         expect=b"\x89PNG"):
            ok = True
            break
    ico_path = os.path.join(tmpdir, "favicon.ico")
    ok2 = False
    for tpl in UPGRADE_SOURCES:
        if http_download(tpl.format(tag=tag, path="static/favicon.ico"), ico_path,
                         expect=b"\x00\x00\x01\x00"):
            ok2 = True
            break
    # 子资源（v2.1.20）：Web 终端 vendor + 字体。面板内升级此前从不部署 static 子资源，
    # 导致 xterm.js 404 → 终端白屏。单个失败仅 warn 不阻断升级（保留前端缺组件防御提示）
    _sub = os.path.join(tmpdir, "static")
    for rel, expect in (
        ("vendor/xterm.js", b"!function"),
        ("vendor/xterm.css", b"/*"),
        ("vendor/xterm-addon-fit.js", b"!function"),
        ("fonts/fw-sans-sc-regular.woff2", b"wOF2"),
        ("fonts/fw-sans-sc-bold.woff2", b"wOF2"),
        ("fonts/0xProto-Regular.woff2", b"wOF2"),
        ("fonts/0xProto-Bold.woff2", b"wOF2"),
    ):
        dest = os.path.join(_sub, rel)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        for tpl in UPGRADE_SOURCES:
            if http_download(tpl.format(tag=tag, path="static/" + rel), dest, expect=expect):
                break
    return py_path, html_path, (logo_path if ok else None), (ico_path if ok2 else None)


def perform_upgrade(tag=None):
    """一键升级：检查版本（tag=None 用最新正式版）→ 下载 → 校验 → 备份 → 替换 → 延迟重启。返回 (ok, msg)"""
    latest = tag or get_latest_version()
    if not latest:
        return False, "无法获取最新版本（网络问题），请稍后再试"
    if not version_gt(latest, CURRENT_VERSION):
        return False, f"已是最新版本 v{CURRENT_VERSION}"

    tmpdir = tempfile.mkdtemp(prefix="fwpanel-upgrade-")
    backup_py = os.path.join(APP_DIR, "panel.py.bak")
    backup_html = os.path.join(APP_DIR, "static", "index.html.bak")
    backup_ico = os.path.join(APP_DIR, "static", "favicon.ico.bak")
    backup_logo = os.path.join(APP_DIR, "static", "github-logo.png.bak")
    panel_py = os.path.join(APP_DIR, "panel.py")
    panel_html = os.path.join(APP_DIR, "static", "index.html")
    panel_ico = os.path.join(APP_DIR, "static", "favicon.ico")
    panel_logo = os.path.join(APP_DIR, "static", "github-logo.png")
    try:
        files = download_panel_files(latest, tmpdir)
        if not files:
            return False, "下载新版文件失败，请检查网络"
        new_py, new_html, new_logo, new_ico = files
        # 校验：新版 panel.py 必须语法通过，且版本号确实更新
        try:
            import py_compile
            py_compile.compile(new_py, doraise=True)
        except Exception as e:
            return False, f"新版文件校验失败，已中止: {e}"
        try:
            with open(new_py, encoding="utf-8") as f:
                src = f.read()
            m = __import__("re").search(r'CURRENT_VERSION\s*=\s*"([\d.]+)"', src)
            if m and m.group(1) == CURRENT_VERSION:
                return False, "下载到的版本与当前相同，请稍后重试"
        except Exception:
            pass
        # 备份当前文件
        shutil.copy2(panel_py, backup_py)
        shutil.copy2(panel_html, backup_html)
        if os.path.exists(panel_ico):
            shutil.copy2(panel_ico, backup_ico)
        if os.path.exists(panel_logo):
            shutil.copy2(panel_logo, backup_logo)
        # 替换
        atomic_install(new_py, panel_py, 0o755)
        atomic_install(new_html, panel_html, 0o644)
        if new_logo and os.path.exists(new_logo):
            atomic_install(new_logo, panel_logo, 0o644)
        if new_ico and os.path.exists(new_ico):
            atomic_install(new_ico, panel_ico, 0o644)
        # 子资源部署（v2.1.20）：vendor / fonts 整目录复制到 static/（缺失跳过）
        for sub in ("vendor", "fonts"):
            src_dir = os.path.join(tmpdir, "static", sub)
            dst_dir = os.path.join(os.path.dirname(panel_html), sub)
            if os.path.isdir(src_dir):
                os.makedirs(dst_dir, exist_ok=True)
                for fn in os.listdir(src_dir):
                    try:
                        atomic_install(os.path.join(src_dir, fn), os.path.join(dst_dir, fn), 0o644)
                    except Exception:
                        pass
    except Exception as e:
        # 失败回滚
        try:
            if os.path.exists(backup_py):
                atomic_install(backup_py, panel_py, 0o755)
            if os.path.exists(backup_html):
                atomic_install(backup_html, panel_html, 0o644)
            if os.path.exists(backup_logo):
                atomic_install(backup_logo, panel_logo, 0o644)
            if os.path.exists(backup_ico):
                atomic_install(backup_ico, panel_ico, 0o644)
        except Exception:
            pass
        return False, f"升级失败，已自动回滚: {e}"
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

    # 延迟重启，确保响应先送达浏览器
    threading.Timer(1.5, restart_service).start()
    return True, f"已升级到 v{latest}，服务重启中，请稍候重新登录"


# ------------------------------- SSH 端口管理 -------------------------------

# ------------------------------- 服务器 IP（顶部状态卡显示） -------------------------------

SRV_IP_CACHE = {"ip": None, "ts": 0.0}
SRV_IP_TTL = 300.0
PUBLIC_IP_SOURCES = ("https://api.ipify.org", "https://icanhazip.com",
                     "https://ip.sb", "https://ifconfig.me/ip")


def local_ipv4_pairs():
    """本机 IPv4 地址 [(iface, ip)]，排除回环（ip -4 -o addr show 解析）"""
    pairs = []
    try:
        r = subprocess.run(["ip", "-4", "-o", "addr", "show"],
                           capture_output=True, text=True, timeout=5)
        for line in r.stdout.splitlines():
            parts = line.split()
            # 形如: 2: eth0    inet 1.2.3.4/24 brd ... scope global eth0
            if len(parts) >= 4 and parts[2] == "inet":
                ip = parts[3].split("/")[0]
                if not ip.startswith("127."):
                    pairs.append((parts[1], ip))
    except Exception:
        pass
    return pairs


def _fetch_public_ip():
    """外网回显查询公网 IPv4（多源轮询，任一成功即返回）。DRY_RUN/全部失败 → None"""
    if DRY_RUN:
        return None
    for src in PUBLIC_IP_SOURCES:
        try:
            with urllib.request.urlopen(src, timeout=4) as resp:
                ip = resp.read().decode("utf-8", "replace").strip()
            addr = ipaddress.ip_address(ip)
            if not isinstance(addr, ipaddress.IPv4Address):
                continue
            return ip
        except Exception:
            continue
    return None


def get_server_ip():
    """服务器地址：公网回显优先（结果缓存 5 分钟，避免状态卡频繁出网），
    外网不可达回退主网卡 IPv4；都没有返回 None"""
    now = time.time()
    if SRV_IP_CACHE["ip"] and now - SRV_IP_CACHE["ts"] < SRV_IP_TTL:
        return SRV_IP_CACHE["ip"]
    pub = _fetch_public_ip()
    if pub:
        SRV_IP_CACHE.update(ip=pub, ts=now)
        return pub
    pairs = local_ipv4_pairs()
    ip = None
    if pairs:
        try:
            primary = primary_iface()
            ip = next((p[1] for p in pairs if p[0] == primary), pairs[0][1])
        except Exception:
            ip = pairs[0][1]
    SRV_IP_CACHE.update(ip=ip, ts=now)
    return ip


def warm_server_ip():
    """面板启动后台预热公网 IP（避免首个页面请求等外网查询）"""
    try:
        get_server_ip()
    except Exception:
        pass


SSHD_CONFIG_D = os.environ.get("FW_SSHD_DIR", "/etc/ssh/sshd_config.d")


def get_sshd_port():
    """检测系统 SSH 服务实际监听端口（sshd -T 优先，root 下可用）"""
    try:
        r = subprocess.run(["sshd", "-T"], capture_output=True, text=True, timeout=5)
        for line in r.stdout.splitlines():
            if line.startswith("port "):
                return int(line.split()[1])
    except Exception:
        pass
    return SSH_PORT_DEFAULT


def sync_ssh_port(config):
    """自动同步 SSH 保护端口到系统实际端口（仅当处于自动模式，手动设置后不再覆盖）"""
    if not config.get("ssh_port_auto", True):
        return False
    try:
        detected = get_sshd_port()
        current = int(config.get("ssh_port", SSH_PORT_DEFAULT))
        if detected != current:
            config.set("ssh_port", detected)
            log(f"SSH 保护端口已自动同步为系统实际端口 {detected}")
            return True
    except Exception:
        pass
    return False


def has_established_on_port(port):
    """检测端口上是否存在已建立的 TCP 连接（SSH 连接会保持 ESTABLISHED）"""
    try:
        r = subprocess.run(["ss", "-tn", "state", "established", f"( sport = :{port} )"],
                           capture_output=True, text=True, timeout=5)
        return r.returncode == 0 and bool(r.stdout.strip())
    except Exception:
        return False


def cleanup_old_ssh_rules(old_port, store):
    """删除指向旧 SSH 端口的全部放行规则（切换保护/服务开关/手动开放等），
    仅保留面板端口规则（避免面板自身被锁死）。
    ⚠ v1.25.9：改用调用方传入的共享 store 实例——此前自建 RuleStore() 只改了磁盘，
    面板主 store 内存仍是旧数据，防爆破线程后续 save() 会把已删规则覆盖回来（伦敦机实测竞态）"""
    before = len(store.rules)
    store.rules = [r for r in store.rules
                   if not (r.get("type") == "port_allow" and r.get("port") == old_port
                           and r.get("comment") != PANEL_PORT_COMMENT)]
    if len(store.rules) != before:
        store.save()
        nft = NFTManager(store, Config())
        nft.apply()
        return True
    return False


def watch_ssh_switch(old_port, new_port, store, confirm_delay=600, wait_timeout=3600):
    """后台监控：检测到新 SSH 端口连接后，延迟 confirm_delay 秒（10 分钟倒计时）再删除旧端口规则。
    等待连接上限 wait_timeout=3600：期间新端口始终无连接则放弃，保留旧规则保住 SSH 通道
    ⚠ v1.25.9：store 必须传面板共享实例（self.server.store / main 的 store），保证清理结果
    与防爆破/API 等其它写者内存一致，否则会被旧内存 save() 覆盖（伦敦机实测）"""
    deadline = time.time() + wait_timeout
    while time.time() < deadline:
        if has_established_on_port(new_port):
            log(f"检测到新 SSH 端口 {new_port} 已有连接，开始 10 分钟倒计时，倒计时结束自动删除旧端口 {old_port} 放行规则")
            time.sleep(confirm_delay)
            if cleanup_old_ssh_rules(old_port, store):
                log(f"已自动删除旧端口 {old_port} 放行规则")
            else:
                log(f"无旧端口规则需清理")
            return
        time.sleep(30)
    log(f"等待新 SSH 端口 {new_port} 连接超时（{wait_timeout}s），保留旧端口 {old_port} 规则，保住 SSH 通道")


def ssh_service_name():
    """检测系统 SSH 服务名：Debian/Ubuntu 是 ssh，Arch/Fedora 等是 sshd"""
    try:
        r = subprocess.run(["systemctl", "list-unit-files"],
                           capture_output=True, text=True, timeout=5)
        if re.search(r"^ssh\.service\s", r.stdout, re.M):
            return "ssh"
    except Exception:
        pass
    return "sshd"


def apply_sshd_port(port):
    """修改系统 SSH 服务端口：写入 sshd_config.d 并重启 ssh。返回 (ok, msg)"""
    if not (1 <= port <= 65535):
        return False, "端口范围 1-65535"
    try:
        os.makedirs(SSHD_CONFIG_D, exist_ok=True)
        conf = os.path.join(SSHD_CONFIG_D, "99-fwpanel-port.conf")
        with open(conf, "w") as f:
            f.write(f"# Managed by fwpanel — SSH port\nPort {port}\n")
        svc = ssh_service_name()
        r = subprocess.run(["systemctl", "restart", svc],
                           capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            return False, f"重启 {svc} 服务失败: {r.stderr.strip()[:200]}"
        if get_sshd_port() != port:
            return False, "sshd 未监听新端口，请检查配置"
        return True, f"系统 SSH 端口已切换为 {port}"
    except Exception as e:
        return False, f"修改失败: {e}"


# ------------------------------- SSH 登录策略（认证方式/root 登录） -------------------------------

SSHD_AUTH_CONF = os.path.join(SSHD_CONFIG_D, "99-fwpanel-auth.conf")


def _norm_root_login(v):
    """PermitRootLogin 归一：yes / prohibit-password / no（兼容 without-password 老写法）"""
    v = (v or "").strip().lower()
    if v in ("prohibit-password", "without-password"):
        return "prohibit-password"
    if v in ("yes", "true"):
        return "yes"
    if v in ("no", "false"):
        return "no"
    return None


def sshd_policy_current():
    """读取 sshd 实际生效配置（sshd -T 输出）。失败（非 root/异常）返回 {}"""
    out = {}
    try:
        r = subprocess.run(["sshd", "-T"], capture_output=True, text=True, timeout=5)
        if r.returncode != 0:
            return {}
        for line in r.stdout.splitlines():
            parts = line.split(None, 1)
            if len(parts) == 2:
                out[parts[0].lower()] = parts[1].strip().lower()
    except Exception:
        pass
    return out


def sshd_policy_managed():
    """读取面板管理的 drop-in 目标值（文件不存在/无内容返回 {}）"""
    data = {}
    try:
        with open(SSHD_AUTH_CONF, encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split(None, 1)
                if len(parts) == 2:
                    data[parts[0].lower()] = parts[1].strip().lower()
    except Exception:
        pass
    return data


def other_login_users():
    """系统内除 root 外可登录的普通用户（UID>=1000 且登录 shell 非 nologin/false）。
    用于防锁死校验：禁止 root 登录前确认还有其它通道"""
    users = []
    try:
        p = os.environ.get("FW_PASSWD_FILE", "/etc/passwd")
        with open(p, encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.rstrip("\n").split(":")
                if len(parts) < 7:
                    continue
                name, uid, shell = parts[0], parts[2], parts[6]
                if name in ("root", "nobody") or uid == "0":
                    continue
                try:
                    if int(uid) < 1000:
                        continue
                except ValueError:
                    continue
                if shell.strip() in ("", "/usr/sbin/nologin", "/sbin/nologin",
                                     "/bin/false", "/usr/bin/false", "/bin/nologin"):
                    continue
                users.append(name)
    except Exception:
        pass
    return users


def sshd_validate_changes(changes):
    """防锁死组合校验。changes 键：password_auth(bool) / pubkey_auth(bool) / permit_root(str)。
    未提供的项以当前生效值参与合并判断。返回 (ok, error)"""
    cur = sshd_policy_current()
    pa = changes.get("password_auth")
    if pa is None:
        pa = cur.get("passwordauthentication", "yes") == "yes"
    ka = changes.get("pubkey_auth")
    if ka is None:
        ka = cur.get("pubkeyauthentication", "yes") == "yes"
    if not pa and not ka:
        return False, "密码登录和密钥登录不能同时关闭——否则没有任何方式可以登录 SSH"
    if changes.get("permit_root") == "no" and not other_login_users():
        return False, "系统内除 root 外没有其他可登录账号，禁止 root 登录后会把所有 SSH 通道锁死"
    return True, ""


def _restore_auth_conf(backup):
    """还原 drop-in 到 backup 内容（None=删除该文件），并重启 ssh 服务"""
    try:
        if backup is None:
            if os.path.exists(SSHD_AUTH_CONF):
                os.remove(SSHD_AUTH_CONF)
        else:
            with open(SSHD_AUTH_CONF, "w", encoding="utf-8") as f:
                f.write(backup)
    except Exception:
        pass
    try:
        subprocess.run(["systemctl", "restart", ssh_service_name()],
                       capture_output=True, text=True, timeout=30)
    except Exception:
        pass


def apply_sshd_policy(changes):
    """写入面板 drop-in 并重启 sshd，回读验证。返回 (ok, msg, current)"""
    ok, err = sshd_validate_changes(changes)
    if not ok:
        return False, err, None
    target = sshd_policy_managed()   # 幂等：保留此前面板管理的其它项
    if "password_auth" in changes:
        target["passwordauthentication"] = "yes" if changes["password_auth"] else "no"
    if "pubkey_auth" in changes:
        target["pubkeyauthentication"] = "yes" if changes["pubkey_auth"] else "no"
    if "permit_root" in changes:
        target["permitrootlogin"] = _norm_root_login(changes["permit_root"])
    order = ("passwordauthentication", "pubkeyauthentication", "permitrootlogin")
    content = "# Managed by fwpanel — SSH 登录策略\n" + \
              "\n".join("%s %s" % (k, target[k]) for k in order if k in target) + "\n"
    backup = None
    try:
        os.makedirs(SSHD_CONFIG_D, exist_ok=True)
        if os.path.exists(SSHD_AUTH_CONF):
            with open(SSHD_AUTH_CONF, encoding="utf-8", errors="replace") as f:
                backup = f.read()
        with open(SSHD_AUTH_CONF, "w", encoding="utf-8") as f:
            f.write(content)
    except Exception as e:
        return False, "写入配置失败: %s" % e, None
    try:
        r = subprocess.run(["sshd", "-t"], capture_output=True, text=True, timeout=10)
        if r.returncode != 0:
            _restore_auth_conf(backup)
            return False, "sshd 语法检查失败（已自动还原）: %s" % r.stderr.strip()[:200], None
    except Exception as e:
        _restore_auth_conf(backup)
        return False, "sshd -t 执行异常（已自动还原）: %s" % e, None
    svc = ssh_service_name()
    try:
        r = subprocess.run(["systemctl", "restart", svc], capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            _restore_auth_conf(backup)
            return False, "重启 %s 服务失败（已自动还原）: %s" % (svc, r.stderr.strip()[:200]), None
    except Exception as e:
        _restore_auth_conf(backup)
        return False, "重启 %s 服务异常（已自动还原）: %s" % (svc, e), None
    after = sshd_policy_current()
    for k, want in (("passwordauthentication", target.get("passwordauthentication")),
                    ("pubkeyauthentication", target.get("pubkeyauthentication")),
                    ("permitrootlogin", target.get("permitrootlogin"))):
        if want is None:
            continue
        got = after.get(k)
        if k == "permitrootlogin":
            got, want = _norm_root_login(got), _norm_root_login(want)
        if got != want:
            _restore_auth_conf(backup)
            return False, ("重启后 %s=%s，未达到目标 %s（已自动还原；主配置文件可能在 "
                           "Include 之前写死了该参数，需在服务器上手动处理）"
                           % (k, got or "未生效", want)), None
    return True, "SSH 登录策略已保存并生效", after


def reset_sshd_policy():
    """删除面板接管配置，恢复系统默认认证。返回 (ok, msg)"""
    backup = None
    try:
        if os.path.exists(SSHD_AUTH_CONF):
            with open(SSHD_AUTH_CONF, encoding="utf-8", errors="replace") as f:
                backup = f.read()
            os.remove(SSHD_AUTH_CONF)
    except Exception as e:
        return False, "删除配置失败: %s" % e
    try:
        r = subprocess.run(["sshd", "-t"], capture_output=True, text=True, timeout=10)
        if r.returncode != 0:
            _restore_auth_conf(backup)
            return False, "sshd 语法检查失败（已还原）: %s" % r.stderr.strip()[:200]
    except Exception as e:
        _restore_auth_conf(backup)
        return False, "sshd -t 执行异常（已还原）: %s" % e
    svc = ssh_service_name()
    try:
        r = subprocess.run(["systemctl", "restart", svc], capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            _restore_auth_conf(backup)
            return False, "重启 %s 服务失败（已还原）: %s" % (svc, r.stderr.strip()[:200])
    except Exception as e:
        _restore_auth_conf(backup)
        return False, "重启 %s 服务异常（已还原）: %s" % (svc, e)
    return True, "已移除面板接管配置，SSH 认证方式恢复为系统默认"


# ------------------------------- SSH 密钥对管理（生成/安装/列出/删除） -------------------------------

KEY_TYPES = ("ssh-", "ecdsa-", "sk-")


def user_home(user):
    """查询用户 home 目录（pwd；root 兜底 /root）"""
    try:
        import pwd
        return pwd.getpwnam(user).pw_dir
    except Exception:
        if user == "root":
            return "/root"
        raise ValueError("用户不存在: %s" % user)


def ssh_auth_keys_file(user, home=None):
    return os.path.join(home or user_home(user), ".ssh", "authorized_keys")


def _parse_auth_line(line):
    """解析 authorized_keys 一行 → (key_type, comment)；容忍 options 前缀与行尾 # 注释"""
    body = line.split("#", 1)[0]
    fields = body.split()
    for i, fld in enumerate(fields):
        if fld.startswith(KEY_TYPES):
            comment = fields[i + 2] if len(fields) > i + 2 else ""
            return fld, comment
    return None


def ssh_list_keys(user, home=None):
    """列出用户 authorized_keys：每行 {type, fp, comment, line}。指纹 ssh-keygen -lf 批量计算"""
    path = ssh_auth_keys_file(user, home)
    if not os.path.exists(path):
        return []
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            raw = [ln.rstrip("\n") for ln in f]
    except Exception:
        return []
    keys = []
    for ln in raw:
        parsed = _parse_auth_line(ln)
        if parsed is None:
            continue
        keys.append({"type": parsed[0], "comment": parsed[1], "fp": "", "line": ln})
    if not keys:
        return keys
    try:
        r = subprocess.run(["ssh-keygen", "-lf", path], capture_output=True, text=True, timeout=10)
        for i, row in enumerate(r.stdout.splitlines()):
            parts = row.split()
            if i < len(keys) and len(parts) >= 2 and parts[1].startswith("SHA256:"):
                keys[i]["fp"] = parts[1]
    except Exception:
        pass
    return keys


def ssh_install_pubkey(user, pubkey_line, home=None):
    """公钥追加到用户 authorized_keys（幂等查重；.ssh 700 / 文件 600）。
    以 root 运行时把目录与文件属主改为目标用户。返回 (ok, msg)"""
    home = home or user_home(user)
    ssh_dir = os.path.join(home, ".ssh")
    path = os.path.join(ssh_dir, "authorized_keys")
    try:
        os.makedirs(ssh_dir, exist_ok=True)
        is_root = hasattr(os, "geteuid") and os.geteuid() == 0
        if is_root:
            try:
                import pwd
                pw = pwd.getpwnam(user)
                os.chown(ssh_dir, pw.pw_uid, pw.pw_gid)
            except Exception:
                pass
        os.chmod(ssh_dir, 0o700)
        content = ""
        if os.path.exists(path):
            with open(path, encoding="utf-8", errors="replace") as f:
                content = f.read()
            if pubkey_line.strip() in content.splitlines():
                return False, "该公钥已存在，未重复添加"
        with open(path, "a", encoding="utf-8") as f:
            if content and not content.endswith("\n"):
                f.write("\n")
            f.write(pubkey_line.strip() + "\n")
        if is_root:
            try:
                import pwd
                pw = pwd.getpwnam(user)
                os.chown(path, pw.pw_uid, pw.pw_gid)
            except Exception:
                pass
        os.chmod(path, 0o600)
    except Exception as e:
        return False, "安装公钥失败: %s" % e
    return True, "公钥已安装到 %s" % path


def ssh_del_key(user, line, home=None):
    """按整行内容删除 authorized_keys 中的公钥。返回 (ok, msg)"""
    path = ssh_auth_keys_file(user, home)
    if not os.path.exists(path):
        return False, "authorized_keys 文件不存在"
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except Exception as e:
        return False, "读取失败: %s" % e
    target = line.strip()
    kept, removed = [], False
    for ln in lines:
        if not removed and ln.strip() == target:
            removed = True
            continue
        kept.append(ln)
    if not removed:
        return False, "未找到匹配的公钥（可能已被移除）"
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.writelines(kept)
    except Exception as e:
        return False, "写入失败: %s" % e
    return True, "公钥已移除"


def ssh_gen_keypair(algo="ed25519", user="root", home=None):
    """生成密钥对：公钥自动装到用户 authorized_keys，私钥仅返回一次不落盘（临时目录用完即删）。
    返回 (ok, dict)。成功 dict: {private_key, public_key, fingerprint, user, msg}"""
    algo = (algo or "ed25519").lower()
    if algo not in ("ed25519", "rsa"):
        return False, {"error": "算法仅支持 ed25519 或 rsa"}
    try:
        home = home or user_home(user)
    except ValueError as e:
        return False, {"error": str(e)}
    try:
        import socket
        host = socket.gethostname()
    except Exception:
        host = "server"
    comment = "fwpanel-%s-%s" % (host, datetime.date.today().strftime("%Y%m%d"))
    tmpd = tempfile.mkdtemp(prefix="fwpanel-key-")
    try:
        cmd = ["ssh-keygen", "-t", algo, "-C", comment, "-N", "",
               "-f", os.path.join(tmpd, "id")]
        if algo == "rsa":
            cmd += ["-b", "4096"]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            return False, {"error": "ssh-keygen 执行失败: %s" % r.stderr.strip()[:200]}
        with open(os.path.join(tmpd, "id"), encoding="utf-8") as f:
            private_key = f.read()
        with open(os.path.join(tmpd, "id.pub"), encoding="utf-8") as f:
            pub_line = f.read().strip()
        fp = ""
        try:
            rf = subprocess.run(["ssh-keygen", "-lf", os.path.join(tmpd, "id.pub")],
                                capture_output=True, text=True, timeout=10)
            parts = rf.stdout.split()
            if rf.returncode == 0 and len(parts) >= 2 and parts[1].startswith("SHA256:"):
                fp = parts[1]
        except Exception:
            pass
        ok, msg = ssh_install_pubkey(user, pub_line, home)
        if not ok:
            return False, {"error": msg}
        return True, {"private_key": private_key, "public_key": pub_line,
                      "fingerprint": fp, "user": user, "msg": msg}
    finally:
        shutil.rmtree(tmpd, ignore_errors=True)


# ------------------------------- SSH 防爆破 -------------------------------

BANS_FILE = os.path.join(BASE_DIR, "bans.json")
BAN_COMMENT = "SSH防爆破-自动封禁"
MANUAL_BAN_COMMENT = "手动封禁"
BF_DEFAULTS = {"enabled": False, "max_fails": 5, "ban_seconds": 3600, "fail_window": 300}
BF_PERMANENT_UNTIL = 4102444800   # 2100-01-01 UTC 时间戳，表示永久封禁（不会自动到期）


def bf_cfg(config):
    """读取防爆破配置（合并默认值）"""
    bf = config.get("bruteforce")
    if not isinstance(bf, dict):
        bf = {}
    return {k: bf.get(k, v) for k, v in BF_DEFAULTS.items()}


def load_bans():
    try:
        with open(BANS_FILE) as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_bans(bans):
    try:
        os.makedirs(BASE_DIR, exist_ok=True)
        tmp = BANS_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(bans, f, ensure_ascii=False)
        os.replace(tmp, BANS_FILE)
    except Exception:
        pass


BF_FAIL_PAT = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?\S+ from ([0-9a-fA-F:.]+) port")
# 仅公钥登录的机器（sshd 推荐加固姿态）失败登录只留这一行；带 "authenticating user / invalid user"
# 前缀的才算一次认证失败，裸的 "Connection closed by <ip> port ... [preauth]"（连上就断，健康检查/
# 端口扫描）不计，避免误封监控探针
BF_CLOSED_PAT = re.compile(r"Connection closed by (?:authenticating user \S+|invalid user \S+)"
                           r" ([0-9a-fA-F:.]+) port \d+ \[preauth\]")


def get_failed_ssh_attempts(window_seconds):
    """从 journal 读取最近窗口内的 SSH 认证失败记录，返回 {ip: 次数}

    ⚠ ak 实机踩过（2026-09-18）：原来只匹配 `Failed password for ... from IP port`。
    但面板自己默认推荐、以及任何加固过的机器都是**仅公钥登录**（PasswordAuthentication no）——
    这种机器上每次失败登录只留下 `Connection closed by authenticating user <user> IP port [preauth]`，
    原正则一次都匹配不到 → 计数恒为 0 → 防爆破开了也形同虚设（实测 sg1 连撞 3 次，面板数出 0 次）。
    现在两类行都认，同一 IP 取两者的较大值（避免同一次失败被两行重复计数）。
    """
    svc = ssh_service_name()
    try:
        r = subprocess.run(["journalctl", "-u", svc, "--since", f"-{int(window_seconds)}s",
                            "-o", "cat", "--no-pager"],
                           capture_output=True, text=True, timeout=10)
    except Exception:
        return {}
    fail_counts, closed_counts = {}, {}
    for line in r.stdout.splitlines():
        m = BF_FAIL_PAT.search(line)
        if m:
            fail_counts[m.group(1)] = fail_counts.get(m.group(1), 0) + 1
            continue
        m = BF_CLOSED_PAT.search(line)
        if m:
            closed_counts[m.group(1)] = closed_counts.get(m.group(1), 0) + 1
    counts = {}
    for ip in set(fail_counts) | set(closed_counts):
        counts[ip] = max(fail_counts.get(ip, 0), closed_counts.get(ip, 0))
    return counts


def get_established_ips(port):
    """端口上已建立连接的远端 IP 集合（豁免封禁，防把自己锁死）"""
    ips = set()
    try:
        r = subprocess.run(["ss", "-tn", "state", "established", f"( sport = :{port} )"],
                           capture_output=True, text=True, timeout=5)
        for line in r.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 5:
                remote = parts[4]
                ip = remote.rsplit(":", 1)[0].strip("[]")
                if ip and ip != "*":
                    ips.add(ip)
    except Exception:
        pass
    return ips


def bruteforce_cycle(config, store, now=None):
    """执行一轮防爆破扫描：解封到期 IP + 检测并封禁新 IP。返回动作日志列表"""
    logs = []
    bf = bf_cfg(config)
    if not bf["enabled"]:
        return logs
    if not config.get("firewall_enabled", True):
        # 防火墙已关闭：无拦截可言，跳过扫描（开启后自动恢复）
        return logs
    now = time.time() if now is None else now
    bans = load_bans()
    changed = False
    # 1) 到期解封
    expired = [ip for ip, until in bans.items() if until <= now]
    recently_unbanned = set()
    for ip in expired:
        # 删除该 IP 的防爆破相关规则（自动封禁 + 手动封禁都到期解封）
        store.rules = [r for r in store.rules
                       if not (r.get("type") == "ip_deny" and r.get("ip") == ip
                               and r.get("comment") in (BAN_COMMENT, MANUAL_BAN_COMMENT))]
        del bans[ip]
        recently_unbanned.add(ip)
        changed = True
        logs.append(f"SSH 防爆破: {ip} 封禁到期，已自动解封")
    # 2) 检测新失败并封禁
    exempt = get_established_ips(int(config.get("ssh_port", SSH_PORT_DEFAULT)))
    exempt.add("127.0.0.1")
    exempt.add("::1")
    counts = get_failed_ssh_attempts(bf["fail_window"])
    for ip, n in counts.items():
        # 当前连接 IP / 已封禁 / 本轮回避（刚解封）都不重复处理
        if ip in exempt or ip in bans or ip in recently_unbanned:
            continue
        if n >= bf["max_fails"]:
            if not any(r.get("type") == "ip_deny" and r.get("ip") == ip
                       and r.get("comment") == BAN_COMMENT for r in store.rules):
                store.add({"type": "ip_deny", "ip": ip, "comment": BAN_COMMENT})
            bans[ip] = now + bf["ban_seconds"]
            changed = True
            logs.append(f"SSH 防爆破: {ip} 失败 {n} 次，已封禁 {bf['ban_seconds']} 秒")
    if changed:
        store.save()
        save_bans(bans)
        nft = NFTManager(store, config)
        nft.apply()
    return logs


def bruteforce_loop(config, store, interval=30):
    """后台监控线程：每 interval 秒执行一轮防爆破扫描"""
    while True:
        try:
            for msg in bruteforce_cycle(config, store):
                log(msg)
        except Exception as e:
            log(f"SSH 防爆破扫描异常: {e}")
        time.sleep(interval)


# ------------------------------- 网卡流量统计 -------------------------------

TRAFFIC_FILE = os.environ.get("FW_TRAFFIC_FILE", os.path.join(BASE_DIR, "traffic.json"))
TRAFFIC_INTERVAL = 60  # 采样间隔（秒）


def read_net_dev():
    """读取 /proc/net/dev 各网卡累计字节，返回 {iface: {"rx": int, "tx": int}}（排除 lo）"""
    result = {}
    try:
        with open("/proc/net/dev", "r", encoding="utf-8") as f:
            lines = f.readlines()[2:]  # 跳过表头两行
    except OSError:
        return result
    for line in lines:
        if ":" not in line:
            continue
        name, data = line.split(":", 1)
        name = name.strip()
        if not name or name == "lo":
            continue
        parts = data.split()
        if len(parts) >= 9:
            # /proc/net/dev 行格式: rx_bytes rx_packets ... tx_bytes(第9列) ...
            result[name] = {"rx": int(parts[0]), "tx": int(parts[8])}
    return result


def primary_iface():
    """识别主网卡：/proc/net/route 的默认路由网卡，兜底第一个非 lo 有数据网卡"""
    try:
        with open("/proc/net/route", "r", encoding="utf-8") as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                if len(parts) >= 2 and parts[1] == "00000000" and parts[0] != "lo":
                    return parts[0]
    except OSError:
        pass
    devs = read_net_dev()
    if devs:
        return sorted(devs.keys())[0]
    return "eth0"


class TrafficStore:
    """按天聚合的网卡流量存储：traffic.json = {"since": "YYYY-MM-DD", "days": {"YYYY-MM-DD": {"iface": {"rx":, "tx":}}}}"""

    def __init__(self, path=None):
        self.path = path or TRAFFIC_FILE
        self.data = {"since": None, "days": {}}
        self._last = None  # {iface: {"rx":, "tx":, "ts":}} 上次采样快照
        self._rates = {}   # {iface: {"rx_bps":, "tx_bps":}} 最近一次采样速率
        self.load()

    def load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                self.data = json.load(f)
        except (OSError, ValueError):
            self.data = {"since": None, "days": {}}
        if not isinstance(self.data.get("days"), dict):
            self.data["days"] = {}
        if "since" not in self.data:
            self.data["since"] = None

    def save(self):
        tmp = self.path + ".tmp"
        try:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.data, f, ensure_ascii=False)
            os.replace(tmp, self.path)
        except OSError:
            pass  # 磁盘不可写不阻断面板

    def record(self, counters=None, now=None):
        """采样一次：当前累计值与上次快照的差值累加到当天；首次采样只建基线（防重启跳变）"""
        counters = counters if counters is not None else read_net_dev()
        now = now if now is not None else time.time()
        today = datetime.date.today().isoformat()
        day = self.data["days"].setdefault(today, {})
        self._rates = {}
        if self._last is None:
            self._last = {name: {"rx": c["rx"], "tx": c["tx"], "ts": now}
                          for name, c in counters.items()}
            if self.data["since"] is None:
                self.data["since"] = today
                self.save()
            return
        for name, c in counters.items():
            prev = self._last.get(name)
            if prev is None:
                self._last[name] = {"rx": c["rx"], "tx": c["tx"], "ts": now}
                continue
            dt = now - prev["ts"]
            if dt <= 0:
                dt = 1
            drx = max(0, c["rx"] - prev["rx"])
            dtx = max(0, c["tx"] - prev["tx"])
            self._rates[name] = {"rx_bps": drx / dt, "tx_bps": dtx / dt}
            if drx > 0 or dtx > 0:
                slot = day.setdefault(name, {"rx": 0, "tx": 0})
                slot["rx"] += drx
                slot["tx"] += dtx
            self._last[name] = {"rx": c["rx"], "tx": c["tx"], "ts": now}
        if self.data["since"] is None:
            self.data["since"] = today
        self.save()

    def totals_for(self, iface, start=None, end=None):
        """按日期范围累加某网卡流量；start/end 为 'YYYY-MM-DD' 或 None"""
        rx = tx = 0
        for date_str, day in self.data["days"].items():
            if start and date_str < start:
                continue
            if end and date_str > end:
                continue
            slot = day.get(iface)
            if slot:
                rx += slot.get("rx", 0)
                tx += slot.get("tx", 0)
        return {"rx": rx, "tx": tx}

    def daily(self, iface, days=7):
        """近 days 天每日流量（无记录的天补 0）"""
        out = []
        today = datetime.date.today()
        for i in range(days - 1, -1, -1):
            d = today - datetime.timedelta(days=i)
            ds = d.isoformat()
            slot = self.data["days"].get(ds, {}).get(iface, {})
            out.append({"date": ds, "rx": slot.get("rx", 0), "tx": slot.get("tx", 0)})
        return out

    def ifaces(self):
        """全部出现过的网卡（含速率表）"""
        ifaces = set()
        for day in self.data["days"].values():
            ifaces.update(day.keys())
        ifaces.update(self._rates.keys())
        return sorted(ifaces)


def traffic_active_iface(store):
    """自动选择当前有流量的网卡：最近采样速率非零 > 今日有流量记录 > 主网卡兜底"""
    # 1. 最近采样速率非零（正在跑流量）
    for name, r in sorted(store._rates.items()):
        if r.get("rx_bps", 0) > 0 or r.get("tx_bps", 0) > 0:
            return name
    # 2. 今日有流量记录
    today = datetime.date.today().isoformat()
    day = store.data.get("days", {}).get(today, {})
    for name, slot in sorted(day.items()):
        if slot.get("rx", 0) > 0 or slot.get("tx", 0) > 0:
            return name
    # 3. 主网卡兜底
    return primary_iface()


def traffic_loop(store, interval=TRAFFIC_INTERVAL):
    """后台线程：定期采样网卡流量并按天聚合"""
    while True:
        try:
            store.record()
        except Exception as e:
            log(f"网卡流量采样异常: {e}")
        time.sleep(interval)


# ------------------------------- 进程流量统计（nethogs） -------------------------------

NETHOGS_TIMEOUT = 25  # nethogs 采样超时（秒）


def nethogs_available():
    """检测 nethogs 是否安装（进程流量统计的数据采集器，可选依赖）"""
    return shutil.which("nethogs") is not None


def install_nethogs():
    """一键安装 nethogs（apt/pacman/dnf 包名均为 nethogs）"""
    if DRY_RUN:
        return True, "DRY_RUN: 安装 nethogs"
    return install_pkgs(["nethogs"])


def parse_nethogs_output(text):
    """解析 nethogs tracemode 输出，按 PID 聚合。

    兼容两种实测格式：
    A. nethogs 0.8.7+（括号端口，bytes/sec）:
        <prog>[/<path>]/<pid>/<local>-<remote>(<lport>-<rport>)/<rx> bytes/sec/<tx> bytes/sec
    B. nethogs 0.8.5 / Debian 系（空格分隔浮点 KB/s，2026-08 用户实测）:
        <progname>/<pid>/<uid>  <sent> KB/s  <recv> KB/s
    返回 [{"name", "pid", "rx", "tx", "conns"}]，按 rx+tx 合计降序。
    无法匹配的行（libpcap 警告 / Unknown connection / Ethernet link 等）直接跳过。
    """
    procs = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("Refreshing:") or line.startswith("TOTAL:"):
            continue
        # 格式 A：从右往左锚定固定后缀，地址段不拆分（hostname 可能含 '-'）
        m = re.match(r"^(.*)\((\d+)-(\d+)\)/(\d+) bytes/sec/(\d+) bytes/sec$", line)
        if m:
            head, _lport, _rport, rx, tx = m.groups()
            parts = head.rsplit("/", 2)  # head = <prog>/<pid>/<local>-<remote>
            if len(parts) != 3:
                continue
            prog, pid_str, _conn = parts
            try:
                pid = int(pid_str)
            except ValueError:
                continue
            name = prog if not prog.startswith("/") else os.path.basename(prog.rstrip("/")) or prog
            rx, tx = int(rx), int(tx)
        else:
            # 格式 B：progname/pid/uid  sent-KB/s  recv-KB/s
            m2 = re.match(r"^(.+?)/(\d+)/(\d+)\s+([\d.]+)\s+([\d.]+)$", line)
            if not m2:
                continue
            prog, pid_str, _uid, sent, recv = m2.groups()
            try:
                pid = int(pid_str)
            except ValueError:
                continue
            name = prog if not prog.startswith("/") else os.path.basename(prog.rstrip("/")) or prog
            tx = float(sent) * 1024.0  # sent = 进程发送 = 上行，KB/s → B/s
            rx = float(recv) * 1024.0  # recv = 进程接收 = 下行
        p = procs.setdefault(pid, {"name": name, "pid": pid, "rx": 0, "tx": 0, "conns": 0})
        p["rx"] += rx
        p["tx"] += tx
        p["conns"] += 1
    return sorted(procs.values(), key=lambda p: p["rx"] + p["tx"], reverse=True)


def procs_cmdline(pid):
    """读 /proc/<pid>/cmdline 返回完整命令行（NUL 分隔转空格）；进程已退出返回空串"""
    try:
        with open("/proc/%d/cmdline" % pid, "rb") as f:
            raw = f.read()
        return raw.replace(b"\x00", b" ").decode("utf-8", "replace").strip()
    except OSError:
        return ""


def procs_snapshot():
    """采样一次进程流量：nethogs -t -d 1 -c 2，取最后一次 Refreshing 块（最新速率）。

    返回 {"ok": bool, "error": str, "procs": [{"name","pid","cmdline","rx","tx","conns"}]}
    """
    if not nethogs_available():
        return {"ok": False, "error": "nethogs 未安装", "procs": []}
    if DRY_RUN:
        return {"ok": True, "procs": []}
    try:
        r = subprocess.run(["nethogs", "-t", "-d", "1", "-c", "3"],
                           capture_output=True, text=True, timeout=NETHOGS_TIMEOUT)
    except FileNotFoundError:
        return {"ok": False, "error": "nethogs 未安装", "procs": []}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "采样超时（nethogs 无响应）", "procs": []}
    if r.returncode != 0:
        err = (r.stderr or r.stdout or "").strip()[:200]
        return {"ok": False, "error": "nethogs 失败: %s" % err, "procs": []}
    blocks = r.stdout.split("Refreshing:")
    text = blocks[-1] if blocks else ""  # 最后一次 Refreshing 块为最新速率
    procs = parse_nethogs_output(text)
    for p in procs:
        p["cmdline"] = procs_cmdline(p["pid"])
    return {"ok": True, "procs": procs}


# ------------------------------- 进程流量历史（按天累计） -------------------------------

PROCS_FILE = os.environ.get("FW_PROCS_FILE", os.path.join(BASE_DIR, "procs.json"))
PROCS_ACCUM_MAX_DT = 600  # 相邻采样间隔超过 10 分钟不累计（防瞬时进程虚报流量）


class ProcStore:
    """进程流量历史存储：procs.json = {"days": {date: {name: {"rx","tx","last_seen","last_pid"}}}, "last_ts": N}

    - 进程按**名称**为主键（PID 会变化/被复用），名单跨天、跨重启保留
    - 流量估算：每次采样（手动刷新）速率 × 距上次采样间隔，累计到当天
    - last_ts 为空 / 间隔 > PROCS_ACCUM_MAX_DT 时只更新最后活跃不累计
    """

    def __init__(self, path=None):
        self.path = path or PROCS_FILE
        self.data = {"days": {}, "last_ts": None}
        self.load()

    def load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                self.data = json.load(f)
        except (OSError, ValueError):
            self.data = {"days": {}, "last_ts": None}
        if not isinstance(self.data.get("days"), dict):
            self.data["days"] = {}
        if "last_ts" not in self.data:
            self.data["last_ts"] = None

    def save(self):
        tmp = self.path + ".tmp"
        try:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.data, f, ensure_ascii=False)
            os.replace(tmp, self.path)
        except OSError:
            pass  # 磁盘不可写不阻断面板

    def record(self, procs, now=None):
        """procs = 本次采样 [{name, pid, rx, tx, ...}]（rx/tx 为 B/s 速率）"""
        now = now if now is not None else time.time()
        last = self.data.get("last_ts")
        do_accum = last is not None and 0 < (now - last) <= PROCS_ACCUM_MAX_DT
        dt = (now - last) if (last is not None and do_accum) else 0
        day = self.data["days"].setdefault(datetime.date.today().isoformat(), {})
        for p in procs:
            name = (p.get("name") or "").strip()
            if not name:
                continue
            slot = day.setdefault(name, {"rx": 0, "tx": 0, "last_seen": 0, "last_pid": None})
            if do_accum:
                slot["rx"] += float(p.get("rx") or 0) * dt
                slot["tx"] += float(p.get("tx") or 0) * dt
            slot["last_seen"] = now
            slot["last_pid"] = p.get("pid")
        self.data["last_ts"] = now
        self.save()

    def history(self):
        """历史进程汇总（跨天合并）：[{name, last_seen, last_pid, today_rx, today_tx, total_rx, total_tx}]，按最后活跃降序"""
        today = datetime.date.today().isoformat()
        agg = {}
        for date_str, day in self.data["days"].items():
            for name, slot in day.items():
                a = agg.setdefault(name, {"name": name, "last_seen": 0, "last_pid": None,
                                          "today_rx": 0, "today_tx": 0,
                                          "total_rx": 0, "total_tx": 0})
                a["total_rx"] += slot.get("rx", 0)
                a["total_tx"] += slot.get("tx", 0)
                if date_str == today:
                    a["today_rx"] += slot.get("rx", 0)
                    a["today_tx"] += slot.get("tx", 0)
                if slot.get("last_seen", 0) > a["last_seen"]:
                    a["last_seen"] = slot["last_seen"]
                    a["last_pid"] = slot.get("last_pid")
        out = list(agg.values())
        out.sort(key=lambda x: x["last_seen"], reverse=True)
        return out

    def detail(self, name):
        """某进程近 7 天每天流量 + 总累计"""
        days = []
        today = datetime.date.today()
        for i in range(6, -1, -1):
            d = (today - datetime.timedelta(days=i)).isoformat()
            slot = self.data["days"].get(d, {}).get(name, {})
            days.append({"date": d, "rx": slot.get("rx", 0), "tx": slot.get("tx", 0)})
        total_rx = total_tx = 0
        for date_str, day in self.data["days"].items():
            slot = day.get(name)
            if slot:
                total_rx += slot.get("rx", 0)
                total_tx += slot.get("tx", 0)
        return {"name": name, "days": days, "total_rx": total_rx, "total_tx": total_tx}

    def clear(self):
        """清空全部历史（保留当前存储文件）"""
        self.data = {"days": {}, "last_ts": None}
        self.save()


# ------------------------------- 反向代理（Nginx） -------------------------------

PROXIES_FILE = os.path.join(BASE_DIR, "proxies.json")
CERT_FILE = os.path.join(BASE_DIR, "certificates.json")
ACME_WEBROOT = "/var/www/fwpanel-acme"
LE_LIVE = "/etc/letsencrypt/live"
PROXY_TARGET_DENY_COMMENT = "反代目标端口-禁止公网直连"
# acme.sh DNS 验证（v1.25.0：Cloudflare/DNSPod/阿里云 三家通吃，无需 80 端口）
ACME_SH = os.path.expanduser("~/.acme.sh/acme.sh")
DNS_PROVIDERS = {
    "cf":  {"name": "Cloudflare", "dns": "dns_cf",
            "fields": [("CF_Token", "API Token")]},
    "dp":  {"name": "DNSPod（腾讯云）", "dns": "dns_dp",
            "fields": [("DP_Id", "DNSPod ID"), ("DP_Key", "DNSPod Token")]},
    "ali": {"name": "阿里云", "dns": "dns_ali",
            "fields": [("Ali_Key", "AccessKey ID"), ("Ali_Secret", "AccessKey Secret")]},
}


def _cert_meta(entry):
    """兼容新旧 certificates.json 结构：str=旧版 webroot，dict=新版 {email, method, provider, source}"""
    if isinstance(entry, dict):
        return (str(entry.get("email", "")), str(entry.get("method", "http")),
                str(entry.get("provider", "")), str(entry.get("source", "independent")))
    return str(entry or ""), "http", "", "independent"


def load_cert_store():
    """独立申请的证书记录：{domain: email}"""
    try:
        with open(CERT_FILE) as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_cert_store(store):
    try:
        os.makedirs(BASE_DIR, exist_ok=True)
        tmp = CERT_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(store, f, indent=2, ensure_ascii=False)
        os.replace(tmp, CERT_FILE)
    except OSError:
        pass


class ProxyStore:
    def __init__(self):
        self.proxies = self._load()

    def _load(self):
        try:
            with open(PROXIES_FILE) as f:
                data = json.load(f)
                return data if isinstance(data, list) else []
        except Exception:
            return []

    def save(self):
        os.makedirs(BASE_DIR, exist_ok=True)
        tmp = PROXIES_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.proxies, f, indent=2, ensure_ascii=False)
        os.replace(tmp, PROXIES_FILE)

    def add(self, p):
        p = dict(p)
        p["id"] = secrets.token_hex(6)
        p.setdefault("scheme", "http")
        p.setdefault("websocket", False)
        p.setdefault("ssl", False)
        p.setdefault("enabled", True)
        p["created"] = int(time.time())
        self.proxies.append(p)
        self.save()
        return p

    def get(self, pid):
        for p in self.proxies:
            if p["id"] == pid:
                return p
        return None

    def remove(self, pid):
        for i, p in enumerate(self.proxies):
            if p["id"] == pid:
                self.proxies.pop(i)
                self.save()
                return True
        return False


def nginx_conf_dir():
    """检测 nginx 配置目录（Debian: sites-enabled，Arch/Fedora: conf.d）"""
    for d in ("/etc/nginx/sites-enabled", "/etc/nginx/conf.d"):
        if os.path.isdir(d):
            return d
    return None


def reload_nginx():
    """nginx -t 校验后 reload；失败返回错误信息"""
    r = subprocess.run(["nginx", "-t"], capture_output=True, text=True, timeout=15)
    if r.returncode != 0:
        return False, f"nginx 配置校验失败: {(r.stderr or r.stdout).strip()[:300]}"
    subprocess.run(["nginx", "-s", "reload"], capture_output=True, text=True, timeout=15)
    return True, "nginx 已重载"


def nginx_available():
    return shutil.which("nginx") is not None


def nginx_active():
    try:
        r = subprocess.run(["systemctl", "is-active", "nginx"],
                           capture_output=True, text=True, timeout=5)
        return r.stdout.strip() == "active"
    except Exception:
        return False


def certbot_available():
    return shutil.which("certbot") is not None


def cert_files_exist(domain):
    return os.path.isfile(os.path.join(LE_LIVE, domain, "fullchain.pem"))


# ------------------------------- 上传大小（v3.1.0，应用一键部署前置） -------------------------------
# ⚠ 背景：全项目此前没有任何 client_max_body_size，nginx 默认 1MB —— WordPress/Nextcloud 上传媒体
# 一律 413（实测确认）。这里统一给反代与站点两种 server block 输出该指令。
UPLOAD_LIMIT_DEFAULT_MB = 32        # 默认 32MB
UPLOAD_LIMIT_MAX_MB = 102400        # 上限 100GB（0 = 不限制，交给用户显式选择）


def _norm_upload_mb(v, default=UPLOAD_LIMIT_DEFAULT_MB):
    """把上传限制归一化成 MB 整数；None/空 → 默认；0 → 不限制；非法 → 默认"""
    if v is None or str(v).strip() == "":
        return default
    try:
        n = int(str(v).strip())
    except (TypeError, ValueError):
        return default
    if n < 0:
        return default
    return min(n, UPLOAD_LIMIT_MAX_MB)


def upload_limit_line(v, ind="    "):
    """生成 client_max_body_size 指令行（0 = nginx 的“不限制”）"""
    mb = _norm_upload_mb(v)
    return f"{ind}client_max_body_size {mb}m;"


# ------------------------------- 端口占用汇总（v3.1.0 应用部署用） -------------------------------
def listening_ports():
    """系统当前 LISTEN 的 TCP 端口集合（ss 优先，退化 netstat）"""
    out = set()
    try:
        r = subprocess.run(["ss", "-lntH"], capture_output=True, text=True, timeout=10)
        if r.returncode == 0:
            for line in r.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 4:
                    addr = parts[3]
                    if ":" in addr:
                        try:
                            out.add(int(addr.rsplit(":", 1)[1]))
                        except ValueError:
                            pass
            return out
    except Exception:
        pass
    try:
        r = subprocess.run(["netstat", "-lnt"], capture_output=True, text=True, timeout=10)
        for line in r.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 4 and ":" in parts[3]:
                try:
                    out.add(int(parts[3].rsplit(":", 1)[1]))
                except ValueError:
                    pass
    except Exception:
        pass
    return out


def docker_installed():
    """Docker 是否可用（所有 docker 相关入口统一走这里，便于测试打桩）"""
    return bool(shutil.which("docker"))


def container_published_ports():
    """Docker 已发布到宿主机的端口集合 {port: 容器名}"""
    res = {}
    if not docker_installed():
        return res
    try:
        r = subprocess.run(["docker", "ps", "--format", "{{.Names}}\t{{.Ports}}"],
                           capture_output=True, text=True, timeout=15)
        if r.returncode != 0:
            return res
        for line in r.stdout.splitlines():
            if "\t" not in line:
                continue
            name, ports = line.split("\t", 1)
            for seg in re.findall(r":(\d+)->", ports):
                try:
                    res[int(seg)] = name
                except ValueError:
                    pass
    except Exception:
        pass
    return res


def used_ports_summary(cfg=None, fresh=True):
    """汇总端口占用来源 {port: [来源描述...]} —— 应用部署向导的端口检测与校验依据

    ⚠ 性能：本函数会调用 docker ps / ss（各几十~几百毫秒）。端口检测、next_free_port
    会反复用到同一份快照，所以支持 fresh=False 复用进程内缓存（默认 3 秒 TTL）。"""
    global _USED_PORTS_CACHE
    now = time.time()
    if not fresh and _USED_PORTS_CACHE and (now - _USED_PORTS_CACHE[0]) < 3.0:
        return _USED_PORTS_CACHE[1]
    cfg = cfg or Config()
    used = {}

    def add(port, why):
        try:
            port = int(port)
        except (TypeError, ValueError):
            return
        if port <= 0:
            return
        used.setdefault(port, [])
        if why not in used[port]:
            used[port].append(why)

    add(cfg.get("port", 0), "面板自身端口")
    add(cfg.get("ssh_port", 0), "SSH 保护端口")
    try:
        for s in SiteStore().sites:
            if s.get("type") == "port":
                add(s.get("port"), f"端口站 {s.get('id')}")
            else:
                add(80, f"站点 {s.get('domain')}（HTTP）")
                if s.get("cert_mode") == "auto":
                    add(443, f"站点 {s.get('domain')}（HTTPS）")
    except Exception:
        pass
    try:
        for pr in ProxyStore().proxies:
            add(pr.get("target_port"), f"反代目标 {pr.get('domain')}")
            add(80, "反代入口 HTTP")
            if pr.get("ssl") or pr.get("cert_ref"):
                add(443, "反代入口 HTTPS")
    except Exception:
        pass
    try:
        for a in AppStore().apps:
            add(a.get("port"), f"应用 {a.get('name') or a.get('folder')}")
    except Exception:
        pass
    for port, name in container_published_ports().items():
        add(port, f"容器 {name}")
    for port in listening_ports():
        add(port, "系统正在监听")
    _USED_PORTS_CACHE = (now, used)
    return used


_USED_PORTS_CACHE = None


def used_ports_cache_reset():
    """让下一次端口快照重新计算（增删应用/反代/站点后必须调用，否则 3 秒 TTL 内会误判端口冲突）"""
    global _USED_PORTS_CACHE
    _USED_PORTS_CACHE = None


def app_port_check(port, cfg=None, exclude_app=None, used=None):
    """应用容器端口可用性检查 → (ok, reason, owners)"""
    try:
        port = int(port)
    except (TypeError, ValueError):
        return False, "端口必须是数字", []
    cfg = cfg or Config()
    # 身份冲突先判（面板/SSH 端口即使落在保留区也要给出准确原因）
    if port == int(cfg.get("port", 0) or 0):
        return False, "该端口是面板自身端口", ["面板自身端口"]
    if port == int(cfg.get("ssh_port", 0) or 0):
        return False, "该端口是 SSH 保护端口", ["SSH 保护端口"]
    if not (1024 <= port <= 65535):
        return False, "端口范围 1024-65535（1024 以下为系统保留）", []
    snap = used if used is not None else used_ports_summary(cfg, fresh=False)
    owners = [w for w in snap.get(port, []) if not (exclude_app and w == f"应用 {exclude_app}")]
    if owners:
        return False, f"端口 {port} 已被占用：" + "、".join(owners), owners
    if port not in snap and port_in_use_py(port):
        return False, f"端口 {port} 实际已被监听（系统报告）", ["系统正在监听"]
    return True, "", []


def next_free_port(base, cfg=None, limit=200):
    """从 base 起向上找第一个可用端口（最多找 limit 个），找不到返回 None

    ⚠ 只取一次占用快照，循环内只做便宜的 bind 测试（否则每次迭代都跑 docker ps/ss，
    200 个端口能跑出分钟级耗时——实测过）。"""
    try:
        base = int(base)
    except (TypeError, ValueError):
        base = 8080
    base = max(1024, min(base, 65535))
    cfg = cfg or Config()
    snap = used_ports_summary(cfg, fresh=False)
    for port in range(base, min(65536, base + limit)):
        ok, _why, _owners = app_port_check(port, cfg, used=snap)
        if ok:
            return port
    return None


def discover_disk_certs():
    """扫描 LE_LIVE 下所有已签发证书（返回域名集合）。

    v3.0.5：站点模块自动申请的证书此前只落磁盘、不写 certificates.json 记录，
    导致它们在「已申请证书」列表里看不到、无法续期/查看（用户实测反馈）。
    现在列表 = 记录 ∪ 磁盘实际存在的证书，任何已签发证书都能被管理。"""
    out = []
    try:
        for name in os.listdir(LE_LIVE):
            if cert_files_exist(name):
                out.append(name)
    except OSError:
        pass
    return sorted(out)


def site_cert_owners():
    """返回 (站点自身域名集合, 站点引用的证书域名集合) —— 用于给磁盘证书标注来源"""
    own, refs = set(), set()
    try:
        for s in SiteStore().sites:
            dom = (s.get("domain") or "").strip().lower()
            if dom:
                own.add(dom)
            ref = (s.get("cert_ref") or "").strip().lower()
            if ref:
                refs.add(ref)
    except Exception:
        pass
    return own, refs


def cert_record(domain, email="", method="http", provider="certbot", source="independent"):
    """写入独立证书记录（证书模块列表的数据来源）"""
    store = load_cert_store()
    store[domain] = {"email": email, "method": method, "provider": provider, "source": source}
    save_cert_store(store)


def _fmt_next_check(next_raw):
    """把下次检测时间格式化为「xxxx年xx月xx日 星期几」"""
    try:
        from datetime import datetime
        # systemctl show 输出的 epoch 微秒
        if next_raw and next_raw.isdigit():
            dt = datetime.fromtimestamp(int(next_raw) / 1e6)
            return f"{dt.year}年{dt.month}月{dt.day}日 星期{'一二三四五六日'[dt.weekday()]}"
    except Exception:
        pass
    return next_raw or ""


def cert_renew_status():
    """证书自动续期状态。

    v3.3.35 起由**面板自己的后台线程**兜底（每 6 小时检查、剩余 ≤30 天自动续期），
    不再拿 certbot.timer / cron 的「存在与否」当续期依据 —— 伦敦机踩过的坑：
    timer 天天在跑、面板显示「自动续期 ✅」，但没有任何 renewal 配置，证书到期照样死。
    certbot.timer 的状态降级为附加信息（certbot_timer 字段）。"""
    cfg = cert_renew_config()
    state = load_cert_renew_state()
    last = int(state.get("last_check") or 0)
    nxt = (last + CERT_RENEW_INTERVAL_HOURS * 3600) if last else int(time.time()) + CERT_RENEW_INITIAL_DELAY
    reasons = []
    if not cfg["enabled"]:
        reasons.append("面板自动续期已关闭")
        if os.path.exists("/etc/cron.d/certbot"):
            reasons.append("仍有 certbot cron（仅对 certbot 自管证书有效）")
        if acme_available():
            reasons.append("仍有 acme.sh cron（仅对 acme.sh 自管证书有效）")
    timer_on = False
    try:
        timer_on = os.path.exists("/etc/cron.d/certbot")
    except OSError:
        pass
    return {"enabled": bool(cfg["enabled"]), "via": "panel",
            "days": cfg["days"], "interval_hours": CERT_RENEW_INTERVAL_HOURS,
            "next": _fmt_ts(nxt), "last_check": _fmt_ts(last) if last else "",
            "checked": bool(last), "certbot_timer": timer_on,
            "last_result": str(state.get("last_result") or ""),
            "reason": "；".join(reasons)}


def cert_status(domain):
    """返回证书到期时间戳（无证书返回 None）"""
    pem = os.path.join(LE_LIVE, domain, "fullchain.pem")
    if not os.path.isfile(pem):
        return None
    try:
        r = subprocess.run(["openssl", "x509", "-enddate", "-noout", "-in", pem],
                           capture_output=True, text=True, timeout=10)
        m = re.search(r"notAfter=(.+)", r.stdout)
        if m:
            dt = datetime.datetime.strptime(m.group(1).strip(), "%b %d %H:%M:%S %Y %Z")
            return int(dt.timestamp())
    except Exception:
        pass
    return None


def host_guard(domain):
    """生成 nginx host 守卫：只允许通过域名访问，IP/其他 Host 直连返回 444"""
    if domain.startswith("*."):
        base = re.escape(domain[2:])
        return f'    if ($host !~ ^(.+\\.)?{base}$) {{ return 444; }}\n'
    return f'    if ($host != "{domain}") {{ return 444; }}\n'


def proxy_scheme_warning(p):
    """回源协议可疑时给一句提示（ak 实机踩过：反代被设成 https，容器却是明文 → 502）

    「协议」= nginx → 目标服务的回源协议，不是站点对外协议；面板部署的 Docker 应用与
    端口站都是明文 HTTP，选 https 会直接 502（upstream SSL 握手失败）。
    """
    if (p.get("scheme") or "http") != "https":
        return ""
    host = (p.get("target_host") or "").strip()
    if host not in ("127.0.0.1", "localhost", "::1"):
        return ""
    try:
        port = int(p.get("target_port") or 0)
    except (TypeError, ValueError):
        return ""
    if port <= 0:
        return ""
    try:
        apps = list(AppStore().apps or [])
    except Exception:
        apps = []
    for a in apps:
        try:
            if int(a.get("port") or 0) == port:
                return ("；⚠ 目标端口 %s 是面板部署的应用（%s），容器是明文 HTTP："
                        "回源协议应选 http（选 https 会 502）" % (port, a.get("name") or a.get("folder")))
        except (TypeError, ValueError):
            continue
    try:
        sites = list(SiteStore().sites or [])
    except Exception:
        sites = []
    for s in sites:
        try:
            if str(s.get("type") or "") == "port" and int(s.get("port") or 0) == port:
                return "；⚠ 目标端口 %s 是面板的端口站，一般是明文 HTTP：回源协议应选 http" % port
        except (TypeError, ValueError):
            continue
    return ""


def _proxy_cert(domain, cert_ref):
    """反代证书解析：cert_ref 指定引用的证书（可为 *.example.com 泛域名），否则用反代自身域名。
    返回 (ssl_on, fullchain, key)"""
    ref = (cert_ref or "").strip()
    if not ref:
        ref = domain
    fc = os.path.join(LE_LIVE, ref, "fullchain.pem")
    if os.path.isfile(fc):
        return True, fc, os.path.join(LE_LIVE, ref, "privkey.pem")
    return False, None, None


def render_proxy_conf(p):
    """生成 nginx server block 配置（含 ACME 挑战路径、HTTP→HTTPS 跳转、WebSocket 支持）"""
    ssl_on, ssl_fc, ssl_key = _proxy_cert(p["domain"], p.get("cert_ref"))
    ws = bool(p.get("websocket"))
    hsts = bool(p.get("hsts"))
    block_ip = bool(p.get("block_ip"))
    upstream = f"{p.get('scheme', 'http')}://{p['target_host']}:{p['target_port']}"
    guard = host_guard(p["domain"]) if block_ip else ""
    ws_extra = ("        proxy_http_version 1.1;\n"
                "        proxy_set_header Upgrade $http_upgrade;\n"
                '        proxy_set_header Connection "upgrade";\n'
                # v2.1.22：WebSocket 长连接（面板终端/流式推送）空闲会被默认
                # proxy_read_timeout 60s 掐断 → 终端打开一会就"连接已关闭"
                "        proxy_read_timeout 3600s;\n"
                "        proxy_send_timeout 3600s;\n")
    hdr = ("        proxy_set_header Host $host;\n"
           "        proxy_set_header X-Real-IP $remote_addr;\n"
           "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
           "        proxy_set_header X-Forwarded-Proto $scheme;\n")
    body_limit = upload_limit_line(p.get("client_max_body_size"))
    lines = [f"# FW-Panel2 管理: {p['domain']}"]
    # HTTP server（ACME 挑战；有证书时跳转 HTTPS）
    lines.append("server {")
    lines.append("    listen 80;")
    lines.append(f"    server_name {p['domain']};")
    lines.append(body_limit)          # v3.1.0：上传大小（默认 32m，避免 WordPress 413）
    lines.append(f"    location /.well-known/acme-challenge/ {{ root {ACME_WEBROOT}; }}")
    if guard:
        lines.extend(x for x in guard.splitlines() if x)
    if ssl_on:
        lines.append("    location / { return 301 https://$host$request_uri; }")
    else:
        lines.append("    location / {")
        lines.append(f"        proxy_pass {upstream};")
        lines.extend(x for x in hdr.splitlines() if x)
        if ws:
            lines.extend(x for x in ws_extra.splitlines() if x)
        lines.append("    }")
    lines.append("}")
    if ssl_on:
        lines.append("server {")
        lines.append("    listen 443 ssl;")
        lines.append(f"    server_name {p['domain']};")
        lines.append(body_limit)      # v3.1.0：上传大小（默认 32m）
        lines.append(f"    ssl_certificate {ssl_fc};")
        lines.append(f"    ssl_certificate_key {ssl_key};")
        if hsts:
            lines.append('        add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;')
        if guard:
            lines.extend(x for x in guard.splitlines() if x)
        lines.append("    location / {")
        lines.append(f"        proxy_pass {upstream};")
        lines.extend(x for x in hdr.splitlines() if x)
        if ws:
            lines.extend(x for x in ws_extra.splitlines() if x)
        lines.append("    }")
        lines.append("}")
    return "\n".join(lines) + "\n"


# ============================== 备份与恢复（v3.3.0） ==============================
# 设计要点：
#   · 备份 = 打包「面板管着的东西」→ tar.gz（manifest.json + data/…），落地 /var/backups/fwpanel（0600）
#   · manifest 记：格式版本、面板版本、主机名、模块清单、逐文件 sha256、条目数（反代/站点/应用/规则）
#   · 恢复 = 校验（格式/大版本/路径穿越）→ 自动快照 → 按勾选项逐项恢复 → 自检 → 可回滚
#   · ⚠ 防锁死：恢复规则后必须补回「当前 SSH 端口 + 当前面板端口」放行（否则可能把自己关在外面）
#   · ⚠ 面板 port/bind 默认不覆盖，勾选了才覆盖（防止恢复完自己连不上）
BACKUP_DIR = os.environ.get("FW_BACKUP_DIR", "/var/backups/fwpanel")
BACKUP_FORMAT = 1
BACKUP_UPLOAD_CHUNK = 4 * 1024 * 1024              # 分块上传块大小（前端按此切片）
BACKUP_MAX_BYTES = 8 * 1024 * 1024 * 1024          # 单包上限 8G（防塞满磁盘）
BACKUP_EXTRACT_MAX = 16 * 1024 * 1024 * 1024       # 解包总量上限
# ---- 站点文件档（v3.3.12）----
BACKUP_SITE_ARC = "data/www/"                                   # 站点内容在包内的前缀
BACKUP_SITE_EXCLUDE_DIRS = (".git", "node_modules", "__pycache__", ".cache", "tmp")
BACKUP_SITE_EXCLUDE_SUFFIX = (".cache",)
BACKUP_SITE_LOG_DIR = "logs"                                    # logs/ 下的 *.log 不打包（通常是运行日志）
BACKUP_SITE_LOG_SUFFIX = ".log"
BACKUP_HASH_MAX_BYTES = 256 * 1024 * 1024                       # 超此体积就不再逐文件算 sha256
BACKUP_SNAPSHOT_SITE_MAX = 1024 * 1024 * 1024                   # 站点体积超此值不进恢复前快照
BACKUP_APPS_HASH_MAX_BYTES = 512 * 1024 * 1024                  # 应用数据超此体积就不再逐文件算 sha256
BACKUP_SNAPSHOT_APPS_MAX = 1024 * 1024 * 1024                    # 应用数据超此值不进恢复前快照
BACKUP_APPS_FOLDER_MAX = 64                                      # 应用目录名长度上限（路径校验用）
BACKUP_SITE_WALK_CAP = 200000                                   # 体积统计的条目上限（防页面卡死）

# ---- 应用数据档（v3.3.13）----
BACKUP_APPS_ARC = "data/apps/"           # 应用数据在包内的前缀
BACKUP_COMPOSE_ARC = "data/compose/"     # compose 项目文件
BACKUP_RUNS_ARC = "data/runs/"           # 自动数据卷（dockerrun，可选）
# 应用自身的 backups/ 不参与「体积统计」（打包范围由模板子目录决定，天然不含它）
BACKUP_APPS_EXCLUDE_DIRS = ("backups",)

BACKUP_RECORD_FILES = ("config.json", "rules.json", "proxies.json", "sites.json",
                       "certificates.json", "apps.json", "fed_nodes.json", "firewall.nft")

BACKUP_MODULES = [
    {"id": "config", "name": "面板配置与规则", "desc": "面板设置、防火墙规则、反代/站点/证书/应用记录", "on": True, "ready": True},
    {"id": "nginx", "name": "nginx 配置", "desc": "面板写的反代/站点/兜底守卫配置", "on": True, "ready": True},
    {"id": "certs", "name": "证书（含私钥）", "desc": "面板管理/引用的证书与续期配置；⚠ 包内含私钥，请妥善保管（恢复后写回 /etc/letsencrypt 并按需 reload nginx）", "on": True, "ready": True},
    {"id": "sites", "name": "站点文件（/var/www）", "desc": "站点目录内容，含权限与属主；自动跳过 .git / node_modules / 缓存 / 临时目录 / logs 日志 / 软链接（可能较大）", "on": False, "ready": True},
    {"id": "apps", "name": "Docker 应用数据", "desc": "面板部署的应用数据（db/html/data）+ 现场数据库 dump + compose 文件；不含镜像；可选停机打包与自动数据卷。⚠ sqlite 应用（如 Vaultwarden）建议勾「停机打包」：运行中快照里最新数据可能只存在于 WAL 文件（包内会一并包含，但停机更稳）", "on": False, "ready": True},
]

RESTORE_ITEMS = [
    {"id": "settings", "name": "面板设置", "desc": "主题、DNS 凭据等（端口/绑定默认不动）", "on": True},
    {"id": "port", "name": "面板端口与绑定", "desc": "⚠ 与当前不同会让你当前地址连不上", "on": False, "danger": True},
    {"id": "rules", "name": "防火墙规则", "desc": "恢复后自动补回当前 SSH/面板端口放行", "on": True},
    {"id": "proxies", "name": "反代条目", "desc": "反代与证书引用", "on": True},
    {"id": "sites", "name": "站点记录", "desc": "静态站/端口站记录（不含站点文件）", "on": True},
    {"id": "cert_records", "name": "证书记录", "desc": "到期时间等记录（不含证书文件）", "on": True},
    {"id": "apps", "name": "应用记录", "desc": "Docker 应用记录（不含容器与数据）", "on": True},
    {"id": "fed", "name": "联邦节点令牌", "desc": "⚠ 含明文令牌，恢复后建议 rotate", "on": True},
    {"id": "cert_files", "name": "证书文件（含私钥）", "desc": "⚠ 写回 /etc/letsencrypt（私钥 0600）；有 archive 时按 certbot 结构生成新修订，续期不受影响", "on": True},
    {"id": "site_files", "name": "站点文件（/var/www）", "desc": "⚠ 覆盖目标机同路径文件（不删除多余文件）；按记录还原权限与属主", "on": True},
    {"id": "app_files", "name": "应用数据（Docker）", "desc": "⚠ 逐应用：停容器 → 写回 /DockerData/apps → mysql 应用导入数据库 → 起回容器。默认不删除目标机多余文件；要完全一致请单独勾「先清空」。⚠ 还需勾选「应用记录」，否则容器不会被重建", "on": False},
    {"id": "nginx", "name": "nginx 重新渲染", "desc": "按恢复后的记录重生成配置并 reload", "on": True},
]

# 「恢复项」→ 包内记录文件
RESTORE_ITEM_FILE = {
    "settings": ("config.json",),
    "rules": ("rules.json",),
    "proxies": ("proxies.json",),
    "sites": ("sites.json",),
    "cert_records": ("certificates.json",),
    "apps": ("apps.json",),
    "fed": ("fed_nodes.json",),
}


def _fmt_size(n):
    try:
        n = float(n)
    except (TypeError, ValueError):
        return "-"
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return ("%.0f %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024.0
    return "-"


def backup_dir_path():
    """备份落地目录（0700）。测试用 FW_BACKUP_DIR 覆盖。"""
    d = BACKUP_DIR
    os.makedirs(d, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


def backup_name_safe(name):
    """只接受纯文件名形式的包名（含路径分隔符/绝对路径一律拒绝 —— fail closed）"""
    name = str(name or "").strip()
    if not name or len(name) > 200 or name.startswith("."):
        return ""
    if "/" in name or "\\" in name or ".." in name:
        return ""
    if not name.endswith(".tar.gz"):
        return ""
    return name


def backup_path(name):
    """包名 → 绝对路径（校验在备份目录内）；不合法返回 "" """
    name = backup_name_safe(name)
    if not name:
        return ""
    p = os.path.join(backup_dir_path(), name)
    root = os.path.realpath(backup_dir_path())
    if not os.path.realpath(p).startswith(root + os.sep):
        return ""
    return p


def _sha256_file(path, chunk=1024 * 1024):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def _read_json_file(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError):
        return None


def _atomic_write_json(path, data):
    tmp = path + ".tmp"
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _backup_conf_files():
    """面板写的 nginx 配置（按形状识别：fwpanel-<12hex>.conf / fwsite-<12hex>.conf / 兜底守卫）"""
    out = []
    d = nginx_conf_dir()
    if not d:
        return out
    try:
        names = sorted(os.listdir(d))
    except OSError:
        return out
    for fn in names:
        if not fn.endswith(".conf"):
            continue
        if fn == "fwpanel-default.conf":
            out.append(os.path.join(d, fn))
            continue
        for pre in (PROXY_CONF_PREFIX, SITE_CONF_PREFIX):
            if fn.startswith(pre) and CONF_ID_RE.match(fn[len(pre):-len(".conf")]):
                out.append(os.path.join(d, fn))
                break
    return out


LE_RENEWAL_NAME = "renewal"          # /etc/letsencrypt/renewal/<域名>.conf（自动续期靠它）
BACKUP_CERT_FILES = ("fullchain.pem", "privkey.pem", "chain.pem", "cert.pem")
CERT_DOMAIN_RE = re.compile(r"^[A-Za-z0-9*][A-Za-z0-9.*_-]*$")


def le_archive_dir():
    """/etc/letsencrypt/archive（跟着 LE_LIVE 走，便于测试覆盖）"""
    return os.path.join(os.path.dirname(LE_LIVE), "archive")


def le_renewal_dir():
    return os.path.join(os.path.dirname(LE_LIVE), LE_RENEWAL_NAME)


def cert_domain_safe(domain):
    """域名要能安全地当目录名用（防路径穿越 / 防绝对路径）"""
    d = str(domain or "").strip()
    if not d or len(d) > 253 or d in (".", ".."):
        return False
    if "/" in d or "\\" in d or d.startswith("-") or ".." in d:
        return False
    return bool(CERT_DOMAIN_RE.match(d))


def backup_cert_domains():
    """要备份证书的域名：面板记录 ∪ 磁盘已签发 ∪ 反代引用（只收确实有证书文件的）"""
    doms = set()
    try:
        doms |= set(load_cert_store().keys())
    except Exception:
        pass
    try:
        doms |= set(discover_disk_certs())
    except Exception:
        pass
    try:
        for p in ProxyStore().proxies:
            ref = str((p or {}).get("cert_ref") or "").strip() or str((p or {}).get("domain") or "").strip()
            if ref:
                doms.add(ref)
    except Exception:
        pass
    return [d for d in sorted(doms) if cert_domain_safe(d) and cert_files_exist(d)]


def _copy_file_perm(src, dst, mode):
    """按指定权限复制（证书私钥必须 0600）"""
    with open(src, "rb") as f:
        data = f.read()
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    try:
        os.chmod(dst, mode)
    except OSError:
        pass
    return len(data)


def _manifest_sha(man, arc):
    for e in (man or {}).get("files") or []:
        if e.get("arc") == arc:
            return e.get("sha256")
    return None


def restore_cert_files(src_root, man):
    """把包内证书写回系统。返回 (ok, 说明)

    有 archive 目录 → 写新修订（certN.pem 等）+ 更新 live 软链接（certbot 认可的结构，续期不受影响）；
    没有 archive → 直接写 live/<域名>/<文件> 普通文件。
    """
    live_root = os.path.join(src_root, "live")
    if not os.path.isdir(live_root):
        return False, "包内没有证书内容"
    doms_ok, skipped, files_n, renewed = [], [], 0, 0
    name_map = {"fullchain.pem": "fullchain%d.pem", "privkey.pem": "privkey%d.pem",
                "chain.pem": "chain%d.pem", "cert.pem": "cert%d.pem"}
    for dom in sorted(os.listdir(live_root)):
        src_dir = os.path.join(live_root, dom)
        if not os.path.isdir(src_dir):
            continue
        if not cert_domain_safe(dom):
            skipped.append("%s(域名非法)" % dom)
            continue
        payload = {}
        bad = ""
        for fn in BACKUP_CERT_FILES:
            sp = os.path.join(src_dir, fn)
            if not os.path.isfile(sp):
                continue
            want = _manifest_sha(man, "data/certs/live/%s/%s" % (dom, fn))
            if want and want != _sha256_file(sp):
                bad = "%s/%s 校验和不符" % (dom, fn)
                break
            payload[fn] = sp
        if bad:
            skipped.append(bad)
            continue
        if not payload:
            continue
        if DRY_RUN:                     # 演练模式：只统计，不落盘
            files_n += len(payload)
            doms_ok.append(dom)
            continue
        if True:
            arch_dir = os.path.join(le_archive_dir(), dom)
            live_dir = os.path.join(LE_LIVE, dom)
            if os.path.isdir(arch_dir):
                # 新修订：避免覆盖现有证书，续期链不被打断
                rev = 1
                try:
                    for f2 in os.listdir(arch_dir):
                        m2 = re.match(r"^(?:cert|chain|fullchain|privkey)(\d+)\.pem$", f2)
                        if m2:
                            rev = max(rev, int(m2.group(1)) + 1)
                except OSError:
                    pass
                for fn, sp in payload.items():
                    mode = 0o600 if fn == "privkey.pem" else 0o644
                    _copy_file_perm(sp, os.path.join(arch_dir, name_map[fn] % rev), mode)
                    try:
                        os.chmod(os.path.join(arch_dir, name_map[fn] % rev), mode)
                    except OSError:
                        pass
                    files_n += 1
                os.makedirs(live_dir, exist_ok=True)
                for fn in payload:
                    link = os.path.join(live_dir, fn)
                    tgt = os.path.join("..", "..", "archive", dom, name_map[fn] % rev)
                    try:
                        if os.path.islink(link) or os.path.exists(link):
                            os.remove(link)
                    except OSError:
                        pass
                    os.symlink(tgt, link)
            else:
                os.makedirs(live_dir, exist_ok=True)
                for fn, sp in payload.items():
                    dst = os.path.join(live_dir, fn)
                    try:
                        if os.path.islink(dst):
                            os.remove(dst)
                    except OSError:
                        pass
                    _copy_file_perm(sp, dst, 0o600 if fn == "privkey.pem" else 0o644)
                    files_n += 1
        doms_ok.append(dom)
    # renewal 配置（自动续期用）
    ren_src = os.path.join(src_root, "renewal")
    if os.path.isdir(ren_src):
        for fn in sorted(os.listdir(ren_src)):
            dom = fn[:-5] if fn.endswith(".conf") else ""
            if not dom or not cert_domain_safe(dom) or not fn.endswith(".conf"):
                skipped.append("%s(renewal 名字非法)" % fn)
                continue
            if not DRY_RUN:
                os.makedirs(le_renewal_dir(), exist_ok=True)
                _copy_file_perm(os.path.join(ren_src, fn), os.path.join(le_renewal_dir(), fn), 0o644)
            renewed += 1
    msg = "证书 %d 个域名 / %d 个文件%s%s" % (
        len(doms_ok), files_n, ("，renewal 配置 %d 个" % renewed) if renewed else "",
        ("；跳过：%s" % "、".join(skipped[:4])) if skipped else "")
    return bool(doms_ok or renewed), msg


def _safe_dest_under(base, rel):
    """把包内相对路径安全地映射到 base 之下（拒绝穿越/绝对路径/软链接逃逸）"""
    rel0 = str(rel or "").replace("\\", "/")
    if rel0.startswith("/"):
        return ""                      # 包内不该出现绝对路径
    rel = rel0.strip("/")
    if not rel or ".." in rel.split("/"):
        return ""
    dst = os.path.join(base, rel)
    try:
        rb = os.path.realpath(base)
        rd = os.path.realpath(os.path.dirname(dst))
    except OSError:
        return ""
    if rd != rb and not rd.startswith(rb.rstrip("/") + "/"):
        return ""
    return dst


def restore_site_files(src_root, man):
    """把包内站点文件写回站点根。返回 (ok, 说明)

    - 只写到站点根之内（逐条路径二次校验）
    - 逐文件还原权限与属主（属主用户不存在则退回 root 并提示）
    - 只覆盖/补齐，不删除目标机多余文件
    """
    if not os.path.isdir(src_root):
        return False, "包内没有站点文件"
    base = backup_site_base()
    try:
        os.makedirs(base, exist_ok=True)
    except OSError as e:
        return False, "站点根不可写：%s" % e
    skipped, dirs_meta = [], []
    files_n, bytes_n = 0, 0
    can_chown = (os.geteuid() == 0)
    chown_failed = []
    for e in man.get("files") or []:
        arc = str(e.get("arc") or "")
        if not arc.startswith(BACKUP_SITE_ARC):
            continue
        src = os.path.join(src_root, arc[len(BACKUP_SITE_ARC):])
        dst = _safe_dest_under(base, arc[len(BACKUP_SITE_ARC):])
        if not dst:
            skipped.append(arc)
            continue
        if e.get("is_dir"):
            dirs_meta.append((dst, e))
            continue
        if not os.path.isfile(src):
            skipped.append(arc)
            continue
        want = e.get("sha256") or ""
        if want and _sha256_file(src) != want:
            skipped.append(arc + "(校验和不符)")
            continue
        files_n += 1
        bytes_n += int(e.get("size") or 0)
        if DRY_RUN:
            continue
        try:
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            _copy_file_perm(src, dst, int(e.get("mode") or 0o644))
            os.chmod(dst, int(e.get("mode") or 0o644) & 0o7777)
            if can_chown:
                uid, gid = int(e.get("uid") or 0), int(e.get("gid") or 0)
                try:
                    os.chown(dst, uid, gid)
                except (OSError, OverflowError) as ex:
                    if len(chown_failed) < 3:
                        chown_failed.append("%s(%s)" % (os.path.basename(dst), ex))
            if e.get("mtime"):
                try:
                    os.utime(dst, (int(e["mtime"]), int(e["mtime"])))
                except OSError:
                    pass
        except OSError as ex:
            skipped.append("%s(%s)" % (arc, ex))
    # 目录（含空目录）：权限/属主也照还原；倒序处理保证父目录在后（避免被后续写入改回）
    for dst, e in sorted(dirs_meta, key=lambda x: -len(x[0])):
        if DRY_RUN:
            continue
        try:
            os.makedirs(dst, exist_ok=True)
            os.chmod(dst, int(e.get("mode") or 0o755) & 0o7777)
            if can_chown:
                try:
                    os.chown(dst, int(e.get("uid") or 0), int(e.get("gid") or 0))
                except (OSError, OverflowError) as ex:
                    if len(chown_failed) < 3:
                        chown_failed.append("%s(%s)" % (os.path.basename(dst), ex))
        except OSError:
            pass
    msg = "站点文件 %d 个 / %.1f MB（目录 %d 个）" % (files_n, bytes_n / 1048576.0, len(dirs_meta))
    if can_chown:
        msg += "；权限与属主已按记录还原"
        if chown_failed:
            msg += "（部分失败：%s）" % "、".join(chown_failed)
    else:
        msg += "；⚠ 权限已还原，属主未还原（面板非 root 运行）"
    if skipped:
        msg += "；跳过 %d 项（%s）" % (len(skipped), "、".join(skipped[:3]))
    if man.get("hash_limited"):
        msg += "；本包站点文件未逐文件校验（体积超 256MB，仅保证大小一致）"
    msg += "；不删除目标机多余文件"
    return bool(files_n or dirs_meta), msg


def _copy_file_stream(src, dst, mode):
    """流式按权限复制（应用数据可能是 GB 级文件，不能整块读进内存）"""
    tmp = dst + ".fwtmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    n = 0
    with open(src, "rb") as f, os.fdopen(fd, "wb") as out:
        while True:
            b = f.read(1024 * 1024)
            if not b:
                break
            out.write(b)
            n += len(b)
    try:
        os.chmod(tmp, mode)
    except OSError:
        pass
    os.replace(tmp, dst)
    return n


def _write_pkg_entry(src, dst, e, can_chown, chown_failed):
    """写一个包内文件条目（流式 + 权限/属主/mtime）；返回 (ok, 原因)"""
    try:
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        mode = int(e.get("mode") or 0o644) & 0o7777
        _copy_file_stream(src, dst, mode)
        if can_chown:
            try:
                os.chown(dst, int(e.get("uid") or 0), int(e.get("gid") or 0))
            except (OSError, OverflowError) as ex:
                if len(chown_failed) < 3:
                    chown_failed.append("%s(%s)" % (os.path.basename(dst), ex))
        if e.get("mtime"):
            try:
                os.utime(dst, (int(e["mtime"]), int(e["mtime"])))
            except (OSError, OverflowError, ValueError):
                pass
        return True, ""
    except OSError as ex:
        return False, str(ex)


def _wipe_dir_contents(d):
    """清空目录内容（只删目录内的真实路径，软链接只删链接本身）；返回 (删除数, 失败项)"""
    rd = os.path.realpath(d)
    removed, failed = 0, []
    if not os.path.isdir(d):
        return 0, failed
    for name in sorted(os.listdir(d)):
        p = os.path.join(d, name)
        try:
            rp = os.path.realpath(p)
        except OSError:
            failed.append(name)
            continue
        if rp != rd and not rp.startswith(rd.rstrip("/") + "/"):
            failed.append(name)          # 指向目录外的软链接/路径：不动
            continue
        try:
            if os.path.islink(p) or os.path.isfile(p):
                os.unlink(p)
            elif os.path.isdir(p):
                shutil.rmtree(p)          # rmtree 不跟随软链接
            else:
                os.unlink(p)
            removed += 1
        except OSError as ex:
            failed.append("%s(%s)" % (name, ex))
    return removed, failed


def _wait_db_ready(folder, tries=15, delay=2.0):
    """等数据库容器能接连接（导入 SQL 前必须就绪）"""
    if DRY_RUN:
        return True, "DRY_RUN 跳过等待"
    last = ""
    for _i in range(max(1, int(tries))):
        ok, out = app_compose_cmd(folder, "exec", "-T", "db", "sh", "-c",
                                  app_db_shell("mysqladmin", 'ping -uroot -p"$MYSQL_ROOT_PASSWORD" --silent'),
                                  timeout=30, full=True)
        last = str(out or "")
        if ok and "alive" in last.lower():
            return True, "数据库已就绪"
        time.sleep(delay)
    return False, "等待数据库就绪超时（%d 次：%s）" % (tries, last[:100])


def restore_app_files(src_root, man, opts=None):
    """把包内的 Docker 应用数据写回 /DockerData（v3.3.14，返回 (ok, 说明)）

    逐应用：停容器 → （可选清空）→ 写回 apps/<应用> → mysql 应用起 db 并导入 database.sql → 起回应用。
    护栏：路径两层校验（`..` 判定 + 落点 realpath 复核，只落在应用数据根之内）、逐文件 sha256、
    默认不删除目标机多余文件、DRY_RUN 只统计不落盘不调 docker。

    opts：{apps: 只恢复这些应用（空=包内全部）, wipe_apps: 先清空这些应用的数据目录,
           restart_apps: 恢复后起回容器（默认 True）}
    """
    opts = dict(opts or {})
    base = backup_docker_base()
    apps_base = os.path.join(base, "apps")
    compose_base = os.path.join(base, "dockercompose")
    runs_base = os.path.join(base, "dockerrun")
    pkg = {a["folder"]: a for a in backup_pkg_apps(man)}
    if not pkg:
        return False, "包内没有 Docker 应用数据"
    sel = set(x for x in (_app_folder_safe(v) for v in (opts.get("apps") or [])) if x)
    if not sel:
        sel = set(pkg)
    wipe = set(x for x in (_app_folder_safe(v) for v in (opts.get("wipe_apps") or [])) if x)
    restart_apps = bool(opts.get("restart_apps", True))
    apps_hash_limited = bool(man.get("apps_hash_limited"))
    can_chown = (os.geteuid() == 0)
    chown_failed = []
    by_app, dumps = {}, {}
    compose_items, runs_items, skipped_other = [], [], []
    for e in man.get("files") or []:
        arc = str(e.get("arc") or "")
        if arc.startswith(BACKUP_APPS_ARC):
            rest = arc[len(BACKUP_APPS_ARC):]
            folder = _app_folder_safe(rest.split("/", 1)[0]) if "/" in rest else ""
            if not folder:
                skipped_other.append(arc)       # 目录名非法（穿越形状）一律不收
                continue
            by_app.setdefault(folder, []).append((e, rest))
        elif arc.startswith(BACKUP_COMPOSE_ARC):
            compose_items.append((e, arc))
        elif arc.startswith(BACKUP_RUNS_ARC):
            runs_items.append((e, arc))
    total_files, total_bytes = 0, 0
    report, skipped = [], []
    data_root = os.path.dirname(src_root.rstrip("/"))      # <tmp>/data（apps / compose / runs 的共同父目录）

    def _write_group(items, prefix, src_base, root):
        n, sk = 0, []
        for e, arc in items:
            rest = arc[len(prefix):]
            top = _app_folder_safe(rest.split("/", 1)[0]) if "/" in rest else ""
            if e.get("is_dir"):
                continue        # 目录占位条目只是记录权限，不算「跳过」（实机报告里会误导用户）
            if not top or top not in sel:
                sk.append(arc + "（不在所选应用范围）")
                continue
            src = os.path.join(data_root, src_base, rest)
            dst = _safe_dest_under(root, rest)
            if not dst or not os.path.isfile(src):
                sk.append(arc)
                continue
            want = e.get("sha256") or ""
            if want and _sha256_file(src) != want:
                sk.append(arc + "(校验和不符)")
                continue
            n += 1
            if not DRY_RUN:
                ok_w, why = _write_pkg_entry(src, dst, e, can_chown, chown_failed)
                if not ok_w:
                    sk.append("%s(%s)" % (arc, why))
                    n -= 1
        return n, sk

    # ⚠ compose 项目文件必须在**停容器之前**写回：下面的 stop / up -d 都是按磁盘上的
    # compose 文件操作的，写在后面等于这次恢复用的还是旧配置（实机踩过：包里 compose
    # 与现场不同 → up -d db 报 "no such service: db"）
    compose_n, compose_sk = _write_group(compose_items, BACKUP_COMPOSE_ARC, "compose", compose_base)
    runs_n, runs_sk = _write_group(runs_items, BACKUP_RUNS_ARC, "runs", runs_base)

    for folder in sorted(by_app):
        if folder not in sel:
            continue
        t0 = time.time()
        rec = pkg.get(folder) or {"folder": folder, "name": folder, "db": "", "dump": False}
        target = os.path.join(apps_base, folder)
        steps = []
        # 1) 停容器（写文件前必须停，否则数据会被容器写坏）
        if DRY_RUN:
            steps.append("停容器（演练跳过）")
        elif os.path.isfile(app_compose_file(folder)):
            ok_st, msg_st = app_compose_cmd(folder, "stop", timeout=180)
            steps.append("停容器" + ("完成" if ok_st else "失败：%s" % str(msg_st)[:80]))
        else:
            steps.append("本机无此应用配置（跳过停容器）")
        # 2) 清空（危险项，默认关；显式勾选才做）
        if folder in wipe and not DRY_RUN:
            n_rm, failed = _wipe_dir_contents(target)
            steps.append("已清空目录（删 %d 项%s）" % (
                n_rm, ("；失败 %s" % "、".join(failed[:3])) if failed else ""))
        # 3) 写回文件
        f_n, b_n = 0, 0
        dirs_meta = []
        for e, rest in sorted(by_app[folder], key=lambda x: str(x[0].get("arc") or "")):
            if rest == folder + "/database.sql":
                dumps[folder] = os.path.join(src_root, rest)   # dump 不进数据目录，直接导入
                continue
            src = os.path.join(src_root, rest)
            dst = _safe_dest_under(apps_base, rest)
            if not dst:
                skipped.append(rest)
                continue
            if e.get("is_dir"):
                dirs_meta.append((dst, e))
                continue
            if not os.path.isfile(src):
                skipped.append(rest)
                continue
            want = e.get("sha256") or ""
            if want and _sha256_file(src) != want:
                skipped.append(rest + "(校验和不符)")
                continue
            f_n += 1
            b_n += int(e.get("size") or 0)
            total_files += 1
            total_bytes += int(e.get("size") or 0)
            if DRY_RUN:
                continue
            ok_w, why = _write_pkg_entry(src, dst, e, can_chown, chown_failed)
            if not ok_w:
                skipped.append("%s(%s)" % (rest, why))
                f_n -= 1
                total_files -= 1
        for dst, e in sorted(dirs_meta, key=lambda x: -len(x[0])):
            if DRY_RUN:
                continue
            try:
                os.makedirs(dst, exist_ok=True)
                os.chmod(dst, int(e.get("mode") or 0o755) & 0o7777)
                if can_chown:
                    os.chown(dst, int(e.get("uid") or 0), int(e.get("gid") or 0))
            except (OSError, OverflowError):
                pass
        # 4) mysql 应用：起 db → 导入现场 dump
        dump_src = dumps.get(folder)
        if rec.get("db") == "mysql" or (not rec.get("db") and dump_src):
            if not dump_src:
                if folder in wipe:
                    steps.append("⚠ 包内无数据库导出且已清空数据目录（数据库将由容器重新初始化！）")
                else:
                    steps.append("包内无数据库导出（未导入，仅文件级恢复）")
            elif DRY_RUN:
                steps.append("导入数据库（演练跳过）")
            elif not os.path.isfile(app_compose_file(folder)):
                steps.append("本机无此应用配置（未导入数据库）")
            else:
                ok_d, msg_d = app_compose_cmd(folder, "up", "-d", "db", timeout=300)
                if not ok_d:
                    steps.append("起 db 失败（compose 里没有 db 服务？）：%s" % str(msg_d)[:100])
                else:
                    ready, _why = _wait_db_ready(folder)
                    if not ready:
                        steps.append("数据库未就绪，未导入（%s）" % _why[:80])
                    else:
                        ok_i, msg_i = app_compose_cmd(
                            folder, "exec", "-T", "db", "sh", "-c",
                            app_db_shell("mysql", '-uroot -p"$MYSQL_ROOT_PASSWORD"'),
                            timeout=3600, full=True, stdin_file=dump_src)
                        steps.append("导入数据库" + ("完成" if ok_i else "失败：%s" % str(msg_i)[:120]))
        # 5) 起回应用
        if DRY_RUN:
            steps.append("起回容器（演练跳过）")
        elif not restart_apps:
            steps.append("按要求保持停止")
        elif os.path.isfile(app_compose_file(folder)):
            ok_u, msg_u = app_compose_cmd(folder, "up", "-d", timeout=300)
            steps.append("起回容器" + ("完成" if ok_u else "失败：%s" % str(msg_u)[:80]))
        else:
            steps.append("本机无此应用配置（跳过起回）")
        report.append("%s：%s（%d 文件 / %.1f MB / %.1fs）" % (
            rec.get("name") or folder, "、".join(steps), f_n, b_n / 1048576.0, time.time() - t0))
    skipped.extend(compose_sk)
    skipped.extend(runs_sk)
    skipped.extend(skipped_other)
    if not report and not compose_n and not runs_n:
        return False, "没有可恢复的应用数据（勾选的应用不在包内？）"
    head = "应用数据：%d 个应用 / %d 个文件 / %.1f MB" % (len(report), total_files, total_bytes / 1048576.0)
    if compose_n:
        head += "；compose 项目文件 %d 个" % compose_n
    if runs_n:
        head += "；自动数据卷 %d 个" % runs_n
    if can_chown:
        if chown_failed:
            head += "；属主部分失败（%s）" % "、".join(chown_failed)
    else:
        head += "；⚠ 权限已还原，属主未还原（面板非 root 运行）"
    if apps_hash_limited:
        head += "；本包应用数据未逐文件校验（体积超 %s，仅保证大小一致）" % _fmt_size(BACKUP_APPS_HASH_MAX_BYTES)
    if skipped:
        head += "；跳过 %d 项（%s）" % (len(skipped), "、".join(skipped[:3]))
    head += "；不删除目标机多余文件（要完全一致请勾「先清空」）"
    return True, head + " ｜ " + " ； ".join(report)


def backup_snapshot_modules():
    """恢复前快照要覆盖的模块（有证书就把证书一起快照，否则恢复坏了没得回滚）"""
    mods = ["config", "nginx"]
    try:
        if backup_cert_domains():
            mods.append("certs")
    except Exception:
        pass
    try:
        if backup_site_roots() and backup_sites_size().get("bytes", 0) <= BACKUP_SNAPSHOT_SITE_MAX:
            mods.append("sites")     # 站点体积可控才进快照（否则快照本身会很大很慢）
    except Exception:
        pass
    try:
        if backup_app_list() and backup_apps_size().get("bytes", 0) <= BACKUP_SNAPSHOT_APPS_MAX:
            mods.append("apps")      # 应用数据同理：有且体积可控才快照
    except Exception:
        pass
    return mods


def backup_site_base():
    """站点根目录（config 的 site_root，默认 /var/www）"""
    try:
        return site_root_base()
    except Exception:
        return DEFAULT_SITE_ROOT


def backup_site_roots():
    """[(绝对目录, 包内相对前缀)] —— 只收站点根之内的站点目录（保证恢复不会写到别处）"""
    base = backup_site_base()
    out = []
    try:
        sites = SiteStore().sites or []
    except Exception:
        sites = []
    try:
        rb = os.path.realpath(base)
    except OSError:
        return out
    cand = []
    for st in sites:
        r = str((st or {}).get("root") or "").strip()
        if not r or not os.path.isdir(r):
            continue
        try:
            rr = os.path.realpath(r)
        except OSError:
            continue
        if rr == rb:
            cand.append((rr, "."))
        elif rr.startswith(rb.rstrip("/") + "/"):
            cand.append((rr, rr[len(rb.rstrip("/")) + 1:].replace(os.sep, "/")))
    # 去掉被其它根包含的根（父子站点目录只打最外层）
    out = []
    for rr, pre in sorted(set(cand), key=lambda x: x[1]):
        if any(rr == x[0] or rr.startswith(x[0].rstrip("/") + "/") for x in out):
            continue
        out.append((rr, pre))
    return out


def backup_site_skip(name, is_dir, parent_name=""):
    """站点文件排除规则（.git / node_modules / 缓存 / 临时 / logs 下的日志）"""
    if is_dir:
        if name in BACKUP_SITE_EXCLUDE_DIRS:
            return True
        return any(name.endswith(suf) for suf in BACKUP_SITE_EXCLUDE_SUFFIX)
    if parent_name == BACKUP_SITE_LOG_DIR and name.endswith(BACKUP_SITE_LOG_SUFFIX):
        return True
    return False


def backup_site_entries():
    """站点文件条目（含目录）：{abs, arc, size, mode, uid, gid, mtime, is_dir}

    软链接一律跳过（不跟随、不打包），避免把站点外的路径圈进包里；
    跳过情况记在 backup_site_skipped() 里供 UI/日志说明。
    """
    entries, links = [], []
    for root_abs, pre in backup_site_roots():
        for cur, dirs, files in os.walk(root_abs, followlinks=False):
            rel_cur = os.path.relpath(cur, root_abs)
            arc_dir = BACKUP_SITE_ARC + (pre if rel_cur == "." else (pre + "/" + rel_cur).replace(os.sep, "/"))
            keep = []
            for d in sorted(dirs):
                p = os.path.join(cur, d)
                if os.path.islink(p):
                    links.append(os.path.join(arc_dir, d))
                    continue
                if backup_site_skip(d, True):
                    continue
                keep.append(d)
            dirs[:] = keep
            try:
                st = os.stat(cur)
            except OSError:
                continue
            entries.append({"abs": cur, "arc": arc_dir, "size": 0, "mode": stat.S_IMODE(st.st_mode),
                            "uid": st.st_uid, "gid": st.st_gid, "mtime": int(st.st_mtime), "is_dir": True})
            for fn in sorted(files):
                p = os.path.join(cur, fn)
                if os.path.islink(p):
                    links.append(os.path.join(arc_dir, fn))
                    continue
                if backup_site_skip(fn, False, os.path.basename(cur)):
                    continue
                try:
                    st = os.stat(p)
                except OSError:
                    continue
                entries.append({"abs": p, "arc": arc_dir + "/" + fn, "size": st.st_size,
                                "mode": stat.S_IMODE(st.st_mode), "uid": st.st_uid, "gid": st.st_gid,
                                "mtime": int(st.st_mtime), "is_dir": False})
    return entries


def backup_site_skipped():
    """被跳过的软链接清单（用于说明"为什么少了这些文件"）"""
    out = []
    for root_abs, pre in backup_site_roots():
        for cur, dirs, files in os.walk(root_abs, followlinks=False):
            for d in list(dirs):
                p = os.path.join(cur, d)
                if os.path.islink(p):
                    out.append(p + "/（软链接目录）")
            for fn in files:
                p = os.path.join(cur, fn)
                if os.path.islink(p):
                    out.append(p + "（软链接）")
    return out


def backup_sites_size():
    """站点文件体积与文件数（有上限，避免超大目录把页面拖死）"""
    total, cnt, truncated = 0, 0, False
    for e in backup_site_entries():
        if e["is_dir"]:
            continue
        total += e["size"]
        cnt += 1
        if cnt >= BACKUP_SITE_WALK_CAP:
            truncated = True
            break
    return {"bytes": total, "files": cnt, "truncated": truncated}


def backup_docker_base():
    """Docker 数据根（默认 /DockerData，测试可用 FW_DOCKER_DATA 覆盖）"""
    try:
        return DOCKER_DATA_BASE
    except Exception:
        return "/DockerData"


def backup_app_list():
    """面板部署的应用清单（含体积明细，供界面逐应用/逐子目录勾选）"""
    base = backup_docker_base()
    out = []
    try:
        apps = list(AppStore().apps or [])
    except Exception:
        apps = []
    for a in apps:
        folder = str((a or {}).get("folder") or "").strip()
        if not folder:
            continue
        ddir = str(a.get("data_dir") or os.path.join(base, "apps", folder)).strip()
        if not os.path.isdir(ddir):
            continue
        subs = []
        for sub in app_data_subdirs(a.get("template")):
            p = os.path.join(ddir, sub)
            size, cnt, trunc = _walk_size(p)
            subs.append({"name": sub, "bytes": size, "files": cnt, "truncated": trunc})
        total, cnt, trunc = _walk_size(ddir, exclude_top=BACKUP_APPS_EXCLUDE_DIRS)
        out.append({
            "folder": folder, "name": str(a.get("name") or folder),
            "template": str(a.get("template") or ""),
            "domain": str(a.get("domain") or ""), "port": a.get("port"),
            "db": (app_template(a.get("template")) or {}).get("db") or "",
            "dir": ddir, "bytes": total, "files": cnt, "truncated": trunc, "subs": subs,
        })
    return out


def _walk_size(path, exclude_top=()):
    """目录体积/文件数（有上限，避免超大目录拖死页面）"""
    total, cnt, truncated = 0, 0, False
    if not os.path.isdir(path):
        return 0, 0, False
    for cur, dirs, files in os.walk(path, followlinks=False):
        rel = os.path.relpath(cur, path)
        if rel == ".":
            dirs[:] = [d for d in dirs if d not in exclude_top]
        for fn in files:
            p = os.path.join(cur, fn)
            if os.path.islink(p):
                continue
            try:
                total += os.path.getsize(p)
            except OSError:
                continue
            cnt += 1
            if cnt >= BACKUP_SITE_WALK_CAP:
                return total, cnt, True
    return total, cnt, truncated


def backup_app_entries(app_folders=None, skip_subs=None, with_runs=False):
    """应用数据 + compose 文件条目（{abs, arc, size, mode, uid, gid, mtime, is_dir}）

    app_folders: 只收这些应用（None = 全部）
    skip_subs:   {folder: [子目录名]} 需要排除的大目录
    with_runs:   是否含 dockerrun 下的自动数据卷
    """
    base = backup_docker_base()
    want = set(app_folders) if app_folders else None
    skip_subs = dict(skip_subs or {})
    entries = []

    def add_tree(root_abs, arc_prefix, exclude_top=()):
        for cur, dirs, files in os.walk(root_abs, followlinks=False):
            rel = os.path.relpath(cur, root_abs)
            arc_dir = arc_prefix if rel == "." else arc_prefix.rstrip("/") + "/" + rel.replace(os.sep, "/")
            if rel == "." and exclude_top:
                dirs[:] = [d for d in dirs if d not in exclude_top]
            try:
                st = os.stat(cur)
            except OSError:
                continue
            entries.append({"abs": cur, "arc": arc_dir, "size": 0, "mode": stat.S_IMODE(st.st_mode),
                            "uid": st.st_uid, "gid": st.st_gid, "mtime": int(st.st_mtime), "is_dir": True})
            for fn in sorted(files):
                p = os.path.join(cur, fn)
                if os.path.islink(p):
                    continue
                try:
                    st = os.stat(p)
                except OSError:
                    continue
                entries.append({"abs": p, "arc": arc_dir + "/" + fn, "size": st.st_size,
                                "mode": stat.S_IMODE(st.st_mode), "uid": st.st_uid, "gid": st.st_gid,
                                "mtime": int(st.st_mtime), "is_dir": False})

    for a in backup_app_list():
        folder = a["folder"]
        if want is not None and folder not in want:
            continue
        ddir = a["dir"]
        skip = set(skip_subs.get(folder) or [])
        for sub in app_data_subdirs(a["template"]):
            if sub in skip:
                continue
            p = os.path.join(ddir, sub)
            if os.path.isdir(p):
                add_tree(p, BASE_APP_ARC_SUB(folder, sub))
    # compose 项目文件（重建容器靠它）
    cdir = os.path.join(base, "dockercompose")
    if os.path.isdir(cdir):
        for name in sorted(os.listdir(cdir)):
            p = os.path.join(cdir, name)
            if os.path.isdir(p):
                add_tree(p, BACKUP_COMPOSE_ARC + name)
    if with_runs:
        rdir = os.path.join(base, "dockerrun")
        if os.path.isdir(rdir):
            for name in sorted(os.listdir(rdir)):
                p = os.path.join(rdir, name)
                if os.path.isdir(p):
                    add_tree(p, BACKUP_RUNS_ARC + name)
    return entries


def backup_app_meta(app_folders=None, skip_subs=None):
    """清单里的应用元数据（恢复侧据此逐应用勾选、判定数据库类型，v3.3.14）

    与 backup_app_entries 用同一套白名单／反勾选项，保证「包里有什么」和「记了什么」一致。
    """
    want = set(app_folders) if app_folders else None
    skip_subs = dict(skip_subs or {})
    out = []
    for a in backup_app_list():
        folder = a["folder"]
        if want is not None and folder not in want:
            continue
        skip = set(skip_subs.get(folder) or [])
        subs = [s["name"] for s in (a.get("subs") or []) if s["name"] not in skip]
        if not subs:
            continue
        out.append({"folder": folder, "name": a["name"], "template": a["template"],
                    "db": a.get("db") or "", "subs": subs,
                    "bytes": sum(int(s.get("bytes") or 0) for s in (a.get("subs") or [])
                                 if s["name"] not in skip)})
    return out


def _app_folder_safe(name):
    """应用目录名合法性（恢复侧防路径穿越：只允许面板自己生成的形状）"""
    n = str(name or "").strip()
    if not n or len(n) > BACKUP_APPS_FOLDER_MAX or ".." in n or n.startswith("."):
        return ""
    return n if re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*$", n) else ""


def backup_pkg_apps(man, prefix=BACKUP_APPS_ARC):
    """包内实际有的应用清单（新包读 manifest["apps"]，旧包从文件路径倒推）

    返回 [{folder, name, db, subs, bytes, files, dump}]，供预览界面逐应用勾选。
    """
    out, idx = [], {}
    for a in (man or {}).get("apps") or []:
        folder = _app_folder_safe((a or {}).get("folder"))
        if not folder or folder in idx:
            continue
        idx[folder] = {"folder": folder, "name": str(a.get("name") or folder),
                       "db": str(a.get("db") or ""), "template": str(a.get("template") or ""),
                       "subs": [str(x) for x in (a.get("subs") or [])],
                       "bytes": int(a.get("bytes") or 0), "files": 0, "dump": False}
        out.append(idx[folder])
    for e in (man or {}).get("files") or []:
        arc = str((e or {}).get("arc") or "")
        if not arc.startswith(prefix):
            continue
        rest = arc[len(prefix):]
        if "/" not in rest:
            continue
        folder = _app_folder_safe(rest.split("/", 1)[0])
        if not folder:
            continue
        rec = idx.get(folder)
        if rec is None:
            subs = sorted(set(x.split("/", 1)[0] for x in
                              [rest.split("/", 1)[1]] if x))
            rec = {"folder": folder, "name": folder, "db": "", "template": "",
                   "subs": subs, "bytes": 0, "files": 0, "dump": False}
            idx[folder] = rec
            out.append(rec)
        name = rest.split("/", 1)[1]
        if name == "database.sql":
            rec["dump"] = True
        if not e.get("is_dir"):
            rec["files"] += 1
            rec["bytes"] += int(e.get("size") or 0)
    return out


def BASE_APP_ARC_SUB(folder, sub):
    """应用子目录在包内的路径"""
    return "%s%s/%s" % (BACKUP_APPS_ARC, folder, sub)


def backup_apps_size():
    """应用数据体积（逐应用明细 + compose），供界面显示与快照阈值判断"""
    apps = backup_app_list()
    compose_bytes = 0
    cdir = os.path.join(backup_docker_base(), "dockercompose")
    if os.path.isdir(cdir):
        for name in sorted(os.listdir(cdir)):
            p = os.path.join(cdir, name)
            if os.path.isdir(p):
                compose_bytes += _walk_size(p)[0]
    return {"bytes": sum(a["bytes"] for a in apps) + compose_bytes,
            "files": sum(a["files"] for a in apps),
            "apps": apps, "compose_bytes": compose_bytes,
            "truncated": any(a["truncated"] for a in apps)}


def backup_app_dumps(app_folders=None):
    """现场导出数据库（mysql 应用）：返回 [(arc, 内容 bytes, 应用名)]；演练模式跳过

    同一次打包内结果复用（manifest 与打包循环都要用，不能跑两遍 mysqldump）。
    """
    cached = _backup_opts.get("_dumps")
    if cached is not None:
        return cached
    out = []
    want = set(app_folders) if app_folders else None
    for a in backup_app_list():
        if want is not None and a["folder"] not in want:
            continue
        if a["db"] != "mysql":
            continue
        if DRY_RUN:
            out.append(("%s%s/database.sql" % (BACKUP_APPS_ARC, a["folder"]), b"", a["name"] + "（演练跳过）"))
            continue
        ok, txt = app_compose_cmd(a["folder"], "exec", "-T", "db", "sh", "-c",
                                  app_db_shell("mysqldump",
                                               '-uroot -p"$MYSQL_ROOT_PASSWORD" --all-databases'),
                                  timeout=900, full=True)
        if not ok or not txt.strip():
            out.append(("%s%s/database.sql" % (BACKUP_APPS_ARC, a["folder"]), b"",
                        a["name"] + "（导出失败：" + str(txt)[:120] + "）"))
            continue
        out.append(("%s%s/database.sql" % (BACKUP_APPS_ARC, a["folder"]),
                    txt.encode("utf-8", "replace"), a["name"] + " 数据库已导出"))
    _backup_opts["_dumps"] = out
    return out


def backup_apps_stop(app_folders=None):
    """停机打包：暂停**应用容器**（db 保持运行，供现场 dump），返回可起回的 (folder, name)

    ⚠ 实机踩过（ak，2026-09-18）：原来这里是 `docker compose stop`（停整个项目，含 db），
    随后 backup_app_dumps 用 `docker compose exec db mysqldump` 导出 → db 已停 → 报
    `service "db" is not running` → **包里静默没有 database.sql**（只在进度日志里留一行失败），
    而 mysqldump 本来完全不需要停 db。现在只停 app 服务；停不动（服务名不符/旧 compose）就
    回退全停，并在进度里说明 dump 可能失败。
    """
    stopped = []
    want = set(app_folders) if app_folders else None
    for a in backup_app_list():
        if want is not None and a["folder"] not in want:
            continue
        ok, msg = app_compose_cmd(a["folder"], "stop", "app", timeout=180)
        if not ok:
            # 回退：旧 compose 里服务名可能不同 → 整体停（此时 mysql 应用会拿不到 dump）
            ok2, msg2 = app_compose_cmd(a["folder"], "stop", timeout=180)
            task_progress("已暂停 %s（整体停机%s）" % (
                a["name"], "，数据库 dump 可能不可用" if a.get("db") == "mysql" else ""))
            if ok2:
                stopped.append((a["folder"], a["name"]))
            else:
                task_progress("暂停 %s 失败：%s" % (a["name"], str(msg2)[:80]))
            continue
        task_progress("已暂停应用容器 %s（数据库保持运行，供导出）" % a["name"])
        stopped.append((a["folder"], a["name"]))
    return stopped


def backup_apps_start(stopped):
    """把停机打包时暂停的应用起回来"""
    for folder, name in stopped or []:
        ok, msg = app_compose_cmd(folder, "up", "-d", timeout=300)
        task_progress("已恢复运行 %s%s" % (name, "" if ok else "（失败：%s）" % str(msg)[:80]))


_backup_opts = {}          # 本次打包的选项 {stop, dockerrun, apps, skip_subs}


def backup_collect(modules):
    """按模块收集 (绝对路径, 归档内相对路径)；只认名单内 / 形状能识别的文件"""
    mods = set(modules or [])
    files = []
    if "config" in mods:
        for fn in BACKUP_RECORD_FILES:
            p = os.path.join(BASE_DIR, fn)
            if os.path.isfile(p):
                files.append((p, "data/etc/" + fn))
    if "nginx" in mods:
        for p in _backup_conf_files():
            files.append((p, "data/nginx/" + os.path.basename(p)))
    if "certs" in mods:
        for dom in backup_cert_domains():
            for fn in BACKUP_CERT_FILES:
                p = os.path.join(LE_LIVE, dom, fn)
                if os.path.isfile(p):
                    files.append((p, "data/certs/live/%s/%s" % (dom, fn)))
            rp = os.path.join(le_renewal_dir(), dom + ".conf")
            if os.path.isfile(rp):
                files.append((rp, "data/certs/renewal/%s.conf" % dom))
    if "sites" in mods:
        for e in backup_site_entries():
            if not e["is_dir"]:
                files.append((e["abs"], e["arc"]))
    if "apps" in mods:
        # ⚠ 必须和 manifest 用同一套选项（应用白名单 / 反勾的子目录），否则 collect 仍会收被排除的文件
        for e in backup_app_entries(app_folders=_backup_opts.get("apps"),
                                    skip_subs=_backup_opts.get("skip_subs"),
                                    with_runs=bool(_backup_opts.get("dockerrun"))):
            if not e["is_dir"]:
                files.append((e["abs"], e["arc"]))
    return files


def backup_counts():
    """清单条目数（让用户一眼知道包里有什么）"""
    out = {}
    try:
        out["rules"] = len(RuleStore().rules)
    except Exception:
        out["rules"] = 0
    try:
        out["proxies"] = len(ProxyStore().proxies)
    except Exception:
        out["proxies"] = 0
    try:
        out["sites"] = len(SiteStore().sites)
    except Exception:
        out["sites"] = 0
    try:
        apps = AppStore().apps if "AppStore" in globals() else []
        out["apps"] = len(apps)
    except Exception:
        out["apps"] = 0
    try:
        out["certs"] = len(load_cert_store())
    except Exception:
        out["certs"] = 0
    return out


def backup_make_manifest(modules, note="", files=None, name_prefix=""):
    cfg = Config()
    mods = list(modules or [])
    files = backup_collect(mods) if files is None else files
    # 站点文件：合并权限/属主/mtime，并把「目录」也登记（空目录也要能还原）
    meta = {}
    if "sites" in mods:
        for e in backup_site_entries():
            meta[e["arc"]] = e
    if "apps" in mods:
        for e in backup_app_entries(app_folders=_backup_opts.get("apps"),
                                    skip_subs=_backup_opts.get("skip_subs"),
                                    with_runs=bool(_backup_opts.get("dockerrun"))):
            meta[e["arc"]] = e
    # 数据库 dump 条目（现场导出，体积小；演练模式为空）
    dump_entries = []
    dump_notes = []
    if "apps" in mods:
        # ⚠ 实机踩过（ak，2026-09-18）：这里原来写 `for arc, data, note in ...`，把函数参数 note
        # 覆盖掉了 → 清单里的「备注」变成 dump 状态（"WordPress 数据库已导出"），用户填的备注
        # 被静默替换（侧车 json 与包内 manifest.json 都是错的）。变量名必须区分开。
        for arc, data, dnote in backup_app_dumps(_backup_opts.get("apps")):
            if data:
                dump_entries.append({"arc": arc, "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                                     "mode": 0o600, "uid": 0, "gid": 0, "mtime": int(time.time()), "is_dir": False})
            dump_notes.append(dnote)
            task_progress("数据库 dump：%s" % dnote)
    site_total = sum(e["size"] for e in meta.values()
                     if not e["is_dir"] and e["arc"].startswith(BACKUP_SITE_ARC))
    apps_total = sum(e["size"] for e in meta.values()
                     if not e["is_dir"] and e["arc"].startswith(BACKUP_APPS_ARC))
    hash_limited = bool("sites" in mods and site_total > BACKUP_HASH_MAX_BYTES)
    apps_hash_limited = bool("apps" in mods and apps_total > BACKUP_APPS_HASH_MAX_BYTES)
    entries = []
    for src_p, arc in files:
        try:
            size = os.path.getsize(src_p)
            skip_hash = ((hash_limited and arc.startswith(BACKUP_SITE_ARC)) or
                         (apps_hash_limited and arc.startswith(BACKUP_APPS_ARC)))
            sha = "" if skip_hash else _sha256_file(src_p)
            ent = {"arc": arc, "size": size, "sha256": sha}
            m = meta.get(arc)
            if m:
                ent.update({"mode": m["mode"], "uid": m["uid"], "gid": m["gid"],
                            "mtime": m["mtime"], "is_dir": False})
            entries.append(ent)
        except OSError:
            continue
    entries.extend(dump_entries)
    for arc, m in sorted(meta.items()):
        if m["is_dir"]:
            entries.append({"arc": arc, "size": 0, "sha256": "", "mode": m["mode"],
                            "uid": m["uid"], "gid": m["gid"], "mtime": m["mtime"], "is_dir": True})
    return {
        "hash_limited": hash_limited,
        "site_total": site_total,
        "apps_total": apps_total,
        "apps_hash_limited": apps_hash_limited,
        "format": BACKUP_FORMAT,
        "panel_version": CURRENT_VERSION,
        "created": int(time.time()),
        "hostname": socket.gethostname(),
        "note": str(note or "")[:200],
        "dump_notes": list(dump_notes),
        "modules": [m for m in (modules or [])],
        "counts": backup_counts(),
        "apps": (backup_app_meta(_backup_opts.get("apps"), _backup_opts.get("skip_subs"))
                 if "apps" in mods else []),
        "panel_port": cfg.get("port"),
        "panel_bind": cfg.get("bind", ""),
        "ssh_port": cfg.get("ssh_port"),
        "total_size": sum(e["size"] for e in entries),
        "files": entries,
    }


def backup_create_work(modules, note="", name_prefix="", opts=None):
    """长任务体：打包 → 落地 + 侧车 manifest

    opts（v3.3.13）：{stop: 停机打包, dockerrun: 含自动数据卷, apps: [应用目录], skip_subs: {应用: [子目录]}}
    """
    global _backup_opts
    ready = set(m["id"] for m in BACKUP_MODULES if m.get("ready"))
    mods = [m for m in (modules or []) if m in ready]
    if not mods:
        names = "、".join(m["name"] for m in BACKUP_MODULES if m.get("ready"))
        return False, "没有可备份的模块（当前版本支持：%s）" % names
    _backup_opts = dict(opts or {})
    stopped = []
    if "apps" in mods and _backup_opts.get("stop"):
        task_progress("停机打包：依次暂停应用容器...")
        stopped = backup_apps_stop(_backup_opts.get("apps"))
    try:
        files = backup_collect(mods)
        if not files and "apps" not in mods:
            return False, "没有可备份的内容（面板记录文件为空？）"
        task_progress("统计文件与校验和...")
        man = backup_make_manifest(mods, note, files)
        if not man.get("files"):
            return False, "没有可备份的内容（勾选的模块里没有实际文件）"
        # dump 内容只在内存里（不能进 manifest —— JSON 存不下 bytes），打包循环通过参数取用
        dmap = {}
        if "apps" in mods:
            dmap = {arc: data for arc, data, _note in backup_app_dumps(_backup_opts.get("apps")) if data}
        ok, msg = _backup_pack(mods, man, files, note, name_prefix, dmap)
        # ⚠ 运行中快照的 sqlite 应用：最新数据可能还没合并进主库文件、只在 -wal 里
        # （实机验证：ak 上的 Vaultwarden 主库单独 integrity_check 通过但用户记录在 WAL 里）
        if ok and "apps" in mods and not _backup_opts.get("stop"):
            sq = [a.get("name") or a.get("folder") for a in (man.get("apps") or []) if a.get("db") == "sqlite"]
            if sq:
                msg += "；⚠ %s 为运行中快照（最新数据可能仍在 WAL，建议勾「停机打包」）" % "、".join(sq[:2])
        # 现场 dump 没拿到要显式说出来（实机教训：只在进度日志留一行，用户看不到，以为有 dump）
        if ok and "apps" in mods:
            missing = []
            for a in (man.get("apps") or []):
                if a.get("db") != "mysql":
                    continue
                if not any(str(e.get("arc") or "").endswith("%s/database.sql" % a.get("folder"))
                           for e in man.get("files") or []):
                    missing.append(a.get("name") or a.get("folder"))
            if missing:
                msg += "；⚠ %s 未取到数据库 dump（恢复时只能按文件级还原，建议查应用日志）" % "、".join(missing[:3])
        return ok, msg
    finally:
        if stopped:
            backup_apps_start(stopped)
        _backup_opts = {}


def _backup_pack(mods, man, files, note, name_prefix, dump_map=None):
    dump_map = dump_map or {}
    ts = time.strftime("%Y%m%d-%H%M%S")
    host = re.sub(r"[^A-Za-z0-9._-]", "_", socket.gethostname())[:32] or "host"
    name = ("%sfwpanel-%s-v%s-%s.tar.gz" % (name_prefix, host, CURRENT_VERSION, ts))
    d = backup_dir_path()
    dst = os.path.join(d, name)
    tmp = dst + ".part"
    data = json.dumps(man, ensure_ascii=False, indent=2).encode()
    try:
        with tarfile.open(tmp, "w:gz") as tf:
            tf.dereference = True   # v3.3.10：live/ 下的证书是 archive 的软链接，必须存内容（否则恢复出来是断链）
            ti = tarfile.TarInfo("manifest.json")
            ti.size = len(data)
            ti.mode = 0o600
            ti.mtime = int(time.time())
            tf.addfile(ti, io.BytesIO(data))
            for e in man["files"]:
                src_p = ""
                for p, arc in files:
                    if arc == e["arc"]:
                        src_p = p
                        break
                if e["arc"] in dump_map:
                    ti = tarfile.TarInfo(e["arc"])
                    ti.size = len(dump_map[e["arc"]])
                    ti.mode = 0o600
                    ti.mtime = int(e.get("mtime") or time.time())
                    tf.addfile(ti, io.BytesIO(dump_map[e["arc"]]))
                    continue
                if e.get("is_dir"):
                    ti = tarfile.TarInfo(e["arc"])
                    ti.type = tarfile.DIRTYPE
                    ti.mode = int(e.get("mode") or 0o755)
                    ti.uid = int(e.get("uid") or 0)
                    ti.gid = int(e.get("gid") or 0)
                    ti.mtime = int(e.get("mtime") or time.time())
                    tf.addfile(ti)
                    continue
                if not src_p:
                    continue
                task_progress("打包 %s" % os.path.basename(e["arc"]))
                if e["arc"].startswith(BACKUP_SITE_ARC):
                    # 站点文件：带上权限/属主/mtime（恢复时原样还原）
                    ti = tarfile.TarInfo(e["arc"])
                    ti.size = int(e.get("size") or 0)
                    ti.mode = int(e.get("mode") or 0o644)
                    ti.uid = int(e.get("uid") or 0)
                    ti.gid = int(e.get("gid") or 0)
                    ti.mtime = int(e.get("mtime") or time.time())
                    with open(src_p, "rb") as fp:
                        tf.addfile(ti, fp)
                    continue
                tf.add(src_p, arcname=e["arc"], recursive=False)
        os.replace(tmp, dst)
        os.chmod(dst, 0o600)
        _atomic_write_json(dst + ".json", man)
    except (OSError, tarfile.TarError) as e:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return False, "打包失败: %s" % e
    return True, "备份完成：%s（%s / %d 个文件）" % (name, _fmt_size(man["total_size"]), len(man["files"]))


def backup_list():
    """列出备份包（附带侧车 manifest 的信息，不必解包）"""
    d = backup_dir_path()
    out = []
    try:
        names = sorted(os.listdir(d), reverse=True)
    except OSError:
        return out
    for fn in names:
        if not fn.endswith(".tar.gz"):
            continue
        p = os.path.join(d, fn)
        if not os.path.isfile(p):
            continue
        man = _read_json_file(p + ".json") or {}
        out.append({
            "name": fn, "size": os.path.getsize(p), "time": int(os.path.getmtime(p)),
            "modules": man.get("modules", []), "panel_version": man.get("panel_version", ""),
            "hostname": man.get("hostname", ""), "counts": man.get("counts", {}),
            "note": man.get("note", ""), "total_size": man.get("total_size"),
            "pre_restore": fn.startswith("pre-restore-") or str(man.get("note", "")).startswith("pre-restore"),
            "has_manifest": bool(man),
        })
    return out


def backup_read_manifest(path):
    """只读包里的 manifest.json（不解整包）"""
    try:
        with tarfile.open(path, "r:gz") as tf:
            try:
                m = tf.getmember("manifest.json")
            except KeyError:
                return None, "包里没有 manifest.json（不是面板备份包？）"
            f = tf.extractfile(m)
            if f is None:
                return None, "manifest 读取失败"
            return json.loads(f.read().decode("utf-8")), ""
    except (tarfile.TarError, OSError, json.JSONDecodeError) as e:
        return None, "不是有效的备份包：%s" % e


def backup_safe_members(tf, limit=BACKUP_EXTRACT_MAX):
    """只放行 manifest.json 与 data/ 下的普通文件；拒绝绝对路径 / .. / 符号链接 / 设备 / 超量"""
    ok, bad, total = [], [], 0
    for m in tf.getmembers():
        name = m.name
        if name.startswith("/") or ".." in name.split("/") or name.startswith("./"):
            bad.append(name)
            continue
        if m.issym() or m.islnk() or m.isdev() or m.isfifo():
            bad.append(name)
            continue
        if name != "manifest.json" and not name.startswith("data/"):
            bad.append(name)
            continue
        if m.isfile():
            total += int(m.size)
            if total > limit:
                bad.append(name + "（超出解包总量上限）")
                continue
        ok.append(m)
    return ok, bad


def backup_preview(pkg_path):
    """恢复前预览：包内清单 + 与当前状态的对比（逐项「当前值 → 包内值」）"""
    man, err = backup_read_manifest(pkg_path)
    if err:
        return None, err
    if int(man.get("format", 0) or 0) != BACKUP_FORMAT:
        return None, "备份包格式版本不支持（format=%s）" % man.get("format")
    pkg_major = str(man.get("panel_version", "")).split(".")[0]
    if pkg_major and pkg_major != CURRENT_VERSION.split(".")[0]:
        return None, "包来自 v%s（面板 %s），跨大版本不能恢复：请先升级面板" % (
            man.get("panel_version"), CURRENT_VERSION)
    cfg = Config()
    diff = {
        "panel_port": {"now": cfg.get("port"), "pkg": man.get("panel_port")},
        "panel_bind": {"now": cfg.get("bind", ""), "pkg": man.get("panel_bind", "")},
        "ssh_port": {"now": cfg.get("ssh_port"), "pkg": man.get("ssh_port")},
    }
    present = [e["arc"].split("/")[-1] for e in man.get("files", [])]
    return {"manifest": man, "diff": diff, "files": present,
            "apps": backup_pkg_apps(man),
            "counts_now": backup_counts()}, ""


def backup_ensure_ports(store, cfg):
    """防锁死：保证当前 SSH 端口与面板端口有放行规则（没有就补一条 protected 放行）"""
    added = []
    try:
        ssh_port = int(cfg.get("ssh_port") or SSH_PORT_DEFAULT)
    except (TypeError, ValueError):
        ssh_port = SSH_PORT_DEFAULT
    ports = [("SSH", ssh_port)]
    try:
        if cfg.get("port"):
            ports.append(("面板", int(cfg.get("port"))))
    except (TypeError, ValueError):
        pass
    for label, port in ports:
        if not port or port <= 0:
            continue
        hit = False
        for r in store.rules:
            try:
                if r.get("type") == "port_allow" and int(r.get("port")) == port:
                    hit = True
                    break
            except (TypeError, ValueError):
                continue
        if not hit:
            store.rules.append({
                "id": secrets.token_hex(6), "type": "port_allow", "proto": "tcp",
                "port": port, "comment": "%s端口(恢复时自动补放行)" % label,
                "protected": True, "enabled": True,
            })
            added.append(port)
    if added:
        store.save()
    return added


def backup_restore_work(pkg_name, items, opts=None):
    """长任务体：恢复。items = {恢复项id: True/False}；opts = {snapshot, restart}"""
    opts = dict(opts or {})
    pkg = backup_path(pkg_name)
    if not pkg or not os.path.isfile(pkg):
        return False, "备份包不存在"
    man, err = backup_read_manifest(pkg)
    if err:
        return False, err
    if int(man.get("format", 0) or 0) != BACKUP_FORMAT:
        return False, "备份包格式版本不支持"
    pkg_major = str(man.get("panel_version", "")).split(".")[0]
    if pkg_major and pkg_major != CURRENT_VERSION.split(".")[0]:
        return False, "包来自 v%s，跨大版本不能恢复（请先升级面板）" % man.get("panel_version")
    items = {k: bool(v) for k, v in (items or {}).items()}
    if not any(items.values()):
        return False, "没有勾选任何恢复项"

    steps = []
    snapshot_name = ""
    if opts.get("snapshot", True):
        task_progress("恢复前自动快照...")
        ok, msg = backup_create_work(backup_snapshot_modules(), note="pre-restore 自动快照",
                                     name_prefix="pre-restore-")
        if ok:
            snapshot_name = msg.split("：", 1)[-1].split("（", 1)[0].strip()
            steps.append("已生成恢复前快照：%s" % snapshot_name)
        else:
            steps.append("⚠ 恢复前快照失败：%s" % msg)

    import tempfile
    with tempfile.TemporaryDirectory(prefix="fwrestore-") as tmp:
        task_progress("校验并解包...")
        try:
            with tarfile.open(pkg, "r:gz") as tf:
                members, bad = backup_safe_members(tf)
                if bad:
                    return False, "包内含有不安全条目，已拒绝恢复：%s" % ", ".join(bad[:5])
                tf.extractall(tmp, members=members)
        except (tarfile.TarError, OSError) as e:
            return False, "解包失败：%s" % e
        etc = os.path.join(tmp, "data", "etc")
        cur = Config()
        restored = []

        task_progress("恢复面板设置与记录...")
        # 面板设置（config.json）：端口/绑定除非显式勾选，否则保持当前
        pkg_cfg = _read_json_file(os.path.join(etc, "config.json")) if "settings" in RESTORE_ITEM_FILE else None
        if pkg_cfg and (items.get("settings") or items.get("port")):
            merged = dict(cur.data)
            for k, v in pkg_cfg.items():
                if k in ("port", "bind") and not items.get("port"):
                    continue
                merged[k] = v
            if not items.get("port"):
                merged["port"] = cur.get("port", pkg_cfg.get("port"))
                merged["bind"] = cur.get("bind", pkg_cfg.get("bind", ""))
            _atomic_write_json(CONFIG_FILE, merged)
            restored.append("面板设置" + ("（含端口/绑定）" if items.get("port") else "（端口/绑定保持当前）"))
        # 其余记录文件
        for item, fnames in RESTORE_ITEM_FILE.items():
            if item in ("settings",) or not items.get(item):
                continue
            for fn in fnames:
                p = os.path.join(etc, fn)
                data = _read_json_file(p)
                if data is None:
                    continue
                if fn == "rules.json":
                    if not isinstance(data, list):
                        continue
                    store = RuleStore()
                    store.rules = data
                    store.save()
                    cfg_now = Config()
                    added = backup_ensure_ports(store, cfg_now)
                    nftm = NFTManager(store, cfg_now)
                    ok_apply, msg_apply = nftm.apply()
                    restored.append("防火墙规则 %d 条%s（生效：%s）" % (
                        len(data), ("，补回端口放行 %s" % added) if added else "", msg_apply))
                else:
                    _atomic_write_json(os.path.join(BASE_DIR, fn), data)
                    restored.append(fn)

        if items.get("cert_files"):
            task_progress("恢复证书与私钥...")
            try:
                ok_c, msg_c = restore_cert_files(os.path.join(tmp, "data", "certs"), man)
                restored.append(msg_c if ok_c else ("证书：%s" % msg_c))
                if ok_c and not items.get("nginx") and nginx_available() and not DRY_RUN:
                    ok_rl, msg_rl = reload_nginx()
                    restored.append("证书生效（nginx reload：%s）" % ("成功" if ok_rl else msg_rl))
                elif ok_c and DRY_RUN:
                    restored.append("证书生效（DRY_RUN 跳过 reload）")
            except Exception as e:
                restored.append("证书恢复异常：%s" % e)

        if items.get("site_files"):
            task_progress("恢复站点文件...")
            try:
                ok_s, msg_s = restore_site_files(os.path.join(tmp, "data", "www"), man)
                restored.append(msg_s if ok_s else ("站点文件：%s" % msg_s))
            except Exception as e:
                restored.append("站点文件恢复异常：%s" % e)

        if items.get("app_files"):
            task_progress("恢复应用数据（Docker）...")
            try:
                ok_a, msg_a = restore_app_files(os.path.join(tmp, "data", "apps"), man, opts)
                restored.append(msg_a if ok_a else ("应用数据：%s" % msg_a))
            except Exception as e:
                restored.append("应用数据恢复异常：%s" % e)

        if items.get("nginx"):
            task_progress("按恢复后的记录重新渲染 nginx...")
            try:
                if DRY_RUN:
                    restored.append("nginx 配置重渲染：DRY_RUN 跳过")
                    raise _DryRunSkip()
                ok_ng, msg_ng = apply_all_nginx(ProxyStore(), SiteStore(), Config())
                restored.append("nginx 配置重渲染：%s" % ("成功" if ok_ng else ("失败 " + str(msg_ng))))
            except _DryRunSkip:
                pass
            except Exception as e:
                restored.append("nginx 配置重渲染异常：%s" % e)

        # 收尾自检
        task_progress("收尾自检...")
        checks = []
        try:
            store_now = RuleStore()
            r = subprocess.run(["nft", "list", "table", "inet", "fwpanel"],
                               capture_output=True, text=True, timeout=10)
            checks.append("防火墙表：%s" % ("在" if r.returncode == 0 else "不在"))
        except Exception:
            checks.append("防火墙表：无法检查（无 nft？）")
        if nginx_available():
            try:
                r = subprocess.run(["nginx", "-t"], capture_output=True, text=True, timeout=15)
                checks.append("nginx 配置：%s" % ("校验通过" if r.returncode == 0 else "校验失败"))
            except Exception:
                checks.append("nginx 配置：无法校验")
        cfg_final = Config()
        checks.append("面板端口：%s" % cfg_final.get("port"))

    if opts.get("restart", True) and not DRY_RUN:
        task_progress("面板将在 2 秒后重启以加载恢复的数据...")
        threading.Timer(2.0, restart_service).start()
        tail = "面板约 5 秒后重启完成（页面会自动重连）"
    else:
        tail = "面板未重启：部分改动需重启服务后完全生效"
    msg = ("恢复完成：%s ｜ 快照：%s ｜ 自检：%s ｜ %s"
           % ("、".join(restored) or "无", snapshot_name or "未生成",
              "；".join(checks), tail))
    return True, msg


class _DryRunSkip(Exception):
    """内部信号：DRY_RUN 下跳过会碰系统的步骤"""


def backup_rollback_work(pkg_name):
    """从快照回滚（等价于用该包做一次全量记录恢复，端口仍走护栏）"""
    items = {k: True for k in RESTORE_ITEM_FILE}
    items["nginx"] = True
    items["cert_files"] = True
    items["site_files"] = True
    items["app_files"] = True
    items["port"] = False          # 端口永远走护栏：不覆盖
    return backup_restore_work(pkg_name, items, {"snapshot": False, "restart": True})


def backup_restore_opts(opts):
    """规范化恢复选项（前端来的）：只放行白名单字段，应用目录名一律过形状校验

    restore_apps / wipe_apps 里的非法名字（`..`、路径分隔符等）在这里就被丢掉，
    到 restore_app_files 还会再校验一次（两层）。
    """
    o = dict(opts) if isinstance(opts, dict) else {}

    def _folders(v):
        if not isinstance(v, (list, tuple)):
            return []
        return [s for s in (_app_folder_safe(i) for i in list(v)[:200]) if s]

    return {
        "snapshot": bool(o.get("snapshot", True)),
        "restart": bool(o.get("restart", True)),
        "apps": _folders(o.get("restore_apps")),
        "wipe_apps": _folders(o.get("wipe_apps")),
        "restart_apps": bool(o.get("restart_apps", True)),
    }


def backup_upload_dir():
    d = os.path.join(backup_dir_path(), ".uploads")
    os.makedirs(d, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


def backup_upload_path(uid):
    uid = re.sub(r"[^0-9a-f]", "", str(uid or ""))[:32]
    if len(uid) < 8:
        return ""
    return os.path.join(backup_upload_dir(), uid + ".part")


def backup_upload_finish(uid, name=""):
    """分块上传收尾：校验 → 落成正式包 → 返回 manifest"""
    part = backup_upload_path(uid)
    if not part or not os.path.isfile(part):
        return False, "上传任务不存在或已过期", None
    size = os.path.getsize(part)
    if size <= 0:
        return False, "上传的文件是空的", None
    if size > BACKUP_MAX_BYTES:
        try:
            os.unlink(part)
        except OSError:
            pass
        return False, "文件超过上限（%s）" % _fmt_size(BACKUP_MAX_BYTES), None
    man, err = backup_read_manifest(part)
    if err:
        return False, err, None
    if int(man.get("format", 0) or 0) != BACKUP_FORMAT:
        return False, "不是本面板的备份包（格式版本 %s）" % man.get("format"), None
    host = re.sub(r"[^A-Za-z0-9._-]", "_", str(man.get("hostname") or "host"))[:32] or "host"
    base = backup_name_safe(name) or ("ffwpanel-%s-imported-%s.tar.gz"
                                      % (host, time.strftime("%Y%m%d-%H%M%S")))
    base = base.replace("ffwpanel-", "fwpanel-")
    dst = os.path.join(backup_dir_path(), base)
    if os.path.exists(dst):
        base = base[:-len(".tar.gz")] + "-%s.tar.gz" % secrets.token_hex(3)
        dst = os.path.join(backup_dir_path(), base)
    try:
        os.replace(part, dst)
        os.chmod(dst, 0o600)
        _atomic_write_json(dst + ".json", man)
    except OSError as e:
        return False, "落盘失败：%s" % e, None
    return True, base, man



def repair_stale_jobs():
    """面板启动时修复上次异常退出留下的僵尸状态（v3.1.1）

    背景：sg1 一键部署 WordPress 时机器内存耗尽被重启，面板里那条任务永远显示"执行中"、
    应用记录永远是 deploying —— 用户无法判断到底卡住还是失败。这里启动即判定为「已中断」。"""
    try:
        _tasks_load()
        changed = False
        with _TASKS_LOCK:
            for tid, t in _tasks.items():
                if t.get("status") == "running" and not t.get("done"):
                    t["status"] = "error"
                    t["ok"] = False
                    t["done"] = True
                    t["finished"] = time.time()
                    t["msg"] = "任务被中断（面板或服务器在任务执行期间重启/崩溃）——请重试"
                    t.setdefault("log", []).append(time.strftime("%H:%M:%S ") + "中断：面板启动时发现该任务未完成")
                    changed = True
            if changed:
                _tasks_save()
    except Exception as e:
        log(f"[repair_stale_jobs] 任务修复失败: {e}")
    try:
        store = AppStore()
        n = 0
        for a in store.apps:
            if a.get("status") == "deploying":
                st = app_container_status(a.get("folder", ""))
                note = ("部署被中断（面板/服务器在部署期间重启）。当前容器状态：" + str(st.get("detail", "")) +
                        "。可以点「↻ 重试部署」继续，或卸载重来")
                store.update(a["id"], status="error", error=note)
                n += 1
        if n:
            log(f"[repair_stale_jobs] 标记 {n} 个部署中断的应用")
    except Exception as e:
        log(f"[repair_stale_jobs] 应用状态修复失败: {e}")


def app_compose_file(folder):
    return os.path.join(COMPOSE_BASE, folder, "docker-compose.yml")


def app_db_shell(mysql_bin, args):
    """在 db 容器里执行 mysql 系命令的 sh 片段（兼容 mysql / mariadb 两种官方镜像）

    ⚠ 实机验证（2026-09，ak 上的 mariadb:11）：**mariadb 官方镜像里没有 mysql / mysqladmin /
    mysqldump**，只有 mariadb / mariadb-admin / mariadb-dump —— 直接 `exec mysqldump` 会报
    `sh: 1: exec: mysqldump: not found`，于是：备份时数据库 dump 静默失败（包里没有 database.sql）、
    恢复时 mysqladmin 探测失败白等 30 秒后跳过导入。三个 mysql 模板（WordPress/Typecho/Nextcloud）
    默认 db 镜像都是 mariadb:11，所以这条路径必须两种名字都认。
    （compose 里的健康检查早就做过同样区分，这里是与它对齐。）
    """
    alt = {"mysql": "mariadb", "mysqladmin": "mariadb-admin",
           "mysqldump": "mariadb-dump"}.get(mysql_bin, mysql_bin)
    return ("if command -v %s >/dev/null 2>&1; then exec %s %s; fi; exec %s %s"
            % (mysql_bin, mysql_bin, args, alt, args))


def app_compose_cmd(folder, *args, timeout=300, full=False, stdin_data=None, stdin_file=""):
    """在应用 compose 项目目录执行 docker compose 子命令

    ⚠ full=False 时输出截断到 400 字符，仅用于「给人看的提示」；
    需要解析输出（容器状态 JSON、日志、mysqldump 内容）必须 full=True ——
    否则 JSON 被截断导致状态解析失败、备份 SQL 被砍成半截（实测踩过）。
    stdin_data / stdin_file（v3.3.14）：把内容喂给命令的 stdin（恢复时导入 SQL 用；
    大 SQL 走 stdin_file 流式读取，不占内存）。
    """
    if DRY_RUN:
        return True, "DRY_RUN: docker compose " + " ".join(str(a) for a in args)
    f = app_compose_file(folder)
    if not os.path.isfile(f):
        return False, f"未找到应用容器配置：{f}"
    if not docker_installed():
        return False, "docker 不可用（请先在「Docker」页一键安装）"
    kw = {}
    fh = None
    if stdin_file:
        try:
            fh = open(stdin_file, "rb")
            kw["stdin"] = fh
        except OSError as e:
            return False, "读取导入数据失败：%s" % e
    elif stdin_data is not None:
        kw["input"] = (stdin_data.decode("utf-8", "replace")
                       if isinstance(stdin_data, (bytes, bytearray)) else str(stdin_data))
    try:
        r = subprocess.run(["docker", "compose", "-f", f, *args],
                           capture_output=True, text=True, timeout=timeout, **kw)
    except subprocess.TimeoutExpired:
        return False, "命令超时（%ss）" % timeout
    except Exception as e:
        return False, str(e)[:200]
    finally:
        if fh is not None:
            try:
                fh.close()
            except OSError:
                pass
    out = (r.stdout or r.stderr).strip()
    return r.returncode == 0, out if full else out[:400]


def app_container_status(folder):
    """容器状态：{running: bool, total: int, detail: "app=running db=running"}

    兼容三种输出形态：compose v2 的 NDJSON（一行一对象）、JSON 数组（部分版本）、
    compose v1 的表格文本。"""
    if DRY_RUN:
        return {"running": True, "total": 1, "running_count": 1, "detail": "DRY_RUN"}
    ok, out = app_compose_cmd(folder, "ps", "--format", "json", timeout=30, full=True)
    if not ok:
        return {"running": False, "total": 0, "detail": out[:120] or "未启动"}

    def _one(d):
        name = d.get("Service") or d.get("Name") or d.get("Names") or "?"
        state = str(d.get("State") or d.get("Status") or "").strip().lower()
        health = str(d.get("Health") or "").strip().lower()
        return str(name), state + (("/" + health) if health else "")

    items = []
    txt = out.strip()
    if txt.startswith("["):
        try:
            arr = json.loads(txt)
            items = [_one(x) for x in arr if isinstance(x, dict)]
        except Exception:
            items = []
    if not items:
        for line in txt.splitlines():
            line = line.strip()
            if line.startswith("{"):
                try:
                    items.append(_one(json.loads(line)))
                except Exception:
                    continue
            elif line and not line.upper().startswith("NAME"):
                # compose v1 表格：列位置不稳定，按关键词识别状态（最后一列常常是端口映射）
                parts = line.split()
                if len(parts) >= 3:
                    low = " " + line.lower() + " "
                    if " up " in low or "running" in low:
                        state = "running"
                    elif "exited" in low or "dead" in low:
                        state = "exited"
                    elif "created" in low:
                        state = "created"
                    else:
                        state = "unknown"
                    items.append((parts[0], state))
    total = len(items)
    running = sum(1 for _n, s in items if "running" in s or "up" in s)
    return {"running": total > 0 and running == total, "total": total, "running_count": running,
            "detail": " ".join("%s=%s" % (n, s) for n, s in items) or "未启动"}


def app_write_files(app):
    """生成 .env + docker-compose.yml：compose/.env 落 COMPOSE_BASE/<folder>/（compose 插值需要同目录）"""
    t = app_template(app["template"])
    folder = app["folder"]
    d = app_compose_dir(folder)
    os.makedirs(d, exist_ok=True)
    data_dir = app["data_dir"]
    for sub in app_data_subdirs(app["template"]):
        os.makedirs(os.path.join(data_dir, sub), exist_ok=True)
    ctx = {"port": app["port"], "container_port": t["container_port"], "domain": app.get("domain") or "",
           "data_dir": data_dir, "images": app.get("images") or {},
           "db_pw": app["db_pw"], "db_root_pw": app["db_root_pw"],
           "admin_pw": app.get("admin_pw", ""), "admin_token": app.get("admin_token", ""),
           "bind": "0.0.0.0" if app.get("expose_public") else "127.0.0.1",
           "db_tune": app_db_tune(app["template"], t)}
    compose = app_compose_text(app["template"], ctx)
    env = app_env_text(app["template"], ctx)
    with open(os.path.join(d, "docker-compose.yml"), "w") as f:
        f.write(compose)
    env_path = os.path.join(d, ".env")
    with open(env_path, "w") as f:
        f.write(env)
    os.chmod(env_path, 0o600)
    return True, "配置已写入 " + d


def app_data_subdirs(tpl_id):
    t = app_template(tpl_id) or {}
    if t.get("db") == "sqlite":
        return ("data",)
    if tpl_id == "typecho":
        return ("db", "html", "data")
    return ("db", "html")


def app_url(app):
    """访问地址（有域名走 https，无域名走 IP:端口）"""
    if app.get("domain"):
        return "https://" + app["domain"] + "/"
    ip = get_server_ip() or "服务器IP"
    return "http://%s:%s/" % (ip, app.get("port"))


def app_view(app):
    t = app_template(app["template"]) or {}
    st = app_container_status(app["folder"]) if not DRY_RUN else {"running": False, "total": 0, "detail": "DRY_RUN"}
    cert = site_cert_info({"cert_ref": app.get("domain") or "", "cert_mode": "auto",
                           "domain": app.get("domain") or ""}) if app.get("domain") else {}
    return {**{k: v for k, v in app.items() if k not in ("db_pw", "db_root_pw", "admin_pw", "admin_token")},
            "template_name": t.get("name", app["template"]), "icon": t.get("icon", "📦"),
            "port_ok": not app_port_check(app.get("port"), None, exclude_app=app.get("folder"))[0],
            "container": st, "url": app_url(app), "cert": cert,
            "backups": app_backup_list(app),
            "upload_mb": app.get("upload_mb")}


def app_backup_list(app):
    d = os.path.join(app["data_dir"], "backups")
    out = []
    try:
        for n in sorted(os.listdir(d), reverse=True)[:10]:
            fp = os.path.join(d, n)
            if os.path.isfile(fp):
                out.append({"name": n, "size": os.path.getsize(fp),
                            "time": int(os.path.getmtime(fp))})
    except OSError:
        pass
    return out


def app_backup_work(aid):
    """一键备份：数据库 dump（容器内执行）+ 打包数据目录"""
    app = AppStore().get(aid)
    if not app:
        return False, "应用不存在"
    t = app_template(app["template"]) or {}
    bdir = os.path.join(app["data_dir"], "backups")
    os.makedirs(bdir, exist_ok=True)
    ts = time.strftime("%Y%m%d-%H%M%S")
    staging = os.path.join(bdir, "staging-" + ts)
    os.makedirs(staging, exist_ok=True)
    logs = []
    if t.get("db") == "mysql":
        dump = os.path.join(staging, "database.sql")
        ok, out = app_compose_cmd(app["folder"], "exec", "-T", "db",
                                  "sh", "-c",
                                  app_db_shell("mysqldump",
                                               '-uroot -p"$MYSQL_ROOT_PASSWORD" --all-databases'),
                                  timeout=900, full=True)
        if ok:
            with open(dump, "w") as f:
                f.write(out)
            logs.append("数据库已导出")
        else:
            logs.append("数据库导出失败：" + out[:160])
    # 打包数据目录（排除 backups 自身）
    tar_path = os.path.join(bdir, "backup-%s.tar.gz" % ts)
    try:
        with tarfile.open(tar_path, "w:gz") as tf:
            for sub in app_data_subdirs(app["template"]):
                p = os.path.join(app["data_dir"], sub)
                if os.path.exists(p):
                    tf.add(p, arcname=sub)
            if os.path.isdir(staging):
                for n in os.listdir(staging):
                    tf.add(os.path.join(staging, n), arcname=n)
        size = os.path.getsize(tar_path)
        logs.append("已打包 %s（%.1f MB）" % (os.path.basename(tar_path), size / 1048576))
    except Exception as e:
        return False, "打包失败：" + str(e)[:200]
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    return True, "；".join(logs)


def app_remove(app, purge=False):
    """卸载应用：停容器 → 删容器（compose down）；purge=True 才删数据目录"""
    ok, msg = app_compose_cmd(app["folder"], "down", "--remove-orphans", timeout=300)
    logs = ["容器已停止并移除" if ok else "容器停止失败：" + msg[:160]]
    if purge:
        # 不要用 ignore_errors=True 了事：删失败会被静默吞掉，界面照样宣称"数据目录已删除"，
        # 实测出现过目录仍在却报成功（测试偶发红）。现在失败会重试一次，仍失败就在日志里说实话。
        ddir = app["data_dir"]
        err = ""
        try:
            shutil.rmtree(ddir)
        except Exception as e:
            err = str(e)[:120]
            try:
                shutil.rmtree(ddir, ignore_errors=True)
            except Exception:
                pass
        if os.path.exists(ddir):
            logs.append("数据删除失败（目录仍存在，请手动删除 %s）：%s" % (ddir, err or "未知原因"))
        elif err:
            logs.append("数据目录已删除（首次失败已重试）")
        else:
            logs.append("数据目录已删除")
    else:
        logs.append("数据已保留（%s）" % app["data_dir"])
    # 反代条目联动清理（证书文件保留，避免影响其它引用）
    if app.get("proxy_id"):
        try:
            ps = ProxyStore()
            if ps.get(app["proxy_id"]):
                ps.remove(app["proxy_id"])
                apply_proxies(ps)
                logs.append("反代条目已清理")
        except Exception as e:
            logs.append("反代清理失败：" + str(e)[:120])
    try:
        os.remove(app_compose_file(app["folder"]))
        envf = os.path.join(app_compose_dir(app["folder"]), ".env")
        if os.path.exists(envf):
            os.remove(envf)
        os.rmdir(app_compose_dir(app["folder"]))
    except OSError:
        pass
    return True, "；".join(logs)


def app_deploy_work(aid):
    """部署长任务：写配置 → 起容器 → 等健康 → 建反代 → 放行端口 → 签证书"""
    store = AppStore()
    app = store.get(aid)
    if not app:
        return False, "应用记录不存在"
    t = app_template(app["template"]) or {}
    logs = []
    name = app.get("name") or t.get("name") or app["template"]
    task_progress(f"{name}：正在生成配置…", "生成 compose 与 .env")
    # 1) 写配置
    ok, msg = app_write_files(app)
    if not ok:
        return False, msg
    logs.append("配置已生成")
    # 2) 起容器（首次会拉镜像，可能十几分钟；up 本身就会先 pull）
    task_progress(f"{name}：正在拉取镜像并启动容器…（首次可能要 5-20 分钟，页面可以关掉稍后再看）",
                  "docker compose up -d 开始（含镜像拉取）")
    ok, out = app_compose_cmd(app["folder"], "up", "-d", timeout=1800, full=True)
    if not ok:
        tail = (out or "").strip().splitlines()[-6:]
        store.update(aid, status="error", deploy_log=logs + ["容器启动失败", *tail[-4:]],
                     error="容器启动失败：" + " | ".join(t.strip() for t in tail)[:400])
        return False, "容器启动失败：" + " | ".join(t.strip() for t in tail)[:300]
    logs.append("容器已启动")
    # 3) 等健康（最多 240 秒；容器没起来不算部署失败，后续步骤继续，日志里写明）
    st = app_container_status(app["folder"])
    if not DRY_RUN and not st.get("running"):
        deadline = time.time() + 300
        waited = 0
        while time.time() < deadline:
            st = app_container_status(app["folder"])
            if st.get("running"):
                break
            waited += 5
            task_progress(f"{name}：等待容器就绪… 已等 {waited} 秒（{st.get('detail', '')[:60]}）",
                          "容器状态：" + str(st.get("detail", ""))[:120] if waited % 30 == 0 else "")
            time.sleep(5)
    logs.append("容器状态：" + str(st.get("detail", ""))[:120])
    # 4) 有域名 → 建反代 + 放行 80/443（+ 签证书）
    domain = (app.get("domain") or "").strip()
    if domain:
        task_progress(f"{name}：正在创建反向代理…", f"域名 {domain} → 127.0.0.1:{app['port']}")
        ps = ProxyStore()
        entry = ps.get(app["proxy_id"]) if app.get("proxy_id") else None
        if not entry:
            entry = ps.add({"domain": domain, "target_host": "127.0.0.1", "target_port": app["port"],
                            "scheme": "http", "websocket": bool(t.get("websocket")),
                            "hsts": False, "block_ip": True, "ssl": True, "cert_ref": domain,
                            "client_max_body_size": _norm_upload_mb(app.get("upload_mb")),
                            "note": "应用：%s" % (app.get("name") or t.get("name"))})
            store.update(aid, proxy_id=entry.get("id"))
            logs.append("反代已创建（%s → 127.0.0.1:%s）" % (domain, app["port"]))
        try:
            # 反代入口端口放行（严格模式必需；幂等补齐 80/443）
            rst = RuleStore()
            changed = False
            for _port, _c in ((80, "反代:HTTP"), (443, "反代:HTTPS")):
                if not any(r.get("type") == "port_allow" and r.get("port") == _port for r in rst.rules):
                    rst.add({"type": "port_allow", "proto": "tcp", "port": _port, "comment": _c})
                    changed = True
            if changed:
                NFTManager(rst, Config()).apply()
        except Exception:
            pass
        okp, msgp = apply_all_nginx(ProxyStore(), SiteStore(), None)
        logs.append("nginx：" + msgp[:100])
        # 5) 证书：DNS 预检 → 后台签发（失败不回滚部署，仅提示）
        task_progress(f"{name}：正在检查域名解析并申请证书…", "DNS 预检 + HTTP-01 签发")
        # ⚠ 这里传的必须是「本应用自己要签的域名」，不能当 cert_ref 传进去 ——
        # site_dns_precheck 见到 cert_ref 非空会直接放行（那是「引用别人已签好的证书」的语义），
        # 结果预检形同虚设：域名没解析到本机也照签，白等一次注定失败的 HTTP-01，
        # 还把失败原因说成「检查云厂商安全组/80 是否被占用」（ak 实机 2026-09-18 实测）。
        okdns, why = site_dns_precheck(domain)
        if okdns:
            okc, msgc = issue_cert(domain, str(Config().get("acme_email", "") or ""))
            logs.append("证书：" + msgc[:140])
            if okc:
                cert_record(domain, email=str(Config().get("acme_email", "") or ""),
                            method="http", provider="certbot", source="app")
                apply_all_nginx(ProxyStore(), SiteStore(), None)
        else:
            logs.append("证书跳过：" + why[:140])
    else:
        # 无域名：默认只绑 127.0.0.1（本机/内网可用）；勾选 expose_public 才放行公网
        if app.get("expose_public"):
            try:
                rst = RuleStore()
                if not any(r.get("type") == "port_allow" and r.get("port") == app["port"] for r in rst.rules):
                    rst.add({"type": "port_allow", "proto": "tcp", "port": app["port"],
                             "comment": "应用:%s" % (app.get("name") or t.get("name"))})
                    rs = dict(rst.rules)   # RuleStore.add 已落盘
                    NFTManager(rst, Config()).apply()
                logs.append("已放行公网端口 %s" % app["port"])
            except Exception as e:
                logs.append("放行端口失败：" + str(e)[:120])
        else:
            logs.append("未绑定域名：仅 127.0.0.1:%s 可访问（未暴露公网）" % app["port"])
    store.update(aid, status="ready", deployed=int(time.time()), deploy_log=logs[-8:], error="")
    return True, "部署完成：" + "；".join(logs[-4:])


# ------------------------------- 网站（站点管理，v3.0.0） -------------------------------
# 设计要点（三条约束，改动前必读）：
# 1) 反代站不复制数据：网站列表 = sites.json(静态站/端口站) ∪ proxies.json(反代站)，
#    反代记录只有一份真相，站点模块只做视图合并，避免两边不同步
# 2) nginx 配置只有一个渲染出口 apply_all_nginx()：旧的 apply_proxies 收敛为它的包装，
#    否则两套渲染互相覆盖/误删（旧实现就踩过）
# 3) 站点配置前缀 fwsite-，与反代 fwpanel- 分开：万一从 v3 退回 v2，v2 的清理循环
#    只认 fwpanel-<12位hex>.conf，不会删掉站点配置（网站不会瞬间全 404）
SITES_FILE = os.path.join(BASE_DIR, "sites.json")
PROXY_CONF_PREFIX = "fwpanel-"
SITE_CONF_PREFIX = "fwsite-"
DEFAULT_SITE_ROOT = "/var/www"
# ⚠ 清理失效配置必须按「12 位小写十六进制 id」校验形状：
# id = secrets.token_hex(6)。旧实现只判断前缀 fwpanel-，于是兜底守卫配置
# fwpanel-default.conf（id 段是 "default"）每次写完后立刻被当过期配置删掉 ——
# default_server 444 / 443 ssl_reject_handshake 守卫实际从未生效（2026-09-10 实测确认）
CONF_ID_RE = re.compile(r"^[0-9a-f]{12}$")
SITE_TYPES = ("static", "port")
# 站点目录禁放区（防误操作毁系统 / 面板自身数据）
SITE_FORBIDDEN_ROOTS = ("/", "/etc", "/root", "/boot", "/proc", "/sys", "/dev", "/run",
                        "/usr", "/bin", "/sbin", "/lib", "/var/log", "/var/lib", "/tmp")
SITE_DEFAULT_INDEX = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
 body {{ margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center;
         font-family:-apple-system,"Segoe UI","Microsoft YaHei",sans-serif;
         background:#12141a; color:#e8eaee; }}
 .box {{ text-align:center; padding:48px 36px; border:1px solid #262a33; border-radius:12px; background:#171a21; }}
 h1 {{ font-size:20px; font-weight:600; margin:0 0 12px; }}
 p {{ margin:6px 0 0; color:#98a2b3; font-size:13px; }}
</style>
</head>
<body>
<div class="box">
  <h1>{title}</h1>
  <p>站点已创建，把网站文件放进本目录（入口 index.html）即可访问</p>
  <p>生成自 FW-Panel2 网站模块</p>
</div>
</body>
</html>
"""


def site_root_base(cfg=None):
    """站点根目录：优先 config.json 的 site_root（「网站」设置可改），默认 /var/www"""
    base = ""
    if cfg is not None:
        try:
            base = str(cfg.get("site_root", "") or "")
        except Exception:
            base = ""
    if not base:
        try:
            base = str(Config().get("site_root", "") or "")
        except Exception:
            base = ""
    base = (base or DEFAULT_SITE_ROOT).strip().rstrip("/")
    if not base.startswith("/"):
        base = DEFAULT_SITE_ROOT
    return base or DEFAULT_SITE_ROOT


def site_root_ok(path):
    """站点目录是否允许：绝对路径 + 不在禁放区 + 不落在面板数据/ACME/证书/nginx 目录内"""
    if not path or not os.path.isabs(path):
        return False
    p = os.path.normpath(path)
    if p in SITE_FORBIDDEN_ROOTS:
        return False
    for f in SITE_FORBIDDEN_ROOTS:
        if f != "/" and p.startswith(f.rstrip("/") + "/"):
            return False
    for f in (BASE_DIR, ACME_WEBROOT, LE_LIVE, "/etc/nginx"):
        f = str(f).rstrip("/")
        if f and (p == f or p.startswith(f + "/")):
            return False
    return True


def site_conf_name(sid):
    return f"{SITE_CONF_PREFIX}{sid}.conf"


def proxy_conf_name(pid):
    return f"{PROXY_CONF_PREFIX}{pid}.conf"


class SiteStore:
    """站点清单（静态站 / 无域名端口站）持久化；反代站不入此表（视图合并 proxies.json）"""

    def __init__(self):
        self.sites = self._load()

    def _load(self):
        try:
            with open(SITES_FILE) as f:
                data = json.load(f)
                return data if isinstance(data, list) else []
        except Exception:
            return []

    def save(self):
        os.makedirs(BASE_DIR, exist_ok=True)
        tmp = SITES_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.sites, f, indent=2, ensure_ascii=False)
        os.chmod(tmp, 0o600)
        os.replace(tmp, SITES_FILE)

    def get(self, sid):
        for s in self.sites:
            if s.get("id") == sid:
                return s
        return None

    def add(self, s):
        s = dict(s)
        s["id"] = secrets.token_hex(6)
        s.setdefault("enabled", True)
        s["created"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.sites.append(s)
        self.save()
        return s

    def update(self, sid, changes):
        s = self.get(sid)
        if not s:
            return None
        s.update(changes)
        self.save()
        return s

    def remove(self, sid):
        if not self.get(sid):
            return False
        self.sites = [x for x in self.sites if x.get("id") != sid]
        self.save()
        return True


def site_port_busy(port):
    """端口在本机是否已被监听（独立函数便于测试替换；端口站的守卫用）"""
    try:
        return bool(port_in_use_py(int(port)))
    except (TypeError, ValueError):
        return False


def site_validate(data, pstore, sstore, cfg, exclude_id=None):
    """校验并归一化站点配置 → (site_dict, error)"""
    t = str(data.get("type", "static")).strip().lower()
    if t not in SITE_TYPES:
        return None, "站点类型必须是 static（静态站）或 port（无域名端口站）"
    cert_mode = str(data.get("cert_mode", "none")).strip().lower()
    if cert_mode not in ("auto", "none"):
        return None, "证书模式必须是 auto（自动签发）或 none（暂不签）"
    domain = str(data.get("domain", "")).strip().lower()
    port = 0
    panel_port = int(cfg.get("port", 0) or 0)
    ssh_port = int(cfg.get("ssh_port", 0) or 0)
    if t == "static":
        if not domain:
            return None, "域名不能为空（没有域名请选「无域名端口站」）"
        if not re.fullmatch(r"[a-zA-Z0-9.*_-]+", domain):
            return None, "域名格式无效（支持 example.com 或 *.example.com）"
        if domain.startswith("*.") and cert_mode == "auto":
            return None, "泛域名无法用 HTTP-01 自动签发：请先在证书模块用 DNS 验证申请，再在本站点引用"
        for p in pstore.proxies:
            if (p.get("domain") or "").lower() != domain:
                continue
            if p.get("target_port") == panel_port:
                return None, "该域名是面板自身的访问域名，网站模块不可占用（防面板失联）"
            return None, f"域名 {domain} 已在「反向代理」中使用（网站列表里已显示为反代站），请到反代模块管理"
        for s in sstore.sites:
            if s.get("domain") == domain and s.get("id") != exclude_id:
                return None, f"域名 {domain} 已被其它站点占用"
    else:
        try:
            port = int(data.get("port", 0))
        except (TypeError, ValueError):
            return None, "监听端口必须是数字"
        if not (1024 <= port <= 65535):
            return None, "监听端口范围 1024-65535（1024 以下为系统保留）"
        if port == panel_port:
            return None, "该端口是面板自身端口，不能占用"
        if port == ssh_port:
            return None, "该端口是 SSH 保护端口，不能占用"
        for s in sstore.sites:
            if (s.get("type") == "port" and int(s.get("port", 0) or 0) == port
                    and s.get("id") != exclude_id):
                return None, f"端口 {port} 已被其它站点占用"
        # ⚠ ak 实机发现（2026-09-18）：原来只挡面板/SSH/其它站点端口，没挡「已被应用或反代目标占用」
        # 以及「本机已被别的服务监听」的端口 → 用户能在 8080（WordPress）上建端口站，
        # nginx 去 bind 0.0.0.0:8080 与 docker-proxy 冲突 → reload 失败，站点白建还说不清原因。
        for a in AppStore().apps:
            if int(a.get("port") or 0) == port:
                return None, "端口 %d 已被应用「%s」占用，不能给站点用" % (port, a.get("name") or a.get("folder"))
        for p in pstore.proxies:
            if int(p.get("target_port") or 0) == port:
                return None, "端口 %d 已被反向代理「%s」的回源目标占用" % (port, p.get("domain") or "")
        own_port = 0
        if exclude_id:
            for s in sstore.sites:
                if s.get("id") == exclude_id and s.get("type") == "port":
                    own_port = int(s.get("port", 0) or 0)
        if port != own_port and site_port_busy(port):
            return None, "端口 %d 在本机已被占用（先停掉占用它的服务，或换一个端口）" % port
    root = str(data.get("root", "")).strip()
    if not root:
        root = os.path.join(site_root_base(cfg),
                            domain if t == "static" else f"port-{port}")
    root = os.path.normpath(root)
    if not os.path.isabs(root):
        return None, "站点目录必须是绝对路径"
    if not site_root_ok(root):
        return None, f"站点目录不合法或属于受保护路径：{root}"
    site = {
        "domain": domain,
        "type": t,
        "root": root,
        "cert_mode": cert_mode,
        "cert_ref": str(data.get("cert_ref", "") or "").strip().lower(),
        "force_https": bool(data.get("force_https")),
        "block_ip": bool(data.get("block_ip", True)),
        "note": str(data.get("note", "") or "").strip()[:120],
        "enabled": bool(data.get("enabled", True)),
        "client_max_body_size": _norm_upload_mb(data.get("client_max_body_size")),
    }
    if t == "port":
        site["port"] = port
    return site, None


def site_prepare_dir(site):
    """创建站点目录 + 默认首页；root 运行时把属主交给 www-data（网站可写、面板可管）"""
    root = site["root"]
    created = not os.path.isdir(root)
    os.makedirs(root, exist_ok=True)
    idx = os.path.join(root, "index.html")
    if not os.path.exists(idx):
        title = site.get("domain") or ("端口 " + str(site.get("port", "")))
        with open(idx, "w") as f:
            f.write(SITE_DEFAULT_INDEX.format(title=title))
    if os.geteuid() == 0:
        try:
            import pwd
            u = pwd.getpwnam("www-data")
            for pth, mode in ((root, 0o755), (idx, 0o644)):
                os.chown(pth, u.pw_uid, u.pw_gid)
                os.chmod(pth, mode)
        except Exception:
            pass
    return created


def site_cert_info(site):
    """站点证书状态：{on, ref, days}（days=None = 无证书或读不出到期时间）"""
    domain = site.get("domain") or ""
    if not domain or site.get("cert_mode") != "auto":
        return {"on": False, "ref": "", "days": None}
    ref = (site.get("cert_ref") or domain).strip()
    on, fc, key = _proxy_cert(domain, site.get("cert_ref"))
    days = None
    ts = cert_status(ref)
    if ts:
        try:
            days = int((int(ts) - time.time()) // 86400)
        except Exception:
            days = None
    return {"on": bool(on), "ref": ref if on else "", "days": days}


def site_cert_ready(s):
    """站点证书是否已就绪（无需签发）：cert_mode=auto 且引用/自身的证书文件已存在。
    v3.0.1：引用已有证书（cert_ref）时不再重复签发——旧实现只要 cert_mode=auto 就发起签发，
    白白消耗 Let's Encrypt 配额（实测：引用泛域名证书的站点又被单独签了一张）。"""
    if not s or s.get("cert_mode") != "auto":
        return False
    return bool(site_cert_info(s).get("on"))


def site_view(s):
    """站点 → 前端视图（补访问地址与证书状态）"""
    v = dict(s)
    ci = site_cert_info(s)
    domain = s.get("domain") or ""
    if domain:
        url = f"https://{domain}" if ci["on"] else f"http://{domain}"
    else:
        ip = get_server_ip() or "服务器IP"
        url = f"http://{ip}:{s.get('port')}"
    v.update({"source": "site", "url": url, "cert": ci, "label": "静态站" if s.get("type") == "static" else "端口站"})
    return v


def proxy_site_view(p):
    """反代记录 → 网站视图（只读展示 + 跳转反代模块管理，不复制数据）"""
    domain = p.get("domain") or ""
    on, fc, key = _proxy_cert(domain, p.get("cert_ref"))
    days = None
    ts = cert_status((p.get("cert_ref") or domain).strip())
    if ts:
        try:
            days = int((int(ts) - time.time()) // 86400)
        except Exception:
            days = None
    upstream = f"{p.get('scheme', 'http')}://{p.get('target_host')}:{p.get('target_port')}"
    return {
        "id": "p_" + str(p.get("id")),
        "proxy_id": p.get("id"),
        "source": "proxy",
        "label": "反代站",
        "type": "proxy",
        "domain": domain,
        "root": "",
        "upstream": upstream,
        "cert": {"on": bool(on), "ref": (p.get("cert_ref") or domain) if on else "", "days": days},
        "url": f"https://{domain}" if on else f"http://{domain}",
        "enabled": bool(p.get("enabled", True)),
        "note": "",
        "created": "",
    }


SITE_EDIT_MAX_BYTES = 2 * 1024 * 1024        # 在线编辑上限 2MB
SITE_UPLOAD_MAX_BYTES = 32 * 1024 * 1024     # 单文件上传上限 32MB
SITE_UNZIP_MAX_BYTES = 512 * 1024 * 1024     # 解压后总量上限 512MB（防 zip 炸弹）
SITE_LOG_TAIL_BYTES = 256 * 1024             # 日志只读尾部（避免大文件全量进内存）
# 允许在线编辑的文本类扩展名（白名单：其余一律只给下载，不给编辑）
SITE_TEXT_EXT = {
    ".html", ".htm", ".xhtml", ".css", ".js", ".mjs", ".json", ".txt", ".md", ".markdown",
    ".xml", ".yml", ".yaml", ".toml", ".ini", ".conf", ".cfg", ".env", ".php", ".py", ".sh",
    ".sql", ".csv", ".tsv", ".log", ".svg", ".vue", ".ts", ".jsx", ".tsx", ".htaccess",
}
SITE_TEXT_NAMES = {"CNAME", "README", "LICENSE", "robots.txt", "sitemap.xml", ".htaccess"}

_ACCESS_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<t>[^\]]+)\] "(?P<req>[^"]*)" (?P<status>\d{3}) (?P<size>\S+)')


def site_log_name(site):
    """站点日志文件名（与 render_site_conf 生成的一致：域名安全化，端口站用 site-<id>）"""
    domain = (site.get("domain") or "").strip()
    return re.sub(r"[^A-Za-z0-9._-]", "_", domain) if domain else f"site-{site.get('id', 'x')}"


def site_log_paths(site):
    """站点日志路径（access, error）"""
    name = site_log_name(site)
    return (f"/var/log/nginx/{name}.access.log", f"/var/log/nginx/{name}.error.log")


def site_available_certs():
    """可引用的已签发证书（LE_LIVE 下的目录）→ [{ref, days}]"""
    out = []
    try:
        for name in sorted(os.listdir(LE_LIVE)):
            if os.path.isfile(os.path.join(LE_LIVE, name, "fullchain.pem")):
                days = None
                ts = cert_status(name)
                if ts:
                    try:
                        days = int((int(ts) - time.time()) // 86400)
                    except Exception:
                        days = None
                out.append({"ref": name, "days": days})
    except Exception:
        pass
    return out


def site_dns_precheck(domain, cert_ref=""):
    """签发前预检域名是否已解析到本机 —— 避免白等一次注定失败的签发。
    返回 (ok, msg)。引用已有证书/取不到公网 IP/查询异常时一律放行（交给 ACME 结果说话）"""
    if cert_ref or not domain:
        return True, ""
    try:
        server_ip = get_server_ip()
    except Exception:
        server_ip = None
    if not server_ip:
        return True, ""
    try:
        ips = {info[4][0] for info in socket.getaddrinfo(domain, None)}
    except Exception as e:
        return False, (f"域名 {domain} 解析失败（{e}）：请先把 A 记录指向 {server_ip} 再试，"
                       f"或在向导里选「暂不签证书」先用 HTTP 跑起来")
    if server_ip not in ips:
        got = ", ".join(sorted(ips)[:3]) or "无"
        return False, (f"域名 {domain} 当前解析到 {got}，本机公网 IP 是 {server_ip}："
                       f"DNS 未指向本机，签发必然失败。请先改 DNS，或选「暂不签证书」")
    return True, ""


def site_issue_cert(sid):
    """后台任务体：给站点申请证书（HTTP-01）→ 成功后重新渲染 nginx。返回 (ok, msg)"""
    sstore = SiteStore()
    s = sstore.get(sid)
    if not s:
        return False, "站点已不存在"
    domain = (s.get("domain") or "").strip()
    if not domain:
        return False, "端口站（无域名）不需要证书"
    try:
        email = str(Config().get("acme_email", "") or "")
    except Exception:
        email = ""
    ok, msg = issue_cert(domain, email)
    if not ok:
        return False, msg
    ok2, msg2 = apply_all_nginx(ProxyStore(), SiteStore(), None)
    if not ok2:
        return False, f"证书已签发，但 nginx 重载失败：{msg2}"
    # v3.0.5：登记到独立证书记录，否则证书在「已申请证书」列表里看不到、无法管理
    try:
        cert_record(domain, email=email, method="http", provider="certbot", source="site")
    except Exception as e:
        log(f"[v3.0.5] 站点证书登记失败（不影响站点使用）: {e}")
    return True, f"证书已签发并启用 HTTPS（{msg2}）"


def site_open_ports(store, site):
    """建站放行入口端口（严格模式必需）→ 返回新放行的端口列表。
    静态站：80 必放（ACME HTTP-01 要用），有证书时加 443；端口站：放行自定义端口"""
    ports = []
    if site.get("type") == "static":
        ports = [80]
        if site_cert_info(site)["on"] or site.get("force_https"):
            ports.append(443)
    else:
        p = int(site.get("port", 0) or 0)
        if p:
            ports = [p]
    changed = []
    for p in ports:
        if any(r.get("type") == "port_allow" and r.get("port") == p for r in store.rules):
            continue
        comment = {80: "网站:HTTP", 443: "网站:HTTPS"}.get(p, "网站:自定义端口")
        store.add({"type": "port_allow", "proto": "tcp", "port": p, "comment": comment})
        changed.append(p)
    if changed:
        store.save()
    return changed


def site_close_ports(store, site):
    """删除站点时回收它专属的放行规则（80/443 保留——证书续期与反代可能还要用）"""
    if site.get("type") != "port":
        return []
    p = int(site.get("port", 0) or 0)
    if not p:
        return []
    keep = [r for r in store.rules
            if not (r.get("type") == "port_allow" and r.get("port") == p
                    and r.get("comment") == "网站:自定义端口")]
    removed = len(store.rules) - len(keep)
    if removed:
        store.rules = keep
        store.save()
    return [p] if removed else []


def site_resolve_path(site, rel):
    """站点内路径解析（路径穿越防护）：realpath 归一后必须落在站点根目录内。
    rel 为空 = 站点根。返回 (abs_path, err)"""
    root = os.path.realpath(site["root"])
    rel = (rel or "").strip().replace("\\", "/")
    if rel.startswith("/"):
        return None, "请使用站点内的相对路径"
    rel = rel.lstrip("/")
    if "\x00" in rel:
        return None, "非法路径"
    p = os.path.realpath(os.path.join(root, rel))
    if p != root and not p.startswith(root + os.sep):
        return None, "路径越界：只允许操作站点目录内的文件"
    return p, None


def site_editable(name, size=0):
    """是否允许在线编辑（文本白名单 + 体积上限）"""
    if size and size > SITE_EDIT_MAX_BYTES:
        return False
    if name in SITE_TEXT_NAMES:
        return True
    return os.path.splitext(name)[1].lower() in SITE_TEXT_EXT


def site_file_list(site, rel=""):
    """列目录 → {path, abs, items[]}；符号链接只展示不跟随（点进去会被 realpath 校验挡住）"""
    d, err = site_resolve_path(site, rel)
    if err:
        return None, err
    if not os.path.isdir(d):
        return None, "目录不存在"
    items = []
    for name in os.listdir(d):
        fp = os.path.join(d, name)
        try:
            st = os.lstat(fp)
            is_link = os.path.islink(fp)
            is_dir = os.path.isdir(fp) and not is_link
            items.append({
                "name": name,
                "dir": is_dir,
                "link": is_link,
                "size": 0 if is_dir else st.st_size,
                "mtime": int(st.st_mtime),
                "mode": oct(st.st_mode & 0o777)[2:],
                "editable": (not is_dir) and (not is_link) and site_editable(name, st.st_size),
            })
        except OSError:
            continue
    items.sort(key=lambda x: (not x["dir"], x["name"].lower()))
    return {"path": (rel or "").strip().strip("/"), "abs": d, "items": items}, None


def site_chown_www(p, mode=None):
    """把站点内的文件/目录属主交给 www-data（root 运行时），确保 nginx 可读"""
    if os.geteuid() != 0:
        return
    try:
        import pwd
        u = pwd.getpwnam("www-data")
        os.chown(p, u.pw_uid, u.pw_gid)
        if mode:
            os.chmod(p, mode)
    except Exception:
        pass


def site_write_file(site, rel, content, overwrite=True):
    """写入/新建站点内文件（限文本白名单 + 2MB）"""
    if not isinstance(content, str):
        return False, "内容格式错误"
    if len(content.encode("utf-8", "replace")) > SITE_EDIT_MAX_BYTES:
        return False, f"内容超过 {SITE_EDIT_MAX_BYTES // 1024 // 1024}MB 上限"
    name = os.path.basename((rel or "").replace("\\", "/").rstrip("/"))
    if not name:
        return False, "请指定文件名"
    if not site_editable(name):
        return False, "该类型文件不支持在线编辑（可在文件列表里下载后修改再上传）"
    p, err = site_resolve_path(site, rel)
    if err:
        return False, err
    if os.path.isdir(p):
        return False, "目标是目录"
    if os.path.islink(p):
        return False, "拒绝写入符号链接（防逃逸）"
    if not overwrite and os.path.exists(p):
        return False, "文件已存在"
    parent = os.path.dirname(p)
    if not os.path.isdir(parent):
        return False, "上级目录不存在"
    try:
        with open(p, "w", encoding="utf-8") as f:
            f.write(content)
        site_chown_www(p, 0o644)
    except OSError as e:
        return False, f"写入失败: {e}"
    return True, f"已保存 {name}"


def site_mkdir(site, rel):
    p, err = site_resolve_path(site, rel)
    if err:
        return False, err
    if os.path.exists(p):
        return False, "同名文件/目录已存在"
    try:
        os.makedirs(p)
        site_chown_www(p, 0o755)
    except OSError as e:
        return False, f"创建目录失败: {e}"
    return True, "目录已创建"


def site_delete_path(site, rel, recursive=False):
    """删除站点内文件/目录；站点根目录禁止删除"""
    p, err = site_resolve_path(site, rel)
    if err:
        return False, err
    root = os.path.realpath(site["root"])
    if p == root:
        return False, "站点根目录不能删除"
    if not os.path.exists(p) and not os.path.islink(p):
        return False, "文件不存在"
    try:
        if os.path.islink(p) or os.path.isfile(p):
            os.remove(p)
        elif recursive:
            shutil.rmtree(p)
        else:
            os.rmdir(p)
    except OSError as e:
        return False, f"删除失败: {e}（目录非空需勾选递归删除）"
    return True, f"已删除 {os.path.basename(p)}"


def site_rename(site, rel, new_name):
    """重命名站点内文件/目录"""
    src, err = site_resolve_path(site, rel)
    if err:
        return False, err
    new_name = (new_name or "").strip().replace("\\", "/")
    if not new_name or "/" in new_name or new_name in (".", ".."):
        return False, "新名称不合法（只能是文件名）"
    if os.path.realpath(site["root"]) == src:
        return False, "站点根目录不能重命名"
    dst = os.path.join(os.path.dirname(src), new_name)
    if not os.path.realpath(dst).startswith(os.path.realpath(site["root"]) + os.sep):
        return False, "路径越界"
    if os.path.exists(dst):
        return False, "目标名称已存在"
    try:
        os.rename(src, dst)
    except OSError as e:
        return False, f"重命名失败: {e}"
    return True, f"已重命名为 {new_name}"


def site_chmod(site, rel, mode):
    """改权限（仅站点目录内；mode 形如 644 / 755）"""
    p, err = site_resolve_path(site, rel)
    if err:
        return False, err
    m = str(mode or "").strip()
    if not re.fullmatch(r"[0-7]{3,4}", m):
        return False, "权限格式无效（如 644 / 755）"
    try:
        os.chmod(p, int(m, 8))
    except OSError as e:
        return False, f"修改权限失败: {e}"
    return True, f"权限已改为 {m}"


def site_unzip(site, rel):
    """解压站点内 zip（防护：条目路径必须在站点目录内、拒绝符号链接、限制解压后总量）"""
    import zipfile
    p, err = site_resolve_path(site, rel)
    if err:
        return False, err
    if not os.path.isfile(p) or not p.lower().endswith(".zip"):
        return False, "请选择一个 .zip 文件"
    root = os.path.realpath(site["root"])
    dest = os.path.dirname(p)
    try:
        with zipfile.ZipFile(p) as zf:
            total = 0
            entries = []
            for info in zf.infolist():
                name = info.filename
                if name.startswith("/") or ".." in name.replace("\\", "/").split("/"):
                    return False, f"压缩包内含非法路径条目：{name}"
                total += info.file_size
                if total > SITE_UNZIP_MAX_BYTES:
                    return False, f"解压后总量超过 {SITE_UNZIP_MAX_BYTES // 1024 // 1024}MB 上限"
                target = os.path.realpath(os.path.join(dest, name))
                if target != dest and not target.startswith(dest + os.sep):
                    return False, f"条目超出站点目录：{name}"
                entries.append((info, target))
            for info, target in entries:
                if info.is_dir():
                    os.makedirs(target, exist_ok=True)
                    continue
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with zf.open(info) as src, open(target, "wb") as out:
                    shutil.copyfileobj(src, out)
                site_chown_www(target, 0o644)
    except zipfile.BadZipFile:
        return False, "不是有效的 zip 文件"
    except OSError as e:
        return False, f"解压失败: {e}"
    return True, "解压完成"


def site_read_file(site, rel):
    """读取站点内文本文件（在线编辑用）"""
    p, err = site_resolve_path(site, rel)
    if err:
        return None, err
    if os.path.isdir(p):
        return None, "目标是目录，不是文件"
    if not os.path.isfile(p) or os.path.islink(p):
        return None, "文件不存在"
    try:
        size = os.path.getsize(p)
    except OSError as e:
        return None, f"读取失败: {e}"
    if not site_editable(os.path.basename(p), size):
        return None, "该类型/大小不支持在线编辑"
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            return f.read(), None
    except OSError as e:
        return None, f"读取失败: {e}"


def site_tail_log(site, kind="access", lines=200):
    """读取站点日志尾部（只读尾部 256KB，避免大文件全量进内存）"""
    ap, ep = site_log_paths(site)
    path = ap if kind == "access" else ep
    lines = max(1, min(int(lines or 200), 5000))
    for cand in (path, path + ".1"):
        if not os.path.isfile(cand):
            continue
        try:
            size = os.path.getsize(cand)
            with open(cand, "rb") as f:
                if size > SITE_LOG_TAIL_BYTES:
                    f.seek(size - SITE_LOG_TAIL_BYTES)
                    f.readline()          # 丢掉可能被截断的半行
                data = f.read().decode("utf-8", "replace")
        except OSError as e:
            return None, f"读取日志失败: {e}"
        rows = [ln for ln in data.splitlines() if ln.strip()]
        return {"kind": kind, "file": cand, "lines": rows[-lines:], "rotated": cand.endswith(".1")}, None
    return {"kind": kind, "file": path, "lines": [], "rotated": False}, None


def site_stats(site, days=7):
    """解析站点 access.log → 今日/昨日/近 N 天 PV、UV（IP 去重）、Top URL、状态码分布"""
    import collections
    ap, _ = site_log_paths(site)
    days = max(1, min(int(days or 7), 30))
    today = datetime.date.today()
    day_keys = [(today - datetime.timedelta(days=i)).strftime("%d/%b/%Y") for i in range(days)]
    pv = {k: 0 for k in day_keys}
    ipset = {k: set() for k in day_keys}
    urls = collections.Counter()
    codes = collections.Counter()
    total_lines = 0
    max_lines = 200000                     # 单次解析上限，防超大日志拖死面板
    files = [ap]
    for i in range(1, 4):                  # 兼容 logrotate
        cand = f"{ap}.{i}"
        if os.path.isfile(cand):
            files.append(cand)
    for path in reversed(files):           # 老的轮转文件先看
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    total_lines += 1
                    if total_lines > max_lines:
                        break
                    m = _ACCESS_RE.match(line)
                    if not m:
                        continue
                    ts = m.group("t").split(":")[0]      # dd/Mon/yyyy
                    if ts not in pv:
                        continue
                    ip = m.group("ip")
                    pv[ts] += 1
                    ipset[ts].add(ip)
                    req = m.group("req").split(" ")
                    if len(req) >= 2:
                        urls[req[1][:120]] += 1
                    codes[m.group("status")] += 1
        except OSError:
            continue
        if total_lines > max_lines:
            break
    d_today = today.strftime("%d/%b/%Y")
    d_yest = (today - datetime.timedelta(days=1)).strftime("%d/%b/%Y")
    return {
        "today": {"pv": pv.get(d_today, 0), "uv": len(ipset.get(d_today, ()))},
        "yesterday": {"pv": pv.get(d_yest, 0), "uv": len(ipset.get(d_yest, ()))},
        "days": [{"date": k, "pv": pv[k], "uv": len(ipset[k])} for k in day_keys],
        "sum_pv": sum(pv.values()),
        "top_urls": urls.most_common(8),
        "codes": codes.most_common(8),
        "log_file": ap,
        "exists": os.path.isfile(ap),
        "truncated": total_lines > max_lines,
    }


def render_site_conf(s):
    """站点 nginx server block：静态站含 ACME 挑战路径 / 强制跳转 / Host 守卫 / 分站日志；
    端口站只监听指定端口（无域名场景）。"""
    domain = (s.get("domain") or "").strip()
    root = s.get("root") or DEFAULT_SITE_ROOT
    ssl_on, ssl_fc, ssl_key = (False, None, None)
    if domain and s.get("cert_mode") == "auto":
        ssl_on, ssl_fc, ssl_key = _proxy_cert(domain, s.get("cert_ref"))
    force = bool(s.get("force_https")) and ssl_on
    guard = host_guard(domain) if (domain and s.get("block_ip")) else ""
    log_name = site_log_name(s)
    acc = f"/var/log/nginx/{log_name}.access.log"
    err = f"/var/log/nginx/{log_name}.error.log"

    body_limit = upload_limit_line(s.get("client_max_body_size"))

    def body(ind="    "):
        return [
            ind + f"root {root};",
            ind + "index index.html index.htm;",
            body_limit,
            ind + "location / { try_files $uri $uri/ =404; }",
            ind + f"access_log {acc};",
            ind + f"error_log {err};",
        ]

    head = "# FW-Panel2 网站: " + (domain or ("端口 " + str(s.get("port"))))
    lines = [head]
    if not domain:
        lines.append("server {")
        lines.append(f"    listen {int(s.get('port', 8080))};")
        lines.append("    server_name _;")
        lines += body()
        lines.append("}")
    else:
        lines.append("server {")
        lines.append("    listen 80;")
        lines.append(f"    server_name {domain};")
        lines.append(f"    location /.well-known/acme-challenge/ {{ root {ACME_WEBROOT}; }}")
        if guard:
            lines.extend(x for x in guard.splitlines() if x)
        if force:
            lines.append("    location / { return 301 https://$host$request_uri; }")
        else:
            lines += body()
        lines.append("}")
        if ssl_on:
            lines.append("server {")
            lines.append("    listen 443 ssl;")
            lines.append(f"    server_name {domain};")
            lines.append(f"    ssl_certificate {ssl_fc};")
            lines.append(f"    ssl_certificate_key {ssl_key};")
            if guard:
                lines.extend(x for x in guard.splitlines() if x)
            lines += body()
            lines.append("}")
    return "\n".join(lines) + "\n"


def apply_all_nginx(pstore, sstore, cfg=None):
    """nginx 配置唯一渲染出口：反代(fwpanel-<id>.conf) + 站点(fwsite-<id>.conf)
    → nginx -t 校验 → reload；校验失败自动回滚本次改动（旧配置继续提供服务）"""
    if DRY_RUN:
        log("[dry-run] 生成 nginx 配置（反代+站点，跳过写入/reload）")
        return True, "dry-run"
    conf_dir = nginx_conf_dir()
    if not conf_dir:
        return False, "未找到 nginx 配置目录（未安装 nginx？）"
    # 确保默认兜底配置正确（default_server 接管未匹配请求，禁止 IP 直连）
    ensure_nginx_default()
    before = {}

    def _read(path):
        with open(path) as f:
            return f.read()

    def _write(path, content):
        if path not in before:
            before[path] = _read(path) if os.path.exists(path) else None
        with open(path, "w") as f:
            f.write(content)

    def _remove(path):
        if os.path.exists(path):
            before.setdefault(path, _read(path))
            os.remove(path)

    def _rollback():
        for path, old in before.items():
            try:
                if old is None:
                    if os.path.exists(path):
                        os.remove(path)
                else:
                    with open(path, "w") as f:
                        f.write(old)
            except OSError:
                pass

    try:
        for p in pstore.proxies:
            conf = os.path.join(conf_dir, proxy_conf_name(p["id"]))
            if p.get("enabled", True):
                _write(conf, render_proxy_conf(p))
            else:
                _remove(conf)
        for s in sstore.sites:
            conf = os.path.join(conf_dir, site_conf_name(s["id"]))
            if s.get("enabled", True):
                _write(conf, render_site_conf(s))
            else:
                _remove(conf)
        # 清理失效配置：只认「前缀 + 12 位 hex id」，兜底配置等非此形状文件一律不动
        valid = {proxy_conf_name(p["id"]) for p in pstore.proxies if p.get("enabled", True)}
        valid |= {site_conf_name(s["id"]) for s in sstore.sites if s.get("enabled", True)}
        for fn in os.listdir(conf_dir):
            if not fn.endswith(".conf"):
                continue
            for prefix in (PROXY_CONF_PREFIX, SITE_CONF_PREFIX):
                mid = fn[len(prefix):-len(".conf")] if fn.startswith(prefix) else ""
                if mid and CONF_ID_RE.match(mid):
                    if fn not in valid:
                        _remove(os.path.join(conf_dir, fn))
                    break
    except OSError as e:
        _rollback()
        return False, f"写入配置失败: {e}"
    try:
        r = subprocess.run(["nginx", "-t"], capture_output=True, text=True, timeout=15)
    except FileNotFoundError:
        _rollback()
        return False, "nginx 不可用（未安装）"
    if r.returncode != 0:
        _rollback()
        # 回滚后重载一次，确保运行中的配置回到改动前
        try:
            subprocess.run(["nginx", "-s", "reload"], capture_output=True, text=True, timeout=15)
        except Exception:
            pass
        return False, f"nginx 配置校验失败（已回滚）: {(r.stderr or r.stdout).strip()[:300]}"
    subprocess.run(["nginx", "-s", "reload"], capture_output=True, text=True, timeout=15)
    return True, "nginx 已重载"


def apply_proxies(store):
    """兼容旧调用点：统一渲染（反代 + 站点一次生成，避免两套渲染互相覆盖/误删）"""
    return apply_all_nginx(store, SiteStore(), None)


def _ensure_http01_port(store):
    """v1.25.8：HTTP-01 证书申请前幂等放行 80（certbot webroot 挑战需公网可达 80）。

    保留不收回：certbot 自动续期走同样的 webroot 验证，收回会导致续期静默失败。
    只在 HTTP-01（issue_cert）触发；DNS 验证（issue_cert_dns）不涉及。"""
    if any(r.get("type") == "port_allow" and r.get("port") == 80
           for r in store.rules):
        return False
    store.add({"type": "port_allow", "proto": "tcp", "port": 80,
               "comment": "ACME:HTTP-01"})
    store.save()
    return True


def issue_cert(domain, email):
    """certbot 申请证书（webroot 方式，需 80 端口公网可达）"""
    if not certbot_available():
        return False, "未安装 certbot，请先安装（apt install certbot / pacman -S certbot / dnf install certbot）"
    # v1.25.8：HTTP-01 挑战前自动放行 80——严格模式（policy drop）下
    # 面板自己的防火墙会挡死 webroot 验证（2026-08-26 用户实测申请失败）
    store = RuleStore()
    if _ensure_http01_port(store):
        NFTManager(store, Config()).apply()
        log("[issue_cert] 已自动放行 80 端口（ACME:HTTP-01 挑战）")
    try:
        os.makedirs(ACME_WEBROOT, exist_ok=True)
        cmd = ["certbot", "certonly", "--webroot", "-w", ACME_WEBROOT,
               "-d", domain, "--non-interactive", "--agree-tos", "--keep-until-expiring"]
        if email:
            cmd += ["-m", email]
        else:
            cmd += ["--register-unsafely-without-email"]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    except FileNotFoundError:
        return False, "certbot 不可用"
    except subprocess.TimeoutExpired:
        return False, "证书申请超时（180 秒）：80 已自动放行，仍失败请检查云厂商安全组是否放行 80"
    if r.returncode != 0:
        return False, f"证书申请失败（80 已自动放行，仍失败请检查云厂商安全组/80 是否被占用）: {(r.stderr or r.stdout).strip()[:250]}"
    return True, "证书已签发"


def acme_available():
    """acme.sh 是否已安装"""
    return os.path.exists(ACME_SH)


def install_acme_sh():
    """安装 acme.sh（~/.acme.sh，root 用户；自带自动续期 cron）。

    ⚠ systemd 服务环境可能缺 HOME/PATH（v1.25.3 加固：显式补全，失败原因写面板日志，
    不再静默返回 False——此前用户报"acme.sh 安装失败"但手动执行却成功，无法定位）。"""
    env = dict(os.environ)
    env.setdefault("HOME", os.path.expanduser("~"))
    env.setdefault("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
    try:
        r = subprocess.run(["curl", "-fsSL", "https://get.acme.sh"],
                           capture_output=True, text=True, timeout=60, env=env)
        if r.returncode != 0:
            log(f"acme.sh 安装失败: curl 下载 rc={r.returncode} err={(r.stderr or '')[:200]}")
            return False
        r2 = subprocess.run(["sh"], input=r.stdout, capture_output=True, text=True, timeout=120, env=env)
        ok = r2.returncode == 0 and acme_available()
        if not ok:
            log(f"acme.sh 安装失败: 安装脚本 rc={r2.returncode} 输出={(r2.stdout or r2.stderr or '')[-400:]}")
        return ok
    except Exception as e:
        log(f"acme.sh 安装异常: {type(e).__name__}: {e}")
        return False


def issue_cert_dns(domain, email, provider, creds):
    """acme.sh DNS 验证申请证书（Cloudflare/DNSPod/阿里云），证书装到 LE_LIVE 与 certbot 同路径。

    凭证经环境变量传入（acme.sh 会自动持久化到 ~/.acme.sh/account.conf 供自动续期使用），
    面板不落盘凭证文件、API 不回显。"""
    prov = DNS_PROVIDERS.get(provider)
    if not prov:
        return False, f"不支持的 DNS 提供商: {provider}（支持: {', '.join(DNS_PROVIDERS)}）"
    if not acme_available() and not install_acme_sh():
        return False, "acme.sh 安装失败，请手动执行: curl https://get.acme.sh | sh"
    env = dict(os.environ)
    missing = []
    for key, label in prov["fields"]:
        val = str(creds.get(key) or "").strip()
        if not val:
            missing.append(label)
        else:
            env[key] = val
    if missing:
        return False, f"缺少凭证: {'、'.join(missing)}"
    if email:
        env["ACME_EMAIL"] = email
    os.makedirs(f"{LE_LIVE}/{domain}", exist_ok=True)
    # v3.3.35：泛域名（*.example.com）要连主域一起签，否则只有通配符、根域不在证书里
    doms = [domain]
    if domain.startswith("*.") and domain[2:] not in doms:
        doms.append(domain[2:])
    try:
        cmd = [ACME_SH, "--issue"]
        for d in doms:
            cmd += ["-d", d]
        cmd += ["--dns", prov["dns"], "--server", "letsencrypt", "--force"]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=300, env=env)
        if r.returncode != 0:
            # 完整报错（v1.25.4：不再截断，acme.sh 的失败原因对排查至关重要）
            err = (r.stderr or r.stdout).strip()
            # v3.3.20：DNS 验证失败最常见的根因是 API 凭据权限不足，acme.sh 自己只报
            # 「Error adding TXT record」，用户看不出要改什么 → 补一句可自助的提示。
            if "Error adding TXT record" in err or "invalid domain" in err:
                err += ("\n提示：DNS 验证失败通常是 API 凭据权限不足或缺少该域名所在 Zone 的权限。"
                        "Cloudflare 需 Token 含该 Zone 的「DNS 编辑」权限；DNSPod/阿里云需对应子账号密钥。")
            return False, f"证书申请失败: {err}"
        install = [ACME_SH, "--install-cert", "-d", domain]
        # v3.3.35：ECC 证书目录（<域名>_ecc）必须带 --ecc，否则 acme.sh 找不到私钥，
        # 「证书已签发但安装失败」——默认 keylength 就是 ec-256，这条以前一直是隐患
        if acme_cert_dir(domain)[1]:
            install.append("--ecc")
        install += ["--fullchain-file", f"{LE_LIVE}/{domain}/fullchain.pem",
                    "--key-file", f"{LE_LIVE}/{domain}/privkey.pem",
                    "--reloadcmd", "nginx -s reload || true"]
        r2 = subprocess.run(install, capture_output=True, text=True, timeout=60, env=env)
        if r2.returncode != 0:
            return False, f"证书已签发但安装失败: {(r2.stderr or r2.stdout).strip()}"
    except FileNotFoundError:
        return False, "acme.sh 不可用"
    except subprocess.TimeoutExpired:
        return False, "DNS 证书申请超时（300 秒）"
    return True, "证书已签发（DNS 验证）"


def renew_cert_dns(domain):
    """续期 DNS 验证的证书（acme.sh --renew），续期后重装证书 + reload nginx

    v3.3.35：① ECC 证书必须显式 --ecc（否则 acme.sh 报「不是已签发域名」）；
    ② 凭证从面板配置补进环境变量（acme.sh 的记录可能已丢，account.conf 未必全）；
    ③ 续期成功后显式 reload nginx（不再只依赖 acme.sh 的 Le_ReloadCmd）。"""
    if not acme_available():
        return False, "acme.sh 未安装"
    env = dict(os.environ)
    entry = load_cert_store().get(domain)
    _, method, provider, _ = _cert_meta(entry) if entry is not None else ("", "", "", "")
    prov = DNS_PROVIDERS.get(provider)
    if prov:
        creds = (Config().get("dns_creds") or {}).get(provider) or {}
        for key, _label in prov["fields"]:
            val = str(creds.get(key) or "").strip()
            if val:
                env[key] = val
    try:
        cmd = [ACME_SH, "--renew", "-d", domain]
        if acme_cert_dir(domain)[1]:
            cmd.append("--ecc")
        cmd += ["--force", "--home", _acme_home()]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=300, env=env)
    except FileNotFoundError:
        return False, "acme.sh 不可用"
    except subprocess.TimeoutExpired:
        return False, "续期超时（5 分钟）"
    if r.returncode != 0:
        return False, f"续期失败: {(r.stderr or r.stdout).strip()[:300]}"
    if nginx_available():
        reload_nginx()
    return True, "证书已续期（DNS 验证）"


def renew_cert(domain):
    """手动续期证书（强制 renewal）并重载 nginx"""
    if not certbot_available():
        return False, "未安装 certbot"
    try:
        r = subprocess.run(["certbot", "renew", "--cert-name", domain, "--force-renewal",
                            "--non-interactive"], capture_output=True, text=True, timeout=300)
    except FileNotFoundError:
        return False, "certbot 不可用"
    except subprocess.TimeoutExpired:
        return False, "续期超时（5 分钟）"
    if r.returncode != 0:
        return False, f"续期失败: {(r.stderr or r.stdout).strip()[:300]}"
    if nginx_available():
        subprocess.run(["nginx", "-s", "reload"], capture_output=True, text=True, timeout=15)
    return True, "证书已续期，nginx 已重载"


# ------------------------------- 证书自动续期（v3.3.35） -------------------------------
# 背景：面板此前只有「手动续期」按钮，自动续期完全靠 certbot.timer / acme.sh 的 cron。
# 2026-12-05 伦敦机实测：泛域名证书的 acme.sh 记录目录丢失、又没有 certbot renewal 配置
# → 证书到期当天网站直接打不开；而面板上显示的「自动续期 ✅（systemd timer）」是绿的，
# 因为它只读 certbot.timer 的状态，不代表这张证书真有人续。
# 现在面板自己兜底：后台线程每 6 小时检查所有证书（含没被任何反代/站点引用的），
# 剩余 ≤30 天就续期；acme.sh / certbot 的托管状态只用来决定「怎么续」，
# 不再作为「有没有人续」的依据。
CERT_STATE_FILE = os.path.join(BASE_DIR, "cert_renew_state.json")
CERT_RENEW_INTERVAL_HOURS = 6        # 检查间隔（小时）
CERT_RENEW_DAYS_DEFAULT = 30         # 剩余天数阈值
CERT_RENEW_RETRY_HOURS = 6           # 失败后多久再试
CERT_RENEW_INITIAL_DELAY = 120       # 启动后延迟（秒），避免与面板启动抢 IO


def cert_renew_config():
    """面板自动续期配置（config.json：cert_auto_renew / cert_renew_days）"""
    cfg = Config()
    enabled = cfg.get("cert_auto_renew", True)
    if isinstance(enabled, str):
        enabled = enabled.strip().lower() not in ("", "0", "false", "off", "no")
    try:
        days = int(cfg.get("cert_renew_days", CERT_RENEW_DAYS_DEFAULT))
    except (TypeError, ValueError):
        days = CERT_RENEW_DAYS_DEFAULT
    return {"enabled": bool(enabled), "days": max(1, min(days, 89))}


def cert_days_left(domain):
    """证书剩余天数（读不出到期时间返回 None）"""
    ts = cert_status(domain)
    if not ts:
        return None
    return int((ts - time.time()) // 86400)


def _acme_home():
    return os.path.dirname(ACME_SH) or os.path.expanduser("~/.acme.sh")


def acme_cert_dir(domain):
    """acme.sh 的证书记录目录 → (目录, 是否 ECC)；ECC 证书目录名带 _ecc 后缀"""
    home = _acme_home()
    for name, ecc in ((domain + "_ecc", True), (domain, False)):
        p = os.path.join(home, name)
        if os.path.isdir(p):
            return p, ecc
    return None, False


def acme_managed_domains():
    """acme.sh 当前托管的域名集合（--list 优先，失败退回扫描证书目录）"""
    out = set()
    if not acme_available():
        return out
    home = _acme_home()
    try:
        r = subprocess.run([ACME_SH, "--list", "--home", home],
                           capture_output=True, text=True, timeout=30)
        for line in (r.stdout or "").splitlines():
            parts = line.split()
            if parts and parts[0] not in ("Main_Domain",) and "." in parts[0]:
                out.add(parts[0])
    except Exception:
        pass
    if not out:
        try:
            for name in os.listdir(home):
                if name.endswith("_ecc") and os.path.isdir(os.path.join(home, name)):
                    out.add(name[:-4])
        except OSError:
            pass
    return out


def certbot_managed_domains():
    """certbot 有 renewal 配置的域名（没有配置 = certbot.timer 跑再多次也续不了）"""
    out = set()
    try:
        for fn in os.listdir("/etc/letsencrypt/renewal"):
            if fn.endswith(".conf"):
                out.add(fn[:-5])
    except OSError:
        pass
    return out


def _dns_creds_ready(provider, dns_creds=None):
    """该 DNS 提供商的凭证是否齐全（齐全才能重新签发）"""
    prov = DNS_PROVIDERS.get(provider)
    if not prov:
        return False
    if dns_creds is None:
        dns_creds = Config().get("dns_creds") or {}
    creds = dns_creds.get(provider) or {}
    return all(str(creds.get(k) or "").strip() for k, _ in prov["fields"])


def cert_renew_targets():
    """所有证书的续期计划：[{domain, email, method, provider, source, how, why, days_left, cert_exists}]

    列表 = certificates.json 记录 ∪ 磁盘上实际存在的证书 —— 没被任何反代/站点引用的
    证书同样在里面（「不管有没有使用都要及时续期」）。

    how 取值：acme-renew / certbot-renew / dns-reissue / http-reissue / none
    """
    store = load_cert_store()
    domains = set(store) | set(discover_disk_certs())
    acme_set = acme_managed_domains()
    cb_set = certbot_managed_domains()
    dns_creds = Config().get("dns_creds") or {}
    rows = []
    for domain in sorted(domains):
        entry = store.get(domain)
        if entry is not None:
            email, method, provider, source = _cert_meta(entry)
        else:
            email, method, provider, source = "", "http", "", "system"
        if domain in acme_set:
            how, why = "acme-renew", "acme.sh 自管证书"
        elif domain in cb_set:
            how, why = "certbot-renew", "certbot renewal 配置存在"
        elif method == "dns" and _dns_creds_ready(provider, dns_creds):
            how, why = "dns-reissue", "%s 凭证已保存，可重新签发" % DNS_PROVIDERS[provider]["name"]
        elif method == "dns":
            how = "none"
            why = "缺少 %s 凭证，且 acme.sh 没有该证书的续期记录" % (provider or "DNS")
            if domain.startswith("*."):
                why = "泛域名证书只能 DNS 验证：" + why
        elif domain.startswith("*."):
            how, why = "none", "泛域名证书必须 DNS 验证，请重新申请并选择 DNS 方式"
        else:
            how, why = "http-reissue", "无 renewal 配置，用 certbot 重新签发（需 80 端口可达）"
        rows.append({"domain": domain, "email": email, "method": method,
                     "provider": provider, "source": source, "how": how, "why": why,
                     "cert_exists": cert_files_exist(domain),
                     "days_left": cert_days_left(domain)})
    return rows


def load_cert_renew_state():
    """续期状态文件：{"last_check": ts, "certs": {domain: {result, msg, last_attempt, last_ok}}}"""
    try:
        with open(CERT_STATE_FILE) as f:
            d = json.load(f)
        if isinstance(d, dict):
            d.setdefault("certs", {})
            return d
    except Exception:
        pass
    return {"certs": {}}


def save_cert_renew_state(state):
    try:
        os.makedirs(BASE_DIR, exist_ok=True)
        tmp = CERT_STATE_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(state, f, indent=2, ensure_ascii=False)
        os.replace(tmp, CERT_STATE_FILE)
    except OSError:
        pass


def cert_renew_one(row):
    """按计划续期一张证书 → (ok, msg)"""
    domain = row.get("domain") or ""
    how = row.get("how") or "none"
    email = row.get("email") or ""
    provider = row.get("provider") or ""
    method = row.get("method") or "http"
    if how == "acme-renew":
        ok, msg = renew_cert_dns(domain)
        if ok:
            return ok, msg
        # acme.sh 的记录可能已经不完整（凭据丢了/目录被清）→ 有 DNS 凭证就从头重签，
        # 别让证书就这么等到过期（伦敦机就是这种情形）。
        if method == "dns" and _dns_creds_ready(provider):
            creds = (Config().get("dns_creds") or {}).get(provider) or {}
            ok2, msg2 = issue_cert_dns(domain, email, provider, creds)
            if ok2:
                return ok2, msg2
            return False, "acme.sh 续期失败（%s）→ 重新签发也失败（%s）" % (msg, msg2)
        return ok, msg
    if how == "certbot-renew":
        return renew_cert(domain)
    if how == "dns-reissue":
        creds = (Config().get("dns_creds") or {}).get(provider) or {}
        return issue_cert_dns(domain, email, provider, creds)
    if how == "http-reissue":
        return issue_cert(domain, email)
    return False, row.get("why") or "没有可用的续期方式"


def cert_auto_renew_pass(force=False):
    """跑一轮自动续期检查 → [{domain, action, ok, msg}]

    force=True 忽略剩余天数（手动触发用），但仍遵守失败重试间隔。"""
    cfg = cert_renew_config()
    state = load_cert_renew_state()
    certs = state.get("certs") or {}
    now = int(time.time())
    results = []
    for row in cert_renew_targets():
        dom = row["domain"]
        if not row["cert_exists"]:
            continue            # 只有记录、没有证书文件（已删/从未签发）：不凭空补签
        meta = dict(certs.get(dom) or {})
        days = row["days_left"]
        if not force and days is not None and days > cfg["days"]:
            continue
        if row["how"] == "none":
            if force or now - int(meta.get("last_warn") or 0) >= 86400:
                meta.update({"last_warn": now, "msg": row["why"],
                             "how": row["how"]})
                certs[dom] = meta
                results.append({"domain": dom, "action": "skip", "ok": False, "msg": row["why"]})
                log("[cert-renew] %s 无法自动续期: %s" % (dom, row["why"]))
            continue
        if (not force and meta.get("result") == "fail"
                and now - int(meta.get("last_attempt") or 0) < CERT_RENEW_RETRY_HOURS * 3600):
            continue
        log("[cert-renew] %s 剩余 %s 天 → %s" % (dom, days if days is not None else "未知", row["how"]))
        try:
            ok, msg = cert_renew_one(row)
        except Exception as e:      # 单张失败不能拖垮整轮
            ok, msg = False, "%s: %s" % (type(e).__name__, e)
        if ok:
            try:
                cert_record(dom, email=row["email"], method=row["method"] or "http",
                            provider=row["provider"], source=row["source"])
            except Exception:
                pass
            certs[dom] = {"result": "ok", "msg": str(msg)[:300], "last_attempt": now,
                          "last_ok": now, "how": row["how"], "days_left": days}
        else:
            meta.update({"result": "fail", "msg": str(msg)[:300],
                         "last_attempt": now, "how": row["how"], "days_left": days})
            certs[dom] = meta
        log("[cert-renew] %s %s: %s" % (dom, "成功" if ok else "失败", str(msg)[:200]))
        results.append({"domain": dom, "action": row["how"], "ok": ok, "msg": str(msg)[:300]})
    state["certs"] = certs
    state["last_check"] = now
    if results:
        state["last_result"] = "%s: %s" % (results[-1]["domain"], results[-1]["msg"])
    save_cert_renew_state(state)
    return results


def cert_renew_loop(interval_hours=CERT_RENEW_INTERVAL_HOURS,
                    initial_delay=CERT_RENEW_INITIAL_DELAY):
    """后台自动续期线程：启动后延迟 initial_delay 秒跑首轮，之后每 interval_hours 小时一轮"""
    time.sleep(max(0, initial_delay))
    while True:
        try:
            if cert_renew_config()["enabled"]:
                cert_auto_renew_pass()
            else:
                st = load_cert_renew_state()
                st["last_check"] = int(time.time())
                save_cert_renew_state(st)
        except Exception as e:
            log("[cert-renew] 检查异常: %s: %s" % (type(e).__name__, e))
        time.sleep(max(1, int(interval_hours)) * 3600)


def _fmt_ts(ts):
    """时间戳 → 本地时间文本（面板里显示「下次检查」用）"""
    try:
        return datetime.datetime.fromtimestamp(int(ts)).strftime("%Y-%m-%d %H:%M")
    except Exception:
        return ""


def pkg_mgr():
    """检测系统包管理器：apt / pacman / dnf"""
    try:
        info = {}
        with open("/etc/os-release") as f:
            for line in f:
                if "=" in line:
                    k, v = line.strip().split("=", 1)
                    info[k] = v.strip('"')
        did = info.get("ID", "")
        if did in ("debian", "ubuntu"):
            return "apt"
        if did in ("arch", "manjaro", "endeavouros"):
            return "pacman"
        if did in ("fedora", "centos", "rocky", "alma", "rhel"):
            return "dnf"
    except Exception:
        pass
    for m in ("apt-get", "pacman", "dnf"):
        if shutil.which(m):
            return m
    return None


def install_pkgs(pkgs):
    """按发行版自动安装系统包（apt-get / pacman / dnf）"""
    mgr = pkg_mgr()
    if not mgr:
        return False, "无法识别包管理器，请手动安装: " + " ".join(pkgs)
    try:
        if mgr == "apt":
            r = subprocess.run(["apt-get", "update"], capture_output=True, text=True, timeout=300)
            if r.returncode != 0:
                return False, f"apt-get update 失败: {(r.stderr or r.stdout).strip()[:200]}"
            r = subprocess.run(["apt-get", "install", "-y"] + pkgs,
                               capture_output=True, text=True, timeout=600)
        elif mgr == "pacman":
            r = subprocess.run(["pacman", "-Sy", "--noconfirm"] + pkgs,
                               capture_output=True, text=True, timeout=600)
        else:  # dnf
            r = subprocess.run(["dnf", "install", "-y"] + pkgs,
                               capture_output=True, text=True, timeout=600)
    except FileNotFoundError:
        return False, f"{mgr} 不可用"
    except subprocess.TimeoutExpired:
        return False, "安装超时（10 分钟）"
    if r.returncode != 0:
        return False, f"安装失败: {(r.stderr or r.stdout).strip()[:300]}"
    return True, f"已安装: {' '.join(pkgs)}"


# ============================ Web 终端（v2.1.19） ============================
# 安全模型（用户确认 2026-09）：
# 1. 打开终端 ≠ 自动 root：PTY 降权到专用低权用户 term（不存在时创建/提示）
# 2. 终端内凭据（用户名/密码/密钥）由用户自己输入，面板不代管不落盘
# 3. 密钥辅助：只列面板机 ~/.ssh 下私钥路径生成 ssh -i 命令，不读取内容
# 4. 仅本机 Web 登录可开终端；远程节点终端经联邦中继（节点端也降权 term）
# 5. 连接关闭即销毁 PTY；并发连接数限流；审计日志
TERM_USER = "term"                # PTY 降权用户
TERM_SHELL = "/bin/bash"
# zsh 语法高亮（v2.1.24）：登录 shell 升级 zsh + zsh-syntax-highlighting，路径多发行版探测
ZSH_HL_PATHS = (
    "/usr/share/zsh-syntax-highlighting/zsh-syntax-highlighting.zsh",
    "/usr/share/zsh/plugins/zsh-syntax-highlighting/zsh-syntax-highlighting.zsh",
    "/usr/local/share/zsh-syntax-highlighting/zsh-syntax-highlighting.zsh",
)
_TERM_SETUP_LOCK = threading.Lock()
_TERM_SETUP_DONE = False
TERM_MAX_CONNS = 8                # 并发终端上限
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_term_conns = 0
_term_conns_lock = threading.Lock()


def ws_accept_key(key):
    """RFC6455 Sec-WebSocket-Accept = base64(sha1(key + GUID))"""
    return base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()


def ws_encode_frame(payload, opcode=0x1):
    """服务端→客户端帧（不掩码）。opcode: 1=text 2=binary 8=close 9=ping 0xA=pong"""
    if isinstance(payload, str):
        payload = payload.encode()
    hdr = bytearray([0x80 | opcode])   # FIN=1
    n = len(payload)
    if n < 126:
        hdr.append(n)
    elif n < 65536:
        hdr.append(126)
        hdr += struct.pack(">H", n)
    else:
        hdr.append(127)
        hdr += struct.pack(">Q", n)
    return bytes(hdr) + payload


def ws_encode_frame_client(payload, opcode=0x1):
    """客户端→服务端帧（RFC6455 客户端帧必须掩码）。中继主控对节点用。"""
    if isinstance(payload, str):
        payload = payload.encode()
    mask_key = secrets.token_bytes(4)
    hdr = bytearray([0x80 | opcode])
    n = len(payload)
    if n < 126:
        hdr.append(0x80 | n)
    elif n < 65536:
        hdr.append(0x80 | 126)
        hdr += struct.pack(">H", n)
    else:
        hdr.append(0x80 | 127)
        hdr += struct.pack(">Q", n)
    hdr += mask_key
    masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return bytes(hdr) + masked


def ws_read_frame(rfile):
    """从 buffered reader 读一帧（客户端→服务端，需解掩码）。返回 (opcode, payload)。
    连接关闭返回 (None, None)。"""
    hdr = _ws_read_exact(rfile, 2)
    if hdr is None:
        return None, None
    b0, b1 = hdr[0], hdr[1]
    opcode = b0 & 0x0F
    masked = b1 & 0x80
    ln = b1 & 0x7F
    if ln == 126:
        ext = _ws_read_exact(rfile, 2)
        if ext is None:
            return None, None
        ln = struct.unpack(">H", ext)[0]
    elif ln == 127:
        ext = _ws_read_exact(rfile, 8)
        if ext is None:
            return None, None
        ln = struct.unpack(">Q", ext)[0]
    mask_key = b""
    if masked:
        mask_key = _ws_read_exact(rfile, 4)
        if mask_key is None:
            return None, None
    payload = _ws_read_exact(rfile, ln) if ln else b""
    if payload is None:
        return None, None
    if masked:
        payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return opcode, payload


def _ws_read_exact(rfile, n):
    buf = b""
    while len(buf) < n:
        try:
            chunk = rfile.read(n - len(buf))
        except Exception:
            return None
        if not chunk:
            return None
        buf += chunk
    return buf


def ws_client_connect(url, token, timeout=15):
    """作为 WS 客户端连接 url（http:// 或 https://），带 X-Fwpanel-Token。
    成功返回 (sock, rfile)；失败抛异常。rfile 用 makefile 便于 read。"""
    from urllib.parse import urlparse as _up
    u = _up(url)
    if u.scheme not in ("http", "https"):
        raise ValueError("unsupported scheme: " + u.scheme)
    port = u.port or (443 if u.scheme == "https" else 80)
    host = u.hostname or ""
    raw = socket.create_connection((host, port), timeout=timeout)
    sock = raw
    if u.scheme == "https":
        import ssl
        ctx = ssl.create_default_context()
        sock = ctx.wrap_socket(raw, server_hostname=host)
    key = base64.b64encode(secrets.token_bytes(16)).decode()
    req = (
        f"GET {u.path or '/'} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        f"{FED_HEADER}: {token}\r\n"
        "\r\n"
    )
    sock.sendall(req.encode())
    rfile = sock.makefile("rb")
    # 读响应行 + 头
    status_line = rfile.readline()
    if not status_line or b" 101 " not in status_line:
        raise ConnectionError("upgrade refused: %r" % (status_line or b"<empty>"))
    while True:
        line = rfile.readline()
        if line in (b"\r\n", b"\n", b""):
            break
    # v2.1.31：握手成功后清残留超时——create_connection(timeout=15) 的超时
    # 会一直挂在 socket 上，中继读线程空闲 15s 即被 socket.timeout 掐断
    # （_ws_read_exact 把超时当连接关闭）→ 远程终端空闲约 15s 断开。
    # 连接阶段 15s 保护保留，长连阶段必须转阻塞，心跳由协议层 25s ping 负责。
    try:
        sock.settimeout(None)
    except Exception:
        pass
    return sock, rfile


def _term_zshrc_content(hl_path=""):
    """term 用户 .zshrc：语法高亮 + 简洁路径提示符。hl_path 为空则不含高亮段。"""
    lines = [
        "# FW-Panel2 Web 终端自动配置 (v2.1.24)",
        "# 语法高亮 zsh-syntax-highlighting + 简洁提示符；手工改动请保留 source 行",
    ]
    if hl_path:
        lines += [
            f"source {hl_path}",
            "# —— 语法高亮配色（跟随默认深色终端）——",
            "ZSH_HIGHLIGHT_STYLES[command]=fg=blue,bold",
            "ZSH_HIGHLIGHT_STYLES[alias]=fg=blue,bold",
            "ZSH_HIGHLIGHT_STYLES[builtin]=fg=blue,bold",
            "ZSH_HIGHLIGHT_STYLES[function]=fg=blue,bold",
            "ZSH_HIGHLIGHT_STYLES[path]=fg=green,underline",
            "ZSH_HIGHLIGHT_STYLES[globbing]=fg=magenta,bold",
            "ZSH_HIGHLIGHT_STYLES[history-expansion]=fg=magenta,bold",
            "ZSH_HIGHLIGHT_STYLES[single-hyphen-option]=fg=yellow",
            "ZSH_HIGHLIGHT_STYLES[double-hyphen-option]=fg=yellow",
            "ZSH_HIGHLIGHT_STYLES[comment]=fg=cyan",
            "ZSH_HIGHLIGHT_STYLES[default]=none",
        ]
    lines += [
        "",
        "# —— 提示符：user@host 目录 ——",
        "setopt prompt_subst",
        'PROMPT="%F{cyan}%n@%m%f %F{green}%~%f %F{white}❯%f "',
        "",
    ]
    return "\n".join(lines) + "\n"


def _term_prepare_zsh(home_dir, uid, gid, timeout=240):
    """为 term 用户配置 zsh 语法高亮：
    1) 探测 zsh / 高亮插件，缺失时用发行版包管理器安装（apt/pacman/dnf）
    2) 写 .zshrc（高亮 + 提示符），chown term
    返回 (ok, msg)。仅 root 调用；任何失败都回落 bash 不影响终端可用。"""
    import shutil as _sh
    zsh = _sh.which("zsh")
    hl = next((p for p in ZSH_HL_PATHS if os.path.isfile(p)), "")
    if not zsh:
        try:
            dist = (detect_distro() or "").lower()
            if "arch" in dist:
                subprocess.run(["pacman", "-S", "--noconfirm", "--needed", "zsh"],
                               capture_output=True, text=True, timeout=timeout)
            elif "fedora" in dist or "centos" in dist or "rhel" in dist or "rocky" in dist or "alma" in dist:
                subprocess.run(["dnf", "install", "-y", "zsh"],
                               capture_output=True, text=True, timeout=timeout)
            else:  # Debian/Ubuntu 及默认
                subprocess.run(["apt-get", "update"], capture_output=True, text=True, timeout=timeout)
                subprocess.run(["apt-get", "install", "-y", "zsh"],
                               capture_output=True, text=True, timeout=timeout)
            zsh = _sh.which("zsh")
        except Exception as e:
            log(f"[term] zsh 安装失败（回落 bash）: {e}")
            return False, "zsh 安装失败"
    if not hl:
        try:
            dist = (detect_distro() or "").lower()
            if "arch" in dist:
                subprocess.run(["pacman", "-S", "--noconfirm", "--needed", "zsh-syntax-highlighting"],
                               capture_output=True, text=True, timeout=timeout)
            elif "fedora" in dist or "centos" in dist or "rhel" in dist:
                subprocess.run(["dnf", "install", "-y", "zsh-syntax-highlighting"],
                               capture_output=True, text=True, timeout=timeout)
            else:
                subprocess.run(["apt-get", "install", "-y", "zsh-syntax-highlighting"],
                               capture_output=True, text=True, timeout=timeout)
            hl = next((p for p in ZSH_HL_PATHS if os.path.isfile(p)), "")
        except Exception as e:
            log(f"[term] zsh-syntax-highlighting 安装失败: {e}")
    try:
        os.makedirs(home_dir, exist_ok=True)
        zshrc = os.path.join(home_dir, ".zshrc")
        with open(zshrc, "w", encoding="utf-8") as f:
            f.write(_term_zshrc_content(hl))
        try:
            os.chown(home_dir, uid, gid)
            os.chown(zshrc, uid, gid)
        except Exception:
            pass
        if hl:
            log(f"[term] zsh 语法高亮就绪: {hl}")
        else:
            log("[term] zsh 已装但高亮插件不可用（回落无高亮）")
        return bool(hl), "ok"
    except Exception as e:
        log(f"[term] .zshrc 写入失败: {e}")
        return False, "zshrc 写入失败"


def _term_ensure_zsh_async(home_dir, uid, gid):
    """后台准备 zsh 语法高亮（只跑一次，不阻塞终端打开）。"""
    global _TERM_SETUP_DONE
    if _TERM_SETUP_DONE:
        return
    with _TERM_SETUP_LOCK:
        if _TERM_SETUP_DONE:
            return
        _TERM_SETUP_DONE = True
    def _worker():
        try:
            _term_prepare_zsh(home_dir, uid, gid)
        except Exception as e:
            log(f"[term] zsh 准备异常: {e}")
    threading.Thread(target=_worker, daemon=True).start()


def _term_ensure_user():
    """确保低权用户 term 存在。root 下自动创建；非 root 且缺失返回 False。"""
    try:
        import pwd
        pwd.getpwnam(TERM_USER)
        return True
    except KeyError:
        pass
    if os.geteuid() != 0:
        return False
    try:
        subprocess.run(["useradd", "-m", "-s", TERM_SHELL, "-U", TERM_USER],
                       capture_output=True, text=True, timeout=30)
        import pwd
        pwd.getpwnam(TERM_USER)
        log(f"[term] 已创建低权用户 {TERM_USER}")
        return True
    except Exception as e:
        log(f"[term] 创建用户失败: {e}")
        return False


def _term_login_shell():
    """term 登录 shell：zsh 已装则优先（语法高亮 v2.1.24），否则 bash。仅 root/生产环境。"""
    if os.geteuid() == 0:
        z = shutil.which("zsh")
        if z:
            return z
    return TERM_SHELL


def _term_spawn_pty(rows=24, cols=80):
    """fork PTY 会话：以 term 低权用户跑 shell（zsh 优先，语法高亮）。返回 (master_fd, proc)。
    非 root 环境（测试/DRY_RUN）退回当前用户，便于本地验证。"""
    import pty
    import fcntl
    import termios
    import struct as _st
    shell = _term_login_shell()
    pid, master_fd = pty.fork()
    if pid == 0:
        # 子进程：降权到 term
        try:
            import pwd
            pw = pwd.getpwnam(TERM_USER)
            os.setgid(pw.pw_gid)
            os.setuid(pw.pw_uid)
            os.environ["HOME"] = pw.pw_dir
            os.environ["USER"] = TERM_USER
            os.environ["LOGNAME"] = TERM_USER
            os.environ["SHELL"] = shell
        except Exception:
            pass  # 非 root/测试环境：保持当前用户
        # v2.1.26：必须显式给 TERM——systemd 服务环境 TERM 为空，
        # zsh 行编辑(zle)在 dumb/空 TERM 下击键重绘错乱（输入乱跳）；bash readline 容忍才未暴露
        if not os.environ.get("TERM") or os.environ.get("TERM") in ("dumb", "unknown"):
            os.environ["TERM"] = "xterm-256color"
        try:
            os.execv(shell, [shell, "-l"])
        except Exception:
            os.execv(TERM_SHELL, [TERM_SHELL, "-l"])
        os._exit(1)
    # 父进程：立刻设置 PTY 窗口尺寸（pty.fork 新建时 winsize 全 0，
    # zsh 启动读到 0 行 0 列 → 提示符/行编辑错乱）。后续前端 resize 帧会覆盖。
    try:
        fcntl.ioctl(master_fd, termios.TIOCSWINSZ,
                    _st.pack("HHHH", rows, cols, 0, 0))
    except Exception:
        pass
    return master_fd, pid


def _term_audit(event, peer=""):
    """终端审计日志"""
    log(f"[term] {event} {peer}")


def _cleanup_stale_term_keys():
    """启动时清理残留的临时私钥（>6h 或上次崩溃遗留）。防私钥滞留面板机。"""
    try:
        import pwd
        ssh_dir = os.path.join(pwd.getpwnam(TERM_USER).pw_dir, ".ssh")
    except Exception:
        ssh_dir = os.path.join(os.path.expanduser("~"), ".ssh")
    try:
        cutoff = time.time() - 6 * 3600
        for fn in os.listdir(ssh_dir):
            if fn.startswith("fwterm_") and fn.endswith(".pem"):
                fp = os.path.join(ssh_dir, fn)
                try:
                    if os.path.getmtime(fp) < cutoff:
                        os.remove(fp)
                        _term_audit("key_stale_clean", fn)
                except Exception:
                    pass
    except Exception:
        pass


# ---------- Docker 模块（v1.24.0）----------

def docker_available():
    """检测 docker CLI 是否存在（docker 命令本身可用）"""
    return shutil.which("docker") is not None


def docker_status():
    """Docker 状态：{installed, service_active, version, containers, running, data_root}"""
    if not docker_available():
        return {"installed": False, "service_active": False,
                "version": "", "containers": 0, "running": 0,
                "data_root": "", "compose_version": ""}
    version = ""
    try:
        r = subprocess.run(["docker", "--version"], capture_output=True, text=True, timeout=10)
        if r.returncode == 0:
            version = (r.stdout or r.stderr).strip()
    except Exception:
        pass
    service_active = False
    try:
        r = subprocess.run(["systemctl", "is-active", "docker"],
                           capture_output=True, text=True, timeout=10)
        service_active = (r.returncode == 0 and (r.stdout or "").strip() == "active")
    except Exception:
        pass
    containers = running = 0
    try:
        r = subprocess.run(["docker", "ps", "-aq"], capture_output=True, text=True, timeout=15)
        if r.returncode == 0:
            containers = len([x for x in r.stdout.splitlines() if x.strip()])
        r2 = subprocess.run(["docker", "ps", "-q"], capture_output=True, text=True, timeout=15)
        if r2.returncode == 0:
            running = len([x for x in r2.stdout.splitlines() if x.strip()])
    except Exception:
        pass
    # 读取当前 data-root（docker info）
    data_root = ""
    try:
        ri = subprocess.run(["docker", "info", "--format", "{{.DockerRootDir}}"],
                            capture_output=True, text=True, timeout=15)
        if ri.returncode == 0:
            data_root = ri.stdout.strip()
    except Exception:
        pass
    # compose 版本（docker compose version，提取 vX.Y.Z）
    compose_version = ""
    try:
        rc = subprocess.run(["docker", "compose", "version"],
                            capture_output=True, text=True, timeout=10)
        if rc.returncode == 0:
            compose_version = rc.stdout.strip()
            # 精简：只保留版本号部分（如 Docker Compose version v2.29.7 → v2.29.7）
            m = re.search(r"v?\d+\.\d+\.\d+", compose_version)
            if m:
                compose_version = m.group(0)
    except Exception:
        pass
    return {"installed": True, "service_active": service_active,
            "version": version, "containers": containers, "running": running,
            "data_root": data_root, "compose_version": compose_version}


def _apt_pkg_exists(name):
    """apt 索引里是否真有这个包名。

    ⚠ v3.3.22（DMIT Debian 13 实机）：把**不存在的包名**塞进 `apt-get install` 会让整条命令失败、
    一个包都装不上（与卸载侧 `_installed_pkg_names` 同一个坑的镜像面）。所以装之前先探。
    注意：apt-cache 读的是本地索引，调用前应已 `apt-get update`。
    """
    try:
        r = subprocess.run(["apt-cache", "show", name], capture_output=True, text=True, timeout=20)
        return r.returncode == 0 and bool((r.stdout or "").strip())
    except Exception:
        return False


def install_docker_pkgs(source="official"):
    """一键安装 docker + compose 插件。
    source="official"：发行版官方源（docker.io / docker）
    source="china"：国内镜像源（Debian/Ubuntu 用阿里云 docker-ce 源装 docker-ce 全家桶；
                     Arch 走 pacman 官方源；Fedora/CentOS 用阿里云 docker-ce 源）
    返回 (ok, msg)"""
    if DRY_RUN:
        return True, f"DRY_RUN: 跳过安装（source={source}）"
    mgr = pkg_mgr()
    if not mgr:
        return False, "无法识别包管理器，请手动安装 Docker"
    try:
        if mgr == "apt":
            if source == "china":
                ok, msg = _setup_aliyun_docker_apt()
                if not ok:
                    return False, msg
                r = subprocess.run(["apt-get", "install", "-y",
                                    "docker-ce", "docker-ce-cli", "containerd.io", "docker-compose-plugin"],
                                   capture_output=True, text=True, timeout=600)
            else:
                r = subprocess.run(["apt-get", "update"], capture_output=True, text=True, timeout=300)
                if r.returncode != 0:
                    return False, f"apt-get update 失败: {(r.stderr or r.stdout).strip()[:200]}"
                # ⚠ v3.3.22：包名必须按「该发行版真的有」来选，不能写死 ——
                #  ① Debian 13 / Ubuntu 24.10+ 把命令行客户端拆成独立包 **docker-cli**：只装 docker.io 会得到
                #     「dockerd 在跑、compose 插件也在，但 `docker` 命令不存在」→ 面板判定未安装、所有 Docker
                #     功能都用不了（DMIT Debian 13 实机复现）；
                #  ② `docker-compose-v2` 是 Ubuntu 22.10+ 的包名，Debian 上叫 `docker-compose`；两者都提供
                #     /usr/bin/docker-compose，同时装会冲突 → 二选一，优先 v2。
                want = ["docker.io"]
                if _apt_pkg_exists("docker-cli"):
                    want.append("docker-cli")
                want.append("docker-compose-v2" if _apt_pkg_exists("docker-compose-v2") else "docker-compose")
                r = subprocess.run(["apt-get", "install", "-y"] + want,
                                   capture_output=True, text=True, timeout=600)
        elif mgr == "pacman":
            r = subprocess.run(["pacman", "-Sy", "--noconfirm", "docker", "docker-compose"],
                               capture_output=True, text=True, timeout=600)
        elif mgr == "dnf":
            if source == "china":
                ok, msg = _setup_aliyun_docker_dnf()
                if not ok:
                    return False, msg
                r = subprocess.run(["dnf", "install", "-y", "docker-ce", "docker-ce-cli",
                                    "containerd.io", "docker-compose-plugin"],
                                   capture_output=True, text=True, timeout=600)
            else:
                # Fedora/RHEL 官方源同样没有 docker-compose-plugin：先试 v2，失败回退 v1
                r = subprocess.run(["dnf", "install", "-y", "docker", "docker-compose-v2"],
                                   capture_output=True, text=True, timeout=600)
                if r.returncode != 0:
                    r = subprocess.run(["dnf", "install", "-y", "docker", "docker-compose"],
                                       capture_output=True, text=True, timeout=600)
        else:
            return False, f"不支持的包管理器: {mgr}"
    except subprocess.TimeoutExpired:
        return False, "安装超时（10 分钟）"
    if r.returncode != 0:
        return False, f"安装失败: {(r.stderr or r.stdout).strip()[:300]}"
    # ⚠ v3.3.22：装完必须确认 `docker` **命令**真的存在 —— 面板所有 Docker 功能都是 shell 调 docker，
    # 只有守护进程/compose 而缺 CLI 时界面会一直显示「未安装」，用户以为装不上（DMIT Debian 13 实测）。
    # 缺了就兜底补装 docker-cli（Debian 13 / Ubuntu 24.10+ 的拆分包名），仍缺则明确说清怎么手动补。
    if not shutil.which("docker"):
        if mgr == "apt" and _apt_pkg_exists("docker-cli"):
            subprocess.run(["apt-get", "install", "-y", "docker-cli"],
                           capture_output=True, text=True, timeout=600)
        if not shutil.which("docker"):
            return False, ("Docker 包已安装，但缺少 docker 命令行客户端（部分发行版如 Debian 13 / "
                           "Ubuntu 24.10+ 把它拆成了 docker-cli 包），面板的 Docker 功能依赖该命令。"
                           "请手动执行: apt-get install -y docker-cli（或 dnf install -y docker-cli）")
    # 启动服务 + 开机自启
    try:
        subprocess.run(["systemctl", "enable", "--now", "docker"],
                       capture_output=True, text=True, timeout=60)
    except Exception:
        pass
    # 轮询确认 docker 服务真正 active（daemon 启动有几秒延迟，装完立即查会显示 inactive，
    # 曾导致远程装完刷新只见"服务未运行"）。上限 30s，超过则明确报错而非假成功
    for _ in range(15):
        try:
            r = subprocess.run(["systemctl", "is-active", "docker"],
                               capture_output=True, text=True, timeout=10)
            if r.returncode == 0 and (r.stdout or "").strip() == "active":
                return True, "Docker 已安装并启动（国内镜像源）" if source == "china" else "Docker 已安装并启动"
        except Exception:
            pass
        time.sleep(2)
    return False, "Docker 已安装，但服务未能启动（systemctl is-active 非 active）。请手动执行: systemctl start docker 并查看日志"


def _installed_pkg_names(names, mgr=None):
    """从候选包名里挑出**实际已安装**的（apt/dnf 传不存在的包名会让整条 remove 命令失败 —— 详见卸载函数注释）"""
    mgr = mgr or pkg_mgr()
    names = list(dict.fromkeys(names))
    try:
        if mgr == "apt":
            r = subprocess.run(["dpkg-query", "-W", "-f=${Package}\n"],
                               capture_output=True, text=True, timeout=60)
            have = set(x.strip() for x in (r.stdout or "").splitlines() if x.strip())
            return [n for n in names if n in have]
        if mgr == "dnf":
            out = []
            for n in names:
                r = subprocess.run(["rpm", "-q", n], capture_output=True, text=True, timeout=30)
                if r.returncode == 0 and (r.stdout or "").strip():
                    out.append(n)
            return out
        if mgr == "pacman":
            r = subprocess.run(["pacman", "-Qq"], capture_output=True, text=True, timeout=60)
            have = set(x.strip() for x in (r.stdout or "").splitlines() if x.strip())
            return [n for n in names if n in have]
    except Exception:
        pass
    return names


def docker_rollback_start():
    """卸载 Docker 失败时把服务恢复回去（已停/已禁用的回滚），返回说明文本。

    ⚠ ak 实机（2026-09-19）：卸载函数先停服务再删包，删包失败就直接 return False ——
    结果「卸载失败」等于把用户正在跑的应用全停了（Docker 已被 disable+stop，没人把它起回来）。
    """
    notes = []
    for svc in ("docker", "docker.socket"):
        try:
            subprocess.run(["systemctl", "enable", svc], capture_output=True, text=True, timeout=60)
            subprocess.run(["systemctl", "start", svc], capture_output=True, text=True, timeout=60)
        except Exception:
            pass
    try:
        r = subprocess.run(["systemctl", "is-active", "docker"], capture_output=True, text=True, timeout=30)
        notes.append("docker=%s" % (r.stdout or "").strip())
    except Exception:
        pass
    return "、".join(notes) or "已尝试恢复"


def uninstall_docker_pkgs():
    """一键卸载 Docker：停止并禁用服务，移除两种来源安装的全部 docker 相关包
    （国内 docker-ce 系列 + 国外 docker.io/docker 系列 + compose），保留 /DockerData 数据目录。
    返回 (ok, msg)"""
    if DRY_RUN:
        return True, "DRY_RUN: 跳过卸载"
    mgr = pkg_mgr()
    if not mgr:
        return False, "无法识别包管理器，请手动卸载 Docker"
    # 1. 停止并禁用服务（两种常见服务名都试）
    for svc in ("docker", "docker.socket"):
        try:
            subprocess.run(["systemctl", "stop", svc], capture_output=True, text=True, timeout=60)
            subprocess.run(["systemctl", "disable", svc], capture_output=True, text=True, timeout=60)
        except Exception:
            pass
    # 2. 移除包（一次性覆盖国内 + 国外两种来源的包名）
    # ⚠ ak 实机（2026-09-19）：原来直接把「候选包名全表」丢给 apt-get remove ——
    #   Debian 上 docker-ce / containerd.io / docker-compose-v2 这些名字根本不存在，
    #   apt 会整体报 "Unable to locate package" 并失败 → **发行版源装的 Docker 永远卸载不掉**，
    #   而且失败前已经把 docker 停了。现在只删实际安装了的包，失败要回滚服务。
    try:
        if mgr == "apt":
            cand = ["docker-ce", "docker-ce-cli", "containerd.io", "docker-compose-plugin",
                    "docker.io", "docker-compose-v2", "docker-compose",
                    "docker-buildx-plugin", "docker-ce-rootless-extras"]
            pkgs = _installed_pkg_names(cand, "apt")
            if not pkgs:
                return True, "未发现已安装的 Docker 相关包（可能已卸载）"
            r = subprocess.run(["apt-get", "remove", "-y", "--purge"] + pkgs,
                               capture_output=True, text=True, timeout=300)
            if r.returncode != 0:
                return False, ("apt-get remove 失败（已把 Docker 服务恢复回去：%s）: %s"
                               % (docker_rollback_start(), (r.stderr or r.stdout).strip()[:260]))
            r = subprocess.run(["apt-get", "autoremove", "-y", "--purge"],
                               capture_output=True, text=True, timeout=300)
        elif mgr == "pacman":
            r = subprocess.run(["pacman", "-Rns", "--noconfirm",
                                "docker", "docker-compose", "docker-compose-plugin",
                                "containerd", "docker-buildx"],
                               capture_output=True, text=True, timeout=300)
            # pacman -Rns 对不存在的包会失败，尝试移除已装的部分
            if r.returncode != 0:
                r2 = subprocess.run(["pacman", "-Rns", "--noconfirm", "docker", "docker-compose"],
                                    capture_output=True, text=True, timeout=300)
                if r2.returncode == 0:
                    r = r2
        elif mgr == "dnf":
            cand = ["docker-ce", "docker-ce-cli", "containerd.io", "docker-compose-plugin",
                    "docker", "docker-compose-v2", "docker-compose",
                    "docker-buildx-plugin", "docker-ce-rootless-extras"]
            pkgs = _installed_pkg_names(cand, "dnf")
            if not pkgs:
                return True, "未发现已安装的 Docker 相关包（可能已卸载）"
            r = subprocess.run(["dnf", "remove", "-y"] + pkgs,
                               capture_output=True, text=True, timeout=300)
            if r.returncode != 0:
                return False, ("dnf remove 失败（已把 Docker 服务恢复回去：%s）: %s"
                               % (docker_rollback_start(), (r.stderr or r.stdout).strip()[:260]))
        else:
            return False, f"不支持的包管理器: {mgr}"
    except subprocess.TimeoutExpired:
        return False, "卸载超时（5 分钟）已把 Docker 服务恢复回去：%s" % docker_rollback_start()
    if r.returncode != 0:
        return False, ("卸载失败（已把 Docker 服务恢复回去：%s）: %s"
                       % (docker_rollback_start(), (r.stderr or r.stdout).strip()[:260]))
    return True, "Docker 已卸载（/DockerData 数据目录已保留）"


def _setup_aliyun_docker_apt():
    """Debian/Ubuntu 配置阿里云 docker-ce 源（自动检测 codename + 架构 + gpg key）"""
    import urllib.request
    # 检测 codename（bookworm / trixie / noble ...）和架构
    codename = ""
    try:
        with open("/etc/os-release") as f:
            for line in f:
                if line.startswith("VERSION_CODENAME="):
                    codename = line.strip().split("=", 1)[1].strip('"')
                    break
    except Exception:
        pass
    if not codename:
        return False, "无法检测系统 codename，请使用国外直连安装"
    arch = "amd64"
    try:
        r = subprocess.run(["dpkg", "--print-architecture"], capture_output=True, text=True, timeout=10)
        if r.returncode == 0:
            arch = r.stdout.strip()
    except Exception:
        pass
    if arch not in ("amd64", "arm64", "armhf", "ppc64el", "riscv64", "s390x"):
        return False, f"不支持的架构: {arch}"
    # 安装 gpg + 配置阿里云 docker-ce 源（apt-key 已废弃，用 keyrings + signed-by）
    try:
        os.makedirs("/etc/apt/keyrings", exist_ok=True)
        gpg_url = "https://mirrors.aliyun.com/docker-ce/linux/debian/gpg"
        key_path = "/etc/apt/keyrings/docker.gpg"
        r = subprocess.run(["curl", "-fsSL", gpg_url, "-o", key_path],
                           capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            return False, f"下载阿里云 gpg key 失败: {(r.stderr or r.stdout).strip()[:200]}"
        # 区分 Debian / Ubuntu 的源路径
        dist = "debian"
        try:
            with open("/etc/os-release") as f:
                for line in f:
                    if line.startswith("ID="):
                        if line.strip().split("=", 1)[1].strip('"') == "ubuntu":
                            dist = "ubuntu"
                        break
        except Exception:
            pass
        repo_line = (f"deb [arch={arch} signed-by={key_path}] "
                     f"https://mirrors.aliyun.com/docker-ce/linux/{dist} {codename} stable")
        with open("/etc/apt/sources.list.d/docker-ce.list", "w") as f:
            f.write(repo_line + "\n")
        r = subprocess.run(["apt-get", "update"], capture_output=True, text=True, timeout=300)
        if r.returncode != 0:
            return False, f"apt-get update 失败: {(r.stderr or r.stdout).strip()[:300]}"
    except Exception as e:
        return False, f"配置阿里云源失败: {e}"
    return True, ""


def _setup_aliyun_docker_dnf():
    """Fedora/CentOS/RHEL 配置阿里云 docker-ce 源（dnf config-manager）"""
    # 检测大版本
    ver = "9"
    try:
        with open("/etc/os-release") as f:
            for line in f:
                if line.startswith("VERSION_ID="):
                    v = line.strip().split("=", 1)[1].strip('"')
                    ver = v.split(".")[0] if v else "9"
                    break
    except Exception:
        pass
    if ver not in ("7", "8", "9", "10"):
        return False, f"不支持的 CentOS/RHEL 版本: {ver}"
    try:
        r = subprocess.run(["dnf", "config-manager", "--add-repo",
                            f"https://mirrors.aliyun.com/docker-ce/linux/centos/docker-ce.repo"],
                           capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            return False, f"添加阿里云 docker-ce 源失败: {(r.stderr or r.stdout).strip()[:300]}"
        # 阿里云 repo 文件里的官方地址替换成镜像
        repo = "/etc/yum.repos.d/docker-ce.repo"
        if os.path.exists(repo):
            with open(repo) as f:
                content = f.read()
            content = content.replace("https://download.docker.com", "https://mirrors.aliyun.com/docker-ce")
            with open(repo, "w") as f:
                f.write(content)
    except Exception as e:
        return False, f"配置阿里云源失败: {e}"
    return True, ""


def docker_images():
    """镜像列表（docker images --format json），带 in_use 标记：
    对比 docker ps -a 所有容器（含停止）引用的镜像 ID，被引用 = 使用中"""
    if not docker_available():
        return []
    try:
        r = subprocess.run(["docker", "images", "--format",
                            "{{.ID}}\t{{.Repository}}\t{{.Tag}}\t{{.Size}}"],
                           capture_output=True, text=True, timeout=20)
        if r.returncode != 0:
            return []
        # 使用中的镜像 ID 集合（docker ps -aq 拿容器 ID → inspect 拿镜像 ID，兼容短 ID 前缀）
        used_ids = set()
        try:
            rp = subprocess.run(["docker", "ps", "-aq"], capture_output=True, text=True, timeout=15)
            if rp.returncode == 0:
                cids = [x.strip() for x in rp.stdout.splitlines() if x.strip()]
                if cids:
                    ri = subprocess.run(["docker", "inspect", "--format", "{{.Image}}"] + cids,
                                        capture_output=True, text=True, timeout=20)
                    if ri.returncode == 0:
                        for img in ri.stdout.splitlines():
                            img = img.strip()
                            if img.startswith("sha256:"):
                                img = img[7:]  # ⚠ inspect 返回 sha256:64位完整ID，必须去前缀再截断
                            if img:
                                used_ids.add(img[:12])
        except Exception:
            pass
        out = []
        for line in r.stdout.splitlines():
            p = line.split("\t")
            if len(p) >= 4:
                iid = p[0][:12]
                out.append({"id": iid, "repository": p[1],
                            "tag": p[2], "size": p[3],
                            "in_use": iid in used_ids})
        return out
    except Exception:
        return []


def docker_image_prune():
    """清理全部未使用镜像（docker image prune -f，悬空+未引用）"""
    if DRY_RUN:
        return True, "DRY_RUN: image prune"
    try:
        r = subprocess.run(["docker", "image", "prune", "-f"],
                           capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        return False, "清理超时（5 分钟）"
    if r.returncode != 0:
        return False, (r.stderr or r.stdout).strip()[:300]
    # 提取清理摘要（Total reclaimed space）
    msg = (r.stdout or r.stderr or "").strip()
    return True, f"未使用镜像已清理{'：' + msg if msg else ''}"


def docker_containers(all_=True):
    """容器列表（docker ps -a --format json）"""
    if not docker_available():
        return []
    try:
        args = ["docker", "ps", "--format",
                "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}"]
        if all_:
            args.insert(2, "-a")
        r = subprocess.run(args, capture_output=True, text=True, timeout=20)
        if r.returncode != 0:
            return []
        out = []
        for line in r.stdout.splitlines():
            p = line.split("\t")
            if len(p) >= 4:
                running = p[3].startswith("Up")
                out.append({"id": p[0][:12], "name": p[1], "image": p[2],
                            "status": p[3], "ports": p[4] if len(p) > 4 else "",
                            "running": running})
        return out
    except Exception:
        return []


def docker_stats():
    """资源监控（docker stats --no-stream）"""
    if not docker_available():
        return []
    try:
        r = subprocess.run(
            ["docker", "stats", "--no-stream", "--format",
             "{{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}\t{{.NetIO}}\t{{.BlockIO}}"],
            capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            return []
        out = []
        for line in r.stdout.splitlines():
            p = line.split("\t")
            if len(p) >= 6:
                out.append({"name": p[0], "cpu": p[1], "mem": p[2],
                            "mem_pct": p[3], "net": p[4], "block": p[5]})
        return out
    except Exception:
        return []


def docker_action(act, cid):
    """容器操作：start/stop/restart/remove"""
    if DRY_RUN:
        return True, f"DRY_RUN: {act} {cid}"
    try:
        r = subprocess.run(["docker", act, cid], capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        return False, "操作超时"
    if r.returncode != 0:
        return False, (r.stderr or r.stdout).strip()[:300]
    return True, f"容器 {act} 成功"


def docker_logs(cid, tail=200):
    """查看容器日志（最后 N 行）"""
    try:
        r = subprocess.run(["docker", "logs", "--tail", str(tail), cid],
                           capture_output=True, text=True, timeout=20)
        return r.stdout[-8000:] + (r.stderr[-2000:] if r.stderr else "")
    except Exception:
        return ""


def docker_pull(name):
    """拉取镜像"""
    if DRY_RUN:
        return True, f"DRY_RUN: pull {name}"
    try:
        r = subprocess.run(["docker", "pull", name], capture_output=True, text=True, timeout=600)
    except subprocess.TimeoutExpired:
        return False, "拉取超时（10 分钟）"
    if r.returncode != 0:
        return False, (r.stderr or r.stdout).strip()[:300]
    return True, f"镜像 {name} 拉取成功"


def docker_rmi(image_id):
    """删除镜像"""
    if DRY_RUN:
        return True, f"DRY_RUN: rmi {image_id}"
    try:
        r = subprocess.run(["docker", "rmi", "-f", image_id],
                           capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        return False, "删除超时"
    if r.returncode != 0:
        return False, (r.stderr or r.stdout).strip()[:300]
    return True, f"镜像 {image_id} 已删除"


def docker_create(name, image, ports="", envs=""):
    """创建容器：name/镜像/端口映射(宿:容,逗号分隔)/环境变量(KEY=V,逗号分隔)。
    自动创建 /DockerData/dockerrun/<容器名> 数据目录并挂载到容器 /data（v1.24.10）"""
    if DRY_RUN:
        return True, f"DRY_RUN: create {name} from {image}"
    args = ["docker", "run", "-d", "--name", name]
    # 自动数据卷：/DockerData/dockerrun/<name> → /data
    vol_dir = os.path.join(DOCKER_DATA_BASE, "dockerrun", name)
    try:
        os.makedirs(vol_dir, exist_ok=True)
    except Exception:
        pass
    args += ["-v", f"{vol_dir}:/data"]
    for kv in [x.strip() for x in ports.split(",") if x.strip()]:
        args += ["-p", kv]
    for kv in [x.strip() for x in envs.split(",") if x.strip()]:
        args += ["-e", kv]
    args.append(image)
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=300)
    except subprocess.TimeoutExpired:
        return False, "创建超时（5 分钟）"
    if r.returncode != 0:
        return False, (r.stderr or r.stdout).strip()[:300]
    return True, f"容器 {name} 创建成功（数据卷已挂载 {vol_dir}:/data）"


# Compose 文件根目录（/DockerData/dockercompose，env 可覆盖便于测试），
# 每个 compose 按 yml 里第一个镜像名建独立子目录
COMPOSE_FILE_LEGACY = "/etc/fwpanel/docker-compose.yml"


def _compose_dir_from_content(content):
    """从 docker-compose.yml 内容解析第一个服务镜像名，生成独立子目录名。
    找不到镜像名时回退 'default'；镜像名做安全净化（只留字母数字-_.）"""
    name = "default"
    try:
        # 匹配 services: 段内第一个 image: xxx（忽略注释行）
        for line in content.splitlines():
            s = line.strip()
            if s.startswith("#") or ":" not in s:
                continue
            key, _, val = s.partition(":")
            if key.strip() == "image":
                img = val.strip().strip('"\'')
                if img:
                    # 去掉 tag 和仓库前缀，如 docker.io/library/nginx:latest → nginx
                    img = img.rsplit("/", 1)[-1].split(":", 1)[0]
                    img = re.sub(r"[^A-Za-z0-9_.-]", "", img)
                    if img:
                        name = img
                break
    except Exception:
        pass
    return name


def _compose_dir_name(content, folder=""):
    """确定 compose 子目录名：用户指定 folder 优先（安全净化），留空取第一个镜像名"""
    folder = (folder or "").strip()
    if folder:
        folder = re.sub(r"[^A-Za-z0-9_.-]", "", folder)
        return folder or _compose_dir_from_content(content)
    return _compose_dir_from_content(content)


def _compose_file_for(content, folder=""):
    """compose 文件路径：/DockerData/dockercompose/<目录名>/docker-compose.yml"""
    return os.path.join(COMPOSE_BASE, _compose_dir_name(content, folder), "docker-compose.yml")


def docker_compose_up(content, folder=""):
    """保存 docker-compose.yml 到 /DockerData/dockercompose/<目录名>/ 并启动。
    folder 非空用用户指定目录名（安全净化），留空自动取 yml 第一个镜像名。兼容旧路径自动迁移"""
    if DRY_RUN:
        return True, "DRY_RUN: compose up"
    try:
        compose_file = _compose_file_for(content, folder)
        d = os.path.dirname(compose_file)
        os.makedirs(d, exist_ok=True)
        # 旧路径存在且新路径不存在 → 迁移（保留旧数据目录一致）
        if os.path.exists(COMPOSE_FILE_LEGACY) and not os.path.exists(compose_file):
            try:
                shutil.copy2(COMPOSE_FILE_LEGACY, compose_file)
            except Exception:
                pass
        with open(compose_file, "w") as f:
            f.write(content)
        r = subprocess.run(["docker", "compose", "-f", compose_file,
                            "up", "-d"],
                           capture_output=True, text=True, timeout=300)
        if r.returncode != 0:
            return False, (r.stderr or r.stdout).strip()[:400]
    except Exception as e:
        return False, f"Compose 启动失败: {e}"
    return True, f"Compose 启动成功（已保存到 {compose_file}）"


def docker_compose_list():
    """列出已保存的 compose 项目：扫描 /DockerData/dockercompose/*/docker-compose.yml，
    每条含 folder 名、文件路径、修改时间、运行状态（docker compose ps 是否有运行中容器）"""
    items = []
    try:
        if not os.path.isdir(COMPOSE_BASE):
            return items
        for name in sorted(os.listdir(COMPOSE_BASE)):
            f = os.path.join(COMPOSE_BASE, name, "docker-compose.yml")
            if not os.path.isfile(f):
                continue
            running = False
            try:
                r = subprocess.run(["docker", "compose", "-f", f, "ps", "-q"],
                                   capture_output=True, text=True, timeout=20)
                if r.returncode == 0 and r.stdout.strip():
                    running = True
            except Exception:
                pass
            items.append({"folder": name, "path": f,
                          "mtime": int(os.path.getmtime(f)),
                          "running": running})
    except Exception:
        pass
    return items


def docker_compose_start(folder):
    """重新启动已保存的 compose 项目（docker compose -f <项目目录>/docker-compose.yml up -d）"""
    if DRY_RUN:
        return True, f"DRY_RUN: compose start {folder}"
    folder = (folder or "").strip()
    if not folder:
        return False, "缺少项目文件夹名称"
    compose_file = os.path.join(COMPOSE_BASE, folder, "docker-compose.yml")
    if not os.path.exists(compose_file):
        return False, f"未找到项目 {folder}（{compose_file} 不存在）"
    try:
        r = subprocess.run(["docker", "compose", "-f", compose_file, "up", "-d"],
                           capture_output=True, text=True, timeout=300)
        if r.returncode != 0:
            return False, (r.stderr or r.stdout).strip()[:400]
    except subprocess.TimeoutExpired:
        return False, "启动超时（5 分钟）"
    except Exception as e:
        return False, f"启动失败: {e}"
    return True, f"项目 {folder} 已启动"


def docker_compose_upgrade(folder):
    """升级已保存的 compose 项目：先 docker compose pull 拉最新镜像，再 up -d 重建容器"""
    if DRY_RUN:
        return True, f"DRY_RUN: compose upgrade {folder}"
    folder = (folder or "").strip()
    if not folder:
        return False, "缺少项目文件夹名称"
    compose_file = os.path.join(COMPOSE_BASE, folder, "docker-compose.yml")
    if not os.path.exists(compose_file):
        return False, f"未找到项目 {folder}（{compose_file} 不存在）"
    try:
        # 1. 拉取最新镜像
        r = subprocess.run(["docker", "compose", "-f", compose_file, "pull"],
                           capture_output=True, text=True, timeout=600)
        if r.returncode != 0:
            return False, f"拉取最新镜像失败: {(r.stderr or r.stdout).strip()[:400]}"
        # 2. 重建容器（检测到镜像变化会自动 recreate）
        r = subprocess.run(["docker", "compose", "-f", compose_file, "up", "-d"],
                           capture_output=True, text=True, timeout=600)
        if r.returncode != 0:
            return False, f"重建容器失败: {(r.stderr or r.stdout).strip()[:400]}"
    except subprocess.TimeoutExpired:
        return False, "升级超时（10 分钟）"
    except Exception as e:
        return False, f"升级失败: {e}"
    return True, f"项目 {folder} 已升级（镜像已更新并重建）"


def docker_compose_down(folder=""):
    """停止并移除指定 compose 项目（folder 必填；兼容旧调用不带 folder 时取最新修改的）"""
    if DRY_RUN:
        return True, "DRY_RUN: compose down"
    target = ""
    folder = (folder or "").strip()
    if folder:
        candidate = os.path.join(COMPOSE_BASE, folder, "docker-compose.yml")
        if os.path.exists(candidate):
            target = candidate
    if not target:
        # 兼容：不带 folder 时扫描 /DockerData/dockercompose/*/（有多个就取最新修改的）
        try:
            if os.path.isdir(COMPOSE_BASE):
                candidates = []
                for root, dirs, files in os.walk(COMPOSE_BASE):
                    if "docker-compose.yml" in files:
                        candidates.append(os.path.join(root, "docker-compose.yml"))
                if candidates:
                    target = max(candidates, key=os.path.getmtime)
        except Exception:
            pass
    if not target:
        target = COMPOSE_FILE_LEGACY if os.path.exists(COMPOSE_FILE_LEGACY) else ""
    if not target:
        return False, "尚未保存 docker-compose.yml，请先执行「Compose 启动」"
    try:
        r = subprocess.run(["docker", "compose", "-f", target, "down"],
                           capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            return False, (r.stderr or r.stdout).strip()[:400]
    except Exception as e:
        return False, f"Compose 停止失败: {e}"
    return True, f"Compose 已停止{f'（{folder}）' if folder else ''}"


# Docker 数据目录基础路径（/DockerData，env 可覆盖便于测试）
DOCKER_DATA_BASE = os.environ.get("FW_DOCKER_DATA", "/DockerData")
# 三个核心目录（v1.24.10 精简，用户要求）：
#   dockerimage   → 镜像存储（daemon.json data-root）
#   dockercompose → compose 文件（按镜像名分子目录）
#   dockerrun     → 面板创建容器的数据卷（自动挂载 /data）
DOCKER_DATA_DIRS = ["dockerimage", "dockercompose", "dockerrun"]
# daemon.json 路径（env 可覆盖便于测试）
DOCKER_DAEMON_JSON = os.environ.get("FW_DOCKER_DAEMON_JSON", "/etc/docker/daemon.json")
# Compose 文件根目录（/DockerData/dockercompose，env 可覆盖便于测试），
# 每个 compose 按 yml 里第一个镜像名建独立子目录
COMPOSE_BASE = os.environ.get("FW_COMPOSE_BASE", os.path.join(DOCKER_DATA_BASE, "dockercompose"))


# ------------------------------- 系统设置（v3.2.0） -------------------------------
# 本机系统级设置的统一出口：本机信息 / swap / DNS / 时间与时区 / 主机名 / BBR / IPv6。
# 设计原则（主机级改动统一套路，改动前必读）：
# 1) 改前备份到 BASE_DIR/backups/ → 执行 → 立刻验证 → 失败自动回滚 → 全程返回明确结果
# 2) 幂等：fstab / sysctl 写入前先检查，不重复追加
# 3) 长任务：swap 创建/调整、DNS 变更走 start_task（含 task_progress 进度）
# 4) 不猜环境：DNS 管理方式（systemd-resolved / NetworkManager / netplan / 直接 resolv.conf）先探测再动手
SYS_BACKUP_DIR = os.path.join(BASE_DIR, "backups")
SWAP_FILE = "/swapfile"
FSTAB_FILE = "/etc/fstab"          # 抽成常量便于测试打桩（swap 行写入/清理都走它）
SWAP_SYSCTL_FILE = "/etc/sysctl.d/99-fwpanel-swap.conf"


def _sys_backup(path):
    """备份系统文件（保留时间戳），返回备份路径；文件不存在返回 "" """
    try:
        if not os.path.isfile(path):
            return ""
        os.makedirs(SYS_BACKUP_DIR, exist_ok=True)
        # 名字带随机后缀：同一秒内多次备份不能互相覆盖（否则「还原上次备份」会还原到刚产生的那个）
        dst = os.path.join(SYS_BACKUP_DIR, os.path.basename(path).strip("/").replace("/", "_")
                           + "." + time.strftime("%Y%m%d-%H%M%S") + "-" + os.urandom(2).hex())
        shutil.copy2(path, dst)
        return dst
    except Exception as e:
        log(f"[sys_backup] {path} 备份失败: {e}")
        return ""


def _read_text(path, default=""):
    try:
        with open(path) as f:
            return f.read()
    except Exception:
        return default


def _root_fstype():
    """根分区文件系统类型（btrfs 上 swapfile 需要特殊处理）"""
    try:
        r = subprocess.run(["findmnt", "-no", "FSTYPE", "/"], capture_output=True, text=True, timeout=10)
        if r.returncode == 0:
            return r.stdout.strip()
    except Exception:
        pass
    try:
        for line in _read_text("/proc/mounts").splitlines():
            parts = line.split()
            if len(parts) > 2 and parts[1] == "/":
                return parts[2]
    except Exception:
        pass
    return ""


def system_info():
    """本机信息总览（只读）"""
    info = {"hostname": "", "os": "", "kernel": "", "cpu": 0, "load": "", "uptime": "",
            "disk": {}, "timezone": "", "time": "", "arch": ""}
    try:
        info["hostname"] = os.uname().nodename
        info["kernel"] = os.uname().release
        info["arch"] = os.uname().machine
        info["cpu"] = os.cpu_count() or 0
        info["load"] = ", ".join(f"{x:.2f}" for x in os.getloadavg())
        up = float(_read_text("/proc/uptime").split()[0] or 0)
        d, h, m = int(up // 86400), int(up % 86400 // 3600), int(up % 3600 // 60)
        info["uptime"] = (f"{d} 天 " if d else "") + f"{h} 小时 {m} 分"
    except Exception:
        pass
    try:
        for line in _read_text("/etc/os-release").splitlines():
            if line.startswith("PRETTY_NAME="):
                info["os"] = line.split("=", 1)[1].strip().strip('"')
                break
    except Exception:
        pass
    try:
        du = shutil.disk_usage("/")
        info["disk"] = {"total_gb": round(du.total / 2 ** 30, 1), "used_gb": round(du.used / 2 ** 30, 1),
                        "free_gb": round(du.free / 2 ** 30, 1),
                        "percent": int(du.used * 100 / du.total) if du.total else 0}
    except Exception:
        pass
    ts = time_status()
    info["timezone"] = ts.get("timezone", "")
    info["time"] = ts.get("time", "")
    return info


# ---------- swap ----------
def swap_status():
    """swap 现状：总量/已用/文件/是否写入 fstab/swappiness/磁盘余量"""
    st = {"total_mb": 0, "used_mb": 0, "file": SWAP_FILE, "file_exists": False, "in_use": False,
          "fstab_ok": False, "swappiness": 60, "disk_free_mb": 0, "fstype": _root_fstype(),
          "supported": True, "reason": "", "persistent": []}
    try:
        mi = mem_info()
        # /proc/meminfo 的 SwapTotal 已包含全部 swap 设备
        st["total_mb"] = int(_read_text("/proc/meminfo").split("SwapTotal:")[1].split()[0]) // 1024
        st["used_mb"] = int(_read_text("/proc/meminfo").split("SwapFree:")[1].split()[0]) // 1024
        st["used_mb"] = max(0, st["total_mb"] - st["used_mb"])
        st["mem_total_mb"] = mi.get("total_mb", 0)
        st["mem_available_mb"] = mi.get("available_mb", 0)
    except Exception:
        pass
    st["file_exists"] = os.path.isfile(SWAP_FILE)
    st["fstab_ok"] = any(SWAP_FILE in ln and "swap" in ln
                         for ln in _read_text(FSTAB_FILE).splitlines() if not ln.strip().startswith("#"))
    # swap 设备清单：优先 swapon --show（新旧版本参数不同，两级退化），也解析 /proc/swaps
    devs = []
    try:
        r = subprocess.run(["swapon", "--show=NAME,TYPE,SIZE,USED", "--noheadings"],
                           capture_output=True, text=True, timeout=10)
        for ln in (r.stdout or "").splitlines():
            parts = ln.split()
            if parts and not parts[0].startswith("NAME"):
                devs.append(parts[0])
    except Exception:
        pass
    if not devs:
        try:
            r = subprocess.run(["swapon", "-s"], capture_output=True, text=True, timeout=10)
            for ln in (r.stdout or "").splitlines():
                parts = ln.split()
                if parts and not parts[0].lower().startswith("filename"):
                    devs.append(parts[0])
        except Exception:
            pass
    if not devs:
        devs = [ln.split()[0] for ln in _read_text("/proc/swaps").splitlines()[1:] if ln.split()]
    st["devices"] = devs
    st["in_use"] = SWAP_FILE in devs
    st["other_swaps"] = [d for d in devs if d != SWAP_FILE]
    try:
        st["swappiness"] = int(_read_text("/proc/sys/vm/swappiness").strip() or 60)
    except Exception:
        pass
    try:
        st["disk_free_mb"] = shutil.disk_usage("/").free // 1048576
    except Exception:
        pass
    if st["fstype"] == "btrfs":
        st["supported"] = False
        st["reason"] = "根分区是 btrfs：swapfile 需要 nodatacow 等额外属性，面板不做自动创建"
    elif not shutil.which("mkswap"):
        st["supported"] = False
        st["reason"] = "系统缺少 mkswap（util-linux 未安装）"
    return st


def _fstab_add_swap(path=None):
    path = path or SWAP_FILE
    """幂等写入 swap 行 → 返回 (ok, 备份路径或错误)"""
    txt = _read_text(FSTAB_FILE)
    if any(path in ln and "swap" in ln for ln in txt.splitlines() if not ln.strip().startswith("#")):
        return True, ""
    bak = _sys_backup(FSTAB_FILE)
    if not bak:
        return False, "/etc/fstab 备份失败，已中止"
    try:
        with open(FSTAB_FILE, "a") as f:
            f.write(("\n" if txt and not txt.endswith("\n") else "") + f"{path} none swap sw 0 0\n")
        return True, bak
    except Exception as e:
        return False, f"写入 /etc/fstab 失败：{e}"


def _fstab_remove_swap(path=None):
    path = path or SWAP_FILE
    bak = _sys_backup(FSTAB_FILE)
    txt = _read_text(FSTAB_FILE)
    keep = [ln for ln in txt.splitlines()
            if not (path in ln and "swap" in ln and not ln.strip().startswith("#"))]
    try:
        with open(FSTAB_FILE, "w") as f:
            f.write("\n".join(keep).rstrip("\n") + "\n")
        return True, bak
    except Exception as e:
        return False, f"清理 /etc/fstab 失败：{e}"


def swap_create(size_mb):
    """创建 swap 文件并启用（长任务体）→ (ok, msg)"""
    try:
        size_mb = int(size_mb)
    except (TypeError, ValueError):
        return False, "swap 大小必须是数字（MB）"
    if not (256 <= size_mb <= 65536):
        return False, "swap 大小范围 256MB - 64GB"
    st = swap_status()
    if not st["supported"]:
        return False, st["reason"]
    if st["total_mb"] > 0 and st["file_exists"] and not st["in_use"]:
        return False, "已有 swap 文件但未启用：请先「关闭并删除」再创建"
    if st["in_use"]:
        return False, "已有 swap 正在使用：如需改大小请用「调整大小」"
    need = size_mb + 1024
    if st["disk_free_mb"] < need:
        return False, f"磁盘余量不足：可用 {st['disk_free_mb']}MB，需要 {size_mb}MB + 1GB 余量"
    task_progress(f"正在创建 {size_mb}MB swap 文件…", f"fallocate -l {size_mb}M {SWAP_FILE}")
    bak = ""
    try:
        r = subprocess.run(["fallocate", "-l", f"{size_mb}M", SWAP_FILE], capture_output=True, text=True, timeout=300)
        if r.returncode != 0:
            # 某些文件系统不支持 fallocate → 退化 dd
            task_progress("fallocate 不支持，改用 dd 写入（会慢一些）…", "dd if=/dev/zero")
            r = subprocess.run(["dd", "if=/dev/zero", f"of={SWAP_FILE}", "bs=1M", f"count={size_mb}"],
                               capture_output=True, text=True, timeout=1800)
            if r.returncode != 0:
                return False, "创建 swap 文件失败：" + (r.stderr or r.stdout).strip()[:200]
        os.chmod(SWAP_FILE, 0o600)
        for cmd in (["mkswap", SWAP_FILE], ["swapon", SWAP_FILE]):
            rr = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
            if rr.returncode != 0:
                _swap_cleanup_file()
                return False, f"{cmd[0]} 失败：" + (rr.stderr or rr.stdout).strip()[:200]
        ok, bak_or_err = _fstab_add_swap()
        st2 = swap_status()
        if st2["total_mb"] < size_mb * 0.9:
            _swap_cleanup_file()
            if bak:
                shutil.copy2(bak, FSTAB_FILE)
            return False, f"启用后校验失败（当前 swap {st2['total_mb']}MB，期望约 {size_mb}MB），已回滚"
        perf = f"swap 已创建并启用：{st2['total_mb']}MB（开机自动挂载{'已写入' if ok else '未写入'} fstab）"
        if not ok:
            perf += "；注意：" + str(bak_or_err)
        return True, perf
    except Exception as e:
        _swap_cleanup_file()
        return False, f"创建 swap 异常：{e}"


def _swap_cleanup_file():
    try:
        subprocess.run(["swapoff", SWAP_FILE], capture_output=True, text=True, timeout=180)
    except Exception:
        pass
    try:
        if os.path.isfile(SWAP_FILE):
            os.remove(SWAP_FILE)
    except Exception:
        pass


def swap_resize(size_mb):
    """调整 swap 大小（长任务体）：先 swapoff（要求可用内存足够）→ 重设 → swapon"""
    try:
        size_mb = int(size_mb)
    except (TypeError, ValueError):
        return False, "swap 大小必须是数字（MB）"
    if not (256 <= size_mb <= 65536):
        return False, "swap 大小范围 256MB - 64GB"
    st = swap_status()
    if not st["supported"]:
        return False, st["reason"]
    if not st["file_exists"]:
        return False, "没有由面板创建的 swap 文件（/swapfile 不存在），请用「创建」"
    # 关闭 swap 会把已用页面换回内存，可用内存必须够
    if st["in_use"] and st["used_mb"] > st["mem_available_mb"]:
        return False, (f"当前 swap 已用 {st['used_mb']}MB，而可用内存只有 {st['mem_available_mb']}MB："
                       f"直接关闭 swap 有 OOM 风险，请先释放内存")
    if st["disk_free_mb"] + (st["total_mb"] if st["file_exists"] else 0) < size_mb + 1024:
        return False, f"磁盘余量不足（可用 {st['disk_free_mb']}MB）"
    task_progress(f"正在把 swap 调整为 {size_mb}MB…", "swapoff → 重设大小 → swapon")
    try:
        if st["in_use"]:
            r = subprocess.run(["swapoff", SWAP_FILE], capture_output=True, text=True, timeout=600)
            if r.returncode != 0:
                return False, "swapoff 失败：" + (r.stderr or r.stdout).strip()[:200]
        r = subprocess.run(["fallocate", "-l", f"{size_mb}M", SWAP_FILE], capture_output=True, text=True, timeout=300)
        if r.returncode != 0:
            r = subprocess.run(["dd", "if=/dev/zero", f"of={SWAP_FILE}", "bs=1M", f"count={size_mb}"],
                               capture_output=True, text=True, timeout=1800)
            if r.returncode != 0:
                return False, "重设大小失败：" + (r.stderr or r.stdout).strip()[:200]
        os.chmod(SWAP_FILE, 0o600)
        for cmd in (["mkswap", SWAP_FILE], ["swapon", SWAP_FILE]):
            rr = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
            if rr.returncode != 0:
                return False, f"{cmd[0]} 失败：" + (rr.stderr or rr.stdout).strip()[:200]
        st2 = swap_status()
        return True, f"swap 已调整为 {st2['total_mb']}MB（已启用）"
    except Exception as e:
        return False, f"调整 swap 异常：{e}"


def swap_off(purge=True):
    """关闭 swap（purge=True 时同时删除文件与 fstab 行）"""
    st = swap_status()
    if st["in_use"] and st["used_mb"] > st["mem_available_mb"]:
        return False, (f"当前 swap 已用 {st['used_mb']}MB，可用内存 {st['mem_available_mb']}MB："
                       f"关闭有 OOM 风险，请先释放内存")
    task_progress("正在关闭 swap…", "swapoff" + (" + 删除文件" if purge else ""))
    try:
        if st["in_use"]:
            r = subprocess.run(["swapoff", SWAP_FILE], capture_output=True, text=True, timeout=600)
            if r.returncode != 0 and SWAP_FILE in (r.stderr or ""):
                return False, "swapoff 失败：" + (r.stderr or r.stdout).strip()[:200]
        if purge:
            if os.path.isfile(SWAP_FILE):
                os.remove(SWAP_FILE)
            _fstab_remove_swap()
        st2 = swap_status()
        return True, ("swap 已关闭并删除（%s）" % SWAP_FILE) if purge else ("swap 已关闭（保留文件）")
    except Exception as e:
        return False, f"关闭 swap 异常：{e}"


def set_swappiness(value):
    """设置 vm.swappiness（写 /etc/sysctl.d/99-fwpanel-swap.conf，持久生效）"""
    try:
        v = int(value)
    except (TypeError, ValueError):
        return False, "swappiness 必须是 0-100 的整数"
    if not (0 <= v <= 100):
        return False, "swappiness 必须是 0-100 的整数"
    try:
        if os.path.isfile(SWAP_SYSCTL_FILE):
            _sys_backup(SWAP_SYSCTL_FILE)
        os.makedirs(os.path.dirname(SWAP_SYSCTL_FILE), exist_ok=True)
        with open(SWAP_SYSCTL_FILE, "w") as f:
            f.write(f"# 由 FW-Panel2 写入\nvm.swappiness = {v}\n")
        r = subprocess.run(["sysctl", "-w", f"vm.swappiness={v}"], capture_output=True, text=True, timeout=15)
        if r.returncode != 0:
            return False, "写入后立即生效失败：" + (r.stderr or r.stdout).strip()[:200]
        now = int(_read_text("/proc/sys/vm/swappiness").strip() or 0)
        return True, f"swappiness 已设为 {now}（持久化于 {SWAP_SYSCTL_FILE}）"
    except Exception as e:
        return False, f"设置 swappiness 异常：{e}"


# ---------- DNS ----------
def _dns_mode():
    """探测本机 DNS 的管理方式"""
    try:
        r = subprocess.run(["systemctl", "is-active", "systemd-resolved"],
                           capture_output=True, text=True, timeout=10)
        if r.stdout.strip() == "active":
            return "systemd-resolved"
    except Exception:
        pass
    try:
        r = subprocess.run(["systemctl", "is-active", "NetworkManager"], capture_output=True, text=True, timeout=10)
        if r.stdout.strip() == "active" and shutil.which("nmcli"):
            return "networkmanager"
    except Exception:
        pass
    try:
        import glob
        if glob.glob("/etc/netplan/*.yaml"):
            return "netplan"
    except Exception:
        pass
    return "resolv.conf"


def _resolv_servers():
    out, search = [], []
    for line in _read_text("/etc/resolv.conf").splitlines():
        parts = line.split()
        if not parts:
            continue
        if parts[0] == "nameserver" and len(parts) > 1:
            out.append(parts[1])
        elif parts[0] == "search" and len(parts) > 1:
            # 过滤根域 "."（systemd-resolved 常见占位，显示成 "." 很怪）
            search = [x for x in parts[1:] if x not in (".", "")]
    return out, search


def dns_status(with_test=False):
    """DNS 现状：管理方式、生效解析器、搜索域、是否软链到 resolved、可选解析测试"""
    mode = _dns_mode()
    servers, search = _resolv_servers()
    st = {"mode": mode, "servers": servers, "search": search,
          "resolv_conf_target": "", "resolved_dns": [], "nm_conns": [],
          "backups": sorted([f for f in os.listdir(SYS_BACKUP_DIR) if f.startswith("resolv.conf.")],
                            reverse=True)[:5] if os.path.isdir(SYS_BACKUP_DIR) else []}
    try:
        st["resolv_conf_target"] = os.path.realpath("/etc/resolv.conf") if os.path.islink("/etc/resolv.conf") else ""
    except Exception:
        pass
    if mode == "systemd-resolved":
        for line in _read_text("/etc/systemd/resolved.conf").splitlines():
            if line.strip().startswith("DNS="):
                st["resolved_dns"] = [x for x in line.split("=", 1)[1].split() if x]
        # 关键：resolved 生效的解析器常来自「链路」(DHCP/netplan/网卡)，不是 resolved.conf —— 不显示就会骗人
        try:
            r = subprocess.run(["resolvectl", "dns"], capture_output=True, text=True, timeout=10)
            st["effective"] = sorted({x for ln in (r.stdout or "").splitlines()
                                      for x in ln.split() if is_valid_ip_or_net(x)})
        except Exception:
            pass
    if mode == "networkmanager":
        try:
            r = subprocess.run(["nmcli", "-t", "-f", "NAME,DEVICE", "con", "show", "--active"],
                               capture_output=True, text=True, timeout=15)
            st["nm_conns"] = [ln.split(":")[0] for ln in (r.stdout or "").splitlines() if ln.strip()]
        except Exception:
            pass
    if with_test:
        st["test"] = dns_test()
    return st


def dns_test(domains=None):
    """真实解析测试（不走外部命令，用 getaddrinfo），返回每项耗时与结果"""
    domains = domains or ["www.aliyun.com", "www.baidu.com", "github.com"]
    results = []
    for d in domains:
        t0 = time.time()
        try:
            import socket
            infos = socket.getaddrinfo(d, None)
            addrs = sorted({i[4][0] for i in infos})[:3]
            results.append({"domain": d, "ok": True, "addrs": addrs,
                            "ms": int((time.time() - t0) * 1000)})
        except Exception as e:
            results.append({"domain": d, "ok": False, "error": str(e)[:80],
                            "ms": int((time.time() - t0) * 1000)})
    return results


def dns_apply(servers, search=None):
    """应用 DNS：备份 → 按管理方式写入 → 解析测试 → 失败自动回滚（长任务体）"""
    servers = [str(s).strip() for s in (servers or []) if str(s).strip()]
    search = [str(s).strip() for s in (search or []) if str(s).strip()]
    if not servers:
        return False, "至少需要一个 DNS 服务器地址"
    for s in servers:
        if not is_valid_ip_or_net(s):
            return False, f"DNS 地址格式无效：{s}"
    mode = _dns_mode()
    task_progress(f"正在应用 DNS（管理方式：{mode}）…", "备份 → 写入 → 解析测试")
    rolled = []
    try:
        if mode == "systemd-resolved":
            path = "/etc/systemd/resolved.conf"
            bak = _sys_backup(path)
            txt = _read_text(path)
            lines = [ln for ln in txt.splitlines() if not ln.strip().startswith("DNS=")
                     and not ln.strip().startswith("Domains=")]
            # 确保 [Resolve] 段存在
            if not any(ln.strip() == "[Resolve]" for ln in lines):
                lines.append("[Resolve]")
            lines.append("DNS=" + " ".join(servers))
            if search:
                lines.append("Domains=" + " ".join(search))
            with open(path, "w") as f:
                f.write("\n".join(lines).rstrip("\n") + "\n")
            subprocess.run(["systemctl", "restart", "systemd-resolved"], capture_output=True, text=True, timeout=60)
        elif mode == "networkmanager":
            r = subprocess.run(["nmcli", "-t", "-f", "NAME,DEVICE", "con", "show", "--active"],
                               capture_output=True, text=True, timeout=15)
            conns = [ln.split(":")[0] for ln in (r.stdout or "").splitlines() if ln.strip()]
            if not conns:
                return False, "未找到活动的 NetworkManager 连接"
            for c in conns:
                subprocess.run(["nmcli", "con", "mod", c, "ipv4.dns", ",".join(servers)],
                               capture_output=True, text=True, timeout=30)
                if search:
                    subprocess.run(["nmcli", "con", "mod", c, "ipv4.dns-search", ",".join(search)],
                                   capture_output=True, text=True, timeout=30)
                subprocess.run(["nmcli", "con", "up", c], capture_output=True, text=True, timeout=60)
        else:
            path = "/etc/resolv.conf"
            bak = _sys_backup(path)
            body = "".join(f"nameserver {s}\n" for s in servers)
            if search:
                body += "search " + " ".join(search) + "\n"
            try:
                with open(path, "w") as f:
                    f.write("# 由 FW-Panel2 写入（原文件已备份到 %s）\n" % (bak or SYS_BACKUP_DIR) + body)
            except PermissionError:
                return False, "写入 /etc/resolv.conf 被拒（可能被 chattr +i 锁定或受 systemd-resolved 管理）"
        # 测试（DNS 改错会导致证书签发/apt 全挂，必须验证）
        task_progress("DNS 已写入，正在验证解析…", "解析测试")
        tests = dns_test()
        ok_any = any(t["ok"] for t in tests)
        if not ok_any:
            if bak and os.path.isfile(bak):
                shutil.copy2(bak, path if mode != "networkmanager" else path)
                rolled.append("已回滚 resolv.conf/systemd 配置")
            if mode == "systemd-resolved":
                subprocess.run(["systemctl", "restart", "systemd-resolved"], capture_output=True, text=True, timeout=60)
            return False, ("新 DNS 无法解析任何测试域名，已回滚原配置。" + "；".join(rolled) +
                           "；测试详情：" + "; ".join(f"{t['domain']}={'OK' if t['ok'] else t.get('error', '')}" for t in tests))
        eff = dns_status().get("effective") or []
        tip = ("；注意：本机实际生效的解析器来自链路配置，仍是 " + ", ".join(eff) +
               "（面板已写入配置，但被 DHCP/netplan 覆盖，需在网卡配置里改）") \
              if (mode == "systemd-resolved" and eff and set(eff) & set(servers) == set()) else ""
        return True, ("DNS 已更新：" + ", ".join(servers) + "；测试通过：" +
                      "; ".join(f"{t['domain']}={t['ms']}ms" for t in tests) + tip)
    except Exception as e:
        return False, f"应用 DNS 异常：{e}"


def dns_restore():
    """还原最近一次 DNS 备份（resolv.conf / resolved.conf 取其最新）"""
    if not os.path.isdir(SYS_BACKUP_DIR):
        return False, "没有备份目录"
    cands = sorted([f for f in os.listdir(SYS_BACKUP_DIR)
                    if f.startswith("resolv.conf.") or f.startswith("resolved.conf.")], reverse=True)
    if not cands:
        return False, "没有可还原的 DNS 备份"
    name = cands[0]
    src = os.path.join(SYS_BACKUP_DIR, name)
    mode = _dns_mode()
    target = "/etc/systemd/resolved.conf" if name.startswith("resolved.conf.") else "/etc/resolv.conf"
    _sys_backup(target)
    try:
        shutil.copy2(src, target)
        if name.startswith("resolved.conf."):
            subprocess.run(["systemctl", "restart", "systemd-resolved"], capture_output=True, text=True, timeout=60)
        tests = dns_test()
        return True, f"已还原 {src} → {target}；解析测试：" + "; ".join(
            f"{t['domain']}={'OK' if t['ok'] else '失败'}" for t in tests)
    except Exception as e:
        return False, f"还原失败：{e}"


# ---------- 时间与时区 ----------
# 常用时区排在最前：下拉一打开就是它们，不用在 600 个里翻
COMMON_TIMEZONES = [
    "Asia/Shanghai", "Asia/Hong_Kong", "Asia/Taipei", "Asia/Singapore", "Asia/Tokyo",
    "Asia/Seoul", "Asia/Bangkok", "Asia/Kolkata", "Asia/Dubai", "UTC",
    "Europe/London", "Europe/Paris", "Europe/Berlin", "Europe/Moscow",
    "America/New_York", "America/Chicago", "America/Los_Angeles", "Australia/Sydney",
]


def timezone_list():
    """可用时区（本机 zone.tab 为准，取不到时退回内置常用的那几个）。"""
    zones = []
    try:
        with open("/usr/share/zoneinfo/zone.tab") as f:
            for line in f:
                if line.startswith("#") or not line.strip():
                    continue
                parts = line.split("\t")
                if len(parts) >= 3:
                    tz = parts[2].strip()
                    if tz and "/" in tz:
                        zones.append(tz)
    except OSError:
        pass
    seen, out = set(), []
    for z in COMMON_TIMEZONES + zones:
        if z not in seen:
            seen.add(z)
            out.append(z)
    return out


def time_status():
    st = {"timezone": "", "time": "", "ntp": None, "ntp_synced": None, "rtc": ""}
    try:
        st["time"] = system_local_time()
    except Exception:
        pass
    try:
        r = subprocess.run(["timedatectl", "show", "-p", "Timezone", "-p", "NTP", "-p", "NTPSynchronized"],
                           capture_output=True, text=True, timeout=10)
        if r.returncode == 0:
            for ln in r.stdout.splitlines():
                if "=" not in ln:
                    continue
                k, v = ln.split("=", 1)
                if k == "Timezone":
                    st["timezone"] = v.strip()
                elif k == "NTP":
                    st["ntp"] = v.strip() == "yes"
                elif k == "NTPSynchronized":
                    st["ntp_synced"] = v.strip() == "yes"
    except Exception:
        pass
    if not st["timezone"]:
        st["timezone"] = _read_text("/etc/timezone").strip()
    if not st["timezone"]:
        try:
            st["timezone"] = os.path.basename(os.path.realpath("/etc/localtime"))
        except Exception:
            pass
    return st


def set_timezone(tz):
    tz = str(tz or "").strip()
    if not tz or "/" not in tz and tz.upper() != "UTC":
        return False, "时区格式无效（如 Asia/Shanghai）"
    if not os.path.isfile(os.path.join("/usr/share/zoneinfo", tz)):
        return False, f"系统没有该时区数据：{tz}"
    if os.path.isfile("/etc/timezone"):
        _sys_backup("/etc/timezone")
    try:
        r = subprocess.run(["timedatectl", "set-timezone", tz], capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            # 退化：软链 /etc/localtime
            try:
                if os.path.lexists("/etc/localtime"):
                    os.remove("/etc/localtime")
                os.symlink(os.path.join("/usr/share/zoneinfo", tz), "/etc/localtime")
                with open("/etc/timezone", "w") as f:
                    f.write(tz + "\n")
            except Exception as e:
                return False, f"设置时区失败：{(r.stderr or '').strip()[:120]} / {e}"
        # 改完时区让本进程立刻跟上：glibc 缓存时区，不 tzset() 的话面板还会显示旧时区的时间
        #（用户实测：在面板里把时区改成 Shanghai 后时间仍差 8 小时，重启服务才正常）
        os.environ.pop("TZ", None)
        try:
            time.tzset()
        except Exception:
            pass
        now = time_status().get("timezone", "")
        return True, f"时区已设为 {now}（当前时间 {time_status().get('time')}）"
    except Exception as e:
        return False, f"设置时区异常：{e}"


NTP_VIRT_BLOCKED = ("lxc", "lxc-libvirt", "openvz", "docker", "podman", "systemd-nspawn", "wsl", "proot")
# NTP 实现的候选单元：必须与 systemd-timedated 内部认的那份一致，漏一个就会误判
# （Ubuntu/Debian 新镜像与 Arch 用的是 chrony.service，旧清单只有 chronyd.service → 落到"unknown"）
NTP_UNIT_CANDIDATES = ("systemd-timesyncd.service", "chrony.service", "chronyd.service",
                       "ntp.service", "ntpsec.service", "openntpd.service")
# 这些是「不归 timedatectl 管」的 NTP 守护进程（timedatectl set-ntp 只驱动 systemd-timesyncd）
NTP_OTHER_DAEMONS = ("chrony.service", "chronyd.service", "ntp.service", "ntpsec.service", "openntpd.service")


def ntp_unit_files():
    """磁盘上存在的 NTP 实现（systemd 单元名 + 单元文件状态）。

    ⚠ 这是**读磁盘**（list-unit-files 不需要管理器），systemd 管理器可能还没加载它 ——
    两者不一致正是 timedatectl 回 "NTP not supported" 的常见原因（见 ntp_manager_state）。
    """
    try:
        r = subprocess.run(["systemctl", "list-unit-files", "--no-pager", "--type=service"],
                           capture_output=True, text=True, timeout=15)
        if r.returncode != 0:
            return []
        found = []
        for ln in r.stdout.splitlines():
            f = ln.split()
            if not f:
                continue
            if f[0] in NTP_UNIT_CANDIDATES:
                found.append((f[0], f[1] if len(f) > 1 else ""))
        return found
    except Exception:
        return []


def ntp_manager_state(unit):
    """systemd **管理器**眼中的单元状态（LoadState / UnitFileState / ActiveState / FragmentPath）。

    ⚠ 与 list-unit-files（读磁盘）是两回事：文件在磁盘上、但管理器没加载它
    （缓存过期没 daemon-reload、单元文件损坏、/etc 下同名 .d/ 里留了坏 drop-in）时，
    systemd-timedated 找不到 NTP 单元 → `timedatectl set-ntp true` 直接回
    "Failed to set ntp: NTP not supported"，而磁盘上明明有服务。
    这正是 v3.2.40 面板只能丢一句「系统里有 NTP 服务，但 timedatectl 仍无法启用（可能被其它配置覆盖）」
    的原因 —— 用户真机实测（2026-09-17）。
    """
    out = {}
    try:
        r = subprocess.run(["systemctl", "show", "-p", "LoadState", "-p", "UnitFileState",
                            "-p", "ActiveState", "-p", "FragmentPath", "--", unit],
                           capture_output=True, text=True, timeout=15)
        for ln in (r.stdout or "").splitlines():
            if "=" in ln:
                k, v = ln.split("=", 1)
                out[k.strip()] = v.strip()
    except Exception:
        pass
    return out


def _ntp_unit_on_disk(unit):
    """单元文件是否真的在磁盘上（含 /etc 下的符号链接；坏单元/被 mask 的也会命中）"""
    for d in ("/etc/systemd/system/", "/run/systemd/system/",
              "/usr/lib/systemd/system/", "/lib/systemd/system/"):
        p = d + unit
        if os.path.isfile(p) or os.path.islink(p):
            return True
    return False


def ntp_other_daemon_active():
    """正在运行的「非 systemd-timesyncd」NTP 守护进程（chrony / ntpd / ntpsec / openntpd）。

    timedatectl set-ntp 只驱动 systemd-timesyncd：这类机器上开关报"不支持"并不代表时间没同步，
    旧版却把它当失败报给用户（时间其实一直是准的）。
    """
    for unit in NTP_OTHER_DAEMONS:
        try:
            r = subprocess.run(["systemctl", "is-active", "--", unit],
                               capture_output=True, text=True, timeout=10)
            if (r.stdout or "").strip() == "active":
                return unit
        except Exception:
            continue
    return ""


def ntp_diagnose():
    """NTP 设置失败时给出真正的原因和可执行的下一步。

    返回 (code, message, can_fix)；can_fix=True 表示面板能一键搞定
    （装服务 / 解除 mask / 重载 systemd 并直接启动 / 重建坏单元）。
    """
    virt = ""
    try:
        r = subprocess.run(["systemd-detect-virt"], capture_output=True, text=True, timeout=10)
        virt = (r.stdout or "").strip()
    except Exception:
        virt = ""
    if virt and virt != "none" and virt in NTP_VIRT_BLOCKED:
        return ("container",
                f"这台机器是容器（{virt}），时间由宿主机内核统一管理，容器内无法开启 NTP（该由宿主机/服务商负责）",
                False)
    units = ntp_unit_files()
    if not units:
        pkgs = ntp_pkg_candidates()
        if pkgs:
            return ("missing",
                    f"系统里没有 NTP 服务（systemd-timesyncd / chrony 都没有）。面板可以一键安装 {pkgs[0]} 并开启",
                    True)
        return ("missing", "系统里没有 NTP 服务，且没识别出可用的包管理器，请手动安装 chrony 或 systemd-timesyncd", False)
    masked = [n for n, st in units if st == "masked"]
    if masked:
        return ("masked", "NTP 服务被屏蔽（" + "、".join(masked) + "）。面板可以一键解除屏蔽并开启", True)
    other = ntp_other_daemon_active()
    if other:
        return ("other_active",
                f"这台机器用的是 {other}（已在运行）——timedatectl 的 NTP 开关只对 systemd-timesyncd 生效，"
                f"时间同步由 {other} 负责，不需要开这个开关", False)
    bad, stale = [], []
    for unit, _st in units:
        ms = ntp_manager_state(unit)
        load = (ms.get("LoadState") or "").strip()
        if load == "bad":
            frag = ms.get("FragmentPath") or ""
            bad.append(unit + (f"（{frag}）" if frag else ""))
        elif load in ("", "not-found"):
            if _ntp_unit_on_disk(unit):
                stale.append(unit)
    if bad:
        return ("bad_unit",
                "NTP 服务的 systemd 单元加载失败（单元文件损坏，或 /etc/systemd/system/ 下同名 .d/ 里有问题的 drop-in）："
                + "、".join(bad) + "。面板可以重载 systemd 配置并重建/重启该服务", True)
    if stale:
        return ("stale",
                "系统里有 NTP 服务，但 systemd 管理器还没加载它（缓存过期，缺一次 daemon-reload）："
                + "、".join(stale) + "。面板可以重载 systemd 配置并直接启动这个服务（不用动 timedatectl 的开关）", True)
    return ("unknown",
            "timedatectl 没能启用这台机器的 NTP 服务（候选实现：" + "、".join(n for n, _ in units)
            + "）。面板可以重载 systemd 配置并直接启动该服务（绕开 timedatectl 的开关）", True)


def ntp_pkg_candidates():
    """按发行版给出要装的 NTP 包名（Arch/多数发行版的 timesyncd 随 systemd 提供，不用装）"""
    mgr = pkg_mgr()
    if mgr == "apt":
        return ["systemd-timesyncd"]
    if mgr == "dnf":
        return ["chrony"]
    return []


def ntp_repair_service():
    """不走 timedatectl，直接把 NTP 拉起来：重载 systemd 配置 → 解除屏蔽 → 直接 enable --now。

    为什么需要：systemd-timedated 的 set-ntp 只认它自己扫到的单元，遇到
    「单元文件在、管理器没加载」（缓存过期 / 单元损坏）就直接回 "NTP not supported"；
    这个时候真正能让时间同步起来的是 `systemctl enable --now`，而不是继续折腾那个开关。
    返回 (ok, msg)：msg 里带实际启动的单元名。
    """
    if DRY_RUN:
        return True, "DRY_RUN: 重载 systemd 并直接启动 NTP 服务"
    try:
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True, text=True, timeout=30)
    except Exception as e:
        return False, f"重载 systemd 配置失败：{e}"
    started, tried, errs = [], [], []
    for unit in NTP_UNIT_CANDIDATES:
        ms = ntp_manager_state(unit)
        if not (ms.get("FragmentPath") or _ntp_unit_on_disk(unit)):
            continue
        tried.append(unit)
        subprocess.run(["systemctl", "unmask", "--", unit], capture_output=True, text=True, timeout=20)
        r = subprocess.run(["systemctl", "enable", "--now", "--", unit],
                           capture_output=True, text=True, timeout=60)
        if r.returncode == 0:
            started.append(unit)
        else:
            detail = (r.stderr or r.stdout or "").strip().splitlines()
            errs.append(unit + ": " + (detail[-1][:120] if detail else f"退出码 {r.returncode}"))
    if started:
        return True, "、".join(started)
    if tried:
        return False, "尝试启动 " + "、".join(tried) + " 失败：" + "；".join(errs)[:200]
    return False, "没找到可启动的 NTP 服务单元"


def install_ntp_service():
    """安装（缺则装）并启动 NTP 服务，返回 (ok, msg)"""
    if DRY_RUN:
        return True, "DRY_RUN: 安装并启用 NTP 服务"
    pkgs = ntp_pkg_candidates()
    if pkgs:
        ok, msg = install_pkgs(pkgs)
        if not ok:
            return False, "安装 NTP 服务失败：" + msg
    dok, dmsg = ntp_repair_service()
    if dok:
        return True, "NTP 服务已就绪（" + dmsg + "）"
    return False, "NTP 服务装上了但没能启动（" + dmsg + "），请手动执行：systemctl enable --now systemd-timesyncd"


def set_ntp(enable, install=False):
    """$install=True 时先确保系统有 NTP 服务（装 / 解 mask / 重载并直启），再 set-ntp。

    返回 (ok, msg, fix)：fix 非空时前端给出「一键修复」入口
    （install_ntp = 需要先装服务；repair_ntp = 服务在但系统不认，需要重载 systemd 并直接启动）。
    """
    if enable:
        other = ntp_other_daemon_active()
        if other:
            st = time_status()
            note = "（已同步）" if st.get("ntp_synced") else "（服务在运行，时间由它同步）"
            return True, (f"这台机器用 {other} 同步时间{note}；timedatectl 的 NTP 开关只对 "
                          f"systemd-timesyncd 生效，这里不需要开它"), ""
    if install and enable:
        ok, msg = install_ntp_service()
        if not ok:
            return False, msg, ""
    raw = ""
    try:
        r = subprocess.run(["timedatectl", "set-ntp", "true" if enable else "false"],
                           capture_output=True, text=True, timeout=30)
        rc = r.returncode
        raw = (r.stderr or r.stdout or "").strip()[:160]
    except Exception as e:
        rc, raw = 1, f"设置 NTP 异常：{e}"
    if rc != 0:
        code, hint, can = ntp_diagnose()
        if enable:
            # v3.2.42：timedatectl 不认这个服务时，直接启动 NTP 单元（绕开 timedated 那个开关）
            dok, dmsg = ntp_repair_service()
            if dok:
                subprocess.run(["timedatectl", "set-ntp", "true"],
                               capture_output=True, text=True, timeout=30)
                st = time_status()
                note = "（已同步）" if st.get("ntp_synced") else "（服务已启动，首次同步通常几秒到几十秒）"
                tip = f"；timedatectl 原本报「{raw}」，已改为直接启用 {dmsg}" if raw else ""
                return True, f"NTP 自动同步已开启{note}{tip}", ""
        fix = ""
        if can and not install:
            fix = "install_ntp" if code == "missing" else "repair_ntp"
        return False, (raw + "｜" + hint if raw else hint), fix
    st = time_status()
    note = "（已同步）" if st.get("ntp_synced") else "（刚开启，稍等片刻才会同步）"
    return True, f"NTP 自动同步已{'开启' if enable else '关闭'}{note}", ""


# ---------- 主机名 ----------
def set_hostname(name):
    name = str(name or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?", name):
        return False, "主机名无效（字母数字与连字符，不超过 63 字符，不能以连字符开头/结尾）"
    old = os.uname().nodename
    bak = _sys_backup("/etc/hosts") if os.path.isfile("/etc/hosts") else ""
    try:
        r = subprocess.run(["hostnamectl", "set-hostname", name], capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            subprocess.run(["hostname", name], capture_output=True, text=True, timeout=15)
            try:
                with open("/etc/hostname", "w") as f:
                    f.write(name + "\n")
            except Exception as e:
                return False, f"写入 /etc/hostname 失败：{e}"
        # 同步 /etc/hosts 里 127.0.1.1 行（Debian 系）
        try:
            txt = _read_text("/etc/hosts")
            lines, hit = [], False
            for ln in txt.splitlines():
                if ln.startswith("127.0.1.1"):
                    lines.append(f"127.0.1.1 {name}")
                    hit = True
                else:
                    lines.append(ln)
            if not hit:
                lines.append(f"127.0.1.1 {name}")
            with open("/etc/hosts", "w") as f:
                f.write("\n".join(lines).rstrip("\n") + "\n")
        except Exception:
            pass
        return True, f"主机名已从 {old} 改为 {name}" + ("（/etc/hosts 已备份）" if bak else "")
    except Exception as e:
        return False, f"设置主机名异常：{e}"


# ------------------------------- 应用一键部署（v3.1.0） -------------------------------
# 设计要点：
# 1) 容器端口只绑 127.0.0.1，公网访问统一走反代的 80/443（证书/防火墙都由反代模块管）
# 2) compose 与 .env 放 /DockerData/dockercompose/<folder>/（复用既有 compose 能力），
#    数据卷放 /DockerData/apps/<folder>/<sub>（便于一键备份与整机迁移）
# 3) 数据库密码等敏感值只写 .env（权限 600），前端只在部署结果页一次性展示，不回显
APPS_FILE = os.path.join(BASE_DIR, "apps.json")
APP_DATA_BASE = os.environ.get("FW_APP_DATA_BASE", os.path.join(DOCKER_DATA_BASE, "apps"))


def _app_pw(n=24):
    return secrets.token_urlsafe(n)


def mem_info():
    """返回 {total_mb, available_mb, swap_mb}（读取 /proc/meminfo，跨发行版稳定）"""
    info = {"total_mb": 0, "available_mb": 0, "swap_mb": 0}
    try:
        vals = {}
        with open("/proc/meminfo") as f:
            for line in f:
                if ":" not in line:
                    continue
                k, v = line.split(":", 1)
                vals[k.strip()] = int(v.strip().split()[0]) if v.strip().split() else 0
        info["total_mb"] = vals.get("MemTotal", 0) // 1024
        info["available_mb"] = vals.get("MemAvailable", vals.get("MemFree", 0)) // 1024
        info["swap_mb"] = vals.get("SwapTotal", 0) // 1024
    except Exception:
        pass
    return info


def app_mem_guard(tpl_id=None, tpl=None):
    """部署前内存检查 → (ok, level, msg)。level: ok | warn | block

    v3.1.1：sg1 实测教训 —— 956MB 无 swap 的机器上装 MySQL 8 + WordPress，
    内存耗尽导致整机失联（SSH 都握不上手）。低于模板硬性下限直接拦，低于推荐值给出明确警告。"""
    t = tpl or app_template(tpl_id) or {}
    mi = mem_info()
    total, swap = mi["total_mb"], mi["swap_mb"]
    hard = int(t.get("min_mem_mb") or 900)
    soft = int(t.get("warn_mem_mb") or max(hard, 1800))
    name = t.get("name", tpl_id or "应用")
    if not total:
        return True, "ok", ""      # 读不到内存信息时不拦（避免误伤）
    if total < hard:
        return False, "block", (
            f"本机内存 {total}MB（swap {swap}MB），低于 {name} 的最低要求 {hard}MB —— "
            f"贸然部署会把机器打爆（实测会整机失联，连 SSH 都连不上）。"
            f"建议：① 先加 swap（推荐 1-2GB）；② 改用更轻的应用（如 Typecho）；③ 升级实例规格。")
    if total < soft or (swap == 0 and total < soft + 512):
        # 措辞要跟上现实：已经有 swap 就别再叫用户去加 swap（否则像没读自己的数据）
        if swap == 0:
            tip = "本机没有 swap，建议先加 1-2GB swap（「系统」页可一键加）"
        elif swap < total:
            tip = f"swap 仅 {swap}MB，可用内存 {mi.get('available_mb', 0)}MB"
        else:
            tip = f"已有 {swap}MB swap 兜底，可用内存 {mi.get('available_mb', 0)}MB"
        return True, "warn", (
            f"内存偏紧：本机 {total}MB、{tip}。{name} 在这种配置上首次启动（数据库初始化）会比较慢、"
            f"也可能因内存不足失败。建议加 swap 或升级规格；确认要继续吗？")
    return True, "ok", ""


def app_db_tune(tpl_id, tpl=None):
    """按机器内存给出数据库低内存参数（低配机器能显著降低打爆风险）"""
    t = tpl or app_template(tpl_id) or {}
    mi = mem_info()
    total = mi["total_mb"] or 2048
    pool = 64 if total < 1600 else 128
    args = [f"--innodb-buffer-pool-size={pool}M", "--performance-schema=0", "--max-connections=50"]
    if (t.get("db") == "mysql") and (t.get("images", {}).get("db", "").startswith("mysql")):
        args.append("--innodb-redo-log-capacity=64M")
    return args


APP_TEMPLATES = {
    "wordpress": {
        "name": "WordPress", "icon": "📝",
        "desc": "最流行的博客 / 建站程序，PHP + MySQL",
        # v3.1.1：默认数据库由 mysql:8.0 换成 mariadb:11 —— MySQL 8 在 1GB 机器上初始化即打爆内存
        # （sg1 实测：956MB 无 swap，部署中整机失联）。MariaDB 同协议、更省内存。
        "images": {"main": "wordpress:latest", "db": "mariadb:11"},
        "default_port": 8080, "container_port": 80, "db": "mysql",
        "upload_mb": 32, "websocket": False, "require_domain": False, "min_mem_mb": 900, "warn_mem_mb": 1800,
        "notes": ["首次访问会进入 WordPress 安装向导（需要人工填写站点标题与管理员账号）",
                  "数据库连接信息已自动注入，无需手填"],
    },
    "typecho": {
        "name": "Typecho", "icon": "🪶",
        "desc": "轻量博客程序，资源占用小",
        "images": {"main": "joyqi/typecho:nightly-php8.2-apache", "db": "mariadb:11"},
        "default_port": 8081, "container_port": 80, "db": "mysql",
        "upload_mb": 32, "websocket": False, "require_domain": False, "min_mem_mb": 700, "warn_mem_mb": 1200,
        "notes": ["Typecho 官方作者镜像只有 nightly 标签（无正式版 tag）；如需固定版本可在「镜像」里改成自己的镜像",
                  "首次访问进入 Typecho 安装向导"],
    },
    "nextcloud": {
        "name": "Nextcloud", "icon": "☁️",
        "desc": "私有网盘 / 协同办公套件",
        "images": {"main": "nextcloud:stable-apache", "db": "mariadb:11"},
        "default_port": 8082, "container_port": 80, "db": "mysql",
        "upload_mb": 512, "websocket": False, "require_domain": False, "min_mem_mb": 1200, "warn_mem_mb": 2048,
        "notes": ["建议内存 ≥1GB；首次启动初始化数据库需要 1-2 分钟",
                  "已自动配置受信任域名 / 反代协议（HTTPS 由面板反代提供）",
                  "上传大小默认 512MB，可在反代条目里调整"],
    },
    "vaultwarden": {
        "name": "Vaultwarden", "icon": "🔐",
        "desc": "轻量 Bitwarden 兼容密码管理器（Rust 实现）",
        "images": {"main": "vaultwarden/server:latest"},
        "default_port": 8083, "container_port": 80, "db": "sqlite",
        "upload_mb": 32, "websocket": True, "require_domain": True, "min_mem_mb": 512, "warn_mem_mb": 900,
        "notes": ["必须绑定域名并签发证书：浏览器加密接口（Web Crypto）要求 HTTPS 安全上下文，纯 IP 访问无法登录",
                  "反代自动开启 WebSocket（实时同步需要）",
                  "后台管理令牌已自动生成，在部署结果页可查看"],
    },
}
APP_IDS = tuple(APP_TEMPLATES.keys())


def app_template(tid):
    return APP_TEMPLATES.get(str(tid or "").strip().lower())


def app_compose_text(tpl_id, ctx):
    """按模板生成 docker-compose.yml。ctx: {port, container_port, domain, data_dir, images, db_pw, db_root_pw, admin_token}"""
    t = app_template(tpl_id)
    if not t:
        raise ValueError("未知应用模板: %s" % tpl_id)
    port, cport = int(ctx["port"]), int(t["container_port"])
    bind = (ctx.get("bind") or "127.0.0.1").strip()
    img = ctx.get("images") or {}
    main_img = (img.get("main") or t["images"]["main"]).strip()
    db_img = (img.get("db") or t["images"].get("db") or "").strip()
    data_dir = ctx["data_dir"]
    dom = (ctx.get("domain") or "").strip()
    lines = ["# FW-Panel2 应用: %s（由面板自动生成，手工修改会被下次部署覆盖）" % t["name"],
             "services:"]
    db = t.get("db")
    if db in ("mysql",):
        lines += [
            "  db:",
            f"    image: {db_img}",
            "    restart: unless-stopped",
            *(["    command:", "      - " + "\n      - ".join(ctx.get("db_tune") or [])] if ctx.get("db_tune") else []),
            "    environment:",
            "      MYSQL_DATABASE: appdb",
            "      MYSQL_USER: appuser",
            "      MYSQL_PASSWORD: ${DB_PASSWORD}",
            "      MYSQL_ROOT_PASSWORD: ${DB_ROOT_PASSWORD}",
            "    volumes:",
            f"      - {data_dir}/db:/var/lib/mysql",
            "    healthcheck:",
            # ⚠ mariadb 官方镜像里没有 mysqladmin（只有 mariadb-admin/healthcheck.sh）——
            # 2026-09-11 实测：给 mariadb 用 mysqladmin 会一直 unhealthy，依赖它的应用起不来。
            # 用 $$ 转义让容器内部展开自己的 MYSQL_ROOT_PASSWORD（compose 解析期不插值）。
            ("      test: [\"CMD-SHELL\", \"mysqladmin ping -h 127.0.0.1 -uroot -p$$MYSQL_ROOT_PASSWORD --silent\"]"
             if db_img.startswith("mysql")
             else "      test: [\"CMD-SHELL\", \"mariadb-admin ping -h 127.0.0.1 -uroot -p$$MYSQL_ROOT_PASSWORD --silent || mysqladmin ping -h 127.0.0.1 -uroot -p$$MYSQL_ROOT_PASSWORD --silent\"]"),
            "      interval: 10s",
            "      timeout: 5s",
            "      retries: 12",
            "    networks: [appnet]",
        ]
    if tpl_id == "wordpress":
        lines += [
            "  app:",
            f"    image: {main_img}",
            "    restart: unless-stopped",
            "    depends_on:",
            "      db:",
            "        condition: service_healthy",
            "    environment:",
            "      WORDPRESS_DB_HOST: db:3306",
            "      WORDPRESS_DB_NAME: appdb",
            "      WORDPRESS_DB_USER: appuser",
            "      WORDPRESS_DB_PASSWORD: ${DB_PASSWORD}",
            "    volumes:",
            f"      - {data_dir}/html:/var/www/html",
            "    ports:",
            "      - %s:%d:%d" % (bind, port, cport),
            "    networks: [appnet]",
        ]
    elif tpl_id == "typecho":
        lines += [
            "  app:",
            f"    image: {main_img}",
            "    restart: unless-stopped",
            "    depends_on:",
            "      db:",
            "        condition: service_healthy",
            "    environment:",
            "      TYPECHO_DB_HOST: db",
            '      TYPECHO_DB_PORT: "3306"',
            "      TYPECHO_DB_USER: appuser",
            "      TYPECHO_DB_PASSWORD: ${DB_PASSWORD}",
            "      TYPECHO_DB_NAME: appdb",
            "      TYPECHO_SITE_URL: " + ("https://" + dom if dom else ""),
            "    volumes:",
            f"      - {data_dir}/html:/var/www/html",
            "      - {d}/data:/data".format(d=data_dir),
            "    ports:",
            "      - %s:%d:%d" % (bind, port, cport),
            "    networks: [appnet]",
        ]
    elif tpl_id == "nextcloud":
        lines += [
            "  app:",
            f"    image: {main_img}",
            "    restart: unless-stopped",
            "    depends_on:",
            "      db:",
            "        condition: service_healthy",
            "    environment:",
            "      MYSQL_HOST: db",
            "      MYSQL_DATABASE: appdb",
            "      MYSQL_USER: appuser",
            "      MYSQL_PASSWORD: ${DB_PASSWORD}",
            "      NEXTCLOUD_ADMIN_USER: admin",
            "      NEXTCLOUD_ADMIN_PASSWORD: ${ADMIN_PASSWORD}",
            "      NEXTCLOUD_TRUSTED_DOMAINS: " + (dom or "localhost"),
            "      TRUSTED_PROXIES: 172.16.0.0/12 10.0.0.0/8 127.0.0.1",
            "      OVERWRITEPROTOCOL: https" if dom else "      OVERWRITEPROTOCOL: http",
            "      OVERWRITEHOST: " + dom if dom else "      OVERWRITEHOST: """,
            "      NEXTCLOUD_DATA_DIR: /var/www/html/data",
            "    volumes:",
            f"      - {data_dir}/html:/var/www/html",
            "    ports:",
            "      - %s:%d:%d" % (bind, port, cport),
            "    networks: [appnet]",
        ]
    elif tpl_id == "vaultwarden":
        lines += [
            "  app:",
            f"    image: {main_img}",
            "    restart: unless-stopped",
            "    environment:",
            "      DOMAIN: " + ("https://" + dom if dom else "http://localhost"),
            '      SIGNUPS_ALLOWED: "true"',
            "      ADMIN_TOKEN: ${ADMIN_TOKEN}",
            '      WEBSOCKET_ENABLED: "true"',
            "    volumes:",
            f"      - {data_dir}/data:/data",
            "    ports:",
            "      - %s:%d:%d" % (bind, port, cport),
            "    networks: [appnet]",
        ]
    lines += ["networks:", "  appnet:", "    driver: bridge"]
    return "\n".join(lines) + "\n"


def app_env_text(tpl_id, ctx):
    t = app_template(tpl_id)
    rows = []
    if t.get("db") == "mysql":
        rows += ["DB_PASSWORD=%s" % ctx["db_pw"], "DB_ROOT_PASSWORD=%s" % ctx["db_root_pw"]]
    if tpl_id == "nextcloud":
        rows += ["ADMIN_PASSWORD=%s" % ctx["admin_pw"]]
    if tpl_id == "vaultwarden":
        rows += ["ADMIN_TOKEN=%s" % ctx["admin_token"]]
    return "\n".join(rows) + "\n"


def app_compose_dir(folder):
    return os.path.join(COMPOSE_BASE, folder)


def app_data_dir(folder):
    return os.path.join(APP_DATA_BASE, folder)


# ⚠ 单进程多线程（ThreadingHTTPServer + 后台任务线程）里，任何 store 的「读盘 → 改 → 写盘」
# 都必须互斥：否则 A 线程读完快照、B 线程把记录删了，A 再整表写回 → **已删记录被复活**。
# 这是 v3.1.1「用户删掉的应用又回来了」的同一类问题，v3.2.0 用全局锁收口。
STORE_LOCK = threading.RLock()


class AppStore:
    """应用记录：/etc/fwpanel/apps.json（权限 600）"""

    def __init__(self):
        self.apps = self._load()

    def _load(self):
        try:
            with open(APPS_FILE) as f:
                d = json.load(f)
            return d.get("apps", []) if isinstance(d, dict) else []
        except Exception:
            return []

    def save(self):
        with STORE_LOCK:
            self._save_unlocked()

    def _save_unlocked(self):
        try:
            os.makedirs(BASE_DIR, exist_ok=True)
            tmp = APPS_FILE + ".tmp"
            with open(tmp, "w") as f:
                json.dump({"apps": self.apps}, f, indent=2, ensure_ascii=False)
            os.chmod(tmp, 0o600)
            os.replace(tmp, APPS_FILE)
        except OSError:
            pass

    def get(self, aid):
        for a in self.apps:
            if a.get("id") == aid:
                return a
        return None

    def add(self, entry):
        # ⚠ 一律「重新读盘 → 改 → 写回」+ 全程持锁：部署任务持有的是创建时的快照，
        # 若直接整表覆写，会把这期间用户删除的记录**复活**（单测已抓到此问题）
        with STORE_LOCK:
            fresh = AppStore()
            entry = dict(entry)
            entry.setdefault("id", secrets.token_hex(6))
            fresh.apps.append(entry)
            fresh._save_unlocked()
            self.apps = fresh.apps
            return entry

    def update(self, aid, **kw):
        with STORE_LOCK:
            fresh = AppStore()
            a = fresh.get(aid)
            if not a:
                self.apps = fresh.apps      # 记录已被删除：不要把它写回去
                return None
            a.update(kw)
            # 落盘前再确认一次：本函数执行期间若记录已消失，宁可放弃写入也不要复活它
            again = AppStore()
            if not again.get(aid):
                self.apps = again.apps
                return None
            fresh._save_unlocked()
            self.apps = fresh.apps
            return a

    def remove(self, aid):
        with STORE_LOCK:
            fresh = AppStore()
            keep = [a for a in fresh.apps if a.get("id") != aid]
            if len(keep) != len(fresh.apps):
                fresh.apps = keep
                fresh._save_unlocked()
            self.apps = fresh.apps


def _locked(fn):
    """把 store 的写操作串行化：单进程多线程里「读盘→改→写盘」必须互斥（否则复活已删记录）"""
    @functools.wraps(fn)
    def wrapper(*a, **kw):
        with STORE_LOCK:
            return fn(*a, **kw)
    return wrapper


# 其余 store 同样存在「读-改-写」模式（规则/反代/站点），统一套锁
for _cls, _meths in ((RuleStore, ("save", "add", "remove")),
                     (ProxyStore, ("save", "add", "remove")),
                     (SiteStore, ("save", "add", "update", "remove"))):
    for _m in _meths:
        _f = getattr(_cls, _m, None)
        if _f is not None and not getattr(_f, "__wrapped_locked__", False):
            _g = _locked(_f)
            _g.__wrapped_locked__ = True
            setattr(_cls, _m, _g)


def create_docker_dirs():
    """在根目录创建 /DockerData 及三个核心子目录（幂等，已存在不报错）"""
    if DRY_RUN:
        return True, f"DRY_RUN: 创建目录（{DOCKER_DATA_BASE} + {len(DOCKER_DATA_DIRS)} 个子目录）"
    created = []
    try:
        base = DOCKER_DATA_BASE
        os.makedirs(base, exist_ok=True)
        created.append(base)
        for sub in DOCKER_DATA_DIRS:
            d = os.path.join(base, sub)
            os.makedirs(d, exist_ok=True)
            created.append(d)
    except Exception as e:
        return False, f"创建目录失败: {e}"
    return True, f"已创建 {len(created)} 个目录：{DOCKER_DATA_BASE}（含 {len(DOCKER_DATA_DIRS)} 个核心子目录）"


def set_docker_data_root():
    """配置 Docker 镜像存储目录 → daemon.json data-root=/DockerData/dockerimage。
    保留 daemon.json 已有配置项（合并写入），幂等。返回 (ok, msg)"""
    if DRY_RUN:
        return True, "DRY_RUN: 配置 data-root"
    target = os.path.join(DOCKER_DATA_BASE, "dockerimage")
    try:
        # 先确保目录存在
        os.makedirs(target, exist_ok=True)
        d = os.path.dirname(DOCKER_DAEMON_JSON)
        os.makedirs(d, exist_ok=True)
        # 读已有配置合并（保留其他字段如 registry-mirrors）
        conf = {}
        if os.path.exists(DOCKER_DAEMON_JSON):
            try:
                with open(DOCKER_DAEMON_JSON) as f:
                    conf = json.load(f)
            except Exception:
                conf = {}
        conf["data-root"] = target
        tmp = DOCKER_DAEMON_JSON + ".tmp"
        with open(tmp, "w") as f:
            json.dump(conf, f, indent=2)
            f.write("\n")
        os.replace(tmp, DOCKER_DAEMON_JSON)
        # 重启 docker 使配置生效
        subprocess.run(["systemctl", "restart", "docker"],
                       capture_output=True, text=True, timeout=120)
    except Exception as e:
        return False, f"配置失败: {e}"
    return True, f"镜像存储已指向 {target}（Docker 已重启）"


def nginx_supports_reject_handshake():
    """nginx >= 1.19.4 支持 ssl_reject_handshake（未匹配 SNI 直接拒绝 TLS 握手）"""
    try:
        r = subprocess.run(["nginx", "-v"], capture_output=True, text=True, timeout=10)
        m = re.search(r"nginx/(\d+)\.(\d+)", (r.stderr or "") + (r.stdout or ""))
        if m:
            return (int(m.group(1)), int(m.group(2))) >= (1, 19)
    except Exception:
        pass
    return False


def ensure_nginx_default():
    """写入 nginx 默认兜底配置（default_server：未匹配域名一律 444 / 拒绝 TLS 握手）
    确保公网 IP 直连 80/443 无法访问到任何反代内容（禁止 IP+端口访问的根基）"""
    conf_dir = nginx_conf_dir()
    if not conf_dir or DRY_RUN:
        return
    # 禁用发行版自带默认站点：必须移出 sites-enabled 目录
    # （Debian include sites-enabled/* 不限后缀，仅改名 .bak 仍会被加载 → duplicate default_server）
    for f in ("/etc/nginx/sites-enabled/default",
              "/etc/nginx/sites-enabled/000-default"):
        if os.path.exists(f):
            target = f.replace("/sites-enabled/", "/sites-available/") + ".fwpanel-bak"
            if not os.path.isdir(os.path.dirname(target)):
                target = "/etc/fwpanel/" + os.path.basename(f) + ".fwpanel-bak"
            if not os.path.exists(target):
                try:
                    os.rename(f, target)
                    log(f"已禁用系统默认站点: {f} → {target}")
                except OSError:
                    pass
    # 升级清理：移除旧版兜底文件名变体（避免 duplicate default server 冲突）
    for f in ("00-fwpanel.conf", "fwpanel.conf"):
        p = os.path.join(conf_dir, f)
        if os.path.isfile(p):
            try:
                os.remove(p)
                log(f"已清理旧版兜底配置: {p}")
            except OSError:
                pass
    conf = os.path.join(conf_dir, "fwpanel-default.conf")
    content = ("# FW-Panel2 默认兜底\n"
               "server {\n"
               "    listen 80 default_server;\n"
               "    server_name _;\n"
               f"    location /.well-known/acme-challenge/ {{ root {ACME_WEBROOT}; }}\n"
               "    location / { return 444; }\n"
               "}\n")
    # nginx >= 1.19.4：443 未匹配 SNI 直接拒绝握手（IP 直连 443 无法访问）
    if nginx_supports_reject_handshake():
        content += ("server {\n"
                    "    listen 443 ssl default_server;\n"
                    "    ssl_reject_handshake on;\n"
                    "    server_name _;\n"
                    "}\n")
    try:
        existing = ""
        if os.path.exists(conf):
            with open(conf) as f:
                existing = f.read()
        if existing == content:
            return  # 幂等，无需重写
        with open(conf, "w") as f:
            f.write(content)
        log("nginx 默认兜底配置已更新（default_server 接管未匹配请求）")
    except OSError:
        pass


# ------------------------------- BBR -------------------------------

IPV6_SYSCTL = "/etc/sysctl.d/99-fwpanel-ipv6.conf"
GAI_CONF = "/etc/gai.conf"


def ipv6_status():
    """IPv6 状态：v4_first（IPv6 开+IPv4 优先）/ disabled / enabled"""
    try:
        with open("/proc/sys/net/ipv6/conf/all/disable_ipv6") as f:
            disabled = f.read().strip() == "1"
    except Exception:
        disabled = True
    v4_first = False
    try:
        with open(GAI_CONF) as f:
            for line in f:
                s = line.strip()
                if s.startswith("precedence ::ffff:0:0/96") and not s.startswith("#"):
                    v4_first = True
                    break
    except Exception:
        pass
    if disabled:
        return "disabled"
    return "v4_first" if v4_first else "enabled"


def set_ipv6_mode(mode):
    """设置 IPv6 模式：v4_first / disable / enable（写 sysctl.d + gai.conf，立即生效）"""
    if mode not in ("v4_first", "disable", "enable"):
        return False, "mode 必须是 v4_first / disable / enable"
    disable = "1" if mode == "disable" else "0"
    # 1. sysctl 持久化配置 + 立即生效
    content = (f"net.ipv6.conf.all.disable_ipv6={disable}\n"
               f"net.ipv6.conf.default.disable_ipv6={disable}\n")
    try:
        os.makedirs("/etc/sysctl.d", exist_ok=True)
        tmp = IPV6_SYSCTL + ".tmp"
        with open(tmp, "w") as f:
            f.write(content)
        os.replace(tmp, IPV6_SYSCTL)
        if not DRY_RUN:
            r = subprocess.run(["sysctl", "--system"], capture_output=True, text=True, timeout=30)
            if r.returncode != 0:
                return False, f"sysctl 应用失败: {(r.stderr or r.stdout).strip()[:200]}"
            for k in ("net.ipv6.conf.all.disable_ipv6",
                      "net.ipv6.conf.default.disable_ipv6"):
                subprocess.run(["sysctl", "-w", f"{k}={disable}"],
                               capture_output=True, text=True, timeout=10)
    except OSError as e:
        return False, f"写入 {IPV6_SYSCTL} 失败: {e}"
    # 2. gai.conf：IPv4 优先规则（v4_first 添加，其余注释掉）
    try:
        if mode == "v4_first":
            if not os.path.exists(GAI_CONF):
                with open(GAI_CONF, "w") as f:
                    f.write("")
            with open(GAI_CONF) as f:
                lines = f.read().splitlines()
            if not any(s.strip().startswith("precedence ::ffff:0:0/96")
                       and not s.strip().startswith("#") for s in lines):
                lines.append("precedence ::ffff:0:0/96 100")
                with open(GAI_CONF, "w") as f:
                    f.write("\n".join(lines) + "\n")
        else:
            if os.path.exists(GAI_CONF):
                with open(GAI_CONF) as f:
                    lines = f.read().splitlines()
                changed = False
                for i, s in enumerate(lines):
                    if s.strip().startswith("precedence ::ffff:0:0/96") \
                            and not s.strip().startswith("#"):
                        lines[i] = "# " + s.lstrip("# ")
                        changed = True
                if changed:
                    with open(GAI_CONF, "w") as f:
                        f.write("\n".join(lines) + "\n")
    except OSError as e:
        return False, f"gai.conf 修改失败: {e}"
    label = {"v4_first": "IPv4 优先（IPv6 保持开启）",
             "disable": "已禁用 IPv6",
             "enable": "已开启 IPv6（系统默认优先级）"}[mode]
    return True, f"设置完成：{label}"


def current_cc():
    """当前内核实际生效的拥塞控制算法（读不到就返回空串，前端据此决定显示什么）。"""
    try:
        with open("/proc/sys/net/ipv4/tcp_congestion_control") as f:
            return f.read().strip()
    except OSError:
        return ""


def bbr_status():
    """BBR 是否已开启"""
    try:
        with open("/proc/sys/net/ipv4/tcp_congestion_control") as f:
            return f.read().strip() == "bbr"
    except Exception:
        return False


def bbr_module_exists():
    """内核是否带有 bbr 模块文件（Debian 等发行版 bbr 为模块化编译）"""
    try:
        rel = os.uname().release
        for ext in ("ko", "ko.xz", "ko.zst", "ko.gz"):
            if os.path.exists(f"/lib/modules/{rel}/kernel/net/ipv4/tcp_bbr.{ext}"):
                return True
        return False
    except Exception:
        return False


def bbr_available():
    """内核是否支持 BBR（含模块化：已加载/可加载/模块文件存在）"""
    try:
        with open("/proc/sys/net/ipv4/tcp_available_congestion_control") as f:
            if "bbr" in f.read():
                return True
    except Exception:
        pass
    # 尝试加载模块（Debian 系 bbr 是 tcp_bbr.ko，设置时本可自动加载，这里主动探测）
    try:
        r = subprocess.run(["modprobe", "tcp_bbr"], capture_output=True, text=True, timeout=10)
        if r.returncode == 0:
            return True
    except Exception:
        pass
    return bbr_module_exists()


def enable_bbr():
    """开启 BBR：写入 sysctl 配置（持久化）并立即生效，回读校验"""
    if DRY_RUN:
        log("[dry-run] 写入 BBR sysctl 配置（跳过）")
        return True, "dry-run"
    if not bbr_available():
        return False, "内核不支持 BBR（需 Linux 4.9+ 且内核包含 bbr 模块）"
    conf = os.environ.get("FW_BBR_CONF", "/etc/sysctl.d/99-fwpanel-bbr.conf")
    content = "net.core.default_qdisc = fq\nnet.ipv4.tcp_congestion_control = bbr\n"
    try:
        with open(conf, "w") as f:
            f.write(content)
    except OSError as e:
        return False, f"写入配置失败: {e}"
    try:
        r1 = subprocess.run(["sysctl", "-w", "net.core.default_qdisc=fq"],
                            capture_output=True, text=True, timeout=10)
        if r1.returncode != 0:
            return False, f"设置 qdisc 失败: {(r1.stderr or r1.stdout).strip()[:200]}"
        r2 = subprocess.run(["sysctl", "-w", "net.ipv4.tcp_congestion_control=bbr"],
                            capture_output=True, text=True, timeout=10)
        if r2.returncode != 0:
            return False, f"设置 BBR 失败: {(r2.stderr or r2.stdout).strip()[:200]}"
    except FileNotFoundError:
        return False, "sysctl 不可用（配置已写入，重启后生效）"
    except Exception:
        return False, "sysctl 应用失败（配置已写入，重启后生效）"
    # 回读校验：确认内核实际生效
    if not bbr_status():
        return False, "BBR 配置已写入但内核未生效（可能被其他 sysctl 配置覆盖），请重启后检查 /proc/sys/net/ipv4/tcp_congestion_control"
    return True, "BBR 已开启（回读校验通过）"


# ------------------------------- HTTP 服务 -------------------------------

class PanelHandler(BaseHTTPRequestHandler):
    server_version = f"fwpanel2/{CURRENT_VERSION}"

    def log_message(self, fmt, *args):   # 静默默认日志，避免刷屏
        pass

    # ---------- 基础 ----------
    def _send(self, code, body, ctype="application/json; charset=utf-8", cache=None, extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        # 面板 HTML 与接口一律不缓存：升级后浏览器必须拿到新页面，
        # 否则会继续渲染旧版应用（用户实测：升级后页面异常，只能清缓存才恢复）
        self.send_header("Cache-Control", cache or "no-store")
        self.send_header("Pragma", "no-cache")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if getattr(self, "_head_only", False):     # HEAD 请求只回头，不回体
            return
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            # v3.0.1：客户端提前断开（浏览器切页/探活超时）不是错误，静默即可——
            # 旧实现会往 journalctl 里刷一整段 ConnectionResetError 堆栈
            pass

    def _read_json(self):
        try:
            length = int(self.headers.get("Content-Length", 0))
            if length <= 0:
                return {}
            return json.loads(self.rfile.read(length))
        except (ValueError, json.JSONDecodeError):
            return {}

    def _token(self):
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            return auth[7:].strip()
        return ""

    def _require_auth(self):
        """会话 Bearer 或联邦 X-Fwpanel-Token 均可（返回 'fed' 标记联邦会话）"""
        fed = self.headers.get(FED_HEADER, "")
        if fed and self.server.auth.check_fed(fed):
            return "fed"
        token = self._token()
        if not token or not self.server.auth.check(token):
            self._send(401, {"error": "未登录或登录已过期"})
            return None
        return token

    def _require_local(self):
        """仅允许本机 Web 登录会话（拒绝联邦令牌）——联邦配置/节点管理等高危操作"""
        token = self._token()
        if token and self.server.auth.check(token):
            return token
        self._send(401, {"error": "需要本机面板登录"})
        return None

    # ---------- 路由 ----------
    def do_HEAD(self):
        """HEAD = GET 的头（不做请求体）。之前直接 501，curl -I 与部分客户端会误判"""
        self._head_only = True
        try:
            self.do_GET()
        finally:
            self._head_only = False

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/" or path == "/index.html":
            self._serve_static("index.html")
        elif path == "/favicon.ico":
            self._serve_static("favicon.ico")
        elif path.startswith("/static/vendor/"):
            self._serve_static(path[len("/static/"):])
        elif path.startswith("/static/fonts/"):
            self._serve_static(path[len("/static/"):])
        elif path == "/api/bbr":
            self._api_bbr()
        elif path == "/api/traffic":
            self._api_traffic()
        elif path == "/api/procs":
            self._api_procs()
        elif path == "/api/ipv6":
            self._api_ipv6()
        elif path == "/api/cert":
            self._api_cert()
        elif path.startswith("/api/cert/"):
            self._api_cert_action(path.rsplit("/", 1)[1])
        elif path == "/api/status":
            self._api_status()
        elif path == "/api/upgrade/check":
            self._api_upgrade_check()
        elif path == "/api/ssh":
            self._api_ssh()
        elif path == "/api/ssh/policy":
            self._api_ssh_policy()
        elif path == "/api/ssh/keys":
            self._api_ssh_keys()
        elif path == "/api/ssh/allow-ips":
            self._api_ssh_allow_ips()
        elif path == "/api/bruteforce":
            self._api_bruteforce()
        elif path == "/api/proxy":
            self._api_proxy()
        elif path == "/api/version":
            self._api_version()
        elif path == "/api/theme":
            self._api_theme()
        elif path == "/api/system":
            self._api_system()
        elif path == "/api/system/timezones":
            self._send(200, {"zones": timezone_list(), "common": COMMON_TIMEZONES,
                             "current": time_status().get("timezone", "")})
        elif path == "/api/system/dns/test":
            self._api_system_dns_test()
        elif path == "/api/apps":
            self._api_apps()
        elif path == "/api/apps/port-check":
            self._api_app_port_check()
        elif path.startswith("/api/apps/") and path.endswith("/logs"):
            self._api_app_logs(path[len("/api/apps/"):].strip("/").split("/")[0])
        elif path == "/api/sites":
            self._api_sites()
        elif path.startswith("/api/sites/"):
            parts = path[len("/api/sites/"):].strip("/").split("/")
            sid = parts[0]
            action = parts[1] if len(parts) > 1 else ""
            if action == "logs":
                self._api_site_logs(sid)
            elif action == "stats":
                self._api_site_stats(sid)
            elif action == "files":
                self._api_site_files(sid)
            elif action == "download":
                self._api_site_download(sid)
            else:
                self._send(404, {"error": "Not Found"})
        elif path == "/api/docker":
            self._api_docker_status()
        elif path == "/api/docker/containers":
            self._api_docker_containers()
        elif path == "/api/docker/images":
            self._api_docker_images()
        elif path == "/api/docker/stats":
            self._api_docker_stats()
        elif path == "/api/docker/dirs":
            self._api_docker_dirs_status()
        elif path == "/api/docker/compose":
            self._api_docker_compose_list()
        elif path.startswith("/api/docker/logs/"):
            self._api_docker_logs(path[len("/api/docker/logs/"):])
        elif path == "/api/rules":
            self._api_list_rules()
        elif path == "/api/logout":
            token = self._token()
            if token:
                self.server.auth.logout(token)
            self._send(200, {"ok": True})
        elif path == "/api/probe/config":
            self._api_probe_config_get()
        elif path == "/api/probe/state":
            self._api_probe_state()
        elif path == "/api/probe/nodes":
            self._api_probe_nodes()
        elif path == "/api/fed":
            self._api_fed_status()
        elif path == "/api/fed/id":
            # v3.3.36：公开身份（版本 + 联邦是否开启 + 令牌指纹），用于比对令牌是否一致
            self._api_fed_identity()
        elif path == "/api/fed/nodes":
            self._api_fed_nodes_list()
        elif path.startswith("/api/fed/nodes/") and path.endswith("/probe"):
            self._api_fed_node_probe(path.split("/")[4])
        elif path.startswith("/api/fed/"):
            # 终端 WebSocket 升级由 _api_fed_proxy 内部识别（HTTP 头含 Upgrade）
            self._api_fed_proxy()
        elif path == "/api/backup":
            self._api_backup_list()
        elif path == "/api/backup/download":
            self._api_backup_download(parsed.query)
        elif path == "/api/backup/preview":
            self._api_backup_preview(parsed.query)
        elif path.startswith("/api/tasks/"):
            self._api_task_status(path[len("/api/tasks/"):])
        elif path == "/api/term/ws":
            self._api_term_ws()
        elif path == "/api/term/info":
            self._api_term_info()
        else:
            self._send(404, {"error": "Not Found"})

    # ---------- 长任务状态（v2.1.18：异步长任务轮询） ----------
    def _run_long_task(self, action, fn, *args):
        """长任务统一入口：fn 返回 (ok, msg)。
        DRY_RUN/测试环境 → 同步执行直接返回（既有测试语义不变）；
        真实环境 → start_task 后台执行，立即返回 task_id 供前端轮询。"""
        if DRY_RUN:
            try:
                ok, msg = fn(*args)
            except Exception as e:
                ok, msg = False, f"任务异常: {e}"
            self._send(200 if ok else 500, {"ok": ok, "msg": msg})
            return None
        tid = start_task(action, fn, *args)
        self._send(200, {"ok": True, "task": tid,
                         "msg": "任务已开始，后台执行中（可在页面停留等待自动完成）"})
        return tid

    def _api_task_status(self, tid):
        """GET /api/tasks/<id> → 后台任务状态 {status: running|ok|error, ok, msg}"""
        token = self._require_auth()
        if token is None:
            return
        t = get_task(tid.strip())
        if t is None:
            self._send(404, {"error": "任务不存在或已过期"})
            return
        self._send(200, t)

    # ---------- Web 终端（v2.1.19） ----------
    def _api_term_info(self):
        """GET /api/term/info → 终端可用性：term 用户存在、并发占用"""
        token = self._require_auth()
        if token is None:
            return
        with _term_conns_lock:
            busy = _term_conns
        self._send(200, {
            "available": _term_ensure_user() if os.geteuid() == 0 else True,
            "busy": busy, "max": TERM_MAX_CONNS,
            "user": TERM_USER,
        })

    def _api_term_key_upload(self):
        """POST /api/term/key {content, filename?} → 把操作电脑上的私钥临时上传到
        term 用户 ~/.ssh/fwterm_*.pem（600），返回面板机路径供 ssh -i 使用。
        面板不持久保存：终端关闭时前端调 DELETE 删除；服务重启也会清残留。
        支持经联邦代理转发（远程节点开终端时密钥落在节点）。"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        content = data.get("content", "")
        if not isinstance(content, str) or not content.strip():
            self._send(400, {"error": "内容为空"})
            return
        # 安全校验：必须是 PEM 私钥（拒绝任意文件写入）
        head = content.lstrip().encode()[:60]
        if b"PRIVATE KEY" not in head and not content.lstrip().startswith("-----BEGIN"):
            self._send(400, {"error": "不是有效的私钥文件（需 PEM 格式）"})
            return
        try:
            import pwd
            pw = pwd.getpwnam(TERM_USER)
            ssh_dir = os.path.join(pw.pw_dir, ".ssh")
            uid, gid = pw.pw_uid, pw.pw_gid
        except KeyError:
            ssh_dir = os.path.join(os.path.expanduser("~"), ".ssh")
            uid = gid = os.geteuid()
        try:
            os.makedirs(ssh_dir, mode=0o700, exist_ok=True)
            if uid != os.geteuid():
                os.chown(ssh_dir, uid, gid)
        except Exception:
            pass
        fname = "fwterm_" + secrets.token_hex(8) + ".pem"
        fpath = os.path.join(ssh_dir, fname)
        try:
            with open(fpath, "w", encoding="utf-8") as f:
                f.write(content)
            os.chmod(fpath, 0o600)
            if uid != os.geteuid():
                os.chown(fpath, uid, gid)
        except Exception as e:
            self._send(500, {"error": f"写入失败: {e}"})
            return
        _term_audit("key_upload", fname)
        self._send(200, {"path": fpath})

    def _api_term_key_delete(self):
        """DELETE /api/term/key {path} → 删除临时上传的私钥（仅限 fwterm_ 前缀，防穿越）"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        fpath = str(data.get("path", ""))
        base = os.path.basename(fpath)
        if not base.startswith("fwterm_") or not base.endswith(".pem"):
            self._send(400, {"error": "非法路径"})
            return
        # 只允许删 .ssh 目录下 fwterm_ 前缀（路径穿越防护：忽略目录部分只删 .ssh 内的）
        try:
            import pwd
            ssh_dir = os.path.join(pwd.getpwnam(TERM_USER).pw_dir, ".ssh")
        except (KeyError, Exception):
            ssh_dir = os.path.join(os.path.expanduser("~"), ".ssh")
        target = os.path.join(ssh_dir, base)
        if os.path.isfile(target):
            try:
                os.remove(target)
                _term_audit("key_delete", base)
            except Exception as e:
                self._send(500, {"error": f"删除失败: {e}"})
                return
        self._send(200, {"ok": True})


    def _ws_token_ok(self):
        """WS 升级鉴权：query token = 本机登录会话，或 X-Fwpanel-Token = 有效联邦令牌（节点被主控中继）。"""
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        qt = (qs.get("token") or [""])[0]
        if qt and self.server.auth.check(qt):
            return True
        fed = self.headers.get(FED_HEADER, "")
        if fed and self.server.auth.check_fed(fed):
            return True
        return False

    def _ws_handshake(self):
        """RFC6455 服务端握手：成功返回 True（已发 101）；失败已发响应返回 False"""
        key = self.headers.get("Sec-WebSocket-Key", "")
        if not key:
            self._send(400, {"error": "not a websocket upgrade"})
            return False
        accept = ws_accept_key(key)
        self.send_response_only(101, "Switching Protocols")
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        return True

    def _ws_send(self, payload, opcode=0x1):
        try:
            self.wfile.write(ws_encode_frame(payload, opcode))
            self.wfile.flush()
            return True
        except Exception:
            return False

    def _api_term_ws(self):
        """GET /api/term/ws?token=… → 本机 Web 终端（WS 升级，PTY 降权 term 用户）"""
        if not self._ws_token_ok():
            self._send(401, {"error": "未登录"})
            return
        # root 面板必须降权到 term；非 root（低权限环境/测试）允许以当前用户跑
        if os.geteuid() == 0 and not _term_ensure_user():
            self._send(503, {"error": f"低权用户 {TERM_USER} 不存在且无法创建"})
            return
        # v2.1.24：root 环境后台准备 zsh 语法高亮（只跑一次；失败回落 bash 不影响本次连接）
        if os.geteuid() == 0:
            try:
                import pwd
                _pw = pwd.getpwnam(TERM_USER)
                _term_ensure_zsh_async(_pw.pw_dir, _pw.pw_uid, _pw.pw_gid)
            except Exception:
                pass
        with _term_conns_lock:
            global _term_conns
            if _term_conns >= TERM_MAX_CONNS:
                self._send(503, {"error": "终端并发数已达上限"})
                return
            _term_conns += 1
        peer = self.client_address[0] if self.client_address else ""
        _term_audit("open", peer)
        self.close_connection = True   # WS 长连接，禁止 HTTP keep-alive 复用
        if not self._ws_handshake():
            with _term_conns_lock:
                _term_conns -= 1
            return
        try:
            import fcntl
            import termios
            import struct as _struct
            master_fd, pid = _term_spawn_pty()
            stop = threading.Event()

            def _pty_to_ws():
                """PTY 输出 → WS 帧；空闲 25s 发 ping 保活（防 nginx proxy_read_timeout 60s 掐断）"""
                idle = 0
                try:
                    while not stop.is_set():
                        r, _, _ = select.select([master_fd], [], [], 0.3)
                        if master_fd in r:
                            try:
                                data = os.read(master_fd, 8192)
                            except OSError:
                                break
                            if not data:
                                break
                            idle = 0
                            if not self._ws_send(data, 0x1):
                                break
                        else:
                            idle += 1
                            if idle >= 83:      # ≈ 25s（0.3s × 83）
                                idle = 0
                                if not self._ws_send(b"", 0x9):   # ping
                                    break
                except Exception:
                    pass
                stop.set()

            def _ws_to_pty():
                """WS 输入帧 → PTY；resize 帧(二进制 JSON) → ioctl"""
                try:
                    while not stop.is_set():
                        opcode, payload = ws_read_frame(self.rfile)
                        if opcode is None:          # 连接关闭
                            break
                        if opcode == 0x8:           # close
                            self._ws_send(b"", 0x8)
                            break
                        if opcode == 0x9:           # ping → pong
                            self._ws_send(payload, 0xA)
                            continue
                        if opcode == 0x2:           # binary = resize 控制
                            try:
                                j = json.loads(payload.decode())
                                if j.get("type") == "resize":
                                    fcntl.ioctl(master_fd, termios.TIOCSWINSZ,
                                                _struct.pack("HHHH", int(j.get("rows", 24)),
                                                             int(j.get("cols", 80)), 0, 0))
                            except Exception:
                                pass
                            continue
                        if opcode == 0x1 and payload:
                            os.write(master_fd, payload)
                except Exception:
                    pass
                stop.set()

            t1 = threading.Thread(target=_pty_to_ws, daemon=True)
            t2 = threading.Thread(target=_ws_to_pty, daemon=True)
            t1.start(); t2.start()
            # 主线程等待任一端结束 → 全部收尾
            t1.join(); t2.join()
            stop.set()
            try:
                os.close(master_fd)
            except Exception:
                pass
            try:
                os.kill(pid, 9)
            except Exception:
                pass
            _term_audit("close", peer)
        finally:
            with _term_conns_lock:
                _term_conns -= 1
            # 确保剩余数据冲刷（若 wfile 仍打开）
            try:
                self.wfile.flush()
            except Exception:
                pass

    def _api_fed_status(self):
        """本机联邦状态 / 探活（主面板添加节点时探测；本机登录或联邦令牌均可访问）"""
        token = self._require_auth()
        if token is None:
            return
        self._send(200, {
            "fed_enabled": self.server.auth.fed_enabled(),
            "is_fed": token == "fed",
            "hostname": os.uname().nodename,
            "version": CURRENT_VERSION,
            "panel_port": int(self.server.config.get("port", DEFAULT_PORT)),
            "fp": (self.server.config.get("fed_hash") or "")[:8],
        })

    def _api_fed_identity(self):
        """公开的节点身份（v3.3.36）：不含任何秘密，供主面板在令牌不一致时比对指纹。

        只暴露版本号、联邦是否开启、令牌指纹前 8 位。令牌是 32 字符随机串，
        8 位 sha256 前缀无法反推，也不足以暴力枚举（256 位口令空间）。
        """
        self._send(200, {
            "panel": "fwpanel2",
            "version": CURRENT_VERSION,
            "fed_enabled": self.server.auth.fed_enabled(),
            "fp": (self.server.config.get("fed_hash") or "")[:8],
        })

    def _api_fed_paircode(self):
        """生成一次性配对码（仅本机登录）——给主面板「重新配对」用，省去复制长令牌"""
        if self._require_local() is None:
            return
        code = fed_pair_new_code()
        log(f"联邦配对码已生成（{self.client_address[0]}），有效期 {FED_PAIR_TTL // 60} 分钟")
        self._send(200, {"ok": True, "code": code, "ttl": FED_PAIR_TTL,
                         "left": fed_pair_state()})

    def _api_fed_pair(self):
        """用配对码换新令牌（无需登录，靠一次性配对码 + 频率限制防爆破）。

        用途：主面板重新配对。成功后节点侧令牌被重置为该主面板持有的新值，
        全过程不需要人工复制 32 位长串，也不需要重启面板。
        """
        ip = self.client_address[0]
        data = self._read_json()
        ok, msg, status = fed_pair_consume((data.get("code") or ""), ip)
        if not ok:
            log(f"联邦配对失败（{ip}）：{msg}")
            self._send(status, {"error": msg})
            return
        raw = _gen_fed_token()
        self.server.auth.set_fed_token(raw)
        log(f"联邦配对成功（{ip}）：已生成新令牌，旧令牌立即失效")
        self._send(200, {"ok": True, "token": raw, "version": CURRENT_VERSION,
                         "fp": fed_fp(raw)})


    def _api_fed_manage(self):
        """开启/重置/关闭本机联邦令牌（仅本机登录）"""
        if self._require_local() is None:
            return
        data = self._read_json()
        action = data.get("action", "")
        if action == "rotate":
            raw = _gen_fed_token()
            self.server.auth.set_fed_token(raw)
            log(f"联邦令牌已重置（{self.client_address[0]}）：旧令牌立即失效")
            self._send(200, {"ok": True, "enabled": True,
                             "token": raw,
                             "warn": "令牌仅显示这一次，请立即复制保存"})
        elif action == "clear":
            self.server.auth.clear_fed_token()
            log(f"联邦令牌已关闭（{self.client_address[0]}）")
            self._send(200, {"ok": True, "enabled": False})
        else:
            self._send(400, {"error": "未知操作（rotate / clear）"})

    def _api_fed_nodes_list(self):
        """节点列表（不含令牌明文）"""
        if self._require_local() is None:
            return
        nodes = _load_fed_nodes()
        lst = [{"id": nid, "name": n.get("name", ""), "url": n.get("url", ""),
                "token_set": bool(n.get("token"))}
               for nid, n in nodes.items()]
        self._send(200, {"nodes": lst})

    # ---------- iProbe 探针中心（按需给节点装探针） ----------
    def _probe_conf(self):
        return ((self.server.config.get("probe_url") or "").rstrip("/"),
                self.server.config.get("probe_token") or "")

    def _api_probe_config_get(self):
        if self._require_local() is None:
            return
        url, tok = self._probe_conf()
        self._send(200, {"url": url, "token_set": bool(tok)})

    def _api_probe_config_set(self):
        if self._require_local() is None:
            return
        data = self._read_json()
        url = (data.get("url") or "").strip().rstrip("/")
        tok = (data.get("token") or "").strip()
        if url and not (url.startswith("https://") or url.startswith("http://")):
            self._send(400, {"error": "中心地址需以 http:// 或 https:// 开头"})
            return
        cfg = self.server.config
        if url:
            cfg.set("probe_url", url)
        if tok:                              # 留空 = 不改已有令牌
            cfg.set("probe_token", tok)
        if data.get("clear"):
            cfg.set("probe_token", "")
        log(f"iProbe 探针中心配置已更新：{url or '(未改地址)'}")
        self._send(200, {"ok": True, "url": (cfg.get("probe_url") or "").rstrip("/"),
                         "token_set": bool(cfg.get("probe_token"))})

    def _api_probe_provision(self):
        """让探针中心建一个节点，返回可直接执行的安装命令（令牌只在中心与面板之间走，不下发浏览器）"""
        if self._require_local() is None:
            return
        url, tok = self._probe_conf()
        if not url or not tok:
            self._send(400, {"error": "还没配置探针中心地址和供应令牌"})
            return
        data = self._read_json()
        alias = (data.get("alias") or "").strip()[:40]
        if not alias:
            self._send(400, {"error": "探针别名必填"})
            return
        body = {"alias": alias}
        if data.get("groups"):
            body["groups"] = data["groups"]
        elif data.get("group"):
            body["groups"] = [str(data["group"]).strip()]
        if data.get("tags"):
            body["tags"] = data["tags"]
        try:
            req = urllib.request.Request(url + "/api/provision/node",
                                         data=json.dumps(body, ensure_ascii=False).encode(),
                                         method="POST")
            req.add_header("Content-Type", "application/json")
            req.add_header("Authorization", "Bearer " + tok)
            with urllib.request.urlopen(req, timeout=20) as resp:
                out = json.loads(resp.read().decode("utf-8", "replace"))
        except urllib.error.HTTPError as e:
            detail = ""
            try:
                detail = json.loads(e.read().decode("utf-8", "replace")).get("error", "")
            except Exception:
                pass
            if e.code == 401:
                self._send(400, {"error": "探针中心拒绝了供应令牌（可能已删除），请重新生成并更新配置"})
            else:
                self._send(e.code if e.code < 500 else 502,
                           {"error": detail or f"探针中心返回 {e.code}"})
            return
        except Exception as e:
            self._send(502, {"error": f"连不上探针中心（{type(e).__name__}）：{url}"})
            return
        log(f"iProbe 探针：已为「{alias}」在中心建节点 {out.get('id')}")
        self._send(200, out)

    # ---------- 节点侧：本机安装 / 卸载 iProbe 探针（主面板经联邦代理调用） ----------
    def _run_agent_installer(self, server, token, uninstall=False):
        """下载中心的 install-agent.sh 并执行；脚本走 stdin、参数走 argv（不拼 shell 字符串，免注入）"""
        if os.geteuid() != 0:
            self._send(403, {"error": "面板不是以 root 运行，装不了探针"})
            return
        url = server + "/install-agent.sh"
        try:
            script = _probe_fetch_script(url)
        except Exception as e:
            self._send(502, {"error": f"下载安装脚本失败（{type(e).__name__}）：{url}"})
            return
        if "fwprobe" not in script:
            self._send(502, {"error": "下载到的安装脚本不是 iProbe 的，已中止"})
            return
        args = ["/bin/bash", "-s", "--", "--server", server]
        if uninstall:
            args.append("--uninstall")
        else:
            args += ["--token", token]
        try:
            r = subprocess.run(args, input=script, capture_output=True, text=True, timeout=600)
        except subprocess.TimeoutExpired:
            self._send(504, {"error": "安装超时（10 分钟）"})
            return
        out = re.sub(r"\x1b\[[0-9;]*m", "", ((r.stdout or "") + (r.stderr or ""))).strip()
        ok = r.returncode == 0
        version, active = self._probe_local_state()
        if not uninstall:
            if ok and not active:
                ok = False
                out += "\n[面板校验] 脚本说完成了，但 fwprobe-agent 没在运行"
        log(f"iProbe 探针{'卸载' if uninstall else '安装'}（本机）：{'成功' if ok else '失败'} 版本={version or '-'}")
        self._send(200 if ok else 500, {"ok": ok, "version": version, "active": active,
                                        "output": out[-1800:]})

    @staticmethod
    def _probe_local_state():
        """本机探针状态：(版本, 服务是否在跑)。装完复查、以及主面板按钮显示都靠它。"""
        version = ""
        try:
            with open("/usr/local/lib/fwprobe-agent/agent.py", encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("VERSION"):
                        version = line.split("=")[1].strip().strip('"')
                        break
        except OSError:
            version = ""
        active = False
        try:
            active = subprocess.run(["/bin/systemctl", "is-active", "fwprobe-agent"],
                                    capture_output=True, text=True, timeout=10).stdout.strip() == "active"
        except Exception:
            active = False
        return version, active

    def _api_probe_state(self):
        """本机是否装了探针（主面板据此把按钮显示成「卸载探针」）"""
        if self._require_auth() is None:
            return
        version, active = self._probe_local_state()
        self._send(200, {"installed": bool(version), "version": version, "active": active})

    def _probe_center_get(self, path):
        """带供应令牌调中心 GET，返回 (ok, dict)"""
        url = (self.server.config.get("probe_url") or "").rstrip("/")
        tok = self.server.config.get("probe_token") or ""
        if not url or not tok:
            return False, {"error": "未配置探针中心"}
        req = urllib.request.Request(url + path, method="GET")
        req.add_header("Authorization", "Bearer " + tok)
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                return True, json.loads(resp.read() or b"{}")
        except Exception as e:
            return False, {"error": f"{type(e).__name__}"}

    def _api_probe_nodes(self):
        """主面板：中心里已有哪些探针节点（按钮兜底判断用；不必等节点面板升到 3.3.33）"""
        if self._require_local() is None:
            return
        ok, out = self._probe_center_get("/api/provision/nodes")
        if not ok:
            self._send(502, {"error": out.get("error", "中心不可达")})
            return
        self._send(200, {"nodes": out.get("nodes") or []})

    def _api_probe_remove(self):
        """主面板：探针卸完后把中心里的节点记录一起删掉（用供应令牌，不需要管理 token）"""
        if self._require_local() is None:
            return
        data = self._read_json()
        alias = (data.get("alias") or "").strip()
        if not alias:
            self._send(400, {"error": "alias 必填"})
            return
        url = (self.server.config.get("probe_url") or "").rstrip("/")
        tok = self.server.config.get("probe_token") or ""
        if not url or not tok:
            self._send(400, {"error": "未配置探针中心"})
            return
        body = json.dumps({"alias": alias,
                           "source": (data.get("source") or "").strip()}).encode()
        req = urllib.request.Request(url + "/api/provision/remove", data=body, method="POST")
        req.add_header("Content-Type", "application/json")
        req.add_header("Authorization", "Bearer " + tok)
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                out = json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                detail = json.loads(e.read() or b"{}").get("error", "")
            except Exception:
                detail = ""
            self._send(400 if e.code == 404 else 502,
                       {"error": detail or f"中心返回 {e.code}"})
            return
        except Exception as e:
            self._send(502, {"error": f"连不上探针中心（{type(e).__name__}）"})
            return
        log(f"iProbe 中心节点已删除：{alias}")
        self._send(200, {"ok": True, "removed": out.get("removed", "")})

    def _api_probe_install(self):
        if self._require_auth() is None:
            return
        data = self._read_json()
        server = (data.get("server") or "").strip().rstrip("/")
        token = (data.get("token") or "").strip()
        if not (server.startswith("https://") or server.startswith("http://")):
            self._send(400, {"error": "server 需以 http(s):// 开头"})
            return
        if not re.fullmatch(r"[A-Za-z0-9_\-]{8,128}", token or ""):
            self._send(400, {"error": "token 格式不对"})
            return
        self._run_agent_installer(server, token, uninstall=False)

    def _api_probe_uninstall(self):
        if self._require_auth() is None:
            return
        data = self._read_json()
        server = (data.get("server") or "").strip().rstrip("/")
        if not (server.startswith("https://") or server.startswith("http://")):
            self._send(400, {"error": "server 需以 http(s):// 开头"})
            return
        self._run_agent_installer(server, "", uninstall=True)

    def _api_fed_node_add(self):
        """添加节点：预探测连通+令牌，成功后落盘"""
        if self._require_local() is None:
            return
        data = self._read_json()
        name = (data.get("name") or "").strip()
        url = (data.get("url") or "").strip().rstrip("/")
        tok = (data.get("token") or "").strip()
        if not name or not url or not tok:
            self._send(400, {"error": "名称 / 地址 / 令牌均必填"})
            return
        if not (url.startswith("https://") or url.startswith("http://")):
            self._send(400, {"error": "地址需以 http:// 或 https:// 开头"})
            return
        probe = _http_fed_probe(url, tok)
        if not probe:
            self._send(400, {"error": "无法连接节点或令牌无效——请检查地址、令牌，并确认节点已开启联邦令牌（版本需 2.0+）"})
            return
        nodes = _load_fed_nodes()
        nid = secrets.token_hex(6)
        nodes[nid] = {"name": name, "url": url, "token": tok}
        _save_fed_nodes(nodes)
        self._send(200, {"ok": True, "id": nid, "node": {
            "name": name, "url": url,
            "hostname": probe.get("hostname", ""), "version": probe.get("version", "")}})

    def _api_fed_node_update(self, nid):
        """更新节点（改 url/token 时重新探测）"""
        if self._require_local() is None:
            return
        nodes = _load_fed_nodes()
        node = nodes.get(nid)
        if not node:
            self._send(404, {"error": "节点不存在"})
            return
        data = self._read_json()
        new_name = (data.get("name") or node.get("name", "")).strip()
        new_url = (data.get("url") or node.get("url", "")).strip().rstrip("/")
        new_tok = (data.get("token") or node.get("token", "")).strip()
        if data.get("url") is not None and new_url != node.get("url"):
            if not (new_url.startswith("https://") or new_url.startswith("http://")):
                self._send(400, {"error": "地址需以 http:// 或 https:// 开头"})
                return
        if data.get("token") is not None and new_tok != node.get("token"):
            pass
        # url 或 token 变更时重新探测
        if new_url != node.get("url") or new_tok != node.get("token"):
            probe = _http_fed_probe(new_url, new_tok)
            if not probe:
                self._send(400, {"error": "更新后无法连接节点或令牌无效，请检查后重试"})
                return
        node["name"], node["url"], node["token"] = new_name, new_url, new_tok
        _save_fed_nodes(nodes)
        self._send(200, {"ok": True})

    def _api_fed_node_probe(self, nid):
        """节点状态 + 令牌指纹比对（v3.3.36）

        state: ok / mismatch / disabled / legacy / unreachable
        —— 把「令牌不一致」和「节点掉线」分开，并显示两边指纹，避免只能笼统报离线。
        """
        if self._require_local() is None:
            return
        nodes = _load_fed_nodes()
        node = nodes.get(nid)
        if not node:
            self._send(404, {"error": "节点不存在"})
            return
        base = (node.get("url") or "").rstrip("/")
        master_fp = fed_fp(node.get("token", ""))
        if not base:
            self._send(200, {"state": "unreachable", "master_fp": master_fp,
                             "node_fp": "", "error": "节点未配置地址"})
            return
        state, info = _fed_identity(base)
        if state == "legacy":
            self._send(200, {"state": "legacy", "master_fp": master_fp, "node_fp": "",
                             "version": "", "error": "节点版本 < 3.3.36，暂不支持指纹比对"})
            return
        if state == "unreachable":
            self._send(200, {"state": "unreachable", "master_fp": master_fp, "node_fp": "",
                             "version": "", "error": info.get("error", "不可达")})
            return
        node_fp = (info.get("fp") or "")
        if not info.get("fed_enabled"):
            st = "disabled"
        elif node_fp and node_fp == master_fp:
            st = "ok"
        else:
            st = "mismatch"
        self._send(200, {"state": st, "master_fp": master_fp, "node_fp": node_fp,
                         "version": info.get("version", ""), "error": ""})

    def _api_fed_node_pair(self, nid):
        """用节点侧的 6 位配对码重新配对：主面板换到节点新令牌，全程无需人工复制长串"""
        if self._require_local() is None:
            return
        nodes = _load_fed_nodes()
        node = nodes.get(nid)
        if not node:
            self._send(404, {"error": "节点不存在"})
            return
        base = (node.get("url") or "").rstrip("/")
        if not base:
            self._send(400, {"error": "节点未配置地址"})
            return
        data = self._read_json()
        code = (data.get("code") or "").strip()
        if not code:
            self._send(400, {"error": "请填写节点上显示的 6 位配对码"})
            return
        ok, res, status = _fed_pair_post(base, code)
        if not ok:
            if status == 429:
                self._send(429, {"error": "配对尝试过于频繁，请 10 分钟后再试"})
            elif status == 404:
                self._send(400, {"error": "节点版本过低（< 3.3.36 没有配对接口），请先升级节点，"
                                          "或用「编辑」手动填令牌"})
            else:
                self._send(400, {"error": res or "配对失败"})
            return
        node["token"] = res
        _save_fed_nodes(nodes)
        log(f"节点「{node.get('name','')}」已重新配对（{self.client_address[0]}）")
        probe = _http_fed_probe(base, res) or {}
        self._send(200, {"ok": True, "fp": fed_fp(res),
                         "hostname": probe.get("hostname", ""),
                         "version": probe.get("version", "")})

    def _api_fed_node_delete(self, nid):
        """删除节点"""
        if self._require_local() is None:
            return
        nodes = _load_fed_nodes()
        if nid not in nodes:
            self._send(404, {"error": "节点不存在"})
            return
        nodes.pop(nid, None)
        _save_fed_nodes(nodes)
        self._send(200, {"ok": True})

    def _api_fed_proxy(self):
        """核心代理：把 /api/fed/<node_id>/api/... 原样转发到节点（带节点联邦令牌）"""
        parsed = urlparse(self.path)
        # WebSocket 升级（远程终端）：浏览器 WS 无法带 Authorization header，token 在 query ——
        # 用 _ws_token_ok 校验（本机登录会话），校验通过后帧级中继到节点
        if (self.headers.get("Upgrade", "").lower() == "websocket"
                and parsed.path.endswith("/api/term/ws")):
            if not self._ws_token_ok():
                self._send(401, {"error": "未登录"})
                return
            self._relay_term_ws()
            return
        if self._require_local() is None:
            return
        parts = parsed.path.split("/")
        # ['', 'api', 'fed', '<node_id>', 'api', ...]
        if len(parts) < 6 or parts[4] != "api":
            self._send(404, {"error": "Not Found"})
            return
        node_id = parts[3]
        rest = "/" + "/".join(parts[4:])
        if parsed.query:
            rest += "?" + parsed.query
        nodes = _load_fed_nodes()
        node = nodes.get(node_id)
        if not node:
            self._send(404, {"error": "节点不存在"})
            return
        base = (node.get("url") or "").rstrip("/")
        if not base:
            self._send(400, {"error": "节点未配置地址"})
            return
        body = None
        if self.command in ("POST", "PUT", "PATCH"):
            try:
                length = int(self.headers.get("Content-Length", 0) or 0)
                if length > 0:
                    body = self.rfile.read(length)
            except Exception:
                body = None
        req = urllib.request.Request(base + rest, data=body, method=self.command)
        req.add_header(FED_HEADER, node.get("token", ""))
        req.add_header("Content-Type", self.headers.get("Content-Type", "application/json"))
        try:
            with urllib.request.urlopen(req, timeout=fed_proxy_timeout(rest)) as resp:
                raw = resp.read()
                self.send_response(resp.status)
                self.send_header("Content-Type", resp.headers.get(
                    "Content-Type", "application/json; charset=utf-8"))
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(raw)
        except urllib.error.HTTPError as e:
            try:
                raw = e.read()
            except Exception:
                raw = b""
            if e.code == 401:
                self._send(502, {"error": "节点拒绝访问：令牌与节点不一致（点该节点卡片上的「重新配对」可用配对码自动修复）"})
                return
            self.send_response(e.code)
            self.send_header("Content-Type",
                             (e.headers or {}).get("Content-Type", "application/json; charset=utf-8"))
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            if raw:
                self.wfile.write(raw)
        except Exception as e:
            self._send(502, {"error": "节点不可达（%s）：请检查节点地址与网络" % type(e).__name__})

    def _relay_term_ws(self):
        """远程终端中继：浏览器(WS client) ↔ 本主控(WS server) ↔ 节点(WS client)。
        帧级双向解码/重编码——浏览器帧(掩码)解码后以客户端帧(重掩码)发节点，反向同理。"""
        parsed = urlparse(self.path)
        parts = parsed.path.split("/")
        # ['', 'api', 'fed', '<node_id>', 'api', 'term', 'ws']
        if len(parts) < 6 or parts[3] == "":
            self._send(404, {"error": "Not Found"})
            return
        node_id = parts[3]
        nodes = _load_fed_nodes()
        node = nodes.get(node_id)
        if not node:
            self._send(404, {"error": "节点不存在"})
            return
        base = (node.get("url") or "").rstrip("/")
        tok = node.get("token", "")
        if not base or not tok:
            self._send(400, {"error": "节点未配置地址或令牌"})
            return
        # 1) 与浏览器完成服务端握手
        if not self._ws_handshake():
            return
        # 2) 作为客户端连接节点（带联邦令牌）
        try:
            nsock, nrfile = ws_client_connect(base + "/api/term/ws", tok)
        except Exception as e:
            self._send(502, {"error": "节点终端不可达: %s" % type(e).__name__})
            return
        self.close_connection = True
        stop = threading.Event()

        def _browser_to_node():
            """浏览器帧 → 节点（重掩码）"""
            try:
                while not stop.is_set():
                    op, payload = ws_read_frame(self.rfile)
                    if op is None:
                        break
                    if op == 0x8:      # close：通知节点后结束
                        try:
                            nsock.sendall(ws_encode_frame_client(b"", 0x8))
                        except Exception:
                            pass
                        break
                    if op == 0x9:      # ping
                        self._ws_send(payload, 0xA)
                        continue
                    try:
                        nsock.sendall(ws_encode_frame_client(payload or b"", op))
                    except Exception:
                        break
            except Exception:
                pass
            stop.set()

        def _node_to_browser():
            """节点帧 → 浏览器（服务端帧不掩码）"""
            try:
                while not stop.is_set():
                    op, payload = ws_read_frame(nrfile)
                    if op is None:
                        break
                    if op == 0x8:      # 节点关闭
                        self._ws_send(b"", 0x8)
                        break
                    if op == 0x9:      # 节点 ping → 转发浏览器（浏览器自动回 pong，全链路保活）
                        try:
                            self.wfile.write(ws_encode_frame(payload or b"", 0x9))
                            self.wfile.flush()
                        except Exception:
                            break
                        continue
                    try:
                        self.wfile.write(ws_encode_frame(payload or b"", op))
                        self.wfile.flush()
                    except Exception:
                        break
            except Exception:
                pass
            stop.set()

        t1 = threading.Thread(target=_browser_to_node, daemon=True)
        t2 = threading.Thread(target=_node_to_browser, daemon=True)
        t1.start(); t2.start()
        t1.join(); t2.join()
        stop.set()
        try:
            nsock.close()
        except Exception:
            pass
        try:
            self.wfile.flush()
        except Exception:
            pass

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path == "/api/login":
            self._api_login()
        elif path == "/api/rules":
            self._api_add_rule()
        elif path.startswith("/api/rules/"):
            self._api_edit_rule(path.rsplit("/", 1)[1])
        elif path == "/api/backup/create":
            self._api_backup_create()
        elif path == "/api/backup/delete":
            self._api_backup_delete()
        elif path == "/api/backup/upload/init":
            self._api_backup_upload_init()
        elif path == "/api/backup/upload/chunk":
            self._api_backup_upload_chunk()
        elif path == "/api/backup/upload/finish":
            self._api_backup_upload_finish()
        elif path == "/api/backup/restore":
            self._api_backup_restore()
        elif path == "/api/backup/rollback":
            self._api_backup_rollback()
        elif path == "/api/service":
            self._api_service()
        elif path == "/api/open-port":
            self._api_open_port()
        elif path == "/api/close-port":
            self._api_close_port()
        elif path == "/api/mode":
            self._api_mode()
        elif path == "/api/password":
            self._api_password()
        elif path == "/api/upgrade":
            self._api_upgrade()
        elif path == "/api/ssh/apply":
            self._api_ssh_apply()
        elif path == "/api/ssh/policy":
            self._api_ssh_policy_set()
        elif path == "/api/ssh/keygen":
            self._api_ssh_keygen()
        elif path == "/api/ssh/keys/delete":
            self._api_ssh_keys_delete()
        elif path == "/api/ssh":
            self._api_ssh_set()
        elif path == "/api/ssh/allow-ips":
            self._api_ssh_allow_ips_set()
        elif path == "/api/panel/port":
            self._api_panel_port()
        elif path == "/api/bbr":
            self._api_bbr_enable()
        elif path == "/api/procs/install":
            self._api_procs_install()
        elif path == "/api/procs/clear":
            self._api_procs_clear()
        elif path == "/api/ipv6":
            self._api_ipv6()
        elif path == "/api/restart":
            self._api_restart()
        elif path == "/api/bruteforce":
            self._api_bruteforce_set()
        elif path == "/api/bruteforce/ban":
            self._api_bruteforce_ban()
        elif path == "/api/bruteforce/unban":
            self._api_bruteforce_unban()
        elif path.startswith("/api/bruteforce/"):
            self._api_bruteforce_unban(path.rsplit("/", 1)[1])
        elif path == "/api/firewall":
            self._api_firewall()
        elif path == "/api/cert":
            self._api_cert_add()
        elif path == "/api/cert/creds":
            self._api_cert_creds_clear()
        elif path == "/api/cert/autorenew":
            self._api_cert_autorenew()
        elif path.startswith("/api/cert/"):
            self._api_cert_action(path.rsplit("/", 1)[1])
        elif path == "/api/proxy":
            self._api_proxy_add()
        elif path == "/api/theme":
            self._api_theme_set()
        elif path == "/api/system/swap":
            self._api_system_swap()
        elif path == "/api/system/swappiness":
            self._api_system_swappiness()
        elif path == "/api/system/dns":
            self._api_system_dns()
        elif path == "/api/system/time":
            self._api_system_time()
        elif path == "/api/system/hostname":
            self._api_system_hostname()
        elif path == "/api/system/bbr":
            self._api_bbr_enable()
        elif path == "/api/system/ipv6":
            self._api_ipv6()
        elif path == "/api/system/panel-port":
            self._api_panel_port()
        elif path == "/api/apps":
            self._api_app_create()
        elif path.startswith("/api/apps/"):
            self._api_app_action(path[len("/api/apps/"):].strip("/").split("/"))
        elif path == "/api/sites":
            self._api_site_add()
        elif path == "/api/sites/root":
            self._api_site_root_set()
        elif path.startswith("/api/sites/"):
            parts = path[len("/api/sites/"):].strip("/").split("/")
            sid = parts[0]
            action = parts[1] if len(parts) > 1 else ""
            if action == "toggle":
                self._api_site_toggle(sid)
            elif action == "cert":
                self._api_site_cert(sid)
            elif action == "files":
                self._api_site_files(sid)
            else:
                self._api_site_update(sid)
        elif path == "/api/proxy/install":
            self._api_proxy_install()
        elif path.startswith("/api/proxy/"):
            self._api_proxy_action(path[len("/api/proxy/"):])
        elif path == "/api/username":
            self._api_username()
        elif path == "/api/docker/install":
            self._api_docker_install()
        elif path == "/api/docker/uninstall":
            self._api_docker_uninstall()
        elif path == "/api/docker/action":
            self._api_docker_action()
        elif path == "/api/docker/create":
            self._api_docker_create()
        elif path == "/api/docker/pull":
            self._api_docker_pull()
        elif path == "/api/docker/rmi":
            self._api_docker_rmi()
        elif path == "/api/docker/prune":
            self._api_docker_prune()
        elif path == "/api/docker/data-root":
            self._api_docker_data_root()
        elif path == "/api/docker/compose/up":
            self._api_docker_compose_up()
        elif path == "/api/docker/compose/start":
            self._api_docker_compose_start()
        elif path == "/api/docker/compose/upgrade":
            self._api_docker_compose_upgrade()
        elif path == "/api/docker/compose/down":
            self._api_docker_compose_down()
        elif path == "/api/docker/dirs":
            self._api_docker_dirs_create()
        elif path == "/api/probe/config":
            self._api_probe_config_set()
        elif path == "/api/probe/provision":
            self._api_probe_provision()
        elif path == "/api/probe/install":
            self._api_probe_install()
        elif path == "/api/probe/uninstall":
            self._api_probe_uninstall()
        elif path == "/api/probe/remove":
            self._api_probe_remove()
        elif path == "/api/fed":
            self._api_fed_manage()
        elif path == "/api/fed/pair":
            # v3.3.36：配对被管（无需登录，凭一次性配对码）
            self._api_fed_pair()
        elif path == "/api/fed/paircode":
            self._api_fed_paircode()
        elif path == "/api/term/key":
            self._api_term_key_upload()
        elif path == "/api/fed/nodes":
            self._api_fed_node_add()
        elif path.startswith("/api/fed/nodes/") and path.endswith("/pair"):
            self._api_fed_node_pair(path.split("/")[4])
        elif path.startswith("/api/fed/nodes/"):
            self._api_fed_node_update(path.rsplit("/", 1)[1])
        elif path.startswith("/api/fed/"):
            self._api_fed_proxy()
        else:
            self._send(404, {"error": "Not Found"})

    def do_DELETE(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path.startswith("/api/rules/"):
            self._api_delete_rule(path.rsplit("/", 1)[1])
        elif path.startswith("/api/bruteforce/"):
            self._api_bruteforce_unban(path.rsplit("/", 1)[1])
        elif path.startswith("/api/proxy/"):
            self._api_proxy_delete(path.rsplit("/", 1)[1])
        elif path.startswith("/api/apps/"):
            self._api_app_delete(path[len("/api/apps/"):].strip("/").split("/")[0])
        elif path.startswith("/api/sites/"):
            self._api_site_delete(path[len("/api/sites/"):].strip("/").split("/")[0])
        elif path == "/api/term/key":
            self._api_term_key_delete()
        elif path.startswith("/api/fed/nodes/"):
            self._api_fed_node_delete(path.rsplit("/", 1)[1])
        elif path.startswith("/api/fed/"):
            self._api_fed_proxy()
        else:
            self._send(404, {"error": "Not Found"})

    # ---------- 静态页面 ----------
    def _serve_static(self, name):
        path = os.path.join(STATIC_DIR, name)
        try:
            with open(path, "rb") as f:
                data = f.read()
        except FileNotFoundError:
            self._send(404, {"error": "Not Found"})
            return
        etag = '"%x-%x"' % (int(os.path.getmtime(path)), len(data))
        cache_hdr = "no-store" if name.endswith(".html") else "no-cache"
        if name.endswith(".html"):
            ctype = "text/html; charset=utf-8"
            # 注入当前版本号（登录页底部显示）
            data = data.replace(b"__VERSION__", CURRENT_VERSION.encode())
            # 主题也在服务端注入：换浏览器/清掉本地数据后，首帧依然是用户选的主题
            try:
                _t = _safe_theme_name(get_theme(self.server.config), THEME_DEFAULT).encode()
            except Exception:
                _t = THEME_DEFAULT.encode()
            try:
                _exp = b"1" if "theme" in (self.server.config.data or {}) else b"0"
            except Exception:
                _exp = b"0"
            data = data.replace(b"__THEME__", _t).replace(b"__THEME_EXPLICIT__", _exp)
        elif name.endswith(".js"):
            ctype = "application/javascript; charset=utf-8"
        elif name.endswith(".css"):
            ctype = "text/css; charset=utf-8"
        elif name.endswith(".png"):
            ctype = "image/png"
        elif name.endswith(".ico"):
            ctype = "image/x-icon"
        elif name.endswith(".woff2"):
            ctype = "font/woff2"
        else:
            ctype = "application/octet-stream"
        # 静态资源走协商缓存：升级后文件变了 ETag 就变，浏览器必然拿到新文件；
        # 没变则 304，省流量（面板静态资源里 xterm.js 有 280KB）
        if not name.endswith(".html"):
            inm = self.headers.get("If-None-Match", "")
            if inm and inm == etag:
                self._send(304, b"", ctype, cache=cache_hdr, extra={"ETag": etag})
                return
            self._send(200, data, ctype, cache=cache_hdr,
                       extra={"ETag": etag,
                              "Last-Modified": time.strftime("%a, %d %b %Y %H:%M:%S GMT",
                                                             time.gmtime(os.path.getmtime(path)))})
            return
        self._send(200, data, ctype, cache=cache_hdr, extra={"ETag": etag})

    # ---------- API ----------
    def _api_login(self):
        data = self._read_json()
        # v3.3.20：把来源 IP 传进去（按 IP 计数锁定，不再因为别人的错误尝试把主人锁在门外）
        peer = ""
        try:
            peer = self.client_address[0] if self.client_address else ""
        except Exception:
            peer = ""
        token, msg = self.server.auth.login(data.get("username", ""), data.get("password", ""), peer)
        if token:
            self._send(200, {"token": token})
        else:
            self._send(401, {"error": msg})

    def _api_status(self):
        token = self._require_auth()
        if token is None:
            return
        nft = self.server.nft
        cfg = self.server.config
        hostname = os.uname().nodename
        try:
            mem = subprocess.run(["awk", "/^MemTotal:/{print int($2/1024)}", "/proc/meminfo"],
                                 capture_output=True, text=True).stdout.strip()
        except FileNotFoundError:
            mem = ""
        self._send(200, {
            "hostname": hostname,
            "distro": detect_distro(),
            "mode": cfg.get("mode", "permissive"),
            "ssh_port": int(cfg.get("ssh_port", SSH_PORT_DEFAULT)),
            "loaded": nft.status(),
            "rule_count": len(self.server.store.rules),
            "banned_count": sum(1 for r in self.server.store.rules
                                if r.get("type") == "ip_deny"),
            "server_ip": get_server_ip(),
            "version": CURRENT_VERSION,
            "panel_port": int(cfg.get("port", DEFAULT_PORT)),
            "username": cfg.get("username", ""),
        })

    def _api_upgrade_check(self):
        token = self._require_auth()
        if token is None:
            return
        cur = CURRENT_VERSION
        rels = http_get_json(
            "https://api.github.com/repos/jacksonchowspare/fwpanel2/releases?per_page=15", timeout=15)
        stable_latest = beta_latest = current_channel = None
        if isinstance(rels, list):
            beta_tags = []
            for r in rels:
                tag = str(r.get("tag_name", "")).lstrip("v")
                if not tag:
                    continue
                if current_channel is None and tag == cur:
                    current_channel = "beta" if r.get("prerelease") else "stable"
                if r.get("prerelease"):
                    beta_tags.append(tag)
                elif stable_latest is None:
                    stable_latest = tag
            if beta_tags:
                beta_latest = max(beta_tags, key=lambda v: tuple(int(p) for p in v.split(".") if p.isdigit()))
        else:
            # GitHub 列表不可达时退到旧双接口(此时无法判定 current 通道)
            stable_latest = get_latest_version()
            beta_latest = get_latest_prerelease()
        if stable_latest is None and beta_latest is None:
            self._send(502, {"error": "无法连接版本服务器，请稍后再试"})
            return
        prerelease_info = None
        if beta_latest:
            prerelease_info = {
                "tag": beta_latest,
                "update_available": version_gt(beta_latest, cur),
            }
        self._send(200, {
            "current": cur,
            "current_channel": current_channel,   # stable=正式版 / beta=测试版 / None=未知
            "latest": stable_latest,
            "update_available": bool(stable_latest) and version_gt(stable_latest, cur),
            "prerelease": prerelease_info,
        })

    def _api_upgrade(self):
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json() or {}
        channel = str(data.get("channel", "stable"))
        if channel == "beta":
            tag = get_latest_prerelease()
            if not tag:
                self._send(400, {"error": "没有可用的测试版"})
                return
            ok, msg = perform_upgrade(tag=tag)
        else:
            ok, msg = perform_upgrade()
        if not ok:
            self._send(500, {"error": msg})
            return
        self._send(200, {"ok": True, "msg": msg})

    def _api_ssh_allow_ips(self):
        """GET：查询 SSH 白名单 + 当前访问面板的 IP"""
        token = self._require_auth()
        if token is None:
            return
        self._send(200, {
            "ips": self.server.config.get("ssh_allow_ips") or [],
            "client_ip": self.client_address[0] if self.client_address else "",
        })

    def _api_ssh_allow_ips_set(self):
        """POST：设置 SSH 白名单 {ips: "1.2.3.4,5.6.7.8" | ""}（空 = 恢复所有 IP）"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        raw = str(data.get("ips", "")).strip()
        ips = []
        if raw:
            for part in raw.replace("，", ",").split(","):
                ip = part.strip()
                if ip and not is_valid_ip_or_net(ip):
                    self._send(400, {"error": f"IP 格式无效: {ip}（支持 1.2.3.4 / CIDR）"})
                    return
                if ip:
                    ips.append(ip)
        self.server.config.set("ssh_allow_ips", ips)
        ok, msg = self.server.nft.apply()
        if not ok:
            self._send(500, {"error": f"规则应用失败: {msg}"})
            return
        tip = f"仅允许 {len(ips)} 个 IP/CIDR 访问 SSH" if ips else "所有 IP 均可访问 SSH"
        self._send(200, {"ok": True, "msg": f"SSH 白名单已保存：{tip}（{msg}）"})

    def _api_ssh(self):
        """查询 SSH 端口状态：面板保护端口 vs 系统实际端口"""
        token = self._require_auth()
        if token is None:
            return
        self._send(200, {
            "protected_port": int(self.server.config.get("ssh_port", SSH_PORT_DEFAULT)),
            "sshd_port": get_sshd_port(),
        })

    def _api_ssh_set(self):
        """仅更新防火墙 SSH 保护端口（不动系统 sshd）"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        try:
            port = int(data.get("ssh_port", 0))
        except (TypeError, ValueError):
            self._send(400, {"error": "端口必须是数字"})
            return
        if not (1 <= port <= 65535):
            self._send(400, {"error": "端口范围 1-65535"})
            return
        self.server.config.set("ssh_port", port)
        self.server.config.set("ssh_port_auto", False)   # 手动设置后停止自动同步
        ok, msg = self.server.nft.apply()
        if not ok:
            self._send(500, {"error": f"规则应用失败: {msg}"})
            return
        self._send(200, {"ok": True, "msg": f"SSH 保护端口已更新为 {port}（防火墙规则已生效）"})

    def _api_ssh_apply(self):
        """同步修改系统 SSH 端口（防锁死流程：旧端口临时放行 → 更新保护 → 改 sshd → 重启）"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        try:
            port = int(data.get("ssh_port", 0))
        except (TypeError, ValueError):
            self._send(400, {"error": "端口必须是数字"})
            return
        if not (1 <= port <= 65535):
            self._send(400, {"error": "端口范围 1-65535"})
            return
        old = int(self.server.config.get("ssh_port", SSH_PORT_DEFAULT))
        store = self.server.store
        # 1) 端口变化时先临时放行旧端口（切换期间旧连接不断）
        if port != old:
            exists = any(r.get("type") == "port_allow" and r.get("port") == old
                         and r.get("comment") == SSH_OLD_PORT_COMMENT for r in store.rules)
            if not exists:
                store.add({"type": "port_allow", "proto": "tcp", "port": old,
                           "comment": SSH_OLD_PORT_COMMENT})
        # 2) 更新保护端口并应用规则
        self.server.config.set("ssh_port", port)
        self.server.config.set("ssh_port_auto", False)   # 手动设置后停止自动同步
        ok, msg = self.server.nft.apply()
        if not ok:
            self._send(500, {"error": f"防火墙规则应用失败: {msg}"})
            return
        # 3) 修改系统 sshd 端口
        sok, smsg = apply_sshd_port(port)
        if not sok:
            self._send(500, {"error": smsg + "（防火墙已更新，请用 ssh -p 原端口 登录排查）"})
            return
        hint = ""
        if port != old:
            threading.Thread(target=watch_ssh_switch,
                             args=(old, port, self.server.store), daemon=True).start()
            hint = (f"。已启动自动检测：新端口 {port} 出现连接后自动删除旧端口 {old} 的放行规则"
                    f"（规则备注「{SSH_OLD_PORT_COMMENT}」）")
        self._send(200, {"ok": True, "msg": smsg + hint})

    def _api_ssh_policy(self):
        """查询 SSH 登录策略：实际生效值 + 面板管理目标值 + 其它可登录用户"""
        token = self._require_auth()
        if token is None:
            return
        cur = sshd_policy_current()
        managed = sshd_policy_managed()
        self._send(200, {
            "ok": True,
            "current": {
                "port": cur.get("port"),
                "permit_root_login": _norm_root_login(cur.get("permitrootlogin")),
                "password_auth": cur.get("passwordauthentication") == "yes",
                "pubkey_auth": cur.get("pubkeyauthentication") == "yes",
            } if cur else None,
            "managed": {
                "permit_root_login": _norm_root_login(managed.get("permitrootlogin")),
                "password_auth": (managed.get("passwordauthentication") == "yes"
                                  if "passwordauthentication" in managed else None),
                "pubkey_auth": (managed.get("pubkeyauthentication") == "yes"
                                if "pubkeyauthentication" in managed else None),
            },
            "other_users": other_login_users(),
        })

    def _api_ssh_policy_set(self):
        """保存 SSH 登录策略（写 drop-in + 语法检查 + 重启 + 回读验证）。
        支持 {reset: true} 删除面板接管配置、恢复系统默认"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        if data.get("reset"):
            ok, msg = reset_sshd_policy()
            self._send(200 if ok else 400,
                       {"ok": True, "msg": msg} if ok else {"error": msg})
            return
        changes = {}
        for key in ("password_auth", "pubkey_auth"):
            v = data.get(key)
            if v is not None:
                changes[key] = bool(v)
        pr = data.get("permit_root")
        if pr is not None:
            prn = _norm_root_login(pr)
            if prn is None:
                self._send(400, {"error": "permit_root 仅支持 yes / prohibit-password / no"})
                return
            changes["permit_root"] = prn
        if not changes:
            self._send(400, {"error": "没有要修改的项目"})
            return
        ok, msg, after = apply_sshd_policy(changes)
        if not ok:
            self._send(400, {"error": msg})
            return
        after = after or sshd_policy_current()
        self._send(200, {
            "ok": True,
            "msg": msg,
            "current": {
                "port": after.get("port"),
                "permit_root_login": _norm_root_login(after.get("permitrootlogin")),
                "password_auth": after.get("passwordauthentication") == "yes",
                "pubkey_auth": after.get("pubkeyauthentication") == "yes",
            },
        })

    def _api_ssh_keygen(self):
        """生成 SSH 密钥对：公钥自动装到目标用户，私钥仅一次性返回（不落盘）"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        user = str(data.get("user") or "root").strip()
        algo = str(data.get("algo") or "ed25519").strip().lower()
        ok, res = ssh_gen_keypair(algo, user)
        if not ok:
            self._send(400, {"error": res.get("error", "生成失败")})
            return
        self._send(200, {"ok": True, "private_key": res["private_key"],
                         "public_key": res["public_key"], "fingerprint": res["fingerprint"],
                         "user": res["user"], "msg": res["msg"]})

    def _api_ssh_keys(self):
        """列出目标用户已安装的公钥（GET /api/ssh/keys?user=xxx，默认 root）"""
        token = self._require_auth()
        if token is None:
            return
        qs = parse_qs(urlparse(self.path).query)
        user = (qs.get("user") or ["root"])[0]
        try:
            keys = ssh_list_keys(user)
            auth_file = ssh_auth_keys_file(user)
        except ValueError as e:
            self._send(400, {"error": str(e)})
            return
        self._send(200, {"ok": True, "user": user, "auth_file": auth_file, "keys": keys})

    def _api_ssh_keys_delete(self):
        """按整行删除目标用户 authorized_keys 中的公钥"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        user = str(data.get("user") or "root").strip()
        line = str(data.get("line") or "").strip()
        if not line:
            self._send(400, {"error": "缺少要删除的公钥行"})
            return
        ok, msg = ssh_del_key(user, line)
        if not ok:
            self._send(400, {"error": msg})
            return
        self._send(200, {"ok": True, "msg": msg})

    def _api_panel_port(self):
        """修改面板端口：更新配置 + 同步防火墙规则 + 重启服务"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        try:
            port = int(data.get("port", 0))
        except (TypeError, ValueError):
            self._send(400, {"error": "端口必须是数字"})
            return
        if not (1 <= port <= 65535):
            self._send(400, {"error": "端口范围 1-65535"})
            return
        old = int(self.server.config.get("port", DEFAULT_PORT))
        if port == old:
            self._send(200, {"ok": True, "msg": f"面板端口已是 {port}"})
            return
        if port_in_use_py(port):
            self._send(400, {"error": f"端口 {port} 已被占用，请换一个"})
            return
        # 更新配置
        self.server.config.set("port", port)
        # 防火墙规则：删除旧面板端口的全部放行规则（不留残留攻击面），并确保新端口放行
        store = self.server.store
        store.rules = [r for r in store.rules
                       if not (r.get("type") == "port_allow" and r.get("port") == old)]
        exists = any(r.get("type") == "port_allow" and r.get("port") == port
                     and r.get("comment") == PANEL_PORT_COMMENT for r in store.rules)
        if not exists:
            store.add({"type": "port_allow", "proto": "tcp", "port": port,
                       "comment": PANEL_PORT_COMMENT})
        store.save()
        self.server.nft.apply()
        # 反代联动：有代理指向旧面板端口的，同步改为新端口（反代域名访问不受影响）
        proxy_hint = ""
        pstore = ProxyStore()
        synced = [p for p in pstore.proxies if p.get("target_port") == old]
        if synced:
            for p in pstore.proxies:
                if p.get("target_port") == old:
                    p["target_port"] = port
            pstore.save()
            apply_proxies(pstore)
            # 目标端口禁止规则迁移：旧端口 → 新端口
            store.rules = [r for r in store.rules
                           if not (r.get("type") == "port_deny" and r.get("port") == old
                                   and r.get("comment") == PROXY_TARGET_DENY_COMMENT)]
            if not any(r.get("type") == "port_deny" and r.get("port") == port
                       and r.get("comment") == PROXY_TARGET_DENY_COMMENT for r in store.rules):
                store.add({"type": "port_deny", "proto": "tcp", "port": port,
                           "comment": PROXY_TARGET_DENY_COMMENT})
            store.save()
            self.server.nft.apply()
            proxy_hint = f"；已同步 {len(synced)} 个反代目标端口到新端口，域名访问不受影响"
        # 延迟重启，响应先送达
        threading.Timer(1.5, restart_service).start()
        self._send(200, {"ok": True, "msg": f"面板端口已修改为 {port}，服务重启中，"
                                            f"请用 http://<服务器IP>:{port} 访问{proxy_hint}"})

    # ---------------- 网站（站点管理，v3.0.0） ----------------

    def _site_find(self, sid):
        s = SiteStore().get(sid)
        if not s:
            self._send(404, {"error": "站点不存在"})
        return s

    # ---------------- 应用（一键部署，v3.1.0） ----------------
    # ---------------- 系统设置（v3.2.0） ----------------
    def _api_theme(self):
        """GET /api/theme → 当前主题（免鉴权：登录页也要按它渲染）"""
        # explicit=False 表示面板配置里还没存过主题（老版本升级上来的情况）——
        # 前端此时会把浏览器里已有的主题一次性迁移到服务端，避免升级后被默认主题覆盖
        try:
            explicit = "theme" in (self.server.config.data or {})
        except Exception:
            explicit = False
        self._send(200, {"theme": get_theme(self.server.config), "explicit": explicit,
                         "themes": list(THEME_IDS)})

    def _api_theme_set(self):
        """POST /api/theme {theme} → 存到面板配置（所有设备/浏览器统一）"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        t = str(data.get("theme", "")).strip()
        if t not in THEME_IDS:
            self._send(400, {"error": "未知主题：%s（可选：%s）" % (t, "、".join(THEME_IDS))})
            return
        try:
            self.server.config.set("theme", t)
        except Exception as e:
            self._send(500, {"error": "保存主题失败：%s" % e})
            return
        self._send(200, {"ok": True, "theme": t})

    def _api_version(self):
        """GET /api/version → 版本 + 进程启动时间（前端用来做"升级后自动刷新"握手）
        必须 no-store：否则浏览器缓存后握手失效，用户又得清缓存"""
        self._send(200, {"version": CURRENT_VERSION, "pid": os.getpid(),
                         "started": int(PANEL_START_TS), "uptime_s": int(time.time() - PANEL_START_TS)})

    def _api_system(self):
        """GET /api/system → 本机设置总览"""
        token = self._require_auth()
        if token is None:
            return
        q = parse_qs(urlparse(self.path).query)
        with_test = (q.get("dns_test") or ["0"])[0] in ("1", "true", "yes")
        self._send(200, {
            "info": system_info(),
            "mem": mem_info(),
            "swap": swap_status(),
            "dns": dns_status(with_test=with_test),
            "time": time_status(),
            "hostname": os.uname().nodename,
            "bbr": {"enabled": bbr_status(), "supported": bbr_available(),
                    "kernel": os.uname().release, "current_cc": current_cc()},
            "ipv6": {"status": ipv6_status()},   # 前端兼容字符串/对象两种形态
            "panel_port": int(self.server.config.get("port", 0) or 0),
            "backup_dir": SYS_BACKUP_DIR,
        })

    def _api_system_swap(self):
        """POST /api/system/swap {size_mb} | {action: resize|off, size_mb?, purge?} → 长任务"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        action = str(data.get("action", "create")).strip().lower()
        if action == "create":
            tid = start_task("system/swap", swap_create, data.get("size_mb"))
        elif action == "resize":
            tid = start_task("system/swap", swap_resize, data.get("size_mb"))
        elif action == "off":
            tid = start_task("system/swap", swap_off, bool(data.get("purge", True)))
        else:
            self._send(400, {"error": "action 必须是 create / resize / off"})
            return
        self._send(200, {"ok": True, "task": tid, "msg": "swap 操作已开始（后台执行）"})

    def _api_system_swappiness(self):
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        ok, msg = set_swappiness(data.get("value"))
        self._send(200 if ok else 400, {"ok": ok, "msg": msg, "error": "" if ok else msg})

    def _api_system_dns(self):
        """POST /api/system/dns {servers, search} | {action:"restore"}"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        if str(data.get("action", "")).lower() == "restore":
            ok, msg = dns_restore()
            self._send(200 if ok else 400, {"ok": ok, "msg": msg, "error": "" if ok else msg})
            return
        servers = data.get("servers") or []
        search = data.get("search") or []
        tid = start_task("system/dns", dns_apply, servers, search)
        self._send(200, {"ok": True, "task": tid, "msg": "DNS 更新已开始（先备份、写完自动测试，失败自动回滚）"})

    def _api_system_dns_test(self):
        token = self._require_auth()
        if token is None:
            return
        self._send(200, {"ok": True, "results": dns_test()})

    def _api_system_time(self):
        """POST /api/system/time {tz} | {action:"ntp", enable:bool}"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        fix = ""
        if str(data.get("action", "")).lower() == "ntp":
            ok, msg, fix = set_ntp(bool(data.get("enable")),
                               install=bool(data.get("install") or data.get("repair")))
        else:
            ok, msg = set_timezone(data.get("tz"))
        self._send(200 if ok else 400, {"ok": ok, "msg": msg, "fix": fix, "error": "" if ok else msg})

    def _api_system_hostname(self):
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        ok, msg = set_hostname(data.get("name"))
        self._send(200 if ok else 400, {"ok": ok, "msg": msg, "error": "" if ok else msg})

    def _api_apps(self):
        """GET /api/apps → 应用模板 + 已部署应用 + 环境状态"""
        token = self._require_auth()
        if token is None:
            return
        store = AppStore()
        apps = [app_view(a) for a in store.apps]
        self._send(200, {
            "templates": [{"id": k, **{kk: vv for kk, vv in v.items() if kk != "images"},
                           "images": v.get("images", {})} for k, v in APP_TEMPLATES.items()],
            "apps": apps,
            "docker": {k: docker_status().get(k) for k in ("installed", "service_active", "version", "compose_version")},
            "defaults": {"upload_mb": UPLOAD_LIMIT_DEFAULT_MB, "data_base": APP_DATA_BASE,
                         "host_ip": get_server_ip() or ""},
            "mem": mem_info(),
        })

    def _api_app_port_check(self):
        """GET /api/apps/port-check?port=N[&exclude=<folder>] → 实时端口可用性"""
        token = self._require_auth()
        if token is None:
            return
        q = parse_qs(urlparse(self.path).query)
        raw = (q.get("port") or [""])[0]
        exclude = (q.get("exclude") or [""])[0] or None
        if raw == "":
            self._send(400, {"error": "缺少 port 参数"})
            return
        try:
            port = int(raw)
        except ValueError:
            self._send(400, {"error": "端口必须是数字"})
            return
        ok, reason, owners = app_port_check(port, self.server.config, exclude_app=exclude)
        nxt = next_free_port(port if ok else port + 1, self.server.config)
        self._send(200, {"ok": ok, "reason": reason, "owners": owners,
                         "port": port, "next_free": nxt})

    def _api_app_create(self):
        """POST /api/apps → 一键部署（长任务）"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        tid = str(data.get("template", "")).strip().lower()
        t = app_template(tid)
        if not t:
            self._send(400, {"error": "未知应用模板：%s（可选：%s）" % (tid, "、".join(APP_IDS))})
            return
        if not docker_installed():
            self._send(400, {"error": "未安装 Docker：请先到「Docker」页一键安装后再部署应用",
                             "need_docker": True})
            return
        # 内存守卫（v3.1.1：先拦后部署，避免一键把机器打爆）
        mem_ok, mem_level, mem_msg = app_mem_guard(tid, t)
        if not mem_ok:
            self._send(400, {"error": mem_msg, "mem_block": True, "mem": mem_info()})
            return
        if mem_level == "warn" and not data.get("accept_mem_warning"):
            self._send(400, {"error": mem_msg, "mem_warning": True, "mem": mem_info()})
            return
        # 端口
        try:
            port = int(data.get("port") or t["default_port"])
        except (TypeError, ValueError):
            self._send(400, {"error": "容器端口必须是数字"})
            return
        used_ports_cache_reset()
        ok, why, owners = app_port_check(port, self.server.config)
        if not ok:
            self._send(400, {"error": why, "owners": owners,
                             "next_free": next_free_port(port + 1, self.server.config)})
            return
        # 域名（可选，Vaultwarden 必填）
        domain = str(data.get("domain", "") or "").strip().lower()
        if domain:
            if not re.fullmatch(r"[a-zA-Z0-9.*_-]+", domain):
                self._send(400, {"error": "域名格式无效（如 blog.example.com）"})
                return
            if domain.startswith("*."):
                self._send(400, {"error": "应用不能使用泛域名（HTTP-01 无法签发），请填具体子域"})
                return
            for pr in ProxyStore().proxies:
                if (pr.get("domain") or "").lower() != domain:
                    continue
                if pr.get("target_port") == int(self.server.config.get("port", 0) or 0):
                    self._send(400, {"error": "该域名是面板自身的访问域名，不可占用（防面板失联）"})
                    return
                self._send(400, {"error": f"域名 {domain} 已在反向代理中使用（请到反代模块管理）"})
                return
            for s in SiteStore().sites:
                if (s.get("domain") or "").lower() == domain:
                    self._send(400, {"error": f"域名 {domain} 已被其它站点占用"})
                    return
        elif t.get("require_domain"):
            self._send(400, {"error": "%s 必须绑定域名：需要一个可签发证书的域名（浏览器加密接口要求 HTTPS）" % t["name"]})
            return
        expose = bool(data.get("expose_public")) and not domain
        # 名称与目录名
        name = str(data.get("name", "") or "").strip()[:40] or t["name"]
        base = re.sub(r"[^a-zA-Z0-9._-]+", "-", str(data.get("folder", "") or tid)).strip("-")[:24] or tid
        folder = "%s-%d" % (base, port)
        if os.path.exists(app_compose_dir(folder)):
            self._send(400, {"error": f"目录名 {folder} 已存在（换个端口或改目录名）"})
            return
        images = {}
        im = data.get("images") or {}
        if str(im.get("main", "")).strip():
            images["main"] = str(im["main"]).strip()[:120]
        if str(im.get("db", "")).strip():
            images["db"] = str(im["db"]).strip()[:120]
        upload_mb = _norm_upload_mb(data.get("upload_mb"), t.get("upload_mb") or UPLOAD_LIMIT_DEFAULT_MB)
        entry = {
            "template": tid, "name": name, "folder": folder,
            "data_dir": app_data_dir(folder), "port": port,
            "container_port": t["container_port"], "domain": domain,
            "expose_public": expose, "upload_mb": upload_mb, "images": images,
            "status": "deploying", "created": int(time.time()), "proxy_id": "",
            "db_pw": _app_pw(), "db_root_pw": _app_pw(), "admin_pw": _app_pw(12),
            "admin_token": _app_pw(24),
        }
        app = AppStore().add(entry)
        tid_task = start_task("app/deploy", app_deploy_work, app["id"])
        # 敏感信息只在创建响应里回一次（前端展示后即丢弃）
        self._send(200, {
            "ok": True, "task": tid_task, "app": app_view(app), "url": app_url(app),
            "credentials": {"db_user": "appuser", "db_name": "appdb",
                            "db_password": app["db_pw"], "db_root_password": app["db_root_pw"],
                            "admin_password": app.get("admin_pw", ""),
                            "admin_token": app.get("admin_token", "")},
            "msg": f"{t['name']} 部署已开始（首次需要拉取镜像，可能要几分钟）",
        })

    def _api_app_action(self, parts):
        """POST /api/apps/<id> {action: start|stop|restart|upgrade|backup} 或 /api/apps/<id>/backup"""
        token = self._require_auth()
        if token is None:
            return
        aid = parts[0] if parts else ""
        app = AppStore().get(aid)
        if not app:
            self._send(404, {"error": "应用不存在"})
            return
        sub = parts[1] if len(parts) > 1 else ""
        data = self._read_json()
        action = (sub or str(data.get("action", "")) or "").strip().lower()
        if action == "deploy":
            # 重试部署（失败后修复配置再跑一次；数据目录与密码保持原样）
            AppStore().update(aid, status="deploying", error="")
            tid_task = start_task("app/deploy", app_deploy_work, aid)
            self._send(200, {"ok": True, "task": tid_task, "msg": "已重新开始部署"})
            return
        if action == "start":
            ok, msg = app_compose_cmd(app["folder"], "up", "-d")
        elif action == "stop":
            ok, msg = app_compose_cmd(app["folder"], "stop")
        elif action == "restart":
            ok, msg = app_compose_cmd(app["folder"], "restart")
        elif action == "upgrade":
            tid_task = start_task("app/upgrade", docker_compose_upgrade, app["folder"])
            self._send(200, {"ok": True, "task": tid_task, "msg": "已开始升级（拉取最新镜像并重建容器，数据不动）"})
            return
        elif action == "backup":
            tid_task = start_task("app/backup", app_backup_work, aid)
            self._send(200, {"ok": True, "task": tid_task, "msg": "已开始备份"})
            return
        else:
            self._send(400, {"error": "action 必须是 start / stop / restart / upgrade / backup"})
            return
        self._send(200 if ok else 500, {"ok": bool(ok), "msg": msg[:200] if ok else "操作失败：" + msg[:200]})

    def _api_app_delete(self, aid):
        """DELETE /api/apps/<id>?purge=1 → 卸载（默认保留数据）"""
        token = self._require_auth()
        if token is None:
            return
        store = AppStore()
        app = store.get(aid)
        if not app:
            self._send(404, {"error": "应用不存在"})
            return
        q = parse_qs(urlparse(self.path).query)
        purge = (q.get("purge") or ["0"])[0] in ("1", "true", "yes")
        ok, msg = app_remove(app, purge=purge)
        store.remove(aid)
        used_ports_cache_reset()
        self._send(200 if ok else 500, {"ok": bool(ok), "purged": purge,
                                        "msg": ("%s 已卸载；%s" % (app.get("name") or app["folder"], msg))})

    def _api_app_logs(self, aid):
        """GET /api/apps/<id>/logs?lines=N"""
        token = self._require_auth()
        if token is None:
            return
        app = AppStore().get(aid)
        if not app:
            self._send(404, {"error": "应用不存在"})
            return
        q = parse_qs(urlparse(self.path).query)
        try:
            lines = max(10, min(int((q.get("lines") or ["200"])[0]), 2000))
        except ValueError:
            lines = 200
        ok, out = app_compose_cmd(app["folder"], "logs", "--tail", str(lines), "--no-color",
                                  timeout=60, full=True)
        self._send(200, {"ok": ok, "logs": out})

    def _api_sites(self):
        """GET /api/sites → 网站列表（本站点 + 反代站合并视图）"""
        token = self._require_auth()
        if token is None:
            return
        pstore, sstore = ProxyStore(), SiteStore()
        items = [site_view(s) for s in sstore.sites] + [proxy_site_view(p) for p in pstore.proxies]
        items.sort(key=lambda x: (x.get("domain") or "").lower())
        self._send(200, {
            "sites": items,
            "site_root": site_root_base(self.server.config),
            "certs": site_available_certs(),
            "nginx": {"installed": nginx_available(), "active": nginx_active()},
            "server_ip": get_server_ip(),
            "panel_port": int(self.server.config.get("port", 0) or 0),
        })

    def _api_site_add(self):
        """POST /api/sites 创建网站：{domain|port, type, root?, cert_mode, cert_ref?, force_https, block_ip, note}"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        # v3.0.1：没装 nginx 时直接给出可操作引导（旧实现等到写配置才失败，报「未找到 nginx 配置目录」，
        # 用户不知道该去哪里装）
        if not nginx_available():
            self._send(400, {"error": "尚未安装 Nginx：网站需要 Nginx 才能对外提供服务。"
                                      "请先到「反代证书」页点「一键安装 Nginx + certbot」，装好后再回来建站",
                             "need_nginx": True})
            return
        pstore, sstore = ProxyStore(), SiteStore()
        site, err = site_validate(data, pstore, sstore, self.server.config)
        if err:
            self._send(400, {"error": err})
            return
        if site["cert_mode"] == "auto":
            okdns, why = site_dns_precheck(site["domain"], site.get("cert_ref"))
            if not okdns:
                self._send(400, {"error": why})
                return
        try:
            site_prepare_dir(site)
        except OSError as e:
            self._send(500, {"error": f"创建站点目录失败: {e}"})
            return
        s = sstore.add(site)
        fw = []
        try:
            fw = site_open_ports(self.server.store, s)
            self.server.nft.apply()
        except Exception as e:
            log(f"[site] 放行入口端口失败: {e}")
        okn, nginx_msg = apply_all_nginx(pstore, sstore, self.server.config)
        if not okn:
            # nginx 失败 → 回滚站点记录与放行端口（目录保留，避免文件白建）
            sstore.remove(s["id"])
            if site_close_ports(self.server.store, s):
                try:
                    self.server.nft.apply()
                except Exception:
                    pass
            self._send(500, {"error": f"nginx 配置失败，站点未创建：{nginx_msg}"})
            return
        task = ""
        reused = ""
        if s["cert_mode"] == "auto":
            if site_cert_ready(s):
                ci = site_cert_info(s)
                reused = f"已引用证书 {ci['ref']}（剩 {ci['days']} 天），未重复签发"
            else:
                task = start_task("site_cert", site_issue_cert, s["id"])
        label = s.get("domain") or f"端口 {s.get('port')}"
        self._send(200, {
            "ok": True,
            "site": site_view(s),
            "nginx": nginx_msg,
            "firewall": ("已放行 " + ", ".join(str(x) for x in fw)) if fw else "无需新增放行",
            "cert_task": task,
            "msg": f"网站 {label} 已创建"
                   + ("，证书正在签发" if task else ("，" + reused if reused else "")),
        })

    def _api_site_update(self, sid):
        """POST /api/sites/<id> 更新网站配置"""
        token = self._require_auth()
        if token is None:
            return
        sstore = SiteStore()
        old = sstore.get(sid)
        if not old:
            self._send(404, {"error": "站点不存在"})
            return
        data = self._read_json()
        if not nginx_available():
            self._send(400, {"error": "尚未安装 Nginx：请先在「反代证书」页一键安装 Nginx + certbot",
                             "need_nginx": True})
            return
        merged = dict(old)
        merged.update({k: v for k, v in data.items() if k not in ("id", "created")})
        pstore = ProxyStore()
        site, err = site_validate(merged, pstore, sstore, self.server.config, exclude_id=sid)
        if err:
            self._send(400, {"error": err})
            return
        if site["cert_mode"] == "auto":
            okdns, why = site_dns_precheck(site["domain"], site.get("cert_ref"))
            if not okdns:
                self._send(400, {"error": why})
                return
        # 目录变更：只把 nginx 指向新目录并建好骨架，不动旧目录里的文件（避免误删用户数据）
        if site["root"] != old.get("root") and not os.path.isdir(site["root"]):
            try:
                site_prepare_dir(site)
            except OSError as e:
                self._send(500, {"error": f"创建新目录失败: {e}"})
                return
        site["id"] = sid
        site["created"] = old.get("created", "")
        for i, x in enumerate(sstore.sites):
            if x.get("id") == sid:
                sstore.sites[i] = site
                break
        sstore.save()
        try:
            site_open_ports(self.server.store, site)
            self.server.nft.apply()
        except Exception:
            pass
        okn, nginx_msg = apply_all_nginx(pstore, sstore, self.server.config)
        if not okn:
            for i, x in enumerate(sstore.sites):
                if x.get("id") == sid:
                    sstore.sites[i] = old
                    break
            sstore.save()
            apply_all_nginx(pstore, sstore, self.server.config)
            self._send(500, {"error": f"nginx 配置失败，已还原：{nginx_msg}"})
            return
        self._send(200, {"ok": True, "site": site_view(sstore.get(sid)), "msg": "网站已更新"})

    def _api_site_toggle(self, sid):
        """POST /api/sites/<id>/toggle 启停网站（禁用=摘掉 nginx 配置，文件保留）"""
        token = self._require_auth()
        if token is None:
            return
        sstore = SiteStore()
        s = sstore.get(sid)
        if not s:
            self._send(404, {"error": "站点不存在"})
            return
        s["enabled"] = not bool(s.get("enabled", True))
        sstore.save()
        okn, nginx_msg = apply_all_nginx(ProxyStore(), sstore, self.server.config)
        self._send(200 if okn else 500, {
            "ok": bool(okn), "enabled": s["enabled"], "site": site_view(s),
            "msg": ("网站已启用" if s["enabled"] else "网站已停用（配置文件已摘除，文件保留）") if okn else nginx_msg,
        })

    def _api_site_delete(self, sid):
        """DELETE /api/sites/<id>?purge=1 删除网站（默认保留目录与文件，purge=1 连文件一起删）"""
        token = self._require_auth()
        if token is None:
            return
        sstore = SiteStore()
        s = sstore.get(sid)
        if not s:
            self._send(404, {"error": "站点不存在"})
            return
        query = parse_qs(urlparse(self.path).query)
        purge = (query.get("purge") or ["0"])[0] in ("1", "true", "yes")
        purged = False
        if purge:
            root = os.path.realpath(s.get("root") or "")
            if not root or not site_root_ok(root):
                self._send(400, {"error": f"目录不在允许范围，拒绝删除文件：{root}"})
                return
            try:
                if os.path.isdir(root):
                    shutil.rmtree(root)
                    purged = True
            except OSError as e:
                self._send(500, {"error": f"删除站点目录失败: {e}"})
                return
        sstore.remove(sid)
        try:
            site_close_ports(self.server.store, s)
            self.server.nft.apply()
        except Exception:
            pass
        okn, nginx_msg = apply_all_nginx(ProxyStore(), sstore, self.server.config)
        label = s.get("domain") or f"端口 {s.get('port')}"
        self._send(200 if okn else 500, {
            "ok": bool(okn), "purged": purged,
            "msg": (f"网站 {label} 已删除" + ("（文件已一并删除）" if purged else "（文件保留）")) if okn else nginx_msg,
        })

    def _api_site_root_set(self):
        """POST /api/sites/root {root} 修改站点根目录（只影响之后新建的站点）"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        root = os.path.normpath(str(data.get("root", "")).strip())
        if not root or not os.path.isabs(root):
            self._send(400, {"error": "必须是绝对路径"})
            return
        if not site_root_ok(root):
            self._send(400, {"error": f"该路径不允许作为站点根目录（系统目录受保护）：{root}"})
            return
        try:
            os.makedirs(root, exist_ok=True)
        except OSError as e:
            self._send(500, {"error": f"创建目录失败: {e}"})
            return
        self.server.config.set("site_root", root)
        self._send(200, {"ok": True, "site_root": root, "msg": f"站点根目录已设为 {root}（只影响新建站点）"})

    def _api_site_cert(self, sid):
        """POST /api/sites/<id>/cert 申请证书（后台任务，避免长请求阻塞）"""
        token = self._require_auth()
        if token is None:
            return
        s = SiteStore().get(sid)
        if not s:
            self._send(404, {"error": "站点不存在"})
            return
        if not s.get("domain"):
            self._send(400, {"error": "端口站（无域名）不需要证书"})
            return
        body = self._read_json()
        if site_cert_ready(s) and not body.get("force"):
            ci = site_cert_info(s)
            self._send(200, {"ok": True, "reused": True,
                             "msg": f"证书已就绪（引用 {ci['ref']}，剩 {ci['days']} 天），无需重新签发；"
                                    f"如需续期请到「反代证书」的证书模块操作（或强制重新签发）"})
            return
        okdns, why = site_dns_precheck(s["domain"], s.get("cert_ref"))
        if not okdns:
            self._send(400, {"error": why})
            return
        tid = start_task("site_cert", site_issue_cert, sid)
        self._send(200, {"ok": True, "task": tid, "msg": f"正在为 {s['domain']} 申请证书…"})

    def _api_site_logs(self, sid):
        """GET /api/sites/<id>/logs?kind=access|error&lines=200"""
        token = self._require_auth()
        if token is None:
            return
        s = SiteStore().get(sid)
        if not s:
            self._send(404, {"error": "站点不存在"})
            return
        query = parse_qs(urlparse(self.path).query)
        kind = (query.get("kind") or ["access"])[0]
        lines = (query.get("lines") or ["200"])[0]
        if kind not in ("access", "error"):
            kind = "access"
        try:
            lines = int(lines)
        except ValueError:
            lines = 200
        data, err = site_tail_log(s, kind, lines)
        if err:
            self._send(500, {"error": err})
            return
        self._send(200, data)

    def _api_site_stats(self, sid):
        """GET /api/sites/<id>/stats?days=7 访问统计（PV/UV/Top URL/状态码）"""
        token = self._require_auth()
        if token is None:
            return
        s = SiteStore().get(sid)
        if not s:
            self._send(404, {"error": "站点不存在"})
            return
        query = parse_qs(urlparse(self.path).query)
        try:
            days = int((query.get("days") or ["7"])[0])
        except ValueError:
            days = 7
        self._send(200, site_stats(s, days))

    def _api_site_files(self, sid):
        """GET /api/sites/<id>/files?path=xx  列目录
        GET /api/sites/<id>/files?path=xx&op=read  读文本（在线编辑）
        POST /api/sites/<id>/files {op,...}   mkdir|write|rename|delete|chmod|unzip|upload"""
        token = self._require_auth()
        if token is None:
            return
        s = SiteStore().get(sid)
        if not s:
            self._send(404, {"error": "站点不存在"})
            return
        if self.command == "GET":
            query = parse_qs(urlparse(self.path).query)
            rel = (query.get("path") or [""])[0]
            op = (query.get("op") or [""])[0]
            if op == "read":
                content, err = site_read_file(s, rel)
                if err:
                    self._send(400, {"error": err})
                    return
                self._send(200, {"path": rel.strip("/"), "content": content})
                return
            data, err = site_file_list(s, rel)
            if err:
                self._send(400, {"error": err})
                return
            data["roots"] = [{"name": s.get("domain") or f"端口 {s.get('port')}", "path": ""}]
            self._send(200, data)
            return
        data = self._read_json()
        op = str(data.get("op", "")).strip()
        rel = str(data.get("path", "") or "")
        if op == "mkdir":
            ok, msg = site_mkdir(s, str(data.get("name", "") or "").strip().strip("/"))
        elif op == "write":
            ok, msg = site_write_file(s, rel, data.get("content", ""), bool(data.get("overwrite", True)))
        elif op == "upload":
            ok, msg = self._site_upload(s, data)
        elif op == "rename":
            ok, msg = site_rename(s, rel, str(data.get("name", "")))
        elif op == "delete":
            ok, msg = site_delete_path(s, rel, bool(data.get("recursive")))
        elif op == "chmod":
            ok, msg = site_chmod(s, rel, data.get("mode", ""))
        elif op == "unzip":
            ok, msg = site_unzip(s, rel)
        else:
            self._send(400, {"error": "不支持的操作"})
            return
        self._send(200 if ok else 400, {"ok": bool(ok), "msg": msg})

    def _site_upload(self, s, data):
        """上传文件（前端 FileReader → base64）：{op:upload, path:目录, name:文件名, content_b64}"""
        import base64 as _b64
        name = str(data.get("name", "") or "").strip().replace("\\", "/")
        if not name or "/" in name or name in (".", ".."):
            return False, "文件名不合法"
        raw = data.get("content_b64", "")
        if not isinstance(raw, str) or not raw:
            return False, "文件内容为空"
        if len(raw) > SITE_UPLOAD_MAX_BYTES * 4 // 3 + 1024:
            return False, f"文件超过 {SITE_UPLOAD_MAX_BYTES // 1024 // 1024}MB 上限"
        try:
            blob = _b64.b64decode(raw, validate=False)
        except Exception as e:
            return False, f"内容解码失败: {e}"
        if len(blob) > SITE_UPLOAD_MAX_BYTES:
            return False, f"文件超过 {SITE_UPLOAD_MAX_BYTES // 1024 // 1024}MB 上限"
        rel = str(data.get("path", "") or "").strip().strip("/")
        target, err = site_resolve_path(s, (rel + "/" + name) if rel else name)
        if err:
            return False, err
        if os.path.isdir(target):
            return False, "同名目录已存在"
        if not os.path.isdir(os.path.dirname(target)):
            return False, "上级目录不存在"
        if os.path.islink(target):
            return False, "拒绝写入符号链接（防逃逸）"
        if os.path.exists(target) and not data.get("overwrite"):
            return False, "同名文件已存在"
        try:
            with open(target, "wb") as f:
                f.write(blob)
            site_chown_www(target, 0o644)
        except OSError as e:
            return False, f"写入失败: {e}"
        return True, f"已上传 {name}（{len(blob)} 字节）"

    def _api_site_download(self, sid):
        """GET /api/sites/<id>/download?path=xx 下载站点内文件"""
        token = self._require_auth()
        if token is None:
            return
        s = SiteStore().get(sid)
        if not s:
            self._send(404, {"error": "站点不存在"})
            return
        query = parse_qs(urlparse(self.path).query)
        rel = (query.get("path") or [""])[0]
        p, err = site_resolve_path(s, rel)
        if err or not os.path.isfile(p) or os.path.islink(p):
            self._send(404, {"error": err or "文件不存在"})
            return
        try:
            size = os.path.getsize(p)
            if size > 256 * 1024 * 1024:
                self._send(400, {"error": "文件超过 256MB，请用 SFTP 下载"})
                return
            with open(p, "rb") as f:
                blob = f.read()
        except OSError as e:
            self._send(500, {"error": f"读取失败: {e}"})
            return
        name = os.path.basename(p).replace('"', "")
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Disposition", f'attachment; filename="{name}"')
        self.send_header("Content-Length", str(len(blob)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(blob)

    def _api_username(self):
        """修改面板登录用户名"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        name = str(data.get("username", "")).strip()
        import re
        if not re.match(r"^[A-Za-z0-9_]{3,32}$", name):
            self._send(400, {"error": "用户名需为 3-32 位字母、数字或下划线"})
            return
        self.server.config.set("username", name)
        self._send(200, {"ok": True, "msg": f"登录用户名已修改为 {name}，下次登录请用新用户名"})

    # ---------- Docker API（v1.24.0）----------

    def _api_docker_status(self):
        """GET /api/docker → 安装状态/版本/容器数"""
        token = self._require_auth()
        if token is None:
            return
        self._send(200, docker_status())

    def _api_docker_containers(self):
        """GET /api/docker/containers → 容器列表"""
        token = self._require_auth()
        if token is None:
            return
        self._send(200, {"containers": docker_containers(True)})

    def _api_docker_images(self):
        """GET /api/docker/images → 镜像列表"""
        token = self._require_auth()
        if token is None:
            return
        self._send(200, {"images": docker_images()})

    def _api_docker_stats(self):
        """GET /api/docker/stats → 资源监控"""
        token = self._require_auth()
        if token is None:
            return
        self._send(200, {"stats": docker_stats()})

    def _api_docker_logs(self, cid):
        """GET /api/docker/logs/<id> → 容器日志"""
        token = self._require_auth()
        if token is None:
            return
        self._send(200, {"logs": docker_logs(cid)})

    def _api_docker_install(self):
        """POST /api/docker/install {source: official|china} → 一键安装 docker + compose"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        source = str(data.get("source", "official"))
        if source not in ("official", "china"):
            source = "official"
        self._run_long_task("docker/install", install_docker_pkgs, source)

    def _api_docker_uninstall(self):
        """POST /api/docker/uninstall → 一键卸载 docker（国内/国外源安装均可）"""
        token = self._require_auth()
        if token is None:
            return
        self._run_long_task("docker/uninstall", uninstall_docker_pkgs)

    def _api_docker_action(self):
        """POST /api/docker/action {action, id} → start/stop/restart/remove"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        act = str(data.get("action", ""))
        cid = str(data.get("id", "")).strip()
        if act not in ("start", "stop", "restart", "remove"):
            self._send(400, {"error": "无效操作，支持: start/stop/restart/remove"})
            return
        if not cid:
            self._send(400, {"error": "缺少容器 ID"})
            return
        ok, msg = docker_action(act, cid)
        self._send(200 if ok else 500, {"ok": ok, "msg": msg})

    def _api_docker_create(self):
        """POST /api/docker/create {name, image, ports, envs} → 创建容器"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        name = str(data.get("name", "")).strip()
        image = str(data.get("image", "")).strip()
        if not name or not image:
            self._send(400, {"error": "容器名称和镜像不能为空"})
            return
        self._run_long_task("docker/create", docker_create, name, image,
                            str(data.get("ports", "")),
                            str(data.get("envs", "")))

    def _api_docker_pull(self):
        """POST /api/docker/pull {name} → 拉取镜像"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        name = str(data.get("name", "")).strip()
        if not name:
            self._send(400, {"error": "镜像名不能为空"})
            return
        self._run_long_task("docker/pull", docker_pull, name)

    def _api_docker_rmi(self):
        """POST /api/docker/rmi {id} → 删除镜像"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        image_id = str(data.get("id", "")).strip()
        if not image_id:
            self._send(400, {"error": "缺少镜像 ID"})
            return
        ok, msg = docker_rmi(image_id)
        self._send(200 if ok else 500, {"ok": ok, "msg": msg})

    def _api_docker_prune(self):
        """POST /api/docker/prune → 清理全部未使用镜像"""
        token = self._require_auth()
        if token is None:
            return
        ok, msg = docker_image_prune()
        self._send(200 if ok else 500, {"ok": ok, "msg": msg})

    def _api_docker_data_root(self):
        """POST /api/docker/data-root → 配置镜像存储目录为 /DockerData/dockerimage"""
        token = self._require_auth()
        if token is None:
            return
        self._run_long_task("docker/data-root", set_docker_data_root)

    def _api_docker_compose_up(self):
        """POST /api/docker/compose/up {content, folder} → 保存并启动 compose"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        content = str(data.get("content", ""))
        if not content.strip():
            self._send(400, {"error": "docker-compose.yml 内容不能为空"})
            return
        self._run_long_task("docker/compose/up", docker_compose_up,
                            content, str(data.get("folder", "")))

    def _api_docker_compose_list(self):
        """GET /api/docker/compose → 已保存的 compose 项目列表"""
        token = self._require_auth()
        if token is None:
            return
        self._send(200, {"projects": docker_compose_list()})

    def _api_docker_compose_start(self):
        """POST /api/docker/compose/start {folder} → 启动指定已保存项目"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        folder = str(data.get("folder", "")).strip()
        if not folder:
            self._send(400, {"error": "缺少项目文件夹名称"})
            return
        ok, msg = docker_compose_start(folder)
        self._send(200 if ok else 500, {"ok": ok, "msg": msg})

    def _api_docker_compose_upgrade(self):
        """POST /api/docker/compose/upgrade {folder} → 升级指定已保存项目（拉最新镜像+重建）"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        folder = str(data.get("folder", "")).strip()
        if not folder:
            self._send(400, {"error": "缺少项目文件夹名称"})
            return
        self._run_long_task("docker/compose/upgrade", docker_compose_upgrade, folder)

    def _api_docker_compose_down(self):
        """POST /api/docker/compose/down {folder} → 停止指定 compose 项目"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        folder = str(data.get("folder", ""))
        ok, msg = docker_compose_down(folder)
        self._send(200 if ok else 500, {"ok": ok, "msg": msg})

    def _api_docker_dirs_create(self):
        """POST /api/docker/dirs → 一键创建 /DockerData 及常用子目录"""
        token = self._require_auth()
        if token is None:
            return
        ok, msg = create_docker_dirs()
        self._send(200 if ok else 500, {"ok": ok, "msg": msg})

    def _api_docker_dirs_status(self):
        """GET /api/docker/dirs → 目录创建状态（是否存在/子目录数）"""
        token = self._require_auth()
        if token is None:
            return
        base = DOCKER_DATA_BASE
        exists = os.path.isdir(base)
        sub_count = 0
        if exists:
            try:
                sub_count = sum(1 for d in DOCKER_DATA_DIRS if os.path.isdir(os.path.join(base, d)))
            except Exception:
                pass
        self._send(200, {"exists": exists, "base": base,
                         "sub_dirs": sub_count, "total": len(DOCKER_DATA_DIRS)})

    def _api_bruteforce_ban(self):
        """手动封禁 IP：{ip, permanent?} → 拒绝规则 + 封禁记录。
        permanent=true 写入永久时间戳（2100 年），不会自动解封；
        对已在封禁列表的 IP 调用 permanent=true = 把临时封禁升级为永久"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        ip = str(data.get("ip", "")).strip()
        if not is_valid_ip_or_net(ip) or "/" in ip or "-" in ip:
            self._send(400, {"error": "请输入单个 IP 地址（IPv4/IPv6）"})
            return
        permanent = bool(data.get("permanent"))
        store = self.server.store
        exists = any(r.get("type") == "ip_deny" and r.get("ip") == ip for r in store.rules)
        bans = load_bans()
        if permanent:
            if not exists:
                store.add({"type": "ip_deny", "ip": ip, "comment": MANUAL_BAN_COMMENT})
            was_permanent = int(bans.get(ip, 0)) >= BF_PERMANENT_UNTIL
            bans[ip] = BF_PERMANENT_UNTIL
            save_bans(bans)
            if not exists:
                ok, msg = self.server.nft.apply()
                if not ok:
                    self._send(500, {"error": msg})
                    return
            self._send(200, {"ok": True,
                             "msg": f"{ip} 已是永久封禁" if was_permanent
                             else f"{ip} 已永久封禁（不会自动解封，只能手动解封）"})
            return
        if exists:
            self._send(400, {"error": f"{ip} 已在封禁列表"})
            return
        store.add({"type": "ip_deny", "ip": ip, "comment": MANUAL_BAN_COMMENT})
        bans[ip] = int(time.time()) + bf_cfg(self.server.config)["ban_seconds"]
        save_bans(bans)
        ok, msg = self.server.nft.apply()
        if not ok:
            self._send(500, {"error": msg})
            return
        self._send(200, {"ok": True, "msg": f"已封禁 {ip}"})

    def _api_bruteforce_unban(self, ip=None):
        """手动解封 IP：{ip} → 删除该 IP 的全部拒绝规则与封禁记录"""
        token = self._require_auth()
        if token is None:
            return
        if ip is None:
            data = self._read_json()
            ip = str(data.get("ip", "")).strip()
        if not ip:
            self._send(400, {"error": "请输入 IP 地址"})
            return
        store = self.server.store
        before = len(store.rules)
        store.rules = [r for r in store.rules
                       if not (r.get("type") == "ip_deny" and r.get("ip") == ip)]
        removed = len(store.rules) < before
        bans = load_bans()
        if ip in bans:
            del bans[ip]
            save_bans(bans)
        if removed:
            store.save()
            ok, msg = self.server.nft.apply()
            if not ok:
                self._send(500, {"error": msg})
                return
        self._send(200, {"ok": True,
                         "msg": f"{ip} 已解封" if removed else f"{ip} 不在封禁列表"})

    def _api_traffic(self):
        """网卡流量统计：GET /api/traffic?iface=eth0&from=YYYY-MM-DD&to=YYYY-MM-DD
        返回 网卡列表/实时速率/今日/昨日/近7天/总累计/自定义日期范围累计"""
        token = self._require_auth()
        if token is None:
            return
        traffic = getattr(self.server, "traffic", None)
        if traffic is None:
            traffic = TrafficStore()  # 兜底（未挂载时独立实例）
        try:
            traffic.record()  # 顺手补一次采样，让今日与速率最新
        except Exception:
            pass
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        iface = (qs.get("iface") or [""])[0].strip()
        if not iface:
            iface = traffic_active_iface(traffic)  # 默认选中当前有流量的网卡
        from_date = (qs.get("from") or [""])[0].strip()
        to_date = (qs.get("to") or [""])[0].strip()
        for name, val in (("开始日期", from_date), ("结束日期", to_date)):
            if val:
                try:
                    datetime.date.fromisoformat(val)
                except ValueError:
                    self._send(400, {"error": f"{name}格式应为 YYYY-MM-DD"})
                    return
        if from_date and to_date and to_date < from_date:
            self._send(400, {"error": "结束日期不能早于开始日期"})
            return
        today = datetime.date.today().isoformat()
        yesterday = (datetime.date.today() - datetime.timedelta(days=1)).isoformat()
        resp = {
            "ifaces": traffic.ifaces(),
            "primary": primary_iface(),
            "current": iface,
            "rates": traffic._rates,
            "today": traffic.totals_for(iface, start=today),
            "yesterday": traffic.totals_for(iface, start=yesterday, end=yesterday),
            "week": traffic.daily(iface, 7),
            "total": traffic.totals_for(iface),
            "since": traffic.data.get("since"),
        }
        if from_date:
            end = to_date or today
            d0 = datetime.date.fromisoformat(from_date)
            d1 = datetime.date.fromisoformat(end)
            resp["custom"] = {
                "rx": traffic.totals_for(iface, start=from_date, end=end)["rx"],
                "tx": traffic.totals_for(iface, start=from_date, end=end)["tx"],
                "from": from_date,
                "to": end,
                "days": max(0, (d1 - d0).days + 1),
            }
        self._send(200, resp)

    def _api_procs(self):
        """进程流量统计：GET /api/procs?detail=<进程名>
        返回 {installed, ok, error, procs, ts, history}；
        带 detail 参数时返回 {detail: {name, days: 近7天, total_rx, total_tx}}；
        采样约 2-3 秒"""
        token = self._require_auth()
        if token is None:
            return
        store = getattr(self.server, "procs", None) or ProcStore()
        resp = procs_snapshot()
        resp["installed"] = nethogs_available()
        resp["ts"] = int(time.time())
        if resp.get("ok"):
            store.record(resp["procs"])
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        detail_name = (qs.get("detail") or [""])[0].strip()
        if detail_name:
            resp["detail"] = store.detail(detail_name)
        else:
            resp["history"] = store.history()
        self._send(200, resp)

    def _api_procs_install(self):
        """一键安装 nethogs：POST /api/procs/install"""
        token = self._require_auth()
        if token is None:
            return
        ok, msg = install_nethogs()
        if ok:
            self._send(200, {"ok": True, "msg": msg, "installed": nethogs_available()})
        else:
            self._send(500, {"error": msg})

    def _api_procs_clear(self):
        """清空进程流量历史：POST /api/procs/clear"""
        token = self._require_auth()
        if token is None:
            return
        store = getattr(self.server, "procs", None) or ProcStore()
        store.clear()
        self._send(200, {"ok": True, "msg": "进程历史已清空"})

    def _api_bbr(self):
        """查询 BBR 状态与内核版本"""
        token = self._require_auth()
        if token is None:
            return
        self._send(200, {
            "enabled": bbr_status(),
            "supported": bbr_available(),
            "kernel": os.uname().release,
        })

    def _api_bbr_enable(self):
        """一键开启 BBR"""
        token = self._require_auth()
        if token is None:
            return
        ok, msg = enable_bbr()
        if not ok:
            self._send(500, {"error": msg})
            return
        self._send(200, {"ok": True, "msg": msg, "enabled": bbr_status()})

    def _api_ipv6(self):
        """GET：查询 IPv6 状态；POST {mode}：设置 v4_first / disable / enable"""
        token = self._require_auth()
        if token is None:
            return
        if self.command == "GET":
            self._send(200, {"status": ipv6_status()})
            return
        data = self._read_json()
        mode = str(data.get("mode", ""))
        ok, msg = set_ipv6_mode(mode)
        if not ok:
            self._send(400, {"error": msg})
            return
        self._send(200, {"ok": True, "msg": msg, "status": ipv6_status()})

    def _api_restart(self):
        """重启面板服务（先响应，再延迟重启，前端收到反馈后自动重连）"""
        token = self._require_auth()
        if token is None:
            return
        if DRY_RUN:
            log("[dry-run] 重启面板服务（跳过）")
            self._send(200, {"ok": True, "msg": "dry-run: 重启面板（跳过）"})
            return
        threading.Timer(1.0, restart_service).start()
        self._send(200, {"ok": True, "msg": "面板重启中，约 5 秒后自动重新连接..."})

    def _api_bruteforce(self):
        """查询防爆破配置与当前封禁列表"""
        token = self._require_auth()
        if token is None:
            return
        bf = bf_cfg(self.server.config)
        bans = load_bans()
        now = time.time()
        items = [{"ip": ip, "until": int(u),
                  "permanent": int(u) >= BF_PERMANENT_UNTIL,
                  "remaining": max(0, int(u - now))}
                 for ip, u in sorted(bans.items())]
        self._send(200, {
            "enabled": bool(bf["enabled"]),
            "max_fails": bf["max_fails"],
            "ban_seconds": bf["ban_seconds"],
            "fail_window": bf["fail_window"],
            "bans": items,
        })

    def _api_bruteforce_set(self):
        """更新防爆破配置：{enabled?, max_fails?, ban_seconds?, fail_window?}"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        bf = bf_cfg(self.server.config)
        if "enabled" in data:
            bf["enabled"] = bool(data["enabled"])
        for key, lo, hi in (("max_fails", 1, 100), ("ban_seconds", 60, 2592000),
                            ("fail_window", 60, 86400)):
            if key in data:
                try:
                    v = int(data[key])
                except (TypeError, ValueError):
                    self._send(400, {"error": f"{key} 必须是数字"})
                    return
                if not (lo <= v <= hi):
                    self._send(400, {"error": f"{key} 范围 {lo}-{hi}"})
                    return
                bf[key] = v
        self.server.config.set("bruteforce", bf)
        state = "已启用" if bf["enabled"] else "已停用"
        self._send(200, {"ok": True, "msg": f"SSH 防爆破{state}（失败 {bf['max_fails']} 次封禁 {bf['ban_seconds']} 秒）"})

    def _api_firewall(self):
        """一键开启/关闭防火墙：{enabled: true|false}
        关闭=删除 nftables 表（规则配置保留，开启时恢复）；开启=重新加载规则"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        enabled = bool(data.get("enabled"))
        if enabled:
            ok, msg = self.server.nft.apply()
            if not ok:
                self._send(500, {"error": f"开启失败: {msg}"})
                return
            self.server.config.set("firewall_enabled", True)
            self._send(200, {"ok": True, "msg": "防火墙已开启（规则已加载生效）"})
        else:
            ok, msg = self.server.nft.disable()
            if not ok:
                self._send(500, {"error": f"关闭失败: {msg}"})
                return
            self.server.config.set("firewall_enabled", False)
            self._send(200, {"ok": True, "msg": "防火墙已关闭（所有端口放行，规则配置已保留，重新开启恢复）"})

    def _api_proxy_install(self):
        """一键安装 nginx + certbot（按发行版 apt/pacman/dnf），并自动写入 nginx 配置。
        长任务 → 后台执行（nginx 网关 60s 超时不会误报）"""
        token = self._require_auth()
        if token is None:
            return
        self._run_long_task("proxy/install", self._proxy_install_work)

    def _proxy_install_work(self):
        """proxy/install 主体（独立方法便于后台线程执行；返回 (ok, msg)）"""
        todo = []
        if not nginx_available():
            todo.append("nginx")
        if not certbot_available():
            todo.append("certbot")
        if todo:
            ok, msg = install_pkgs(todo)
            if not ok:
                return False, msg
        # 启动 nginx 服务
        if nginx_available() and not nginx_active():
            try:
                subprocess.run(["systemctl", "enable", "--now", "nginx"],
                               capture_output=True, text=True, timeout=30)
            except Exception:
                pass
        # 自动写入 nginx 配置：ACME webroot + 默认兜底 + 已有代理配置
        try:
            os.makedirs(ACME_WEBROOT, exist_ok=True)
        except OSError:
            pass
        ensure_nginx_default()
        ok2, msg2 = apply_proxies(ProxyStore())
        if not ok2:
            return False, f"nginx 配置写入失败: {msg2}"
        return True, f"安装完成（{', '.join(todo) or '已是最新'}）；{msg2}"

    def _api_cert(self):
        """独立证书列表：域名、邮箱、有效期、路径"""
        token = self._require_auth()
        if token is None:
            return
        store = dict(load_cert_store())
        # v3.0.5：把磁盘上已签发但无记录的证书并入列表（站点自动申请 / 手工 certbot）
        own, refs = site_cert_owners()
        for dom in discover_disk_certs():
            if dom in store:
                continue
            if dom in own:
                src, note = "site", "站点申请"
            elif dom in refs:
                src, note = "site-ref", "站点引用"
            else:
                src, note = "system", "本机已有"
            store[dom] = {"email": "", "method": "http", "provider": "certbot",
                          "source": src, "note": note}
        # v3.3.9：证书被谁引用着 —— 前端据此把「移除」显示为灰态并说明原因
        # v3.3.17：补「面板自身反代域名」判定（面板 HTTPS 依赖它，同样不该给移除按钮）
        try:
            proxy_users = {}
            panel_domains = set()
            try:
                panel_port = int(Config().get("port") or 0)
            except (TypeError, ValueError):
                panel_port = 0
            for _p in ProxyStore().proxies:
                _ref = (str(_p.get("cert_ref") or "").strip() or str(_p.get("domain") or "").strip())
                if not _ref:
                    continue
                proxy_users.setdefault(_ref, []).append(str(_p.get("domain") or ""))
                try:
                    if panel_port and int(_p.get("target_port") or 0) == panel_port:
                        panel_domains.add(_ref)
                except (TypeError, ValueError):
                    pass
        except Exception:
            proxy_users, panel_domains = {}, set()
        items = []
        # v3.3.35：每张证书的自动续期能力（含没被任何反代/站点引用的证书）+ 上次续期结果
        try:
            renew_plan = {r["domain"]: r for r in cert_renew_targets()}
        except Exception:
            renew_plan = {}
        renew_state = (load_cert_renew_state().get("certs") or {})
        for domain, entry in store.items():
            email, method, provider, source = _cert_meta(entry)
            plan_row = renew_plan.get(domain) or {}
            item = {"domain": domain, "email": email, "method": method, "provider": provider,
                    "source": source,
                    "used_by_proxies": proxy_users.get(domain, []),
                    "used_by_site": domain in refs,
                    "used_by_panel": domain in panel_domains,
                    "cert_exists": cert_files_exist(domain),
                    "cert_expiry": cert_status(domain),
                    "renew_how": plan_row.get("how") or "",
                    "renew_why": plan_row.get("why") or "",
                    "days_left": plan_row.get("days_left"),
                    "renew_last": renew_state.get(domain) or {}}
            if item["cert_exists"]:
                item["cert_path"] = f"{LE_LIVE}/{domain}/fullchain.pem"
                item["key_path"] = f"{LE_LIVE}/{domain}/privkey.pem"
            items.append(item)
        self._send(200, {
            "installed": nginx_available(),
            "certbot": certbot_available(),
            "renew": cert_renew_status(),
            "certs": items,
            "dns_creds": {p: bool((self.server.config.get("dns_creds") or {}).get(p))
                          for p in DNS_PROVIDERS},
        })

    def _api_cert_creds_clear(self):
        """清除已保存的 DNS 凭证：POST /api/cert/creds {provider}"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        provider = str(data.get("provider", "")).strip()
        if provider not in DNS_PROVIDERS:
            self._send(400, {"error": f"不支持的提供商: {provider}"})
            return
        dns_creds = dict(self.server.config.get("dns_creds") or {})
        if provider in dns_creds:
            del dns_creds[provider]
        self.server.config.set("dns_creds", dns_creds)
        self._send(200, {"ok": True, "msg": f"{DNS_PROVIDERS[provider]['name']} 凭证已清除"})

    def _api_cert_autorenew(self):
        """面板自动续期：POST /api/cert/autorenew {enabled?, days?, run_now?}

        v3.3.35：面板自己每 6 小时检查所有证书（含没被引用的），剩余 ≤days 天自动续期。
        run_now=true 立刻跑一轮（忽略剩余天数），用于装完面板后验证链路。"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json() or {}
        if "enabled" in data:
            self.server.config.set("cert_auto_renew", bool(data.get("enabled")))
        if "days" in data:
            try:
                days = int(data.get("days"))
            except (TypeError, ValueError):
                self._send(400, {"error": "days 必须是整数"})
                return
            if not 1 <= days <= 89:
                self._send(400, {"error": "days 需在 1~89 之间（证书有效期 90 天）"})
                return
            self.server.config.set("cert_renew_days", days)
        if data.get("run_now"):
            def _run():
                results = cert_auto_renew_pass(force=True)
                if not results:
                    return True, "检查完成：没有需要续期的证书"
                bad = [r for r in results if not r["ok"]]
                if bad:
                    return True, "检查完成：处理 %d 张，%d 张失败（%s）" % (
                        len(results), len(bad), str(bad[0].get("msg") or "")[:120])
                return True, "检查完成：%d 张证书已续期" % len(results)

            self._run_long_task("cert/autorenew", _run)
            return
        self._send(200, {"ok": True, "renew": cert_renew_status()})

    def _api_cert_add(self):
        """单独申请 SSL 证书：{domain, email?, method?: http|dns, provider?, credentials?}

        http = certbot webroot（需 80 可达）；dns = acme.sh DNS 验证（Cloudflare/DNSPod/阿里云）
        签发为长任务 → 后台执行（nginx 网关 60s 超时不会误报）"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        domain = str(data.get("domain", "")).strip().lower()
        email = str(data.get("email", "")).strip()
        method = str(data.get("method", "http")).strip().lower()
        if not re.match(r"^[a-zA-Z0-9.\-*]+$", domain) or not domain:
            self._send(400, {"error": "域名格式无效（如 example.com 或 *.example.com）"})
            return
        if method == "dns":
            provider = str(data.get("provider", "")).strip()
            creds = {k: str(v).strip() for k, v in (data.get("credentials") or {}).items() if str(v).strip()}
            # 凭证保存（v1.25.4 用户要求）：新输入保存到 config.json dns_creds，留空=用已保存
            cfg = self.server.config
            saved = (cfg.get("dns_creds") or {}).get(provider) or {}
            if creds:
                dns_creds = dict(cfg.get("dns_creds") or {})
                dns_creds[provider] = {**saved, **creds}
                cfg.set("dns_creds", dns_creds)
                merged = dns_creds[provider]
            else:
                merged = saved

            fw_store = self.server.store
            fw_nft = self.server.nft

            def _issue_dns_work():
                ok, msg = issue_cert_dns(domain, email, provider, merged)
                if not ok:
                    return False, msg
                store = load_cert_store()
                store[domain] = {"email": email, "method": "dns", "provider": provider}
                save_cert_store(store)
                # v3.2.40：同上——证书签发后立刻对齐入口端口
                sync_entry_ports_after_cert(fw_store, fw_nft)
                return True, f"{domain} 证书已签发（DNS 验证）"

            self._run_long_task("cert/issue-dns", _issue_dns_work)
            return
        if method != "http":
            self._send(400, {"error": "method 必须是 http 或 dns"})
            return
        if not nginx_available():
            self._send(400, {"error": "未安装 nginx，请先在反向代理模块一键安装（ACME 挑战需要）"})
            return
        ensure_nginx_default()   # 确保 80 挑战路径兜底配置存在
        ok, msg = reload_nginx()  # 新配置必须立即生效，否则挑战仍 404
        if not ok:
            self._send(500, {"error": msg})
            return

        fw_store = self.server.store
        fw_nft = self.server.nft

        def _issue_http_work():
            ok, msg = issue_cert(domain, email)
            if not ok:
                return False, msg
            store = load_cert_store()
            store[domain] = {"email": email, "method": "http"}
            save_cert_store(store)
            # v3.2.40：证书签发后立刻对齐入口端口（nginx 会上 443，防火墙必须同步放行）
            sync_entry_ports_after_cert(fw_store, fw_nft)
            return True, f"{domain} 证书已签发"

        self._run_long_task("cert/issue", _issue_http_work)

    def _api_cert_action(self, suffix):
        """证书操作：POST /api/cert/<domain> {action: renew|delete}"""
        token = self._require_auth()
        if token is None:
            return
        domain = suffix.strip().lower()
        data = self._read_json()
        action = str(data.get("action", ""))
        store = dict(load_cert_store())
        own, refs = site_cert_owners()
        if domain not in store:
            # v3.0.5：磁盘上存在但无记录的证书（站点申请/手工签发）同样允许管理
            if not cert_files_exist(domain):
                self._send(400, {"error": "该域名没有有效证书（列表与磁盘均未找到）"})
                return
            src = "site" if domain in own else ("site-ref" if domain in refs else "system")
            store[domain] = {"email": "", "method": "http", "provider": "certbot", "source": src}
        if action == "renew":
            email, method, provider, source = _cert_meta(store.get(domain))

            def _renew_work():
                if method == "dns":
                    ok, msg = renew_cert_dns(domain)
                else:
                    ok, msg = renew_cert(domain)
                if not ok:
                    return False, msg
                # v3.0.5：续期成功后确保有记录（磁盘证书续期后纳入管理）
                try:
                    cert_record(domain, email=email, method=method, provider=provider,
                                source=source if source != "independent" else "independent")
                except Exception:
                    pass
                return True, f"{domain} 证书已续期"

            self._run_long_task("cert/renew", _renew_work)
        elif action == "delete":
            if domain not in load_cert_store():
                # 无独立申请记录（站点申请/手工签发）：不隐藏——否则会被磁盘发现逻辑立刻重新列出来
                self._send(200, {"ok": True, "msg": f"{domain} 由站点模块/系统持有，无独立申请记录可移除（证书文件保留，"
                                                      f"如需停用请在对应站点停用或删除站点）"})
                return
            real = load_cert_store()
            del real[domain]
            save_cert_store(real)
            # v3.3.17：移除的是「记录」，证书文件仍在、服务不受影响；但被引用着要如实说清
            tail = ""
            try:
                users = []
                try:
                    panel_port = int(Config().get("port") or 0)
                except (TypeError, ValueError):
                    panel_port = 0
                for _p in ProxyStore().proxies:
                    _ref = (str(_p.get("cert_ref") or "").strip() or str(_p.get("domain") or "").strip())
                    if _ref != domain:
                        continue
                    users.append(str(_p.get("domain") or ""))
                    if panel_port and int(_p.get("target_port") or 0) == panel_port:
                        tail = "；⚠ 这是面板自身访问域名用的证书（面板 HTTPS 依赖它，文件已保留、服务不受影响）"
                if users and not tail:
                    tail = "；⚠ 该证书仍被反代 %s 使用（证书文件已保留，服务不受影响）" % "、".join(users)
            except Exception:
                tail = ""
            self._send(200, {"ok": True, "msg": f"{domain} 已从列表移除（证书文件保留，供服务引用）{tail}"})
        else:
            self._send(400, {"error": "action 必须是 renew 或 delete"})

    def _api_proxy(self):
        """查询反向代理列表与 nginx/certbot 状态"""
        token = self._require_auth()
        if token is None:
            return
        items = []
        for p in ProxyStore().proxies:
            item = {**p}
            ref = (p.get("cert_ref") or "").strip() or p["domain"]
            item["cert_ref_resolved"] = ref
            item["cert_expiry"] = cert_status(ref)
            item["cert_exists"] = cert_files_exist(ref)
            if item["cert_exists"]:
                item["cert_path"] = f"{LE_LIVE}/{ref}/fullchain.pem"
                item["key_path"] = f"{LE_LIVE}/{ref}/privkey.pem"
            items.append(item)
        self._send(200, {
            "installed": nginx_available(),
            "active": nginx_active(),
            "certbot": certbot_available(),
            "renew": cert_renew_status(),
            "proxies": items,
        })

    def _api_proxy_add(self):
        """添加反向代理：{domain, target_host, target_port, scheme?, websocket?, ssl?}"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        domain = str(data.get("domain", "")).strip().lower()
        host = str(data.get("target_host", "")).strip()
        try:
            port = int(data.get("target_port", 0))
        except (TypeError, ValueError):
            self._send(400, {"error": "目标端口必须是数字"})
            return
        if not re.match(r"^[a-zA-Z0-9.\-*]+$", domain) or not domain:
            self._send(400, {"error": "域名格式无效（支持域名 / IP / 通配符 *.example.com）"})
            return
        if not host:
            self._send(400, {"error": "目标主机不能为空"})
            return
        if not (1 <= port <= 65535):
            self._send(400, {"error": "目标端口范围 1-65535"})
            return
        scheme = data.get("scheme", "http")
        if scheme not in ("http", "https"):
            self._send(400, {"error": "scheme 必须是 http 或 https"})
            return
        pstore = ProxyStore()
        if any(p["domain"] == domain for p in pstore.proxies):
            self._send(400, {"error": f"域名 {domain} 已存在代理"})
            return
        # 证书引用（v1.25.2）：cert_ref 指定复用已申请证书（含 *.example.com 泛域名），空=自动申请
        cert_ref = str(data.get("cert_ref", "") or "").strip().lower()
        if cert_ref and not os.path.isfile(os.path.join(LE_LIVE, cert_ref, "fullchain.pem")):
            self._send(400, {"error": f"证书不存在: {cert_ref}（请先在「单独申请 SSL 证书」申请，或选「自动申请」）"})
            return
        p = pstore.add({
            "domain": domain, "target_host": host, "target_port": port,
            "scheme": scheme, "websocket": bool(data.get("websocket")),
            "hsts": bool(data.get("hsts")),
            # v3.3.26：新建反代默认「禁止 IP 直连」（与站点向导的默认一致）。
            # 旧版这里没这个字段 → 列表显示「未禁止」，用户得手动点一次才知道该不该点。
            "block_ip": bool(data.get("block_ip", True)),
            "ssl": bool(data.get("ssl")),
            "cert_ref": cert_ref,
            "client_max_body_size": _norm_upload_mb(data.get("client_max_body_size")),
        })
        # 防火墙放行反代入口端口（幂等）：有证书（ssl 或 cert_ref）→ 80+443，http 反代 → 80
        # ⚠ v1.24.64 修复：http 反代（ssl:false）nginx 监听 80，若不放行 80，
        # 严格模式（policy drop）下公网入口被自己防火墙挡死（Oracle 新机实测）
        # ⚠ v1.25.7 修复：复用证书反代（ssl:false + cert_ref 有值）nginx 监听 443，
        # 旧逻辑只看 ssl 字段漏放 443，严格模式下公网 https 被防火墙挡死（伦敦新机实测）
        store = self.server.store
        changed = False
        # ⚠ v3.2.40：放行判定必须与 nginx 渲染口径一致——render_proxy_conf 用 _proxy_cert()
        # 看「证书文件是否存在」决定要不要监听 443（与 ssl 字段无关）。只按 ssl/cert_ref 判断，
        # 就会在「先建 http 反代 → 再单独申请证书」这条路径上漏放 443：
        # nginx 已上 443 + 301 跳转、防火墙没放 443，严格模式（policy drop）下公网 https
        # 被自己挡死（2026-09-17 阿基雷机实测：浏览器 80 收到 301 → 443 超时一直转圈）
        try:
            cert_on = _proxy_cert(p["domain"], p.get("cert_ref"))[0]
        except Exception:
            cert_on = False
        https_on = bool(p.get("ssl") or p.get("cert_ref")) or cert_on
        for entry_port in ([443, 80] if https_on else [80]):
            entry_comment = "反代:HTTPS" if entry_port == 443 else "反代:HTTP"
            if not any(r.get("type") == "port_allow" and r.get("port") == entry_port
                       for r in store.rules):
                store.add({"type": "port_allow", "proto": "tcp", "port": entry_port,
                           "comment": entry_comment})
                changed = True
        # 禁止公网直连目标端口（80/443 除外——入口端口由 nginx 兜底 444 控制）
        # 拒绝规则含回环豁免，不影响 nginx 本机转发
        # ⚠ v3.3.25：目标端口 == 面板端口时**不能立刻加**这条 deny —— 只有该反代确实在提供
        # HTTPS（证书文件存在、nginx 为它监听 443）时才允许关掉面板端口的直连兜底；否则
        # 「反代在跑但证书没签成」会把主人锁在门外：https 被 ssl_reject_handshake 拒、
        # IP:端口 被 deny 丢包，两条入口全死只剩 SSH（2026-10-10 hk24 真机事故）。
        if port == _panel_config_port():
            if _release_panel_port_deny(pstore, store):
                changed = True
        elif port not in (80, 443) and not any(
                r.get("type") == "port_deny" and r.get("port") == port
                and r.get("comment") == PROXY_TARGET_DENY_COMMENT for r in store.rules):
            store.add({"type": "port_deny", "proto": "tcp", "port": port,
                       "comment": PROXY_TARGET_DENY_COMMENT})
            changed = True
        if changed:
            store.save()
        self.server.nft.apply()
        ok, msg = apply_proxies(pstore)
        self._send(200, {"ok": True, "msg": f"代理 {domain} 已添加（{msg}）", "proxy": p})

    def _api_proxy_action(self, suffix):
        """代理操作：POST /api/proxy/<id>  {action: enable|ssl, ...}
        或 POST /api/proxy/<id>/enable  /ssl"""
        token = self._require_auth()
        if token is None:
            return
        parts = suffix.split("/")
        pid = parts[0]
        path_action = parts[1] if len(parts) > 1 else None
        data = self._read_json()
        action = path_action or str(data.get("action", ""))
        pstore = ProxyStore()
        p = pstore.get(pid)
        if not p:
            self._send(400, {"error": "代理不存在"})
            return
        if action == "enable":
            p["enabled"] = bool(data.get("enabled", True))
            pstore.save()
            # v3.3.25：停用/启用指向面板端口的反代会改变「https 通道是否可用」→ 重算保护
            if ensure_proxy_entry_ports(self.server.store):
                self.server.nft.apply()
            ok, msg = apply_proxies(pstore)
            self._send(200, {"ok": True, "msg": f"代理 {p['domain']} 已{'启用' if p['enabled'] else '停用'}（{msg}）"})
        elif action == "ssl":
            fw_store = self.server.store
            fw_nft = self.server.nft

            def _ssl_work():
                ok, msg = issue_cert(p["domain"], str(data.get("email", "")).strip())
                if not ok:
                    return False, msg
                p["ssl"] = True
                pstore.save()
                # 反代申请的证书自动登记进证书列表（source=proxy，与独立申请统一管理）
                store = load_cert_store()
                if p["domain"] in store and isinstance(store[p["domain"]], dict):
                    store[p["domain"]]["source"] = "proxy"
                else:
                    store[p["domain"]] = {"email": str(data.get("email", "")).strip(),
                                          "method": "http", "source": "proxy"}
                save_cert_store(store)
                # v3.2.40：证书签发后立刻对齐入口端口（nginx 会上 443，防火墙必须同步放行）
                sync_entry_ports_after_cert(fw_store, fw_nft)
                ok2, msg2 = apply_proxies(pstore)
                tail = f"；{msg2}" if ok2 else f"；配置应用失败: {msg2}"
                return True, msg + tail

            self._run_long_task("proxy/ssl", _ssl_work)
        elif action == "renew":
            ref = (p.get("cert_ref") or "").strip() or p["domain"]
            cstore = load_cert_store()
            _, method, _, _ = _cert_meta(cstore.get(ref))

            def _renew_work():
                if method == "dns":
                    ok, msg = renew_cert_dns(ref)
                else:
                    ok, msg = renew_cert(ref)
                if not ok:
                    return False, msg
                return True, msg

            self._run_long_task("proxy/renew", _renew_work)
        elif action == "blockip":
            p["block_ip"] = bool(data.get("enabled", True))
            pstore.save()
            ok, msg = apply_proxies(pstore)
            state = "已开启" if p["block_ip"] else "已关闭"
            # 规则联动（v1.24.28 用户明确要求"总开关"心智）：
            # 开启 → 幂等补建目标端口拒绝规则（缺失自动重建）
            # 关闭 → 删除该端口的拒绝规则（nginx 入口 + 防火墙保护同时放开）
            # ⚠ 用户已知悉：关闭后目标端口（含 Docker 发布端口）公网直连不再受防火墙保护
            tail = ""
            tport = p.get("target_port")
            if tport and tport not in (80, 443):
                store = self.server.store
                if p["block_ip"]:
                    # 开启：补建（幂等）
                    if not any(r.get("type") == "port_deny" and r.get("port") == tport
                               and r.get("comment") == PROXY_TARGET_DENY_COMMENT
                               for r in store.rules):
                        store.add({"type": "port_deny", "proto": "tcp", "port": tport,
                                   "comment": PROXY_TARGET_DENY_COMMENT})
                        store.save()
                        self.server.nft.apply()
                        tail = "；已重建目标端口拒绝规则"
                else:
                    # 关闭：删除（联动）
                    before = len(store.rules)
                    store.rules = [r for r in store.rules
                                   if not (r.get("type") == "port_deny" and r.get("port") == tport
                                           and r.get("comment") == PROXY_TARGET_DENY_COMMENT)]
                    if len(store.rules) != before:
                        store.save()
                        self.server.nft.apply()
                        tail = "；已删除目标端口拒绝规则"
            self._send(200, {"ok": True, "msg": f"{p['domain']} 禁止 IP+端口访问{state}（{msg}）{tail}"})
        elif action == "edit":
            if "scheme" in data:
                sc = str(data.get("scheme"))
                if sc not in ("http", "https"):
                    self._send(400, {"error": "scheme 必须是 http 或 https"})
                    return
                p["scheme"] = sc
            # 证书引用可更换（v1.25.2）：空=自动申请/自身域名，非空=复用已申请证书
            if "cert_ref" in data:
                ref = str(data.get("cert_ref") or "").strip().lower()
                if ref and not os.path.isfile(os.path.join(LE_LIVE, ref, "fullchain.pem")):
                    self._send(400, {"error": f"证书不存在: {ref}（请先在「单独申请 SSL 证书」申请）"})
                    return
                p["cert_ref"] = ref
            p["websocket"] = bool(data.get("websocket", p.get("websocket", False)))
            p["hsts"] = bool(data.get("hsts", p.get("hsts", False)))
            pstore.save()
            # v3.3.25：换证书 / 清空证书都会改变「https 通道是否可用」→ 重算面板端口保护
            if ensure_proxy_entry_ports(self.server.store):
                self.server.nft.apply()
            ok, msg = apply_proxies(pstore)
            tail = "" if ok else f"；配置应用失败: {msg}"
            # v3.3.16：把改了哪些字段回显出来，并对可疑的回源协议给出提示（用户实测反馈）
            self._send(200, {"ok": True, "msg": (
                f"{p['domain']} 已更新（协议: {p.get('scheme') or 'http'} / "
                f"证书: {p.get('cert_ref') or '本站域名证书'} / "
                f"WebSocket: {'开' if p['websocket'] else '关'} / HSTS: {'开' if p['hsts'] else '关'}）"
                f"{tail}{proxy_scheme_warning(p)}")})
        else:
            self._send(400, {"error": f"未知操作: {action}（支持 enable / ssl / renew / blockip / edit）"})

    def _api_proxy_delete(self, pid):
        """删除代理"""
        token = self._require_auth()
        if token is None:
            return
        pstore = ProxyStore()
        p = pstore.get(pid)
        if not p:
            self._send(400, {"error": "代理不存在"})
            return
        domain = p["domain"]
        target_port = p.get("target_port")
        pstore.remove(pid)
        # 清理目标端口禁止规则（若没有其他代理仍指向该端口）
        if target_port and target_port not in (80, 443):
            store = self.server.store
            if not any(q.get("target_port") == target_port for q in pstore.proxies):
                store.rules = [r for r in store.rules
                               if not (r.get("type") == "port_deny" and r.get("port") == target_port
                                       and r.get("comment") == PROXY_TARGET_DENY_COMMENT)]
                store.save()
                self.server.nft.apply()
        # v3.3.25：删掉指向面板端口的反代 → 解除保护并把面板端口放行补回来（公网直连恢复）
        if ensure_proxy_entry_ports(self.server.store):
            self.server.nft.apply()
        ok, msg = apply_proxies(pstore)
        self._send(200, {"ok": True, "msg": f"代理 {domain} 已删除（{msg}）"})

    def _api_list_rules(self):
        token = self._require_auth()
        if token is None:
            return
        self._send(200, {"rules": self.server.store.rules})

    def _api_edit_rule(self, rid):
        """修改规则备注：{comment}"""
        token = self._require_auth()
        if token is None:
            return
        store = self.server.store
        r = store.get(rid)
        if not r:
            self._send(400, {"error": "规则不存在"})
            return
        data = self._read_json()
        if "comment" not in data:
            self._send(400, {"error": "未提供备注内容"})
            return
        r["comment"] = str(data.get("comment", "")).strip()[:100]
        store.save()
        ok, msg = self.server.nft.apply()
        if not ok:
            self._send(500, {"error": msg})
            return
        self._send(200, {"ok": True, "msg": "备注已修改"})

    def _api_add_rule(self):
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        rtype = data.get("type")
        if rtype not in RuleStore.RULE_TYPES:
            self._send(400, {"error": f"type 必须是 {RuleStore.RULE_TYPES} 之一"})
            return
        rule = {"type": rtype, "comment": str(data.get("comment", ""))[:60]}
        if rtype.startswith("port"):
            proto = data.get("proto", "tcp")
            if proto not in VALID_PROTOS:
                self._send(400, {"error": f"proto 必须是 {VALID_PROTOS} 之一"})
                return
            try:
                port = int(data.get("port", 0))
            except (TypeError, ValueError):
                self._send(400, {"error": "端口必须是数字"})
                return
            if not (1 <= port <= 65535):
                self._send(400, {"error": "端口范围 1-65535"})
                return
            rule["proto"] = proto
            rule["port"] = port
        else:
            ip = str(data.get("ip", "")).strip()
            if not ip:
                self._send(400, {"error": "IP 不能为空"})
                return
            if not is_valid_ip_or_net(ip):
                self._send(400, {"error": "IP 格式无效（支持 1.2.3.4 / 1.2.3.0/24 / 1.2.3.1-1.2.3.50 / IPv6）"})
                return
            rule["ip"] = ip
        rule = self.server.store.add(rule)
        ok, msg = self.server.nft.apply()
        if not ok:
            # 应用失败：回滚规则清单
            self.server.store.remove(rule["id"])
            self._send(500, {"error": f"规则应用失败，已回滚: {msg}"})
            return
        self._send(200, {"ok": True, "rule": rule, "msg": msg})

    def _api_delete_rule(self, rule_id):
        token = self._require_auth()
        if token is None:
            return
        ok, msg = self.server.store.remove(rule_id)
        if not ok:
            self._send(400, {"error": msg})
            return
        nft_ok, nft_msg = self.server.nft.apply()
        if not nft_ok:
            self._send(500, {"error": f"规则应用失败: {nft_msg}"})
            return
        self._send(200, {"ok": True, "msg": nft_msg})

    # ---------------- 备份与恢复（v3.3.0） ----------------

    def _api_backup_list(self):
        """GET /api/backup → 备份包列表 + 模块定义 + 磁盘余量"""
        token = self._require_auth()
        if token is None:
            return
        try:
            usage = shutil.disk_usage(backup_dir_path())
            free = usage.free
            total = usage.total
        except OSError:
            free = total = 0
        try:
            _apps_info = backup_apps_size()
        except Exception:
            _apps_info = {"bytes": 0, "files": 0, "apps": [], "compose_bytes": 0, "truncated": False}
        self._send(200, {
            "items": backup_list(),
            "modules": BACKUP_MODULES,
            "restore_items": RESTORE_ITEMS,
            "dir": backup_dir_path(),
            "free": free, "total": total,
            "chunk": BACKUP_UPLOAD_CHUNK,
            "max_bytes": BACKUP_MAX_BYTES,
            "counts": backup_counts(),
            "apps": _apps_info,
            "sizes": {"sites": backup_sites_size(),
                      "apps": {"bytes": _apps_info["bytes"], "files": _apps_info["files"],
                               "truncated": _apps_info["truncated"]}},
            "panel_version": CURRENT_VERSION,
        })

    def _api_backup_create(self):
        """POST /api/backup/create {modules, note} → 后台打包"""
        token = self._require_auth()
        if token is None:
            return
        d = self._read_json()
        mods = d.get("modules")
        if not isinstance(mods, list) or not mods:
            mods = [m["id"] for m in BACKUP_MODULES if m.get("on") and m.get("ready")]
        note = str(d.get("note") or "")[:200]
        # v3.3.13：应用数据档的选项（白名单化，别让任意字段混进来）
        raw = d.get("opts") if isinstance(d.get("opts"), dict) else {}
        opts = {
            "stop": bool(raw.get("stop")),
            "dockerrun": bool(raw.get("dockerrun")),
            "apps": [x for x in (raw.get("apps") or []) if isinstance(x, str)][:50],
            "skip_subs": {k: [y for y in (v or []) if isinstance(y, str)][:20]
                          for k, v in (raw.get("skip_subs") or {}).items() if isinstance(k, str)},
        }
        if DRY_RUN:
            self._send(200, {"ok": True, "msg": "DRY_RUN: 跳过打包"})
            return
        tid = start_task("backup/create", backup_create_work, mods, note, "", opts)
        self._send(200, {"task": tid})

    def _api_backup_download(self, query):
        """GET /api/backup/download?name=xxx → 流式下载（分块写，避免整包进内存）"""
        token = self._require_auth()
        if token is None:
            return
        from urllib.parse import parse_qs, unquote
        name = unquote((parse_qs(query or "").get("name") or [""])[0])
        p = backup_path(name)
        if not p or not os.path.isfile(p):
            self._send(404, {"error": "备份包不存在"})
            return
        size = os.path.getsize(p)
        self.send_response(200)
        self.send_header("Content-Type", "application/gzip")
        self.send_header("Content-Disposition", 'attachment; filename="%s"' % name.replace('"', ""))
        self.send_header("Content-Length", str(size))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        try:
            with open(p, "rb") as f:
                while True:
                    b = f.read(1024 * 1024)
                    if not b:
                        break
                    self.wfile.write(b)
        except (BrokenPipeError, ConnectionResetError):
            return

    def _api_backup_preview(self, query):
        """GET /api/backup/preview?name=xxx → 包内清单 + 与当前状态对比"""
        token = self._require_auth()
        if token is None:
            return
        from urllib.parse import parse_qs, unquote
        name = unquote((parse_qs(query or "").get("name") or [""])[0])
        p = backup_path(name)
        if not p or not os.path.isfile(p):
            self._send(404, {"error": "备份包不存在"})
            return
        prev, err = backup_preview(p)
        if err:
            self._send(400, {"error": err})
            return
        self._send(200, {"name": name, "preview": prev})

    def _api_backup_delete(self):
        """POST /api/backup/delete {name} → 删除包与侧车"""
        token = self._require_auth()
        if token is None:
            return
        d = self._read_json()
        p = backup_path(d.get("name"))
        if not p or not os.path.isfile(p):
            self._send(404, {"error": "备份包不存在"})
            return
        try:
            os.unlink(p)
        except OSError as e:
            self._send(500, {"error": "删除失败: %s" % e})
            return
        try:
            os.unlink(p + ".json")
        except OSError:
            pass
        self._send(200, {"ok": True, "msg": "已删除 %s" % os.path.basename(p)})

    def _api_backup_upload_init(self):
        """POST /api/backup/upload/init {name, size} → 申请分块上传"""
        token = self._require_auth()
        if token is None:
            return
        d = self._read_json()
        try:
            size = int(d.get("size") or 0)
        except (TypeError, ValueError):
            size = 0
        if size and size > BACKUP_MAX_BYTES:
            self._send(413, {"error": "文件超过上限（%s）" % _fmt_size(BACKUP_MAX_BYTES)})
            return
        # 清理超过 24 小时没完成的残留分片
        try:
            now = time.time()
            for fn in os.listdir(backup_upload_dir()):
                fp = os.path.join(backup_upload_dir(), fn)
                if fn.endswith(".part") and os.path.isfile(fp) and now - os.path.getmtime(fp) > 86400:
                    os.unlink(fp)
        except OSError:
            pass
        try:
            free = shutil.disk_usage(backup_dir_path()).free
        except OSError:
            free = 0
        if size and free and size * 2 > free:
            self._send(507, {"error": "磁盘空间不足：包 %s，可用 %s（解包还要占一份）"
                                      % (_fmt_size(size), _fmt_size(free))})
            return
        uid = secrets.token_hex(16)
        part = backup_upload_path(uid)
        try:
            with open(part, "wb"):
                pass
        except OSError as e:
            self._send(500, {"error": "无法创建上传文件: %s" % e})
            return
        self._send(200, {"uid": uid, "chunk": BACKUP_UPLOAD_CHUNK})

    def _api_backup_upload_chunk(self):
        """POST /api/backup/upload/chunk（X-Upload-Uid / X-Chunk-Index + 原始字节）"""
        token = self._require_auth()
        if token is None:
            return
        part = backup_upload_path(self.headers.get("X-Upload-Uid") or "")
        if not part:
            self._send(400, {"error": "上传标识不合法（请重新发起上传）"})
            return
        try:
            idx = int(self.headers.get("X-Chunk-Index") or -1)
            n = int(self.headers.get("Content-Length") or 0)
        except (TypeError, ValueError):
            self._send(400, {"error": "分块参数不合法"})
            return
        if idx < 0 or n <= 0 or n > BACKUP_UPLOAD_CHUNK + 1024:
            self._send(413, {"error": "分块大小超限"})
            return
        if (idx + 1) * BACKUP_UPLOAD_CHUNK > BACKUP_MAX_BYTES:
            self._send(413, {"error": "超过单包上限"})
            return
        buf = self.rfile.read(n)
        try:
            exists = os.path.exists(part)
            with open(part, "r+b" if exists else "wb") as f:
                f.seek(idx * BACKUP_UPLOAD_CHUNK)
                f.write(buf)
        except OSError as e:
            self._send(500, {"error": "写入失败: %s" % e})
            return
        self._send(200, {"ok": True, "got": len(buf),
                         "size": max(os.path.getsize(part), idx * BACKUP_UPLOAD_CHUNK + len(buf))})

    def _api_backup_upload_finish(self):
        """POST /api/backup/upload/finish {uid, name} → 校验 + 落成正式包 + 预览"""
        token = self._require_auth()
        if token is None:
            return
        d = self._read_json()
        ok, info, man = backup_upload_finish(d.get("uid"), d.get("name") or "")
        if not ok:
            self._send(400, {"error": info})
            return
        prev, err = backup_preview(backup_path(info))
        self._send(200, {"ok": True, "name": info, "manifest": man,
                         "preview": prev if not err else None, "preview_error": err})

    def _api_backup_restore(self):
        """POST /api/backup/restore {name, items, opts} → 后台恢复"""
        token = self._require_auth()
        if token is None:
            return
        d = self._read_json()
        p = backup_path(d.get("name"))
        if not p or not os.path.isfile(p):
            self._send(404, {"error": "备份包不存在"})
            return
        man, err = backup_read_manifest(p)
        if err:
            self._send(400, {"error": err})
            return
        items = d.get("items")
        if not isinstance(items, dict) or not any(bool(v) for v in items.values()):
            self._send(400, {"error": "请至少勾选一个恢复项"})
            return
        opts = backup_restore_opts(d.get("opts"))
        if DRY_RUN:
            self._send(200, {"ok": True, "msg": "DRY_RUN: 跳过恢复（勾选项 %s）"
                                              % ",".join(k for k, v in items.items() if v)})
            return
        tid = start_task("backup/restore", backup_restore_work, os.path.basename(p), items, opts)
        self._send(200, {"task": tid})

    def _api_backup_rollback(self):
        """POST /api/backup/rollback {name} → 用快照回滚（端口仍走护栏）"""
        token = self._require_auth()
        if token is None:
            return
        d = self._read_json()
        p = backup_path(d.get("name"))
        if not p or not os.path.isfile(p):
            self._send(404, {"error": "快照不存在"})
            return
        if DRY_RUN:
            self._send(200, {"ok": True, "msg": "DRY_RUN: 跳过回滚"})
            return
        tid = start_task("backup/rollback", backup_rollback_work, os.path.basename(p))
        self._send(200, {"task": tid})


    def _api_service(self):
        """服务模板开关：{name: 'http', enabled: true}
        SSH 服务端口跟随当前保护端口（不固定 22），其余服务固定"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        name = data.get("name")
        enabled = bool(data.get("enabled"))
        if name not in SERVICES:
            self._send(400, {"error": f"服务必须是 {list(SERVICES)} 之一"})
            return
        if name == "ssh":
            proto, port = "tcp", int(self.server.config.get("ssh_port", SSH_PORT_DEFAULT))
        else:
            proto, port = SERVICES[name]
        # 找同名规则
        existing = [r for r in self.server.store.rules
                    if r.get("type") == "port_allow" and r.get("port") == port]
        if enabled and not existing:
            self.server.store.add({"type": "port_allow", "proto": proto, "port": port,
                                   "comment": f"服务:{name}"})
        elif not enabled:
            # 关闭服务：删除该端口全部非保护放行规则（含手动开放的「面板开放」注释规则）
            for r in existing:
                if not r.get("protected"):
                    self.server.store.remove(r["id"])
        ok, msg = self.server.nft.apply()
        if not ok:
            self._send(500, {"error": msg})
            return
        self._send(200, {"ok": True, "msg": msg})

    def _api_close_port(self):
        """一键删除端口放行规则：{port, proto?} proto ∈ tcp|udp|both
        tcp 删 tcp+both，udp 删 udp+both，both 删该端口全部放行"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        try:
            port = int(data.get("port", 0))
        except (TypeError, ValueError):
            self._send(400, {"error": "端口必须是数字"})
            return
        if not (1 <= port <= 65535):
            self._send(400, {"error": "端口范围 1-65535"})
            return
        proto = data.get("proto", "tcp")
        if proto not in VALID_PROTOS:
            self._send(400, {"error": f"proto 必须是 {VALID_PROTOS} 之一"})
            return
        store = self.server.store
        before = len(store.rules)
        store.rules = [r for r in store.rules
                       if not (r.get("type") == "port_allow" and r.get("port") == port
                               and (r.get("proto") == proto or r.get("proto") == "both"
                                    or proto == "both"))]
        removed = before - len(store.rules)
        if removed == 0:
            self._send(200, {"ok": True, "msg": f"端口 {port} 没有可删除的放行规则", "removed": 0})
            return
        store.save()
        ok, msg = self.server.nft.apply()
        if not ok:
            self._send(500, {"error": msg})
            return
        self._send(200, {"ok": True, "msg": f"已删除端口 {port} 的 {removed} 条放行规则", "removed": removed})

    def _api_open_port(self):
        """一键开放端口给公网：{port, proto?}（等价于添加放行规则，幂等）"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        try:
            port = int(data.get("port", 0))
        except (TypeError, ValueError):
            self._send(400, {"error": "端口必须是数字"})
            return
        proto = data.get("proto", "tcp")
        if proto not in VALID_PROTOS:
            self._send(400, {"error": f"proto 必须是 {VALID_PROTOS} 之一"})
            return
        if not (1 <= port <= 65535):
            self._send(400, {"error": "端口范围 1-65535"})
            return
        # 已放行则直接返回成功（幂等）；传入 comment 时更新注释便于识别
        comment = str(data.get("comment", "")).strip() or "面板开放"
        for r in self.server.store.rules:
            if r.get("type") == "port_allow" and r.get("port") == port and r.get("proto") == proto:
                if comment and r.get("comment") != comment:
                    r["comment"] = comment
                    self.server.store.save()
                self._send(200, {"ok": True, "msg": f"端口 {port}/{proto} 已在放行列表中", "id": r["id"]})
                return
        rule = self.server.store.add({"type": "port_allow", "proto": proto, "port": port,
                                      "comment": comment})
        ok, msg = self.server.nft.apply()
        if not ok:
            self.server.store.remove(rule["id"])
            self._send(500, {"error": f"规则应用失败，已回滚: {msg}"})
            return
        self._send(200, {"ok": True, "msg": f"端口 {port}/{proto} 已开放给公网", "rule": rule})

    def _api_mode(self):
        """切换宽松/严格模式：{mode: 'permissive'|'strict'}
        切严格模式时自动放行面板端口，防止面板自身被锁死"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        mode = data.get("mode")
        if mode not in ("permissive", "strict"):
            self._send(400, {"error": "mode 必须是 permissive 或 strict"})
            return
        store = self.server.store
        if mode == "strict":
            # 严格模式：确保面板端口已放行（防锁死）
            panel_port = int(self.server.config.get("port", DEFAULT_PORT))
            exists = any(r.get("type") == "port_allow" and r.get("port") == panel_port
                         and r.get("comment") == PANEL_PORT_COMMENT for r in store.rules)
            if not exists:
                store.add({"type": "port_allow", "proto": "tcp", "port": panel_port,
                           "comment": PANEL_PORT_COMMENT})
        self.server.config.set("mode", mode)
        ok, msg = self.server.nft.apply()
        if not ok:
            self._send(500, {"error": msg})
            return
        extra = ""
        if mode == "strict":
            extra = f"（已自动放行面板端口 {panel_port}，防止面板被锁死）"
        self._send(200, {"ok": True, "msg": f"模式已切换为 {'严格' if mode == 'strict' else '宽松'}{extra}"})

    def _api_password(self):
        """修改密码/用户名：{old_password, new_password?, username?}
        新密码/新用户名至少提供一项（可只改其一）"""
        token = self._require_auth()
        if token is None:
            return
        data = self._read_json()
        old = data.get("old_password", "")
        stored = self.server.config.get("password_hash", "")
        if not verify_password(old, stored):
            self._send(400, {"error": "原密码错误"})
            return
        new = data.get("new_password")
        if new is not None:
            new = str(new)
            if len(new) < 8:
                self._send(400, {"error": "新密码至少 8 位"})
                return
            self.server.config.set("password_hash", hash_password(new))
        name = data.get("username")
        if name is not None:
            name = str(name).strip()
            if not re.match(r"^[A-Za-z0-9_]{3,32}$", name):
                self._send(400, {"error": "用户名需为 3-32 位字母、数字或下划线"})
                return
            self.server.config.set("username", name)
        if new is None and name is None:
            self._send(400, {"error": "未提供要修改的新密码或新用户名"})
            return
        self._send(200, {"ok": True, "msg": "账户设置已更新，下次登录生效"})


# ------------------------------- 服务启动 -------------------------------

class PanelServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler, config, store, nft, auth):
        super().__init__(addr, handler)
        self.config = config
        self.store = store
        self.nft = nft
        self.auth = auth


def cmd_reset_account():
    """交互式修改用户名和/或密码（安装脚本菜单「5) 修改用户名和密码」调用）。

    两项都可以不动（直接回车跳过）；改了哪项就更新哪项。
    明文不落盘：配置里只写 pbkdf2 哈希（与安装脚本写入方式一致）。
    """
    if not os.path.exists(CONFIG_FILE):
        print("面板未初始化，请先运行安装脚本", file=sys.stderr)
        sys.exit(1)
    cfg = Config()
    try:
        _interactive_change_account(cfg)
    except (EOFError, KeyboardInterrupt):
        print("\n输入被中断（没有读到完整内容），已取消 —— 未做任何修改", file=sys.stderr)
        sys.exit(1)


def _interactive_change_account(cfg):
    import getpass          # 函数内 import 是局部名，helper 必须自己 import（曾漏掉→NameError）
    cur_user = cfg.get("username", "")
    print(f"当前用户名: {cur_user}（用户名：直接回车 = 不修改）")
    new_user = cur_user
    while True:
        u = input("新用户名（3-32 位字母/数字/下划线，回车 = 不改）: ").strip()
        if not u:
            break
        if not re.fullmatch(r"[A-Za-z0-9_]{3,32}", u):
            print("用户名需为 3-32 位字母/数字/下划线")
            continue
        if input("再次输入新用户名: ").strip() != u:
            print("两次输入不一致")
            continue
        new_user = u
        break

    print("密码（直接回车 = 不修改）")
    new_pw = ""
    while True:
        p1 = getpass.getpass("新密码（至少 8 位，回车 = 不改）: ")
        if not p1:
            break
        if len(p1) < 8:
            print("密码太短")
            continue
        if getpass.getpass("再次输入新密码: ") != p1:
            print("两次输入不一致")
            continue
        new_pw = p1
        break

    changed = []
    if new_user != cur_user:
        cfg.set("username", new_user)
        changed.append("用户名")
    if new_pw:
        cfg.set("password_hash", hash_password(new_pw))
        changed.append("密码")
    if not changed:
        print("未做任何修改")
        return
    print(f"已更新: {'、'.join(changed)}（用户名: {new_user}）")
    print("（明文密码不落盘：只保存哈希，请自行记好）")


def cmd_reset_password():
    """交互式重置密码（安装脚本 --change-password 调用；老版脚本路径）"""
    if not os.path.exists(CONFIG_FILE):
        print("面板未初始化，请先运行安装脚本", file=sys.stderr)
        sys.exit(1)
    cfg = Config()
    import getpass
    try:
        p1, p2 = _interactive_reset_password()
    except (EOFError, KeyboardInterrupt):
        print("\n输入被中断（没有读到完整内容），已取消 —— 未做任何修改", file=sys.stderr)
        sys.exit(1)
    cfg.set("password_hash", hash_password(p1))
    print("密码已更新")


def _interactive_reset_password():
    import getpass
    while True:
        p1 = getpass.getpass("输入新密码（至少 8 位）: ")
        if len(p1) < 8:
            print("密码太短")
            continue
        p2 = getpass.getpass("再次输入: ")
        if p1 != p2:
            print("两次输入不一致")
            continue
        return p1, p2


def cmd_apply(config):
    """应用规则（systemd ExecStartPre 或手动）"""
    store = RuleStore()
    nft = NFTManager(store, config)
    ok, msg = nft.apply()
    if not ok:
        print(f"规则应用失败: {msg}", file=sys.stderr)
        sys.exit(1)
    print(f"规则已应用: {msg}")


def cmd_open_port(port, proto="tcp"):
    """CLI 一键开放端口给公网：fwpanel open-port 8080 [tcp|udp|both]"""
    config = Config()
    store = RuleStore()
    if not (1 <= port <= 65535) or proto not in VALID_PROTOS:
        print("用法: fwpanel open-port <端口(1-65535)> [tcp|udp|both]  （默认 tcp）", file=sys.stderr)
        sys.exit(1)
    for r in store.rules:
        if r.get("type") == "port_allow" and r.get("port") == port and r.get("proto") == proto:
            print(f"端口 {port}/{proto} 已在放行列表中")
            return
    rule = store.add({"type": "port_allow", "proto": proto, "port": port, "comment": "CLI 开放"})
    nft = NFTManager(store, config)
    ok, msg = nft.apply()
    if not ok:
        store.remove(rule["id"])
        print(f"规则应用失败，已回滚: {msg}", file=sys.stderr)
        sys.exit(1)
    print(f"✓ 端口 {port}/{proto} 已开放给公网")
    print(f"  当前放行端口: " + ", ".join(
        f"{r['port']}/{r['proto']}" for r in store.rules
        if r.get("type") == "port_allow") or "（无）")


def resume_ssh_switch_watch(store, config):
    """v1.25.6：面板启动时检测残留的「旧SSH端口-切换保护」规则并恢复监控线程。

    解决：改 SSH 端口后面板重启/升级（systemd restart）导致 watch_ssh_switch 线程丢失、
    旧端口放行规则永远残留的问题（2026-08-22 Oracle 实例实测：22 端口规则残留到下次手动清理）。"""
    old_rules = [r for r in store.rules
                 if r.get("type") == "port_allow" and r.get("comment") == SSH_OLD_PORT_COMMENT]
    if not old_rules:
        return False
    new_port = int(config.get("ssh_port", SSH_PORT_DEFAULT))
    for r in old_rules:
        old_port = int(r.get("port"))
        if old_port == new_port:
            continue
        threading.Thread(target=watch_ssh_switch,
                         args=(old_port, new_port, store), daemon=True).start()
        log(f"检测到残留 SSH 切换保护（旧端口 {old_port} → 新端口 {new_port}），已恢复监控线程")
    return True


def _panel_config_port():
    """读 /etc/fwpanel/config.json 的面板端口（失败返回 0，不抛异常）"""
    try:
        with open(CONFIG_FILE, encoding="utf-8") as f:
            return int(json.load(f).get("port") or 0)
    except Exception:
        return 0


def ensure_proxy_entry_ports(store):
    """补齐反代入口端口放行，口径与 nginx 实际监听一致（返回值 = 是否有改动）。

    背景：render_proxy_conf 用 _proxy_cert() 看「证书文件是否存在」决定 nginx 要不要
    监听 443；而放行逻辑早期只看 proxies.json 的 ssl/cert_ref 字段。两者口径不一致就漏放：
      · v1.25.7：ssl:false + cert_ref 有值 → 漏放 443（2026-08-26 伦敦机实测）
      · v3.2.40：ssl:false + cert_ref 空，但证书已通过「单独申请 SSL 证书」签发 → 漏放 443
    漏放的后果：nginx 上了 443 + 301 跳转，防火墙（严格模式 policy drop）却没放 443，
    公网 https 被自己的防火墙挡死——浏览器 80 收到 301 后一直转圈，面板彻底进不去
    （2026-09-17 阿基雷机实测）。现统一为「ssl 字段 or cert_ref 字段 or 证书文件存在」，
    幂等补齐，重启/任意反代操作即自愈。另附面板端口防锁死自检（_release_panel_port_deny）。
    """
    changed = False
    try:
        pstore = ProxyStore()
    except Exception as e:
        log(f"[ensure_proxy_entry_ports] 读取代理列表失败: {e}")
        return False
    for p in pstore.proxies:
        if not p.get("enabled", True):
            continue
        try:
            cert_on = _proxy_cert(p["domain"], p.get("cert_ref"))[0]
        except Exception:
            cert_on = False
        https_on = bool(p.get("ssl") or p.get("cert_ref")) or cert_on
        for entry_port in ([443, 80] if https_on else [80]):
            if any(r.get("type") == "port_allow" and r.get("port") == entry_port
                   for r in store.rules):
                continue
            store.add({"type": "port_allow", "proto": "tcp", "port": entry_port,
                       "comment": "反代:HTTPS" if entry_port == 443 else "反代:HTTP"})
            changed = True
            log(f"[ensure_proxy_entry_ports] 反代 {p['domain']} 补放行入口端口 {entry_port}")
    if _release_panel_port_deny(pstore, store):
        changed = True
    if changed:
        store.save()
    return changed


def _release_panel_port_deny(pstore, store):
    """面板端口「禁止公网直连」保护的条件化维护（v3.2.40 建立，v3.3.25 收紧）。

    面板自己走反代时，创建反代会顺手加一条「反代目标端口-禁止公网直连」的 deny 指着面板端口
    ——deny 渲染在所有 accept 之前（黑名单优先，防 SSH 被绕过），所以「严格模式自动放行面板端口」
    那条规则实际是死的，公网只剩「反代域名」这一条路。

    ⚠ v3.3.25 收紧（hk24 真机事故）：只有「指向面板端口的反代确实在提供 HTTPS」时才允许保留
    这条 deny。旧判据是「有启用的反代指向面板端口 + nginx 可用」，覆盖不到最危险的组合——
    反代在跑、但只有 http（证书没签成、或压根没签）：443 上是兜底 ssl_reject_handshake 直接
    拒绝握手，而 IP:面板端口 又被 deny 丢包 → 公网两条入口同时死掉，只剩 SSH
    （用户原话「做面板反代时卡住了、面板页面打不开」）。
    不满足条件 → 解除 deny + 确保面板端口放行，保住直连这条命；等证书真签发后，由
    sync_entry_ports_after_cert → ensure_proxy_entry_ports → 本函数把 deny 补回来。
    返回值 = 是否有改动。
    """
    panel_port = _panel_config_port()
    if not panel_port:
        return False
    deny = None
    for r in store.rules:
        if r.get("type") != "port_deny" or r.get("comment") != PROXY_TARGET_DENY_COMMENT:
            continue
        try:
            if int(r.get("port") or 0) == panel_port:
                deny = r
                break
        except Exception:
            continue
    try:
        serving = [q for q in pstore.proxies
                   if q.get("enabled", True) and int(q.get("target_port") or 0) == panel_port]
    except Exception:
        serving = []
    try:
        nginx_ok = nginx_available() and nginx_active()
    except Exception:
        nginx_ok = False
    # https 通道是否真的可用：与 nginx 渲染口径一致 —— 看「证书文件是否存在」
    # （render_proxy_conf 用 _proxy_cert() 决定要不要 listen 443，与 ssl 字段无关）
    https_ready = False
    if serving and nginx_ok:
        for q in serving:
            try:
                if _proxy_cert(q["domain"], q.get("cert_ref"))[0]:
                    https_ready = True
                    break
            except Exception:
                continue
    if https_ready:
        if deny is None:
            store.add({"type": "port_deny", "proto": "tcp", "port": panel_port,
                       "comment": PROXY_TARGET_DENY_COMMENT})
            log(f"[ensure_proxy_entry_ports] 面板端口 {panel_port} 的 https 通道已就绪"
                f"（反代 {serving[0].get('domain')} 有证书），启用「禁止公网直连」保护")
            return True
        return False          # https 通道可用 → 保留 deny（设计如此）
    if deny is None:
        return False          # 没有这条保护可解 → 不动（补放行规则是模式切换/改端口的职责）
    store.remove(deny["id"])
    log(f"[ensure_proxy_entry_ports] 面板端口 {panel_port} 还没有可用的 https 通道"
        f"（有反代指向它={bool(serving)} / nginx 可用={nginx_ok}），"
        f"已解除「禁止公网直连」保护，避免公网彻底连不上面板")
    if not any(r.get("type") == "port_allow"
               and str(r.get("port")) == str(panel_port) for r in store.rules):
        store.add({"type": "port_allow", "proto": "tcp", "port": panel_port,
                   "comment": PANEL_PORT_COMMENT})
    return True


def sync_entry_ports_after_cert(store, nft=None):
    """证书签发成功后的入口端口对齐（v3.2.40）。

    证书一签发，nginx 立刻会给用到它的反代上 443（+80 跳转）；防火墙入口端口必须同步放行，
    否则严格模式（policy drop）下公网 https 被自己挡死（阿基雷机实测的「转圈圈」）。
    返回值 = 是否有改动。"""
    try:
        changed = ensure_proxy_entry_ports(store)
    except Exception as e:
        log(f"[sync_entry_ports_after_cert] 入口端口对齐失败: {e}")
        return False
    if changed and nft is not None:
        try:
            nft.apply()
        except Exception as e:
            log(f"[sync_entry_ports_after_cert] 应用防火墙规则失败: {e}")
    return changed


def main():
    parser = argparse.ArgumentParser(description="fwpanel2 简易VPS管理面板2.0")
    parser.add_argument("cmd", nargs="?", default="serve",
                        choices=["serve", "reset-password", "reset-account", "apply", "open-port"])
    parser.add_argument("arg1", nargs="?", help="open-port 的端口（如 8080 或 8080/udp）")
    parser.add_argument("arg2", nargs="?", help="open-port 的协议（tcp/udp，默认 tcp）")
    parser.add_argument("--port", type=int, default=None,
                        help="面板端口（默认读 /etc/fwpanel/config.json，安装参数 --port 写入）")
    parser.add_argument("--bind", default=None,
                        help="监听地址（默认读 /etc/fwpanel/config.json，安装参数 --bind 写入）")
    args = parser.parse_args()

    config = Config()
    if args.cmd == "reset-password":
        cmd_reset_password()
        return
    if args.cmd == "reset-account":
        cmd_reset_account()
        return
    if args.cmd == "apply":
        cmd_apply(config)
        return
    if args.cmd == "open-port":
        arg = args.arg1 or ""
        proto = args.arg2 or "tcp"
        if "/" in arg:
            arg, proto = arg.split("/", 1)
        if not arg.isdigit():
            print("用法: fwpanel open-port <端口(1-65535)> [tcp|udp]  （如: fwpanel open-port 8080）",
                  file=sys.stderr)
            sys.exit(1)
        cmd_open_port(int(arg), proto)
        return

    # serve：端口/监听地址以 config.json 为权威（安装时写入），CLI 显式参数可覆盖
    bind = args.bind or config.get("bind", "127.0.0.1")
    port = args.port or int(config.get("port", DEFAULT_PORT))
    # 长任务表启动加载：把上次进程遗留的 running 标记为 error（v2.1.18）
    _tasks_load()
    # 自动同步 SSH 保护端口到系统实际端口（防锁死保护跟随当前 SSH 端口，手动设置后停止）
    sync_ssh_port(config)
    store = RuleStore()
    # v1.25.6：恢复残留的 SSH 切换保护监控（面板重启/升级后线程丢失的补救）
    resume_ssh_switch_watch(store, config)
    # v1.25.7：补齐存量反代入口端口放行（修复 https 反代漏放 443，重启即自愈）
    ensure_proxy_entry_ports(store)
    # v3.0.1：启动时确保 nginx 兜底守卫配置存在并生效（default_server 444 / 443 ssl_reject_handshake）。
    # 从 v2.1.32 升级上来的机器，该文件在旧版本里被清理逻辑误删过（见 v2.1.33 hotfix），
    # 若不在启动补写，则要等到第一次建站/改反代才恢复，此期间 IP 直连落到第一个 server block。
    try:
        repair_stale_jobs()      # v3.1.1：把上次异常退出留下的"执行中/部署中"标为中断
    except Exception as e:
        log(f"[main] 残留状态修复异常: {e}")
    try:
        if nginx_available():
            ensure_nginx_default()
            ok_guard, msg_guard = reload_nginx()
            if not ok_guard:
                log(f"[v3.0.1] nginx 兜底守卫 reload 失败: {msg_guard}")
    except Exception as e:
        log(f"[v3.0.1] 兜底守卫检查异常: {e}")
    nft = NFTManager(store, config)
    auth = Auth(config)
    server = PanelServer((bind, port), PanelHandler, config, store, nft, auth)
    _cleanup_stale_term_keys()   # v2.1.22：清理残留的临时终端私钥（重启不滞留）
    # SSH 防爆破后台监控（配置启用后生效）
    threading.Thread(target=bruteforce_loop, args=(config, store), daemon=True).start()
    log("SSH 防爆破监控线程已启动")
    # 网卡流量统计后台线程（按天聚合）
    traffic = TrafficStore()
    traffic.record()  # 启动建立采样基线
    server.traffic = traffic
    threading.Thread(target=traffic_loop, args=(traffic,), daemon=True).start()
    threading.Thread(target=warm_server_ip, daemon=True).start()   # 预热状态卡公网 IP 缓存
    # 证书自动续期线程（v3.3.35）：面板上申请过的所有证书（含没被反代/站点引用的）
    # 剩余 ≤30 天自动续期，不再依赖 certbot.timer / acme.sh cron 是否还认得这张证书
    threading.Thread(target=cert_renew_loop, daemon=True).start()
    log("证书自动续期线程已启动（每 %d 小时检查一次）" % CERT_RENEW_INTERVAL_HOURS)
    log("网卡流量统计线程已启动")
    # 进程流量历史存储（按天累计，跨重启保留）
    server.procs = ProcStore()
    log("进程流量历史存储已加载")

    # 启动时应用一次规则（保证面板规则生效）
    ok, msg = nft.apply()
    if not ok:
        log(f"警告：启动时规则应用失败: {msg}")

    log(f"面板已启动: http://{bind}:{port}  (dry-run={DRY_RUN})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log("收到退出信号")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

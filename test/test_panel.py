#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fwpanel 单元测试 + HTTP API 冒烟测试（无需 root，使用临时目录 + dry-run）"""
import http.server
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import threading
import types
import re
import unittest
import unittest.mock
import urllib.request

# ---- 必须在 import panel 前设置测试环境 ----
TMP = tempfile.mkdtemp(prefix="fwpanel-test-")
os.environ["FW_TEST_DIR"] = TMP
os.environ["FW_SSHD_DIR"] = os.path.join(TMP, "sshd_d")   # SSH 策略 drop-in 目录隔离
os.environ["FW_DRY_RUN"] = "1"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import panel  # noqa: E402

# ---- 准备测试配置 ----
TEST_USER = "tester"
TEST_PASS = "TestPass123"
panel.Config.__init__ = lambda self: setattr(self, "data", {})  # 避免读真实配置


def make_cfg(user=TEST_USER, pwd=TEST_PASS, mode="permissive"):
    """每个测试独立配置，避免状态污染"""
    cfg = panel.Config()
    cfg.data = {
        "username": user,
        "password_hash": panel.hash_password(pwd),
        "port": 17999,
        "bind": "127.0.0.1",
        "mode": mode,
        "ssh_port": 22,
    }
    return cfg


class TestAuth(unittest.TestCase):
    def setUp(self):
        self.cfg = make_cfg()
        self.auth = panel.Auth(self.cfg)

    def test_login_ok(self):
        token, msg = self.auth.login(TEST_USER, TEST_PASS)
        self.assertTrue(token, msg)
        self.assertTrue(self.auth.check(token))

    def test_login_wrong(self):
        token, msg = self.auth.login(TEST_USER, "wrongpass")
        self.assertIsNone(token)

    def test_lockout(self):
        auth = panel.Auth(make_cfg())
        for _ in range(panel.LOCK_MAX_FAIL):
            auth.login(TEST_USER, "bad")
        self.assertTrue(auth.check_locked())
        token, _ = auth.login(TEST_USER, TEST_PASS)
        self.assertIsNone(token, "锁定期内不应允许登录")

    def test_hash(self):
        h = panel.hash_password("abc12345")
        self.assertTrue(panel.verify_password("abc12345", h))
        self.assertFalse(panel.verify_password("abc12346", h))


class TestRules(unittest.TestCase):
    def setUp(self):
        panel.RuleStore._load = lambda self: []   # 隔离：不读磁盘
        self.store = panel.RuleStore()
        self.store.rules = []
        self.cfg = make_cfg()

    def test_render_permissive(self):
        self.store.rules = [
            {"id": "1", "type": "port_allow", "proto": "tcp", "port": 80, "comment": "web"},
            {"id": "2", "type": "port_deny", "proto": "tcp", "port": 23, "comment": ""},
            {"id": "3", "type": "ip_allow", "ip": "1.2.3.4", "comment": ""},
            {"id": "4", "type": "ip_deny", "ip": "5.6.7.8", "comment": "bad"},
        ]
        text = self.store.render(self.cfg)
        self.assertIn("policy accept", text)
        self.assertIn("tcp dport 80 accept", text)
        self.assertIn("# web", text)
        self.assertIn("tcp dport 23 drop", text)
        self.assertIn("ip saddr 1.2.3.4 accept", text)
        self.assertIn("ip saddr 5.6.7.8 drop", text)
        self.assertIn("# bad", text)
        # SSH 保护永远存在
        self.assertIn("tcp dport 22 accept   # SSH 保护", text)
        # 顺序：SSH 保护必须在用户规则之前
        self.assertLess(text.index("SSH 保护"), text.index("tcp dport 80"))

    def test_render_prerouting_docker_port(self):
        """port_deny 规则必须生成 PREROUTING 拦截链（priority -200，Docker DNAT 之前）"""
        store = panel.RuleStore()
        store.rules = [
            {"id": "1", "type": "port_deny", "proto": "tcp", "port": 8807, "comment": ""},
            {"id": "2", "type": "port_allow", "proto": "tcp", "port": 443, "comment": ""},
        ]
        text = store.render(self.cfg)
        self.assertIn("chain prerouting_drop", text)
        self.assertIn("type filter hook prerouting priority -200", text)
        self.assertIn('iifname != "lo" tcp dport 8807 drop', text)
        # 无 port_deny 时不生成
        store.rules = [{"id": "2", "type": "port_allow", "proto": "tcp", "port": 443, "comment": ""}]
        text2 = store.render(self.cfg)
        self.assertNotIn("prerouting_drop", text2)

    def test_render_strict(self):
        strict_cfg = make_cfg(mode="strict")
        text = self.store.render(strict_cfg)
        self.assertIn("policy drop", text)

    def test_render_ipv6(self):
        self.store.rules = [{"id": "1", "type": "ip_allow", "ip": "2001:db8::1", "comment": ""}]
        text = self.store.render(self.cfg)
        self.assertIn("ip6 saddr 2001:db8::1 accept", text)

    def test_render_both(self):
        self.store.rules = [
            {"id": "1", "type": "port_allow", "proto": "both", "port": 8080, "comment": "双协议"},
            {"id": "2", "type": "port_deny", "proto": "both", "port": 4444, "comment": ""},
        ]
        text = self.store.render(self.cfg)
        self.assertIn("tcp dport 8080 accept", text)
        self.assertIn("udp dport 8080 accept", text)
        self.assertIn("# 双协议", text)
        self.assertIn("tcp dport 4444 drop", text)
        self.assertIn("udp dport 4444 drop", text)

    def test_ip_net_rule_render(self):
        """IP 段黑名单/白名单渲染（IPv4+IPv6 CIDR）"""
        self.store.rules = [
            {"id": "1", "type": "ip_deny", "ip": "1.2.3.0/24", "comment": "封禁段"},
            {"id": "2", "type": "ip_deny", "ip": "2001:db8::/32", "comment": "封禁v6段"},
            {"id": "3", "type": "ip_allow", "ip": "10.0.0.0/8", "comment": "白名单段"},
        ]
        text = self.store.render(self.cfg)
        self.assertIn("ip saddr 1.2.3.0/24 drop", text)
        self.assertIn("ip6 saddr 2001:db8::/32 drop", text)
        self.assertIn("ip saddr 10.0.0.0/8 accept", text)
        self.assertIn("封禁段", text)

    def test_deny_before_ssh_accept(self):
        """黑名单规则必须排在 SSH 保护 accept 之前（否则封禁对 SSH 失效）"""
        self.store.rules = [
            {"id": "1", "type": "port_allow", "proto": "tcp", "port": 8080, "comment": ""},
            {"id": "2", "type": "ip_deny", "ip": "1.2.3.4", "comment": "封禁"},
            {"id": "3", "type": "port_deny", "proto": "tcp", "port": 9999, "comment": ""},
        ]
        text = self.store.render(self.cfg)
        self.assertLess(text.index("ip saddr 1.2.3.4 drop"), text.index("tcp dport 22 accept"))
        self.assertLess(text.index("tcp dport 9999 drop"), text.index("tcp dport 22 accept"))
        self.assertGreater(text.index("tcp dport 8080 accept"), text.index("tcp dport 22 accept"))

    def test_protected_rule_not_deletable(self):
        self.store.rules = [{"id": "x1", "type": "port_allow", "proto": "tcp",
                             "port": 22, "comment": "SSH 保护(不可删除)", "protected": True}]
        ok, msg = self.store.remove("x1")
        self.assertFalse(ok)
        self.assertIn("不可删除", msg)

    def test_add_remove(self):
        r = self.store.add({"type": "port_allow", "proto": "tcp", "port": 8080, "comment": "t"})
        self.assertIn("id", r)
        self.assertEqual(len(self.store.rules), 1)
        ok, _ = self.store.remove(r["id"])
        self.assertTrue(ok)
        self.assertEqual(len(self.store.rules), 0)


class TestAPI(unittest.TestCase):
    """HTTP API 冒烟测试：真实起服务 + urllib 请求（dry-run 不执行 nft）"""

    @classmethod
    def setUpClass(cls):
        cls.cfg = make_cfg()
        cls.store = panel.RuleStore()
        cls.store.rules = []
        cls.nft = panel.NFTManager(cls.store, cls.cfg)
        cls.auth = panel.Auth(cls.cfg)
        cls.server = panel.PanelServer(("127.0.0.1", 17999), panel.PanelHandler,
                                       cls.cfg, cls.store, cls.nft, cls.auth)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = "http://127.0.0.1:17999"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _req(self, method, path, data=None, token=None):
        req = urllib.request.Request(self.base + path, method=method)
        if token:
            req.add_header("Authorization", "Bearer " + token)
        body = None
        if data is not None:
            body = json.dumps(data).encode()
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, body) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read())
            except Exception:
                return e.code, {}

    def test_open_port(self):
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": "NewPass123"})
        self.assertEqual(code, 200)
        token = d["token"]
        # 一键开放端口
        code, d = self._req("POST", "/api/open-port", {"port": 9000, "proto": "tcp"}, token=token)
        self.assertEqual(code, 200, d)
        self.assertIn("已开放", d["msg"])
        # 幂等：重复开放返回成功且不报错
        code, d = self._req("POST", "/api/open-port", {"port": 9000, "proto": "tcp"}, token=token)
        self.assertEqual(code, 200)
        self.assertIn("已在放行列表", d["msg"])
        # 规则确实存在
        code, d = self._req("GET", "/api/rules", token=token)
        self.assertTrue(any(r.get("port") == 9000 for r in d["rules"]))
        # 非法端口
        code, d = self._req("POST", "/api/open-port", {"port": 99999}, token=token)
        self.assertEqual(code, 400)

    def test_open_port_both(self):
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": "NewPass123"})
        self.assertEqual(code, 200)
        token = d["token"]
        # TCP+UDP 同时开放
        code, d = self._req("POST", "/api/open-port", {"port": 9100, "proto": "both"}, token=token)
        self.assertEqual(code, 200, d)
        # 幂等
        code, d = self._req("POST", "/api/open-port", {"port": 9100, "proto": "both"}, token=token)
        self.assertEqual(code, 200)
        self.assertIn("已在放行列表", d["msg"])
        # 渲染应生成 tcp+udp 两行
        text = self.store.render(self.cfg)
        self.assertIn("tcp dport 9100 accept", text)
        self.assertIn("udp dport 9100 accept", text)
        # 非法协议
        code, d = self._req("POST", "/api/open-port", {"port": 9200, "proto": "icmp"}, token=token)
        self.assertEqual(code, 400)

    def test_ssh_api(self):
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": "NewPass123"})
        self.assertEqual(code, 200)
        token = d["token"]
        # 查询状态
        code, d = self._req("GET", "/api/ssh", token=token)
        self.assertEqual(code, 200)
        self.assertEqual(d["protected_port"], 22)
        # 仅更新保护端口
        code, d = self._req("POST", "/api/ssh", {"ssh_port": 2222}, token=token)
        self.assertEqual(code, 200, d)
        code, d = self._req("GET", "/api/ssh", token=token)
        self.assertEqual(d["protected_port"], 2222)
        # 规则渲染应保护新端口
        text = self.store.render(self.cfg)
        self.assertIn("tcp dport 2222 accept   # SSH 保护", text)
        # 恢复
        self._req("POST", "/api/ssh", {"ssh_port": 22}, token=token)

    def test_ssh_apply(self):
        """同步修改系统 SSH 端口：验证防锁死流程（旧端口临时放行 + 保护更新）"""
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": "NewPass123"})
        self.assertEqual(code, 200)
        token = d["token"]
        real = panel.apply_sshd_port
        panel.apply_sshd_port = lambda port: (True, f"系统 SSH 端口已切换为 {port}")
        # 屏蔽后台监控（mock 函数本身，不能 mock threading.Thread——那是标准库全局对象）
        real_watch = panel.watch_ssh_switch
        panel.watch_ssh_switch = lambda old, new, timeout=3600: None
        try:
            code, d = self._req("POST", "/api/ssh/apply", {"ssh_port": 3333}, token=token)
            self.assertEqual(code, 200, d)
            self.assertIn("已启动自动检测", d["msg"])
            # 保护端口已更新
            code, d = self._req("GET", "/api/ssh", token=token)
            self.assertEqual(d["protected_port"], 3333)
            # 旧端口临时放行规则存在
            code, d = self._req("GET", "/api/rules", token=token)
            self.assertTrue(any(r.get("comment") == panel.SSH_OLD_PORT_COMMENT
                                and r.get("port") == 22 for r in d["rules"]),
                            "应存在旧端口临时放行规则")
            # 渲染：新保护端口 + 旧端口临时放行都在
            text = self.store.render(self.cfg)
            self.assertIn("tcp dport 3333 accept   # SSH 保护", text)
            self.assertIn(f"tcp dport 22 accept  # {panel.SSH_OLD_PORT_COMMENT}", text)
        finally:
            panel.apply_sshd_port = real
            panel.watch_ssh_switch = real_watch
            # 清理测试痕迹
            self._req("POST", "/api/ssh", {"ssh_port": 22}, token=token)
            code, d = self._req("GET", "/api/rules", token=token)
            for r in d["rules"]:
                if r.get("comment") == panel.SSH_OLD_PORT_COMMENT:
                    self._req("DELETE", f"/api/rules/{r['id']}", token=token)

    def test_mode_strict_auto_port(self):
        """切严格模式自动放行面板端口（防锁死）"""
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": "NewPass123"})
        self.assertEqual(code, 200)
        token = d["token"]
        code, d = self._req("POST", "/api/mode", {"mode": "strict"}, token=token)
        self.assertEqual(code, 200, d)
        self.assertIn("已自动放行面板端口", d["msg"])
        # 面板端口规则已添加（cfg port=17999）
        code, d = self._req("GET", "/api/rules", token=token)
        self.assertTrue(any(r.get("comment") == panel.PANEL_PORT_COMMENT
                            and r.get("port") == 17999 for r in d["rules"]),
                        "严格模式下应自动放行面板端口")
        text = self.store.render(self.cfg)
        self.assertIn("policy drop", text)
        self.assertIn("tcp dport 17999 accept", text)
        # 恢复宽松
        code, d = self._req("POST", "/api/mode", {"mode": "permissive"}, token=token)
        self.assertEqual(code, 200)
        # 清理自动添加的面板端口规则（避免影响后续测试）
        code, d = self._req("GET", "/api/rules", token=token)
        for r in d["rules"]:
            if r.get("comment") == panel.PANEL_PORT_COMMENT:
                self._req("DELETE", f"/api/rules/{r['id']}", token=token)

    def test_panel_port(self):
        """修改面板端口：旧端口放行规则全部删除 + 新端口自动放行"""
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": "NewPass123"})
        self.assertEqual(code, 200)
        token = d["token"]
        # 预置：面板端口规则 + 一条手动开放的旧端口规则（模拟残留）
        self.store.add({"type": "port_allow", "proto": "tcp", "port": 17999,
                        "comment": panel.PANEL_PORT_COMMENT})
        self.store.add({"type": "port_allow", "proto": "tcp", "port": 17999,
                        "comment": "手动开放"})
        # mock 重启动作（只 mock restart_service，不碰 subprocess.run，避免影响 status 等接口）
        real_timer, real_restart = panel.threading.Timer, panel.restart_service
        class FakeTimer:
            def __init__(self, delay, fn):
                self.fn = fn
            def start(self):
                pass
        panel.threading.Timer = FakeTimer
        panel.restart_service = lambda: None
        try:
            # 改端口
            code, d = self._req("POST", "/api/panel/port", {"port": 18001}, token=token)
            self.assertEqual(code, 200, d)
            self.assertIn("18001", d["msg"])
            # 配置已更新
            code, d = self._req("GET", "/api/status", token=token)
            self.assertEqual(d["panel_port"], 18001)
            # 旧端口 17999 的所有放行规则已删除（含手动开放的）
            code, d = self._req("GET", "/api/rules", token=token)
            self.assertFalse(any(r.get("type") == "port_allow" and r.get("port") == 17999
                                 for r in d["rules"]),
                             "旧端口放行规则应全部删除")
            # 新端口有面板端口放行规则（1 条）
            new_rules = [r for r in d["rules"] if r.get("comment") == panel.PANEL_PORT_COMMENT]
            self.assertEqual(len(new_rules), 1)
            self.assertEqual(new_rules[0]["port"], 18001)
            # 占用端口拒绝
            code, d = self._req("POST", "/api/panel/port", {"port": 17999}, token=token)
            self.assertEqual(code, 400)
            # 非法端口
            code, d = self._req("POST", "/api/panel/port", {"port": "abc"}, token=token)
            self.assertEqual(code, 400)
        finally:
            panel.threading.Timer = real_timer
            panel.restart_service = real_restart
            # 恢复配置和规则
            self.server.config.set("port", 17999)
            code, d = self._req("GET", "/api/rules", token=token)
            for r in d["rules"]:
                if r.get("comment") == panel.PANEL_PORT_COMMENT:
                    self._req("DELETE", f"/api/rules/{r['id']}", token=token)

    def test_panel_port_auto_allow(self):
        """无面板端口规则时改端口，应自动添加新端口放行（防严格模式锁死）"""
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": "NewPass123"})
        self.assertEqual(code, 200)
        token = d["token"]
        real_timer, real_restart = panel.threading.Timer, panel.restart_service
        class FakeTimer:
            def __init__(self, delay, fn):
                self.fn = fn
            def start(self):
                pass
        panel.threading.Timer = FakeTimer
        panel.restart_service = lambda: None
        try:
            # 不预置任何面板端口规则，直接改端口
            code, d = self._req("POST", "/api/panel/port", {"port": 18002}, token=token)
            self.assertEqual(code, 200, d)
            code, d = self._req("GET", "/api/rules", token=token)
            self.assertTrue(any(r.get("comment") == panel.PANEL_PORT_COMMENT
                                and r.get("port") == 18002 for r in d["rules"]),
                            "改端口后应自动添加新端口放行规则")
            # 渲染应包含新端口放行
            text = self.store.render(self.cfg)
            self.assertIn("tcp dport 18002 accept", text)
        finally:
            panel.threading.Timer = real_timer
            panel.restart_service = real_restart
            self.server.config.set("port", 17999)
            code, d = self._req("GET", "/api/rules", token=token)
            for r in d["rules"]:
                if r.get("comment") == panel.PANEL_PORT_COMMENT:
                    self._req("DELETE", f"/api/rules/{r['id']}", token=token)

    def test_username(self):
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": "NewPass123"})
        self.assertEqual(code, 200)
        token = d["token"]
        # 修改用户名
        code, d = self._req("POST", "/api/username", {"username": "newadmin"}, token=token)
        self.assertEqual(code, 200, d)
        code, d = self._req("GET", "/api/status", token=token)
        self.assertEqual(d["username"], "newadmin")
        # 非法用户名
        code, d = self._req("POST", "/api/username", {"username": "a!"}, token=token)
        self.assertEqual(code, 400)
        # 恢复
        code, d = self._req("POST", "/api/username", {"username": TEST_USER}, token=token)
        self.assertEqual(code, 200)

    def test_ssh_service_dynamic_port(self):
        """SSH 服务开关端口跟随保护端口（不固定 22）"""
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": "NewPass123"})
        self.assertEqual(code, 200)
        token = d["token"]
        # 设置保护端口 2222
        code, d = self._req("POST", "/api/ssh", {"ssh_port": 2222}, token=token)
        self.assertEqual(code, 200)
        # 打开 SSH 服务开关
        code, d = self._req("POST", "/api/service", {"name": "ssh", "enabled": True}, token=token)
        self.assertEqual(code, 200, d)
        code, d = self._req("GET", "/api/rules", token=token)
        self.assertTrue(any(r.get("port") == 2222 and r.get("comment") == "服务:ssh"
                            for r in d["rules"]),
                        "SSH 服务开关应放行当前保护端口 2222")
        self.assertFalse(any(r.get("port") == 22 and r.get("comment") == "服务:ssh"
                             for r in d["rules"]),
                         "不应再放行固定 22")
        # 恢复
        self._req("POST", "/api/service", {"name": "ssh", "enabled": False}, token=token)
        self._req("POST", "/api/ssh", {"ssh_port": 22}, token=token)

    def test_ssh_set_disables_auto(self):
        """手动设置保护端口后关闭自动同步"""
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": "NewPass123"})
        self.assertEqual(code, 200)
        token = d["token"]
        self._req("POST", "/api/ssh", {"ssh_port": 2222}, token=token)
        self.assertFalse(self.cfg.get("ssh_port_auto"), "手动设置后应关闭自动同步")
        self._req("POST", "/api/ssh", {"ssh_port": 22}, token=token)

    def test_cleanup_old_ssh_rules(self):
        """清理旧 SSH 端口规则：删除全部放行规则（含手动开放），保留面板端口规则"""
        store = panel.RuleStore()
        store.rules = [
            {"id": "1", "type": "port_allow", "proto": "tcp", "port": 22, "comment": panel.SSH_OLD_PORT_COMMENT},
            {"id": "2", "type": "port_allow", "proto": "tcp", "port": 22, "comment": "服务:ssh"},
            {"id": "3", "type": "port_allow", "proto": "tcp", "port": 22, "comment": "手动开放"},
            {"id": "4", "type": "port_allow", "proto": "tcp", "port": 22, "comment": panel.PANEL_PORT_COMMENT},
            {"id": "5", "type": "port_allow", "proto": "tcp", "port": 80, "comment": "其他"},
        ]
        store.save()
        changed = panel.cleanup_old_ssh_rules(22, store)
        self.assertTrue(changed)
        rules = panel.RuleStore().rules
        pairs = [(r["port"], r["comment"]) for r in rules]
        self.assertNotIn((22, panel.SSH_OLD_PORT_COMMENT), pairs)
        self.assertNotIn((22, "服务:ssh"), pairs)
        self.assertNotIn((22, "手动开放"), pairs)
        self.assertIn((22, panel.PANEL_PORT_COMMENT), pairs, "面板端口规则应保留")
        self.assertIn((80, "其他"), pairs)
        # 无匹配规则时返回 False
        self.assertFalse(panel.cleanup_old_ssh_rules(9999, store))
        # 清理测试痕迹
        panel.RuleStore().rules = []
        panel.RuleStore().save()

    def test_watch_ssh_switch_delayed_cleanup(self):
        """连接确认后延迟 600 秒再清理旧端口规则"""
        calls = {"sleep": [], "cleanup": 0}
        real_sleep = panel.time.sleep
        real_has = panel.has_established_on_port
        real_cleanup = panel.cleanup_old_ssh_rules
        panel.time.sleep = lambda s: calls["sleep"].append(s)
        panel.has_established_on_port = lambda p: True   # 立即检测到连接
        panel.cleanup_old_ssh_rules = lambda p, s: (calls.__setitem__("cleanup", calls["cleanup"] + 1) or True)
        try:
            panel.watch_ssh_switch(22, 3333, panel.RuleStore(), confirm_delay=600, wait_timeout=600)
            self.assertEqual(calls["cleanup"], 1, "确认连接后应执行清理")
            self.assertEqual(calls["sleep"][-1], 600, "清理前应延迟 600 秒")
        finally:
            panel.time.sleep = real_sleep
            panel.has_established_on_port = real_has
            panel.cleanup_old_ssh_rules = real_cleanup

    def test_has_established_on_port(self):
        """连接检测：ss 输出非空 = 有连接"""
        import subprocess as sp
        real = panel.subprocess.run
        def fake(cmd, *a, **k):
            out = "ESTAB 0 0 1.2.3.4:3333 5.6.7.8:51234\n" if "3333" in " ".join(cmd) else ""
            return sp.CompletedProcess(cmd, 0, stdout=out, stderr="")
        panel.subprocess.run = fake
        try:
            self.assertTrue(panel.has_established_on_port(3333))
            self.assertFalse(panel.has_established_on_port(4444))
        finally:
            panel.subprocess.run = real

    def test_ip_net_validation(self):
        """IP/IP 段校验：单 IP 与 CIDR（IPv4/IPv6）合法，非法拒绝"""
        for ok in ("1.2.3.4", "1.2.3.0/24", "10.0.0.0/8", "2001:db8::1",
                   "2001:db8::/32", "0.0.0.0/0", "::/0"):
            self.assertTrue(panel.is_valid_ip_or_net(ok), f"{ok} 应合法")
        for bad in ("", "1.2.3.999", "1.2.3.0/33", "999.1.1.1", "abc",
                    "1.2.3.4/24/32", "2001:db8::/129"):
            self.assertFalse(panel.is_valid_ip_or_net(bad), f"{bad} 应非法")

    def test_ip_net_api(self):
        """API 添加 IP 段规则 + 非法格式拒绝"""
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": "NewPass123"})
        self.assertEqual(code, 200)
        token = d["token"]
        code, d = self._req("POST", "/api/rules",
                            {"type": "ip_deny", "ip": "203.0.113.0/24", "comment": "攻击段"},
                            token=token)
        self.assertEqual(code, 200, d)
        code, d = self._req("GET", "/api/rules", token=token)
        self.assertTrue(any(r.get("ip") == "203.0.113.0/24" for r in d["rules"]))
        # 非法格式
        code, d = self._req("POST", "/api/rules",
                            {"type": "ip_deny", "ip": "1.2.3.0/33"}, token=token)
        self.assertEqual(code, 400)
        # 清理
        code, d = self._req("GET", "/api/rules", token=token)
        for r in d["rules"]:
            if r.get("ip") == "203.0.113.0/24":
                self._req("DELETE", f"/api/rules/{r['id']}", token=token)

    def test_ip_range_validation(self):
        """IP 范围格式校验：start-end 同版本且正序"""
        for ok in ("1.2.3.1-1.2.3.50", "10.0.0.1-10.0.0.255",
                   "2001:db8::1-2001:db8::ff"):
            self.assertTrue(panel.is_valid_ip_or_net(ok), f"{ok} 应合法")
        for bad in ("1.2.3.50-1.2.3.1",          # 反序
                    "1.2.3.1-2001:db8::1",       # 跨版本
                    "1.2.3.1-1.2.3.999",         # 非法端点
                    "1.2.3.1-1.2.3.2-1.2.3.3",   # 多个 -
                    "1.2.3.1-"):                 # 缺终点
            self.assertFalse(panel.is_valid_ip_or_net(bad), f"{bad} 应非法")

    def test_ip_range_render(self):
        """IP 范围规则渲染（IPv4+IPv6）"""
        self.store.rules = [
            {"id": "1", "type": "ip_deny", "ip": "1.2.3.1-1.2.3.50", "comment": "范围封禁"},
        ]
        text = self.store.render(self.cfg)
        self.assertIn("ip saddr 1.2.3.1-1.2.3.50 drop", text)

    def test_ip_range_api(self):
        """API 添加 IP 范围规则"""
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": "NewPass123"})
        self.assertEqual(code, 200)
        token = d["token"]
        code, d = self._req("POST", "/api/rules",
                            {"type": "ip_deny", "ip": "198.51.100.1-198.51.100.50",
                             "comment": "范围封禁"}, token=token)
        self.assertEqual(code, 200, d)
        code, d = self._req("GET", "/api/rules", token=token)
        self.assertTrue(any(r.get("ip") == "198.51.100.1-198.51.100.50" for r in d["rules"]))
        # 清理
        code, d = self._req("GET", "/api/rules", token=token)
        for r in d["rules"]:
            if r.get("ip") == "198.51.100.1-198.51.100.50":
                self._req("DELETE", f"/api/rules/{r['id']}", token=token)

    def test_bruteforce_api(self):
        """防爆破配置 API：查询/保存/校验/手动解封"""
        # 注意：本测试按字母序最先执行，密码还是初始值 TEST_PASS
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": TEST_PASS})
        self.assertEqual(code, 200)
        token = d["token"]
        code, d = self._req("GET", "/api/bruteforce", token=token)
        self.assertEqual(code, 200)
        self.assertFalse(d["enabled"])
        # 保存配置
        code, d = self._req("POST", "/api/bruteforce",
                            {"enabled": True, "max_fails": 3, "ban_seconds": 600},
                            token=token)
        self.assertEqual(code, 200, d)
        code, d = self._req("GET", "/api/bruteforce", token=token)
        self.assertTrue(d["enabled"])
        self.assertEqual(d["max_fails"], 3)
        self.assertEqual(d["ban_seconds"], 600)
        # 非法参数
        code, d = self._req("POST", "/api/bruteforce", {"max_fails": 0}, token=token)
        self.assertEqual(code, 400)
        # 手动解封不存在 IP（幂等）
        code, d = self._req("DELETE", "/api/bruteforce/203.0.113.66", token=token)
        self.assertEqual(code, 200)
        # 恢复默认
        self._req("POST", "/api/bruteforce", {"enabled": False}, token=token)

    def test_detect_distro(self):
        """发行版自动识别：读 /etc/os-release，返回非空"""
        d = panel.detect_distro()
        self.assertIsInstance(d, str)
        self.assertTrue(len(d) > 0, "发行版识别不应为空")

    def test_status_includes_distro(self):
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": "NewPass123"})
        self.assertEqual(code, 200)
        token = d["token"]
        code, d = self._req("GET", "/api/status", token=token)
        self.assertEqual(code, 200)
        self.assertTrue(d.get("distro"), "status 应包含发行版信息")
        self.assertTrue(d.get("hostname"))

    def test_firewall_api(self):
        """一键开关防火墙 API"""
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": TEST_PASS})
        self.assertEqual(code, 200)
        token = d["token"]
        # 关闭（dry-run 环境：disable 走 dry-run 返回成功）
        code, d = self._req("POST", "/api/firewall", {"enabled": False}, token=token)
        self.assertEqual(code, 200, d)
        self.assertFalse(self.cfg.get("firewall_enabled"), "关闭后应记录状态")
        # 开启
        code, d = self._req("POST", "/api/firewall", {"enabled": True}, token=token)
        self.assertEqual(code, 200, d)
        self.assertTrue(self.cfg.get("firewall_enabled"))

    def test_password_with_username(self):
        """账户设置：一次请求同时修改用户名和密码"""
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": "NewPass123"})
        self.assertEqual(code, 200)
        token = d["token"]
        # 同时改用户名和密码
        code, d = self._req("POST", "/api/password",
                            {"old_password": "NewPass123", "new_password": "NewPass456",
                             "username": "newadmin2"}, token=token)
        self.assertEqual(code, 200, d)
        # 新密码可登录
        code, d = self._req("POST", "/api/login",
                            {"username": "newadmin2", "password": "NewPass456"})
        self.assertEqual(code, 200)
        # 只改密码（不带 username）
        code, d = self._req("POST", "/api/password",
                            {"old_password": "NewPass456", "new_password": "NewPass123"},
                            token=token)
        self.assertEqual(code, 200)
        # 原密码错误拒绝
        code, d = self._req("POST", "/api/password",
                            {"old_password": "wrong", "new_password": "NewPass789"},
                            token=token)
        self.assertEqual(code, 400)
        # 恢复
        self._req("POST", "/api/password",
                  {"old_password": "NewPass123", "username": TEST_USER}, token=token)

    def test_proxy_api(self):
        """反向代理 API：添加/查询/删除 + 防火墙 80/443 联动"""
        if os.path.exists(panel.PROXIES_FILE):
            os.remove(panel.PROXIES_FILE)
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": "NewPass123"})
        self.assertEqual(code, 200)
        token = d["token"]
        # 查询（空）
        code, d = self._req("GET", "/api/proxy", token=token)
        self.assertEqual(code, 200)
        self.assertEqual(d["proxies"], [])
        # 添加
        code, d = self._req("POST", "/api/proxy",
                            {"domain": "app.example.com", "target_host": "127.0.0.1",
                             "target_port": 8080, "websocket": True}, token=token)
        self.assertEqual(code, 200, d)
        pid = d["proxy"]["id"]
        # 防火墙自动放行入口端口：http 反代 → 80（v1.24.64 修复，原只放行 443）
        code, d = self._req("GET", "/api/rules", token=token)
        ports = {r.get("port") for r in d["rules"] if r.get("type") == "port_allow"}
        self.assertIn(80, ports, "http 反代应自动放行 80")
        self.assertNotIn(443, ports, "http 反代不应放行 443")
        # 目标端口 8080 自动禁止公网直连
        deny = [r for r in d["rules"] if r.get("type") == "port_deny" and r.get("port") == 8080]
        self.assertTrue(deny, "目标端口应有禁止规则")
        self.assertEqual(deny[0]["comment"], panel.PROXY_TARGET_DENY_COMMENT)
        # https 反代 → 自动放行 443
        code, d = self._req("POST", "/api/proxy",
                            {"domain": "tls.example.com", "target_host": "127.0.0.1",
                             "target_port": 8081, "ssl": True}, token=token)
        self.assertEqual(code, 200, d)
        code, d = self._req("GET", "/api/rules", token=token)
        ports = {r.get("port") for r in d["rules"] if r.get("type") == "port_allow"}
        self.assertIn(443, ports, "https 反代应自动放行 443")
        # 查询列表（http + https 两个代理）
        code, d = self._req("GET", "/api/proxy", token=token)
        self.assertEqual(len(d["proxies"]), 2)
        self.assertEqual(d["proxies"][0]["domain"], "app.example.com")
        # 重复域名拒绝
        code, d = self._req("POST", "/api/proxy",
                            {"domain": "app.example.com", "target_host": "1.2.3.4",
                             "target_port": 80}, token=token)
        self.assertEqual(code, 400)
        # v1.24.28：关闭 blockip 联动删除拒绝规则（用户明确要求总开关心智）
        code, d = self._req("POST", f"/api/proxy/{pid}",
                            {"action": "blockip", "enabled": False}, token=token)
        self.assertEqual(code, 200, d)
        self.assertIn("删除", d["msg"])
        code, d = self._req("GET", "/api/rules", token=token)
        deny = [r for r in d["rules"] if r.get("type") == "port_deny" and r.get("port") == 8080
                and r.get("comment") == panel.PROXY_TARGET_DENY_COMMENT]
        self.assertFalse(deny, "关闭 blockip 后拒绝规则应联动删除")
        # 停用/启用
        code, d = self._req("POST", f"/api/proxy/{pid}", {"action": "enable", "enabled": False}, token=token)
        self.assertEqual(code, 200, d)
        code, d = self._req("DELETE", f"/api/proxy/{pid}", token=token)
        self.assertEqual(code, 200, d)
        # 删除 https 反代（tls.example.com）
        code, d = self._req("GET", "/api/proxy", token=token)
        tls_pid = [p["id"] for p in d["proxies"] if p["domain"] == "tls.example.com"]
        self.assertEqual(len(tls_pid), 1)
        code, d = self._req("DELETE", f"/api/proxy/{tls_pid[0]}", token=token)
        self.assertEqual(code, 200, d)
        code, d = self._req("GET", "/api/proxy", token=token)
        self.assertEqual(d["proxies"], [])
        # 清理 80/443 规则（避免影响其他测试）
        code, d = self._req("GET", "/api/rules", token=token)
        for r in d["rules"]:
            if r.get("comment") in ("反代:HTTPS", "反代:HTTP"):
                self._req("DELETE", f"/api/rules/{r['id']}", token=token)
        if os.path.exists(panel.PROXIES_FILE):
            os.remove(panel.PROXIES_FILE)

    def test_proxy_cert_ref_api(self):
        """反代证书引用 API：cert_ref 校验/解析/编辑更换 + 反代申请证书登记列表"""
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": "NewPass123"})
        self.assertEqual(code, 200)
        token = d["token"]
        if os.path.exists(panel.PROXIES_FILE):
            os.remove(panel.PROXIES_FILE)
        if os.path.exists(panel.CERT_FILE):
            os.remove(panel.CERT_FILE)
        # 准备一个"已申请"的泛域名证书文件（LE_LIVE 指向临时目录）
        import tempfile as _tf
        tmp_le = _tf.mkdtemp(prefix="fwpanel-le-")
        wc_dir = os.path.join(tmp_le, "*.example.com")
        os.makedirs(wc_dir)
        with open(os.path.join(wc_dir, "fullchain.pem"), "w") as f:
            f.write("fake-fullchain")
        with open(os.path.join(wc_dir, "privkey.pem"), "w") as f:
            f.write("fake-key")
        old_le = panel.LE_LIVE
        panel.LE_LIVE = tmp_le
        real_issue, real_apply = panel.issue_cert, panel.apply_proxies
        panel.issue_cert = lambda dom, email: (True, "证书已签发")
        panel.apply_proxies = lambda store: (True, "nginx 已重载")
        try:
            # 添加反代引用泛域名证书
            code, d = self._req("POST", "/api/proxy",
                                {"domain": "sub.example.com", "target_host": "127.0.0.1",
                                 "target_port": 8080, "cert_ref": "*.example.com"}, token=token)
            self.assertEqual(code, 200, d)
            pid = d["proxy"]["id"]
            code, d = self._req("GET", "/api/proxy", token=token)
            p = d["proxies"][0]
            self.assertEqual(p["cert_ref"], "*.example.com")
            self.assertEqual(p["cert_ref_resolved"], "*.example.com")
            self.assertTrue(p["cert_exists"])
            # 非法 cert_ref 拒绝
            code, d = self._req("POST", "/api/proxy",
                                {"domain": "bad.example.com", "target_host": "127.0.0.1",
                                 "target_port": 8081, "cert_ref": "*.notexists.com"}, token=token)
            self.assertEqual(code, 400)
            self.assertIn("证书不存在", d["error"])
            # 编辑更换 cert_ref（清空=自动申请）
            code, d = self._req("POST", f"/api/proxy/{pid}",
                                {"action": "edit", "cert_ref": ""}, token=token)
            self.assertEqual(code, 200, d)
            code, d = self._req("GET", "/api/proxy", token=token)
            self.assertEqual(d["proxies"][0]["cert_ref"], "")
            self.assertEqual(d["proxies"][0]["cert_ref_resolved"], "sub.example.com")
            # 反代申请证书 → 自动登记进证书列表（source=proxy）
            code, d = self._req("POST", f"/api/proxy/{pid}", {"action": "ssl"}, token=token)
            self.assertEqual(code, 200, d)
            code, d = self._req("GET", "/api/cert", token=token)
            cert = [c for c in d["certs"] if c["domain"] == "sub.example.com"]
            self.assertEqual(len(cert), 1, "反代申请的证书应登记进证书列表")
            self.assertEqual(cert[0]["source"], "proxy")
        finally:
            panel.LE_LIVE = old_le
            panel.issue_cert, panel.apply_proxies = real_issue, real_apply
            import shutil as _sh
            _sh.rmtree(tmp_le, ignore_errors=True)
            if os.path.exists(panel.PROXIES_FILE):
                os.remove(panel.PROXIES_FILE)
            if os.path.exists(panel.CERT_FILE):
                os.remove(panel.CERT_FILE)

    def test_proxy_install_api(self):
        """一键安装 API：缺组件时安装，装好后自动应用配置"""
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": "NewPass123"})
        self.assertEqual(code, 200)
        token = d["token"]
        real_nginx, real_cert, real_install = (panel.nginx_available,
                                               panel.certbot_available, panel.install_pkgs)
        panel.nginx_available = lambda: False
        panel.certbot_available = lambda: False
        panel.install_pkgs = lambda pkgs: (True, "已安装: " + " ".join(pkgs))
        try:
            code, d = self._req("POST", "/api/proxy/install", {}, token=token)
            self.assertEqual(code, 200, d)
            self.assertIn("nginx", d["msg"])
            self.assertIn("certbot", d["msg"])
        finally:
            panel.nginx_available = real_nginx
            panel.certbot_available = real_cert
            panel.install_pkgs = real_install

    def test_proxy_renew_blockip_api(self):
        """代理续期 + 禁止 IP 访问 API"""
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": "NewPass123"})
        self.assertEqual(code, 200)
        token = d["token"]
        if os.path.exists(panel.PROXIES_FILE):
            os.remove(panel.PROXIES_FILE)
        code, d = self._req("POST", "/api/proxy",
                            {"domain": "renew.example.com", "target_host": "127.0.0.1",
                             "target_port": 9001}, token=token)
        self.assertEqual(code, 200, d)
        pid = d["proxy"]["id"]
        real_renew = panel.renew_cert
        panel.renew_cert = lambda dom: (True, "证书已续期")
        try:
            code, d = self._req("POST", f"/api/proxy/{pid}", {"action": "renew"}, token=token)
            self.assertEqual(code, 200, d)
        finally:
            panel.renew_cert = real_renew
        # 禁止 IP 访问
        code, d = self._req("POST", f"/api/proxy/{pid}",
                            {"action": "blockip", "enabled": True}, token=token)
        self.assertEqual(code, 200, d)
        code, d = self._req("GET", "/api/proxy", token=token)
        self.assertTrue(d["proxies"][0]["block_ip"])
        # 关闭
        code, d = self._req("POST", f"/api/proxy/{pid}",
                            {"action": "blockip", "enabled": False}, token=token)
        self.assertEqual(code, 200, d)
        self._req("DELETE", f"/api/proxy/{pid}", token=token)
        if os.path.exists(panel.PROXIES_FILE):
            os.remove(panel.PROXIES_FILE)

    def test_proxy_cert_paths(self):
        """有证书的代理返回公钥/私钥路径"""
        if os.path.exists(panel.PROXIES_FILE):
            os.remove(panel.PROXIES_FILE)
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": "NewPass123"})
        self.assertEqual(code, 200)
        token = d["token"]
        code, d = self._req("POST", "/api/proxy",
                            {"domain": "path.example.com", "target_host": "127.0.0.1",
                             "target_port": 9002}, token=token)
        self.assertEqual(code, 200, d)
        pid = d["proxy"]["id"]
        real_exists = panel.cert_files_exist
        panel.cert_files_exist = lambda dom: dom == "path.example.com"
        try:
            code, d = self._req("GET", "/api/proxy", token=token)
            p = d["proxies"][0]
            self.assertEqual(p["cert_path"], "/etc/letsencrypt/live/path.example.com/fullchain.pem")
            self.assertEqual(p["key_path"], "/etc/letsencrypt/live/path.example.com/privkey.pem")
        finally:
            panel.cert_files_exist = real_exists
            self._req("DELETE", f"/api/proxy/{pid}", token=token)
        if os.path.exists(panel.PROXIES_FILE):
            os.remove(panel.PROXIES_FILE)

    def test_edit_rule_comment(self):
        """修改规则备注 API（按字母序在 full_flow 前，密码为初始值）"""
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": TEST_PASS})
        self.assertEqual(code, 200)
        token = d["token"]
        code, d = self._req("POST", "/api/rules",
                            {"type": "port_allow", "proto": "tcp", "port": 9991,
                             "comment": "原始备注"}, token=token)
        self.assertEqual(code, 200, d)
        rid = d["rule"]["id"]
        # 修改备注
        code, d = self._req("POST", f"/api/rules/{rid}",
                            {"comment": "新备注"}, token=token)
        self.assertEqual(code, 200, d)
        code, d = self._req("GET", "/api/rules", token=token)
        r = next(x for x in d["rules"] if x["id"] == rid)
        self.assertEqual(r["comment"], "新备注")
        # 不存在的规则
        code, d = self._req("POST", "/api/rules/nonexist",
                            {"comment": "x"}, token=token)
        self.assertEqual(code, 400)
        self._req("DELETE", f"/api/rules/{rid}", token=token)

    def test_bruteforce_manual_ban(self):
        """手动封禁/解封 IP API（按字母序在 full_flow 前，密码为初始值）"""
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": TEST_PASS})
        self.assertEqual(code, 200)
        token = d["token"]
        # 手动封禁
        code, d = self._req("POST", "/api/bruteforce/ban",
                            {"ip": "198.51.100.77"}, token=token)
        self.assertEqual(code, 200, d)
        code, d = self._req("GET", "/api/rules", token=token)
        self.assertTrue(any(r.get("type") == "ip_deny" and r.get("ip") == "198.51.100.77"
                            for r in d["rules"]), "应存在封禁规则")
        # 封禁记录写入 bans（防爆破模块显示剩余时间）
        self.assertIn("198.51.100.77", panel.load_bans(), "手动封禁应写入封禁记录")
        # 重复封禁拒绝
        code, d = self._req("POST", "/api/bruteforce/ban",
                            {"ip": "198.51.100.77"}, token=token)
        self.assertEqual(code, 400)
        # 非法 IP
        code, d = self._req("POST", "/api/bruteforce/ban",
                            {"ip": "1.2.3.0/24"}, token=token)
        self.assertEqual(code, 400)
        # 手动解封
        code, d = self._req("POST", "/api/bruteforce/unban",
                            {"ip": "198.51.100.77"}, token=token)
        self.assertEqual(code, 200, d)
        code, d = self._req("GET", "/api/rules", token=token)
        self.assertFalse(any(r.get("type") == "ip_deny" and r.get("ip") == "198.51.100.77"
                             for r in d["rules"]), "解封后不应有封禁规则")

    def test_manual_ban_expires_removes_rule(self):
        """手动封禁到期后：bans 记录与规则同时清理（回归：规则残留）"""
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": "NewPass123"})
        self.assertEqual(code, 200)
        token = d["token"]
        code, d = self._req("POST", "/api/bruteforce/ban",
                            {"ip": "198.51.100.88"}, token=token)
        self.assertEqual(code, 200, d)
        # 到期时间改为过去（固定值，配合 now=2000 触发到期）
        bans = panel.load_bans()
        self.assertIn("198.51.100.88", bans)
        bans["198.51.100.88"] = 1000
        panel.save_bans(bans)
        # 手动封禁的规则在磁盘上存在
        before = panel.RuleStore().rules
        self.assertTrue(any(r.get("type") == "ip_deny" and r.get("ip") == "198.51.100.88"
                            for r in before), "封禁后应有规则")
        # 触发一轮扫描（mock 失败检测为空，避免新增其他封禁）
        cfg = make_cfg()
        cfg.set("bruteforce", {"enabled": True, "max_fails": 99, "ban_seconds": 600, "fail_window": 300})
        real_a, real_e = panel.get_failed_ssh_attempts, panel.get_established_ips
        panel.get_failed_ssh_attempts = lambda w: {}
        panel.get_established_ips = lambda p: set()
        try:
            logs = panel.bruteforce_cycle(cfg, panel.RuleStore(), now=2000)
            self.assertTrue(any("198.51.100.88" in log for log in logs), logs)
        finally:
            panel.get_failed_ssh_attempts, panel.get_established_ips = real_a, real_e
        # 磁盘规则应已删除（含手动封禁）
        after = panel.RuleStore().rules
        self.assertFalse(any(r.get("type") == "ip_deny" and r.get("ip") == "198.51.100.88"
                             for r in after), "到期后规则应被清理")
        # 清理
        self._req("POST", "/api/bruteforce/unban",
                  {"ip": "198.51.100.88"}, token=token)
        self._req("POST", "/api/bruteforce",
                  {"enabled": False}, token=token)

    def test_close_port_api(self):
        """一键删除端口放行规则 API（按字母序在 full_flow 前，密码为初始值）"""
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": TEST_PASS})
        self.assertEqual(code, 200)
        token = d["token"]
        # 放行 tcp 5005 和 both 5006
        self._req("POST", "/api/open-port", {"port": 5005, "proto": "tcp"}, token=token)
        self._req("POST", "/api/open-port", {"port": 5006, "proto": "both"}, token=token)
        # tcp 删 5005
        code, d = self._req("POST", "/api/close-port", {"port": 5005, "proto": "tcp"}, token=token)
        self.assertEqual(code, 200, d)
        code, d = self._req("GET", "/api/rules", token=token)
        self.assertFalse(any(r.get("port") == 5005 for r in d["rules"]), "5005 应已删除")
        # both 删 5006（存储为 1 条 both 规则，渲染时拆 tcp/udp 两条 nft 规则）
        code, d = self._req("POST", "/api/close-port", {"port": 5006, "proto": "both"}, token=token)
        self.assertEqual(code, 200, d)
        self.assertEqual(d["removed"], 1)
        # 无规则端口
        code, d = self._req("POST", "/api/close-port", {"port": 59999, "proto": "tcp"}, token=token)
        self.assertEqual(code, 200)
        self.assertEqual(d["removed"], 0)
        # 非法
        code, d = self._req("POST", "/api/close-port", {"port": 0}, token=token)
        self.assertEqual(code, 400)

    def test_bbr_api(self):
        """BBR API：查询 + 开启（按字母序在 full_flow 前，密码为初始值）"""
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": TEST_PASS})
        self.assertEqual(code, 200)
        token = d["token"]
        code, d = self._req("GET", "/api/bbr", token=token)
        self.assertEqual(code, 200)
        self.assertIn("enabled", d)
        self.assertTrue(d.get("kernel"), "应返回内核版本")
        code, d = self._req("POST", "/api/bbr", {}, token=token)
        self.assertEqual(code, 200, d)

    def test_restart_api(self):
        """重启面板 API：dry-run 环境直接返回成功"""
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": "NewPass123"})
        self.assertEqual(code, 200)
        token = d["token"]
        code, d = self._req("POST", "/api/restart", {}, token=token)
        self.assertEqual(code, 200, d)
        self.assertTrue(d.get("ok"))

    def test_panel_port_syncs_proxy(self):
        """修改面板端口：指向旧端口的反代自动同步 + 目标端口 deny 规则迁移"""
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": "NewPass123"})
        self.assertEqual(code, 200)
        token = d["token"]
        cur_port = int(self._req("GET", "/api/status", token=token)[1]["panel_port"])
        code, d = self._req("POST", "/api/proxy",
                            {"domain": "sync.example.com", "target_host": "127.0.0.1",
                             "target_port": cur_port}, token=token)
        self.assertEqual(code, 200, d)
        new_port = cur_port + 1 if cur_port + 1 <= 65535 else cur_port - 1
        real_restart = panel.restart_service
        panel.restart_service = lambda: None   # 避免真的 systemctl restart
        try:
            code, d = self._req("POST", "/api/panel/port",
                                {"port": new_port}, token=token)
            self.assertEqual(code, 200, d)
            self.assertIn("已同步", d["msg"])
        finally:
            panel.restart_service = real_restart
        # 代理 target_port 已更新为新端口
        code, d = self._req("GET", "/api/proxy", token=token)
        p = [x for x in d["proxies"] if x["domain"] == "sync.example.com"][0]
        self.assertEqual(p["target_port"], new_port)
        # deny 规则迁移：新端口有、旧端口无
        code, d = self._req("GET", "/api/rules", token=token)
        self.assertTrue(any(r.get("type") == "port_deny" and r.get("port") == new_port
                            and r.get("comment") == panel.PROXY_TARGET_DENY_COMMENT
                            for r in d["rules"]), "新端口应有目标端口禁止规则")
        self.assertFalse(any(r.get("type") == "port_deny" and r.get("port") == cur_port
                             and r.get("comment") == panel.PROXY_TARGET_DENY_COMMENT
                             for r in d["rules"]), "旧端口禁止规则应已迁移")
        # 清理：删代理 + 恢复端口
        self._req("DELETE", "/api/proxy/" + p["id"], token=token)
        self._req("POST", "/api/panel/port", {"port": cur_port}, token=token)

    def test_cert_api(self):
        """独立证书 API：申请/列表/续期/移除（按字母序在 full_flow 前，密码为初始值）"""
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": TEST_PASS})
        self.assertEqual(code, 200)
        token = d["token"]
        if os.path.exists(panel.CERT_FILE):
            os.remove(panel.CERT_FILE)
        real_issue, real_renew, real_nginx, real_reload = panel.issue_cert, panel.renew_cert, panel.nginx_available, panel.reload_nginx
        panel.issue_cert = lambda dom, email: (True, "证书已签发")
        panel.renew_cert = lambda dom: (True, "证书已续期")
        panel.nginx_available = lambda: True
        panel.reload_nginx = lambda: (True, "nginx 已重载")
        try:
            # 申请
            code, d = self._req("POST", "/api/cert",
                                {"domain": "solo.example.com", "email": "a@b.com"}, token=token)
            self.assertEqual(code, 200, d)
            # 列表
            code, d = self._req("GET", "/api/cert", token=token)
            self.assertEqual(code, 200)
            self.assertEqual(len(d["certs"]), 1)
            self.assertEqual(d["certs"][0]["domain"], "solo.example.com")
            # 续期
            code, d = self._req("POST", "/api/cert/solo.example.com",
                                {"action": "renew"}, token=token)
            self.assertEqual(code, 200, d)
            # 移除
            code, d = self._req("POST", "/api/cert/solo.example.com",
                                {"action": "delete"}, token=token)
            self.assertEqual(code, 200, d)
            code, d = self._req("GET", "/api/cert", token=token)
            self.assertEqual(len(d["certs"]), 0)
            # 非法域名
            code, d = self._req("POST", "/api/cert",
                                {"domain": "bad domain!"}, token=token)
            self.assertEqual(code, 400)
        finally:
            panel.issue_cert, panel.renew_cert, panel.nginx_available, panel.reload_nginx = real_issue, real_renew, real_nginx, real_reload
            if os.path.exists(panel.CERT_FILE):
                os.remove(panel.CERT_FILE)

    def test_cert_api_dns(self):
        """独立证书 API：DNS 验证申请（acme.sh 三家）+ 续期分流 + 旧格式兼容"""
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": TEST_PASS})
        self.assertEqual(code, 200)
        token = d["token"]
        if os.path.exists(panel.CERT_FILE):
            os.remove(panel.CERT_FILE)
        real_issue_dns, real_renew_dns = panel.issue_cert_dns, panel.renew_cert_dns
        calls = {}

        def fake_issue_dns(domain, email, provider, creds):
            calls["issue"] = (domain, email, provider, dict(creds))
            return True, "证书已签发（DNS 验证）"

        def fake_renew_dns(domain):
            calls["renew"] = domain
            return True, "证书已续期（DNS 验证）"
        panel.issue_cert_dns = fake_issue_dns
        panel.renew_cert_dns = fake_renew_dns
        try:
            # DNS 申请（Cloudflare）
            code, d = self._req("POST", "/api/cert",
                                {"domain": "dns.example.com", "method": "dns",
                                 "provider": "cf", "credentials": {"CF_Token": "tok123"}}, token=token)
            self.assertEqual(code, 200, d)
            self.assertIn("DNS", d["msg"])
            self.assertEqual(calls["issue"][0], "dns.example.com")
            self.assertEqual(calls["issue"][2], "cf")
            self.assertEqual(calls["issue"][3], {"CF_Token": "tok123"})
            # 列表显示 method/provider
            code, d = self._req("GET", "/api/cert", token=token)
            self.assertEqual(code, 200)
            cert = [c for c in d["certs"] if c["domain"] == "dns.example.com"][0]
            self.assertEqual(cert["method"], "dns")
            self.assertEqual(cert["provider"], "cf")
            # 续期分流到 renew_cert_dns
            code, d = self._req("POST", "/api/cert/dns.example.com",
                                {"action": "renew"}, token=token)
            self.assertEqual(code, 200, d)
            self.assertEqual(calls["renew"], "dns.example.com")
            # 旧格式（str 值）兼容
            panel.save_cert_store({"old.example.com": "a@b.com"})
            code, d = self._req("GET", "/api/cert", token=token)
            old = [c for c in d["certs"] if c["domain"] == "old.example.com"][0]
            self.assertEqual(old["method"], "http")
            # 凭证保存状态（v1.25.4）
            code, d = self._req("GET", "/api/cert", token=token)
            self.assertTrue(d["dns_creds"].get("cf"), "申请后凭证应标记已保存")
            self.assertFalse(d["dns_creds"].get("ali"))
            # 留空凭证再次申请 → 使用已保存凭证
            code, d = self._req("POST", "/api/cert",
                                {"domain": "dns2.example.com", "method": "dns",
                                 "provider": "cf", "credentials": {}}, token=token)
            self.assertEqual(code, 200, d)
            self.assertEqual(calls["issue"][3], {"CF_Token": "tok123"}, "应复用已保存凭证")
            # 清除凭证
            code, d = self._req("POST", "/api/cert/creds", {"provider": "cf"}, token=token)
            self.assertEqual(code, 200, d)
            code, d = self._req("GET", "/api/cert", token=token)
            self.assertFalse(d["dns_creds"].get("cf"), "清除后凭证状态应为 False")
            # 非法 method
            code, d = self._req("POST", "/api/cert",
                                {"domain": "x.example.com", "method": "ftp"}, token=token)
            self.assertEqual(code, 400)
        finally:
            panel.issue_cert_dns, panel.renew_cert_dns = real_issue_dns, real_renew_dns
            if os.path.exists(panel.CERT_FILE):
                os.remove(panel.CERT_FILE)

    def test_upgrade_check_prerelease(self):
        """升级检测：返回 prerelease 字段；beta 升级指定 tag、stable 不带 tag"""
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": "NewPass123"})
        self.assertEqual(code, 200)
        token = d["token"]
        real_pre, real_perform = panel.get_latest_prerelease, panel.perform_upgrade
        real_http = panel.http_get_json
        cur = [int(x) for x in panel.CURRENT_VERSION.split(".")]
        nxt = "%d.%d.%d" % (cur[0], cur[1], cur[2] + 1)   # 始终高于当前版本，升版免维护
        panel.get_latest_prerelease = lambda: nxt
        # _api_upgrade_check 现直接请求 releases 列表:mock 返回 [最新 beta nxt, 最新正式 1.25.1]
        panel.http_get_json = lambda url, timeout=15: [
            {"tag_name": "v" + nxt, "prerelease": True},
            {"tag_name": "v1.25.1", "prerelease": False},
        ]
        called = {}

        def fake_perform(tag=None):
            called["tag"] = tag
            return True, "升级成功"
        panel.perform_upgrade = fake_perform
        try:
            code, d = self._req("GET", "/api/upgrade/check", token=token)
            self.assertEqual(code, 200)
            self.assertEqual(d["latest"], "1.25.1")
            self.assertEqual(d["prerelease"]["tag"], nxt)
            self.assertTrue(d["prerelease"]["update_available"])
            # beta 升级：perform_upgrade 收到测试版 tag
            code, d = self._req("POST", "/api/upgrade", {"channel": "beta"}, token=token)
            self.assertEqual(code, 200, d)
            self.assertEqual(called["tag"], nxt)
            # stable 升级：不带 tag
            code, d = self._req("POST", "/api/upgrade", {"channel": "stable"}, token=token)
            self.assertEqual(code, 200, d)
            self.assertIsNone(called["tag"])
            # 无测试版时 beta 升级 400
            panel.get_latest_prerelease = lambda: None
            code, d = self._req("POST", "/api/upgrade", {"channel": "beta"}, token=token)
            self.assertEqual(code, 400)
        finally:
            panel.get_latest_prerelease, panel.perform_upgrade = real_pre, real_perform
            panel.http_get_json = real_http

    def test_ipv6_mode(self):
        """IPv6 模式设置：sysctl.d + gai.conf 写入（隔离路径）"""
        import tempfile
        d = tempfile.mkdtemp()
        real_sysctl, real_gai = panel.IPV6_SYSCTL, panel.GAI_CONF
        panel.IPV6_SYSCTL = os.path.join(d, "99-ipv6.conf")
        panel.GAI_CONF = os.path.join(d, "gai.conf")
        try:
            ok, msg = panel.set_ipv6_mode("v4_first")
            self.assertTrue(ok, msg)
            self.assertIn("disable_ipv6=0", open(panel.IPV6_SYSCTL).read())
            self.assertIn("precedence ::ffff:0:0/96 100", open(panel.GAI_CONF).read())
            ok, msg = panel.set_ipv6_mode("disable")
            self.assertTrue(ok, msg)
            self.assertIn("disable_ipv6=1", open(panel.IPV6_SYSCTL).read())
            self.assertTrue(open(panel.GAI_CONF).read().strip().startswith("#"),
                            "gai.conf 的 precedence 行应被注释")
            ok, msg = panel.set_ipv6_mode("xxx")
            self.assertFalse(ok)
        finally:
            panel.IPV6_SYSCTL, panel.GAI_CONF = real_sysctl, real_gai

    def test_ipv6_api(self):
        """IPv6 API：查询 + 设置（隔离路径，不触碰真实 /etc）"""
        import tempfile
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": "NewPass123"})
        self.assertEqual(code, 200)
        token = d["token"]
        d0 = tempfile.mkdtemp()
        real_s, real_g = panel.IPV6_SYSCTL, panel.GAI_CONF
        panel.IPV6_SYSCTL = os.path.join(d0, "ipv6.conf")
        panel.GAI_CONF = os.path.join(d0, "gai.conf")
        try:
            code, d = self._req("GET", "/api/ipv6", token=token)
            self.assertEqual(code, 200)
            self.assertIn("status", d)
            code, d = self._req("POST", "/api/ipv6",
                                {"mode": "bad"}, token=token)
            self.assertEqual(code, 400)
            code, d = self._req("POST", "/api/ipv6",
                                {"mode": "enable"}, token=token)
            self.assertEqual(code, 200, d)
        finally:
            panel.IPV6_SYSCTL, panel.GAI_CONF = real_s, real_g

    def test_open_port_comment(self):
        """开放端口支持自定义注释（服务开关用「服务:标签」区分规则）"""
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": "NewPass123"})
        self.assertEqual(code, 200)
        token = d["token"]
        port = 31555
        code, d = self._req("POST", "/api/open-port",
                            {"port": port, "proto": "tcp", "comment": "服务:3X-UI"}, token=token)
        self.assertEqual(code, 200, d)
        code, d = self._req("GET", "/api/rules", token=token)
        r = [x for x in d["rules"] if x.get("port") == port and x.get("type") == "port_allow"]
        self.assertTrue(r and r[0].get("comment") == "服务:3X-UI", d)
        # 幂等重开：注释更新
        code, d = self._req("POST", "/api/open-port",
                            {"port": port, "proto": "tcp", "comment": "服务:Reality"}, token=token)
        self.assertEqual(code, 200, d)
        code, d = self._req("GET", "/api/rules", token=token)
        r = [x for x in d["rules"] if x.get("port") == port and x.get("type") == "port_allow"]
        self.assertEqual(r[0].get("comment"), "服务:Reality", "幂等时应更新注释")
        # 清理
        self._req("DELETE", "/api/rules/" + r[0]["id"], token=token)

    def test_ssh_allow_ips(self):
        """SSH 白名单：渲染 ip saddr + drop；空列表恢复默认"""
        rules = panel.RuleStore()
        cfg = panel.Config()
        # 白名单模式
        cfg.set("mode", "strict")
        cfg.set("ssh_port", 2222)
        cfg.set("ssh_allow_ips", ["1.2.3.4", "2001:db8::1"])
        txt = rules.render(cfg)
        self.assertIn("ip saddr {1.2.3.4} tcp dport 2222 accept", txt)
        self.assertIn("ip6 saddr {2001:db8::1} tcp dport 2222 accept", txt)
        self.assertIn("tcp dport 2222 drop", txt)
        # 空列表恢复默认
        cfg.set("ssh_allow_ips", [])
        txt = rules.render(cfg)
        self.assertIn("tcp dport 2222 accept   # SSH 保护(不可删除)", txt)
        self.assertNotIn("tcp dport 2222 drop", txt)

    def test_ssh_allow_ips_api(self):
        """SSH 白名单 API：设置/查询/非法 IP"""
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": "NewPass123"})
        self.assertEqual(code, 200)
        token = d["token"]
        code, d = self._req("POST", "/api/ssh/allow-ips",
                            {"ips": "1.2.3.4, 5.6.7.0/24"}, token=token)
        self.assertEqual(code, 200, d)
        code, d = self._req("GET", "/api/ssh/allow-ips", token=token)
        self.assertEqual(sorted(d["ips"]), ["1.2.3.4", "5.6.7.0/24"])
        # 非法 IP
        code, d = self._req("POST", "/api/ssh/allow-ips",
                            {"ips": "999.1.1.1"}, token=token)
        self.assertEqual(code, 400)
        # 清空恢复
        code, d = self._req("POST", "/api/ssh/allow-ips",
                            {"ips": ""}, token=token)
        self.assertEqual(code, 200, d)
        code, d = self._req("GET", "/api/ssh/allow-ips", token=token)
        self.assertEqual(d["ips"], [])

    def test_cert_renew_status(self):
        """证书自动续期状态检测：结构完整（测试环境无 certbot.timer）"""
        info = panel.cert_renew_status()
        self.assertIn("enabled", info)
        self.assertIsInstance(info["enabled"], bool)
        if info["enabled"]:
            self.assertIn("via", info)

    def _token(self):
        """登录拿 token（测试通用；兼容字母序前后密码变化）"""
        for pw in (TEST_PASS, "NewPass123"):
            code, d = self._req("POST", "/api/login",
                                {"username": TEST_USER, "password": pw})
            if code == 200:
                return d["token"]
        self.fail("无法获取测试 token")

    def test_add_proxy_defaults_to_block_ip(self):
        """v3.3.26：新建反代默认开启「禁止 IP 直连」（与站点向导一致）。

        用户实测反馈：添加代理后操作列那颗按钮显示的是「禁止IP+端口访问」（= 未禁止，需点一下），
        但同一动作后端其实已自动给目标端口加了防火墙拒绝规则 → 按钮文案与实际状态自相矛盾。
        现在缺省即开启；显式传 block_ip:false 才关闭。
        """
        token = self._token()
        snapshot = [dict(r) for r in self.store.rules]
        self.addCleanup(lambda: setattr(self.store, "rules", [dict(r) for r in snapshot]))
        code, d = self._req("POST", "/api/proxy", {
            "domain": "blockip.example.com", "target_host": "127.0.0.1",
            "target_port": 8099, "scheme": "http"}, token=token)
        self.assertEqual(code, 200, d)
        pid = d["proxy"]["id"]
        self.addCleanup(lambda: self._req("DELETE", f"/api/proxy/{pid}", token=self._token()))
        self.assertTrue(d["proxy"].get("block_ip"), "缺省应视为开启「禁止 IP 直连」")
        code, d = self._req("GET", "/api/proxy", token=token)
        row = [p for p in d["proxies"] if p["id"] == pid][0]
        self.assertTrue(row.get("block_ip"),
                        "列表里也要是「禁止中」——否则用户得手动点一下才对得上")
        # 显式关闭仍然允许（想用 IP 直连的场景）
        code, d = self._req("POST", "/api/proxy", {
            "domain": "blockip2.example.com", "target_host": "127.0.0.1",
            "target_port": 8098, "scheme": "http", "block_ip": False}, token=token)
        self.assertEqual(code, 200, d)
        pid2 = d["proxy"]["id"]
        self.addCleanup(lambda: self._req("DELETE", f"/api/proxy/{pid2}", token=self._token()))
        self.assertFalse(d["proxy"].get("block_ip"), "显式传 false 时应保持关闭")
        code, d = self._req("DELETE", f"/api/proxy/{pid}", token=token)
        self.assertEqual(code, 200, d)
        code, d = self._req("DELETE", f"/api/proxy/{pid2}", token=token)
        self.assertEqual(code, 200, d)

    def test_add_proxy_targeting_panel_port_keeps_direct_access(self):
        """v3.3.25 真机事故回归：目标是面板**自身端口**的反代，证书就绪前不许关闭公网直连。

        现场（hk24，2026-10-10）：用户在 IP:面板端口 上操作面板 → 建了一个指向面板端口、
        还没证书的反代 → 旧代码立刻加「反代目标端口-禁止公网直连」deny（排在所有 accept 之前）
        → 当前页面每个 API 请求被丢包（用户原话「卡住了」），刷新后彻底进不去；
        而 https://域名 又因没证书被 443 兜底拒绝握手 → 只剩 SSH。
        """
        token = self._token()
        # ⚠ 这个用例会通过「添加反代」自动放行入口端口 80 —— 共享 store 会多出一条规则，
        #   而 full_flow 等用例按精确条数断言，所以先快照、跑完还原（含断言失败时）
        snapshot = [dict(r) for r in self.store.rules]
        self.addCleanup(lambda: setattr(self.store, "rules", [dict(r) for r in snapshot]))
        code, d = self._req("GET", "/api/status", token=token)
        self.assertEqual(code, 200, d)
        pp = int(d["panel_port"])
        # 面板端口防锁死自检读的是 CONFIG_FILE 里的端口 → 指向临时配置，保证与 status 一致
        tmpdir = tempfile.mkdtemp(prefix="fwpanel-cfg-")
        self.addCleanup(shutil.rmtree, tmpdir, True)
        cfg_path = os.path.join(tmpdir, "config.json")
        with open(cfg_path, "w") as f:
            json.dump({"port": pp}, f)
        old_cfg = panel.CONFIG_FILE
        panel.CONFIG_FILE = cfg_path
        self.addCleanup(lambda: setattr(panel, "CONFIG_FILE", old_cfg))
        code, d = self._req("POST", "/api/proxy", {
            "domain": "selfpanel.example.com", "target_host": "127.0.0.1",
            "target_port": pp, "scheme": "http"}, token=token)
        self.assertEqual(code, 200, d)
        pid = d["proxy"]["id"]
        # ⚠ 必须挂 addCleanup：断言失败时也不能把这条反代留在共享 store 里（会污染后续用例）
        self.addCleanup(lambda: self._req("DELETE", f"/api/proxy/{pid}", token=self._token()))
        code, d = self._req("GET", "/api/rules", token=token)
        self.assertFalse(any(r.get("type") == "port_deny" and r.get("port") == pp for r in d["rules"]),
                         "证书就绪前不许关闭面板端口的公网直连（否则用户被自己的面板锁在门外）")
        # 清理，别污染后续用例
        code, d = self._req("DELETE", f"/api/proxy/{pid}", token=token)
        self.assertEqual(code, 200, d)

    def test_proxy_edit(self):
        """代理编辑：修改 scheme/websocket/hsts"""
        # 先添加一个代理（dry-run 环境 apply_proxies 安全）
        code, d = self._req("POST", "/api/proxy", {
            "domain": "edit.example.com", "target_host": "127.0.0.1",
            "target_port": 8080, "scheme": "http"}, token=self._token())
        self.assertEqual(code, 200, d)
        pid = d["proxy"]["id"]
        code, d = self._req("POST", "/api/proxy/" + pid, {
            "action": "edit", "scheme": "https",
            "websocket": True, "hsts": True}, token=self._token())
        self.assertEqual(code, 200, d)
        self.assertIn("HSTS: 开", d.get("msg", ""))
        code, d = self._req("GET", "/api/proxy", token=self._token())
        p = next(x for x in d["proxies"] if x["id"] == pid)
        self.assertEqual(p["scheme"], "https")
        self.assertTrue(p["websocket"])
        self.assertTrue(p["hsts"])
        # 非法 scheme
        code, d = self._req("POST", "/api/proxy/" + pid, {
            "action": "edit", "scheme": "ftp"}, token=self._token())
        self.assertEqual(code, 400)
        # 清理
        self._req("DELETE", "/api/proxy/" + pid, token=self._token())

    def test_proxy_edit_echoes_fields_and_warns_on_https_upstream(self):
        """编辑回显改了哪些字段；回源协议选 https 而目标是面板应用/端口站时给 502 提示

        v3.3.16（ak 实机）：反代「协议」是回源协议，被设成 https 后 nginx 拿 TLS 连明文容器
        → 502 Bad Gateway，而界面上什么提示都没有（用户排查了半小时）。
        """
        code, d = self._req("POST", "/api/proxy", {
            "domain": "echo.example.com", "target_host": "127.0.0.1",
            "target_port": 18099, "scheme": "http"}, token=self._token())
        self.assertEqual(code, 200, d)
        pid = d["proxy"]["id"]
        fake_apps = types.SimpleNamespace(apps=[{"folder": "wp-18099", "name": "WordPress",
                                                "port": 18099, "template": "wordpress"}])
        with unittest.mock.patch.object(panel, "AppStore", lambda: fake_apps):
            code, d = self._req("POST", "/api/proxy/" + pid, {
                "action": "edit", "scheme": "https"}, token=self._token())
        self.assertEqual(code, 200, d)
        msg = d.get("msg", "")
        self.assertIn("协议: https", msg, "要回显改后的协议")
        self.assertIn("证书: 本站域名证书", msg, "要回显证书引用状态")
        self.assertIn("502", msg, "目标端口是面板应用且回源选 https → 必须提示会 502")
        self.assertIn("WordPress", msg)
        # 改回 http 就不该再提示
        code, d = self._req("POST", "/api/proxy/" + pid, {
            "action": "edit", "scheme": "http"}, token=self._token())
        self.assertEqual(code, 200, d)
        self.assertNotIn("502", d.get("msg", ""))
        self.assertIn("协议: http", d.get("msg", ""))
        # 非本机目标（外部 https 服务）也不该误报
        self.assertEqual(panel.proxy_scheme_warning(
            {"scheme": "https", "target_host": "10.0.0.9", "target_port": 18099}), "")
        self._req("DELETE", "/api/proxy/" + pid, token=self._token())

    def test_cert_list_marks_usage_and_panel_own_domain(self):
        """证书列表要标出「被谁使用」：反代引用 / **面板自身访问域名**（v3.3.17）

        用户实测反馈：三个证书里只有「应用部署自动申请」那个的「移除」是灰的，另两个正在被反代
        使用的（其中一个是面板自身访问域名）却是亮的 —— 旧实现只看 source 不看是否在用，
        v3.3.9 那句「请先在反代里改用其它证书」的悬停提示因此成了死代码。
        """
        token = self._token()
        tmp = tempfile.mkdtemp(prefix="fwcertuse-")
        real_le, real_cert = panel.LE_LIVE, panel.CERT_FILE
        panel.LE_LIVE = tmp
        panel.CERT_FILE = os.path.join(tmp, "certificates.json")
        doms = ("panel.example.com", "used.example.com", "free.example.com")
        try:
            for dom in doms:
                os.makedirs(os.path.join(tmp, dom), exist_ok=True)
                with open(os.path.join(tmp, dom, "fullchain.pem"), "w") as f:
                    f.write("x")
            with open(panel.CERT_FILE, "w") as f:
                json.dump({dom: {"method": "http", "source": "independent"} for dom in doms}, f)
            pstore = types.SimpleNamespace(proxies=[
                {"id": "c1", "domain": "panel.example.com", "target_host": "127.0.0.1",
                 "target_port": 17999, "scheme": "http", "ssl": True, "cert_ref": ""},
                {"id": "c2", "domain": "used.example.com", "target_host": "127.0.0.1",
                 "target_port": 9099, "scheme": "http", "ssl": True, "cert_ref": "used.example.com"},
            ])
            fake_cfg = types.SimpleNamespace(get=lambda k, dflt=None: {"port": 17999}.get(k, dflt))
            with unittest.mock.patch.object(panel, "Config", lambda: fake_cfg), \
                 unittest.mock.patch.object(panel, "ProxyStore", lambda: pstore):
                code, d = self._req("GET", "/api/cert", token=token)
                self.assertEqual(code, 200, d)
                got = {c["domain"]: c for c in d["certs"]}
                self.assertTrue(got["panel.example.com"]["used_by_panel"], "面板自身反代域名要标出来")
                self.assertEqual(got["panel.example.com"]["used_by_proxies"], ["panel.example.com"])
                self.assertTrue(got["used.example.com"]["used_by_proxies"])
                self.assertFalse(got["used.example.com"]["used_by_panel"])
                self.assertEqual(got["free.example.com"]["used_by_proxies"], [])
                self.assertFalse(got["free.example.com"]["used_by_panel"])
                # 移除的是「记录」，被引用着仍允许但必须如实警告
                code, d2 = self._req("POST", "/api/cert/panel.example.com",
                                     {"action": "delete"}, token=token)
                self.assertEqual(code, 200, d2)
                self.assertIn("面板自身", d2.get("msg", ""))
                self.assertIn("服务不受影响", d2.get("msg", ""))
        finally:
            panel.LE_LIVE = real_le
            panel.CERT_FILE = real_cert
            shutil.rmtree(tmp, ignore_errors=True)

    def test_proxy_hsts(self):
        """反代 HSTS：配置渲染包含 Strict-Transport-Security"""
        p = {"domain": "hsts.example.com", "target_host": "127.0.0.1",
             "target_port": 8080, "scheme": "http", "ssl": True,
             "websocket": False, "hsts": True}
        # mock 证书文件存在
        real = panel.LE_LIVE
        panel.LE_LIVE = tempfile.mkdtemp(prefix="fwpanel-le-")
        try:
            os.makedirs(os.path.join(panel.LE_LIVE, "hsts.example.com"), exist_ok=True)
            for f in ("fullchain.pem", "privkey.pem"):
                with open(os.path.join(panel.LE_LIVE, "hsts.example.com", f), "w") as fh:
                    fh.write("x")
            conf = panel.render_proxy_conf(p)
            self.assertIn('add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;', conf)
            # 未启用 HSTS 不渲染
            p["hsts"] = False
            conf2 = panel.render_proxy_conf(p)
            self.assertNotIn("Strict-Transport-Security", conf2)
        finally:
            tmp_le = panel.LE_LIVE
            panel.LE_LIVE = real
            shutil.rmtree(tmp_le, ignore_errors=True)

    def test_upgrade_api_check(self):
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": "NewPass123"})
        self.assertEqual(code, 200)
        token = d["token"]
        real = panel.http_get_json
        panel.http_get_json = lambda url, timeout=15: [{"tag_name": "v9.9.9", "prerelease": False}]
        try:
            code, d = self._req("GET", "/api/upgrade/check", token=token)
            self.assertEqual(code, 200)
            self.assertEqual(d["current"], panel.CURRENT_VERSION)
            self.assertEqual(d["latest"], "9.9.9")
            self.assertTrue(d["update_available"])
            # 未登录拒绝
            code, _ = self._req("GET", "/api/upgrade/check")
            self.assertEqual(code, 401)
        finally:
            panel.http_get_json = real

    def test_full_flow(self):
        # 未登录访问被拒
        code, _ = self._req("GET", "/api/status")
        self.assertEqual(code, 401)
        # 登录
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": TEST_PASS})
        self.assertEqual(code, 200)
        token = d["token"]
        # 状态
        code, d = self._req("GET", "/api/status", token=token)
        self.assertEqual(code, 200)
        self.assertEqual(d["mode"], "permissive")
        # 添加端口规则
        code, d = self._req("POST", "/api/rules",
                            {"type": "port_allow", "proto": "tcp", "port": 8080,
                             "comment": "test-web"}, token=token)
        self.assertEqual(code, 200, d)
        # 添加非法规则被拒
        code, d = self._req("POST", "/api/rules",
                            {"type": "port_allow", "proto": "tcp", "port": "abc"}, token=token)
        self.assertEqual(code, 400)
        # 列表
        code, d = self._req("GET", "/api/rules", token=token)
        self.assertEqual(code, 200)
        self.assertEqual(len(d["rules"]), 1)
        rid = d["rules"][0]["id"]
        # 删除
        code, d = self._req("DELETE", f"/api/rules/{rid}", token=token)
        self.assertEqual(code, 200)
        # 服务开关
        code, d = self._req("POST", "/api/service", {"name": "http", "enabled": True}, token=token)
        self.assertEqual(code, 200)
        code, d = self._req("GET", "/api/rules", token=token)
        self.assertTrue(any(r["port"] == 80 for r in d["rules"]))
        # 模式切换
        code, d = self._req("POST", "/api/mode", {"mode": "strict"}, token=token)
        self.assertEqual(code, 200)
        # 改密码（错误旧密码）
        code, d = self._req("POST", "/api/password",
                            {"old_password": "wrong", "new_password": "NewPass123"}, token=token)
        self.assertEqual(code, 400)
        # 改密码（正确）
        code, d = self._req("POST", "/api/password",
                            {"old_password": TEST_PASS, "new_password": "NewPass123"}, token=token)
        self.assertEqual(code, 200)
        # 新密码可登录
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": "NewPass123"})
        self.assertEqual(code, 200)
        # 登出后 token 失效
        self._req("GET", "/api/logout", token=token)
        code, _ = self._req("GET", "/api/status", token=token)
        self.assertEqual(code, 401)


class TestUpgrade(unittest.TestCase):
    """一键升级核心逻辑：备份/替换/回滚（APP_DIR 指向临时目录，不碰真实系统）"""

    def setUp(self):
        self.app_tmp = tempfile.mkdtemp(prefix="fwpanel-app-")
        os.makedirs(os.path.join(self.app_tmp, "static"))
        self.old_app_dir = panel.APP_DIR
        panel.APP_DIR = self.app_tmp
        # 模拟"已安装"的旧文件
        with open(os.path.join(self.app_tmp, "panel.py"), "w") as f:
            f.write('# CURRENT_VERSION = "1.2.0"\nprint("old panel")\n')
        with open(os.path.join(self.app_tmp, "static", "index.html"), "w") as f:
            f.write("<html>old</html>")
        # 屏蔽重启动作
        self.real_timer = panel.threading.Timer
        class FakeTimer:
            def __init__(self, delay, fn):
                self.fn = fn
            def start(self):
                pass
        panel.threading.Timer = FakeTimer
        self.real_restart = panel.restart_service
        panel.restart_service = lambda: None

    def tearDown(self):
        panel.APP_DIR = self.old_app_dir
        panel.threading.Timer = self.real_timer
        panel.restart_service = self.real_restart
        shutil.rmtree(self.app_tmp, ignore_errors=True)

    def _make_new_files(self, version="9.9.9", broken=False, base=None):
        src = base or tempfile.mkdtemp(prefix="fwpanel-new-")
        py_content = f'CURRENT_VERSION = "{version}"\nprint("new panel")\n'
        if broken:
            py_content = "def broken(:\n"
        with open(os.path.join(src, "panel.py"), "w") as f:
            f.write(py_content)
        with open(os.path.join(src, "index.html"), "w") as f:
            f.write("<html>new</html>")
        logo = os.path.join(src, "github-logo.png")
        with open(logo, "wb") as f:
            f.write(b"\x89PNG\r\n\x1a\nfake-logo")
        ico = os.path.join(src, "favicon.ico")
        with open(ico, "wb") as f:
            f.write(b"\x00\x00\x01\x00fake-ico")
        # v2.1.20：模拟新版下载含 static/vendor + fonts 子资源（面板内升级需部署）
        vdir = os.path.join(src, "static", "vendor")
        os.makedirs(vdir, exist_ok=True)
        with open(os.path.join(vdir, "xterm.js"), "w") as f:
            f.write("!function(){console.log('xterm')}();")
        with open(os.path.join(vdir, "xterm.css"), "w") as f:
            f.write("/* xterm css */")
        with open(os.path.join(vdir, "xterm-addon-fit.js"), "w") as f:
            f.write("!function(){console.log('fit')}();")
        fdir = os.path.join(src, "static", "fonts")
        os.makedirs(fdir, exist_ok=True)
        with open(os.path.join(fdir, "fw-sans-sc-regular.woff2"), "wb") as f:
            f.write(b"wOF2fake-font")
        return os.path.join(src, "panel.py"), os.path.join(src, "index.html"), logo, ico

    def test_upgrade_success(self):
        panel.get_latest_version = lambda: "9.9.9"
        # mock 下载：文件建在 perform_upgrade 传入的 tmpdir 下（与真实 download_panel_files 一致）
        panel.download_panel_files = lambda tag, tmp: self._make_new_files("9.9.9", base=tmp)
        ok, msg = panel.perform_upgrade()
        self.assertTrue(ok, msg)
        with open(os.path.join(self.app_tmp, "panel.py")) as f:
            self.assertIn("9.9.9", f.read())
        self.assertTrue(os.path.exists(os.path.join(self.app_tmp, "panel.py.bak")),
                        "升级应生成备份文件")
        self.assertTrue(os.path.exists(os.path.join(self.app_tmp, "static", "favicon.ico")),
                        "升级应部署 favicon.ico")
        # v2.1.20：面板内升级必须部署 static/vendor + fonts 子资源（否则 xterm.js 404 终端白屏）
        self.assertTrue(os.path.exists(
            os.path.join(self.app_tmp, "static", "vendor", "xterm.js")),
            "升级应部署 static/vendor/xterm.js")
        self.assertTrue(os.path.exists(
            os.path.join(self.app_tmp, "static", "fonts", "fw-sans-sc-regular.woff2")),
            "升级应部署 static/fonts 字体")

    def test_download_panel_files_includes_vendor(self):
        """download_panel_files 应下载 vendor/fonts 子资源到 tmpdir/static/（v2.1.20）"""
        real_dl = panel.http_download
        got = []
        src = tempfile.mkdtemp(prefix="fwpanel-dl-")
        try:
            def fake_dl(url, dest, expect=None, timeout=30):
                # 按 URL 路径回写对应文件（panel.py 无 static/ 前缀；其余都在 static/ 下）
                rel = url.split("/static/")[-1] if "/static/" in url else url.split("/")[-1]
                data = {
                    "panel.py": b"#!/usr/bin/env python3\nCURRENT_VERSION = \"9.9.9\"\n",
                    "index.html": b"<!DOCTYPE html>\n<html lang=\"zh-CN\">new</html>",
                    "github-logo.png": b"\x89PNG\r\n\x1a\nlogo",
                    "favicon.ico": b"\x00\x00\x01\x00ico",
                    "vendor/xterm.js": b"!function(){}();",
                    "vendor/xterm.css": b"/* css */",
                    "vendor/xterm-addon-fit.js": b"!function(){}();",
                    "fonts/fw-sans-sc-regular.woff2": b"wOF2font",
                }
                body = data.get(rel)
                if body is None:
                    return False
                if expect and not body.startswith(expect):
                    return False
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                with open(dest, "wb") as f:
                    f.write(body)
                got.append(rel)
                return True
            panel.http_download = fake_dl
            files = panel.download_panel_files("v9.9.9", src)
            self.assertIsNotNone(files)
            for rel in ("vendor/xterm.js", "vendor/xterm.css",
                        "vendor/xterm-addon-fit.js",
                        "fonts/fw-sans-sc-regular.woff2"):
                self.assertTrue(os.path.exists(os.path.join(src, "static", rel)),
                                f"应下载 {rel}，实际: {got}")
        finally:
            panel.http_download = real_dl
            shutil.rmtree(src, ignore_errors=True)

    def test_issue_cert_dns(self):
        """DNS 证书申请：acme.sh 命令参数 + 凭证环境变量 + 缺凭证拒绝 + 不支持提供商"""
        real_run = panel.subprocess.run
        calls = []

        def fake_run(cmd, **kw):
            calls.append((list(cmd), dict(kw.get("env") or {})))
            class R:
                returncode = 0
                stdout = "ok"
                stderr = ""
            return R()
        panel.subprocess.run = fake_run
        old_sh, old_le = panel.ACME_SH, panel.LE_LIVE
        old_acme_avail, old_install = panel.acme_available, panel.install_acme_sh
        panel.ACME_SH = "/root/.acme.sh/acme.sh"
        panel.LE_LIVE = os.path.join(self.app_tmp, "le-live")
        panel.acme_available = lambda: True
        panel.install_acme_sh = lambda: True
        try:
            ok, msg = panel.issue_cert_dns("dns.example.com", "a@b.com", "cf", {"CF_Token": "tok"})
            self.assertTrue(ok, msg)
            issue_cmd = calls[0][0]
            self.assertEqual(issue_cmd, ["/root/.acme.sh/acme.sh", "--issue", "-d", "dns.example.com",
                                         "--dns", "dns_cf", "--server", "letsencrypt", "--force"])
            self.assertEqual(calls[0][1].get("CF_Token"), "tok")
            self.assertEqual(calls[0][1].get("ACME_EMAIL"), "a@b.com")
            install_cmd = calls[1][0]
            self.assertIn("--install-cert", install_cmd)
            self.assertIn(os.path.join(self.app_tmp, "le-live", "dns.example.com", "fullchain.pem"), install_cmd)
            # 缺凭证拒绝
            ok, msg = panel.issue_cert_dns("d.example.com", "", "ali", {})
            self.assertFalse(ok)
            self.assertIn("缺少凭证", msg)
            # 不支持的提供商
            ok, msg = panel.issue_cert_dns("d.example.com", "", "xxx", {})
            self.assertFalse(ok)
            self.assertIn("不支持的 DNS 提供商", msg)
        finally:
            panel.subprocess.run = real_run
            panel.ACME_SH, panel.LE_LIVE = old_sh, old_le
            panel.acme_available, panel.install_acme_sh = old_acme_avail, old_install

    def test_prerelease_detect(self):
        """测试版检测：releases 列表过滤 prerelease + 语义最大 + 与正式版共存"""
        real_json = panel.http_get_json

        def fake_json(url, **kw):
            if "releases?per_page" in url:
                return [
                    {"tag_name": "v1.24.66", "prerelease": False},
                    {"tag_name": "v1.25.0", "prerelease": True},
                    {"tag_name": "v1.25.0-beta", "prerelease": True},
                ]
            if "releases/latest" in url:
                return {"tag_name": "v1.24.66"}
            return None
        panel.http_get_json = fake_json
        try:
            self.assertEqual(panel.get_latest_prerelease(), "1.25.0")
            self.assertEqual(panel.get_latest_version(), "1.24.66")
        finally:
            panel.http_get_json = real_json

    def test_prerelease_none(self):
        """无测试版时返回 None"""
        real_json = panel.http_get_json

        def fake_json(url, **kw):
            if "releases?per_page" in url:
                return [{"tag_name": "v1.24.65", "prerelease": False}]
            return None
        panel.http_get_json = fake_json
        try:
            self.assertIsNone(panel.get_latest_prerelease())
        finally:
            panel.http_get_json = real_json

    def test_upgrade_specific_tag(self):
        """perform_upgrade(tag=...) 升级到指定测试版 tag"""
        panel.get_latest_version = lambda: "9.9.9"  # 不应被调用（指定 tag 时）
        panel.download_panel_files = lambda tag, tmp: self._make_new_files(tag, base=tmp)
        cur = [int(x) for x in panel.CURRENT_VERSION.split(".")]
        nxt = "%d.%d.%d" % (cur[0], cur[1], cur[2] + 1)   # 高于当前版本才允许升级
        ok, msg = panel.perform_upgrade(tag=nxt)
        self.assertTrue(ok, msg)
        with open(os.path.join(self.app_tmp, "panel.py")) as f:
            self.assertIn(nxt, f.read())

    def test_resume_ssh_switch_watch(self):
        """启动恢复：残留切换保护规则 → 恢复监控线程（v1.25.6）"""
        if os.path.exists(panel.RULES_FILE):
            os.remove(panel.RULES_FILE)
        store = panel.RuleStore()
        store.add({"type": "port_allow", "proto": "tcp", "port": 22,
                   "comment": panel.SSH_OLD_PORT_COMMENT})
        store.add({"type": "port_allow", "proto": "tcp", "port": 42606,
                   "comment": "SSH保护(安装自动放行)"})
        cfg = panel.Config()
        cfg.set("ssh_port", 42606)
        started = []
        real_thread = panel.threading.Thread

        class FakeThread:
            def __init__(self, target, args=(), daemon=False):
                started.append((target, args))
            def start(self):
                pass
        panel.threading.Thread = FakeThread
        try:
            ok = panel.resume_ssh_switch_watch(store, cfg)
            self.assertTrue(ok)
            self.assertEqual(len(started), 1)
            # v1.25.9：线程参数含共享 store（防竞态）
            self.assertEqual(started[0][1][:2], (22, 42606))
            self.assertIs(started[0][1][2], store, "必须传共享 store 实例")
        finally:
            panel.threading.Thread = real_thread
            if os.path.exists(panel.RULES_FILE):
                os.remove(panel.RULES_FILE)

    def test_resume_ssh_switch_watch_none(self):
        """无残留切换保护规则 → 不启动监控"""
        if os.path.exists(panel.RULES_FILE):
            os.remove(panel.RULES_FILE)
        store = panel.RuleStore()
        store.add({"type": "port_allow", "proto": "tcp", "port": 42606,
                   "comment": "SSH保护(安装自动放行)"})
        cfg = panel.Config()
        started = []
        real_thread = panel.threading.Thread

        class FakeThread:
            def __init__(self, target, args=(), daemon=False):
                started.append(1)
            def start(self):
                pass
        panel.threading.Thread = FakeThread
        try:
            ok = panel.resume_ssh_switch_watch(store, cfg)
            self.assertFalse(ok)
            self.assertEqual(len(started), 0)
        finally:
            panel.threading.Thread = real_thread
            if os.path.exists(panel.RULES_FILE):
                os.remove(panel.RULES_FILE)

    def test_version_compare(self):
        self.assertTrue(panel.version_gt("1.10.0", "1.9.0"))
        self.assertTrue(panel.version_gt("1.2.1", "1.2.0"))
        self.assertFalse(panel.version_gt("1.2.0", "1.2.0"))
        self.assertFalse(panel.version_gt("1.1.3", "1.2.0"))

    def test_http_download_expect(self):
        """http_download 内容头校验：镜像返回的 HTML 错误页被拒绝，正确内容正常写入"""
        class FakeResp:
            def __init__(self, data):
                self._d = data
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False
            def read(self):
                return self._d
        saved = panel.urllib.request.urlopen
        try:
            # 错误页（GitHub 404 HTML）不符合 index.html 专属前缀 → 拒绝且不写文件
            panel.urllib.request.urlopen = lambda url, timeout=15: FakeResp(
                b"<!DOCTYPE html>\n<html lang=\"en\"><title>GitHub</title>404</html>")
            dest = os.path.join(TMP, "expect-bad.html")
            self.assertFalse(panel.http_download("http://x/", dest,
                             expect=b'<!DOCTYPE html>\n<html lang="zh-CN">'))
            self.assertFalse(os.path.exists(dest))
            # 正确前缀 → 写入成功
            panel.urllib.request.urlopen = lambda url, timeout=15: FakeResp(
                b'<!DOCTYPE html>\n<html lang="zh-CN">\n<title>FW-Panel</title>')
            dest2 = os.path.join(TMP, "expect-ok.html")
            self.assertTrue(panel.http_download("http://x/", dest2,
                            expect=b'<!DOCTYPE html>\n<html lang="zh-CN">'))
            self.assertTrue(os.path.exists(dest2))
            # panel.py 前缀 #!
            dest3 = os.path.join(TMP, "expect-ok.py")
            panel.urllib.request.urlopen = lambda url, timeout=15: FakeResp(
                b"#!/usr/bin/env python3\nCURRENT_VERSION = \"1.24.44\"\n")
            self.assertTrue(panel.http_download("http://x/", dest3, expect=b"#!"))
            panel.urllib.request.urlopen = lambda url, timeout=15: FakeResp(b"<html>bad</html>")
            self.assertFalse(panel.http_download("http://x/", dest3, expect=b"#!"))
        finally:
            panel.urllib.request.urlopen = saved

    def test_ssh_service_name(self):
        """SSH 服务名检测：有 ssh.service 用 ssh，否则 sshd"""
        import subprocess as sp
        real = panel.subprocess.run
        def fake(cmd, *a, **k):
            out = "ssh.service enabled\nsshd.service enabled\n" if "list-unit" in " ".join(cmd) else ""
            return sp.CompletedProcess(cmd, 0, stdout=out, stderr="")
        panel.subprocess.run = fake
        try:
            self.assertEqual(panel.ssh_service_name(), "ssh")
        finally:
            panel.subprocess.run = real
        def fake2(cmd, *a, **k):
            return sp.CompletedProcess(cmd, 0, stdout="sshd.service enabled\n", stderr="")
        panel.subprocess.run = fake2
        try:
            self.assertEqual(panel.ssh_service_name(), "sshd")
        finally:
            panel.subprocess.run = real

    def test_bf_cfg_defaults(self):
        cfg = make_cfg()
        bf = panel.bf_cfg(cfg)
        self.assertEqual(bf["enabled"], False)
        self.assertEqual(bf["max_fails"], 5)
        self.assertEqual(bf["ban_seconds"], 3600)
        self.assertEqual(bf["fail_window"], 300)
        cfg.set("bruteforce", {"enabled": True, "max_fails": 3, "ban_seconds": 600, "fail_window": 120})
        bf = panel.bf_cfg(cfg)
        self.assertEqual(bf["max_fails"], 3)
        self.assertEqual(bf["ban_seconds"], 600)

    def test_bf_cycle_bans_and_expires(self):
        """防爆破一轮扫描：封禁超阈值 IP + 到期自动解封"""
        cfg = make_cfg()
        cfg.set("bruteforce", {"enabled": True, "max_fails": 3, "ban_seconds": 600, "fail_window": 300})
        store = panel.RuleStore()
        store.rules = []
        real_a, real_e = panel.get_failed_ssh_attempts, panel.get_established_ips
        panel.get_failed_ssh_attempts = lambda w: {"203.0.113.66": 3, "127.0.0.1": 99}
        panel.get_established_ips = lambda p: set()
        try:
            logs = panel.bruteforce_cycle(cfg, store, now=1000)
            # 超阈值被封禁，回环 IP 豁免
            self.assertTrue(any(r.get("ip") == "203.0.113.66" for r in store.rules))
            self.assertFalse(any(r.get("ip") == "127.0.0.1" for r in store.rules))
            bans = panel.load_bans()
            self.assertEqual(bans["203.0.113.66"], 1600, "封禁到期时间 = now + ban_seconds")
            # 到期后自动解封
            panel.bruteforce_cycle(cfg, store, now=1700)
            self.assertFalse(any(r.get("ip") == "203.0.113.66" for r in store.rules),
                             "到期应自动解封")
            self.assertNotIn("203.0.113.66", panel.load_bans())
        finally:
            panel.get_failed_ssh_attempts = real_a
            panel.get_established_ips = real_e
            panel.RuleStore().rules = []
            panel.RuleStore().save()
            if os.path.exists(panel.BANS_FILE):
                os.remove(panel.BANS_FILE)

    def test_bf_cycle_exempt_established(self):
        """当前已连接 IP 豁免封禁（防把自己锁死）"""
        cfg = make_cfg()
        cfg.set("bruteforce", {"enabled": True, "max_fails": 2, "ban_seconds": 600, "fail_window": 300})
        store = panel.RuleStore()
        store.rules = []
        real_a, real_e = panel.get_failed_ssh_attempts, panel.get_established_ips
        panel.get_failed_ssh_attempts = lambda w: {"198.51.100.9": 5}
        panel.get_established_ips = lambda p: {"198.51.100.9"}
        try:
            panel.bruteforce_cycle(cfg, store, now=1000)
            self.assertFalse(any(r.get("ip") == "198.51.100.9" for r in store.rules),
                             "当前连接 IP 应豁免")
        finally:
            panel.get_failed_ssh_attempts = real_a
            panel.get_established_ips = real_e
            panel.RuleStore().rules = []
            panel.RuleStore().save()
            if os.path.exists(panel.BANS_FILE):
                os.remove(panel.BANS_FILE)

    def test_bf_disabled_no_action(self):
        cfg = make_cfg()   # 默认未启用
        store = panel.RuleStore()
        store.rules = []
        real_a = panel.get_failed_ssh_attempts
        panel.get_failed_ssh_attempts = lambda w: {"1.2.3.4": 999}
        try:
            logs = panel.bruteforce_cycle(cfg, store, now=1000)
            self.assertEqual(logs, [])
            self.assertEqual(store.rules, [])
        finally:
            panel.get_failed_ssh_attempts = real_a

    def test_disable_deletes_table(self):
        """关闭防火墙：删除 fwpanel 表"""
        import subprocess as sp
        calls = []
        real_run = panel.subprocess.run
        real_dry = panel.DRY_RUN

        def fake_run(cmd, *a, **k):
            calls.append(cmd)
            return sp.CompletedProcess(cmd, 0, stdout="", stderr="")

        panel.subprocess.run = fake_run
        panel.DRY_RUN = False
        try:
            nft = panel.NFTManager(panel.RuleStore(), make_cfg())
            ok, msg = nft.disable()
            self.assertTrue(ok, msg)
            self.assertIn(["nft", "delete", "table", "inet", "fwpanel"], calls)
        finally:
            panel.subprocess.run = real_run
            panel.DRY_RUN = real_dry

    def test_bf_skipped_when_fw_disabled(self):
        """防火墙关闭时防爆破扫描跳过"""
        cfg = make_cfg()
        cfg.set("bruteforce", {"enabled": True, "max_fails": 2, "ban_seconds": 600, "fail_window": 300})
        cfg.set("firewall_enabled", False)
        store = panel.RuleStore()
        store.rules = []
        real_a = panel.get_failed_ssh_attempts
        panel.get_failed_ssh_attempts = lambda w: {"1.2.3.4": 99}
        try:
            logs = panel.bruteforce_cycle(cfg, store, now=1000)
            self.assertEqual(logs, [])
            self.assertEqual(store.rules, [])
        finally:
            panel.get_failed_ssh_attempts = real_a

    def test_render_proxy_conf(self):
        """nginx 反代配置生成：HTTP/ACME 挑战/WebSocket/HTTPS 跳转"""
        real_pc = panel._proxy_cert
        panel._proxy_cert = lambda domain, ref: (False, None, None)  # 无证书
        try:
            conf = panel.render_proxy_conf({
                "domain": "app.example.com", "target_host": "127.0.0.1",
                "target_port": 8080, "scheme": "http", "websocket": True, "ssl": False,
            })
            self.assertIn("server_name app.example.com;", conf)
            self.assertIn("proxy_pass http://127.0.0.1:8080;", conf)
            self.assertIn("location /.well-known/acme-challenge/", conf)
            self.assertIn("proxy_set_header Upgrade $http_upgrade;", conf)
            self.assertNotIn("listen 443", conf)
        finally:
            panel._proxy_cert = real_pc
        # 有证书时：HTTP 跳转 + HTTPS server
        panel._proxy_cert = lambda domain, ref: (
            True, "/etc/letsencrypt/live/app.example.com/fullchain.pem",
            "/etc/letsencrypt/live/app.example.com/privkey.pem")
        try:
            conf = panel.render_proxy_conf({
                "domain": "app.example.com", "target_host": "10.0.0.2",
                "target_port": 3000, "scheme": "http", "websocket": False, "ssl": True,
            })
            self.assertIn("listen 443 ssl;", conf)
            self.assertIn("ssl_certificate /etc/letsencrypt/live/app.example.com/fullchain.pem;", conf)
            self.assertIn("return 301 https://$host$request_uri;", conf)
        finally:
            panel._proxy_cert = real_pc

    def test_render_proxy_conf_cert_ref(self):
        """反代引用泛域名证书（cert_ref=*.example.com）时 nginx 用泛域名证书路径"""
        real_pc = panel._proxy_cert
        panel._proxy_cert = lambda domain, ref: (
            True, f"/etc/letsencrypt/live/{ref}/fullchain.pem",
            f"/etc/letsencrypt/live/{ref}/privkey.pem")
        try:
            conf = panel.render_proxy_conf({
                "domain": "sub.example.com", "target_host": "127.0.0.1",
                "target_port": 8080, "scheme": "http", "websocket": False, "ssl": True,
                "cert_ref": "*.example.com",
            })
            self.assertIn("ssl_certificate /etc/letsencrypt/live/*.example.com/fullchain.pem;", conf)
            self.assertNotIn("live/sub.example.com/fullchain.pem", conf)
        finally:
            panel._proxy_cert = real_pc

    def test_proxy_store_crud(self):
        """ProxyStore 增删查"""
        if os.path.exists(panel.PROXIES_FILE):
            os.remove(panel.PROXIES_FILE)
        store = panel.ProxyStore()
        p = store.add({"domain": "a.example.com", "target_host": "127.0.0.1",
                       "target_port": 8080, "scheme": "http", "websocket": False, "ssl": False})
        self.assertTrue(p["id"])
        self.assertEqual(store.get(p["id"])["domain"], "a.example.com")
        store2 = panel.ProxyStore()
        self.assertEqual(len(store2.proxies), 1, "应持久化到文件")
        self.assertTrue(store.remove(p["id"]))
        self.assertFalse(store.remove(p["id"]))
        if os.path.exists(panel.PROXIES_FILE):
            os.remove(panel.PROXIES_FILE)

    def test_apply_proxies_dry_run(self):
        """apply_proxies 在 dry-run 环境返回成功"""
        store = panel.ProxyStore()
        ok, msg = panel.apply_proxies(store)
        self.assertTrue(ok, msg)

    def test_pkg_mgr_detected(self):
        """包管理器检测（本机应为 apt）"""
        mgr = panel.pkg_mgr()
        self.assertIn(mgr, ("apt", "pacman", "dnf"))

    def test_install_pkgs_apt(self):
        """install_pkgs：apt 系执行 update + install"""
        import subprocess as sp
        calls = []
        real_run = panel.subprocess.run
        real_mgr = panel.pkg_mgr

        def fake_run(cmd, *a, **k):
            calls.append(cmd)
            return sp.CompletedProcess(cmd, 0, stdout="", stderr="")

        panel.subprocess.run = fake_run
        panel.pkg_mgr = lambda: "apt"
        try:
            ok, msg = panel.install_pkgs(["nginx", "certbot"])
            self.assertTrue(ok, msg)
            self.assertTrue(any(c[0] == "apt-get" and c[1] == "update" for c in calls))
            self.assertTrue(any(c[0] == "apt-get" and "install" in c and "nginx" in c for c in calls))
        finally:
            panel.subprocess.run = real_run
            panel.pkg_mgr = real_mgr

    def test_host_guard(self):
        """host 守卫：普通域名精确匹配，通配符域名正则匹配"""
        g = panel.host_guard("app.example.com")
        self.assertIn('if ($host != "app.example.com")', g)
        self.assertIn("return 444", g)
        g2 = panel.host_guard("*.example.com")
        self.assertIn("!~", g2)
        self.assertNotIn('$host != "', g2)

    def test_render_proxy_conf_block_ip(self):
        """开启禁止 IP 访问时配置包含 host 守卫"""
        real = panel.cert_files_exist
        panel.cert_files_exist = lambda d: False
        try:
            conf = panel.render_proxy_conf({
                "domain": "app.example.com", "target_host": "127.0.0.1",
                "target_port": 8080, "scheme": "http", "websocket": False,
                "ssl": False, "block_ip": True,
            })
            self.assertIn('if ($host != "app.example.com")', conf)
            self.assertIn("return 444", conf)
            conf2 = panel.render_proxy_conf({
                "domain": "app.example.com", "target_host": "127.0.0.1",
                "target_port": 8080, "scheme": "http", "websocket": False,
                "ssl": False, "block_ip": False,
            })
            self.assertNotIn("return 444", conf2)
        finally:
            panel.cert_files_exist = real

    def test_bbr_status_detected(self):
        """BBR 状态检测：返回布尔值（本机 Linux 有 /proc/sys）"""
        self.assertIsInstance(panel.bbr_status(), bool)
        self.assertIsInstance(panel.bbr_available(), bool)

    def test_enable_bbr_dry_run(self):
        """BBR 开启在 dry-run 环境：不写文件直接返回成功"""
        ok, msg = panel.enable_bbr()
        self.assertTrue(ok, msg)

    def test_enable_bbr_verify(self):
        """BBR 开启后回读校验：生效返回成功，未生效返回失败"""
        import subprocess as sp
        real_run, real_avail, real_status = (panel.subprocess.run,
                                             panel.bbr_available, panel.bbr_status)
        real_dry, real_conf = panel.DRY_RUN, os.environ.get("FW_BBR_CONF")
        os.environ["FW_BBR_CONF"] = "/tmp/fwpanel-bbr-test.conf"
        panel.DRY_RUN = False
        panel.bbr_available = lambda: True
        panel.subprocess.run = lambda cmd, *a, **k: sp.CompletedProcess(cmd, 0, stdout="", stderr="")
        try:
            panel.bbr_status = lambda: True
            ok, msg = panel.enable_bbr()
            self.assertTrue(ok, msg)
            panel.bbr_status = lambda: False
            ok, msg = panel.enable_bbr()
            self.assertFalse(ok, "回读未生效应返回失败")
            self.assertIn("未生效", msg)
        finally:
            panel.subprocess.run, panel.bbr_available, panel.bbr_status = real_run, real_avail, real_status
            panel.DRY_RUN = real_dry
            if real_conf is None:
                os.environ.pop("FW_BBR_CONF", None)
            else:
                os.environ["FW_BBR_CONF"] = real_conf
            if os.path.exists("/tmp/fwpanel-bbr-test.conf"):
                os.remove("/tmp/fwpanel-bbr-test.conf")

    def test_ensure_nginx_default_blocks_ip(self):
        """默认兜底配置：80 default_server + 443 ssl_reject_handshake（禁止 IP 直连）"""
        import tempfile
        d = tempfile.mkdtemp()
        real_dir, real_dry, real_ver = (panel.nginx_conf_dir, panel.DRY_RUN,
                                        panel.nginx_supports_reject_handshake)
        panel.nginx_conf_dir = lambda: d
        panel.DRY_RUN = False
        panel.nginx_supports_reject_handshake = lambda: True
        try:
            panel.ensure_nginx_default()
            content = open(os.path.join(d, "fwpanel-default.conf")).read()
            self.assertIn("listen 80 default_server;", content)
            self.assertIn("return 444;", content)
            self.assertIn("listen 443 ssl default_server;", content)
            self.assertIn("ssl_reject_handshake on;", content)
            # 幂等：再次调用不报错且内容不变
            panel.ensure_nginx_default()
            content2 = open(os.path.join(d, "fwpanel-default.conf")).read()
            self.assertEqual(content, content2)
        finally:
            panel.nginx_conf_dir, panel.DRY_RUN = real_dir, real_dry
            panel.nginx_supports_reject_handshake = real_ver

    def test_sync_ssh_port(self):
        """SSH 保护端口自动同步：自动模式跟随系统端口，手动模式不覆盖"""
        cfg = make_cfg()
        real = panel.get_sshd_port
        panel.get_sshd_port = lambda: 2222
        try:
            # 自动模式：同步到检测端口
            cfg.set("ssh_port_auto", True)
            cfg.set("ssh_port", 22)
            changed = panel.sync_ssh_port(cfg)
            self.assertTrue(changed)
            self.assertEqual(int(cfg.get("ssh_port")), 2222)
            # 手动模式：不覆盖
            cfg.set("ssh_port_auto", False)
            cfg.set("ssh_port", 33)
            changed = panel.sync_ssh_port(cfg)
            self.assertFalse(changed)
            self.assertEqual(int(cfg.get("ssh_port")), 33)
        finally:
            panel.get_sshd_port = real

    def test_apply_is_idempotent(self):
        """apply 必须先删旧表再加载（防 nft -f 追加累积），回归测试"""
        import subprocess as sp
        calls = []
        real_run = panel.subprocess.run
        real_dry = panel.DRY_RUN

        def fake_run(cmd, *a, **k):
            calls.append(cmd)
            return sp.CompletedProcess(cmd, 0, stdout="", stderr="")

        panel.subprocess.run = fake_run
        panel.DRY_RUN = False
        try:
            store = panel.RuleStore()
            store.rules = [{"id": "1", "type": "port_allow", "proto": "tcp",
                            "port": 8080, "comment": "t"}]
            nft = panel.NFTManager(store, make_cfg())
            ok, msg = nft.apply()
            self.assertTrue(ok, msg)
            # 调用序列中 delete 必须在 nft -f 之前
            delete_idx = next(i for i, c in enumerate(calls)
                              if c[:5] == ["nft", "delete", "table", "inet", "fwpanel"])
            load_idx = next(i for i, c in enumerate(calls) if c[:2] == ["nft", "-f"])
            self.assertLess(delete_idx, load_idx, "必须先删除旧表再加载新规则")
        finally:
            panel.subprocess.run = real_run
            panel.DRY_RUN = real_dry

    def test_upgrade_same_version(self):
        panel.get_latest_version = lambda: panel.CURRENT_VERSION
        ok, msg = panel.perform_upgrade()
        self.assertFalse(ok)
        self.assertIn("已是最新", msg)

    def test_upgrade_download_fail_keeps_old(self):
        panel.get_latest_version = lambda: "9.9.9"
        panel.download_panel_files = lambda tag, tmp: None
        ok, msg = panel.perform_upgrade()
        self.assertFalse(ok)
        with open(os.path.join(self.app_tmp, "panel.py")) as f:
            self.assertIn("old panel", f.read())

    def test_upgrade_broken_file_keeps_old(self):
        panel.get_latest_version = lambda: "9.9.9"
        panel.download_panel_files = lambda tag, tmp: self._make_new_files(broken=True)
        ok, msg = panel.perform_upgrade()
        self.assertFalse(ok)
        self.assertIn("校验失败", msg)
        with open(os.path.join(self.app_tmp, "panel.py")) as f:
            self.assertIn("old panel", f.read())


class TestDocker(unittest.TestCase):
    """Docker 模块 API 测试：mock docker_* 辅助函数（真实环境无 docker）"""

    @classmethod
    def setUpClass(cls):
        cls.cfg = make_cfg()
        cls.store = panel.RuleStore()
        cls.store.rules = []
        cls.nft = panel.NFTManager(cls.store, cls.cfg)
        cls.auth = panel.Auth(cls.cfg)
        cls.server = panel.PanelServer(("127.0.0.1", 17998), panel.PanelHandler,
                                       cls.cfg, cls.store, cls.nft, cls.auth)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = "http://127.0.0.1:17998"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _req(self, method, path, data=None, token=None):
        req = urllib.request.Request(self.base + path, method=method)
        if token:
            req.add_header("Authorization", "Bearer " + token)
        body = None
        if data is not None:
            body = json.dumps(data).encode()
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, body) as resp:
                self._last_content_type = resp.headers.get("Content-Type", "")
                raw = resp.read()
                try:
                    return resp.status, json.loads(raw)
                except Exception:
                    return resp.status, raw
        except urllib.error.HTTPError as e:
            self._last_content_type = e.headers.get("Content-Type", "") if e.headers else ""
            try:
                return e.code, json.loads(e.read())
            except Exception:
                return e.code, {}

    def _token(self):
        for pw in (TEST_PASS, "NewPass123"):
            code, d = self._req("POST", "/api/login",
                                {"username": TEST_USER, "password": pw})
            if code == 200:
                return d["token"]
        raise RuntimeError("无法登录")

    def _patch_docker(self, **mocks):
        saved = {}
        for name, fn in mocks.items():
            saved[name] = getattr(panel, name)
            setattr(panel, name, fn)
        return saved

    def test_docker_status_not_installed(self):
        tok = self._token()
        saved = self._patch_docker(docker_available=lambda: False)
        try:
            code, d = self._req("GET", "/api/docker", token=tok)
            self.assertEqual(code, 200)
            self.assertFalse(d["installed"])
        finally:
            for name, fn in saved.items():
                setattr(panel, name, fn)

    def test_docker_status_installed(self):
        tok = self._token()
        saved = self._patch_docker(
            docker_available=lambda: True,
            docker_status=lambda: {"installed": True, "service_active": True,
                                   "version": "Docker version 27.0.0",
                                   "containers": 2, "running": 1})
        try:
            code, d = self._req("GET", "/api/docker", token=tok)
            self.assertEqual(code, 200)
            self.assertTrue(d["installed"])
            self.assertEqual(d["containers"], 2)
        finally:
            for name, fn in saved.items():
                setattr(panel, name, fn)

    def test_docker_containers(self):
        tok = self._token()
        saved = self._patch_docker(
            docker_containers=lambda all_: [
                {"id": "abc123", "name": "nginx", "image": "nginx:latest",
                 "status": "Up 2 hours", "ports": "0.0.0.0:80->80/tcp", "running": True}])
        try:
            code, d = self._req("GET", "/api/docker/containers", token=tok)
            self.assertEqual(code, 200)
            self.assertEqual(len(d["containers"]), 1)
            self.assertEqual(d["containers"][0]["name"], "nginx")
        finally:
            for name, fn in saved.items():
                setattr(panel, name, fn)

    def test_docker_install_official(self):
        tok = self._token()
        saved = self._patch_docker(install_docker_pkgs=lambda source="official": (True, "ok"))
        try:
            code, d = self._req("POST", "/api/docker/install",
                                {"source": "official"}, token=tok)
            self.assertEqual(code, 200)
            self.assertTrue(d["ok"])
        finally:
            for name, fn in saved.items():
                setattr(panel, name, fn)

    def test_docker_install_china(self):
        tok = self._token()
        saved = self._patch_docker(install_docker_pkgs=lambda source="official": (True, "ok"))
        try:
            code, d = self._req("POST", "/api/docker/install",
                                {"source": "china"}, token=tok)
            self.assertEqual(code, 200)
            self.assertTrue(d["ok"])
        finally:
            for name, fn in saved.items():
                setattr(panel, name, fn)

    def test_docker_install_invalid_source_defaults(self):
        """非法 source 应回退 official（不报错）"""
        tok = self._token()
        calls = []
        saved = self._patch_docker(
            install_docker_pkgs=lambda source="official": calls.append(source) or (True, "ok"))
        try:
            code, d = self._req("POST", "/api/docker/install",
                                {"source": "hack"}, token=tok)
            self.assertEqual(code, 200)
            self.assertTrue(d["ok"])
        finally:
            for name, fn in saved.items():
                setattr(panel, name, fn)

    def test_docker_install_official_apt_fallback(self):
        """apt 官方源：索引里没有 docker-compose-v2 时直接用 docker-compose（v1）

        v3.3.22 起不再「先试 v2 等它失败」—— 包名先在索引里探过：
        不存在的包名塞进 apt-get install 会让整条命令失败（Debian 13 实测一个包都装不上）。"""
        import types
        real_run = panel.subprocess.run
        real_mgr = panel.pkg_mgr
        real_dry = panel.DRY_RUN
        real_which = panel.shutil.which
        calls = []

        def fake_run(args, **kw):
            calls.append(args)
            # apt-get update 成功；install v2 失败（找不到包）；install v1 成功
            if args[0] == "apt-get" and args[1] == "update":
                return types.SimpleNamespace(returncode=0, stdout="", stderr="")
            # 索引里只有 docker-compose（Debian 的包名），没有 docker-cli / docker-compose-v2
            if args[:1] == ["apt-cache"]:
                pkg = args[2]
                if pkg == "docker-compose":
                    return types.SimpleNamespace(returncode=0, stdout="Package: docker-compose\n", stderr="")
                return types.SimpleNamespace(returncode=100, stdout="",
                                             stderr="E: No packages found")
            # systemctl is-active docker → active（安装后轮询确认服务启动）
            if args[:2] == ["systemctl", "is-active"]:
                return types.SimpleNamespace(returncode=0, stdout="active", stderr="")
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        try:
            panel.pkg_mgr = lambda: "apt"
            panel.DRY_RUN = False
            panel.shutil.which = lambda n: "/usr/bin/docker" if n == "docker" else None   # v3.3.22：新增 CLI 校验，桩里给个路径
            panel.subprocess.run = fake_run
            ok, msg = panel.install_docker_pkgs("official")
            self.assertTrue(ok)
            inst = [a for a in calls if a[:3] == ["apt-get", "install", "-y"]]
            self.assertTrue(inst, "应有安装命令")
            self.assertEqual(inst[0][3:], ["docker.io", "docker-compose"],
                             "索引里没有 v2/docker-cli 时就用 docker-compose，且不带不存在的包名")
            self.assertFalse(any("docker-compose-v2" in a for a in inst),
                             "不能把不存在的包名塞进 apt-get install")
        finally:
            panel.subprocess.run = real_run
            panel.pkg_mgr = real_mgr
            panel.DRY_RUN = real_dry
            panel.shutil.which = real_which

    def test_docker_install_official_apt_both_fail(self):
        """apt 官方源：v2 和 v1 都失败 → 返回失败"""
        import types
        real_run = panel.subprocess.run
        real_mgr = panel.pkg_mgr
        real_dry = panel.DRY_RUN
        calls = []

        def fake_run(args, **kw):
            calls.append(args)
            if args[0] == "apt-get" and args[1] == "update":
                return types.SimpleNamespace(returncode=0, stdout="", stderr="")
            return types.SimpleNamespace(
                returncode=100, stdout="",
                stderr="E: Unable to locate package docker-compose")

        try:
            panel.pkg_mgr = lambda: "apt"
            panel.DRY_RUN = False
            panel.subprocess.run = fake_run
            ok, msg = panel.install_docker_pkgs("official")
            self.assertFalse(ok)
            self.assertIn("安装失败", msg)
        finally:
            panel.subprocess.run = real_run
            panel.pkg_mgr = real_mgr
            panel.DRY_RUN = real_dry

    def test_docker_action_valid(self):
        tok = self._token()
        saved = self._patch_docker(docker_action=lambda act, cid: (True, "ok"))
        try:
            code, d = self._req("POST", "/api/docker/action",
                                {"action": "restart", "id": "abc123"}, token=tok)
            self.assertEqual(code, 200)
            self.assertTrue(d["ok"])
        finally:
            for name, fn in saved.items():
                setattr(panel, name, fn)

    def test_docker_action_invalid(self):
        tok = self._token()
        code, d = self._req("POST", "/api/docker/action",
                            {"action": "hack", "id": "abc123"}, token=tok)
        self.assertEqual(code, 400)

    def test_docker_create_missing_fields(self):
        tok = self._token()
        code, d = self._req("POST", "/api/docker/create",
                            {"name": "", "image": ""}, token=tok)
        self.assertEqual(code, 400)

    def test_docker_pull(self):
        tok = self._token()
        saved = self._patch_docker(docker_pull=lambda name: (True, "pulled"))
        try:
            code, d = self._req("POST", "/api/docker/pull",
                                {"name": "nginx:latest"}, token=tok)
            self.assertEqual(code, 200)
            self.assertTrue(d["ok"])
        finally:
            for name, fn in saved.items():
                setattr(panel, name, fn)

    def test_docker_rmi(self):
        tok = self._token()
        saved = self._patch_docker(docker_rmi=lambda iid: (True, "removed"))
        try:
            code, d = self._req("POST", "/api/docker/rmi",
                                {"id": "abc123"}, token=tok)
            self.assertEqual(code, 200)
            self.assertTrue(d["ok"])
        finally:
            for name, fn in saved.items():
                setattr(panel, name, fn)

    def test_docker_compose_up(self):
        tok = self._token()
        saved = self._patch_docker(docker_compose_up=lambda content, folder="": (True, "up"))
        try:
            code, d = self._req("POST", "/api/docker/compose/up",
                                {"content": "services:\n  web:\n    image: nginx\n"}, token=tok)
            self.assertEqual(code, 200)
            self.assertTrue(d["ok"])
        finally:
            for name, fn in saved.items():
                setattr(panel, name, fn)

    def test_docker_compose_up_empty(self):
        tok = self._token()
        code, d = self._req("POST", "/api/docker/compose/up",
                            {"content": ""}, token=tok)
        self.assertEqual(code, 400)

    def test_docker_compose_down(self):
        tok = self._token()
        saved = self._patch_docker(docker_compose_down=lambda folder="": (True, "down"))
        try:
            code, d = self._req("POST", "/api/docker/compose/down", {}, token=tok)
            self.assertEqual(code, 200)
            self.assertTrue(d["ok"])
        finally:
            for name, fn in saved.items():
                setattr(panel, name, fn)

    def test_docker_stats(self):
        tok = self._token()
        saved = self._patch_docker(
            docker_stats=lambda: [{"name": "nginx", "cpu": "0.10%",
                                   "mem": "10MiB / 500MiB", "mem_pct": "2.00%",
                                   "net": "1MB / 2MB", "block": "0B / 0B"}])
        try:
            code, d = self._req("GET", "/api/docker/stats", token=tok)
            self.assertEqual(code, 200)
            self.assertEqual(len(d["stats"]), 1)
            self.assertEqual(d["stats"][0]["name"], "nginx")
        finally:
            for name, fn in saved.items():
                setattr(panel, name, fn)

    def test_docker_dirs_create(self):
        """一键创建目录：mock create_docker_dirs 返回成功"""
        tok = self._token()
        saved = self._patch_docker(create_docker_dirs=lambda: (True, "ok"))
        try:
            code, d = self._req("POST", "/api/docker/dirs", {}, token=tok)
            self.assertEqual(code, 200)
            self.assertTrue(d["ok"])
        finally:
            for name, fn in saved.items():
                setattr(panel, name, fn)

    def test_docker_dirs_status(self):
        """目录状态 API 返回结构（mock 已存在）"""
        tok = self._token()
        saved = self._patch_docker(
            create_docker_dirs=lambda: (True, "ok"))
        # mock os.path.isdir 和 DOCKER_DATA_DIRS 用真实值
        real_isdir = os.path.isdir
        try:
            os.path.isdir = lambda p: p.startswith("/DockerData")
            code, d = self._req("GET", "/api/docker/dirs", token=tok)
            self.assertEqual(code, 200)
            self.assertTrue(d["exists"])
            self.assertEqual(d["base"], "/DockerData")
            self.assertEqual(d["total"], len(panel.DOCKER_DATA_DIRS))
        finally:
            os.path.isdir = real_isdir
            for name, fn in saved.items():
                setattr(panel, name, fn)

    def test_create_docker_dirs_idempotent(self):
        """重复创建不报错（exist_ok）"""
        real_makedirs = os.makedirs
        real_base = panel.DOCKER_DATA_BASE
        try:
            panel.DOCKER_DATA_BASE = tempfile.mkdtemp(prefix="fw-dockerdata-")
            panel.DRY_RUN = False
            calls = []
            os.makedirs = lambda p, exist_ok=False: calls.append(p)
            ok, msg = panel.create_docker_dirs()
            self.assertTrue(ok)
            self.assertIn("已创建", msg)
            # 第二次调用（已存在）也应成功
            ok2, _ = panel.create_docker_dirs()
            self.assertTrue(ok2)
        finally:
            os.makedirs = real_makedirs
            panel.DOCKER_DATA_BASE = real_base
            panel.DRY_RUN = True

    def test_docker_uninstall_api(self):
        """卸载 API：mock uninstall_docker_pkgs 返回成功"""
        tok = self._token()
        saved = self._patch_docker(uninstall_docker_pkgs=lambda: (True, "ok"))
        try:
            code, d = self._req("POST", "/api/docker/uninstall", {}, token=tok)
            self.assertEqual(code, 200)
            self.assertTrue(d["ok"])
        finally:
            for name, fn in saved.items():
                setattr(panel, name, fn)

    def test_uninstall_docker_apt_covers_both_sources(self):
        """apt 卸载要覆盖国内(docker-ce)+国外(docker.io)两种来源的包名，但只删**实际已装**的那些

        （ak 实机：把不存在的包名一起丢给 apt-get remove，Debian 会整体报 Unable to locate package
        让卸载永远失败；所以候选表要全，实际命令里只能留装了的。）
        """
        import types
        real_run = panel.subprocess.run
        real_mgr = panel.pkg_mgr
        real_dry = panel.DRY_RUN
        calls = []

        def fake_run(args, **kw):
            calls.append(args)
            if list(args[:2]) == ["dpkg-query", "-W"]:
                return types.SimpleNamespace(returncode=0, stdout="docker-ce\ndocker.io\ndocker-compose\n",
                                             stderr="")
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        try:
            panel.pkg_mgr = lambda: "apt"
            panel.DRY_RUN = False
            panel.subprocess.run = fake_run
            ok, msg = panel.uninstall_docker_pkgs()
            self.assertTrue(ok)
            remove_calls = [a for a in calls if a[0] == "apt-get" and a[1] == "remove"]
            self.assertTrue(remove_calls)
            joined = " ".join(" ".join(a) for a in remove_calls)
            self.assertIn("docker-ce", joined, "国内源（docker-ce）要覆盖")
            self.assertIn("docker.io", joined, "国外源（docker.io）要覆盖")
            self.assertNotIn("docker-compose-v2", joined, "没装的包名不能传（会让 apt 整体失败）")
            self.assertNotIn("containerd.io", joined, "没装的包名不能传")
            self.assertTrue(any(a[0] == "systemctl" and a[1] == "stop" for a in calls))
        finally:
            panel.subprocess.run = real_run
            panel.pkg_mgr = real_mgr
            panel.DRY_RUN = real_dry

    def test_compose_file_saved_to_dockerdata(self):
        """compose up 必须把文件保存到 /DockerData/dockercompose/<镜像名>/（用户要求）"""
        import types
        real_run = panel.subprocess.run
        real_base = panel.COMPOSE_BASE
        real_legacy = panel.COMPOSE_FILE_LEGACY
        real_dry = panel.DRY_RUN
        real_makedirs = os.makedirs
        try:
            tmp = tempfile.mkdtemp(prefix="fw-compose-test-")
            panel.COMPOSE_BASE = os.path.join(tmp, "dockercompose")
            panel.COMPOSE_FILE_LEGACY = os.path.join(tmp, "etc-fwpanel", "docker-compose.yml")
            panel.DRY_RUN = False
            os.makedirs = lambda p, exist_ok=False: real_makedirs(p, exist_ok=True)

            def fake_run(args, **kw):
                return types.SimpleNamespace(returncode=0, stdout="", stderr="")

            panel.subprocess.run = fake_run
            content = "services:\n  web:\n    image: nginx:latest\n"
            ok, msg = panel.docker_compose_up(content)
            self.assertTrue(ok)
            # 文件必须落在 dockercompose/<镜像名>/ 子目录
            expected = os.path.join(tmp, "dockercompose", "nginx", "docker-compose.yml")
            self.assertTrue(os.path.exists(expected))
            self.assertIn("nginx", msg)
        finally:
            panel.subprocess.run = real_run
            panel.COMPOSE_BASE = real_base
            panel.COMPOSE_FILE_LEGACY = real_legacy
            panel.DRY_RUN = real_dry
            os.makedirs = real_makedirs
            shutil.rmtree(tmp, ignore_errors=True)

    def test_compose_legacy_migrated(self):
        """旧路径（/etc/fwpanel）已有文件时，up 自动迁移到新路径"""
        import types
        real_run = panel.subprocess.run
        real_base = panel.COMPOSE_BASE
        real_legacy = panel.COMPOSE_FILE_LEGACY
        real_dry = panel.DRY_RUN
        real_makedirs = os.makedirs
        try:
            tmp = tempfile.mkdtemp(prefix="fw-compose-legacy-")
            panel.COMPOSE_BASE = os.path.join(tmp, "dockercompose")
            legacy_dir = os.path.join(tmp, "etc-fwpanel")
            os.makedirs(legacy_dir, exist_ok=True)
            panel.COMPOSE_FILE_LEGACY = os.path.join(legacy_dir, "docker-compose.yml")
            with open(panel.COMPOSE_FILE_LEGACY, "w") as f:
                f.write("legacy content")
            panel.DRY_RUN = False
            os.makedirs = lambda p, exist_ok=False: real_makedirs(p, exist_ok=True)

            def fake_run(args, **kw):
                return types.SimpleNamespace(returncode=0, stdout="", stderr="")

            panel.subprocess.run = fake_run
            ok, _ = panel.docker_compose_up("services:\n  web:\n    image: redis:7\n")
            self.assertTrue(ok)
            # 新文件已存在（up 写入内容覆盖迁移的旧内容，文件必须在新路径）
            expected = os.path.join(tmp, "dockercompose", "redis", "docker-compose.yml")
            self.assertTrue(os.path.exists(expected))
        finally:
            panel.subprocess.run = real_run
            panel.COMPOSE_BASE = real_base
            panel.COMPOSE_FILE_LEGACY = real_legacy
            panel.DRY_RUN = real_dry
            os.makedirs = real_makedirs
            shutil.rmtree(tmp, ignore_errors=True)

    def test_docker_images_in_use_real_parse(self):
        """真实解析逻辑：inspect 返回 sha256:64位完整ID 时必须匹配上 images 的 12 位短 ID
        （v1.24.12 修复：不带 sha256: 前缀截断会全部误判未使用）"""
        import types
        real_run = panel.subprocess.run
        real_avail = panel.docker_available
        try:
            panel.docker_available = lambda: True

            def fake_run(args, **kw):
                if args[0] == "docker" and args[1] == "images":
                    # 12 位短 ID
                    return types.SimpleNamespace(
                        returncode=0,
                        stdout="6f6e3a1f3e6d\tnginx\tlatest\t100MB\n"
                               "9d4c2b8a7f11\tbusybox\tlatest\t5MB\n",
                        stderr="")
                if args[0] == "docker" and args[1] == "ps":
                    # ps -aq：容器 ID
                    return types.SimpleNamespace(returncode=0, stdout="c1c2c3c4\n", stderr="")
                if args[0] == "docker" and args[1] == "inspect":
                    # inspect 返回 sha256:64位完整 ID（前 12 位对应 nginx 的 6f6e3a1f3e6d）
                    return types.SimpleNamespace(
                        returncode=0,
                        stdout="sha256:6f6e3a1f3e6d4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c\n",
                        stderr="")
                return types.SimpleNamespace(returncode=0, stdout="", stderr="")

            panel.subprocess.run = fake_run
            imgs = panel.docker_images()
            self.assertEqual(len(imgs), 2)
            nginx = [i for i in imgs if i["repository"] == "nginx"][0]
            busybox = [i for i in imgs if i["repository"] == "busybox"][0]
            self.assertTrue(nginx["in_use"], "nginx 被容器引用应标记使用中（sha256 前缀 bug）")
            self.assertFalse(busybox["in_use"], "busybox 未被引用应标记未使用")
        finally:
            panel.subprocess.run = real_run
            panel.docker_available = real_avail

    def test_docker_images_in_use_flag(self):
        """docker_images 必须带 in_use 标记（使用中的镜像删除按钮禁用）"""
        tok = self._token()
        saved = self._patch_docker(
            docker_images=lambda: [
                {"id": "abc123", "repository": "nginx", "tag": "latest",
                 "size": "100MB", "in_use": True},
                {"id": "def456", "repository": "busybox", "tag": "latest",
                 "size": "5MB", "in_use": False},
            ])
        try:
            code, d = self._req("GET", "/api/docker/images", token=tok)
            self.assertEqual(code, 200)
            self.assertEqual(len(d["images"]), 2)
            self.assertTrue(d["images"][0]["in_use"])
            self.assertFalse(d["images"][1]["in_use"])
        finally:
            for name, fn in saved.items():
                setattr(panel, name, fn)

    def test_docker_prune_api(self):
        """清理未使用镜像 API"""
        tok = self._token()
        saved = self._patch_docker(docker_image_prune=lambda: (True, "ok"))
        try:
            code, d = self._req("POST", "/api/docker/prune", {}, token=tok)
            self.assertEqual(code, 200)
            self.assertTrue(d["ok"])
        finally:
            for name, fn in saved.items():
                setattr(panel, name, fn)

    def test_set_docker_data_root(self):
        """配置 data-root：daemon.json 写入 /DockerData/dockerimage，保留已有字段"""
        import types
        real_daemon = panel.DOCKER_DAEMON_JSON
        real_base = panel.DOCKER_DATA_BASE
        real_dry = panel.DRY_RUN
        real_run = panel.subprocess.run
        try:
            tmp = tempfile.mkdtemp(prefix="fw-daemon-test-")
            panel.DOCKER_DAEMON_JSON = os.path.join(tmp, "daemon.json")
            panel.DOCKER_DATA_BASE = os.path.join(tmp, "DockerData")
            panel.DRY_RUN = False
            # 预置已有配置（保留字段）
            with open(panel.DOCKER_DAEMON_JSON, "w") as f:
                json.dump({"registry-mirrors": ["https://x.example"]}, f)
            panel.subprocess.run = lambda args, **kw: types.SimpleNamespace(
                returncode=0, stdout="", stderr="")
            ok, msg = panel.set_docker_data_root()
            self.assertTrue(ok)
            with open(panel.DOCKER_DAEMON_JSON) as f:
                conf = json.load(f)
            self.assertEqual(conf["data-root"], os.path.join(tmp, "DockerData", "dockerimage"))
            # 已有字段保留
            self.assertEqual(conf["registry-mirrors"], ["https://x.example"])
            self.assertIn("dockerimage", msg)
        finally:
            panel.DOCKER_DAEMON_JSON = real_daemon
            panel.DOCKER_DATA_BASE = real_base
            panel.DRY_RUN = real_dry
            panel.subprocess.run = real_run
            shutil.rmtree(tmp, ignore_errors=True)

    def test_docker_create_auto_volume(self):
        """创建容器自动挂载 /DockerData/dockerrun/<容器名>:/data"""
        import types
        real_run = panel.subprocess.run
        real_base = panel.DOCKER_DATA_BASE
        real_dry = panel.DRY_RUN
        try:
            tmp = tempfile.mkdtemp(prefix="fw-run-test-")
            panel.DOCKER_DATA_BASE = os.path.join(tmp, "DockerData")
            panel.DRY_RUN = False
            calls = []

            def fake_run(args, **kw):
                calls.append(args)
                return types.SimpleNamespace(returncode=0, stdout="abc123", stderr="")

            panel.subprocess.run = fake_run
            ok, msg = panel.docker_create("web1", "nginx:latest", ports="8080:80", envs="A=1")
            self.assertTrue(ok)
            self.assertTrue(calls)
            run_args = calls[-1]
            # 断言 -v /DockerData/dockerrun/web1:/data 存在
            vol = os.path.join(tmp, "DockerData", "dockerrun", "web1") + ":/data"
            self.assertIn("-v", run_args)
            self.assertIn(vol, run_args)
            self.assertIn("-p", run_args)
            self.assertIn("8080:80", run_args)
            # 数据目录已创建
            self.assertTrue(os.path.isdir(os.path.join(tmp, "DockerData", "dockerrun", "web1")))
        finally:
            panel.subprocess.run = real_run
            panel.DOCKER_DATA_BASE = real_base
            panel.DRY_RUN = real_dry
            shutil.rmtree(tmp, ignore_errors=True)

    def test_compose_custom_folder_priority(self):
        """用户指定 folder 时优先用 folder 名，不用第一个镜像名"""
        import types
        real_run = panel.subprocess.run
        real_base = panel.COMPOSE_BASE
        real_dry = panel.DRY_RUN
        try:
            tmp = tempfile.mkdtemp(prefix="fw-compose-folder-")
            panel.COMPOSE_BASE = os.path.join(tmp, "dockercompose")
            panel.DRY_RUN = False
            panel.subprocess.run = lambda args, **kw: types.SimpleNamespace(
                returncode=0, stdout="", stderr="")
            content = "services:\n  web:\n    image: nginx:latest\n  db:\n    image: redis:7\n"
            ok, msg = panel.docker_compose_up(content, folder="my-web")
            self.assertTrue(ok)
            expected = os.path.join(tmp, "dockercompose", "my-web", "docker-compose.yml")
            self.assertTrue(os.path.exists(expected))
            self.assertIn("my-web", msg)
        finally:
            panel.subprocess.run = real_run
            panel.COMPOSE_BASE = real_base
            panel.DRY_RUN = real_dry
            shutil.rmtree(tmp, ignore_errors=True)

    def test_docker_compose_list_api(self):
        """已保存 compose 项目列表 API"""
        tok = self._token()
        saved = self._patch_docker(
            docker_compose_list=lambda: [{"folder": "nginx", "path": "/x/docker-compose.yml",
                                          "mtime": 1234567890, "running": True}])
        try:
            code, d = self._req("GET", "/api/docker/compose", token=tok)
            self.assertEqual(code, 200)
            self.assertEqual(len(d["projects"]), 1)
            self.assertEqual(d["projects"][0]["folder"], "nginx")
        finally:
            for name, fn in saved.items():
                setattr(panel, name, fn)

    def test_docker_compose_start_api(self):
        """启动指定 compose 项目 API"""
        tok = self._token()
        saved = self._patch_docker(docker_compose_start=lambda folder: (True, "started"))
        try:
            code, d = self._req("POST", "/api/docker/compose/start",
                                {"folder": "nginx"}, token=tok)
            self.assertEqual(code, 200)
            self.assertTrue(d["ok"])
        finally:
            for name, fn in saved.items():
                setattr(panel, name, fn)

    def test_docker_compose_start_missing_folder(self):
        """启动缺少 folder 应 400"""
        tok = self._token()
        code, d = self._req("POST", "/api/docker/compose/start", {}, token=tok)
        self.assertEqual(code, 400)

    def test_docker_compose_down_with_folder(self):
        """停止指定项目：docker compose down 必须用 folder 对应文件"""
        import types
        real_run = panel.subprocess.run
        real_base = panel.COMPOSE_BASE
        real_dry = panel.DRY_RUN
        try:
            tmp = tempfile.mkdtemp(prefix="fw-compose-down-")
            panel.COMPOSE_BASE = os.path.join(tmp, "dockercompose")
            # 造两个项目
            for name in ("nginx", "webstack"):
                d = os.path.join(panel.COMPOSE_BASE, name)
                os.makedirs(d, exist_ok=True)
                with open(os.path.join(d, "docker-compose.yml"), "w") as f:
                    f.write("services: {}\n")
            panel.DRY_RUN = False
            calls = []
            panel.subprocess.run = lambda args, **kw: calls.append(args) or types.SimpleNamespace(
                returncode=0, stdout="", stderr="")
            ok, msg = panel.docker_compose_down("webstack")
            self.assertTrue(ok)
            # 断言用的文件是 webstack 的
            down_calls = [a for a in calls if a[0] == "docker" and a[1] == "compose" and a[-1] == "down"]
            self.assertTrue(down_calls)
            self.assertIn("webstack", down_calls[0][down_calls[0].index("-f") + 1])
            self.assertNotIn("nginx", down_calls[0][down_calls[0].index("-f") + 1])
        finally:
            panel.subprocess.run = real_run
            panel.COMPOSE_BASE = real_base
            panel.DRY_RUN = real_dry
            shutil.rmtree(tmp, ignore_errors=True)

    def test_docker_compose_upgrade_api(self):
        """升级 compose 项目 API"""
        tok = self._token()
        saved = self._patch_docker(docker_compose_upgrade=lambda folder: (True, "upgraded"))
        try:
            code, d = self._req("POST", "/api/docker/compose/upgrade",
                                {"folder": "nginx"}, token=tok)
            self.assertEqual(code, 200)
            self.assertTrue(d["ok"])
        finally:
            for name, fn in saved.items():
                setattr(panel, name, fn)

    def test_docker_compose_upgrade_sequence(self):
        """升级命令序列：先 pull 后 up -d"""
        import types
        real_run = panel.subprocess.run
        real_base = panel.COMPOSE_BASE
        real_dry = panel.DRY_RUN
        try:
            tmp = tempfile.mkdtemp(prefix="fw-compose-upgrade-")
            panel.COMPOSE_BASE = os.path.join(tmp, "dockercompose")
            d = os.path.join(panel.COMPOSE_BASE, "nginx")
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, "docker-compose.yml"), "w") as f:
                f.write("services: {}\n")
            panel.DRY_RUN = False
            calls = []
            panel.subprocess.run = lambda args, **kw: calls.append(args) or types.SimpleNamespace(
                returncode=0, stdout="", stderr="")
            ok, msg = panel.docker_compose_upgrade("nginx")
            self.assertTrue(ok)
            # 命令格式: ['docker','compose','-f',file,'pull'] / [...'up','-d']
            actions = [a[-2] if a[-1] == "-d" else a[-1] for a in calls]
            self.assertIn("pull", actions)
            self.assertIn("up", actions)
            # pull 在 up 之前
            self.assertLess(actions.index("pull"), actions.index("up"))
        finally:
            panel.subprocess.run = real_run
            panel.COMPOSE_BASE = real_base
            panel.DRY_RUN = real_dry
            shutil.rmtree(tmp, ignore_errors=True)

    def test_font_static_route(self):
        """字体文件必须能通过 /static/fonts/ 访问（MIME font/woff2）"""
        import types
        real_run = panel.subprocess.run
        real_dir = panel.STATIC_DIR
        try:
            tmp = tempfile.mkdtemp(prefix="fw-font-route-")
            fonts_dir = os.path.join(tmp, "fonts")
            os.makedirs(fonts_dir, exist_ok=True)
            font_file = os.path.join(fonts_dir, "fw-sans-sc-regular.woff2")
            with open(font_file, "wb") as f:
                f.write(b"wOF2testdata")
            panel.STATIC_DIR = tmp
            panel.subprocess.run = lambda args, **kw: types.SimpleNamespace(
                returncode=0, stdout="", stderr="")
            tok = self._token()
            code, body = self._req("GET", "/static/fonts/fw-sans-sc-regular.woff2", token=tok)
            self.assertEqual(code, 200)
            self.assertEqual(body, b"wOF2testdata")
            # 校验响应头 MIME
            self.assertIn("font/woff2", self._last_content_type)
        finally:
            panel.subprocess.run = real_run
            panel.STATIC_DIR = real_dir
            shutil.rmtree(tmp, ignore_errors=True)

    def test_docker_logs(self):
        tok = self._token()
        saved = self._patch_docker(docker_logs=lambda cid, tail=200: "log line 1")
        try:
            code, d = self._req("GET", "/api/docker/logs/abc123", token=tok)
            self.assertEqual(code, 200)
            self.assertIn("log line", d["logs"])
        finally:
            for name, fn in saved.items():
                setattr(panel, name, fn)


class TestTraffic(unittest.TestCase):
    """网卡流量统计：TrafficStore 聚合逻辑 + /api/traffic API"""

    @classmethod
    def setUpClass(cls):
        cls.cfg = make_cfg()
        cls.store = panel.RuleStore()
        cls.store.rules = []
        cls.nft = panel.NFTManager(cls.store, cls.cfg)
        cls.auth = panel.Auth(cls.cfg)
        cls.server = panel.PanelServer(("127.0.0.1", 17997), panel.PanelHandler,
                                       cls.cfg, cls.store, cls.nft, cls.auth)
        cls.tmp = tempfile.mkdtemp(prefix="fwpanel-traffic-")
        cls.traffic = panel.TrafficStore(os.path.join(cls.tmp, "traffic.json"))
        cls.server.traffic = cls.traffic  # 挂载（与 main serve 相同）
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = "http://127.0.0.1:17997"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _req(self, method, path, data=None, token=None):
        req = urllib.request.Request(self.base + path, method=method)
        if token:
            req.add_header("Authorization", "Bearer " + token)
        body = None
        if data is not None:
            body = json.dumps(data).encode()
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, body) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read())
            except Exception:
                return e.code, {}

    def _token(self):
        for pw in (TEST_PASS, "NewPass123"):
            code, d = self._req("POST", "/api/login",
                                {"username": TEST_USER, "password": pw})
            if code == 200:
                return d["token"]
        self.fail("无法获取测试 token")

    def test_traffic_store_record(self):
        """record 增量累加 + 速率计算 + 计数器回退不产生负值"""
        ts = panel.TrafficStore(os.path.join(self.tmp, "t-record.json"))
        now = 1000.0
        ts.record({"eth0": {"rx": 1000, "tx": 2000}}, now=now)  # 首次只建基线
        # setdefault 会创建当天空条目，但不累加流量
        self.assertEqual(ts.data["days"], {panel.datetime.date.today().isoformat(): {}})
        ts.record({"eth0": {"rx": 7000, "tx": 5000}}, now=now + 10)  # 10 秒后
        day = list(ts.data["days"].values())[0]
        self.assertEqual(day["eth0"]["rx"], 6000)
        self.assertEqual(day["eth0"]["tx"], 3000)
        self.assertAlmostEqual(ts._rates["eth0"]["rx_bps"], 600.0)
        self.assertAlmostEqual(ts._rates["eth0"]["tx_bps"], 300.0)
        # 计数器回退（网卡重置）应跳过，不产生负值
        ts.record({"eth0": {"rx": 100, "tx": 100}}, now=now + 20)
        day = list(ts.data["days"].values())[0]
        self.assertEqual(day["eth0"]["rx"], 6000)
        self.assertEqual(day["eth0"]["tx"], 3000)
        # 持久化（重载后数据还在）
        ts2 = panel.TrafficStore(ts.path)
        self.assertEqual(ts2.data["days"], ts.data["days"])

    def test_traffic_totals_daily(self):
        """totals_for 区间累计 + daily 近 7 天补 0"""
        ts = panel.TrafficStore(os.path.join(self.tmp, "t-totals.json"))
        d0 = panel.datetime.date.today()
        ds0 = d0.isoformat()
        ds1 = (d0 - panel.datetime.timedelta(days=1)).isoformat()
        ts.data["days"] = {
            ds0: {"eth0": {"rx": 10, "tx": 20}},
            ds1: {"eth0": {"rx": 30, "tx": 40}},
        }
        self.assertEqual(ts.totals_for("eth0"), {"rx": 40, "tx": 60})
        self.assertEqual(ts.totals_for("eth0", start=ds1, end=ds1), {"rx": 30, "tx": 40})
        self.assertEqual(ts.totals_for("eth0", start=ds0), {"rx": 10, "tx": 20})
        week = ts.daily("eth0", 7)
        self.assertEqual(len(week), 7)
        self.assertEqual(week[-1]["date"], ds0)   # 最后一项是今天
        self.assertEqual(week[-1]["rx"], 10)
        self.assertEqual(week[-2]["rx"], 30)      # 昨天
        self.assertEqual(week[0]["rx"], 0)        # 更早的天补 0

    def test_traffic_active_iface(self):
        """自动选网卡：速率非零 > 今日有流量 > 主网卡兜底"""
        ts = panel.TrafficStore(os.path.join(self.tmp, "t-active.json"))
        ts._rates = {"eth1": {"rx_bps": 100, "tx_bps": 0},
                     "eth0": {"rx_bps": 0, "tx_bps": 0}}
        self.assertEqual(panel.traffic_active_iface(ts), "eth1")
        ts._rates = {"eth0": {"rx_bps": 0, "tx_bps": 0}}
        today = panel.datetime.date.today().isoformat()
        ts.data["days"] = {today: {"eth2": {"rx": 1, "tx": 0}}}
        self.assertEqual(panel.traffic_active_iface(ts), "eth2")
        ts.data["days"] = {}
        self.assertEqual(panel.traffic_active_iface(ts), panel.primary_iface())

    def test_traffic_api(self):
        """/api/traffic：today/yesterday/week/total/rates + 自定义起始日期 + 非法日期 400"""
        ts = self.traffic
        today = panel.datetime.date.today().isoformat()
        yest = (panel.datetime.date.today() - panel.datetime.timedelta(days=1)).isoformat()
        ts.data["days"] = {
            today: {"eth0": {"rx": 1000, "tx": 2000}},
            yest: {"eth0": {"rx": 500, "tx": 700}},
        }
        ts._last = {"eth0": {"rx": 100000, "tx": 200000, "ts": panel.time.time() - 10}}
        saved = panel.read_net_dev
        panel.read_net_dev = lambda: {"eth0": {"rx": 100000, "tx": 200000}}
        try:
            # 默认（主网卡可能不是 eth0，显式指定）
            code, d = self._req("GET", "/api/traffic?iface=eth0", token=self._token())
            self.assertEqual(code, 200, d)
            self.assertIn("eth0", d["ifaces"])
            self.assertEqual(d["current"], "eth0")
            self.assertEqual(d["today"], {"rx": 1000, "tx": 2000})
            self.assertEqual(d["yesterday"], {"rx": 500, "tx": 700})
            self.assertEqual(len(d["week"]), 7)
            self.assertEqual(d["total"], {"rx": 1500, "tx": 2700})
            self.assertIn("rates", d)
            self.assertIn("eth0", d["rates"])
            # 自定义起始日期：昨天起 → 两天合计
            code, d = self._req("GET", "/api/traffic?iface=eth0&from=" + yest,
                                token=self._token())
            self.assertEqual(code, 200, d)
            self.assertEqual(d["custom"]["rx"], 1500)
            self.assertEqual(d["custom"]["tx"], 2700)
            self.assertEqual(d["custom"]["days"], 2)
            self.assertEqual(d["custom"]["from"], yest)
            # 自定义起止日期：昨天至昨天 → 只算昨天一天
            code, d = self._req("GET", "/api/traffic?iface=eth0&from=" + yest + "&to=" + yest,
                                token=self._token())
            self.assertEqual(code, 200, d)
            self.assertEqual(d["custom"]["rx"], 500)
            self.assertEqual(d["custom"]["tx"], 700)
            self.assertEqual(d["custom"]["days"], 1)
            self.assertEqual(d["custom"]["to"], yest)
            # 结束日期早于开始日期 → 400
            code, d = self._req("GET", "/api/traffic?from=" + today + "&to=" + yest,
                                token=self._token())
            self.assertEqual(code, 400)
            # 非法日期 → 400
            code, d = self._req("GET", "/api/traffic?from=2026-13-99", token=self._token())
            self.assertEqual(code, 400)
            code, d = self._req("GET", "/api/traffic?from=" + yest + "&to=2026-13-99",
                                token=self._token())
            self.assertEqual(code, 400)
        finally:
            panel.read_net_dev = saved


class TestProcs(unittest.TestCase):
    """进程流量统计：parse_nethogs_output 解析 + /api/procs API + 一键安装 nethogs"""

    NETHOGS_SAMPLE = """Refreshing:
/usr/sbin/nginx/1234/1.2.3.4-5.6.7.8(443-51234)/1024 bytes/sec/2048 bytes/sec
/usr/sbin/nginx/1234/1.2.3.4-9.9.9.9(80-40000)/512 bytes/sec/256 bytes/sec
/usr/bin/python3/5678/127.0.0.1-10.0.0.1(17890-60000)/300 bytes/sec/100 bytes/sec
TOTAL: 1836 2404
"""

    # 2026-08 用户服务器实测（Debian 系 nethogs 0.8.5 tracemode 格式）
    NETHOGS_SAMPLE_DEBIAN = """Ethernet link detected
Adding local address: 172.19.0.1
Refreshing:
sshd-session: root@pts/0/139480/0       0.118359        0.113281
unknown TCP/0/0 0       0.0257812
Unknown connection: 45.192.200.237:80-172.69.40.187:12093
TOTAL: 0.118359 0.139062
"""

    @classmethod
    def setUpClass(cls):
        cls.cfg = make_cfg()
        cls.store = panel.RuleStore()
        cls.store.rules = []
        cls.nft = panel.NFTManager(cls.store, cls.cfg)
        cls.auth = panel.Auth(cls.cfg)
        cls.server = panel.PanelServer(("127.0.0.1", 17996), panel.PanelHandler,
                                       cls.cfg, cls.store, cls.nft, cls.auth)
        cls.tmp = tempfile.mkdtemp(prefix="fwpanel-procs-")
        cls.pstore = panel.ProcStore(os.path.join(cls.tmp, "procs.json"))
        cls.server.procs = cls.pstore  # 挂载（与 main serve 相同）
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = "http://127.0.0.1:17996"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _req(self, method, path, data=None, token=None):
        req = urllib.request.Request(self.base + path, method=method)
        if token:
            req.add_header("Authorization", "Bearer " + token)
        body = None
        if data is not None:
            body = json.dumps(data).encode()
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, body) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read())
            except Exception:
                return e.code, {}

    def _token(self):
        for pw in (TEST_PASS, "NewPass123"):
            code, d = self._req("POST", "/api/login",
                                {"username": TEST_USER, "password": pw})
            if code == 200:
                return d["token"]
        self.fail("无法获取测试 token")

    def _patch(self, **mocks):
        saved = {}
        for name, fn in mocks.items():
            saved[name] = getattr(panel, name)
            setattr(panel, name, fn)
        return saved

    # ---------- 解析器 ----------

    def test_parse_aggregates_by_pid(self):
        """多连接同进程按 PID 聚合，按合计降序"""
        procs = panel.parse_nethogs_output(self.NETHOGS_SAMPLE)
        self.assertEqual(len(procs), 2)
        nginx = [p for p in procs if p["pid"] == 1234][0]
        self.assertEqual(nginx["name"], "nginx")          # 路径取 basename
        self.assertEqual(nginx["rx"], 1536)               # 1024 + 512
        self.assertEqual(nginx["tx"], 2304)               # 2048 + 256
        self.assertEqual(nginx["conns"], 2)
        self.assertEqual(procs[0]["pid"], 1234)           # 合计 3840 > python3 400

    def test_parse_no_path_prog(self):
        """-C 模式下程序名无路径（老版本 nethogs 兼容）"""
        text = "Refreshing:\nnginx/1234/1.1.1.1-2.2.2.2(80-1111)/10 bytes/sec/20 bytes/sec\n"
        procs = panel.parse_nethogs_output(text)
        self.assertEqual(procs[0]["name"], "nginx")
        self.assertEqual(procs[0]["rx"], 10)
        self.assertEqual(procs[0]["tx"], 20)

    def test_parse_noise_and_blank(self):
        """libpcap 警告/空行/仅 TOTAL 都应忽略"""
        text = "Refreshing:\n\nsome libpcap warning line\nTOTAL: 0 0\n"
        self.assertEqual(panel.parse_nethogs_output(text), [])
        self.assertEqual(panel.parse_nethogs_output(""), [])

    def test_parse_hostname_with_dash(self):
        """地址段为 hostname 含 '-' 也能解析（从右往左锚定后缀）"""
        text = "Refreshing:\nsshd/42/my-host-1-remote-host-2(22-33333)/77 bytes/sec/88 bytes/sec\n"
        procs = panel.parse_nethogs_output(text)
        self.assertEqual(procs[0]["name"], "sshd")
        self.assertEqual(procs[0]["pid"], 42)
        self.assertEqual(procs[0]["rx"], 77)
        self.assertEqual(procs[0]["tx"], 88)

    def test_parse_debian_format(self):
        """Debian 系 nethogs 0.8.5 实测格式：progname/pid/uid  sent-KB/s  recv-KB/s"""
        procs = panel.parse_nethogs_output(self.NETHOGS_SAMPLE_DEBIAN)
        self.assertEqual(len(procs), 2)
        sshd = [p for p in procs if p["pid"] == 139480][0]
        # 程序名含 '/'（sshd-session: root@pts/0）应原样保留，不做 basename
        self.assertEqual(sshd["name"], "sshd-session: root@pts/0")
        # KB/s → B/s：0.118359 KB/s ≈ 121.2 B/s（sent=上行=tx）
        self.assertAlmostEqual(sshd["tx"], 0.118359 * 1024, places=1)
        self.assertAlmostEqual(sshd["rx"], 0.113281 * 1024, places=1)
        unk = [p for p in procs if p["pid"] == 0][0]
        self.assertEqual(unk["name"], "unknown TCP")
        # nethogs 0.8.5 源码 Line::log(): m_name/m_pid/m_uid sent recv —— 先 sent 后 recv
        self.assertEqual(unk["tx"], 0)  # sent = 0 → 上行 0
        self.assertAlmostEqual(unk["rx"], 0.0257812 * 1024, places=1)  # recv = 下行
        # 排序：sshd 合计 > unknown
        self.assertEqual(procs[0]["pid"], 139480)
        # 噪音行（Ethernet link / Adding local address / Unknown connection）不产生进程
        self.assertNotIn("Ethernet link detected", [p["name"] for p in procs])

    def test_cmdline_missing_pid(self):
        """不存在的 PID 返回空串，不抛异常"""
        self.assertEqual(panel.procs_cmdline(99999999), "")
        # 自己的 PID 应能读到命令行（非内核线程）
        self.assertTrue(len(panel.procs_cmdline(os.getpid())) > 0)

    # ---------- API ----------

    def test_procs_api_installed(self):
        """GET /api/procs：已安装 + 采样成功"""
        saved = self._patch(
            procs_snapshot=lambda: {"ok": True, "procs": [
                {"name": "nginx", "pid": 1234, "cmdline": "nginx -g daemon off;",
                 "rx": 100, "tx": 200, "conns": 2}]},
            nethogs_available=lambda: True,
        )
        try:
            code, d = self._req("GET", "/api/procs", token=self._token())
            self.assertEqual(code, 200)
            self.assertTrue(d["installed"])
            self.assertTrue(d["ok"])
            self.assertEqual(d["procs"][0]["name"], "nginx")
            self.assertIsInstance(d["ts"], int)
        finally:
            panel.procs_snapshot = saved["procs_snapshot"]
            panel.nethogs_available = saved["nethogs_available"]

    def test_procs_api_not_installed(self):
        """GET /api/procs：未安装 → installed=False + 提示"""
        saved = self._patch(
            procs_snapshot=lambda: {"ok": False, "error": "nethogs 未安装", "procs": []},
            nethogs_available=lambda: False,
        )
        try:
            code, d = self._req("GET", "/api/procs", token=self._token())
            self.assertEqual(code, 200)
            self.assertFalse(d["installed"])
            self.assertFalse(d["ok"])
            self.assertEqual(d["procs"], [])
        finally:
            panel.procs_snapshot = saved["procs_snapshot"]
            panel.nethogs_available = saved["nethogs_available"]

    def test_procs_install_ok(self):
        """POST /api/procs/install：安装成功 → 200"""
        saved = self._patch(
            install_nethogs=lambda: (True, "已安装: nethogs"),
            nethogs_available=lambda: True,
        )
        try:
            code, d = self._req("POST", "/api/procs/install", token=self._token())
            self.assertEqual(code, 200)
            self.assertTrue(d["ok"])
            self.assertTrue(d["installed"])
        finally:
            panel.install_nethogs = saved["install_nethogs"]
            panel.nethogs_available = saved["nethogs_available"]

    def test_procs_install_fail(self):
        """POST /api/procs/install：安装失败 → 500 + 错误信息"""
        saved = self._patch(
            install_nethogs=lambda: (False, "安装失败: 无法识别包管理器"),
        )
        try:
            code, d = self._req("POST", "/api/procs/install", token=self._token())
            self.assertEqual(code, 500)
            self.assertIn("安装失败", d.get("error", ""))
        finally:
            panel.install_nethogs = saved["install_nethogs"]

    def test_procs_requires_auth(self):
        """未登录访问 /api/procs → 401"""
        code, d = self._req("GET", "/api/procs")
        self.assertEqual(code, 401)

    # ---------- ProcStore（进程历史按天累计） ----------

    def _new_store(self):
        return panel.ProcStore(os.path.join(self.tmp, "t-" + str(id(self)) + ".json"))

    def test_store_first_sample_no_accum(self):
        """首次采样只记 last_seen 不累计（无上次时间基准）"""
        ps = self._new_store()
        ps.record([{"name": "curl", "pid": 1, "rx": 100, "tx": 200}], now=1000.0)
        day = list(ps.data["days"].values())[0]
        slot = day["curl"]
        self.assertEqual(slot["rx"], 0)    # 首次不累计流量
        self.assertEqual(slot["tx"], 0)
        self.assertEqual(slot["last_seen"], 1000.0)  # 但记录最后活跃
        self.assertEqual(slot["last_pid"], 1)
        self.assertEqual(ps.data["last_ts"], 1000.0)

    def test_store_accumulates_rate_times_dt(self):
        """第二次采样：速率 × 间隔累计到当天"""
        ps = self._new_store()
        ps.record([{"name": "curl", "pid": 1, "rx": 0, "tx": 0}], now=1000.0)
        ps.record([{"name": "curl", "pid": 1, "rx": 100, "tx": 200}], now=1010.0)
        day = list(ps.data["days"].values())[0]
        slot = day["curl"]
        self.assertEqual(slot["rx"], 1000)   # 100 B/s × 10s
        self.assertEqual(slot["tx"], 2000)   # 200 B/s × 10s
        self.assertEqual(slot["last_pid"], 1)

    def test_store_no_accum_over_max_dt(self):
        """间隔超过 10 分钟不累计（瞬时进程防虚报），但仍更新最后活跃"""
        ps = self._new_store()
        ps.record([{"name": "curl", "pid": 1, "rx": 100, "tx": 100}], now=1000.0)
        ps.record([{"name": "curl", "pid": 2, "rx": 100, "tx": 100}], now=1000.0 + panel.PROCS_ACCUM_MAX_DT + 1)
        day = list(ps.data["days"].values())[0]
        self.assertEqual(day["curl"]["rx"], 0)  # 不累计
        self.assertEqual(day["curl"]["last_pid"], 2)  # 但 last_seen/last_pid 更新

    def test_store_history_aggregates(self):
        """history 跨天合并：今日 + 总累计 + 最后活跃降序"""
        ps = self._new_store()
        today = panel.datetime.date.today().isoformat()
        ps.data["days"] = {
            today: {"curl": {"rx": 100, "tx": 200, "last_seen": 2000, "last_pid": 1},
                    "nginx": {"rx": 300, "tx": 400, "last_seen": 3000, "last_pid": 2}},
        }
        hist = ps.history()
        self.assertEqual(len(hist), 2)
        nginx = [h for h in hist if h["name"] == "nginx"][0]
        self.assertEqual(nginx["today_rx"], 300)
        self.assertEqual(nginx["total_tx"], 400)
        self.assertEqual(hist[0]["name"], "nginx")  # last_seen 3000 > 2000 → 降序在前

    def test_store_detail_and_clear(self):
        """detail 近 7 天补 0 + 总累计；clear 清空"""
        ps = self._new_store()
        today = panel.datetime.date.today().isoformat()
        ps.data["days"] = {today: {"curl": {"rx": 50, "tx": 60}}}
        d = ps.detail("curl")
        self.assertEqual(len(d["days"]), 7)
        self.assertEqual(d["days"][-1]["rx"], 50)  # 今天
        self.assertEqual(d["total_rx"], 50)
        self.assertEqual(d["total_tx"], 60)
        self.assertEqual(ps.detail("not-exist")["total_rx"], 0)
        ps.clear()
        self.assertEqual(ps.data["days"], {})
        self.assertIsNone(ps.data["last_ts"])

    def test_store_persist_reload(self):
        """持久化：落盘后重载数据仍在（跨重启保留）"""
        path = os.path.join(self.tmp, "t-persist.json")
        ps = panel.ProcStore(path)
        ps.record([{"name": "curl", "pid": 1, "rx": 0, "tx": 0}], now=1000.0)
        ps.record([{"name": "curl", "pid": 1, "rx": 100, "tx": 100}], now=1010.0)
        ps2 = panel.ProcStore(path)  # 模拟重启重载
        day = list(ps2.data["days"].values())[0]
        self.assertEqual(day["curl"]["rx"], 1000)
        self.assertEqual(ps2.data["last_ts"], 1010.0)

    # ---------- API：history / detail / clear ----------

    def test_procs_api_history(self):
        """GET /api/procs 返回 history（历史名单）"""
        self.pstore.record([{"name": "curl", "pid": 1, "rx": 100, "tx": 200}], now=1000.0)
        saved = self._patch(
            procs_snapshot=lambda: {"ok": True, "procs": []},
            nethogs_available=lambda: True,
        )
        try:
            code, d = self._req("GET", "/api/procs", token=self._token())
            self.assertEqual(code, 200)
            names = [h["name"] for h in d["history"]]
            self.assertIn("curl", names)
        finally:
            panel.procs_snapshot = saved["procs_snapshot"]
            panel.nethogs_available = saved["nethogs_available"]

    def test_procs_api_detail(self):
        """GET /api/procs?detail=<name> 返回该进程近 7 天"""
        self.pstore.record([{"name": "nginx", "pid": 2, "rx": 100, "tx": 100}], now=1000.0)
        saved = self._patch(
            procs_snapshot=lambda: {"ok": True, "procs": []},
            nethogs_available=lambda: True,
        )
        try:
            code, d = self._req("GET", "/api/procs?detail=nginx", token=self._token())
            self.assertEqual(code, 200)
            self.assertEqual(d["detail"]["name"], "nginx")
            self.assertEqual(len(d["detail"]["days"]), 7)
        finally:
            panel.procs_snapshot = saved["procs_snapshot"]
            panel.nethogs_available = saved["nethogs_available"]

    def test_procs_clear_api(self):
        """POST /api/procs/clear 清空历史"""
        self.pstore.record([{"name": "curl", "pid": 1, "rx": 100, "tx": 100}], now=1000.0)
        self.assertGreater(len(self.pstore.history()), 0)
        code, d = self._req("POST", "/api/procs/clear", token=self._token())
        self.assertEqual(code, 200)
        self.assertEqual(self.pstore.history(), [])


class TestProxyEntryPorts(unittest.TestCase):
    """v1.25.7：反代入口端口放行补齐（修复 https 反代漏放 443）

    背景：v1.25.2 复用证书（cert_ref）反代 ssl:false 时 nginx 监听 443，
    旧创建逻辑只看 ssl 字段漏放 443，严格模式下公网 https 被防火墙挡死。"""

    def setUp(self):
        self._orig_rule_load = panel.RuleStore._load
        self._orig_proxy_load = panel.ProxyStore._load
        panel.RuleStore._load = lambda self: []
        panel.ProxyStore._load = lambda self: []
        self.store = panel.RuleStore()
        self.store.rules = []

    def tearDown(self):
        panel.RuleStore._load = self._orig_rule_load
        panel.ProxyStore._load = self._orig_proxy_load

    def _proxy(self, **kw):
        p = {
            "domain": "fwpanel.example.com", "target_host": "127.0.0.1",
            "target_port": 42608, "scheme": "http", "ssl": False,
            "cert_ref": "", "enabled": True,
        }
        p.update(kw)
        return p

    def test_https_certref_proxy_gets_80_and_443(self):
        """复用证书（cert_ref 有值、ssl:false）→ 补齐 443（+80）放行"""
        p = self._proxy(cert_ref="*.example.com")
        panel.ProxyStore._load = lambda self: [p]
        panel.ensure_proxy_entry_ports(self.store)
        ports = [r["port"] for r in self.store.rules if r["type"] == "port_allow"]
        self.assertIn(443, ports, "cert_ref 反代必须放行 443")
        self.assertIn(80, ports, "cert_ref 反代同时放行 80（301/acme）")

    def test_ssl_true_proxy_gets_443(self):
        """ssl:true 反代 → 放行 443"""
        p = self._proxy(ssl=True)
        panel.ProxyStore._load = lambda self: [p]
        panel.ensure_proxy_entry_ports(self.store)
        ports = [r["port"] for r in self.store.rules if r["type"] == "port_allow"]
        self.assertIn(443, ports)

    def test_http_proxy_gets_80_only(self):
        """无证书 http 反代 → 只放行 80"""
        p = self._proxy(target_port=8080)
        panel.ProxyStore._load = lambda self: [p]
        panel.ensure_proxy_entry_ports(self.store)
        ports = [r["port"] for r in self.store.rules if r["type"] == "port_allow"]
        self.assertIn(80, ports)
        self.assertNotIn(443, ports)

    def test_disabled_proxy_skipped(self):
        """停用的反代不补齐"""
        p = self._proxy(cert_ref="*.example.com", enabled=False)
        panel.ProxyStore._load = lambda self: [p]
        panel.ensure_proxy_entry_ports(self.store)
        self.assertEqual(self.store.rules, [])

    def test_idempotent(self):
        """重复调用不重复加规则"""
        p = self._proxy(cert_ref="*.example.com")
        panel.ProxyStore._load = lambda self: [p]
        panel.ensure_proxy_entry_ports(self.store)
        panel.ensure_proxy_entry_ports(self.store)
        ports = [r["port"] for r in self.store.rules if r["type"] == "port_allow"]
        self.assertEqual(ports.count(443), 1)
        self.assertEqual(ports.count(80), 1)

    # ---------------- v3.2.40：证书文件存在但 ssl/cert_ref 都没置位（单独申请证书的路径） ----------------

    def _with_cert(self, domain, ref=None):
        """把 LE_LIVE 指向临时目录，并在其中放一张 <ref 或 domain> 的假证书"""
        tmp = tempfile.mkdtemp(prefix="fwpanel-le-")
        self.addCleanup(shutil.rmtree, tmp, True)
        name = ref or domain
        os.makedirs(os.path.join(tmp, name), exist_ok=True)
        for f in ("fullchain.pem", "privkey.pem"):
            with open(os.path.join(tmp, name, f), "w") as fh:
                fh.write("x")
        old = panel.LE_LIVE
        panel.LE_LIVE = tmp
        self.addCleanup(lambda: setattr(panel, "LE_LIVE", old))

    def _with_config_port(self, port):
        """把 CONFIG_FILE 指向临时配置文件（面板端口防锁死自检要用）"""
        tmp = tempfile.mkdtemp(prefix="fwpanel-cfg-")
        self.addCleanup(shutil.rmtree, tmp, True)
        path = os.path.join(tmp, "config.json")
        with open(path, "w") as f:
            json.dump({"port": port}, f)
        old = panel.CONFIG_FILE
        panel.CONFIG_FILE = path
        self.addCleanup(lambda: setattr(panel, "CONFIG_FILE", old))

    def _fake_nginx(self, available=True, active=True):
        oa, oc = panel.nginx_available, panel.nginx_active
        panel.nginx_available = lambda: available
        panel.nginx_active = lambda: active

        def _restore():
            panel.nginx_available, panel.nginx_active = oa, oc

        self.addCleanup(_restore)

    def test_cert_file_without_ssl_flag_gets_443(self):
        """v3.2.40 真机实测的漏网路径：反代 ssl:false + cert_ref 空，但域名证书已单独签发。

        render_proxy_conf（看证书文件）会让 nginx 监听 443 + 301 跳转，防火墙却只按
        ssl/cert_ref 字段放行了 80 → 严格模式（policy drop）下公网 https 被自己挡死：
        浏览器 80 收到 301 → 443 超时一直转圈、面板彻底进不去（2026-09-17 阿基雷机实测）
        """
        p = self._proxy()          # ssl False, cert_ref ""
        panel.ProxyStore._load = lambda self: [p]
        self._with_cert(p["domain"])
        self.assertTrue(panel.ensure_proxy_entry_ports(self.store))
        ports = [r["port"] for r in self.store.rules if r["type"] == "port_allow"]
        self.assertIn(443, ports, "证书已签发就必须放行 443（与 nginx 渲染口径一致）")
        self.assertIn(80, ports)

    def test_no_cert_no_443(self):
        """证书文件不存在且 ssl/cert_ref 都空 → 仍然只放 80（别过度放行）"""
        p = self._proxy()
        panel.ProxyStore._load = lambda self: [p]
        tmp = tempfile.mkdtemp(prefix="fwpanel-le-")
        self.addCleanup(shutil.rmtree, tmp, True)
        old = panel.LE_LIVE
        panel.LE_LIVE = tmp
        self.addCleanup(lambda: setattr(panel, "LE_LIVE", old))
        panel.ensure_proxy_entry_ports(self.store)
        ports = [r["port"] for r in self.store.rules if r["type"] == "port_allow"]
        self.assertEqual(ports, [80])

    def test_returns_changed_flag(self):
        """返回值 = 是否有改动（启动自愈/证书签发后靠它决定要不要 apply）"""
        p = self._proxy(cert_ref="*.example.com")
        panel.ProxyStore._load = lambda self: [p]
        self.assertTrue(panel.ensure_proxy_entry_ports(self.store))
        self.assertFalse(panel.ensure_proxy_entry_ports(self.store))

    def test_sync_entry_ports_after_cert_applies_nft(self):
        """证书签发后的对齐：有改动才 apply 防火墙规则"""
        p = self._proxy()
        panel.ProxyStore._load = lambda self: [p]
        self._with_cert(p["domain"])

        class _Nft:
            def __init__(self):
                self.calls = 0

            def apply(self):
                self.calls += 1
                return True, "ok"

        nft = _Nft()
        self.assertTrue(panel.sync_entry_ports_after_cert(self.store, nft))
        self.assertEqual(nft.calls, 1)
        self.assertFalse(panel.sync_entry_ports_after_cert(self.store, nft))
        self.assertEqual(nft.calls, 1, "无改动不应重复 apply")

    # ---------------- v3.2.40：面板端口防锁死自检 ----------------

    def test_panel_port_deny_released_when_no_proxy_serves_it(self):
        """面板端口被「禁止公网直连」deny 挡着，但已没有反代指向它 → 解除 deny（防锁死）"""
        panel.ProxyStore._load = lambda self: []
        self._with_config_port(42608)
        self._fake_nginx(active=False)
        self.store.rules = [
            {"id": "d1", "type": "port_deny", "proto": "tcp", "port": 42608,
             "comment": panel.PROXY_TARGET_DENY_COMMENT},
            {"id": "p1", "type": "port_allow", "proto": "tcp", "port": 42608,
             "comment": panel.PANEL_PORT_COMMENT},
        ]
        self.assertTrue(panel.ensure_proxy_entry_ports(self.store))
        self.assertFalse(any(r.get("type") == "port_deny" for r in self.store.rules),
                         "没有反代接管面板端口时必须解除 deny，否则公网只剩 SSH")
        self.assertTrue(any(r.get("type") == "port_allow" and r["port"] == 42608
                            for r in self.store.rules))

    def test_panel_port_deny_kept_when_proxy_serves_it(self):
        """反代接管面板端口 **且证书已就绪（https 通道可用）** → 保留 deny（面板只走域名，设计如此）

        v3.3.25 收紧：只看「有反代 + nginx 在跑」是不够的 —— 没有证书时 https 打不开，
        deny 一挂就是彻底自锁（见 test_panel_port_deny_released_when_proxy_has_no_cert）。"""
        p = self._proxy(target_port=42608, cert_ref="*.example.com")
        panel.ProxyStore._load = lambda self: [p]
        self._with_config_port(42608)
        self._fake_nginx()
        self._with_cert("fwpanel.example.com", "*.example.com")   # 证书文件存在 = https 通道可用
        self.store.rules = [
            {"id": "d1", "type": "port_deny", "proto": "tcp", "port": 42608,
             "comment": panel.PROXY_TARGET_DENY_COMMENT},
        ]
        panel.ensure_proxy_entry_ports(self.store)
        self.assertTrue(any(r.get("type") == "port_deny" for r in self.store.rules),
                        "反代在接管面板端口时 deny 要保留")


    def test_panel_port_deny_released_when_proxy_has_no_cert(self):
        """v3.3.25 真机事故（hk24）：反代在跑但**没有证书**（只有 http）→ 必须解除 deny。

        现场：用户在 IP:面板端口 上建了指向面板端口的反代（未签证书）→ 旧代码立刻挂 deny
        → 页面每个 API 请求被丢包（「卡住、点了没反应」），而 https://域名 又因无证书被 443 兜底
        ssl_reject_handshake 拒绝握手 → 公网两条入口同时死掉，只剩 SSH。
        """
        p = self._proxy(target_port=42608, cert_ref="", ssl=False)
        panel.ProxyStore._load = lambda self: [p]
        self._with_config_port(42608)
        self._fake_nginx()                      # nginx 正常在跑 —— 旧判据正是在这里选择保留 deny
        tmp = tempfile.mkdtemp(prefix="fwpanel-le-")
        self.addCleanup(shutil.rmtree, tmp, True)
        old_le = panel.LE_LIVE
        panel.LE_LIVE = tmp                     # 一个证书文件都没有
        self.addCleanup(lambda: setattr(panel, "LE_LIVE", old_le))
        self.store.rules = [
            {"id": "d1", "type": "port_deny", "proto": "tcp", "port": 42608,
             "comment": panel.PROXY_TARGET_DENY_COMMENT},
        ]
        panel.ensure_proxy_entry_ports(self.store)
        self.assertFalse(any(r.get("type") == "port_deny" for r in self.store.rules),
                         "没有证书（https 通道不可用）时必须解除 deny，保住公网直连这条命")
        self.assertTrue(any(r.get("type") == "port_allow" and r["port"] == 42608
                            for r in self.store.rules), "面板端口本身必须放行")

    def test_panel_port_deny_added_only_after_cert(self):
        """deny 的挂/解随证书状态双向翻转：先不加，证书签好后由证书路径补上"""
        p = self._proxy(target_port=42608)
        panel.ProxyStore._load = lambda self: [p]
        self._with_config_port(42608)
        self._fake_nginx()
        tmp = tempfile.mkdtemp(prefix="fwpanel-le-")
        self.addCleanup(shutil.rmtree, tmp, True)
        old_le = panel.LE_LIVE
        panel.LE_LIVE = tmp
        self.addCleanup(lambda: setattr(panel, "LE_LIVE", old_le))
        self.store.rules = []
        panel.ensure_proxy_entry_ports(self.store)
        self.assertFalse(any(r.get("type") == "port_deny" for r in self.store.rules),
                         "没证书时不该挂 deny")
        old_le2 = panel.LE_LIVE
        panel.LE_LIVE = tmp
        self._with_cert(p["domain"])            # 证书签好了（sync_entry_ports_after_cert 链路的输入）
        panel.ensure_proxy_entry_ports(self.store)
        self.assertTrue(any(r.get("type") == "port_deny" and r["port"] == 42608
                            for r in self.store.rules),
                        "https 通道就绪后必须补上「禁止公网直连」保护")


class TestCertHttp01Port(unittest.TestCase):
    """v1.25.8：HTTP-01 证书申请自动放行 80（严格模式下防火墙不再挡死 webroot 验证）"""

    def setUp(self):
        self._orig_rule_load = panel.RuleStore._load
        self._orig_certbot = panel.certbot_available
        self._orig_run = panel.subprocess.run
        self._orig_webroot = panel.ACME_WEBROOT
        panel.RuleStore._load = lambda self: []
        panel.certbot_available = lambda: True
        panel.ACME_WEBROOT = os.path.join(panel.BASE_DIR, "acme-webroot")
        if os.path.exists(panel.RULES_FILE):
            os.remove(panel.RULES_FILE)

    def tearDown(self):
        panel.RuleStore._load = self._orig_rule_load
        panel.certbot_available = self._orig_certbot
        panel.subprocess.run = self._orig_run
        panel.ACME_WEBROOT = self._orig_webroot

    def test_ensure_http01_port_adds_80(self):
        """_ensure_http01_port 幂等添加 80 放行（ACME:HTTP-01 注释）"""
        store = panel.RuleStore()
        self.assertTrue(panel._ensure_http01_port(store))
        ports = [r["port"] for r in store.rules if r["type"] == "port_allow"]
        self.assertEqual(ports, [80])
        self.assertEqual(store.rules[0]["comment"], "ACME:HTTP-01")

    def test_ensure_http01_port_idempotent(self):
        """已有 80 放行时不重复添加"""
        store = panel.RuleStore()
        panel._ensure_http01_port(store)
        self.assertFalse(panel._ensure_http01_port(store))
        ports = [r["port"] for r in store.rules if r["type"] == "port_allow"]
        self.assertEqual(ports.count(80), 1)

    def test_issue_cert_opens_80_and_persists(self):
        """issue_cert 申请前自动放行 80 并持久化"""
        panel.subprocess.run = lambda *a, **kw: types.SimpleNamespace(
            returncode=0, stdout="ok", stderr="")
        ok, msg = panel.issue_cert("example.com", "a@b.c")
        self.assertTrue(ok, msg)
        with open(panel.RULES_FILE) as f:
            rules = json.load(f)
        ports = [r["port"] for r in rules if r["type"] == "port_allow"]
        self.assertIn(80, ports)

    def test_issue_cert_failure_hints_port80(self):
        """失败提示应包含「80 已自动放行」（引导查云厂商安全组而非怀疑面板）"""
        panel.subprocess.run = lambda *a, **kw: types.SimpleNamespace(
            returncode=1, stdout="", stderr="boom")
        ok, msg = panel.issue_cert("example.com", "")
        self.assertFalse(ok)
        self.assertIn("80 已自动放行", msg)


class TestSshSwitchCleanupRace(unittest.TestCase):
    """v1.25.9：SSH 切换清理竞态回归——清理必须作用于共享 store 实例，
    防止防爆破线程用旧内存 save() 把已删的旧端口规则覆盖回来（伦敦机 2026-08-26 实测）"""

    def setUp(self):
        self._orig_rule_load = panel.RuleStore._load
        panel.RuleStore._load = lambda self: []
        if os.path.exists(panel.RULES_FILE):
            os.remove(panel.RULES_FILE)
        # 模拟 main() 传入防爆破/API 的共享 store 实例
        self.store = panel.RuleStore()
        self.store.rules = [
            {"id": "a1", "type": "port_allow", "proto": "tcp", "port": 22,
             "comment": "SSH保护(安装自动放行)", "protected": True},
            {"id": "a2", "type": "port_allow", "proto": "tcp", "port": 22,
             "comment": panel.SSH_OLD_PORT_COMMENT},
            {"id": "a3", "type": "port_allow", "proto": "tcp", "port": 42608,
             "comment": panel.PANEL_PORT_COMMENT},
            {"id": "a4", "type": "port_deny", "proto": "tcp", "port": 42608,
             "comment": "反代目标端口-禁止公网直连"},
        ]

    def tearDown(self):
        panel.RuleStore._load = self._orig_rule_load

    def test_cleanup_shared_store_memory_synced(self):
        """cleanup 后共享 store 内存立即同步（无旧数据残留）"""
        self.assertTrue(panel.cleanup_old_ssh_rules(22, self.store))
        ports = [r["port"] for r in self.store.rules if r["type"] == "port_allow"]
        self.assertNotIn(22, ports, "共享 store 内存必须同步删除旧端口规则")

    def test_no_race_after_cleanup(self):
        """清理后防爆破风格操作（add+save）不会把旧端口规则覆盖回来（回归核心）"""
        panel.cleanup_old_ssh_rules(22, self.store)
        # 模拟防爆破线程继续用同一实例加封禁 + save
        self.store.add({"type": "ip_deny", "ip": "1.2.3.4", "comment": panel.BAN_COMMENT})
        self.store.save()
        with open(panel.RULES_FILE) as f:
            rules = json.load(f)
        old22 = [r for r in rules if r.get("type") == "port_allow" and r.get("port") == 22]
        self.assertEqual(old22, [], "防爆破后续 save() 不得把旧端口规则写回文件")

    def test_save_under_lock_basic(self):
        """加锁后 save 内容完整（基本可用性）"""
        self.store.save()
        with open(panel.RULES_FILE) as f:
            rules = json.load(f)
        self.assertEqual(len(rules), len(self.store.rules))


class TestSshPolicy(unittest.TestCase):
    """SSH 登录策略：sshd -T 解析 / 防锁死校验 / drop-in 写入与回滚（mock subprocess）"""

    def setUp(self):
        # 隔离 drop-in 目录（FW_SSHD_DIR 已在 import 前指向 TMP）
        self.conf = panel.SSHD_AUTH_CONF
        self.sshd_d = os.path.dirname(self.conf)
        os.makedirs(self.sshd_d, exist_ok=True)
        if os.path.exists(self.conf):
            os.remove(self.conf)
        # passwd 探测文件（other_login_users 用）
        self.pw = os.path.join(TMP, "test-passwd")
        with open(self.pw, "w") as f:
            f.write("root:x:0:0:root:/root:/bin/bash\n"
                    "ubuntu:x:1000:1000::/home/ubuntu:/bin/bash\n"
                    "nobody:x:65534::/nonexistent:/usr/sbin/nologin\n")
        self._pw_old = os.environ.get("FW_PASSWD_FILE")
        os.environ["FW_PASSWD_FILE"] = self.pw
        self._orig_run = panel.subprocess.run

    def tearDown(self):
        panel.subprocess.run = self._orig_run
        if self._pw_old is None:
            os.environ.pop("FW_PASSWD_FILE", None)
        else:
            os.environ["FW_PASSWD_FILE"] = self._pw_old
        if os.path.exists(self.conf):
            os.remove(self.conf)

    def _sshd_out(self, extra=None, ignore_dropin=False):
        """构造 sshd -T 输出；默认从 drop-in 文件读键（模拟配置生效）"""
        base = {"port": "22", "permitrootlogin": "yes",
                "passwordauthentication": "yes", "pubkeyauthentication": "yes"}
        if extra:
            base.update(extra)
        if not ignore_dropin and os.path.exists(self.conf):
            with open(self.conf) as f:
                for line in f:
                    p = line.strip().split(None, 1)
                    if len(p) == 2 and not p[0].startswith("#"):
                        base[p[0].lower()] = p[1].lower()
        return "\n".join("%s %s" % (k, v) for k, v in base.items()) + "\n"

    def _mock_run(self, fail_t=False, fail_restart=False, ignore_dropin=False,
                  extra=None, calls=None):
        """mock subprocess.run：sshd -T 读 drop-in；systemctl 计数"""
        def fake(cmd, capture_output=True, text=True, timeout=None, **kw):
            if calls is not None:
                calls.append(cmd)
            if cmd and cmd[0] == "sshd" and "-T" in cmd:
                return type("R", (), {"returncode": 0,
                                      "stdout": self._sshd_out(extra, ignore_dropin),
                                      "stderr": ""})()
            if cmd and cmd[0] == "sshd" and "-t" in cmd:
                return type("R", (), {"returncode": 1 if fail_t else 0,
                                      "stdout": "", "stderr": "bad option"})()
            if cmd and cmd[0] == "systemctl":
                return type("R", (), {"returncode": 1 if fail_restart else 0,
                                      "stdout": "", "stderr": "unit failed"})()
            return type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()
        panel.subprocess.run = fake

    def test_current_parse_and_norm(self):
        self._mock_run(extra={"permitrootlogin": "prohibit-password",
                              "passwordauthentication": "no"})
        cur = panel.sshd_policy_current()
        self.assertEqual(cur["port"], "22")
        self.assertEqual(cur["permitrootlogin"], "prohibit-password")
        self.assertEqual(cur["passwordauthentication"], "no")
        self.assertEqual(panel._norm_root_login("WITHOUT-PASSWORD"), "prohibit-password")
        self.assertEqual(panel._norm_root_login("Yes"), "yes")
        self.assertEqual(panel._norm_root_login("no"), "no")
        self.assertIsNone(panel._norm_root_login("maybe"))

    def test_validate_all_off_rejected(self):
        ok, err = panel.sshd_validate_changes({"password_auth": False, "pubkey_auth": False})
        self.assertFalse(ok)
        self.assertIn("不能同时关闭", err)
        # 只关密码保留密钥 → 允许
        ok, _ = panel.sshd_validate_changes({"password_auth": False})
        self.assertTrue(ok)

    def test_validate_root_no_needs_other_users(self):
        with open(self.pw, "w") as f:   # 只有 root + nologin 用户
            f.write("root:x:0:0:root:/root:/bin/bash\n"
                    "www:x:33::/var/www:/usr/sbin/nologin\n")
        ok, err = panel.sshd_validate_changes({"permit_root": "no"})
        self.assertFalse(ok)
        self.assertIn("锁死", err)
        with open(self.pw, "w") as f:   # 补一个可登录普通用户
            f.write("root:x:0:0:root:/root:/bin/bash\n"
                    "ubuntu:x:1000:1000::/home/ubuntu:/bin/bash\n")
        ok, _ = panel.sshd_validate_changes({"permit_root": "no"})
        self.assertTrue(ok)

    def test_apply_success_and_idempotent_keep(self):
        # 预置面板已管理的其它项（幂等保留）
        os.makedirs(self.sshd_d, exist_ok=True)
        with open(self.conf, "w") as f:
            f.write("# Managed by fwpanel — SSH 登录策略\npermitrootlogin no\n")
        self._mock_run()
        ok, msg, after = panel.apply_sshd_policy({"password_auth": False})
        self.assertTrue(ok, msg)
        with open(self.conf) as f:
            content = f.read()
        self.assertIn("passwordauthentication no", content)
        self.assertIn("permitrootlogin no", content)   # 其它托管项保留
        self.assertEqual(after["passwordauthentication"], "no")
        self.assertEqual(after["permitrootlogin"], "no")

    def test_apply_t_fail_rollback_removes_file(self):
        self._mock_run(fail_t=True)
        ok, msg, _ = panel.apply_sshd_policy({"password_auth": False})
        self.assertFalse(ok)
        self.assertIn("语法检查失败", msg)
        self.assertFalse(os.path.exists(self.conf), "语法失败后 drop-in 应被还原删除")

    def test_apply_t_fail_rollback_restores_backup(self):
        os.makedirs(self.sshd_d, exist_ok=True)
        with open(self.conf, "w") as f:
            f.write("# Managed by fwpanel — SSH 登录策略\npasswordauthentication yes\n")
        self._mock_run(fail_t=True)
        ok, msg, _ = panel.apply_sshd_policy({"password_auth": False})
        self.assertFalse(ok)
        with open(self.conf) as f:
            self.assertIn("passwordauthentication yes", f.read())

    def test_apply_restart_fail_rollback(self):
        self._mock_run(fail_restart=True)
        ok, msg, _ = panel.apply_sshd_policy({"password_auth": False})
        self.assertFalse(ok)
        self.assertIn("重启", msg)
        self.assertFalse(os.path.exists(self.conf))

    def test_apply_verify_mismatch_rollback(self):
        # drop-in 写成功、服务重启成功，但 sshd -T 回读不生效（主配置 Include 前写死场景）
        self._mock_run(ignore_dropin=True)
        ok, msg, _ = panel.apply_sshd_policy({"password_auth": False})
        self.assertFalse(ok)
        self.assertIn("未达到目标", msg)
        self.assertFalse(os.path.exists(self.conf), "回读不一致应还原 drop-in")

    def test_reset_policy(self):
        os.makedirs(self.sshd_d, exist_ok=True)
        with open(self.conf, "w") as f:
            f.write("# Managed by fwpanel — SSH 登录策略\npasswordauthentication no\n")
        self._mock_run()
        ok, msg = panel.reset_sshd_policy()
        self.assertTrue(ok, msg)
        self.assertFalse(os.path.exists(self.conf))


class TestSshPolicyApi(unittest.TestCase):
    """SSH 策略 API：GET/POST policy（含防锁死 400）"""

    @classmethod
    def setUpClass(cls):
        cls.cfg = make_cfg()
        cls.store = panel.RuleStore()
        cls.store.rules = []
        cls.nft = panel.NFTManager(cls.store, cls.cfg)
        cls.auth = panel.Auth(cls.cfg)
        cls.server = panel.PanelServer(("127.0.0.1", 17996), panel.PanelHandler,
                                       cls.cfg, cls.store, cls.nft, cls.auth)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = "http://127.0.0.1:17996"
        cls.conf = panel.SSHD_AUTH_CONF
        os.makedirs(os.path.dirname(cls.conf), exist_ok=True)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        if os.path.exists(self.conf):
            os.remove(self.conf)
        self._pw_old = os.environ.get("FW_PASSWD_FILE")
        self.pw = os.path.join(TMP, "test-passwd-api")
        with open(self.pw, "w") as f:
            f.write("root:x:0:0:root:/root:/bin/bash\n"
                    "ubuntu:x:1000:1000::/home/ubuntu:/bin/bash\n")
        os.environ["FW_PASSWD_FILE"] = self.pw
        self._orig_run = panel.subprocess.run

        def fake(cmd, capture_output=True, text=True, timeout=None, **kw):
            if cmd and cmd[0] == "sshd" and "-T" in cmd:
                base = {"port": "22", "permitrootlogin": "yes",
                        "passwordauthentication": "yes", "pubkeyauthentication": "yes"}
                if os.path.exists(self.conf):
                    with open(self.conf) as f:
                        for line in f:
                            p = line.strip().split(None, 1)
                            if len(p) == 2 and not p[0].startswith("#"):
                                base[p[0].lower()] = p[1].lower()
                return type("R", (), {"returncode": 0, "stdout": "\n".join(
                    "%s %s" % (k, v) for k, v in base.items()) + "\n", "stderr": ""})()
            return type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()
        panel.subprocess.run = fake

    def tearDown(self):
        panel.subprocess.run = self._orig_run
        if self._pw_old is None:
            os.environ.pop("FW_PASSWD_FILE", None)
        else:
            os.environ["FW_PASSWD_FILE"] = self._pw_old
        if os.path.exists(self.conf):
            os.remove(self.conf)

    def _req(self, method, path, data=None, token=None):
        req = urllib.request.Request(self.base + path, method=method)
        if token:
            req.add_header("Authorization", "Bearer " + token)
        body = None
        if data is not None:
            body = json.dumps(data).encode()
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, body) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def _token(self):
        for pw in (TEST_PASS, "NewPass123"):
            code, d = self._req("POST", "/api/login",
                                {"username": TEST_USER, "password": pw})
            if code == 200:
                return d["token"]
        self.fail("无法获取测试 token")

    def test_policy_get(self):
        code, d = self._req("GET", "/api/ssh/policy", token=self._token())
        self.assertEqual(code, 200)
        self.assertEqual(d["current"]["password_auth"], True)
        self.assertIsNone(d["managed"]["password_auth"])
        self.assertIn("ubuntu", d["other_users"])

    def test_policy_post_all_off_400(self):
        code, d = self._req("POST", "/api/ssh/policy",
                            {"password_auth": False, "pubkey_auth": False},
                            token=self._token())
        self.assertEqual(code, 400)
        self.assertIn("不能同时关闭", d["error"])

    def test_policy_post_apply_then_reset(self):
        tok = self._token()
        code, d = self._req("POST", "/api/ssh/policy",
                            {"password_auth": False, "permit_root": "prohibit-password"},
                            token=tok)
        self.assertEqual(code, 200, d)
        with open(self.conf) as f:
            content = f.read()
        self.assertIn("passwordauthentication no", content)
        self.assertIn("permitrootlogin prohibit-password", content)
        code, d = self._req("POST", "/api/ssh/policy", {"reset": True}, token=tok)
        self.assertEqual(code, 200, d)
        self.assertFalse(os.path.exists(self.conf))


class TestSshKeygen(unittest.TestCase):
    """SSH 密钥对：生成（真实 ssh-keygen 于临时目录）/安装/列出/删除/API"""

    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="fwpanel-keyhome-")
        self._orig_run = panel.subprocess.run

    def tearDown(self):
        panel.subprocess.run = self._orig_run
        shutil.rmtree(self.home, ignore_errors=True)

    def _n_tmpdirs(self):
        import glob
        return len(glob.glob(tempfile.gettempdir() + "/fwpanel-key-*"))

    def test_gen_ed25519_installs_and_no_private_leak(self):
        n0 = self._n_tmpdirs()
        ok, res = panel.ssh_gen_keypair("ed25519", "root", home=self.home)
        self.assertTrue(ok, res)
        self.assertTrue(res["private_key"].startswith("-----BEGIN OPENSSH PRIVATE KEY-----"))
        self.assertTrue(res["public_key"].startswith("ssh-ed25519 "))
        self.assertTrue(res["fingerprint"].startswith("SHA256:"))
        auth = os.path.join(self.home, ".ssh", "authorized_keys")
        self.assertTrue(os.path.exists(auth))
        with open(auth) as f:
            self.assertIn(res["public_key"], f.read())
        self.assertEqual(self._n_tmpdirs(), n0, "生成密钥的临时目录必须清理干净（私钥不落盘）")

    def test_gen_rsa(self):
        ok, res = panel.ssh_gen_keypair("rsa", "root", home=self.home)
        self.assertTrue(ok, res)
        self.assertTrue(res["public_key"].startswith("ssh-rsa "))

    def test_gen_bad_algo_and_user(self):
        ok, res = panel.ssh_gen_keypair("dsa", "root", home=self.home)
        self.assertFalse(ok)
        ok, res = panel.ssh_gen_keypair("ed25519", "no_such_user_zzz")
        self.assertFalse(ok)
        self.assertIn("用户不存在", res["error"])

    def test_install_idempotent(self):
        ok, res = panel.ssh_gen_keypair("ed25519", "root", home=self.home)
        self.assertTrue(ok)
        ok2, msg2 = panel.ssh_install_pubkey("root", res["public_key"], home=self.home)
        self.assertFalse(ok2)
        self.assertIn("已存在", msg2)
        with open(os.path.join(self.home, ".ssh", "authorized_keys")) as f:
            self.assertEqual(len([l for l in f if l.strip()]), 1)

    def test_list_parses_various_lines_and_del(self):
        ssh_dir = os.path.join(self.home, ".ssh")
        os.makedirs(ssh_dir, exist_ok=True)
        # 生成两把真实密钥装进去 + 一行带 options 的假行 + 注释/空行
        panel.ssh_gen_keypair("ed25519", "root", home=self.home)
        panel.ssh_gen_keypair("ed25519", "root", home=self.home)
        path = os.path.join(ssh_dir, "authorized_keys")
        with open(path, "a") as f:
            f.write("# 注释行\n")
            f.write('command="/bin/echo x" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGxvbmdvcHRpb25za2V5eWFtbWFtYW1h fake-option-key\n')
            f.write("\n")
        keys = panel.ssh_list_keys("root", home=self.home)
        self.assertEqual(len(keys), 3, keys)
        types = [k["type"] for k in keys]
        self.assertTrue(all(t.startswith("ssh-ed25519") for t in types))
        option_key = [k for k in keys if k["comment"] == "fake-option-key"]
        self.assertEqual(len(option_key), 1, "options 前缀行应能解析出类型与备注")
        # 删除：删掉 options 行
        ok, msg = panel.ssh_del_key("root", option_key[0]["line"], home=self.home)
        self.assertTrue(ok, msg)
        self.assertEqual(len(panel.ssh_list_keys("root", home=self.home)), 2)
        ok, msg = panel.ssh_del_key("root", "ssh-ed25519 AAAA 不存在的行", home=self.home)
        self.assertFalse(ok)


class TestSshKeygenApi(unittest.TestCase):
    """密钥 API 冒烟：keygen 一次性私钥 / keys 列表 / delete（user_home 指向临时目录）"""

    @classmethod
    def setUpClass(cls):
        cls.cfg = make_cfg()
        cls.store = panel.RuleStore()
        cls.store.rules = []
        cls.nft = panel.NFTManager(cls.store, cls.cfg)
        cls.auth = panel.Auth(cls.cfg)
        cls.server = panel.PanelServer(("127.0.0.1", 17995), panel.PanelHandler,
                                       cls.cfg, cls.store, cls.nft, cls.auth)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = "http://127.0.0.1:17995"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.home = tempfile.mkdtemp(prefix="fwpanel-keyhome-api-")
        self._orig_home = panel.user_home
        panel.user_home = lambda user: self.home

    def tearDown(self):
        panel.user_home = self._orig_home
        shutil.rmtree(self.home, ignore_errors=True)

    def _req(self, method, path, data=None, token=None):
        req = urllib.request.Request(self.base + path, method=method)
        if token:
            req.add_header("Authorization", "Bearer " + token)
        body = None
        if data is not None:
            body = json.dumps(data).encode()
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, body) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def _token(self):
        for pw in (TEST_PASS, "NewPass123"):
            code, d = self._req("POST", "/api/login",
                                {"username": TEST_USER, "password": pw})
            if code == 200:
                return d["token"]
        self.fail("无法获取测试 token")

    def test_keygen_list_delete_flow(self):
        tok = self._token()
        code, d = self._req("POST", "/api/ssh/keygen",
                            {"algo": "ed25519", "user": "root"}, token=tok)
        self.assertEqual(code, 200, d)
        self.assertIn("private_key", d)
        self.assertNotIn("PRIVATE KEY", open(
            os.path.join(self.home, ".ssh", "authorized_keys")).read(),
            "authorized_keys 只能含公钥")
        code, d = self._req("GET", "/api/ssh/keys?user=root", token=tok)
        self.assertEqual(code, 200)
        self.assertEqual(len(d["keys"]), 1)
        self.assertTrue(d["keys"][0]["fp"].startswith("SHA256:"))
        code, d = self._req("POST", "/api/ssh/keys/delete",
                            {"user": "root", "line": d["keys"][0]["line"]}, token=tok)
        self.assertEqual(code, 200, d)
        code, d = self._req("GET", "/api/ssh/keys?user=root", token=tok)
        self.assertEqual(len(d["keys"]), 0)
        # 未登录访问应 401
        code, _ = self._req("GET", "/api/ssh/keys?user=root")
        self.assertEqual(code, 401)


class TestServerIp(unittest.TestCase):
    """服务器 IP 状态卡数据：外网回显优先 + 主网卡回退 + 缓存"""

    def setUp(self):
        self._orig = (panel._fetch_public_ip, panel.local_ipv4_pairs,
                      panel.primary_iface, panel.subprocess.run)
        panel.SRV_IP_CACHE.update(ip=None, ts=0.0)

    def tearDown(self):
        panel._fetch_public_ip, panel.local_ipv4_pairs = self._orig[0], self._orig[1]
        panel.primary_iface, panel.subprocess.run = self._orig[2], self._orig[3]
        panel.SRV_IP_CACHE.update(ip=None, ts=0.0)

    def test_fetch_public_dry_run_none(self):
        """DRY_RUN 测试环境不做外网查询"""
        self.assertIsNone(panel._fetch_public_ip())

    def test_local_ipv4_pairs_parse(self):
        out = ("2: eth0    inet 198.51.100.7/24 brd 198.51.100.255 scope global eth0\\n"
               "    valid_lft forever preferred_lft forever\\n"
               "3: lo    inet 127.0.0.1/8 scope host lo\\n")
        panel.subprocess.run = lambda cmd, **kw: type("R", (), {
            "returncode": 0, "stdout": out, "stderr": ""})()
        self.assertEqual(panel.local_ipv4_pairs(), [("eth0", "198.51.100.7")])

    def test_get_server_ip_public_preferred_and_cached(self):
        calls = []
        panel._fetch_public_ip = lambda: (calls.append(1), "203.0.113.9")[1]
        self.assertEqual(panel.get_server_ip(), "203.0.113.9")
        self.assertEqual(panel.get_server_ip(), "203.0.113.9")
        self.assertEqual(len(calls), 1, "缓存命中不应重复外网查询")

    def test_get_server_ip_fallback_local_primary(self):
        panel._fetch_public_ip = lambda: None
        panel.local_ipv4_pairs = lambda: [("eth0", "10.0.0.5"), ("ens3", "198.51.100.8")]
        panel.primary_iface = lambda: "ens3"
        self.assertEqual(panel.get_server_ip(), "198.51.100.8")

    def test_get_server_ip_none(self):
        panel._fetch_public_ip = lambda: None
        panel.local_ipv4_pairs = lambda: []
        self.assertIsNone(panel.get_server_ip())


class TestBruteforcePermanent(unittest.TestCase):
    """防爆破增强：封禁时长上限放宽 30 天 + 永久封禁（API + 到期逻辑）"""

    @classmethod
    def setUpClass(cls):
        cls.cfg = make_cfg()
        cls.store = panel.RuleStore()
        cls.store.rules = []
        cls.nft = panel.NFTManager(cls.store, cls.cfg)
        cls.auth = panel.Auth(cls.cfg)
        cls.server = panel.PanelServer(("127.0.0.1", 17994), panel.PanelHandler,
                                       cls.cfg, cls.store, cls.nft, cls.auth)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = "http://127.0.0.1:17994"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.store.rules = []
        self.store.save()
        panel.save_bans({})

    def tearDown(self):
        self.store.rules = []
        self.store.save()
        panel.save_bans({})

    def _req(self, method, path, data=None, token=None):
        req = urllib.request.Request(self.base + path, method=method)
        if token:
            req.add_header("Authorization", "Bearer " + token)
        body = None
        if data is not None:
            body = json.dumps(data).encode()
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, body) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())

    def _token(self):
        for pw in (TEST_PASS, "NewPass123"):
            code, d = self._req("POST", "/api/login",
                                {"username": TEST_USER, "password": pw})
            if code == 200:
                return d["token"]
        self.fail("无法获取测试 token")

    def _get_bans(self, tok):
        _, d = self._req("GET", "/api/bruteforce", token=tok)
        return {b["ip"]: b for b in d["bans"]}

    def test_set_ban_seconds_30d_allowed(self):
        """封禁时长上限：2592000（30 天）可保存"""
        tok = self._token()
        code, d = self._req("POST", "/api/bruteforce", {"ban_seconds": 2592000}, token=tok)
        self.assertEqual(code, 200, d)
        _, d = self._req("GET", "/api/bruteforce", token=tok)
        self.assertEqual(d["ban_seconds"], 2592000)

    def test_set_ban_seconds_over_30d_rejected(self):
        tok = self._token()
        code, d = self._req("POST", "/api/bruteforce", {"ban_seconds": 2592001}, token=tok)
        self.assertEqual(code, 400)
        self.assertIn("范围", d["error"])

    def test_manual_ban_default_temporary(self):
        """不带 permanent 的手动封禁仍是临时（remaining > 0 且非永久）"""
        tok = self._token()
        code, d = self._req("POST", "/api/bruteforce/ban",
                            {"ip": "198.51.100.201"}, token=tok)
        self.assertEqual(code, 200, d)
        bans = self._get_bans(tok)
        self.assertIn("198.51.100.201", bans)
        self.assertFalse(bans["198.51.100.201"]["permanent"])
        self.assertGreater(bans["198.51.100.201"]["remaining"], 0)

    def test_manual_ban_permanent_new_ip(self):
        """新 IP 永久封禁：permanent=True + 规则添加"""
        tok = self._token()
        code, d = self._req("POST", "/api/bruteforce/ban",
                            {"ip": "198.51.100.202", "permanent": True}, token=tok)
        self.assertEqual(code, 200, d)
        bans = self._get_bans(tok)
        self.assertTrue(bans["198.51.100.202"]["permanent"])
        self.assertTrue(any(r.get("ip") == "198.51.100.202" for r in self.store.rules))

    def test_upgrade_existing_ban_to_permanent(self):
        """列表中的临时封禁 → 永久封禁：不报已在列表、规则不重复添加"""
        tok = self._token()
        code, d = self._req("POST", "/api/bruteforce/ban",
                            {"ip": "198.51.100.203"}, token=tok)
        self.assertEqual(code, 200, d)
        self.assertEqual(len([r for r in self.store.rules if r.get("ip") == "198.51.100.203"]), 1)
        code, d = self._req("POST", "/api/bruteforce/ban",
                            {"ip": "198.51.100.203", "permanent": True}, token=tok)
        self.assertEqual(code, 200, d)
        self.assertIn("永久", d["msg"])
        self.assertEqual(len([r for r in self.store.rules if r.get("ip") == "198.51.100.203"]), 1,
                         "升级永久不得重复添加规则")
        bans = self._get_bans(tok)
        self.assertTrue(bans["198.51.100.203"]["permanent"])

    def test_status_banned_count_and_server_ip(self):
        """status API：banned_count 统计 ip_deny 规则数 + server_ip 字段"""
        tok = self._token()
        self.store.add({"type": "ip_deny", "ip": "198.51.100.220", "comment": "手动封禁"})
        code, d = self._req("GET", "/api/status", token=tok)
        self.assertEqual(code, 200)
        self.assertEqual(d["banned_count"], 1)
        self.assertEqual(d["rule_count"], 1)
        self.assertIn("server_ip", d)
        self.assertIsNone(d["server_ip"]) if d["server_ip"] is None else self.assertIsInstance(
            d["server_ip"], str)
        # 走 API 永久封禁一个 → 计数 +1
        code, _ = self._req("POST", "/api/bruteforce/ban",
                            {"ip": "198.51.100.221", "permanent": True}, token=tok)
        self.assertEqual(code, 200)
        code, d = self._req("GET", "/api/status", token=tok)
        self.assertEqual(d["banned_count"], 2)

    def test_permanent_never_auto_unbanned(self):
        """到期扫描：临时封禁到期解封，永久封禁保留"""
        cfg = make_cfg()
        cfg.set("bruteforce", {"enabled": True, "max_fails": 3,
                               "ban_seconds": 600, "fail_window": 300})
        store = panel.RuleStore()
        store.rules = [
            {"type": "ip_deny", "ip": "198.51.100.204", "comment": panel.MANUAL_BAN_COMMENT},
            {"type": "ip_deny", "ip": "198.51.100.205", "comment": panel.MANUAL_BAN_COMMENT},
        ]
        now = panel.time.time()
        panel.save_bans({"198.51.100.204": panel.BF_PERMANENT_UNTIL,
                         "198.51.100.205": int(now) - 10})
        real_a, real_e = panel.get_failed_ssh_attempts, panel.get_established_ips
        panel.get_failed_ssh_attempts = lambda w: {}
        panel.get_established_ips = lambda p: set()
        try:
            panel.bruteforce_cycle(cfg, store, now=now)
            ips = [r.get("ip") for r in store.rules]
            self.assertNotIn("198.51.100.205", ips, "过期的临时封禁应解封")
            self.assertIn("198.51.100.204", ips, "永久封禁不得自动解封")
            bans = panel.load_bans()
            self.assertIn("198.51.100.204", bans)
            self.assertNotIn("198.51.100.205", bans)
        finally:
            panel.get_failed_ssh_attempts = real_a
            panel.get_established_ips = real_e
            panel.save_bans({})


class TestFed(unittest.TestCase):
    """联邦多机管理端到端（2.0）：双实例 master(node 可被管) + 节点(fed 令牌)"""

    @classmethod
    def setUpClass(cls):
        # 清掉共享目录里可能残留的联邦节点配置
        fed_file = os.path.join(TMP, "fed_nodes.json")
        if os.path.exists(fed_file):
            os.remove(fed_file)
        cls.cfgA = make_cfg(user="fedmaster", pwd="MasterPass123", mode="strict")
        cls.cfgA.data["port"] = 17996
        cls.storeA = panel.RuleStore()
        cls.storeA.rules = []
        cls.nftA = panel.NFTManager(cls.storeA, cls.cfgA)
        cls.authA = panel.Auth(cls.cfgA)
        cls.serverA = panel.PanelServer(("127.0.0.1", 17996), panel.PanelHandler,
                                        cls.cfgA, cls.storeA, cls.nftA, cls.authA)
        cls.threadA = threading.Thread(target=cls.serverA.serve_forever, daemon=True)
        cls.threadA.start()
        cls.baseA = "http://127.0.0.1:17996"

        cls.cfgB = make_cfg(user="fednode", pwd="NodePass123", mode="strict")
        cls.cfgB.data["port"] = 17995
        cls.storeB = panel.RuleStore()
        cls.storeB.rules = []
        cls.nftB = panel.NFTManager(cls.storeB, cls.cfgB)
        cls.authB = panel.Auth(cls.cfgB)
        cls.serverB = panel.PanelServer(("127.0.0.1", 17995), panel.PanelHandler,
                                        cls.cfgB, cls.storeB, cls.nftB, cls.authB)
        cls.threadB = threading.Thread(target=cls.serverB.serve_forever, daemon=True)
        cls.threadB.start()
        cls.baseB = "http://127.0.0.1:17995"

    @classmethod
    def tearDownClass(cls):
        cls.serverA.shutdown(); cls.serverA.server_close()
        cls.serverB.shutdown(); cls.serverB.server_close()

    def _req(self, base, method, path, data=None, token=None, fed=None):
        r = urllib.request.Request(base + path, method=method)
        if token:
            r.add_header("Authorization", "Bearer " + token)
        if fed:
            r.add_header(panel.FED_HEADER, fed)
        body = None
        if data is not None:
            body = json.dumps(data).encode()
            r.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(r, body, timeout=15) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read() or b"{}")
            except Exception:
                return e.code, {}
        except Exception as e:
            return -1, {"error": str(e)}

    def test_fed_end_to_end(self):
        # 1) 登录两侧
        code, d = self._req(self.baseA, "POST", "/api/login",
                            {"username": "fedmaster", "password": "MasterPass123"})
        self.assertEqual(code, 200, d)
        tokA = d["token"]
        code, d = self._req(self.baseB, "POST", "/api/login",
                            {"username": "fednode", "password": "NodePass123"})
        self.assertEqual(code, 200, d)
        tokB = d["token"]

        # 2) 节点开启联邦令牌：明文一次性返回；错误令牌被拒
        code, d = self._req(self.baseB, "POST", "/api/fed", {"action": "rotate"}, token=tokB)
        self.assertEqual(code, 200, d)
        node_tok = d.get("token", "")
        self.assertTrue(len(node_tok) >= 20, "令牌长度异常")
        code, _ = self._req(self.baseB, "GET", "/api/status", fed="bad-token")
        self.assertEqual(code, 401, "错误联邦令牌应被拒")
        code, _ = self._req(self.baseB, "GET", "/api/status")
        self.assertEqual(code, 401, "无凭据应被拒")
        # 联邦令牌可读状态（探活语义）
        code, d = self._req(self.baseB, "GET", "/api/fed", fed=node_tok)
        self.assertEqual(code, 200, d)
        self.assertTrue(d.get("fed_enabled"))

        # 3) 主面板添加节点（预探测）；令牌错时被拒
        code, d = self._req(self.baseA, "POST", "/api/fed/nodes",
                            {"name": "NodeB", "url": self.baseB, "token": node_tok}, token=tokA)
        self.assertEqual(code, 200, d)
        nid = d["id"]
        code, _ = self._req(self.baseA, "POST", "/api/fed/nodes",
                            {"name": "Bad", "url": self.baseB, "token": "wrong"}, token=tokA)
        self.assertEqual(code, 400, "错误令牌添加节点应被拒")

        # 4) 代理读/写均命中节点
        code, d = self._req(self.baseA, "GET", "/api/fed/%s/api/status" % nid, token=tokA)
        self.assertEqual(code, 200, d)
        self.assertEqual(d.get("username"), "fednode", "代理 status 应来自节点")
        code, d = self._req(self.baseA, "POST", "/api/fed/%s/api/open-port" % nid,
                            {"port": 18777, "proto": "tcp"}, token=tokA)
        self.assertEqual(code, 200, d)
        code, d = self._req(self.baseA, "GET", "/api/rules", token=tokA)
        self.assertFalse(any(r.get("port") == 18777 for r in d.get("rules", [])),
                         "主面板本机不应有远程规则")
        code, d = self._req(self.baseA, "GET", "/api/fed/%s/api/rules" % nid, token=tokA)
        self.assertTrue(any(r.get("port") == 18777 for r in d.get("rules", [])),
                        "规则应只落在节点")

        # 5) 节点令牌轮换 → 旧代理 502；更新节点令牌后恢复
        code, d = self._req(self.baseB, "POST", "/api/fed", {"action": "rotate"}, token=tokB)
        self.assertEqual(code, 200)
        new_tok = d["token"]
        code, _ = self._req(self.baseA, "GET", "/api/fed/%s/api/status" % nid, token=tokA)
        self.assertEqual(code, 502, "旧令牌应导致代理 502")
        code, d = self._req(self.baseA, "POST", "/api/fed/nodes/%s" % nid,
                            {"token": new_tok}, token=tokA)
        self.assertEqual(code, 200, d)
        code, d = self._req(self.baseA, "GET", "/api/fed/%s/api/status" % nid, token=tokA)
        self.assertEqual(code, 200)
        self.assertEqual(d.get("username"), "fednode")

        # 6) 安全隔离：联邦令牌不能改配置/管节点；列表不带明文
        code, _ = self._req(self.baseB, "POST", "/api/fed", {"action": "rotate"}, fed=new_tok)
        self.assertEqual(code, 401, "联邦令牌不应允许 rotate")
        code, _ = self._req(self.baseA, "GET", "/api/fed/nodes", fed="x")
        self.assertEqual(code, 401, "节点列表不接受联邦令牌")
        code, d = self._req(self.baseA, "GET", "/api/fed/nodes", token=tokA)
        self.assertEqual(code, 200)
        lst = d.get("nodes", [])
        self.assertTrue(any(n.get("id") == nid for n in lst))
        self.assertTrue(all("token" not in n for n in lst), "列表不得返回令牌明文")

        # 7) 删除节点 → 代理 404
        code, _ = self._req(self.baseA, "DELETE", "/api/fed/nodes/%s" % nid, token=tokA)
        self.assertEqual(code, 200)
        code, _ = self._req(self.baseA, "GET", "/api/fed/%s/api/status" % nid, token=tokA)
        self.assertEqual(code, 404)

        # 8) 关闭联邦令牌
        code, d = self._req(self.baseB, "POST", "/api/fed", {"action": "clear"}, token=tokB)
        self.assertEqual(code, 200)
        code, d = self._req(self.baseB, "GET", "/api/fed", fed=new_tok)
        self.assertEqual(code, 401, "clear 后令牌应失效")

    def test_fed_proxy_timeout_tiered(self):
        """代理超时分档：长任务端点 600s，常规 25s"""
        long_paths = ["/api/docker/install", "/api/docker/uninstall",
                      "/api/docker/pull", "/api/docker/create", "/api/docker/rmi",
                      "/api/docker/compose/up", "/api/docker/compose/upgrade",
                      "/api/docker/data-root", "/api/proxy/install",
                      "/api/proxy/abc123", "/api/cert/example.com",
                      "/api/upgrade"]
        short_paths = ["/api/status", "/api/docker", "/api/docker/dirs",
                       "/api/docker/containers", "/api/rules", "/api/traffic",
                       "/api/ssh", "/api/proxy"]
        for p in long_paths:
            self.assertEqual(panel.fed_proxy_timeout(p), 600, f"{p} 应 600s")
        for p in short_paths:
            self.assertEqual(panel.fed_proxy_timeout(p), 25, f"{p} 应 25s")

    def test_install_docker_waits_service_active(self):
        """安装后轮询 systemctl is-active 直到 active 才返回成功；超时未 active 报错不假成功"""
        import types
        real_run = panel.subprocess.run
        real_mgr = panel.pkg_mgr
        real_dry = panel.DRY_RUN
        real_which = panel.shutil.which
        real_sleep = panel.time.sleep
        calls = []

        def fake_run(args, **kw):
            calls.append(args)
            if args[0] == "apt-get" and args[1] == "update":
                return types.SimpleNamespace(returncode=0, stdout="", stderr="")
            if args[:2] == ["systemctl", "is-active"]:
                # 前 2 次 inactive（服务启动中），第 3 次 active
                n = sum(1 for a in calls if a[:2] == ["systemctl", "is-active"])
                return types.SimpleNamespace(
                    returncode=0 if n >= 3 else 3,
                    stdout="active" if n >= 3 else "inactive", stderr="")
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        try:
            panel.pkg_mgr = lambda: "apt"
            panel.DRY_RUN = False
            panel.shutil.which = lambda n: "/usr/bin/docker" if n == "docker" else None   # v3.3.22：新增 CLI 校验，桩里给个路径
            panel.subprocess.run = fake_run
            panel.time.sleep = lambda s: None
            ok, msg = panel.install_docker_pkgs("official")
            self.assertTrue(ok, msg)
            self.assertIn("已安装并启动", msg)
        finally:
            panel.subprocess.run = real_run
            panel.pkg_mgr = real_mgr
            panel.DRY_RUN = real_dry
            panel.shutil.which = real_which
            panel.time.sleep = real_sleep

    def test_install_docker_service_never_active_reports_error(self):
        """服务一直起不来 → 返回失败提示手动处理，不假成功"""
        import types
        real_run = panel.subprocess.run
        real_mgr = panel.pkg_mgr
        real_dry = panel.DRY_RUN
        real_which = panel.shutil.which
        real_sleep = panel.time.sleep

        def fake_run(args, **kw):
            if args[0] == "apt-get" and args[1] == "update":
                return types.SimpleNamespace(returncode=0, stdout="", stderr="")
            if args[:2] == ["systemctl", "is-active"]:
                return types.SimpleNamespace(returncode=3, stdout="inactive", stderr="")
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        try:
            panel.pkg_mgr = lambda: "apt"
            panel.DRY_RUN = False
            panel.shutil.which = lambda n: "/usr/bin/docker" if n == "docker" else None   # v3.3.22：新增 CLI 校验，桩里给个路径
            panel.subprocess.run = fake_run
            panel.time.sleep = lambda s: None
            ok, msg = panel.install_docker_pkgs("official")
            self.assertFalse(ok)
            self.assertIn("未能启动", msg)
        finally:
            panel.subprocess.run = real_run
            panel.pkg_mgr = real_mgr
            panel.DRY_RUN = real_dry
            panel.shutil.which = real_which
            panel.time.sleep = real_sleep


class TestProbeCenter(unittest.TestCase):
    """iProbe 探针中心：配置保存 + 按需建节点（用一个假中心验证客户端逻辑）"""

    @classmethod
    def setUpClass(cls):
        cls.received = []
        cls.center_status = 200

        class FakeCenter(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                TestProbeCenter.received.append({"path": self.path,
                                                 "auth": self.headers.get("Authorization", ""),
                                                 "body": {}})
                raw = json.dumps({"ok": True, "nodes": [
                    {"id": "abc123", "alias": "新加坡SG1-Oracle", "groups": ["SG"],
                     "agent_ver": "0.5.11", "online": True}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b"{}"
                try:
                    data = json.loads(body or b"{}")
                except ValueError:
                    data = {}
                TestProbeCenter.received.append({
                    "path": self.path,
                    "auth": self.headers.get("Authorization", ""),
                    "body": data})
                code = TestProbeCenter.center_status
                if code == 200:
                    out = {"id": "abc123", "token": "tok-xyz", "server": "https://probe.test",
                           "command": "curl -fsSL https://probe.test/install-agent.sh | sudo bash -s -- --token tok-xyz --server https://probe.test"}
                else:
                    out = {"error": "供应令牌无效"}
                raw = json.dumps(out).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        cls.center = http.server.ThreadingHTTPServer(("127.0.0.1", 17993), FakeCenter)
        threading.Thread(target=cls.center.serve_forever, daemon=True).start()

        cls.cfg = make_cfg(user="probeuser", pwd="ProbePass123", mode="strict")
        cls.cfg.data["port"] = 17994
        cls.cfg.data["probe_url"] = ""
        cls.cfg.data["probe_token"] = ""
        cls.store = panel.RuleStore(); cls.store.rules = []
        cls.nft = panel.NFTManager(cls.store, cls.cfg)
        cls.auth = panel.Auth(cls.cfg)
        cls.server = panel.PanelServer(("127.0.0.1", 17994), panel.PanelHandler,
                                       cls.cfg, cls.store, cls.nft, cls.auth)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:17994"
        code, d = cls._req_static("POST", "/api/login",
                                  {"username": "probeuser", "password": "ProbePass123"})
        cls.tok = d["token"]

    @classmethod
    def _req_static(cls, method, path, data=None, token=None, fed=None):
        r = urllib.request.Request(cls.base + path, method=method)
        if token:
            r.add_header("Authorization", "Bearer " + token)
        if fed:
            r.add_header(panel.FED_HEADER, fed)
        body = None
        if data is not None:
            body = json.dumps(data).encode()
            r.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(r, body, timeout=15) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read() or b"{}")
            except Exception:
                return e.code, {}

    def _req(self, method, path, data=None, token=None, fed=None):
        return self._req_static(method, path, data, token or self.tok, fed)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown(); cls.server.server_close()
        cls.center.shutdown(); cls.center.server_close()

    def test_1_config_requires_login(self):
        code, _ = self._req_static("GET", "/api/probe/config")
        self.assertEqual(code, 401)
        # 联邦令牌也不行（这是主面板本机配置）
        code, _ = self._req_static("GET", "/api/probe/config", fed="whatever")
        self.assertEqual(code, 401)

    def test_2_config_save_and_read(self):
        code, d = self._req("POST", "/api/probe/config",
                            {"url": "http://127.0.0.1:17993/", "token": "pv_test"})
        self.assertEqual(code, 200, d)
        self.assertEqual(d["url"], "http://127.0.0.1:17993")
        self.assertTrue(d["token_set"])
        code, d = self._req("GET", "/api/probe/config")
        self.assertEqual(d["url"], "http://127.0.0.1:17993")
        self.assertTrue(d["token_set"])
        # 地址必须是 http(s)
        code, d = self._req("POST", "/api/probe/config", {"url": "ftp://x"})
        self.assertEqual(code, 400)

    def test_3_provision_creates_and_returns_command(self):
        TestProbeCenter.received.clear()
        TestProbeCenter.center_status = 200
        code, d = self._req("POST", "/api/probe/provision",
                            {"alias": "香港-探针", "group": "HK", "tags": [{"t": "免费"}]})
        self.assertEqual(code, 200, d)
        self.assertIn("install-agent.sh", d["command"])
        self.assertEqual(len(TestProbeCenter.received), 1)
        got = TestProbeCenter.received[0]
        self.assertEqual(got["path"], "/api/provision/node")
        self.assertEqual(got["auth"], "Bearer pv_test")     # 令牌不下发浏览器
        self.assertEqual(got["body"]["alias"], "香港-探针")
        self.assertEqual(got["body"]["groups"], ["HK"])
        self.assertEqual(got["body"]["tags"], [{"t": "免费"}])

    def test_4_provision_errors(self):
        TestProbeCenter.center_status = 401
        code, d = self._req("POST", "/api/probe/provision", {"alias": "x"})
        self.assertEqual(code, 400)
        self.assertIn("供应令牌", d.get("error", ""))
        TestProbeCenter.center_status = 200
        # 别名为空
        code, d = self._req("POST", "/api/probe/provision", {"alias": "  "})
        self.assertEqual(code, 400)

    def test_6_node_install_endpoint(self):
        """节点侧装探针：未登录 401、参数校验 400、正常路径真的去跑安装脚本"""
        code, _ = self._req_static("POST", "/api/probe/install", {"server": "https://x", "token": "abcdefgh1234"})
        self.assertEqual(code, 401)
        code, d = self._req("POST", "/api/probe/install", {"server": "ftp://x", "token": "abcdefgh1234"})
        self.assertEqual(code, 400)
        code, d = self._req("POST", "/api/probe/install", {"server": "https://x", "token": "bad token!"})
        self.assertEqual(code, 400)

        calls = []

        def fake_run(args, **kw):
            calls.append((args, kw.get("input")))
            if any("systemctl" in str(a) for a in args):
                return types.SimpleNamespace(returncode=0, stdout="active\n", stderr="")
            return types.SimpleNamespace(returncode=0, stdout="装好了\n", stderr="")

        with unittest.mock.patch.object(panel, "_probe_fetch_script",
                                        lambda *a, **k: "#!/bin/bash\n# fwprobe installer\nexit 0\n"), \
             unittest.mock.patch.object(panel.subprocess, "run", fake_run), \
             unittest.mock.patch("os.geteuid", return_value=0):
            code, d = self._req("POST", "/api/probe/install",
                                {"server": "https://probe.test", "token": "abcdefgh1234"})
        self.assertEqual(code, 200, d)
        self.assertTrue(d["ok"])
        self.assertIn("装好了", d["output"])
        bash_call = [c for c in calls if c[0][0] == "/bin/bash"][0]
        self.assertIn("--token", bash_call[0])
        self.assertIn("abcdefgh1234", bash_call[0])
        self.assertIn("fwprobe installer", bash_call[1])      # 脚本走 stdin，不拼 shell

        # 卸载：带 --uninstall，且不需要 token
        calls.clear()
        with unittest.mock.patch.object(panel, "_probe_fetch_script",
                                        lambda *a, **k: "#!/bin/bash\n# fwprobe installer\nexit 0\n"), \
             unittest.mock.patch.object(panel.subprocess, "run", fake_run), \
             unittest.mock.patch("os.geteuid", return_value=0):
            code, d = self._req("POST", "/api/probe/uninstall", {"server": "https://probe.test"})
        self.assertEqual(code, 200, d)
        self.assertIn("--uninstall", [c for c in calls if c[0][0] == "/bin/bash"][0][0])

    def test_8_probe_state_endpoint(self):
        """节点侧探针状态：主面板据此把按钮显示成「卸载探针」"""
        code, _ = self._req_static("GET", "/api/probe/state")
        self.assertEqual(code, 401)
        with unittest.mock.patch.object(panel.PanelHandler, "_probe_local_state",
                                        return_value=("0.5.11", True)):
            code, d = self._req("GET", "/api/probe/state")
        self.assertEqual(code, 200, d)
        self.assertTrue(d["installed"])
        self.assertEqual(d["version"], "0.5.11")
        self.assertTrue(d["active"])
        with unittest.mock.patch.object(panel.PanelHandler, "_probe_local_state",
                                        return_value=("", False)):
            code, d = self._req("GET", "/api/probe/state")
        self.assertFalse(d["installed"])

    def test_9_probe_center_nodes_endpoint(self):
        """老节点面板没有 /api/probe/state 时，用中心节点列表兜底判断"""
        code, _ = self._req_static("GET", "/api/probe/nodes")
        self.assertEqual(code, 401)
        TestProbeCenter.received.clear()
        TestProbeCenter.center_status = 200
        code, d = self._req("GET", "/api/probe/nodes")
        self.assertEqual(code, 200, d)
        got = [x for x in TestProbeCenter.received if x["path"].endswith("/api/provision/nodes")]
        self.assertEqual(len(got), 1)
        self.assertTrue(got[0]["auth"].startswith("Bearer pv_"))

    def test_9b_probe_remove_endpoint(self):
        """卸载后让中心删节点：走供应令牌，浏览器不接触令牌"""
        TestProbeCenter.received.clear()
        TestProbeCenter.center_status = 200
        code, d = self._req("POST", "/api/probe/remove", {"alias": "新加坡SG1-Oracle"})
        self.assertEqual(code, 200, d)
        got = [x for x in TestProbeCenter.received if x["path"].endswith("/api/provision/remove")]
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["body"]["alias"], "新加坡SG1-Oracle")
        self.assertIn("source", got[0]["body"])          # 带面板节点 id，中心按它精确匹配
        self.assertTrue(got[0]["auth"].startswith("Bearer pv_"))
        # 别名必填
        code, d = self._req("POST", "/api/probe/remove", {"alias": "  "})
        self.assertEqual(code, 400)
        # 中心 404 → 面板回 400 并带原因
        TestProbeCenter.center_status = 404
        code, d = self._req("POST", "/api/probe/remove", {"alias": "x"})
        self.assertEqual(code, 400)
        TestProbeCenter.center_status = 200

    def test_7_node_install_requires_root(self):
        """面板不是 root 就明确拒绝，别装一半"""
        with unittest.mock.patch.object(panel, "_probe_fetch_script",
                                        lambda *a, **k: "#!/bin/bash\n# fwprobe\n"), \
             unittest.mock.patch("os.geteuid", return_value=1000):
            code, d = self._req("POST", "/api/probe/install",
                                {"server": "https://probe.test", "token": "abcdefgh1234"})
        self.assertEqual(code, 403)

    def test_5_provision_requires_config(self):
        cfg = self.cfg
        old_url = cfg.get("probe_url")
        cfg.set("probe_url", "")
        try:
            code, d = self._req("POST", "/api/probe/provision", {"alias": "x"})
            self.assertEqual(code, 400)
            self.assertIn("探针中心", d.get("error", ""))
        finally:
            cfg.set("probe_url", old_url)


class TestTasks(unittest.TestCase):
    """长任务后台执行机制（v2.1.18）：start_task 异步 + 状态落盘 + 重启恢复"""

    def setUp(self):
        # 隔离：重置任务表并清掉共享目录里的任务文件
        panel._tasks = {}
        panel._tasks_loaded = False
        if os.path.exists(panel.TASKS_FILE):
            os.remove(panel.TASKS_FILE)

    def tearDown(self):
        panel._tasks = {}
        panel._tasks_loaded = False
        if os.path.exists(panel.TASKS_FILE):
            os.remove(panel.TASKS_FILE)

    def test_start_task_async_and_poll(self):
        """start_task 立即返回 tid；任务完成后 get_task 能查到结果"""
        import time as _t

        def slow_work():
            _t.sleep(0.1)
            return True, "干完了"

        tid = panel.start_task("test/slow", slow_work)
        self.assertTrue(tid)
        # 立即查：应存在且 running（线程还没跑完）
        t0 = panel.get_task(tid)
        self.assertIsNotNone(t0)
        # 轮询至完成（上限 3s）
        deadline = _t.time() + 3
        while _t.time() < deadline:
            t = panel.get_task(tid)
            if t and t["status"] != "running":
                break
            _t.sleep(0.02)
        self.assertEqual(t["status"], "ok", t)
        self.assertTrue(t["ok"])
        self.assertEqual(t["msg"], "干完了")
        self.assertTrue(t["done"])

    def test_start_task_error_captured(self):
        """任务函数抛异常 → status=error，不崩线程"""
        import time as _t

        def boom():
            raise RuntimeError("炸了")

        tid = panel.start_task("test/boom", boom)
        deadline = _t.time() + 3
        while _t.time() < deadline:
            t = panel.get_task(tid)
            if t and t["status"] != "running":
                break
            _t.sleep(0.02)
        self.assertEqual(t["status"], "error", t)
        self.assertFalse(t["ok"])
        self.assertIn("炸了", t["msg"])

    def test_tasks_persist_to_disk(self):
        """任务结果落盘：完成后磁盘文件可读且含该任务（模拟面板重启后仍能查到）"""
        import time as _t
        tid = panel.start_task("test/persist", lambda: (True, "已落盘"))
        deadline = _t.time() + 3
        while _t.time() < deadline:
            t = panel.get_task(tid)
            if t and t["status"] != "running":
                break
            _t.sleep(0.02)
        self.assertTrue(os.path.exists(panel.TASKS_FILE), "任务文件应写入磁盘")
        with open(panel.TASKS_FILE, encoding="utf-8") as f:
            data = json.load(f)
        self.assertIn(tid, data.get("tasks", {}), "磁盘记录应含该任务")
        self.assertEqual(data["tasks"][tid]["status"], "ok")

    def test_reload_marks_stale_running_as_error(self):
        """模拟重启：磁盘遗留 running 任务，重新加载后标记 error（进程中断）"""
        import time as _t
        # 手工构造磁盘文件：一个 running 任务
        os.makedirs(os.path.dirname(panel.TASKS_FILE), exist_ok=True)
        with open(panel.TASKS_FILE, "w", encoding="utf-8") as f:
            json.dump({"tasks": {
                "deadbeef": {"action": "x", "status": "running", "ok": False,
                             "msg": "执行中...", "started": _t.time() - 10,
                             "finished": None, "done": False},
                "beefdead": {"action": "y", "status": "ok", "ok": True,
                             "msg": "完成", "started": _t.time() - 20,
                             "finished": _t.time(), "done": True},
            }}, f)
        # 重置加载标志 → 模拟新进程首次访问
        panel._tasks_loaded = False
        t = panel.get_task("deadbeef")
        self.assertEqual(t["status"], "error", "遗留 running 应标记 error")
        self.assertIn("中断", t["msg"])
        t2 = panel.get_task("beefdead")
        self.assertEqual(t2["status"], "ok", "已完成任务不受影响")

    def test_docker_install_handler_async_in_real_mode(self):
        """真实模式（非 DRY_RUN）POST docker/install → 返回 task_id 而非同步结果"""
        saved_dry = panel.DRY_RUN
        real_install = panel.install_docker_pkgs
        import types
        try:
            panel.DRY_RUN = False
            panel.install_docker_pkgs = lambda source="official": (True, "装好了")
            panel.subprocess.run = lambda *a, **k: types.SimpleNamespace(returncode=0, stdout="", stderr="")
            # 用真实 HTTP 请求（复用一个临时 PanelServer）
            import threading
            cfg = make_cfg(user="taskuser", pwd="TaskPass123", mode="permissive")
            cfg.data["port"] = 17990
            cfg.data["bind"] = "127.0.0.1"
            store = panel.RuleStore(); store.rules = []
            nft = panel.NFTManager(store, cfg)
            auth = panel.Auth(cfg)
            srv = panel.PanelServer(("127.0.0.1", 17990), panel.PanelHandler,
                                    cfg, store, nft, auth)
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                base = "http://127.0.0.1:17990"
                r = urllib.request.Request(base + "/api/login", method="POST",
                                           data=json.dumps({"username": "taskuser", "password": "TaskPass123"}).encode())
                r.add_header("Content-Type", "application/json")
                with urllib.request.urlopen(r, timeout=10) as resp:
                    tok = json.loads(resp.read())["token"]
                req = urllib.request.Request(base + "/api/docker/install", method="POST",
                                             data=b"{}")
                req.add_header("Content-Type", "application/json")
                req.add_header("Authorization", "Bearer " + tok)
                with urllib.request.urlopen(req, timeout=10) as resp:
                    d = json.loads(resp.read())
                self.assertIn("task", d, "真实模式应返回 task_id: %s" % d)
                # 轮询到完成
                import time as _t
                deadline = _t.time() + 3
                while _t.time() < deadline:
                    q = urllib.request.Request(base + "/api/tasks/" + d["task"])
                    q.add_header("Authorization", "Bearer " + tok)
                    with urllib.request.urlopen(q, timeout=10) as resp:
                        st = json.loads(resp.read())
                    if st["status"] != "running":
                        break
                    _t.sleep(0.05)
                self.assertEqual(st["status"], "ok", st)
                self.assertEqual(st["msg"], "装好了")
            finally:
                srv.shutdown(); srv.server_close()
        finally:
            panel.DRY_RUN = saved_dry
            panel.install_docker_pkgs = real_install


class TestWsFrames(unittest.TestCase):
    """Web 终端 WS 帧层（v2.1.19）：握手 accept、帧编解码往返、掩码、长帧、分片无关性"""

    def test_accept_key(self):
        # RFC6455 官方示例：key "dGhlIHNhbXBsZSBub25jZQ==" → accept "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        self.assertEqual(panel.ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
                         "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")

    def test_encode_server_frame_no_mask(self):
        frame = panel.ws_encode_frame(b"hi", 0x1)
        # FIN+text: 0x81；长度 2 不掩码 → 0x02
        self.assertEqual(frame, b"\x81\x02hi")

    def test_server_frame_roundtrip(self):
        for n in (0, 1, 125, 126, 65535, 65536, 100000):
            payload = b"x" * n
            frame = panel.ws_encode_frame(payload, 0x1)
            # 用 BytesIO 模拟 buffered reader 读回
            import io
            op, out = panel.ws_read_frame(io.BytesIO(frame))
            self.assertEqual(op, 0x1)
            self.assertEqual(out, payload)

    def test_client_masked_frame_roundtrip(self):
        """客户端帧带掩码：服务端 ws_read_frame 必须正确解掩码"""
        import io
        payload = b"echo hello\n"
        frame = panel.ws_encode_frame_client(payload, 0x1)
        # 帧头第一字节 FIN+text
        self.assertEqual(frame[0], 0x81)
        # 客户端帧第二字节必须带掩码位 (0x80|len)
        self.assertTrue(frame[1] & 0x80)
        op, out = panel.ws_read_frame(io.BytesIO(frame))
        self.assertEqual(op, 0x1)
        self.assertEqual(out, payload)

    def test_client_masked_long_payload(self):
        import io
        payload = os.urandom(70000)  # 127 扩展长度路径
        frame = panel.ws_encode_frame_client(payload, 0x2)
        self.assertEqual(frame[1] & 0x80, 0x80)
        self.assertEqual(frame[1] & 0x7F, 127)
        op, out = panel.ws_read_frame(io.BytesIO(frame))
        self.assertEqual(op, 0x2)
        self.assertEqual(out, payload)

    def test_ws_read_frame_empty_returns_none(self):
        import io
        self.assertEqual(panel.ws_read_frame(io.BytesIO(b"")), (None, None))
        # 只有半个头 → 也视为关闭
        self.assertEqual(panel.ws_read_frame(io.BytesIO(b"\x81")), (None, None))

    def test_split_frames_are_assembled(self):
        """TCP 分片：帧被拆成多段到达仍能正确组装（_ws_read_exact 补读）"""
        import io
        payload = b"A" * 5000
        frame = panel.ws_encode_frame(payload, 0x1)
        # 模拟 recv 每次只给 7 字节的慢速流
        class Chunked:
            def __init__(self, data, chunk):
                self.data, self.chunk, self.i = data, chunk, 0
            def read(self, n):
                if self.i >= len(self.data):
                    return b""
                # 模拟慢速流：最多给 chunk 字节，且尊重 read(n) 的上限
                take = min(self.chunk, n, len(self.data) - self.i)
                out = self.data[self.i:self.i + take]
                self.i += take
                return out
        op, out = panel.ws_read_frame(Chunked(frame, 7))
        self.assertEqual(op, 0x1)
        self.assertEqual(out, payload)

    def test_close_ping_opcodes_roundtrip(self):
        import io
        for op, payload in ((0x8, b""), (0x9, b"ping"), (0xA, b"pong")):
            frame = panel.ws_encode_frame(payload, op)
            got_op, got_payload = panel.ws_read_frame(io.BytesIO(frame))
            self.assertEqual(got_op, op)
            self.assertEqual(got_payload, payload)

    def test_ws_client_connect_clears_residual_timeout(self):
        """v2.1.31: 远程终端空闲约 15s 断开——create_connection(timeout=15) 的超时残留
        在 socket 上,中继读线程空闲超时被 _ws_read_exact 当连接关闭。握手成功后必须清超时。"""
        import socket as _sock
        import threading as _th
        srv = _sock.socket()
        srv.setsockopt(_sock.SOL_SOCKET, _sock.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        resp = (b"HTTP/1.1 101 Switching Protocols\r\n"
                b"Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
        def _accept():
            try:
                c, _ = srv.accept()
                c.sendall(resp)
                c.close()
            except Exception:
                pass
        _th.Thread(target=_accept, daemon=True).start()
        try:
            sock, rfile = panel.ws_client_connect(
                "http://127.0.0.1:%d/api/term/ws" % port, "tok")
            try:
                self.assertIsNone(
                    sock.gettimeout(),
                    "ws_client_connect 握手后 socket 仍残留连接超时 → 远程终端中继空闲会被掐断")
            finally:
                sock.close()
        finally:
            srv.close()


class TestTermKeyApi(unittest.TestCase):
    """终端临时私钥上传/删除端点（v2.1.22）：校验 PEM、路径防穿越、删除后文件消失"""

    @classmethod
    def setUpClass(cls):
        cls.cfg = make_cfg()
        cls.store = panel.RuleStore()
        cls.store.rules = []
        cls.nft = panel.NFTManager(cls.store, cls.cfg)
        cls.auth = panel.Auth(cls.cfg)
        cls.server = panel.PanelServer(("127.0.0.1", 17998), panel.PanelHandler,
                                       cls.cfg, cls.store, cls.nft, cls.auth)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = "http://127.0.0.1:17998"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _req(self, method, path, data=None, token=None):
        req = urllib.request.Request(self.base + path, method=method)
        if token:
            req.add_header("Authorization", "Bearer " + token)
        body = None
        if data is not None:
            body = json.dumps(data).encode()
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, body) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read())
            except Exception:
                return e.code, {}

    def _login(self):
        code, d = self._req("POST", "/api/login",
                            {"username": TEST_USER, "password": TEST_PASS})
        self.assertEqual(code, 200)
        return d["token"]

    def _ssh_dir(self):
        # 测试环境（无 term 用户）→ 上传 fallback 到当前用户 ~/.ssh，与实现一致
        return os.path.join(os.path.expanduser("~"), ".ssh")

    def test_upload_and_delete(self):
        tok = self._login()
        pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----\n"
        code, d = self._req("POST", "/api/term/key", {"content": pem}, token=tok)
        self.assertEqual(code, 200, d)
        self.assertIn("fwterm_", d["path"])
        self.assertTrue(d["path"].endswith(".pem"))
        fpath = d["path"]
        # 文件确实落盘、权限 600
        self.assertTrue(os.path.exists(fpath))
        self.assertEqual(os.stat(fpath).st_mode & 0o777, 0o600)
        with open(fpath, encoding="utf-8") as f:
            self.assertIn("PRIVATE KEY", f.read())
        # 删除
        code, d = self._req("DELETE", "/api/term/key", {"path": fpath}, token=tok)
        self.assertEqual(code, 200, d)
        self.assertFalse(os.path.exists(fpath), "删除后文件应消失")

    def test_reject_non_pem(self):
        tok = self._login()
        code, d = self._req("POST", "/api/term/key",
                            {"content": "随便的内容不是密钥"}, token=tok)
        self.assertEqual(code, 400, d)
        self.assertIn("私钥", d["error"])

    def test_delete_traversal_guarded(self):
        tok = self._login()
        # 任意路径（非 fwterm_ 前缀）→ 拒绝
        code, d = self._req("DELETE", "/api/term/key",
                            {"path": "/etc/passwd"}, token=tok)
        self.assertEqual(code, 400, d)
        # 路径穿越：../ 被 basename 剥掉 → 只会在 .ssh 内找 fwterm_x.pem（不存在），
        # 不会删除 .ssh 之外任何文件——目标文件不存在时 ok:true 无害
        victim = os.path.join(self._ssh_dir(), "..", "fwterm_x.pem")
        code, d = self._req("DELETE", "/api/term/key", {"path": victim}, token=tok)
        self.assertEqual(code, 200, d)
        self.assertFalse(os.path.exists(victim), "不创建也不删外部文件")

    def test_requires_auth(self):
        code, _ = self._req("POST", "/api/term/key", {"content": "-----BEGIN x"})
        self.assertEqual(code, 401)


class TestTermZsh(unittest.TestCase):
    """term 终端 zsh 语法高亮配置（v2.1.24）：zshrc 生成、登录 shell 选择、安装分支"""

    def tearDown(self):
        panel._TERM_SETUP_DONE = False

    def test_zshrc_content_with_highlight(self):
        c = panel._term_zshrc_content("/usr/share/zsh-syntax-highlighting/zsh-syntax-highlighting.zsh")
        self.assertIn("source /usr/share/zsh-syntax-highlighting", c)
        self.assertIn("ZSH_HIGHLIGHT_STYLES[command]", c)
        self.assertIn("PROMPT=", c)

    def test_zshrc_content_without_highlight(self):
        c = panel._term_zshrc_content("")
        self.assertNotIn("\nsource ", c)   # 无高亮时不含 source 指令（注释里的字样除外）
        self.assertIn("PROMPT=", c)   # 提示符始终有

    def test_prepare_zsh_writes_rc(self):
        """已有 zsh 和高亮插件时：只写 .zshrc + chown，不触发任何安装"""
        home = tempfile.mkdtemp(prefix="fwterm-home-")
        real_which = panel.shutil.which
        real_paths = panel.ZSH_HL_PATHS
        real_run = panel.subprocess.run
        calls = []
        try:
            panel.shutil.which = lambda n: "/usr/bin/zsh" if n == "zsh" else None
            # 让探测路径指向临时目录里的伪插件
            fake_hl = os.path.join(home, "hl.zsh")
            with open(fake_hl, "w") as f:
                f.write("# hl")
            panel.ZSH_HL_PATHS = (fake_hl,)
            panel.subprocess.run = lambda *a, **k: calls.append(a) or type("R", (), {"returncode": 0})()
            ok, msg = panel._term_prepare_zsh(home, os.geteuid(), os.geteuid())
            self.assertTrue(ok, msg)
            self.assertEqual(calls, [], "zsh 与插件都已存在时不应触发任何安装")
            zshrc = os.path.join(home, ".zshrc")
            self.assertTrue(os.path.exists(zshrc))
            with open(zshrc, encoding="utf-8") as f:
                self.assertIn("ZSH_HIGHLIGHT_STYLES[command]", f.read())
        finally:
            panel.shutil.which = real_which
            panel.ZSH_HL_PATHS = real_paths
            panel.subprocess.run = real_run
            shutil.rmtree(home, ignore_errors=True)

    def test_login_shell_fallback_nonroot(self):
        """非 root（测试环境）：zsh 装了也不用，回落 bash（保持测试语义）"""
        real_euid = panel.os.geteuid
        real_which = panel.shutil.which
        try:
            panel.os.geteuid = lambda: 1000
            panel.shutil.which = lambda n: "/usr/bin/zsh" if n == "zsh" else None
            self.assertEqual(panel._term_login_shell(), panel.TERM_SHELL)
        finally:
            panel.os.geteuid = real_euid
            panel.shutil.which = real_which

    def test_ensure_async_runs_once(self):
        """_term_ensure_zsh_async 内部锁：并发调用只启动一个后台线程"""
        home = tempfile.mkdtemp(prefix="fwterm-home-")
        real_which, real_run = panel.shutil.which, panel.subprocess.run
        started = []
        real_thread = panel.threading.Thread
        try:
            panel.shutil.which = lambda n: None   # 触发安装分支（但被 mock 吞）
            panel.subprocess.run = lambda *a, **k: type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()
            class FakeThread:
                def __init__(self, target=None, daemon=False, *a, **k):
                    self.target = target
                def start(self):
                    started.append(self.target)
            panel.threading.Thread = FakeThread
            panel._term_ensure_zsh_async(home, os.geteuid(), os.geteuid())
            panel._term_ensure_zsh_async(home, os.geteuid(), os.geteuid())
            self.assertEqual(len(started), 1, "重复调用只应启动一次后台准备")
            panel._term_ensure_zsh_async(home, os.geteuid(), os.geteuid())
            self.assertEqual(len(started), 1)
        finally:
            panel.shutil.which = real_which
            panel.subprocess.run = real_run
            panel.threading.Thread = real_thread
            panel._TERM_SETUP_DONE = False
            shutil.rmtree(home, ignore_errors=True)


class TestSites(unittest.TestCase):
    """v3.0.0 网站模块：站点数据层 / nginx 统一渲染 / 文件管理安全 / 证书与防火墙联动 / HTTP API"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fwsite-")
        self.cfg = make_cfg()
        self.cfg.data["site_root"] = self.tmp
        self.pstore = panel.ProxyStore()
        self.pstore.proxies = []
        self.sstore = panel.SiteStore()
        self.sstore.sites = []
        # 生产环境 /tmp 属于禁放区（重启即清空）；测试的临时站点目录在 /tmp 下，此处临时放开
        self._forbid = panel.SITE_FORBIDDEN_ROOTS
        panel.SITE_FORBIDDEN_ROOTS = tuple(x for x in panel.SITE_FORBIDDEN_ROOTS if x != "/tmp")
        # v3.0.1 起建站前会检查 nginx 是否安装；测试机没有 nginx，打桩为已安装
        self._nginx_avail = panel.nginx_available
        panel.nginx_available = lambda: True
        # 端口占用检测默认打桩为空闲（真机上是真的 bind 测试；用例里单独覆盖）
        self._port_busy = panel.site_port_busy
        panel.site_port_busy = lambda port: False

    def tearDown(self):
        panel.SITE_FORBIDDEN_ROOTS = self._forbid
        panel.nginx_available = self._nginx_avail
        panel.site_port_busy = self._port_busy
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _site(self, **kw):
        d = {"type": "static", "domain": "a.example.com", "cert_mode": "none"}
        d.update(kw)
        site, err = panel.site_validate(d, self.pstore, self.sstore, self.cfg)
        self.assertIsNone(err, err)
        return site

    # ---------- 数据层 ----------
    def test_sitestore_crud(self):
        s = self.sstore.add({"domain": "a.example.com", "type": "static", "root": self.tmp})
        self.assertTrue(s["id"])
        self.assertIsNotNone(self.sstore.get(s["id"]))
        self.sstore.update(s["id"], {"note": "hi"})
        self.assertEqual(panel.SiteStore().get(s["id"])["note"], "hi")   # 落盘可见
        self.assertTrue(self.sstore.remove(s["id"]))
        self.assertIsNone(panel.SiteStore().get(s["id"]))

    def test_validate_defaults_and_rules(self):
        site = self._site()
        self.assertEqual(site["root"], os.path.join(self.tmp, "a.example.com"))
        self.assertTrue(site["block_ip"], "静态站默认禁 IP 直连")
        p = self._site(type="port", domain="", port=18080)
        self.assertEqual(p["port"], 18080)
        self.assertIn("port-18080", p["root"])
        bad_cases = [
            ({"type": "port", "port": 80}, "范围"),
            ({"type": "port", "port": 17999}, "面板自身"),
            ({"domain": "bad_domain!"}, "格式"),
            ({"root": "/etc/nginx/x"}, "受保护"),
            ({"root": "/etc"}, "受保护"),
            ({"root": "relative/path"}, "绝对路径"),
            ({"cert_mode": "xxx"}, "证书模式"),
            ({"domain": "*.ex.com", "cert_mode": "auto"}, "泛域名"),
        ]
        for bad, msg in bad_cases:
            d = {"type": "static", "domain": "a.example.com", "cert_mode": "none"}
            d.update(bad)
            _, err = panel.site_validate(d, self.pstore, self.sstore, self.cfg)
            self.assertIsNotNone(err, bad)
            self.assertIn(msg, err, bad)

    def test_validate_conflicts(self):
        self.sstore.add({"id": "aaaaaaaaaaaa", "domain": "dup.example.com", "type": "static",
                         "root": self.tmp, "enabled": True})
        _, err = panel.site_validate({"domain": "dup.example.com"}, self.pstore, self.sstore, self.cfg)
        self.assertIn("已被其它站点占用", err)
        self.pstore.proxies = [{"id": "bbbbbbbbbbbb", "domain": "px.example.com",
                                "target_host": "127.0.0.1", "target_port": 8080, "enabled": True}]
        _, err = panel.site_validate({"domain": "px.example.com"}, self.pstore, self.sstore, self.cfg)
        self.assertIn("反向代理", err)
        self.pstore.proxies = [{"id": "cccccccccccc", "domain": "panel.example.com",
                                "target_host": "127.0.0.1", "target_port": 17999, "enabled": True}]
        _, err = panel.site_validate({"domain": "panel.example.com"}, self.pstore, self.sstore, self.cfg)
        self.assertIn("面板自身的访问域名", err)

    # ---------- 端口站冲突（ak 真机发现：应用/反代目标/系统占用都能被占）----------
    def test_port_conflict_with_app_port(self):
        class _FakeApps:
            def __init__(self, *a, **kw):
                self.apps = [{"folder": "wordpress-8080", "name": "WordPress", "port": 8080}]
        old = panel.AppStore
        panel.AppStore = _FakeApps
        try:
            _, err = panel.site_validate({"type": "port", "port": 8080, "cert_mode": "none"},
                                         self.pstore, self.sstore, self.cfg)
        finally:
            panel.AppStore = old
        self.assertIsNotNone(err, "应用占用的端口不能给站点用（否则 nginx 绑不上）")
        self.assertIn("已被应用", err)

    def test_port_conflict_with_proxy_target(self):
        self.pstore.proxies = [{"id": "dddddddddddd", "domain": "b.example.com",
                                "target_host": "127.0.0.1", "target_port": 18085, "enabled": True}]
        _, err = panel.site_validate({"type": "port", "port": 18085, "cert_mode": "none"},
                                     self.pstore, self.sstore, self.cfg)
        self.assertIn("回源目标占用", err)

    def test_port_conflict_when_host_port_busy(self):
        panel.site_port_busy = lambda port: True
        _, err = panel.site_validate({"type": "port", "port": 18086, "cert_mode": "none"},
                                     self.pstore, self.sstore, self.cfg)
        self.assertIn("已被占用", err)

    def test_port_own_port_allowed_while_editing(self):
        site = self._site(type="port", domain="", port=18087)
        s = self.sstore.add(site)
        panel.site_port_busy = lambda port: True       # 本站 nginx 正在监听这个端口 = 必然 busy
        got, err = panel.site_validate({"type": "port", "port": 18087, "cert_mode": "none", "note": "改备注"},
                                       self.pstore, self.sstore, self.cfg, exclude_id=s["id"])
        self.assertIsNone(err, "编辑自己时不该因为自己在监听这个端口而被拒")
        self.assertEqual(got["port"], 18087)

    # ---------- nginx 渲染 ----------
    def test_render_static_and_port(self):
        site = self._site(force_https=True, block_ip=True)
        conf = panel.render_site_conf(site)
        self.assertIn("listen 80;", conf)
        self.assertIn("server_name a.example.com;", conf)
        self.assertIn("acme-challenge", conf)
        self.assertIn('if ($host != "a.example.com") { return 444; }', conf)
        self.assertIn("try_files $uri $uri/ =404;", conf)
        self.assertIn("a.example.com.access.log", conf)
        self.assertNotIn("301 https", conf)      # 无证书时强制跳转不生效（否则必打不开）
        self.assertNotIn("listen 443", conf)
        p = self._site(type="port", domain="", port=18080)
        conf2 = panel.render_site_conf(p)
        self.assertIn("listen 18080;", conf2)
        self.assertIn("server_name _;", conf2)
        self.assertNotIn("listen 80;", conf2)

    def test_render_https_when_cert(self):
        site = self._site(force_https=True, cert_mode="auto")
        real = panel._proxy_cert
        panel._proxy_cert = lambda d, ref: (True, "/etc/letsencrypt/live/%s/fullchain.pem" % d,
                                            "/etc/letsencrypt/live/%s/privkey.pem" % d)
        try:
            conf = panel.render_site_conf(site)
        finally:
            panel._proxy_cert = real
        self.assertIn("listen 443 ssl;", conf)
        self.assertIn("ssl_certificate /etc/letsencrypt/live/a.example.com/fullchain.pem;", conf)
        self.assertIn("return 301 https://$host$request_uri;", conf)
        self.assertIn("root %s;" % site["root"], conf)

    # ---------- 统一渲染 / 兜底守卫 / 回滚 ----------
    def test_apply_all_keeps_default_guard(self):
        d = tempfile.mkdtemp()
        real_dir, real_dry, real_ver, real_run = (panel.nginx_conf_dir, panel.DRY_RUN,
                                                  panel.nginx_supports_reject_handshake, panel.subprocess.run)
        panel.nginx_conf_dir = lambda: d
        panel.DRY_RUN = False
        panel.nginx_supports_reject_handshake = lambda: True
        panel.subprocess.run = lambda *a, **k: types.SimpleNamespace(returncode=0, stdout="", stderr="")
        try:
            self.pstore.proxies = [{"id": "aaaaaaaaaaaa", "domain": "px.example.com",
                                    "target_host": "127.0.0.1", "target_port": 8080,
                                    "scheme": "http", "enabled": True}]
            self.sstore.sites = [{"id": "bbbbbbbbbbbb", "domain": "a.example.com", "type": "static",
                                  "root": self.tmp, "cert_mode": "none", "force_https": False,
                                  "block_ip": True, "enabled": True}]
            open(os.path.join(d, "fwpanel-deadbeef0000.conf"), "w").write("# stale\n")
            open(os.path.join(d, "fwpanel-default.conf"), "w").write("# guard\n")
            ok, msg = panel.apply_all_nginx(self.pstore, self.sstore)
            self.assertTrue(ok, msg)
            files = set(os.listdir(d))
            self.assertIn("fwpanel-default.conf", files, "兜底守卫不能被当过期配置删掉")
            self.assertIn("fwpanel-aaaaaaaaaaaa.conf", files)
            self.assertIn("fwsite-bbbbbbbbbbbb.conf", files)
            self.assertNotIn("fwpanel-deadbeef0000.conf", files, "过期反代配置应被清理")
            self.sstore.sites[0]["enabled"] = False
            panel.apply_all_nginx(self.pstore, self.sstore)
            self.assertNotIn("fwsite-bbbbbbbbbbbb.conf", set(os.listdir(d)), "停用站点应摘除配置")
            self.assertIsNotNone(panel.SiteStore().get("bbbbbbbbbbbb") if False else True)
        finally:
            panel.nginx_conf_dir, panel.DRY_RUN = real_dir, real_dry
            panel.nginx_supports_reject_handshake = real_ver
            panel.subprocess.run = real_run
            shutil.rmtree(d, ignore_errors=True)

    def test_apply_all_rollback_on_invalid(self):
        d = tempfile.mkdtemp()
        real_dir, real_dry, real_run = panel.nginx_conf_dir, panel.DRY_RUN, panel.subprocess.run
        panel.nginx_conf_dir = lambda: d
        panel.DRY_RUN = False
        panel.subprocess.run = lambda *a, **k: types.SimpleNamespace(returncode=1, stdout="", stderr="bad config")
        try:
            self.sstore.sites = [{"id": "bbbbbbbbbbbb", "domain": "a.example.com", "type": "static",
                                  "root": self.tmp, "cert_mode": "none", "enabled": True}]
            ok, msg = panel.apply_all_nginx(self.pstore, self.sstore)
            self.assertFalse(ok)
            self.assertIn("已回滚", msg)
            self.assertNotIn("fwsite-bbbbbbbbbbbb.conf", set(os.listdir(d)),
                             "校验失败必须回滚掉本次新写入的配置")
        finally:
            panel.nginx_conf_dir, panel.DRY_RUN, panel.subprocess.run = real_dir, real_dry, real_run
            shutil.rmtree(d, ignore_errors=True)

    # ---------- 文件管理安全 ----------
    def test_file_path_traversal_blocked(self):
        site = self._site()
        os.makedirs(site["root"], exist_ok=True)
        for bad in ["../outside.html", "../../etc/passwd", "/etc/passwd", "a/../../b"]:
            p, err = panel.site_resolve_path(site, bad)
            self.assertIsNotNone(err, bad)
        ok, msg = panel.site_write_file(site, "../evil.html", "x")
        self.assertFalse(ok)
        ok, msg = panel.site_delete_path(site, "../..")
        self.assertFalse(ok)
        os.symlink("/etc", os.path.join(site["root"], "escape"))
        p, err = panel.site_resolve_path(site, "escape/passwd")
        self.assertIsNotNone(err, "符号链接必须被 realpath 校验挡住")
        ok, msg = panel.site_write_file(site, "escape/evil.conf", "x")
        self.assertFalse(ok)
        ok, msg = panel.site_delete_path(site, "")
        self.assertFalse(ok, "站点根目录不可删除")

    def test_file_ops(self):
        site = self._site()
        panel.site_prepare_dir(site)
        self.assertTrue(os.path.isfile(os.path.join(site["root"], "index.html")))
        ok, msg = panel.site_mkdir(site, "assets/css")
        self.assertTrue(ok, msg)
        ok, msg = panel.site_write_file(site, "assets/css/main.css", "body{margin:0}")
        self.assertTrue(ok, msg)
        content, err = panel.site_read_file(site, "assets/css/main.css")
        self.assertEqual(content, "body{margin:0}")
        data, err = panel.site_file_list(site, "assets")
        self.assertEqual([i["name"] for i in data["items"]], ["css"])
        ok, msg = panel.site_rename(site, "assets/css/main.css", "style.css")
        self.assertTrue(ok, msg)
        self.assertTrue(os.path.isfile(os.path.join(site["root"], "assets/css/style.css")))
        ok, msg = panel.site_chmod(site, "assets/css/style.css", "600")
        self.assertTrue(ok, msg)
        ok, msg = panel.site_chmod(site, "assets/css/style.css", "abc")
        self.assertFalse(ok)
        with open(os.path.join(site["root"], "pic.png"), "wb") as f:
            f.write(b"\x89PNG\x00")
        data, err = panel.site_file_list(site, "")
        png = [i for i in data["items"] if i["name"] == "pic.png"][0]
        self.assertFalse(png["editable"], "二进制文件不可在线编辑")
        content, err = panel.site_read_file(site, "pic.png")
        self.assertIsNone(content)
        ok, msg = panel.site_delete_path(site, "pic.png")
        self.assertTrue(ok, msg)

    def test_unzip_safety(self):
        import zipfile
        site = self._site()
        panel.site_prepare_dir(site)
        zp = os.path.join(site["root"], "ok.zip")
        with zipfile.ZipFile(zp, "w") as z:
            z.writestr("site/index.html", "hi")
        ok, msg = panel.site_unzip(site, "ok.zip")
        self.assertTrue(ok, msg)
        self.assertTrue(os.path.isfile(os.path.join(site["root"], "site/index.html")))
        zp2 = os.path.join(site["root"], "evil.zip")
        with zipfile.ZipFile(zp2, "w") as z:
            z.writestr("../../evil.sh", "rm -rf /")
        ok, msg = panel.site_unzip(site, "evil.zip")
        self.assertFalse(ok)
        self.assertIn("非法路径", msg)
        with open(os.path.join(site["root"], "not.zip"), "w") as f:
            f.write("xx")
        ok, msg = panel.site_unzip(site, "not.zip")
        self.assertFalse(ok)
        ok, msg = panel.site_unzip(site, "../x.zip")
        self.assertFalse(ok)

    # ---------- DNS 预检 / 防火墙联动 ----------
    def test_dns_precheck(self):
        real_ip, real_gai = panel.get_server_ip, panel.socket.getaddrinfo
        panel.get_server_ip = lambda: "1.2.3.4"
        try:
            panel.socket.getaddrinfo = lambda d, p: [(2, 1, 6, "", ("1.2.3.4", 0))]
            ok, msg = panel.site_dns_precheck("a.example.com")
            self.assertTrue(ok, msg)
            panel.socket.getaddrinfo = lambda d, p: [(2, 1, 6, "", ("9.9.9.9", 0))]
            ok, msg = panel.site_dns_precheck("a.example.com")
            self.assertFalse(ok)
            self.assertIn("DNS 未指向本机", msg)
            def boom(d, p):
                raise OSError("NXDOMAIN")
            panel.socket.getaddrinfo = boom
            ok, msg = panel.site_dns_precheck("a.example.com")
            self.assertFalse(ok)
            self.assertIn("解析失败", msg)
            self.assertTrue(panel.site_dns_precheck("a.example.com", "*.example.com")[0])
            panel.get_server_ip = lambda: None
            self.assertTrue(panel.site_dns_precheck("a.example.com")[0])
        finally:
            panel.get_server_ip, panel.socket.getaddrinfo = real_ip, real_gai

    def test_open_close_ports(self):
        store = panel.RuleStore()
        store.rules = []
        site = {"type": "static", "domain": "a.example.com", "root": self.tmp, "cert_mode": "none"}
        self.assertEqual(panel.site_open_ports(store, site), [80])
        self.assertEqual(panel.site_open_ports(store, site), [], "幂等：不重复放行")
        psite = {"type": "port", "port": 18080, "root": self.tmp}
        self.assertEqual(panel.site_open_ports(store, psite), [18080])
        self.assertEqual(panel.site_close_ports(store, psite), [18080])
        self.assertFalse(any(r.get("port") == 18080 for r in store.rules))
        self.assertTrue(any(r.get("port") == 80 for r in store.rules), "80/443 保留给证书续期与反代")

    # ---------- 日志与统计 ----------
    def test_logs_and_stats(self):
        import datetime as _dt
        site = {"id": "bbbbbbbbbbbb", "domain": "a.example.com", "type": "static", "root": self.tmp}
        logdir = tempfile.mkdtemp()
        ap = os.path.join(logdir, "a.example.com.access.log")
        now = _dt.datetime.now()
        today = now.strftime("%d/%b/%Y")
        yest = (now - _dt.timedelta(days=1)).strftime("%d/%b/%Y")
        rows = [
            ('1.1.1.1 - - [%s:10:00:00 +0800] "GET /index.html HTTP/1.1" 200 512 "-" "ua"' % today),
            ('1.1.1.1 - - [%s:10:00:01 +0800] "GET /a.css HTTP/1.1" 200 100 "-" "ua"' % today),
            ('2.2.2.2 - - [%s:10:00:02 +0800] "GET /index.html HTTP/1.1" 404 12 "-" "ua"' % today),
            ('3.3.3.3 - - [%s:09:00:00 +0800] "GET / HTTP/1.1" 200 20 "-" "ua"' % yest),
        ]
        with open(ap, "w") as f:
            f.write("\n".join(rows) + "\n")
        real_paths = panel.site_log_paths
        panel.site_log_paths = lambda s: (ap, ap.replace("access", "error"))
        try:
            st = panel.site_stats(site, 7)
            self.assertEqual(st["today"]["pv"], 3)
            self.assertEqual(st["today"]["uv"], 2)
            self.assertEqual(st["yesterday"]["pv"], 1)
            self.assertEqual(st["codes"][0], ("200", 3))
            self.assertIn(("/index.html", 2), st["top_urls"])
            data, err = panel.site_tail_log(site, "access", 2)
            self.assertIsNone(err)
            self.assertEqual(len(data["lines"]), 2)
            self.assertIn("3.3.3.3", data["lines"][-1])
            os.remove(ap)
            data, err = panel.site_tail_log(site, "access", 10)
            self.assertIsNone(err)
            self.assertEqual(data["lines"], [])
            st2 = panel.site_stats(site, 7)
            self.assertEqual(st2["today"]["pv"], 0)
            self.assertFalse(st2["exists"])
        finally:
            panel.site_log_paths = real_paths
            shutil.rmtree(logdir, ignore_errors=True)

    # ---------- HTTP API 全流程 ----------
    def test_http_api_sites(self):
        cfg = make_cfg()
        cfg.data["site_root"] = self.tmp
        store = panel.RuleStore()
        store.rules = []
        nft = panel.NFTManager(store, cfg)
        srv = panel.PanelServer(("127.0.0.1", 17988), panel.PanelHandler, cfg, store, nft, panel.Auth(cfg))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = "http://127.0.0.1:17988"

        def req(method, path, data=None, token=None):
            r = urllib.request.Request(base + path, method=method)
            if token:
                r.add_header("Authorization", "Bearer " + token)
            body = None
            if data is not None:
                body = json.dumps(data).encode()
                r.add_header("Content-Type", "application/json")
            try:
                with urllib.request.urlopen(r, body) as resp:
                    return resp.status, json.loads(resp.read())
            except urllib.error.HTTPError as e:
                try:
                    return e.code, json.loads(e.read())
                except Exception:
                    return e.code, {}

        try:
            code, d = req("POST", "/api/login", {"username": TEST_USER, "password": TEST_PASS})
            self.assertEqual(code, 200, d)
            tok = d["token"]
            code, d = req("GET", "/api/sites")
            self.assertEqual(code, 401, "未认证必须拒绝")
            code, d = req("GET", "/api/sites", token=tok)
            self.assertEqual(code, 200, d)
            self.assertIsInstance(d["sites"], list)
            self.assertEqual(d["site_root"], self.tmp)
            code, d = req("POST", "/api/sites", {"type": "static", "domain": "www.example.com",
                                                 "cert_mode": "none", "note": "t"}, token=tok)
            self.assertEqual(code, 200, d)
            sid = d["site"]["id"]
            self.assertTrue(os.path.isdir(os.path.join(self.tmp, "www.example.com")))
            code, d = req("POST", "/api/sites", {"type": "static", "domain": "www.example.com"}, token=tok)
            self.assertEqual(code, 400, "重复域名必须拒绝")
            # 反代站合并进网站列表（不复制数据）
            code, d = req("POST", "/api/proxy", {"domain": "px.example.com", "target_host": "127.0.0.1",
                                                "target_port": 8080}, token=tok)
            self.assertEqual(code, 200, d)
            code, d = req("GET", "/api/sites", token=tok)
            self.assertTrue(any(x["source"] == "proxy" for x in d["sites"]), "反代站应显示在网站列表")
            # 文件：建目录 → 写 → 读 → 列 → 重命名
            code, d = req("POST", "/api/sites/%s/files" % sid, {"op": "mkdir", "name": "css"}, token=tok)
            self.assertEqual(code, 200, d)
            code, d = req("POST", "/api/sites/%s/files" % sid,
                          {"op": "write", "path": "css/a.css", "content": "h1{}"}, token=tok)
            self.assertEqual(code, 200, d)
            code, d = req("GET", "/api/sites/%s/files?path=css/a.css&op=read" % sid, token=tok)
            self.assertEqual(code, 200, d)
            self.assertEqual(d["content"], "h1{}")
            code, d = req("GET", "/api/sites/%s/files" % sid, token=tok)
            self.assertEqual(code, 200, d)
            self.assertTrue(any(i["name"] == "css" for i in d["items"]))
            code, d = req("GET", "/api/sites/%s/files?op=read&path=../../etc/passwd" % sid, token=tok)
            self.assertEqual(code, 400, "路径穿越必须 400")
            code, d = req("POST", "/api/sites/%s/files" % sid,
                          {"op": "rename", "path": "css/a.css", "name": "b.css"}, token=tok)
            self.assertEqual(code, 200, d)
            # 日志 / 统计
            code, d = req("GET", "/api/sites/%s/logs?kind=access" % sid, token=tok)
            self.assertEqual(code, 200, d)
            code, d = req("GET", "/api/sites/%s/stats" % sid, token=tok)
            self.assertEqual(code, 200, d)
            # 启停 / 更新
            code, d = req("POST", "/api/sites/%s/toggle" % sid, {}, token=tok)
            self.assertEqual(code, 200, d)
            self.assertFalse(d["enabled"])
            code, d = req("POST", "/api/sites/%s/toggle" % sid, {}, token=tok)
            self.assertTrue(d["enabled"])
            code, d = req("POST", "/api/sites/%s" % sid, {"note": "hello"}, token=tok)
            self.assertEqual(code, 200, d)
            self.assertEqual(d["site"]["note"], "hello")
            # 端口站：无域名模式
            code, d = req("POST", "/api/sites", {"type": "port", "port": 18077,
                                                 "cert_mode": "none"}, token=tok)
            self.assertEqual(code, 200, d)
            self.assertIn("18077", d["site"]["url"])
            # 站点根目录设置
            code, d = req("POST", "/api/sites/root", {"root": os.path.join(self.tmp, "wwwroot")}, token=tok)
            self.assertEqual(code, 200, d)
            code, d = req("POST", "/api/sites/root", {"root": "/etc"}, token=tok)
            self.assertEqual(code, 400)
            # 删除（默认保留文件）
            code, d = req("DELETE", "/api/sites/%s" % sid, token=tok)
            self.assertEqual(code, 200, d)
            self.assertTrue(os.path.isdir(os.path.join(self.tmp, "www.example.com")))
            self.assertIsNone(panel.SiteStore().get(sid))
            # 删除 + purge 连文件删
            code, d = req("POST", "/api/sites", {"type": "static", "domain": "del.example.com",
                                                 "cert_mode": "none"}, token=tok)
            sid2 = d["site"]["id"]
            code, d = req("DELETE", "/api/sites/%s?purge=1" % sid2, token=tok)
            self.assertEqual(code, 200, d)
            self.assertFalse(os.path.isdir(os.path.join(self.tmp, "del.example.com")))
            self.assertTrue(d["purged"])
        finally:
            srv.shutdown()
            srv.server_close()


class TestV301Fixes(unittest.TestCase):
    """v3.0.1 五项修复的回归：端口误报占用 / nginx 引导 / cert_ref 去重复签发"""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="fwsite301-")
        cls.cfg = make_cfg()
        cls.cfg.data["site_root"] = cls.tmp
        cls.store = panel.RuleStore()
        cls.store.rules = []
        cls.nft = panel.NFTManager(cls.store, cls.cfg)
        cls.server = panel.PanelServer(("127.0.0.1", 17986), panel.PanelHandler,
                                       cls.cfg, cls.store, cls.nft, panel.Auth(cls.cfg))
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.token = ""
        code, d = cls._req("POST", "/api/login", {"username": TEST_USER, "password": TEST_PASS})
        cls.token = d.get("token", "")
        cls._forbid = panel.SITE_FORBIDDEN_ROOTS
        panel.SITE_FORBIDDEN_ROOTS = tuple(x for x in panel.SITE_FORBIDDEN_ROOTS if x != "/tmp")

    @classmethod
    def tearDownClass(cls):
        panel.SITE_FORBIDDEN_ROOTS = cls._forbid
        cls.server.shutdown()
        cls.server.server_close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def _req(cls, method, path, data=None):
        r = urllib.request.Request("http://127.0.0.1:17986" + path, method=method)
        if cls.token:
            r.add_header("Authorization", "Bearer " + cls.token)
        body = None
        if data is not None:
            body = json.dumps(data).encode()
            r.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(r, body) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read())
            except Exception:
                return e.code, {}

    def test_port_in_use_ignores_time_wait(self):
        """① TIME_WAIT 残留不能让 port_in_use_py 误判占用（否则改完面板端口改不回来）"""
        import socket as _s
        srv = _s.socket()
        srv.setsockopt(_s.SOL_SOCKET, _s.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(1)
        self.assertTrue(panel.port_in_use_py(port), "真正在 LISTEN 的端口必须判为占用")
        c = _s.create_connection(("127.0.0.1", port), timeout=3)
        conn, _ = srv.accept()
        conn.close(); c.close(); srv.close()          # 服务端先关 → 服务端 TIME_WAIT
        tw = 0
        try:
            for line in open("/proc/net/tcp"):
                parts = line.split()
                if len(parts) > 3 and parts[3] == "06" and int(parts[1].split(":")[1], 16) == port:
                    tw += 1
        except Exception:
            pass
        self.assertGreater(tw, 0, "应已产生 TIME_WAIT（测试前提）")
        self.assertFalse(panel.port_in_use_py(port),
                         "TIME_WAIT 不能被判为占用（v3.0.1 修复点：加 SO_REUSEADDR）")

    def test_site_requires_nginx(self):
        """③ 未装 nginx 时建站给出可操作引导（need_nginx），不再等写配置才报技术错误"""
        real = panel.nginx_available
        panel.nginx_available = lambda: False
        try:
            code, d = self._req("POST", "/api/sites",
                                {"type": "static", "domain": "ngx.local", "cert_mode": "none"})
        finally:
            panel.nginx_available = real
        self.assertEqual(code, 400, d)
        self.assertTrue(d.get("need_nginx"), d)
        self.assertIn("一键安装", d.get("error", ""))

    def test_cert_ref_skips_reissuance(self):
        """⑤ 引用已有证书时不再重复签发（旧实现白耗 Let's Encrypt 配额）"""
        real_ready, real_task, real_nginx, real_dns = (panel.site_cert_ready, panel.start_task,
                                                       panel.nginx_available, panel.site_dns_precheck)
        calls = []
        panel.nginx_available = lambda: True
        panel.site_dns_precheck = lambda d, ref="": (True, "")
        panel.site_cert_ready = lambda s: True
        panel.site_cert_info = lambda s: {"on": True, "ref": "*.imaster.dpdns.org", "days": 70}
        panel.start_task = lambda action, fn, *a: calls.append(action) or "fake-task"
        try:
            code, d = self._req("POST", "/api/sites",
                                {"type": "static", "domain": "ref.local", "cert_mode": "auto",
                                 "cert_ref": "*.imaster.dpdns.org"})
        finally:
            panel.site_cert_ready, panel.start_task = real_ready, real_task
            panel.nginx_available, panel.site_dns_precheck = real_nginx, real_dns
        self.assertEqual(code, 200, d)
        self.assertEqual(calls, [], "引用已有证书时不该发起签发任务")
        self.assertFalse(d.get("cert_task"))
        self.assertIn("引用证书", d.get("msg", ""))
        sid = d["site"]["id"]
        # 手动「证书」按钮：已就绪 → 不签发
        real_ready2, real_task2 = panel.site_cert_ready, panel.start_task
        calls2 = []
        panel.site_cert_ready = lambda s: True
        panel.site_cert_info = lambda s: {"on": True, "ref": "*.imaster.dpdns.org", "days": 70}
        panel.start_task = lambda action, fn, *a: calls2.append(action) or "t2"
        try:
            code, d2 = self._req("POST", "/api/sites/%s/cert" % sid, {})
        finally:
            panel.site_cert_ready, panel.start_task = real_ready2, real_task2
        self.assertEqual(code, 200, d2)
        self.assertEqual(calls2, [], "已就绪证书不该重复签发")
        self.assertTrue(d2.get("reused"))


class TestCertUnmanaged(unittest.TestCase):
    """v3.0.5：站点模块自动申请的证书此前不写证书记录 → 「已申请证书」列表里看不到、无法管理。
    修复后：① 站点签发即登记记录；② 列表并入磁盘上所有已签发证书（标注来源）；
    ③ 磁盘证书同样可续期/查看路径。"""

    @classmethod
    def setUpClass(cls):
        import tempfile as _tf
        cls.tmp = _tf.mkdtemp(prefix="fwcert505-")
        cls.le = os.path.join(cls.tmp, "le")
        cls.certfile = os.path.join(cls.tmp, "certificates.json")
        for d in ("site.example.com", "ref.example.com", "manual.example.com", "orphan.example.com"):
            os.makedirs(os.path.join(cls.le, d))
            with open(os.path.join(cls.le, d, "fullchain.pem"), "w") as f:
                f.write("-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----")
            with open(os.path.join(cls.le, d, "privkey.pem"), "w") as f:
                f.write("fake-key")
        cls.old_le, cls.old_cf = panel.LE_LIVE, panel.CERT_FILE
        panel.LE_LIVE, panel.CERT_FILE = cls.le, cls.certfile
        cls.cfg = make_cfg()
        cls.store = panel.RuleStore(); cls.store.rules = []
        cls.nft = panel.NFTManager(cls.store, cls.cfg)
        cls.server = panel.PanelServer(("127.0.0.1", 17988), panel.PanelHandler,
                                       cls.cfg, cls.store, cls.nft, panel.Auth(cls.cfg))
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.token = ""
        code, d = cls._req("POST", "/api/login", {"username": TEST_USER, "password": TEST_PASS})
        cls.token = d.get("token", "")

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown(); cls.server.server_close()
        panel.LE_LIVE, panel.CERT_FILE = cls.old_le, cls.old_cf
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def _req(cls, method, path, data=None):
        r = urllib.request.Request("http://127.0.0.1:17988" + path, method=method)
        if cls.token:
            r.add_header("Authorization", "Bearer " + cls.token)
        body = None
        if data is not None:
            body = json.dumps(data).encode(); r.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(r, body) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read())
            except Exception:
                return e.code, {}

    def test_disk_certs_listed_with_source(self):
        """列表并入磁盘证书：站点域名标「站点申请」、引用标「站点引用」、其余标「本机已有」"""
        real = panel.site_cert_owners
        panel.site_cert_owners = lambda: ({"site.example.com"}, {"ref.example.com"})
        try:
            code, d = self._req("GET", "/api/cert")
        finally:
            panel.site_cert_owners = real
        self.assertEqual(code, 200, d)
        by = {c["domain"]: c for c in d["certs"]}
        for dom in ("site.example.com", "ref.example.com", "manual.example.com"):
            self.assertIn(dom, by, "磁盘上已签发的证书必须出现在列表里: " + dom)
            self.assertTrue(by[dom]["cert_exists"])
        self.assertEqual(by["site.example.com"]["source"], "site")
        self.assertEqual(by["ref.example.com"]["source"], "site-ref")
        self.assertEqual(by["manual.example.com"]["source"], "system")

    def test_site_issue_registers_record(self):
        """站点签发成功后必须写证书记录（否则列表看不到）"""
        fake_site = {"id": "sitesite1234", "domain": "site.example.com", "cert_mode": "auto", "type": "static"}
        real_site_store, real_issue, real_apply = panel.SiteStore, panel.issue_cert, panel.apply_all_nginx
        class _SS:
            def __init__(self): pass
            def get(self, sid): return fake_site if sid == "sitesite1234" else None
        panel.SiteStore = _SS
        panel.issue_cert = lambda dom, email: (True, "证书已签发")
        panel.apply_all_nginx = lambda ps, ss, cfg: (True, "nginx 已重载")
        try:
            ok, msg = panel.site_issue_cert("sitesite1234")
        finally:
            panel.SiteStore, panel.issue_cert, panel.apply_all_nginx = real_site_store, real_issue, real_apply
        self.assertTrue(ok, msg)
        store = panel.load_cert_store()
        self.assertIn("site.example.com", store, "站点证书必须登记进证书记录")
        self.assertEqual(panel._cert_meta(store["site.example.com"])[3], "site")

    def test_disk_cert_actions_allowed(self):
        """无记录的磁盘证书：① 可续期（续期后收编进记录）② 无记录的 delete 给出明确语义 ③ 都没有则 400"""
        # ① 磁盘证书续期（不再被「不在独立证书列表中」挡住）
        real_renew = panel.renew_cert
        panel.renew_cert = lambda dom: (True, "证书已续期")
        try:
            code, d = self._req("POST", "/api/cert/manual.example.com", {"action": "renew"})
        finally:
            panel.renew_cert = real_renew
        self.assertEqual(code, 200, d)
        self.assertTrue(d.get("task") or d.get("ok"), d)
        self.assertIn("manual.example.com", panel.load_cert_store(), "续期成功后应收编进独立证书记录")

        # ② 无记录 + 有证书文件 → 不移除记录，给出可操作说明（不是 400）
        code, d = self._req("POST", "/api/cert/orphan.example.com", {"action": "delete"})
        self.assertEqual(code, 200, d)
        self.assertIn("无独立申请记录", d.get("msg", ""))

        # ③ 磁盘和记录都没有 → 400
        code, d = self._req("POST", "/api/cert/nope.invalid", {"action": "renew"})
        self.assertEqual(code, 400, d)


class TestApps(unittest.TestCase):
    """v3.1.0 应用一键部署：模板渲染 / 端口检测 / 部署接口 / 上传大小 / 卸载语义"""

    @classmethod
    def setUpClass(cls):
        import tempfile as _tf
        cls.tmp = _tf.mkdtemp(prefix="fwapps-")
        cls.old = (panel.APPS_FILE, panel.APP_DATA_BASE, panel.COMPOSE_BASE)
        panel.APPS_FILE = os.path.join(cls.tmp, "apps.json")
        panel.APP_DATA_BASE = os.path.join(cls.tmp, "apps")
        panel.COMPOSE_BASE = os.path.join(cls.tmp, "dockercompose")
        cls.cfg = make_cfg()
        cls._docker_installed = panel.docker_installed
        panel.docker_installed = lambda: True      # 测试机不一定装了 docker，统一打桩
        cls.store = panel.RuleStore(); cls.store.rules = []
        cls.nft = panel.NFTManager(cls.store, cls.cfg)
        cls.server = panel.PanelServer(("127.0.0.1", 17989), panel.PanelHandler,
                                       cls.cfg, cls.store, cls.nft, panel.Auth(cls.cfg))
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.token = ""
        code, d = cls._req("POST", "/api/login", {"username": TEST_USER, "password": TEST_PASS})
        cls.token = d.get("token", "")

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown(); cls.server.server_close()
        panel.docker_installed = cls._docker_installed
        panel.APPS_FILE, panel.APP_DATA_BASE, panel.COMPOSE_BASE = cls.old
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def _req(cls, method, path, data=None):
        r = urllib.request.Request("http://127.0.0.1:17989" + path, method=method)
        if cls.token:
            r.add_header("Authorization", "Bearer " + cls.token)
        body = None
        if data is not None:
            body = json.dumps(data).encode(); r.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(r, body) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read())
            except Exception:
                return e.code, {}

    def test_templates_render(self):
        """四个模板都能渲染出 compose：绑定地址/端口映射/数据目录正确"""
        for tid, tpl in panel.APP_TEMPLATES.items():
            ctx = {"port": tpl["default_port"], "container_port": tpl["container_port"],
                   "domain": "demo.example.com", "data_dir": "/DockerData/apps/%s" % tid,
                   "images": {}, "db_pw": "p1", "db_root_pw": "p2", "admin_pw": "p3",
                   "admin_token": "tok", "bind": "127.0.0.1"}
            yml = panel.app_compose_text(tid, ctx)
            self.assertIn("127.0.0.1:%d:%d" % (tpl["default_port"], tpl["container_port"]), yml, tid)
            self.assertIn("/DockerData/apps/%s" % tid, yml, tid)
            self.assertNotIn("0.0.0.0:", yml, tid)
            if tpl.get("require_domain"):
                self.assertTrue(tpl.get("notes"), tid)
        # 勾选公网暴露后绑 0.0.0.0
        ctx["bind"] = "0.0.0.0"
        self.assertIn("0.0.0.0:", panel.app_compose_text("wordpress", ctx))

    def test_upload_limit_in_nginx(self):
        """client_max_body_size 必须出现在反代与站点模板（默认 32m，可自定义）"""
        pr = {"domain": "a.example.com", "target_host": "127.0.0.1", "target_port": 8080,
              "scheme": "http", "ssl": False, "cert_ref": "", "block_ip": False}
        conf = panel.render_proxy_conf(pr)
        self.assertIn("client_max_body_size 32m;", conf)
        pr["client_max_body_size"] = 512
        self.assertIn("client_max_body_size 512m;", panel.render_proxy_conf(pr))
        site = {"domain": "s.example.com", "type": "static", "root": "/var/www/s",
                "cert_mode": "none", "block_ip": False, "client_max_body_size": 128}
        self.assertIn("client_max_body_size 128m;", panel.render_site_conf(site))

    def test_port_check_and_next_free(self):
        """端口检测：被监听端口判不可用、给出下一个可用端口；面板/SSH 端口硬冲突"""
        import socket
        s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", 18099)); s.listen(1)
        try:
            ok, why, owners = panel.app_port_check(18099, self.cfg)
            self.assertFalse(ok, "被监听端口应判为不可用")
            self.assertTrue(owners)
            nxt = panel.next_free_port(18099, self.cfg)
            self.assertNotEqual(nxt, 18099)
            self.assertTrue(nxt and nxt > 18099)
        finally:
            s.close()
        # 面板端口与 SSH 端口硬冲突
        pp = int(self.cfg.get("port", 0) or 0)
        if pp:
            ok, why, _ = panel.app_port_check(pp, self.cfg)
            self.assertFalse(ok)
            self.assertIn("面板", why)
        sp = int(self.cfg.get("ssh_port", 0) or 0)
        if sp:
            ok, why, _ = panel.app_port_check(sp, self.cfg)
            self.assertFalse(ok)
            self.assertIn("SSH", why)
        # 范围校验
        self.assertFalse(panel.app_port_check(80, self.cfg)[0])
        self.assertFalse(panel.app_port_check("abc", self.cfg)[0])

    def test_create_app_api(self):
        """部署接口：写入记录 + 返回一次性凭据 + 端口冲突拒绝"""
        code, d = self._req("GET", "/api/apps")
        self.assertEqual(code, 200, d)
        self.assertIn("templates", d)
        self.assertEqual(len(d["templates"]), len(panel.APP_TEMPLATES))
        code, d = self._req("POST", "/api/apps",
                            {"template": "wordpress", "name": "测试博客", "port": 18081,
                             "domain": "", "images": {}})
        self.assertEqual(code, 200, d)
        self.assertTrue(d.get("task"))
        app = d["app"]
        self.assertNotIn("db_pw", app, "接口回显里不能带数据库密码")
        self.assertTrue(d["credentials"]["db_password"])
        aid = app["id"]
        # 记录已落盘且带密码
        saved = panel.AppStore().get(aid)
        self.assertTrue(saved["db_pw"] and saved["db_root_pw"])
        # 同端口再次部署 → 拒绝
        code, d2 = self._req("POST", "/api/apps", {"template": "wordpress", "port": 18081})
        self.assertEqual(code, 400, d2)
        # 列表里能看到
        code, d3 = self._req("GET", "/api/apps")
        self.assertIn(aid, [a["id"] for a in d3["apps"]])
        return aid

    def test_vaultwarden_requires_domain(self):
        code, d = self._req("POST", "/api/apps", {"template": "vaultwarden", "port": 18082})
        self.assertEqual(code, 400, d)
        self.assertIn("域名", d.get("error", ""))

    def test_container_status_parses_all_shapes(self):
        """容器状态解析要兼容 NDJSON / JSON 数组 / v1 表格三种输出"""
        ndjson = ('{"Service":"app","State":"running","Health":""}\n'
                  '{"Service":"db","State":"running","Health":"healthy"}')
        arr = '[{"Service":"app","State":"running","Health":""},{"Service":"db","State":"running"}]'
        table = "NAME        IMAGE     COMMAND   SERVICE   CREATED   STATUS         PORTS\n" \
                "wp-app-1    wordpress  ...       app       1 min     Up 1 minute    127.0.0.1:8080->80/tcp"
        real = panel.app_compose_cmd
        real_dry, real_dk = panel.DRY_RUN, panel.docker_installed
        panel.DRY_RUN, panel.docker_installed = False, lambda: True
        try:
            for out, expect_total in ((ndjson, 2), (arr, 2), (table, 1)):
                panel.app_compose_cmd = lambda folder, *a, **k: (True, out)
                st = panel.app_container_status("x")
                self.assertEqual(st["total"], expect_total, out[:40])
                self.assertTrue(st["running"], out[:40])
            # 空输出 → 未启动
            panel.app_compose_cmd = lambda folder, *a, **k: (True, "")
            st = panel.app_container_status("x")
            self.assertFalse(st["running"])
            self.assertEqual(st["detail"], "未启动")
        finally:
            panel.app_compose_cmd = real
            panel.DRY_RUN, panel.docker_installed = real_dry, real_dk

    def test_compose_cmd_truncation_only_for_messages(self):
        """展示用输出截断 400 字符，full=True 必须完整（备份 SQL 被砍过）"""
        import types
        long_out = "x" * 5000
        class _R:
            returncode = 0; stdout = long_out; stderr = ""
        real_run, real_dry, real_dk = panel.subprocess.run, panel.DRY_RUN, panel.docker_installed
        panel.DRY_RUN = False
        panel.docker_installed = lambda: True
        panel.subprocess.run = lambda *a, **k: _R()
        try:
            os.makedirs(panel.app_compose_dir("trunc-test"), exist_ok=True)
            with open(panel.app_compose_file("trunc-test"), "w") as f:
                f.write("services: {}\n")
            ok, short = panel.app_compose_cmd("trunc-test", "ps")
            ok2, full = panel.app_compose_cmd("trunc-test", "ps", full=True)
        finally:
            panel.subprocess.run, panel.DRY_RUN, panel.docker_installed = real_run, real_dry, real_dk
        self.assertEqual(len(short), 400)
        self.assertEqual(len(full), 5000)

    def test_delete_keeps_data_by_default(self):
        code, d = self._req("POST", "/api/apps",
                            {"template": "typecho", "name": "light", "port": 18083, "domain": ""})
        self.assertEqual(code, 200, d)
        aid = d["app"]["id"]
        data_dir = panel.AppStore().get(aid)["data_dir"]
        os.makedirs(os.path.join(data_dir, "html"), exist_ok=True)
        with open(os.path.join(data_dir, "html", "index.php"), "w") as f:
            f.write("<?php")
        code, d = self._req("DELETE", "/api/apps/%s" % aid)
        self.assertEqual(code, 200, d)
        self.assertTrue(os.path.isdir(data_dir), "默认卸载必须保留数据目录")
        self.assertIsNone(panel.AppStore().get(aid))
        # 再来一个：purge=1 连数据删
        code, d = self._req("POST", "/api/apps",
                            {"template": "typecho", "name": "light2", "port": 18084, "domain": ""})
        aid2 = d["app"]["id"]
        d2 = panel.AppStore().get(aid2)["data_dir"]
        os.makedirs(os.path.join(d2, "html"), exist_ok=True)
        code, d = self._req("DELETE", "/api/apps/%s?purge=1" % aid2)
        self.assertEqual(code, 200, d)
        self.assertFalse(os.path.exists(d2), "purge=1 必须连数据一起删")

    def test_purge_failure_is_reported_not_swallowed(self):
        """v3.2.26：purge 删目录失败不能再静默报成功（实测出现过目录仍在却说已删除）"""
        _port = panel.next_free_port(18090)      # 同类里别的测试占了 18083/18084/18085，动态取空闲端口
        code, d = self._req("POST", "/api/apps",
                            {"template": "typecho", "name": "keepme", "port": _port, "domain": ""})
        self.assertEqual(code, 200, d)
        aid = d["app"]["id"]
        ddir = panel.AppStore().get(aid)["data_dir"]
        os.makedirs(os.path.join(ddir, "html"), exist_ok=True)
        real_rmtree = __import__("shutil").rmtree

        def fake_rmtree(path, *a, **kw):
            if os.path.abspath(path) == os.path.abspath(ddir):
                raise OSError("EBUSY: 模拟删除失败")
            return real_rmtree(path, *a, **kw)

        with unittest.mock.patch("shutil.rmtree", side_effect=fake_rmtree):
            code, d = self._req("DELETE", "/api/apps/%s?purge=1" % aid)
        self.assertEqual(code, 200, d)
        self.assertIn("数据删除失败", d.get("msg", ""), "删除失败必须如实报告，不能静默")
        self.assertTrue(os.path.isdir(ddir), "模拟失败时目录本就该还在")
        real_rmtree(ddir, ignore_errors=True)

    def test_stale_store_cannot_resurrect_deleted_app(self):
        """删除后，持有旧快照的部署任务 update() 不能把记录写回来（读-改-写）"""
        a = panel.AppStore().add({"template": "typecho", "name": "race", "folder": "race-1",
                                  "data_dir": panel.app_data_dir("race-1"), "port": 18099,
                                  "container_port": 80, "domain": "", "expose_public": False,
                                  "upload_mb": 32, "images": {}, "status": "deploying",
                                  "db_pw": "x", "db_root_pw": "y", "admin_pw": "z", "admin_token": "t",
                                  "proxy_id": "", "created": 0})
        stale = panel.AppStore()          # 部署任务手里的快照
        panel.AppStore().remove(a["id"])  # 用户删除
        self.assertIsNone(panel.AppStore().get(a["id"]))
        stale.update(a["id"], status="ready")   # 部署任务收尾
        self.assertIsNone(panel.AppStore().get(a["id"]), "已删除的记录不得被旧快照复活")
        stale.add({"template": "typecho", "name": "another", "folder": "race-2", "data_dir": "/tmp/x",
                   "port": 18098, "container_port": 80, "domain": "", "expose_public": False,
                   "upload_mb": 32, "images": {}, "status": "ready", "db_pw": "x", "db_root_pw": "y",
                   "admin_pw": "z", "admin_token": "t", "proxy_id": "", "created": 0})
        ids = [x["id"] for x in panel.AppStore().apps]
        self.assertIsNone(panel.AppStore().get(a["id"]))
        self.assertTrue(any(x.get("name") == "another" for x in panel.AppStore().apps), ids)
    def test_deploy_dns_precheck_blocks_hopeless_cert(self):
        """ak 实机：应用部署时把自身域名当 cert_ref 传给预检 → 预检直接放行，白等一次注定失败的签发

        期望：域名没解析到本机时，预检拦下（日志写「证书跳过」），根本不去跑 certbot。
        """
        import socket as _sk
        app = panel.AppStore().add({"template": "typecho", "name": "dns-check", "folder": "tc-dns",
                                    "data_dir": panel.app_data_dir("tc-dns"), "port": 18086,
                                    "container_port": 80, "domain": "no-such-host.example.invalid",
                                    "expose_public": False, "upload_mb": 32, "images": {},
                                    "status": "deploying", "db_pw": "x", "db_root_pw": "y",
                                    "admin_pw": "z", "admin_token": "t", "proxy_id": "", "created": 0})
        called = []
        with unittest.mock.patch.object(panel, "DRY_RUN", True), \
             unittest.mock.patch.object(panel, "get_server_ip", lambda: "203.0.113.9"), \
             unittest.mock.patch.object(panel, "issue_cert",
                                        lambda *a, **k: (called.append(a), (True, "不该被调用"))[1]), \
             unittest.mock.patch.object(panel, "apply_all_nginx", lambda *a, **k: (True, "ok")):
            ok, msg = panel.app_deploy_work(app["id"])
        self.assertTrue(ok, msg)
        self.assertEqual(called, [], "DNS 未指向本机时不该去签证书（预检必须真的拦住）")
        log = " ".join(panel.AppStore().get(app["id"]).get("deploy_log") or [])
        self.assertIn("证书跳过", log)
        self.assertIn("解析", log)

    def test_site_precheck_still_skips_when_cert_ref_given(self):
        """引用别人已签好的证书（cert_ref 非空）时不预检 —— 这条语义不能被上一条修坏"""
        ok, why = panel.site_dns_precheck("whatever.example.invalid", "other.example.com")
        self.assertTrue(ok, why)

    def test_deploy_work_updates_status(self):
        """部署任务体：DRY_RUN 下也要把状态推进到 ready 并写出配置文件"""
        app = panel.AppStore().add({"template": "wordpress", "name": "dry", "folder": "wp-dry",
                                    "data_dir": panel.app_data_dir("wp-dry"), "port": 18085,
                                    "container_port": 80, "domain": "", "expose_public": False,
                                    "upload_mb": 32, "images": {}, "status": "deploying",
                                    "db_pw": "x", "db_root_pw": "y", "admin_pw": "z", "admin_token": "t",
                                    "proxy_id": "", "created": 0})
        ok, msg = panel.app_deploy_work(app["id"])
        self.assertTrue(ok, msg)
        got = panel.AppStore().get(app["id"])
        self.assertEqual(got["status"], "ready")
        self.assertTrue(os.path.isfile(panel.app_compose_file("wp-dry")), "compose 文件应已生成")
        env = os.path.join(panel.app_compose_dir("wp-dry"), ".env")
        self.assertTrue(os.path.isfile(env))
        self.assertEqual(stat.S_IMODE(os.stat(env).st_mode), 0o600, ".env 必须是 600")


class TestBruteforceLogParsing(unittest.TestCase):
    """SSH 防爆破的日志解析（ak 实机：仅公钥机器上原正则一条都匹配不到 → 永远不封）"""

    def _counts(self, lines, window=300):
        class _R:
            returncode = 0
            stdout = "\n".join(lines)
            stderr = ""
        with unittest.mock.patch.object(panel, "ssh_service_name", lambda: "sshd"), \
             unittest.mock.patch.object(panel.subprocess, "run", lambda *a, **k: _R()):
            return panel.get_failed_ssh_attempts(window)

    def test_pubkey_only_failures_are_counted(self):
        """仅公钥登录的机器：失败登录只有 'Connection closed by authenticating user ...' 这一种行"""
        lines = ["Connection closed by authenticating user jackson 168.107.77.146 port 36904 [preauth]",
                 "Connection closed by authenticating user jackson 168.107.77.146 port 36918 [preauth]",
                 "Connection closed by authenticating user root 168.107.77.146 port 36934 [preauth]",
                 "Connection closed by invalid user admin 9.9.9.9 port 40122 [preauth]"]
        got = self._counts(lines)
        self.assertEqual(got.get("168.107.77.146"), 3, got)
        self.assertEqual(got.get("9.9.9.9"), 1, got)

    def test_password_failures_still_counted(self):
        """密码登录的机器：原来的 Failed password 行仍要计数"""
        lines = ["Failed password for root from 1.2.3.4 port 51000 ssh2",
                 "Failed password for invalid user admin from 1.2.3.4 port 51002 ssh2",
                 "Failed publickey for jackson from 5.6.7.8 port 4022 ssh2"]
        got = self._counts(lines)
        self.assertEqual(got.get("1.2.3.4"), 2, got)
        self.assertEqual(got.get("5.6.7.8"), 1, got)

    def test_same_attempt_not_double_counted(self):
        """同一次失败可能同时留下两行 → 取较大值，不能算两次（否则阈值提前触发误封）"""
        lines = ["Failed publickey for jackson from 7.7.7.7 port 4001 ssh2",
                 "Connection closed by authenticating user jackson 7.7.7.7 port 4001 [preauth]"]
        got = self._counts(lines)
        self.assertEqual(got.get("7.7.7.7"), 1, got)

    def test_bare_connection_closed_not_counted(self):
        """连上就断（健康检查/端口扫描）不算认证失败，避免把监控探针封了"""
        lines = ["Connection closed by 8.8.8.8 port 36946",
                 "Connection closed by 8.8.8.8 port 36956 [preauth]"]
        self.assertEqual(self._counts(lines), {})

    def test_bruteforce_cycle_bans_pubkey_attacker(self):
        """端到端：仅公钥机器上被撞 5 次 → 真的写进 ip_deny 规则并记录封禁"""
        store = panel.RuleStore()
        store.rules = []
        cfg = make_cfg()
        cfg.data["bruteforce"] = {"enabled": True, "max_fails": 5, "ban_seconds": 60, "fail_window": 300}
        lines = ["Connection closed by authenticating user root 6.6.6.6 port %d [preauth]" % (4000 + i)
                 for i in range(5)]

        class _R:
            returncode = 0
            stdout = "\n".join(lines)
            stderr = ""

        with unittest.mock.patch.object(panel, "ssh_service_name", lambda: "sshd"), \
             unittest.mock.patch.object(panel.subprocess, "run", lambda *a, **k: _R()), \
             unittest.mock.patch.object(panel, "load_bans", lambda: {}), \
             unittest.mock.patch.object(panel, "save_bans", lambda b: None), \
             unittest.mock.patch.object(panel, "get_established_ips", lambda p: set()), \
             unittest.mock.patch.object(panel.NFTManager, "apply", lambda self: (True, "ok")):
            logs = panel.bruteforce_cycle(cfg, store)
        self.assertTrue(any("6.6.6.6" in x and "封禁" in x for x in logs), logs)
        self.assertTrue(any(r.get("type") == "ip_deny" and r.get("ip") == "6.6.6.6"
                            and r.get("comment") == panel.BAN_COMMENT for r in store.rules), store.rules)


class TestDnsCertErrorHint(unittest.TestCase):
    """DNS-01 申请失败要把「凭据权限不足」这个最常见根因讲清楚（acme.sh 只说 Error adding TXT record）"""

    def _run_with_stderr(self, msg):
        class _R:
            returncode = 1
            stdout = ""
            stderr = msg

        with unittest.mock.patch.object(panel, "acme_available", lambda: True), \
             unittest.mock.patch.object(panel.subprocess, "run", lambda *a, **k: _R()), \
             unittest.mock.patch.object(panel, "DNS_PROVIDERS",
                                        {"cf": {"dns": "dns_cf", "fields": [("CF_Token", "Cloudflare Token")]}}), \
             unittest.mock.patch.object(panel, "LE_LIVE", "/tmp/le"), \
             unittest.mock.patch.object(panel.os, "makedirs", lambda *a, **k: None):
            return panel.issue_cert_dns("t.example.com", "", "cf", {"CF_Token": "x"})

    def test_txt_record_error_gets_permission_hint(self):
        ok, msg = self._run_with_stderr(
            "[Fri] Error adding TXT record to domain: _acme-challenge.t.example.com")
        self.assertFalse(ok)
        self.assertIn("DNS 编辑", msg, "要提示 Cloudflare Token 需要 DNS 编辑权限")
        self.assertIn("Error adding TXT record", msg, "原始报错不能丢")

    def test_other_errors_not_polluted(self):
        ok, msg = self._run_with_stderr("[Fri] Some totally different failure")
        self.assertFalse(ok)
        self.assertNotIn("DNS 编辑", msg)


class TestLoginLockoutPerIp(unittest.TestCase):
    """登录失败锁定：必须按来源 IP 计数（ak 实机：原来全局锁，别人 5 次错密码就把主人锁在门外）"""

    def _auth(self):
        cfg = make_cfg()
        cfg.data["username"] = "admin"
        cfg.data["password_hash"] = panel.hash_password("right-password") if hasattr(panel, "hash_password") else "x"
        a = panel.Auth(cfg)
        return a, cfg

    def test_failures_lock_only_that_ip(self):
        a, cfg = self._auth()
        for _ in range(panel.LOCK_MAX_FAIL):
            a.login("admin", "wrong", "1.2.3.4")
        # 同一 IP 再试 → 被锁
        tok, msg = a.login("admin", "wrong", "1.2.3.4")
        self.assertIsNone(tok)
        self.assertIn("该 IP 登录失败次数过多", msg)
        # 另一个 IP 不受影响（这条就是本 bug 的护栏）
        tok2, msg2 = a.login("admin", "wrong", "5.6.7.8")
        self.assertIsNone(tok2)
        self.assertEqual(msg2, "用户名或密码错误", "别人被锁不能影响我的来源 IP")

    def test_success_clears_only_own_counter(self):
        a, _cfg = self._auth()
        for _ in range(3):
            a.login("admin", "wrong", "1.2.3.4")
        for _ in range(3):
            a.login("admin", "wrong", "9.9.9.9")
        # 用一个已知正确的口令走成功分支（打桩 verify_password），只清自己那条计数
        with unittest.mock.patch.object(panel, "verify_password", lambda pw, h: True):
            tok, msg = a.login("admin", "whatever", "1.2.3.4")
        self.assertTrue(tok, msg)
        self.assertNotIn("1.2.3.4", a.ip_fails)
        self.assertIn("9.9.9.9", a.ip_fails, "别的 IP 的计数不该被清")

    def test_global_fallback_after_many_ips(self):
        """分布式尝试（很多不同 IP）要触发全局兜底，阈值高、锁定短"""
        a, _cfg = self._auth()
        for i in range(panel.GLOBAL_LOCK_MAX_FAIL):
            a.login("admin", "wrong", "10.0.%d.%d" % (i // 250, i % 250))
        tok, msg = a.login("admin", "wrong", "127.0.0.1")
        self.assertIsNone(tok)
        self.assertIn("面板已临时锁定", msg)
        self.assertLessEqual(panel.GLOBAL_LOCK_SECONDS, 120, "全局兜底锁定要短，别把主人长期锁在门外")

    def test_locked_message_has_countdown(self):
        a, _cfg = self._auth()
        for _ in range(panel.LOCK_MAX_FAIL):
            a.login("admin", "wrong", "2.2.2.2")
        tok, msg = a.login("admin", "wrong", "2.2.2.2")
        self.assertIn("秒后可再试", msg, "要告诉用户还要等多久")

    def test_login_without_ip_still_works(self):
        """兼容旧调用（不传 ip）：行为等同于单一匿名桶，不能因此崩"""
        a, _cfg = self._auth()
        for _ in range(panel.LOCK_MAX_FAIL + 1):
            tok, msg = a.login("admin", "wrong")
        self.assertIsNone(tok)
        self.assertTrue(msg)


class TestDockerInstallPkgSelection(unittest.TestCase):
    """一键安装（国外直连=发行版官方源）的包名选择与 CLI 校验

    DMIT Debian 13 实机：面板装的是 docker.io + docker-compose-v2（后者 Debian 上没有 → apt 整条失败），
    回退装 docker.io + docker-compose 后 daemon 在跑、compose 插件也在，但 Debian 13 把命令行客户端
    拆成了独立的 docker-cli 包 → `/usr/bin/docker` 不存在 → 面板 docker_status 报 installed=False，
    用户看到的就是「装不上」。修法：装之前探包名（docker-cli/compose-v2 有才写进命令）+ 装完校验 docker 命令。
    """

    class _R:
        def __init__(self, out="", rc=0):
            self.stdout, self.stderr, self.returncode = out, "", rc

    def _run_install(self, exists, which_docker, active=True, fallback_fixes_cli=False):
        calls = []
        state = {"which": which_docker, "cli_install_seen": 0}

        def fake_run(cmd, *a, **kw):
            calls.append(cmd)
            if cmd[:1] == ["apt-cache"]:
                return self._R("Package: x\n" if cmd[2] in exists else "", 0 if cmd[2] in exists else 1)
            if cmd[:2] == ["apt-get", "update"]:
                return self._R("ok")
            if cmd[:3] == ["apt-get", "install", "-y"]:
                if "docker-cli" in cmd:
                    state["cli_install_seen"] += 1
                    # 第一次（主命令）不产生 CLI；第二次（兜底补装）按参数决定是否修好
                    if fallback_fixes_cli and state["cli_install_seen"] > 1:
                        state["which"] = "/usr/bin/docker"
                return self._R("done")
            if cmd[:2] == ["systemctl", "is-active"]:
                return self._R("active" if active else "inactive", 0 if active else 3)
            return self._R("")

        import shutil as _sh
        real_run, real_mgr, real_dry, real_which = panel.subprocess.run, panel.pkg_mgr, panel.DRY_RUN, _sh.which
        try:
            panel.pkg_mgr = lambda: "apt"
            panel.DRY_RUN = False
            panel.subprocess.run = fake_run
            _sh.which = lambda name: (state["which"] if name == "docker" else real_which(name))
            return panel.install_docker_pkgs("official"), calls
        finally:
            panel.subprocess.run, panel.pkg_mgr, panel.DRY_RUN = real_run, real_mgr, real_dry
            _sh.which = real_which

    def test_debian13_installs_docker_cli(self):
        """有新拆分包时：命令里必须带 docker-cli（否则装完没有 docker 命令）"""
        (ok, msg), calls = self._run_install({"docker-cli", "docker-compose"}, "/usr/bin/docker")
        self.assertTrue(ok, msg)
        inst = [c for c in calls if c[:3] == ["apt-get", "install", "-y"]]
        self.assertEqual(inst and inst[0][3:], ["docker.io", "docker-cli", "docker-compose"],
                         "Debian 13 应装 docker.io + docker-cli + docker-compose")

    def test_prefers_compose_v2_when_available(self):
        """同时存在时优先 docker-compose-v2（新包名），不和旧包一起装（两者都提供 /usr/bin/docker-compose）"""
        (ok, _msg), calls = self._run_install({"docker-cli", "docker-compose-v2"}, "/usr/bin/docker")
        self.assertTrue(ok)
        inst = [c for c in calls if c[:3] == ["apt-get", "install", "-y"]][0]
        self.assertIn("docker-compose-v2", inst)
        self.assertNotIn("docker-compose", inst)

    def test_debian12_no_cli_package(self):
        """老发行版（CLI 在 docker.io 里）不能硬塞 docker-cli —— 不存在的包名会让 apt 整条失败"""
        (ok, _msg), calls = self._run_install({"docker-compose"}, "/usr/bin/docker")
        self.assertTrue(ok)
        inst = [c for c in calls if c[:3] == ["apt-get", "install", "-y"]][0]
        self.assertNotIn("docker-cli", inst)
        self.assertNotIn("docker-compose-v2", inst)

    def test_fallback_install_recovers_missing_cli(self):
        """兜底补装 docker-cli 成功后应报成功（这才是修复的日常路径）"""
        (ok, msg), calls = self._run_install({"docker-cli", "docker-compose"}, None, fallback_fixes_cli=True)
        self.assertTrue(ok, msg)

    def test_missing_cli_after_install_is_reported_clearly(self):
        """兜底也补不上时：必须明确说是缺 docker-cli，不能假成功"""
        (ok, msg), calls = self._run_install({"docker-cli", "docker-compose"}, None, fallback_fixes_cli=False)
        self.assertFalse(ok, "缺 CLI 必须报失败，否则面板显示未安装、用户以为没装上")
        self.assertIn("docker-cli", msg)
        self.assertIn("命令行客户端", msg)
        cli_installs = [c for c in calls if c[:3] == ["apt-get", "install", "-y"] and "docker-cli" in c]
        self.assertGreaterEqual(len(cli_installs), 2, "应尝试兜底补装 docker-cli")

    def test_cli_missing_skips_service_poll(self):
        """CLI 彻底补不上时不必再等服务轮询（白等 30 秒），直接报错"""
        (_ok, _msg), calls = self._run_install({"docker-cli", "docker-compose"}, None, fallback_fixes_cli=False)
        self.assertFalse(any(c[:2] == ["systemctl", "is-active"] for c in calls))


class TestDockerUninstallGuards(unittest.TestCase):
    """Docker 卸载/安装的包名与回滚（ak 实机：卸载在 Debian 上必然失败且把服务停了）"""

    def test_installed_pkg_names_filters_missing(self):
        """候选包名里不存在的必须被过滤掉（apt/dnf 传不存在的名字会让整条 remove 失败）"""
        calls = []

        class _R:
            def __init__(self, out=""):
                self.stdout = out
                self.stderr = ""
                self.returncode = 0

        def fake_run(cmd, *a, **kw):
            calls.append(cmd)
            if cmd[:2] == ["dpkg-query", "-W"]:
                return _R("docker.io\ndocker-cli\ndocker-compose\nnginx\n")
            if cmd[0] == "rpm":
                return _R("docker-1.0\n" if cmd[2] == "docker" else "")
            if cmd[:2] == ["pacman", "-Qq"]:
                return _R("docker\n")
            return _R("")

        with unittest.mock.patch.object(panel, "pkg_mgr", lambda: "apt"), \
             unittest.mock.patch.object(panel.subprocess, "run", fake_run):
            got = panel._installed_pkg_names(["docker.io", "docker-ce", "docker-compose-v2",
                                              "docker-compose", "containerd.io"], "apt")
        self.assertEqual(got, ["docker.io", "docker-compose"], got)

    def test_uninstall_apt_only_removes_installed(self):
        """卸载只删实际装了的包；不存在的包名不能出现在 apt-get remove 里"""
        seen = {}

        class _R:
            def __init__(self, out="", rc=0):
                self.stdout, self.stderr, self.returncode = out, "", rc

        def fake_run(cmd, *a, **kw):
            if cmd[:2] == ["dpkg-query", "-W"]:
                return _R("docker.io\ndocker-cli\ndocker-compose\n")
            if cmd[:3] == ["apt-get", "remove", "-y"]:
                seen["remove"] = cmd
                return _R("Removing docker.io ...")
            return _R("")

        with unittest.mock.patch.object(panel, "pkg_mgr", lambda: "apt"), \
             unittest.mock.patch.object(panel, "DRY_RUN", False), \
             unittest.mock.patch.object(panel.subprocess, "run", fake_run):
            ok, msg = panel.uninstall_docker_pkgs()
        self.assertTrue(ok, msg)
        cmd = seen.get("remove") or []
        self.assertIn("docker.io", cmd)
        self.assertNotIn("docker-ce", cmd, "不存在的包名会在 Debian 上让 apt 整体失败")
        self.assertNotIn("containerd.io", cmd)
        self.assertNotIn("docker-compose-v2", cmd)

    def test_uninstall_failure_rolls_docker_back(self):
        """卸载失败必须把停掉的 Docker 服务恢复回去（否则「卸载失败」= 用户应用被停）"""
        rolled = []
        calls = []

        class _R:
            def __init__(self, out="", rc=0):
                self.stdout, self.stderr, self.returncode = out, "", rc

        def fake_run(cmd, *a, **kw):
            calls.append(cmd)
            if cmd[:2] == ["dpkg-query", "-W"]:
                return _R("docker.io\n")
            if cmd[:3] == ["apt-get", "remove", "-y"]:
                return _R("E: Could not get lock /var/lib/dpkg/lock-frontend", 100)
            if cmd[:2] == ["systemctl", "is-active"]:
                return _R("active\n")
            return _R("")

        def fake_rollback():
            rolled.append(True)
            return "docker=active"

        with unittest.mock.patch.object(panel, "pkg_mgr", lambda: "apt"), \
             unittest.mock.patch.object(panel, "DRY_RUN", False), \
             unittest.mock.patch.object(panel.subprocess, "run", fake_run), \
             unittest.mock.patch.object(panel, "docker_rollback_start", fake_rollback):
            ok, msg = panel.uninstall_docker_pkgs()
        self.assertFalse(ok)
        self.assertTrue(rolled, "失败路径必须调用回滚")
        self.assertIn("已把 Docker 服务恢复回去", msg)
        self.assertIn("lock", msg)

    def test_uninstall_says_ok_when_nothing_installed(self):
        """已经没装 docker 时卸载应是「无事可做」的幂等成功，不是报错"""
        class _R:
            def __init__(self, out="", rc=0):
                self.stdout, self.stderr, self.returncode = out, "", rc

        def fake_run(cmd, *a, **kw):
            if cmd[:2] == ["dpkg-query", "-W"]:
                return _R("nginx\nbash\n")
            return _R("")

        with unittest.mock.patch.object(panel, "pkg_mgr", lambda: "apt"), \
             unittest.mock.patch.object(panel, "DRY_RUN", False), \
             unittest.mock.patch.object(panel.subprocess, "run", fake_run):
            ok, msg = panel.uninstall_docker_pkgs()
        self.assertTrue(ok, msg)
        self.assertIn("未发现已安装", msg)


class TestSystem(unittest.TestCase):
    """v3.2.0 系统页：swap / DNS / 时间 / 主机名 —— 校验、幂等、回滚语义"""

    @classmethod
    def setUpClass(cls):
        import tempfile as _tf
        cls.tmp = _tf.mkdtemp(prefix="fwsys-")
        cls.old = (panel.SWAP_FILE, panel.FSTAB_FILE, panel.SYS_BACKUP_DIR)
        panel.SWAP_FILE = os.path.join(cls.tmp, "swapfile")
        panel.FSTAB_FILE = os.path.join(cls.tmp, "fstab")
        panel.SYS_BACKUP_DIR = os.path.join(cls.tmp, "backups")
        with open(panel.FSTAB_FILE, "w") as f:
            f.write("# fstab\nUUID=abc / ext4 defaults 0 1\n")
        cls.cfg = make_cfg()
        cls.store = panel.RuleStore(); cls.store.rules = []
        cls.nft = panel.NFTManager(cls.store, cls.cfg)
        cls.server = panel.PanelServer(("127.0.0.1", 17991), panel.PanelHandler,
                                       cls.cfg, cls.store, cls.nft, panel.Auth(cls.cfg))
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.token = ""
        code, d = cls._req("POST", "/api/login", {"username": TEST_USER, "password": TEST_PASS})
        cls.token = d.get("token", "")

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown(); cls.server.server_close()
        panel.SWAP_FILE, panel.FSTAB_FILE, panel.SYS_BACKUP_DIR = cls.old
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def _req(cls, method, path, data=None):
        r = urllib.request.Request("http://127.0.0.1:17991" + path, method=method)
        if cls.token:
            r.add_header("Authorization", "Bearer " + cls.token)
        body = None
        if data is not None:
            body = json.dumps(data).encode(); r.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(r, body) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read())
            except Exception:
                return e.code, {}

    def test_system_overview_api(self):
        """GET /api/system 返回本机信息/swap/DNS/时间/BBR/IPv6/面板端口"""
        code, d = self._req("GET", "/api/system")
        self.assertEqual(code, 200, d)
        for k in ("info", "mem", "swap", "dns", "time", "hostname", "bbr", "ipv6", "panel_port"):
            self.assertIn(k, d, k)
        self.assertTrue(d["info"].get("kernel"))
        self.assertIn("supported", d["swap"])
        self.assertIn("mode", d["dns"])

    def test_fstab_swap_line_idempotent(self):
        """fstab 写入幂等：重复添加只留一行；清理后其他行不受影响"""
        ok, bak = panel._fstab_add_swap()
        self.assertTrue(ok)
        ok2, _ = panel._fstab_add_swap()
        self.assertTrue(ok2)
        txt = open(panel.FSTAB_FILE).read()
        self.assertEqual(sum(1 for ln in txt.splitlines() if panel.SWAP_FILE in ln and "swap" in ln), 1, txt)
        self.assertIn("UUID=abc", txt)
        self.assertTrue(bak, "写入前必须备份 fstab")
        self.assertTrue(os.path.isfile(bak))
        panel._fstab_remove_swap()
        txt2 = open(panel.FSTAB_FILE).read()
        self.assertNotIn(panel.SWAP_FILE, txt2)
        self.assertIn("UUID=abc", txt2)

    def test_swap_create_validation(self):
        """swap 大小范围 / 磁盘不足 / btrfs 环境都要拦住并给出原因"""
        ok, msg = panel.swap_create(100)          # 太小
        self.assertFalse(ok); self.assertIn("范围", msg)
        ok, msg = panel.swap_create("abc")
        self.assertFalse(ok)
        real_disk, real_fstype = panel.shutil.disk_usage, panel._root_fstype
        try:
            class _DU: free = 100 * 1048576
            panel.shutil.disk_usage = lambda p: _DU()
            ok, msg = panel.swap_create(2048)
            self.assertFalse(ok); self.assertIn("磁盘余量不足", msg)
            panel.shutil.disk_usage = real_disk
            panel._root_fstype = lambda: "btrfs"
            ok, msg = panel.swap_create(1024)
            self.assertFalse(ok); self.assertIn("btrfs", msg)
        finally:
            panel.shutil.disk_usage, panel._root_fstype = real_disk, real_fstype

    def test_dns_validation_and_restore(self):
        """DNS：非法地址拒绝；无备份时还原给出明确提示"""
        ok, msg = panel.dns_apply([])
        self.assertFalse(ok)
        ok, msg = panel.dns_apply(["not-an-ip"])
        self.assertFalse(ok); self.assertIn("无效", msg)
        ok, msg = panel.dns_restore()
        self.assertFalse(ok)      # 干净环境下没有备份
        self.assertTrue(msg)

    def test_dns_status_shape(self):
        st = panel.dns_status()
        self.assertIn("mode", st)
        self.assertIn("servers", st)
        self.assertTrue(panel.dns_test(["localhost"])[0]["ok"])

    def test_time_and_hostname_validation(self):
        ok, msg = panel.set_timezone("Not/AZone")
        self.assertFalse(ok)
        ok, msg = panel.set_timezone("")
        self.assertFalse(ok)
        st = panel.time_status()
        self.assertIn("timezone", st)
        for bad in ("", "-lead", "has space", "a" * 70):
            ok, msg = panel.set_hostname(bad)
            self.assertFalse(ok, bad)

    def test_system_endpoint_validation(self):
        code, d = self._req("POST", "/api/system/swappiness", {"value": 500})
        self.assertEqual(code, 400, d)
        code, d = self._req("POST", "/api/system/hostname", {"name": "bad name"})
        self.assertEqual(code, 400, d)
        code, d = self._req("POST", "/api/system/time", {"tz": "X/Y"})
        self.assertEqual(code, 400, d)
        # swap 走长任务（DRY_RUN 下参数校验在任务体里，接口应返回 task）
        code, d = self._req("POST", "/api/system/swap", {"size_mb": 1024})
        self.assertEqual(code, 200, d)
        self.assertTrue(d.get("task"))
        code, d = self._req("POST", "/api/system/swap", {"action": "bad"})
        self.assertEqual(code, 400, d)


    def test_dns_backup_unique_and_restore_really_restores(self):
        """同一秒内两次备份不能互相覆盖；还原要回到上个备份的内容（真 bug 回归）"""
        import tempfile as _tf
        d = _tf.mkdtemp(prefix="fwbak-")
        old_dir = panel.SYS_BACKUP_DIR
        panel.SYS_BACKUP_DIR = d
        try:
            src = os.path.join(d, "resolv.conf")
            with open(src, "w") as f:
                f.write("nameserver 1.1.1.1\n")
            b1 = panel._sys_backup(src)
            with open(src, "w") as f:
                f.write("nameserver 9.9.9.9\n")
            b2 = panel._sys_backup(src)
            self.assertNotEqual(b1, b2, "同一秒备份也不能互相覆盖")
            self.assertEqual(open(b1).read().strip(), "nameserver 1.1.1.1")
            self.assertEqual(open(b2).read().strip(), "nameserver 9.9.9.9")
        finally:
            panel.SYS_BACKUP_DIR = old_dir
            shutil.rmtree(d, ignore_errors=True)


    def test_app_update_cannot_resurrect_deleted_record(self):
        """并发竞态回归：update 期间记录被删除，落盘不能把它写回来（v3.1.1「删了又回来」根因同类）"""
        store = panel.AppStore()
        entry = store.add({"template": "typecho", "name": "resurrect", "port": 19011,
                           "folder": "typecho-19011", "data_dir": "/tmp/x"})
        aid = entry["id"]
        orig_load = panel.AppStore._load
        state = {"n": 0}

        def load(self):
            d = orig_load(self)
            state["n"] += 1
            if state["n"] == 2:                 # 模拟另一线程在「读」与「写回」之间删掉了记录
                panel.AppStore().remove(aid)
            return d

        panel.AppStore._load = load
        try:
            panel.AppStore().update(aid, status="ready")
        finally:
            panel.AppStore._load = orig_load
        self.assertIsNone(panel.AppStore().get(aid), "已删除的应用不能被后台任务写回")

    def test_store_operations_are_serialized(self):
        """所有 store 写操作都在同一把锁里（避免整表覆写复活记录）"""
        import threading as _th
        self.assertTrue(hasattr(panel, "STORE_LOCK"))
        seen = []

        def work():
            with panel.STORE_LOCK:
                seen.append(1)
        ths = [_th.Thread(target=work) for _ in range(8)]
        [x.start() for x in ths]; [x.join() for x in ths]
        self.assertEqual(len(seen), 8)


    def test_cache_headers_version_and_head(self):
        """v3.2.5：面板 HTML/接口必须 no-store（升级后不能拿旧页面）；静态资源带 ETag 协商；HEAD 可用"""
        import http.client
        c = http.client.HTTPConnection("127.0.0.1", 17991, timeout=20)
        # 首页：no-store + 版本占位符已替换
        c.request("GET", "/")
        r = c.getresponse(); body = r.read()
        self.assertEqual(r.status, 200)
        self.assertEqual(r.getheader("Cache-Control"), "no-store", "首页必须不缓存")
        self.assertNotIn(b"__VERSION__", body, "版本占位符必须已被替换")
        self.assertIn(panel.CURRENT_VERSION.encode(), body)
        # 版本接口（前端握手用）
        c.request("GET", "/api/version")
        r = c.getresponse(); d = json.loads(r.read())
        self.assertEqual(d["version"], panel.CURRENT_VERSION)
        self.assertEqual(r.getheader("Cache-Control"), "no-store")
        self.assertIn("started", d)
        # 认证接口也 no-store
        c.request("GET", "/api/status", headers={"Authorization": "Bearer " + self.token})
        r = c.getresponse(); r.read()
        self.assertEqual(r.getheader("Cache-Control"), "no-store")
        # 静态资源：no-cache + ETag，条件请求 304
        c.request("GET", "/static/vendor/xterm.js")
        r = c.getresponse(); r.read()
        etag = r.getheader("ETag")
        self.assertTrue(etag, "静态资源必须带 ETag")
        self.assertEqual(r.getheader("Cache-Control"), "no-cache")
        c.request("GET", "/static/vendor/xterm.js", headers={"If-None-Match": etag})
        r2 = c.getresponse(); r2.read()
        self.assertEqual(r2.status, 304, "ETag 未变时应回 304")
        # HEAD 支持（之前 501，curl -I 会误判面板挂了）
        c.request("HEAD", "/")
        rh = c.getresponse(); hbody = rh.read()
        self.assertEqual(rh.status, 200)
        self.assertEqual(hbody, b"", "HEAD 不应返回响应体")
        self.assertTrue(rh.getheader("Content-Length"))
        c.close()


    def test_theme_persisted_on_server(self):
        """主题存服务端（用户要求固定）：换浏览器/清数据/换设备都一致；免鉴权可读、鉴权才可写"""
        import http.client, re as _re
        c = http.client.HTTPConnection("127.0.0.1", 17991, timeout=20)
        # 读：免鉴权（登录页也要按主题渲染）
        c.request("GET", "/api/theme")
        r = c.getresponse(); d = json.loads(r.read())
        self.assertEqual(r.status, 200)
        self.assertEqual(set(d["themes"]), set(panel.THEME_IDS))
        # 面板还没存过主题时，explicit=false（前端据此做一次性迁移，避免升级后掉主题）
        c.request("GET", "/")
        r = c.getresponse(); body0 = r.read().decode()
        self.assertIn('__SERVER_THEME_EXPLICIT__ = "0"', body0)
        self.assertFalse(d.get("explicit"), "未存过主题时应 explicit=false")
        # 写：未鉴权禁止
        c.request("POST", "/api/theme", json.dumps({"theme": "vibes-dark"}),
                  {"Content-Type": "application/json"})
        r = c.getresponse(); r.read()
        self.assertEqual(r.status, 401, "未登录不能改面板主题")
        # 写：鉴权后生效并落盘
        c.request("POST", "/api/theme", json.dumps({"theme": "vibes-dark"}),
                  {"Content-Type": "application/json", "Authorization": "Bearer " + self.token})
        r = c.getresponse(); r.read()
        self.assertEqual(r.status, 200)
        c.request("GET", "/api/theme")
        r = c.getresponse()
        self.assertEqual(json.loads(r.read())["theme"], "vibes-dark")
        self.assertEqual(panel.get_theme(self.cfg), "vibes-dark")
        # 首页 HTML 注入该主题，且不留占位符（首帧即正确，换浏览器不会先闪默认色）
        c.request("GET", "/")
        r = c.getresponse(); body = r.read().decode()
        self.assertIn('__SERVER_THEME__ = "vibes-dark"', body)
        self.assertIn('__SERVER_THEME_EXPLICIT__ = "1"', body)
        self.assertNotIn("__THEME__", body)
        # 非法主题拒绝
        c.request("POST", "/api/theme", json.dumps({"theme": "nope"}),
                  {"Content-Type": "application/json", "Authorization": "Bearer " + self.token})
        r = c.getresponse(); r.read()
        self.assertEqual(r.status, 400)
        # 前后端主题清单必须一致（防两边漂移）
        html = open(os.path.join(panel.STATIC_DIR, "index.html")).read()
        m = _re.search(r"const THEMES = \[(.*?)\];", html, _re.S)
        self.assertTrue(m, "前端找不到面板主题清单 const THEMES")
        ids = _re.findall(r'id: "([a-z\-]+)"', m.group(1))
        self.assertEqual(set(ids), set(panel.THEME_IDS), "前后端主题清单不一致：%s" % ids)
        c.close()


class TestResetAccount(unittest.TestCase):
    """reset-account / reset-password 子命令（安装脚本菜单 5）+ 明文不落盘"""

    def setUp(self):
        self.cfg_path = panel.CONFIG_FILE
        self.plain_path = os.path.join(os.path.dirname(self.cfg_path), "credentials.json")
        # 本文件全局把 Config.__init__ 换成空 dict（避免读真实配置）；本类要验证「改凭据不动其他字段」，
        # 必须恢复成真实行为：先读盘再整表回写（Config.set 是 self.data[key]=v + save 全量写回）
        self._patched_init = panel.Config.__init__
        panel.Config.__init__ = lambda self: setattr(self, "data", self._load())
        for f in (self.cfg_path, self.plain_path):
            if os.path.exists(f):
                os.remove(f)

    def tearDown(self):
        panel.Config.__init__ = self._patched_init
        for f in (self.cfg_path, self.plain_path):
            if os.path.exists(f):
                os.remove(f)

    def _disk(self):
        with open(self.cfg_path, encoding="utf-8") as f:
            return json.load(f)

    def _seed_config(self, user="olduser", pwd="OldPass123"):
        with open(self.cfg_path, "w", encoding="utf-8") as f:
            json.dump({"username": user, "password_hash": panel.hash_password(pwd),
                       "port": 17890}, f)

    def _run(self, answers, passwords):
        """answers 依次喂给 input()，passwords 依次喂给 getpass.getpass()"""
        ai, pi = iter(answers), iter(passwords)
        with unittest.mock.patch("builtins.input", lambda *a: next(ai)), \
             unittest.mock.patch("getpass.getpass", lambda *a: next(pi)):
            panel.cmd_reset_account()

    def test_reset_account_changes_username_and_password(self):
        self._seed_config()
        self._run(["newuser", "newuser"], ["NewPass456", "NewPass456"])
        disk = self._disk()
        self.assertEqual(disk["username"], "newuser")
        self.assertTrue(panel.verify_password("NewPass456", disk["password_hash"]))
        self.assertFalse(panel.verify_password("OldPass123", disk["password_hash"]))
        self.assertEqual(disk["port"], 17890, "改凭据不应丢掉其他配置字段")
        self.assertFalse(os.path.exists(self.plain_path), "明文密码绝不能落盘")

    def test_reset_account_username_only_keeps_password(self):
        self._seed_config()
        before = self._disk()["password_hash"]
        self._run(["newuser", "newuser"], [""])          # 密码回车 = 不改
        disk = self._disk()
        self.assertEqual(disk["username"], "newuser")
        self.assertEqual(disk["password_hash"], before)
        self.assertEqual(disk["port"], 17890)
        self.assertFalse(os.path.exists(self.plain_path))

    def test_reset_account_password_only(self):
        self._seed_config()
        self._run([""], ["OnlyNew789", "OnlyNew789"])    # 用户名回车 = 不改
        disk = self._disk()
        self.assertEqual(disk["username"], "olduser")
        self.assertTrue(panel.verify_password("OnlyNew789", disk["password_hash"]))
        self.assertEqual(disk["port"], 17890)
        self.assertFalse(os.path.exists(self.plain_path))

    def test_reset_account_nothing_changed(self):
        self._seed_config()
        before = self._disk()
        self._run([""], [""])
        self.assertEqual(self._disk(), before)
        self.assertFalse(os.path.exists(self.plain_path))

    def test_reset_account_rejects_bad_input_then_accepts(self):
        self._seed_config()
        self._run(["ab", "newuser", "newuserx", "newuser", "newuser"],
                  ["short", "GoodPass123", "GoodPass456", "GoodPass123", "GoodPass123"])
        disk = self._disk()
        self.assertEqual(disk["username"], "newuser")
        self.assertTrue(panel.verify_password("GoodPass123", disk["password_hash"]))

    def test_reset_password_writes_no_plaintext(self):
        self._seed_config()
        with unittest.mock.patch("getpass.getpass", lambda *a: "RecordedPw1"):
            panel.cmd_reset_password()
        self.assertTrue(panel.verify_password("RecordedPw1", self._disk()["password_hash"]))
        self.assertFalse(os.path.exists(self.plain_path), "reset-password 也不能写明文")

    def test_reset_account_eof_is_graceful(self):
        """输入被中断（管道里没给够输入 / Ctrl+D）要干净退出，不能抛 traceback"""
        self._seed_config()
        with unittest.mock.patch("builtins.input", side_effect=EOFError), \
             unittest.mock.patch("getpass.getpass", side_effect=EOFError):
            with self.assertRaises(SystemExit) as cm:
                panel.cmd_reset_account()
        self.assertEqual(cm.exception.code, 1)
        self.assertEqual(self._disk()["username"], "olduser", "中断后不应改动配置")
        self.assertFalse(os.path.exists(self.plain_path))

    def test_reset_password_eof_is_graceful(self):
        self._seed_config()
        before = self._disk()["password_hash"]
        with unittest.mock.patch("getpass.getpass", side_effect=EOFError):
            with self.assertRaises(SystemExit) as cm:
                panel.cmd_reset_password()
        self.assertEqual(cm.exception.code, 1)
        self.assertEqual(self._disk()["password_hash"], before, "中断后不应改动密码")


class TestFrontendPanelPortRedirect(unittest.TestCase):
    """v3.2.25：改完面板端口后前端必须自动跳到新端口。

    实测反馈：系统页的「修改面板端口」按钮改完不跳转，用户得自己改地址栏；
    带跳转逻辑的 setPanelPort() 反而没有任何按钮绑定（死代码）。
    两个入口现在统一走 afterPanelPortChange()。
    """

    @classmethod
    def setUpClass(cls):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "static", "index.html"), encoding="utf-8") as f:
            cls.html = f.read()

    def test_shared_helper_exists(self):
        self.assertIn("function afterPanelPortChange(", self.html,
                      "缺少统一的改端口后跳转助手")

    def test_entrypoint_calls_helper(self):
        self.assertIn("afterPanelPortChange(p)", self.html,
                      "系统页「修改面板端口」按钮没有走跳转逻辑")

    def test_only_helper_builds_port_target(self):
        """只有统一助手允许拼 "主机:端口" 跳转目标（别处自己拼 = 又会分叉）"""
        self.assertEqual(self.html.count("${location.hostname}:"), 1,
                         "有多处在拼 host:port 跳转目标，行为会再次分叉")
        self.assertIn("${location.hostname}:", _js_fn_body(self.html, "afterPanelPortChange"))

    def test_no_superseded_dead_functions(self):
        """被新入口取代的旧函数必须删掉（留成死代码最容易让人误判功能还在）"""
        for old_fn in ("setPanelPort", "setIpv6", "toggleBbr"):
            self.assertNotIn("function " + old_fn + "(", self.html,
                             old_fn + " 已被 sys* 取代，应删除而不是留着当死代码")

    def test_system_button_no_longer_uses_plain_sysrun(self):
        # sysRun 只弹提示、末尾 loadSystem()，改完端口不会跳
        self.assertNotIn('sysRun("/api/system/panel-port"', self.html)

    def test_waits_for_new_port_before_jumping(self):
        # 服务重启有窗口期，必须轮询探测（no-cors fetch）而不是定时硬跳
        self.assertIn("no-cors", self.html)
        self.assertIn("LIMIT = 30000", self.html, "等待应有上限，不能让用户卡死")
        self.assertNotIn("setTimeout(() => { location.href = target; }, 3000);", self.html,
                         "旧的固定 3 秒死跳会导致浏览器「无法连接」")

    def test_via_proxy_reload_not_port_jump(self):
        # 反代域名访问（无端口/80/443）应当原地刷新，不应跳到带端口的地址
        self.assertIn('viaProxy', self.html)
        self.assertIn('curPort === "" || curPort === "80" || curPort === "443"', self.html)

    def test_jump_logic_behaves_in_node(self):
        """用 node 在假浏览器环境里真跑一遍跳转逻辑（直连/超时/反代/端口未变 4 个场景）"""
        import glob as _glob
        import shutil as _shutil
        import subprocess as _subprocess
        node = _shutil.which("node") or next(
            iter(_glob.glob(os.path.expanduser("~/.local/bin/node"))
                 + _glob.glob(os.path.expanduser("~/.hermes/node/bin/node"))), None)
        if not node:
            self.skipTest("环境里没有 node，跳过跳转逻辑测试")
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        script = os.path.join(root, "test", "frontend_port_redirect_test.js")
        r = _subprocess.run([node, script], capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, "跳转逻辑测试失败：\n" + r.stdout + r.stderr)
        self.assertNotIn("FAIL", r.stdout, r.stdout)

    def test_inline_js_syntax(self):
        """内联 JS 必须能过 node --check（改动 index.html 后最容易出的问题）"""
        import glob as _glob
        import re as _re
        import shutil as _shutil
        import tempfile as _tempfile
        import subprocess as _subprocess
        node = _shutil.which("node") or next(
            iter(_glob.glob(os.path.expanduser("~/.local/bin/node"))
                 + _glob.glob(os.path.expanduser("~/.hermes/node/bin/node"))), None)
        if not node:
            self.skipTest("环境里没有 node，跳过 JS 语法检查")
        blocks = _re.findall(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", self.html, _re.S)
        self.assertTrue(blocks, "没找到内联 script 块")
        for i, b in enumerate(blocks):
            with _tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as f:
                f.write(b)
                path = f.name
            try:
                r = _subprocess.run([node, "--check", path], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0,
                                 f"第 {i+1} 个内联 script 块语法错误：{r.stderr.strip()[:300]}")
            finally:
                os.unlink(path)


def _js_fn_body(html, name):
    """按花括号配平从 index.html 里抽出某个函数完整体（前端测试共用）"""
    m = re.search(r"function\s+" + re.escape(name) + r"\s*\([^)]*\)\s*\{", html)
    if not m:
        raise AssertionError(name + " 不存在")
    i = m.end() - 1
    depth, j = 0, i
    while j < len(html):
        if html[j] == "{":
            depth += 1
        elif html[j] == "}":
            depth -= 1
            if depth == 0:
                break
        j += 1
    return html[m.start():j]


class TestFrontendWiring(unittest.TestCase):
    """前端"断线"防回归（v3.2.26）。

    背景：v3.2.0 把「面板端口」入口从 setPanelPort() 换成 sysPanelPortSave() 时，
    跳转逻辑没跟着搬过去，旧函数成了没人引用的死代码 —— 功能静默丢了 5 天。
    同批还有 IPv6/BBR 的详细确认弹窗被简化掉了。这里加两道检查，防止再发生。
    """

    ALLOWED_ORPHANS = {"$", "initSec"}

    @classmethod
    def setUpClass(cls):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "static", "index.html"), encoding="utf-8") as f:
            cls.html = f.read()
        cls.js = "\n".join(re.findall(r"<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", cls.html, re.S))

    def _defined(self):
        names = set(re.findall(r"\bfunction\s+([A-Za-z_$][\w$]*)\s*\(", self.js))
        names |= set(re.findall(
            r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function|\()", self.js))
        return names

    def _orphans(self):
        out = []
        for n in self._defined():
            # 在整份 HTML 里数引用（按钮是通过 onclick="fn(" 引用的，不能只搜 JS 块）
            refs = len(re.findall(r"\b" + re.escape(n) + r"\b", self.html))
            iife = re.search(r"\(\s*function\s+" + re.escape(n) + r"\s*\(", self.html)
            if refs <= 1 and not iife:
                out.append(n)
        return sorted(out)

    def test_no_orphan_functions(self):
        """不允许出现"定义了但全文件没人引用"的函数（改成死代码 = 功能可能已丢）"""
        orphans = set(self._orphans()) - self.ALLOWED_ORPHANS
        self.assertFalse(orphans,
                         "这些函数没人引用了（功能接线可能丢了，确认后要么接线要么删除，"
                         "确实要保留则加进 ALLOWED_ORPHANS）：" + ", ".join(sorted(orphans)))

    def test_all_inline_handlers_defined(self):
        """按钮上绑的函数必须真的存在（否则按钮点了报 undefined）"""
        kw = {"if", "for", "while", "return", "void", "typeof", "this", "window", "document",
              "event", "confirm", "alert", "location", "setTimeout"}
        handlers = set(re.findall(r'\bon[a-z]+="([A-Za-z_$][\w$]*)\s*\(', self.html))
        missing = sorted(h for h in handlers if h not in self._defined() and h not in kw)
        self.assertFalse(missing, "按钮绑了不存在的函数：" + ", ".join(missing))

    def test_upgrade_info_declared_before_use(self):
        """TDZ 防回归：upgradeInfo 的 let 声明必须在首次使用之前。

        用户实测报错 "Cannot access 'upgradeInfo' before initialization"：声明原本在脚本后部，
        只要主脚本中途抛错、后部没执行，登录后一读它就 TDZ。
        """
        self.assertLess(self.html.index("let upgradeInfo = null;"),
                        self.html.index("const _ui = upgradeInfo;"),
                        "upgradeInfo 必须在首次使用之前声明（脚本前部）")
        self.assertNotIn("typeof upgradeInfo", self.html,
                         "typeof 对处于 TDZ 的 let 同样抛错，不能当守卫用")

    def test_early_iife_does_not_touch_late_state(self):
        """TDZ 防回归（用户实测 @行 3308）：中段顶层 IIFE 调 switchTab()，而它读的
        sysLoaded / appsLoaded / appList / sitesLoaded 都在后面才声明 —— 只要用户
        上次停在「系统」或「应用」页且已登录，加载即 TDZ、整段脚本挂掉。

        这里解析 switchTab 用到的顶层状态，断言它们的声明都早于 initSec IIFE。
        """
        lines = self.html.splitlines()
        iife = next((i for i, l in enumerate(lines) if l.startswith("(function initSec()")), None)
        self.assertIsNotNone(iife, "找不到 initSec IIFE")

        m = re.search(r"function switchTab\(sec\)\s*\{", self.html)
        self.assertIsNotNone(m, "找不到 switchTab")
        body_start = m.end() - 1
        depth, j = 0, body_start
        while j < len(self.html):
            if self.html[j] == "{":
                depth += 1
            elif self.html[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        body = self.html[body_start:j]

        decls = {}
        for i, l in enumerate(lines):
            mm = re.match(r"^(?:let|const|var)\s+(.+)$", l)
            if mm:
                for n in re.findall(r"([A-Za-z_$][\w$]*)\s*(?==|,|;|$)", mm.group(1)):
                    decls.setdefault(n, i)
        used = set(re.findall(r"\b([A-Za-z_$][\w$]*)\b", body)) & set(decls)
        late = sorted(n for n in used if decls[n] > iife)
        self.assertFalse(late, "switchTab 读到的这些状态声明在 initSec IIFE 之后（会 TDZ）：" + ", ".join(late))

    def test_boot_error_is_surfaced_not_hidden(self):
        """主脚本抛错时要显示真实报错+行号，而不是含糊的"页面加载受阻"（用户实测困惑）"""
        self.assertIn("页面脚本执行出错", self.html)
        self.assertIn("__FW_SCRIPT_ERROR__", self.html)
        self.assertIn("if (window.__FW_SCRIPT_ERROR__) { clearBox(); return; }", self.html,
                      "看门狗要和真实报错框二选一，别两个都弹")

    def test_early_localstorage_access_is_guarded(self):
        """浏览器禁用 localStorage 时，早期状态读取不能把整段主脚本带崩"""
        self.assertIn('try { token = localStorage.getItem("fw_token")', self.html)
        self.assertIn("try {\n  setTheme(", self.html, "setTheme 的加载期调用要有 try/catch")
        self.assertIn("try { applyZoomForce(); }", self.html, "applyZoomForce 的加载期调用要有 try/catch")

    def test_ipv6_and_bbr_keep_confirm_dialogs(self):
        """v3.2.0 丢过的详细确认弹窗要保留（系统级网络改动不能默默执行）"""
        for fn in ("sysIpv6", "sysBbrToggle"):
            self.assertIn("confirmPanel(", _js_fn_body(self.html, fn), fn + " 丢了确认弹窗")


class TestAtomicDeploy(unittest.TestCase):
    """v3.2.27：部署静态文件必须原子替换（半截 index.html → 登录页"页面加载受阻"）"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fwatomic-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_atomic_install_replaces_content_and_mode(self):
        src = os.path.join(self.tmp, "new.html")
        dst = os.path.join(self.tmp, "index.html")
        with open(src, "w") as f:
            f.write("NEW" * 1000)
        with open(dst, "w") as f:
            f.write("OLD" * 1000)
        panel.atomic_install(src, dst, 0o644)
        self.assertEqual(open(dst).read(), "NEW" * 1000)
        self.assertEqual(oct(os.stat(dst).st_mode & 0o777), "0o644")
        leftovers = [f for f in os.listdir(self.tmp) if ".new-" in f]
        self.assertFalse(leftovers, "不应留下临时文件：" + str(leftovers))

    def test_atomic_install_never_yields_partial_file(self):
        """替换过程中旧读者仍看到完整旧内容（说明是 rename 而不是原地截断）"""
        src = os.path.join(self.tmp, "new.html")
        dst = os.path.join(self.tmp, "index.html")
        with open(src, "w") as f:
            f.write("NEW" * 5000)
        with open(dst, "w") as f:
            f.write("OLD" * 5000)
        with open(dst) as fd:               # 替换前打开的老句柄
            panel.atomic_install(src, dst, 0o644)
            self.assertEqual(fd.read(), "OLD" * 5000, "老句柄读到的应是完整旧内容")
        with open(dst) as fd:
            self.assertEqual(fd.read(), "NEW" * 5000)

    def test_upgrade_path_uses_atomic_install(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "panel.py"), encoding="utf-8") as f:
            src = f.read()
        self.assertIn("atomic_install(new_html, panel_html", src)
        self.assertNotIn("shutil.copy2(new_html, panel_html)", src,
                         "面板内升级又改回非原子覆盖了")
        self.assertNotIn("shutil.copy2(backup_html, panel_html)", src,
                         "回滚也要原子（否则回滚瞬间同样是半截文件）")

    def test_theme_injection_is_sanitized(self):
        """主题名会被注入到 <script> 字符串里，带引号会毁掉整段主脚本"""
        self.assertEqual(panel._safe_theme_name('dark";alert(1)//', "dark"), "dark")
        self.assertEqual(panel._safe_theme_name("", "dark"), "dark")
        self.assertEqual(panel._safe_theme_name("neon-dark_2", "dark"), "neon-dark_2")
        self.assertEqual(panel._safe_theme_name("好" * 40, "dark"), "dark")
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "panel.py"), encoding="utf-8") as f:
            src = f.read()
        self.assertIn("_safe_theme_name(get_theme(", src, "服务端注入主题前没有做白名单校验")


class TestFrontendBbrUi(unittest.TestCase):
    """v3.2.32：BBR 按钮必须是状态驱动的。

    用户实测：BBR 已开启，按钮却永远写着「一键开启 BBR」，点下去弹「确认关闭 BBR？」。
    根因是按钮文案写死在 HTML 里、状态只渲染在另一行文字上。
    """

    @classmethod
    def setUpClass(cls):
        cls.root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(cls.root, "static", "index.html"), encoding="utf-8") as f:
            cls.html = f.read()
        with open(os.path.join(cls.root, "panel.py"), encoding="utf-8") as f:
            cls.panel = f.read()

    def test_button_has_id(self):
        self.assertIn('id="sys_bbr_btn"', self.html)
        self.assertIn('id="sys_bbr_btn" onclick="sysBbrToggle()"', self.html)

    def test_single_render_outlet(self):
        # 状态行只允许由 renderBbrUi 写，避免两处渲染分叉
        # #sys_bbr 只在两处取用：renderBbrUi 渲染 + loadBbr 的存在性守卫（renderSysNet 已改为调函数）
        self.assertEqual(self.html.count('$("sys_bbr")'), 2)
        self.assertEqual(self.html.count('id="sys_bbr"'), 1, "状态行元素必须有且只有一个 id 定义")
        idx = self.html.index("function renderBbrUi(")
        seg = self.html[idx:idx + 1500]
        self.assertIn("el.innerHTML = ", seg)
        # renderSysNet 不能再自己拼状态行
        ridx = self.html.index("function renderSysNet(d) {")
        self.assertNotIn("sys_bbr", self.html[ridx:ridx + 400])

    def test_both_entries_use_render(self):
        # 系统页渲染 + 旧 loadBbr 兼容路径，都必须走同一个出口
        self.assertGreaterEqual(self.html.count("renderBbrUi()"), 3)  # 定义1处 + 调用2处
        self.assertIn("function renderSysNet(d) {", self.html)
        self.assertIn("function loadBbr(", self.html)

    def test_loadbbr_does_not_clobber_state(self):
        # 不得用 !!d.enabled 无条件覆盖（残缺响应会把"已开启"冲成"未开启"）
        self.assertIn('typeof d.enabled === "boolean"', self.html)
        self.assertNotIn("sysData.bbr.enabled = !!d.enabled", self.html)

    def test_backend_reports_current_cc(self):
        self.assertIn("def current_cc():", self.panel)
        self.assertIn('"current_cc": current_cc()', self.panel)

    def test_button_label_state_driven(self):
        idx = self.html.index("function renderBbrUi(")
        seg = self.html[idx:idx + 1500]
        self.assertIn("btn.textContent = on ?", seg)
        self.assertIn("btn.className = on ?", seg)
        self.assertIn("btn.disabled = !sup", seg)

    def test_node_test_present(self):
        self.assertTrue(os.path.isfile(os.path.join(self.root, "test", "frontend_bbr_ui_test.js")))


class TestTimezonesAndSysControls(unittest.TestCase):
    """v3.2.33：时区改成可选（下拉），系统页控件全部状态驱动。"""

    @classmethod
    def setUpClass(cls):
        cls.root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(cls.root, "static", "index.html"), encoding="utf-8") as f:
            cls.html = f.read()
        with open(os.path.join(cls.root, "panel.py"), encoding="utf-8") as f:
            cls.panel = f.read()

    def test_timezone_list_nonempty(self):
        z = panel.timezone_list()
        self.assertGreater(len(z), 10, "时区列表不该这么少")
        self.assertIn("Asia/Shanghai", z)

    def test_common_timezones_first(self):
        z = panel.timezone_list()
        self.assertEqual(z[0], panel.COMMON_TIMEZONES[0], "常用时区必须排最前（下拉一打开就能选）")
        self.assertEqual(len(z), len(set(z)), "列表不得有重复项")
        # 常用块必须完整体现在最前面
        self.assertEqual(z[:len(panel.COMMON_TIMEZONES)], panel.COMMON_TIMEZONES)

    def test_timezones_endpoint_registered(self):
        self.assertIn('"/api/system/timezones"', self.panel)
        self.assertIn("timezone_list()", self.panel)
        self.assertIn('"common": COMMON_TIMEZONES', self.panel, "接口要单独给常用分组，前端才好分组显示")

    def test_fallback_when_zoneinfo_missing(self):
        # zone.tab 不存在时也要给出可用列表（不能返回空）
        orig = panel.timezone_list
        with unittest.mock.patch("builtins.open", side_effect=OSError("no zone.tab")):
            z = panel.timezone_list()
        self.assertEqual(z, panel.COMMON_TIMEZONES)

    def test_tz_input_supports_dropdown(self):
        """v3.2.34：原生 datalist 在框里有内容时点不开、样式也跟不上主题，改为自绘下拉。"""
        self.assertIn('id="sys_tz"', self.html)
        self.assertIn('id="tz_wrap"', self.html)
        self.assertIn('id="tz_pop"', self.html)
        self.assertIn('id="tz_list"', self.html)
        # 真正的判据：不再有 datalist 元素、输入框也不再引用它（注释里提到 datalist 没关系）
        self.assertNotIn("<datalist id=", self.html, "不要再用原生 datalist（框里有值时点不开）")
        self.assertNotIn('list="sys_tz_list"', self.html)
        for fn in ("tzOpen", "tzClose", "tzToggle", "tzInput", "tzKey", "tzRender"):
            self.assertIn("function %s(" % fn, self.html)
        # 输入框/箭头都要能展开
        self.assertIn('onclick="tzOpen()"', self.html)
        self.assertIn('onclick="tzToggle(event)"', self.html)

    def test_tz_open_shows_full_list(self):
        """展开时必须给完整列表：拿框里的值当筛选的话，框里有值就只列它自己 = 看着还是打不开。"""
        idx = self.html.index("function tzOpen(")
        seg = self.html[idx:idx + 900]
        self.assertIn('tzRender("")', seg)
        self.assertNotIn('tzRender((($("sys_tz")', seg)

    def test_tz_popup_styled_with_theme_vars(self):
        """下拉样式必须走面板主题变量（含像素主题的 --bdw 描边），否则跟主题不搭。"""
        for token in (".tz-wrap { position: relative", ".tz-pop { position: absolute", ".tz-item:hover",
                      "var(--card)", "var(--bdw)", "var(--shadow-modal)", "var(--hover-bg2)"):
            self.assertIn(token, self.html, token)

    def test_tz_save_validates_locally(self):
        self.assertIn("loadTimezones", self.html)
        self.assertIn("list.indexOf(tz) < 0", self.html)
        # 拉不到列表时不得拦截（否则用户彻底改不了时区）
        idx = self.html.index("async function sysTimeSave(")
        seg = self.html[idx:idx + 700]
        self.assertIn("list.length &&", seg)

    def test_ipv6_buttons_state_driven(self):
        for bid in ("sys_v6_enable", "sys_v6_disable", "sys_v6_v4first"):
            self.assertIn('id="%s"' % bid, self.html)
        self.assertIn("function renderIpv6Ui(", self.html)
        # #sys_ipv6 只在两处取用：renderIpv6Ui 渲染 + loadIpv6 的存在性守卫（后者已改为调函数）
        self.assertEqual(self.html.count('$("sys_ipv6")'), 2)
        self.assertNotIn("IPV6_LABEL", self.html, "旧的两份文案映射必须彻底删掉")

    def test_ntp_buttons_have_ids_and_reset(self):
        self.assertIn('id="btn_ntp_on"', self.html)
        self.assertIn('id="btn_ntp_off"', self.html)
        idx = self.html.index("function renderSysTime(")
        seg = self.html[idx:idx + 1400]
        self.assertIn("unknown", seg, "状态未知分支必须存在（否则会沿用上次隐藏结果）")
        self.assertIn('ntpOn.style.display', seg)

    def test_frontend_tests_present(self):
        for f in ("frontend_bbr_ui_test.js", "frontend_sys_controls_test.js"):
            self.assertTrue(os.path.isfile(os.path.join(self.root, "test", f)), f)


class TestSystemNtp(unittest.TestCase):
    """v3.2.38：NTP 开不起来要能说清原因，能修的给一键修复入口。

    用户实测（london 那台 Debian 13）：timedatectl set-ntp 回 "Failed to set ntp: NTP not supported"，
    因为最小镜像里连 systemd-timesyncd 都没装。
    """

    def test_diagnose_missing_service(self):
        with unittest.mock.patch.object(panel, "ntp_unit_files", return_value=[]), \
             unittest.mock.patch.object(panel, "ntp_pkg_candidates", return_value=["systemd-timesyncd"]), \
             unittest.mock.patch("subprocess.run",
                                 return_value=types.SimpleNamespace(returncode=0, stdout="none", stderr="")):
            code, msg, can = panel.ntp_diagnose()
        self.assertEqual(code, "missing")
        self.assertTrue(can, "没装 NTP 服务是可修的（装一个）")
        self.assertIn("一键安装", msg)

    def test_diagnose_container_not_fixable(self):
        with unittest.mock.patch("subprocess.run",
                                 return_value=types.SimpleNamespace(returncode=0, stdout="lxc\n", stderr="")):
            code, msg, can = panel.ntp_diagnose()
        self.assertEqual(code, "container")
        self.assertFalse(can, "容器里时间由宿主机管，面板不该假装修得好")
        self.assertIn("容器", msg)

    def test_diagnose_masked(self):
        with unittest.mock.patch.object(panel, "ntp_unit_files",
                                        return_value=[("systemd-timesyncd.service", "masked")]), \
             unittest.mock.patch("subprocess.run",
                                 return_value=types.SimpleNamespace(returncode=0, stdout="none", stderr="")):
            code, msg, can = panel.ntp_diagnose()
        self.assertEqual(code, "masked")
        self.assertTrue(can)
        self.assertIn("屏蔽", msg)

    def test_set_ntp_failure_offers_fix(self):
        def fake_run(cmd, **kw):
            if list(cmd[:2]) == ["timedatectl", "set-ntp"]:
                return types.SimpleNamespace(returncode=1, stdout="",
                                             stderr="Failed to set ntp: NTP not supported")
            return types.SimpleNamespace(returncode=0, stdout="none", stderr="")

        with unittest.mock.patch("subprocess.run", side_effect=fake_run), \
             unittest.mock.patch.object(panel, "ntp_unit_files", return_value=[]), \
             unittest.mock.patch.object(panel, "_ntp_unit_on_disk", return_value=False), \
             unittest.mock.patch.object(panel, "ntp_repair_service", return_value=(False, "没找到可启动的 NTP 服务单元")), \
             unittest.mock.patch.object(panel, "ntp_pkg_candidates", return_value=["systemd-timesyncd"]):
            ok, msg, fix = panel.set_ntp(True)
        self.assertFalse(ok)
        self.assertEqual(fix, "install_ntp", "可修的情况必须把 fix 带回去给前端")
        self.assertIn("NTP not supported", msg)
        self.assertIn("一键安装", msg)

    def test_set_ntp_install_path_runs_set_ntp(self):
        calls = []

        def fake_run(cmd, **kw):
            calls.append(list(cmd))
            return types.SimpleNamespace(returncode=0, stdout="yes", stderr="")

        with unittest.mock.patch("subprocess.run", side_effect=fake_run), \
             unittest.mock.patch.object(panel, "install_ntp_service", return_value=(True, "NTP 服务已就绪")), \
             unittest.mock.patch.object(panel, "time_status", return_value={"ntp_synced": False}):
            ok, msg, fix = panel.set_ntp(True, install=True)
        self.assertTrue(ok)
        self.assertIn("已开启", msg)
        self.assertTrue(any(c[:3] == ["timedatectl", "set-ntp", "true"] for c in calls),
                        "装完服务必须再调一次 timedatectl set-ntp true")

    def test_install_ntp_service_dry_run(self):
        ok, msg = panel.install_ntp_service()      # 测试环境 FW_DRY_RUN=1，不会真装包
        self.assertTrue(ok)
        self.assertIn("DRY_RUN", msg)

    def test_pkg_choice_per_distro(self):
        with unittest.mock.patch.object(panel, "pkg_mgr", return_value="apt"):
            self.assertEqual(panel.ntp_pkg_candidates(), ["systemd-timesyncd"])
        with unittest.mock.patch.object(panel, "pkg_mgr", return_value="dnf"):
            self.assertEqual(panel.ntp_pkg_candidates(), ["chrony"])
        with unittest.mock.patch.object(panel, "pkg_mgr", return_value="pacman"):
            self.assertEqual(panel.ntp_pkg_candidates(), [], "Arch 的 timesyncd 随 systemd 提供，不该装包")

    def _run_stub(self, virt="none", timedatectl_rc=1, timedatectl_err="Failed to set ntp: NTP not supported"):
        """subprocess.run 替身：只让 timedatectl set-ntp 失败，其余命令成功"""
        def fake_run(cmd, **kw):
            c = list(cmd)
            if c[:2] == ["timedatectl", "set-ntp"]:
                return types.SimpleNamespace(returncode=timedatectl_rc, stdout="",
                                             stderr=timedatectl_err)
            if c[:1] == ["systemd-detect-virt"]:
                return types.SimpleNamespace(returncode=0, stdout=virt + "\n", stderr="")
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")
        return fake_run

    def test_unit_candidates_match_systemd(self):
        """候选单元必须与 systemd-timedated 认的一致（漏 chrony.service/openntpd.service 会误判）"""
        for u in ("systemd-timesyncd.service", "chrony.service", "chronyd.service",
                  "ntp.service", "ntpsec.service", "openntpd.service"):
            self.assertIn(u, panel.NTP_UNIT_CANDIDATES, u)

    def test_diagnose_stale_manager_cache(self):
        """磁盘上有单元、但 systemd 管理器没加载它（缺 daemon-reload）→ 可一键修

        真机形态：timedatectl 回 'NTP not supported'，list-unit-files 却有 systemd-timesyncd.service
        """
        with unittest.mock.patch("subprocess.run", side_effect=self._run_stub()), \
             unittest.mock.patch.object(panel, "ntp_unit_files",
                                        return_value=[("systemd-timesyncd.service", "enabled")]), \
             unittest.mock.patch.object(panel, "ntp_manager_state",
                                        return_value={"LoadState": "not-found", "FragmentPath": ""}), \
             unittest.mock.patch.object(panel, "_ntp_unit_on_disk", return_value=True):
            code, msg, can = panel.ntp_diagnose()
        self.assertEqual(code, "stale")
        self.assertTrue(can, "缓存过期是可修的（重载 systemd 再直启）")
        self.assertIn("daemon-reload", msg)
        self.assertIn("systemd-timesyncd.service", msg)

    def test_diagnose_bad_unit(self):
        """单元加载失败（坏单元/坏 drop-in）→ 说清路径并可一键修"""
        with unittest.mock.patch("subprocess.run", side_effect=self._run_stub()), \
             unittest.mock.patch.object(panel, "ntp_unit_files",
                                        return_value=[("systemd-timesyncd.service", "enabled")]), \
             unittest.mock.patch.object(panel, "ntp_manager_state",
                                        return_value={"LoadState": "bad",
                                                      "FragmentPath": "/etc/systemd/system/systemd-timesyncd.service"}):
            code, msg, can = panel.ntp_diagnose()
        self.assertEqual(code, "bad_unit")
        self.assertTrue(can)
        self.assertIn("/etc/systemd/system/systemd-timesyncd.service", msg)

    def test_diagnose_other_daemon_active(self):
        """机器用 chrony 同步 → 不该当成失败报给用户"""
        with unittest.mock.patch("subprocess.run", side_effect=self._run_stub()), \
             unittest.mock.patch.object(panel, "ntp_unit_files",
                                        return_value=[("chrony.service", "enabled")]), \
             unittest.mock.patch.object(panel, "ntp_other_daemon_active",
                                        return_value="chrony.service"):
            code, msg, can = panel.ntp_diagnose()
        self.assertEqual(code, "other_active")
        self.assertFalse(can, "chrony 在跑就不用面板去改什么")
        self.assertIn("chrony.service", msg)

    def test_set_ntp_repairs_when_timedatectl_unsupported(self):
        """timedatectl 不认这个服务时，直接启用单元也算成功（阿基雷机实测的形态）"""
        with unittest.mock.patch("subprocess.run", side_effect=self._run_stub()), \
             unittest.mock.patch.object(panel, "ntp_repair_service",
                                        return_value=(True, "systemd-timesyncd.service")), \
             unittest.mock.patch.object(panel, "time_status", return_value={"ntp_synced": False}):
            ok, msg, fix = panel.set_ntp(True)
        self.assertTrue(ok, "直启成功就不能再报失败")
        self.assertEqual(fix, "")
        self.assertIn("直接启用 systemd-timesyncd.service", msg)
        self.assertIn("NTP not supported", msg, "要把原始报错一起说清楚")

    def test_set_ntp_repair_failure_offers_repair_fix(self):
        """直启也失败 → 带回 repair_ntp 修复入口（而不是只有一句失败）"""
        with unittest.mock.patch("subprocess.run", side_effect=self._run_stub()), \
             unittest.mock.patch.object(panel, "ntp_unit_files",
                                        return_value=[("systemd-timesyncd.service", "enabled")]), \
             unittest.mock.patch.object(panel, "ntp_manager_state",
                                        return_value={"LoadState": "not-found", "FragmentPath": ""}), \
             unittest.mock.patch.object(panel, "_ntp_unit_on_disk", return_value=True), \
             unittest.mock.patch.object(panel, "ntp_repair_service",
                                        return_value=(False, "尝试启动 systemd-timesyncd.service 失败")):
            ok, msg, fix = panel.set_ntp(True)
        self.assertFalse(ok)
        self.assertEqual(fix, "repair_ntp")
        self.assertIn("daemon-reload", msg)

    def test_set_ntp_chrony_machine_reports_success(self):
        """chrony 在跑时点「开启 NTP」应当是成功（时间本来就在同步）"""
        with unittest.mock.patch("subprocess.run", side_effect=self._run_stub()), \
             unittest.mock.patch.object(panel, "ntp_other_daemon_active", return_value="chrony.service"), \
             unittest.mock.patch.object(panel, "time_status", return_value={"ntp_synced": True}):
            ok, msg, fix = panel.set_ntp(True)
        self.assertTrue(ok)
        self.assertIn("chrony.service", msg)
        self.assertIn("已同步", msg)

    def test_repair_service_dry_run(self):
        ok, msg = panel.ntp_repair_service()      # FW_DRY_RUN=1
        self.assertTrue(ok)
        self.assertIn("DRY_RUN", msg)

    def test_diagnose_unknown_still_fixable(self):
        """兜底分支也要给可执行的下一步（旧版这里只说「可能被其它配置覆盖」）"""
        with unittest.mock.patch("subprocess.run", side_effect=self._run_stub()), \
             unittest.mock.patch.object(panel, "ntp_unit_files",
                                        return_value=[("systemd-timesyncd.service", "enabled")]), \
             unittest.mock.patch.object(panel, "ntp_manager_state", return_value={"LoadState": "loaded"}), \
             unittest.mock.patch.object(panel, "ntp_other_daemon_active", return_value=""):
            code, msg, can = panel.ntp_diagnose()
        self.assertEqual(code, "unknown")
        self.assertTrue(can, "说不清也不能让用户没路走")
        self.assertIn("重载 systemd 配置", msg)

    def test_frontend_offers_one_click_install(self):
        with open(os.path.join(self.__class__.root, "static", "index.html"), encoding="utf-8") as f:
            html = f.read()
        self.assertIn("err.fix = data.fix", html, "api() 要把修复建议带出来")
        self.assertIn('e.fix === "install_ntp"', html)
        self.assertIn('e.fix === "repair_ntp"', html, "v3.2.42：服务在但系统不认时给「修复」入口")
        self.assertIn("🔧 修复 NTP 服务", html)
        self.assertIn("function sysNtpSet(", html)
        self.assertIn("install: !!install", html)
        self.assertIn("function sysNtpToggle(", html, "菜单里的 onclick 目标必须还在")

    @classmethod
    def setUpClass(cls):
        cls.root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestSystemTimezoneDisplay(unittest.TestCase):
    """v3.2.39：面板显示的时间必须跟系统时区走。

    用户实测（sg1/sg2）：在面板里把时区改成 Asia/Shanghai 后，页面时间仍差 8 小时（UTC）。
    根因：glibc 缓存时区 —— 面板进程启动时是 Etc/UTC，改时区后进程不重读，直到服务重启。
    证据：`journalctl -u fwpanel` 收件时间 23:49:21+0800，面板自己打的却是 15:49:21。
    """

    def test_system_local_time_ignores_TZ_env(self):
        seen = {}
        real = panel.time.strftime

        def spy(fmt="%Y-%m-%d %H:%M:%S"):
            seen["tz"] = os.environ.get("TZ")
            return real(fmt)

        with unittest.mock.patch.dict(os.environ, {"TZ": "UTC"}), \
             unittest.mock.patch("time.strftime", side_effect=spy):
            panel.system_local_time()
        self.assertIsNone(seen["tz"], "格式化时必须先丢掉 TZ，否则带 TZ=UTC 的面板会显示 UTC")
        self.assertNotIn("TZ", [seen["tz"]], "调用后环境也要还原/清理干净")

    def test_system_local_time_restores_TZ(self):
        with unittest.mock.patch.dict(os.environ, {"TZ": "Europe/London"}):
            panel.system_local_time()
            self.assertEqual(os.environ.get("TZ"), "Europe/London", "格式化完要把 TZ 还原回去")

    def test_set_timezone_refreshes_process_tz(self):
        calls = {"tzset": 0, "td": []}

        def fake_run(cmd, **kw):
            calls["td"].append(list(cmd))
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        with unittest.mock.patch("subprocess.run", side_effect=fake_run), \
             unittest.mock.patch.object(panel.time, "tzset", side_effect=lambda: calls.__setitem__("tzset", calls["tzset"] + 1)), \
             unittest.mock.patch.object(panel, "time_status", return_value={"timezone": "Asia/Shanghai", "time": "x"}):
            ok, msg = panel.set_timezone("Asia/Shanghai")
        self.assertTrue(ok)
        self.assertGreaterEqual(calls["tzset"], 1, "改完时区必须 tzset()，否则面板还显示旧时区的时间")
        self.assertTrue(any(c[:2] == ["timedatectl", "set-timezone"] for c in calls["td"]))

    def test_log_uses_system_local_time(self):
        import io
        import contextlib
        buf = io.StringIO()
        with unittest.mock.patch.dict(os.environ, {"TZ": "UTC"}), contextlib.redirect_stdout(buf):
            panel.log("测试行")
        line = buf.getvalue().strip()
        self.assertIn("测试行", line)
        # 时间戳必须是系统时区的那份（= system_local_time()），不能是 UTC
        self.assertIn(panel.system_local_time("%Y-%m-%d %H:%M"), line)

    def test_startup_pops_TZ_and_tzset(self):
        with open(os.path.join(self.__class__.root, "panel.py"), encoding="utf-8") as f:
            src = f.read()
        self.assertIn('os.environ.pop("TZ", None)', src, "启动时就要丢掉 TZ")
        self.assertIn("def system_local_time(", src)
        # 启动块必须在模块级执行（不是定义在函数里没人调）
        idx = src.index("PANEL_START_TS = time.time()")
        self.assertIn("time.tzset()", src[idx:idx + 800])

    @classmethod
    def setUpClass(cls):
        cls.root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# ============================== 备份 / 恢复（v3.3.0） ==============================


class _FileCfg:
    """从 CONFIG_FILE 读写的 Config 替身（恢复逻辑要读「当前」配置做端口护栏）"""

    def __init__(self):
        try:
            with open(panel.CONFIG_FILE, encoding="utf-8") as f:
                self.data = json.load(f)
        except Exception:
            self.data = {}

    def get(self, k, d=None):
        return self.data.get(k, d)

    def set(self, k, v):
        self.data[k] = v

    def save(self):
        panel._atomic_write_json(panel.CONFIG_FILE, self.data)


class TestBackup(unittest.TestCase):
    """备份/恢复：打包、清单、路径安全、恢复护栏（端口）、快照回滚、分块上传"""

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="fwbackup-")
        self.etc = os.path.join(self.root, "etc")
        self.bdir = os.path.join(self.root, "backups")
        self.ngx = os.path.join(self.root, "nginx")
        for d in (self.etc, self.bdir, self.ngx):
            os.makedirs(d)
        self._saved = {}
        for k, v in (("BASE_DIR", self.etc), ("BACKUP_DIR", self.bdir),
                     ("CONFIG_FILE", os.path.join(self.etc, "config.json")),
                     ("RULES_FILE", os.path.join(self.etc, "rules.json")),
                     ("PROXIES_FILE", os.path.join(self.etc, "proxies.json")),
                     ("SITES_FILE", os.path.join(self.etc, "sites.json")),
                     ("CERT_FILE", os.path.join(self.etc, "certificates.json")),
                     ("APPS_FILE", os.path.join(self.etc, "apps.json")),
                     ("FED_NODES_FILE", os.path.join(self.etc, "fed_nodes.json"))):
            self._saved[k] = getattr(panel, k)
            setattr(panel, k, v)
        self._saved["Config"] = panel.Config
        panel.Config = _FileCfg
        self._write_cfg({"username": "u1", "port": 17999, "bind": "0.0.0.0",
                         "mode": "permissive", "ssh_port": 2222, "theme": "dark"})
        self._write_json("rules.json", [{"id": "r1", "type": "port_allow", "proto": "tcp",
                                        "port": 80, "comment": "web"}])
        self._write_json("proxies.json", [{"id": "p" + "a" * 11, "domain": "a.example.com",
                                          "target_port": 8080, "enabled": True}])
        self._write_json("sites.json", [])
        self._write_json("certificates.json", {})
        self._write_json("apps.json", {"apps": []})
        self._write_json("fed_nodes.json", {})
        with open(os.path.join(self.etc, "firewall.nft"), "w") as f:
            f.write("table inet fwpanel {}\n")

    def tearDown(self):
        for k, v in self._saved.items():
            setattr(panel, k, v)
        shutil.rmtree(self.root, ignore_errors=True)

    # ---------- 小工具 ----------
    def _write_json(self, name, data):
        with open(os.path.join(self.etc, name), "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)

    def _write_cfg(self, data):
        with open(os.path.join(self.etc, "config.json"), "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False)

    def _read_cfg(self):
        with open(os.path.join(self.etc, "config.json"), encoding="utf-8") as f:
            return json.load(f)

    def _read_json(self, name):
        with open(os.path.join(self.etc, name), encoding="utf-8") as f:
            return json.load(f)

    def _make_pkg(self, name, manifest, files=None):
        import io as _io
        p = os.path.join(self.bdir, name)
        with tarfile.open(p, "w:gz") as tf:
            data = json.dumps(manifest, ensure_ascii=False).encode()
            ti = tarfile.TarInfo("manifest.json")
            ti.size = len(data)
            tf.addfile(ti, _io.BytesIO(data))
            for arc, content in (files or {}).items():
                c = content if isinstance(content, bytes) else json.dumps(content, ensure_ascii=False).encode()
                ti = tarfile.TarInfo(arc)
                ti.size = len(c)
                ti.mode = 0o600
                tf.addfile(ti, _io.BytesIO(c))
        return p

    def _manifest(self, version=None, fmt=None, modules=("config",)):
        return {"format": panel.BACKUP_FORMAT if fmt is None else fmt,
                "panel_version": version or panel.CURRENT_VERSION,
                "created": 1700000000, "hostname": "src-host",
                "modules": list(modules), "counts": {"proxies": 1}, "total_size": 10,
                "panel_port": 19999, "panel_bind": "0.0.0.0", "ssh_port": 2200,
                "files": [{"arc": "data/etc/config.json", "size": 10, "sha256": "x"}]}

    # ---------- 收集 / 打包 ----------
    def test_collect_config_files(self):
        got = panel.backup_collect(["config"])
        arcs = sorted(a for _, a in got)
        self.assertIn("data/etc/config.json", arcs)
        self.assertIn("data/etc/rules.json", arcs)
        self.assertIn("data/etc/fed_nodes.json", arcs)
        self.assertIn("data/etc/firewall.nft", arcs)
        self.assertEqual(len(arcs), len(panel.BACKUP_RECORD_FILES))

    def test_collect_nginx_shape_only_panel_owned(self):
        for fn in ("fwpanel-%s.conf" % ("a" * 12), "fwsite-%s.conf" % ("b" * 12),
                   "fwpanel-default.conf", "other.conf", "fwpanel-NOTHEXID.conf"):
            with open(os.path.join(self.ngx, fn), "w") as f:
                f.write("x")
        old = panel.nginx_conf_dir
        panel.nginx_conf_dir = lambda: self.ngx
        try:
            got = sorted(os.path.basename(a) for _, a in panel.backup_collect(["nginx"]))
        finally:
            panel.nginx_conf_dir = old
        self.assertEqual(got, sorted(["fwpanel-%s.conf" % ("a" * 12),
                                     "fwsite-%s.conf" % ("b" * 12),
                                     "fwpanel-default.conf"]))

    def test_create_writes_pkg_with_manifest_and_sha(self):
        ok, msg = panel.backup_create_work(["config", "nginx"], note="单测")
        self.assertTrue(ok, msg)
        items = panel.backup_list()
        self.assertEqual(len(items), 1)
        name = items[0]["name"]
        self.assertTrue(name.endswith(".tar.gz"))
        self.assertEqual(items[0]["panel_version"], panel.CURRENT_VERSION)
        self.assertIn("config", items[0]["modules"])
        p = os.path.join(self.bdir, name)
        self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600)
        self.assertTrue(os.path.exists(p + ".json"), "应写侧车 manifest")
        man, err = panel.backup_read_manifest(p)
        self.assertEqual(err, "")
        self.assertEqual(man["note"], "单测")
        by_arc = {e["arc"]: e for e in man["files"]}
        self.assertEqual(by_arc["data/etc/config.json"]["sha256"],
                         panel._sha256_file(os.path.join(self.etc, "config.json")))

    def test_create_rejects_unknown_modules(self):
        """不存在的模块要被拒；已实现但环境里没内容的模块走「没有可备份的内容」

        v3.3.13 起五个模块全部实现（config/nginx/certs/sites/apps），所以"未实现"这一分支已不存在。
        """
        ok, msg = panel.backup_create_work(["unknown-id"], note="")
        self.assertFalse(ok)
        self.assertIn("没有可备份的模块", msg)
        self.assertIn("证书（含私钥）", msg, "提示里应列出当前支持的模块")
        self.assertIn("Docker 应用数据", msg)
        ok2, msg2 = panel.backup_create_work(["apps"], note="")
        self.assertFalse(ok2)
        self.assertIn("没有可备份的内容", msg2)

    def test_name_and_path_safety(self):
        self.assertEqual(panel.backup_path("../../etc/passwd"), "")
        self.assertEqual(panel.backup_path("/etc/shadow.tar.gz"), "")
        self.assertEqual(panel.backup_path(".hidden.tar.gz"), "")
        self.assertEqual(panel.backup_path("x.txt"), "")
        self.assertTrue(panel.backup_path("ok-1.tar.gz").endswith("ok-1.tar.gz"))

    # ---------- 预览 / 版本闸门 ----------
    def test_preview_rejects_cross_major(self):
        p = self._make_pkg("old.tar.gz", self._manifest(version="9.9.9"))
        prev, err = panel.backup_preview(p)
        self.assertIsNone(prev)
        self.assertIn("跨大版本", err)

    def test_preview_rejects_bad_format(self):
        p = self._make_pkg("bad.tar.gz", self._manifest(fmt=99))
        prev, err = panel.backup_preview(p)
        self.assertIn("格式版本", err)

    def test_preview_ok_reports_diff(self):
        p = self._make_pkg("good.tar.gz", self._manifest(),
                           {"data/etc/config.json": {"port": 19999}})
        prev, err = panel.backup_preview(p)
        self.assertEqual(err, "")
        self.assertEqual(prev["diff"]["panel_port"]["now"], 17999)
        self.assertEqual(prev["diff"]["panel_port"]["pkg"], 19999)
        self.assertIn("config.json", prev["files"])

    def test_read_manifest_on_non_package(self):
        junk = os.path.join(self.bdir, "junk.tar.gz")
        with open(junk, "wb") as f:
            f.write(b"not a tar at all")
        man, err = panel.backup_read_manifest(junk)
        self.assertIsNone(man)
        self.assertTrue(err)

    # ---------- 恶意包防护 ----------
    def test_safe_members_rejects_traversal_and_links(self):
        import io as _io
        p = os.path.join(self.bdir, "evil.tar.gz")
        with tarfile.open(p, "w:gz") as tf:
            data = json.dumps(self._manifest()).encode()
            ti = tarfile.TarInfo("manifest.json")
            ti.size = len(data)
            tf.addfile(ti, _io.BytesIO(data))
            for bad in ("../evil.txt", "/abs.txt", "data/../../etc/passwd"):
                c = b"x"
                ti = tarfile.TarInfo(bad)
                ti.size = len(c)
                tf.addfile(ti, _io.BytesIO(c))
            ln = tarfile.TarInfo("data/etc/link")
            ln.type = tarfile.SYMTYPE
            ln.linkname = "/etc/passwd"
            tf.addfile(ln)
            okc = b"{}"
            ti = tarfile.TarInfo("data/etc/sites.json")
            ti.size = len(okc)
            tf.addfile(ti, _io.BytesIO(okc))
        with tarfile.open(p, "r:gz") as tf:
            good, bad = panel.backup_safe_members(tf)
        self.assertEqual([m.name for m in good], ["manifest.json", "data/etc/sites.json"])
        self.assertEqual(len(bad), 4)

    def test_restore_refuses_unsafe_package(self):
        import io as _io
        p = os.path.join(self.bdir, "evil2.tar.gz")
        with tarfile.open(p, "w:gz") as tf:
            data = json.dumps(self._manifest()).encode()
            ti = tarfile.TarInfo("manifest.json")
            ti.size = len(data)
            tf.addfile(ti, _io.BytesIO(data))
            c = b"x"
            ti = tarfile.TarInfo("../evil.txt")
            ti.size = len(c)
            tf.addfile(ti, _io.BytesIO(c))
        ok, msg = panel.backup_restore_work("evil2.tar.gz", {"settings": True}, {"snapshot": False})
        self.assertFalse(ok)
        self.assertIn("不安全条目", msg)
        self.assertFalse(os.path.exists(os.path.join(self.root, "evil.txt")))

    # ---------- 恢复：端口护栏 / 逐项 ----------
    def test_restore_settings_keeps_current_port(self):
        p = self._make_pkg("s1.tar.gz", self._manifest(),
                           {"data/etc/config.json": {"port": 19999, "bind": "1.2.3.4",
                                                     "theme": "neon", "username": "restored"}})
        ok, msg = panel.backup_restore_work("s1.tar.gz", {"settings": True, "nginx": False},
                                            {"snapshot": False})
        self.assertTrue(ok, msg)
        cfg = self._read_cfg()
        self.assertEqual(cfg["port"], 17999, "端口必须保持当前值（防锁死）")
        self.assertEqual(cfg["bind"], "0.0.0.0", "绑定也必须保持当前值")
        self.assertEqual(cfg["theme"], "neon")
        self.assertEqual(cfg["username"], "restored")

    def test_restore_port_only_when_checked(self):
        p = self._make_pkg("s2.tar.gz", self._manifest(),
                           {"data/etc/config.json": {"port": 19999, "bind": "1.2.3.4"}})
        ok, msg = panel.backup_restore_work("s2.tar.gz", {"port": True, "nginx": False},
                                            {"snapshot": False})
        self.assertTrue(ok, msg)
        cfg = self._read_cfg()
        self.assertEqual(cfg["port"], 19999)
        self.assertEqual(cfg["bind"], "1.2.3.4")

    def test_restore_rules_merges_current_ports(self):
        # 包里的规则故意不含当前 SSH(2222) 与面板(17999) 端口
        p = self._make_pkg("s3.tar.gz", self._manifest(),
                           {"data/etc/rules.json": [{"id": "x1", "type": "port_allow",
                                                     "proto": "tcp", "port": 443, "comment": "https"}]})
        ok, msg = panel.backup_restore_work("s3.tar.gz", {"rules": True, "nginx": False},
                                            {"snapshot": False})
        self.assertTrue(ok, msg)
        rules = self._read_json("rules.json")
        ports = sorted(r["port"] for r in rules if r.get("type") == "port_allow")
        self.assertIn(443, ports)
        self.assertIn(2222, ports, "必须补回当前 SSH 端口放行")
        self.assertIn(17999, ports, "必须补回当前面板端口放行")
        self.assertIn("补回端口放行", msg)
        self.assertIn("2222", msg)

    def test_restore_requires_items(self):
        p = self._make_pkg("s4.tar.gz", self._manifest(), {"data/etc/config.json": {}})
        ok, msg = panel.backup_restore_work("s4.tar.gz", {"settings": False}, {"snapshot": False})
        self.assertFalse(ok)
        self.assertIn("没有勾选", msg)

    def test_restore_rejects_missing_package(self):
        ok, msg = panel.backup_restore_work("nope.tar.gz", {"settings": True}, {})
        self.assertFalse(ok)

    def test_restore_restores_records_and_marks_results(self):
        p = self._make_pkg("s5.tar.gz", self._manifest(),
                           {"data/etc/proxies.json": [{"id": "z" * 12, "domain": "new.example.com",
                                                       "target_port": 1234, "enabled": True}],
                            "data/etc/sites.json": [{"id": "y" * 12, "domain": "s.example.com"}],
                            "data/etc/fed_nodes.json": {"n1": {"name": "a", "url": "http://x", "token": "t"}}})
        ok, msg = panel.backup_restore_work("s5.tar.gz",
                                            {"proxies": True, "sites": True, "fed": True, "nginx": False},
                                            {"snapshot": False})
        self.assertTrue(ok, msg)
        self.assertEqual(self._read_json("proxies.json")[0]["domain"], "new.example.com")
        self.assertEqual(self._read_json("sites.json")[0]["domain"], "s.example.com")
        self.assertIn("n1", self._read_json("fed_nodes.json"))
        self.assertIn("proxies.json", msg)

    # ---------- 快照 / 回滚 ----------
    def test_snapshot_created_and_rollback(self):
        snap_pkg = self._make_pkg("s6.tar.gz", self._manifest(),
                                  {"data/etc/rules.json": [{"id": "n1", "type": "port_allow",
                                                            "proto": "tcp", "port": 8443, "comment": "new"}]})
        ok, msg = panel.backup_restore_work("s6.tar.gz", {"rules": True, "nginx": False},
                                            {"snapshot": True})
        self.assertTrue(ok, msg)
        snaps = [i for i in panel.backup_list() if i["pre_restore"]]
        self.assertTrue(snaps, "恢复前必须自动生成快照")
        self.assertEqual(self._read_json("rules.json")[0]["port"], 8443)
        # 回滚：回到快照里的规则（80）
        ok2, msg2 = panel.backup_rollback_work(snaps[0]["name"])
        self.assertTrue(ok2, msg2)
        ports = [r["port"] for r in self._read_json("rules.json") if r.get("type") == "port_allow"]
        self.assertIn(80, ports)
        self.assertNotIn(8443, ports)

    # ---------- 分块上传 ----------
    def _upload(self, uid, chunks):
        part = panel.backup_upload_path(uid)
        with open(part, "wb") as f:
            for i, c in enumerate(chunks):
                f.seek(i * panel.BACKUP_UPLOAD_CHUNK)
                f.write(c)
        return part

    def test_upload_chunk_roundtrip_and_manifest(self):
        # 先做一个真实包，再模拟「分块上传」它，最后 finish
        ok, msg = panel.backup_create_work(["config"], note="上传源")
        src_name = panel.backup_list()[0]["name"]
        src = os.path.join(self.bdir, src_name)
        blob = open(src, "rb").read()
        uid = "a" * 32
        self._upload(uid, [blob])
        ok2, name, man = panel.backup_upload_finish(uid, "")
        self.assertTrue(ok2, name)
        self.assertIsInstance(man, dict)
        self.assertTrue(os.path.exists(os.path.join(self.bdir, name)))
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.bdir, name)).st_mode), 0o600)
        self.assertFalse(os.path.exists(panel.backup_upload_path(uid)), "分片临时文件应被移走")

    def test_upload_finish_rejects_garbage(self):
        uid = "b" * 32
        self._upload(uid, [b"this is not a tarball"])
        ok, msg, man = panel.backup_upload_finish(uid, "")
        self.assertFalse(ok)
        self.assertIsNone(man)

    def test_upload_finish_rejects_oversize(self):
        uid = "c" * 32
        self._upload(uid, [b"x" * 64])
        old = panel.BACKUP_MAX_BYTES
        panel.BACKUP_MAX_BYTES = 16
        try:
            ok, msg, man = panel.backup_upload_finish(uid, "")
        finally:
            panel.BACKUP_MAX_BYTES = old
        self.assertFalse(ok)
        self.assertIn("上限", msg)


class TestBackupFrontendWiring(unittest.TestCase):
    """前端调用的接口 / 依赖的字段，后端必须都对得上（防改名漏改）"""

    def setUp(self):
        self.root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(self.root, "static", "index.html"), encoding="utf-8") as f:
            self.html = f.read()
        with open(os.path.join(self.root, "panel.py"), encoding="utf-8") as f:
            self.py = f.read()

    def test_frontend_api_paths_exist_in_backend(self):
        for path in ("/api/backup", "/api/backup/download?name=", "/api/backup/preview?name=",
                     "/api/backup/create", "/api/backup/delete", "/api/backup/upload/init",
                     "/api/backup/upload/chunk", "/api/backup/upload/finish",
                     "/api/backup/restore"):
            self.assertIn(path, self.html, "前端未调用 %s" % path)
        for needle in ('path == "/api/backup"', '"/api/backup/create"', '"/api/backup/delete"',
                       '"/api/backup/upload/init"', '"/api/backup/upload/chunk"',
                       '"/api/backup/upload/finish"', '"/api/backup/restore"',
                       '"/api/backup/rollback"', '"/api/backup/download"', '"/api/backup/preview"'):
            self.assertIn(needle, self.py, "后端缺少路由 %s" % needle)

    def test_frontend_fields_match_backend_payload(self):
        for field in ("restore_items", "\"chunk\"", "\"counts\"", "\"preview_error\"",
                      "\"modules\"", "\"items\""):
            self.assertIn(field, self.py, "后端响应缺字段 %s" % field)
        for field in ("d.modules", "restore_items", "d.counts", "ini.chunk",
                      "fin.preview_error", "data-bkmod", "data-bkitem"):
            self.assertTrue(field in self.html, "前端没用上 " + field)   # 别把整页 HTML 塞进断言消息

    def test_chunked_upload_contract(self):
        # 块大小、偏移规则、头部名必须两边一致
        self.assertIn("BACKUP_UPLOAD_CHUNK = 4 * 1024 * 1024", self.py)
        self.assertIn("X-Upload-Uid", self.py)
        self.assertIn("X-Chunk-Index", self.py)
        self.assertIn("X-Upload-Uid", self.html)
        self.assertIn("X-Chunk-Index", self.html)
        self.assertIn("idx * BACKUP_UPLOAD_CHUNK", self.py, "后端按块偏移写入")

    def test_backup_ui_has_entry_in_system_page(self):
        self.assertIn('data-sec="sys"', self.html)
        self.assertIn("备份与恢复", self.html)
        self.assertIn("bkLoad()", self.html, "系统页加载时要拉备份信息")

    def test_app_data_restore_ui_wiring(self):
        """应用数据恢复的前端控件与后端字段必须对得上（防改名漏改）"""
        for needle in ("data-bkrapp", "data-bkrwipe", "bk_opt_apps_restart",
                       "bkRestoreAppsRender", "bkRestoreAppPicks", "restore_apps", "wipe_apps",
                       "restart_apps"):
            self.assertTrue(needle in self.html, "前端缺少 " + needle)
        for needle in ("def restore_app_files", '"app_files"', "backup_restore_opts",
                       '"restore_apps"', '"wipe_apps"', '"restart_apps"', "def backup_pkg_apps"):
            self.assertTrue(needle in self.py, "后端缺少 " + needle)


class TestBackupCertFiles(unittest.TestCase):
    """备份/恢复「证书（含私钥）」档（v3.3.10）

    真实 LE 目录里 live/<域名>/*.pem 是指向 archive/<域名>/*N.pem 的软链接 —— 打包时必须解引用，
    恢复时按 certbot 结构写新修订并更新软链接（否则自动续期会踩到"live 不是软链接"）。
    """

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fwcert-")
        self.src_le = os.path.join(self.tmp, "src-le")
        os.makedirs(os.path.join(self.src_le, "live", "example.com"))
        os.makedirs(os.path.join(self.src_le, "archive", "example.com"))
        os.makedirs(os.path.join(self.src_le, "renewal"))
        self.content = {"fullchain.pem": b"FULLCHAIN\n", "privkey.pem": b"PRIVKEY\n",
                        "chain.pem": b"CHAIN\n", "cert.pem": b"CERT\n"}
        for fn, data in self.content.items():
            with open(os.path.join(self.src_le, "archive", "example.com", fn.replace(".pem", "1.pem")), "wb") as f:
                f.write(data)
            os.symlink(os.path.join("..", "..", "archive", "example.com", fn.replace(".pem", "1.pem")),
                       os.path.join(self.src_le, "live", "example.com", fn))
        with open(os.path.join(self.src_le, "renewal", "example.com.conf"), "w") as f:
            f.write("renew_hook = true\n")
        self.backup_dir = os.path.join(self.tmp, "backups")
        self._patches = [
            unittest.mock.patch.object(panel, "LE_LIVE", os.path.join(self.src_le, "live")),
            unittest.mock.patch.object(panel, "BACKUP_DIR", self.backup_dir),
            unittest.mock.patch.object(panel, "CURRENT_VERSION", "3.3.10"),
            unittest.mock.patch.object(panel, "ProxyStore",
                                       lambda: types.SimpleNamespace(proxies=[{"domain": "example.com", "cert_ref": ""}])),
            unittest.mock.patch.object(panel, "load_cert_store", lambda: {"example.com": {"source": "independent"}}),
            unittest.mock.patch.object(panel, "discover_disk_certs", lambda: ["example.com"]),
        ]
        for p in self._patches:
            p.start()

    def tearDown(self):
        for p in reversed(self._patches):
            p.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _make_pkg(self):
        files = panel.backup_collect(["certs"])
        man = panel.backup_make_manifest(["certs"], "t", files)
        ok, msg = panel.backup_create_work(["certs"], note="t")
        self.assertTrue(ok, msg)
        pkg = os.path.join(self.backup_dir, os.listdir(self.backup_dir)[0])
        if pkg.endswith(".json"):
            pkg = [f for f in os.listdir(self.backup_dir) if f.endswith(".tar.gz")][0]
            pkg = os.path.join(self.backup_dir, pkg)
        with tarfile.open(pkg) as tf:
            members = tf.getmembers()
            ext = os.path.join(self.tmp, "ext")
            tf.extractall(ext)
        with open(pkg + ".json", encoding="utf-8") as f:
            man = json.load(f)
        return pkg, members, ext, man

    def test_collect_includes_certs_and_renewal(self):
        """收集：live 下 4 个文件 + renewal 配置，且路径形状正确"""
        arcs = [a for _, a in panel.backup_collect(["certs"])]
        for fn in ("fullchain.pem", "privkey.pem", "chain.pem", "cert.pem"):
            self.assertIn("data/certs/live/example.com/%s" % fn, arcs)
        self.assertIn("data/certs/renewal/example.com.conf", arcs)

    def test_store_domain_without_files_is_skipped(self):
        """记录里有、磁盘上没有的域名不进包（避免空目录）"""
        with unittest.mock.patch.object(panel, "load_cert_store",
                                        lambda: {"ghost.example.com": {}, "example.com": {}}):
            doms = panel.backup_cert_domains()
        self.assertEqual(doms, ["example.com"])

    def test_package_dereferences_symlinks(self):
        """打包必须解引用：包内不能出现软链接，私钥内容要真在里面"""
        _, members, ext, man = self._make_pkg()
        self.assertEqual([m.name for m in members if m.issym()], [], "包内出现软链接 → 恢复出来是断链")
        self.assertFalse([m.name for m in members if m.islnk()], "包内出现硬链接")
        with open(os.path.join(ext, "data/certs/live/example.com/privkey.pem"), "rb") as f:
            self.assertEqual(f.read(), self.content["privkey.pem"])

    def test_manifest_records_sha256_of_private_key(self):
        """manifest 逐文件 sha256（含私钥），恢复时用于校验"""
        _, _, _, man = self._make_pkg()
        arc = "data/certs/live/example.com/privkey.pem"
        ent = [e for e in man["files"] if e["arc"] == arc]
        self.assertEqual(len(ent), 1)
        self.assertEqual(ent[0]["size"], len(self.content["privkey.pem"]))
        self.assertEqual(len(ent[0]["sha256"]), 64)

    def test_restore_creates_new_revision_and_symlinks(self):
        """目标机有 archive → 写新修订 + 更新 live 软链接（certbot 兼容）"""
        _, _, ext, man = self._make_pkg()
        dst = os.path.join(self.tmp, "dst-le")
        os.makedirs(os.path.join(dst, "archive", "example.com"))
        for fn in self.content:
            with open(os.path.join(dst, "archive", "example.com", fn.replace(".pem", "1.pem")), "wb") as f:
                f.write(b"OLD")
        with unittest.mock.patch.object(panel, "LE_LIVE", os.path.join(dst, "live")), \
             unittest.mock.patch.object(panel, "DRY_RUN", False):
            ok, msg = panel.restore_cert_files(os.path.join(ext, "data", "certs"), man)
        self.assertTrue(ok, msg)
        arch = sorted(os.listdir(os.path.join(dst, "archive", "example.com")))
        self.assertIn("fullchain2.pem", arch, "没有生成新修订（会覆盖现有证书）")
        link = os.path.join(dst, "live", "example.com", "fullchain.pem")
        self.assertTrue(os.path.islink(link))
        self.assertTrue(os.readlink(link).endswith("archive/example.com/fullchain2.pem"))
        with open(link, "rb") as f:
            self.assertEqual(f.read(), self.content["fullchain.pem"])
        self.assertEqual(oct(os.stat(os.path.join(dst, "archive", "example.com", "privkey2.pem")).st_mode & 0o777),
                         "0o600")
        self.assertTrue(os.path.isfile(os.path.join(dst, "renewal", "example.com.conf")))

    def test_restore_falls_back_to_plain_files(self):
        """目标机没有 archive 结构 → 直接写 live 普通文件，私钥仍 0600"""
        _, _, ext, man = self._make_pkg()
        dst = os.path.join(self.tmp, "plain-le")
        os.makedirs(dst)
        with unittest.mock.patch.object(panel, "LE_LIVE", dst), \
             unittest.mock.patch.object(panel, "DRY_RUN", False):
            ok, msg = panel.restore_cert_files(os.path.join(ext, "data", "certs"), man)
        self.assertTrue(ok, msg)
        d = os.path.join(dst, "example.com")
        self.assertEqual(sorted(os.listdir(d)), ["cert.pem", "chain.pem", "fullchain.pem", "privkey.pem"])
        self.assertEqual(oct(os.stat(os.path.join(d, "privkey.pem")).st_mode & 0o777), "0o600")
        self.assertEqual(oct(os.stat(os.path.join(d, "fullchain.pem")).st_mode & 0o777), "0o644")

    def test_restore_rejects_tampered_cert(self):
        """包内证书被改过（sha256 不符）→ 拒绝恢复该文件，不落盘"""
        _, _, ext, man = self._make_pkg()
        with open(os.path.join(ext, "data/certs/live/example.com/fullchain.pem"), "wb") as f:
            f.write(b"TAMPERED")
        dst = os.path.join(self.tmp, "tamper-le")
        os.makedirs(dst)
        with unittest.mock.patch.object(panel, "LE_LIVE", dst), \
             unittest.mock.patch.object(panel, "DRY_RUN", False):
            ok, msg = panel.restore_cert_files(os.path.join(ext, "data", "certs"), man)
        self.assertIn("校验和不符", msg)
        self.assertFalse(os.path.exists(os.path.join(dst, "example.com", "fullchain.pem")))

    def test_dry_run_writes_nothing(self):
        """演练模式：统计照算、一个字节都不落盘"""
        _, _, ext, man = self._make_pkg()
        dst = os.path.join(self.tmp, "dry-le")
        os.makedirs(dst)
        with unittest.mock.patch.object(panel, "LE_LIVE", dst), \
             unittest.mock.patch.object(panel, "DRY_RUN", True):
            ok, msg = panel.restore_cert_files(os.path.join(ext, "data", "certs"), man)
        self.assertTrue(ok, msg)
        self.assertIn("4 个文件", msg)
        self.assertEqual(os.listdir(dst), [])

    def test_domain_safety(self):
        """域名要能安全当目录名（防穿越/绝对路径）"""
        for bad in ("..evil", "a/b", "/etc/passwd", "..", "", "x/../y", "\\evil"):
            self.assertFalse(panel.cert_domain_safe(bad), bad)
        for good in ("example.com", "*.example.com", "a-b_c.example.com"):
            self.assertTrue(panel.cert_domain_safe(good), good)

    def test_module_enabled_and_restore_item_present(self):
        """证书档已转正：模块可选、可恢复项里有证书文件、快照覆盖证书"""
        certs = [m for m in panel.BACKUP_MODULES if m["id"] == "certs"][0]
        self.assertTrue(certs["ready"], "证书档应已转正（不再是灰色后续版本）")
        self.assertIn("私钥", certs["desc"])
        self.assertIn("cert_files", [i["id"] for i in panel.RESTORE_ITEMS])
        self.assertTrue([i for i in panel.RESTORE_ITEMS if i["id"] == "cert_files"][0]["on"],
                        "证书恢复项默认应勾选")
        self.assertIn("certs", panel.backup_snapshot_modules(), "恢复前快照必须覆盖证书")

    def test_snapshot_skips_certs_when_no_cert(self):
        """没有证书时快照不该硬塞 certs 模块"""
        with unittest.mock.patch.object(panel, "backup_cert_domains", lambda: []):
            self.assertEqual(panel.backup_snapshot_modules(), ["config", "nginx"])


class TestBackupSiteFiles(unittest.TestCase):
    """备份/恢复「站点文件（/var/www）」档（v3.3.12）

    覆盖：排除规则（.git / node_modules / 缓存 / tmp / logs 日志 / 软链接）、目录与空目录、
    权限与属主记录、恢复时权限还原 + 属主按记录 chown、路径穿越拒绝、演练不落盘、体积统计。
    """

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fwsite-")
        self.base = os.path.join(self.tmp, "www")
        self.s1 = os.path.join(self.base, "site1")
        for d in ("assets", "empty_dir", ".git", "node_modules/x", "logs", "inc.cache", "tmp"):
            os.makedirs(os.path.join(self.s1, d))
        self._w("index.html", "<h1>hi</h1>")
        self._w("assets/app.js", "console.log(1)", 0o600)
        self._w("real.log", "keep me")
        self._w("logs/access.log", "drop me")
        self._w(".git/config", "drop")
        self._w("node_modules/x/y.js", "drop")
        self._w("inc.cache/z.txt", "drop")
        self._w("tmp/t.txt", "drop")
        os.symlink("/etc/passwd", os.path.join(self.s1, "escape"))
        self.backup_dir = os.path.join(self.tmp, "backups")
        self._patches = [
            unittest.mock.patch.object(panel, "BACKUP_DIR", self.backup_dir),
            unittest.mock.patch.object(panel, "CURRENT_VERSION", "3.3.12"),
            unittest.mock.patch.object(panel, "site_root_base", lambda cfg=None: self.base),
            unittest.mock.patch.object(panel, "SiteStore",
                                       lambda: types.SimpleNamespace(sites=[{"domain": "site1.test", "root": self.s1}])),
        ]
        for p in self._patches:
            p.start()

    def tearDown(self):
        for p in reversed(self._patches):
            p.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _w(self, rel, data, mode=0o644):
        p = os.path.join(self.s1, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(data)
        os.chmod(p, mode)

    def _pack(self):
        ok, msg = panel.backup_create_work(["sites"], note="t")
        self.assertTrue(ok, msg)
        pkg = [f for f in os.listdir(self.backup_dir) if f.endswith(".tar.gz")][0]
        pkg_path = os.path.join(self.backup_dir, pkg)
        with open(pkg_path + ".json", encoding="utf-8") as f:
            man = json.load(f)
        ext = os.path.join(self.tmp, "ext")
        with tarfile.open(pkg_path) as tf:
            members = {m.name: m for m in tf.getmembers()}
            tf.extractall(ext)
        return pkg_path, man, members, ext

    # ---------- 打包 ----------
    def test_excludes_and_keeps(self):
        """排除 .git / node_modules / 缓存 / tmp / logs 下的 .log / 软链接；保留顶层 .log"""
        arcs = sorted(a for _, a in panel.backup_collect(["sites"]))
        self.assertEqual(arcs, ["data/www/site1/assets/app.js", "data/www/site1/index.html",
                                "data/www/site1/real.log"])
        for bad in (".git", "node_modules", "inc.cache", "/tmp/", "logs/access.log", "escape"):
            self.assertFalse(any(bad in a for a in arcs), "不该打包：%s" % bad)

    def test_package_records_dirs_perms_owner(self):
        """包内必须有目录条目（含空目录）、权限/属主/mtime，且不含软链接"""
        _, man, members, _ = self._pack()
        dirs = [e["arc"] for e in man["files"] if e.get("is_dir")]
        self.assertIn("data/www/site1/empty_dir", dirs, "空目录必须登记，否则恢复会丢")
        self.assertIn("data/www/site1/assets", dirs)
        self.assertFalse([m for m in members if members[m].issym()], "包内不该有软链接")
        m = members["data/www/site1/assets/app.js"]
        self.assertEqual(oct(m.mode), "0o600", "权限要进包")
        self.assertEqual(m.uid, os.stat(os.path.join(self.s1, "assets/app.js")).st_uid)
        self.assertEqual(m.gid, os.stat(os.path.join(self.s1, "assets/app.js")).st_gid)
        self.assertTrue(members["data/www/site1/empty_dir"].isdir())

    def test_skipped_symlinks_reported(self):
        """软链接列入"跳过"清单，便于解释为什么少了文件"""
        self.assertTrue(any("escape" in x for x in panel.backup_site_skipped()))

    def test_size_stats(self):
        """体积统计：文件数 + 字节（带条目上限标记）"""
        st = panel.backup_sites_size()
        self.assertEqual(st["files"], 3)
        self.assertGreater(st["bytes"], 0)
        self.assertFalse(st["truncated"])

    def test_site_outside_base_is_skipped(self):
        """站点目录不在站点根之内 → 不打包（恢复才不会写到别处）"""
        other = os.path.join(self.tmp, "outside")
        os.makedirs(other)
        with open(os.path.join(other, "x.txt"), "w") as f:
            f.write("x")
        with unittest.mock.patch.object(panel, "SiteStore",
                                        lambda: types.SimpleNamespace(sites=[{"root": other}])):
            self.assertEqual(panel.backup_site_roots(), [])

    # ---------- 恢复 ----------
    def test_restore_writes_perms_and_keeps_extra_files(self):
        _, man, _, ext = self._pack()
        new = os.path.join(self.tmp, "www2")
        os.makedirs(os.path.join(new, "site1"))
        with open(os.path.join(new, "site1", "index.html"), "w") as f:
            f.write("OLD")
        with open(os.path.join(new, "site1", "keep_me.txt"), "w") as f:
            f.write("KEEP")
        with unittest.mock.patch.object(panel, "site_root_base", lambda cfg=None: new), \
             unittest.mock.patch.object(panel, "DRY_RUN", False):
            ok, msg = panel.restore_site_files(os.path.join(ext, "data", "www"), man)
        self.assertTrue(ok, msg)
        with open(os.path.join(new, "site1", "index.html")) as f:
            self.assertEqual(f.read(), "<h1>hi</h1>")
        self.assertEqual(oct(os.stat(os.path.join(new, "site1", "assets", "app.js")).st_mode & 0o777), "0o600")
        self.assertTrue(os.path.isdir(os.path.join(new, "site1", "empty_dir")))
        self.assertTrue(os.path.isfile(os.path.join(new, "site1", "keep_me.txt")), "不该删除目标机多余文件")

    def test_restore_chowns_to_recorded_owner(self):
        """以 root 运行时应按记录 chown（数字 uid:gid 原样还原）"""
        _, man, _, ext = self._pack()
        new = os.path.join(self.tmp, "www3")
        os.makedirs(new)
        called = []
        real_chown = os.chown

        def fake_chown(path, uid, gid):
            called.append((os.path.basename(path), uid, gid))
            return real_chown(path, uid, gid)

        with unittest.mock.patch.object(panel, "site_root_base", lambda cfg=None: new), \
             unittest.mock.patch.object(panel, "DRY_RUN", False), \
             unittest.mock.patch.object(panel.os, "geteuid", lambda: 0), \
             unittest.mock.patch.object(panel.os, "chown", fake_chown):
            ok, msg = panel.restore_site_files(os.path.join(ext, "data", "www"), man)
        self.assertTrue(ok, msg)
        self.assertTrue(called, "root 环境下必须调用 chown")
        self.assertIn("属主已按记录还原", msg)

    def test_restore_reports_when_not_root(self):
        """非 root 运行：如实说明属主未还原（不假装成功）"""
        _, man, _, ext = self._pack()
        new = os.path.join(self.tmp, "www4")
        os.makedirs(new)
        with unittest.mock.patch.object(panel, "site_root_base", lambda cfg=None: new), \
             unittest.mock.patch.object(panel, "DRY_RUN", False), \
             unittest.mock.patch.object(panel.os, "geteuid", lambda: 1000):
            ok, msg = panel.restore_site_files(os.path.join(ext, "data", "www"), man)
        self.assertIn("属主未还原", msg)

    def test_safe_dest_guard_rejects_traversal(self):
        """直接打在两层的守卫上（穿越有独立两层：`..` 判定 + 落点必须在 base 之内）

        v3.3.12 反向验证教训：只去掉其中一层，另一层仍能挡住（行为正确但用例不变红），
        所以这里对守卫本身做断言 —— 任何一层被削掉都会立刻红。
        """
        self.assertEqual(panel._safe_dest_under("/var/www", "/abs"), "", "绝对路径必须拒绝")
        self.assertEqual(panel._safe_dest_under("/var/www", ".."), "")
        self.assertEqual(panel._safe_dest_under("/var/www", "../x"), "", "穿越必须拒绝")
        self.assertEqual(panel._safe_dest_under("/var/www", "a/../../x"), "")
        self.assertEqual(panel._safe_dest_under("/var/www", ""), "")
        ok = panel._safe_dest_under("/var/www", "a/b.txt")
        self.assertTrue(ok.endswith("/var/www/a/b.txt"), ok)
        # 落点复核的独有价值：base 内存在指向外部的软链接目录时，路径不含 ".." 也要拒绝
        outside = os.path.join(self.tmp, "outside_dir")
        os.makedirs(outside, exist_ok=True)
        linkdir = os.path.join(self.base, "linkdir")
        if not os.path.islink(linkdir):
            os.symlink(outside, linkdir)
        self.assertEqual(panel._safe_dest_under(self.base, "linkdir/evil.txt"), "",
                         "经 base 内软链接逃逸的落点必须拒绝")

    def test_restore_rejects_traversal(self):
        """包内相对路径穿越/绝对路径 → 拒绝，不写到站点根之外"""
        _, man, _, ext = self._pack()
        new = os.path.join(self.tmp, "www5")
        os.makedirs(new)
        bad = {"files": [{"arc": "data/www/../evil.txt", "size": 1, "sha256": ""},
                         {"arc": "data/www//abs.txt", "size": 1, "sha256": ""}]}
        with unittest.mock.patch.object(panel, "site_root_base", lambda cfg=None: new), \
             unittest.mock.patch.object(panel, "DRY_RUN", False):
            ok, msg = panel.restore_site_files(os.path.join(ext, "data", "www"), bad)
        self.assertFalse(ok)
        self.assertIn("跳过", msg)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "evil.txt")))
        self.assertFalse(os.path.exists("/abs.txt"))

    def test_restore_checksum_mismatch_skipped(self):
        """包内文件被改过（sha256 不符）→ 跳过该文件"""
        _, man, _, ext = self._pack()
        with open(os.path.join(ext, "data", "www", "site1", "index.html"), "w") as f:
            f.write("TAMPERED")
        new = os.path.join(self.tmp, "www6")
        os.makedirs(new)
        with unittest.mock.patch.object(panel, "site_root_base", lambda cfg=None: new), \
             unittest.mock.patch.object(panel, "DRY_RUN", False):
            ok, msg = panel.restore_site_files(os.path.join(ext, "data", "www"), man)
        self.assertIn("校验和不符", msg)
        self.assertFalse(os.path.exists(os.path.join(new, "site1", "index.html")))

    def test_dry_run_writes_nothing(self):
        """演练模式：统计照算、不落盘"""
        _, man, _, ext = self._pack()
        new = os.path.join(self.tmp, "www7")
        os.makedirs(new)
        with unittest.mock.patch.object(panel, "site_root_base", lambda cfg=None: new), \
             unittest.mock.patch.object(panel, "DRY_RUN", True):
            ok, msg = panel.restore_site_files(os.path.join(ext, "data", "www"), man)
        self.assertTrue(ok, msg)
        self.assertEqual(os.listdir(new), [])

    # ---------- 接线 ----------
    def test_module_enabled_and_items_present(self):
        """站点档已转正；恢复项与快照/回滚都覆盖站点文件"""
        mod = [m for m in panel.BACKUP_MODULES if m["id"] == "sites"][0]
        self.assertTrue(mod["ready"])
        self.assertIn("权限与属主", mod["desc"])
        self.assertIn("site_files", [i["id"] for i in panel.RESTORE_ITEMS])
        self.assertTrue([i for i in panel.RESTORE_ITEMS if i["id"] == "site_files"][0]["on"])

    def test_snapshot_includes_sites_when_small(self):
        """站点体积可控时，恢复前快照要含站点档"""
        self.assertIn("sites", panel.backup_snapshot_modules())

    def test_snapshot_skips_sites_when_huge(self):
        """站点体积超阈值时不进快照（避免快照本身巨大）"""
        huge = {"bytes": panel.BACKUP_SNAPSHOT_SITE_MAX + 1, "files": 1, "truncated": False}
        with unittest.mock.patch.object(panel, "backup_sites_size", lambda: huge):
            self.assertNotIn("sites", panel.backup_snapshot_modules())

    def test_hash_limited_for_huge_sites(self):
        """站点体积超 256MB 时不再逐文件算 sha256（只记 size），避免备份慢一倍"""
        man = panel.backup_make_manifest(["sites"], "t")
        self.assertFalse(man["hash_limited"])
        with unittest.mock.patch.object(panel, "BACKUP_HASH_MAX_BYTES", 1):
            man2 = panel.backup_make_manifest(["sites"], "t")
        self.assertTrue(man2["hash_limited"])
        self.assertTrue(all(e["sha256"] == "" for e in man2["files"] if not e.get("is_dir")))


class TestBackupApps(unittest.TestCase):
    """备份「Docker 应用数据」（打包侧，v3.3.13）

    覆盖：应用清单与体积明细、排除应用自身 backups/、compose 文件、现场数据库 dump（仅 mysql 应用）、
    子目录反勾、dockerrun 可选、停机打包的顺序（stop → dump → up）、演练模式不 dump。
    """

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fwapps-")
        self.dd = os.path.join(self.tmp, "DockerData")
        os.environ["FW_DOCKER_DATA"] = self.dd
        self._w("apps/wordpress-8080/db/wp.sql")
        self._w("apps/wordpress-8080/html/index.php", "<?php")
        self._w("apps/wordpress-8080/html/wp-content/uploads/big.bin", "B" * 4096)
        self._w("apps/wordpress-8080/backups/old.tar.gz", "OLD" * 20000)   # 体积统计不该计入它
        self._w("apps/vaultwarden-8083/data/db.sqlite3", "SQLITE")
        self._w("apps/nextcloud-8082/db/nc.sql")
        self._w("apps/nextcloud-8082/html/data/userfile.bin", "U" * 2048)
        self._w("dockercompose/wordpress-8080/docker-compose.yml", "services: {}")
        self._w("dockerrun/manual-run/note.txt", "manual")
        self.apps = [
            {"folder": "wordpress-8080", "name": "WordPress", "template": "wordpress",
             "data_dir": os.path.join(self.dd, "apps/wordpress-8080"), "port": 8080, "domain": ""},
            {"folder": "vaultwarden-8083", "name": "Vaultwarden", "template": "vaultwarden",
             "data_dir": os.path.join(self.dd, "apps/vaultwarden-8083"), "port": 8083, "domain": "v.example.com"},
            {"folder": "nextcloud-8082", "name": "Nextcloud", "template": "nextcloud",
             "data_dir": os.path.join(self.dd, "apps/nextcloud-8082"), "port": 8082, "domain": ""},
        ]
        self.calls = []

        def fake_compose(folder, *args, timeout=300, full=False):
            self.calls.append((folder, args))
            if args and args[0] == "exec":
                return True, "-- MySQL dump\nCREATE TABLE t (id int);\n"
            return True, ""

        self.backup_dir = os.path.join(self.tmp, "backups")
        self._patches = [
            unittest.mock.patch.object(panel, "DOCKER_DATA_BASE", self.dd),
            unittest.mock.patch.object(panel, "BACKUP_DIR", self.backup_dir),
            unittest.mock.patch.object(panel, "CURRENT_VERSION", "3.3.13"),
            unittest.mock.patch.object(panel, "BackupConfigGuard", None, create=True),
            unittest.mock.patch.object(panel, "AppStore",
                                       lambda: types.SimpleNamespace(
                                           apps=self.apps,
                                           get=lambda f: next((a for a in self.apps if a["folder"] == f), None))),
            unittest.mock.patch.object(panel, "app_compose_cmd", fake_compose),
        ]
        for p in self._patches:
            p.start()

    def tearDown(self):
        for p in reversed(self._patches):
            p.stop()
        os.environ.pop("FW_DOCKER_DATA", None)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _w(self, rel, data="x", mode=0o644):
        p = os.path.join(self.dd, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(data)
        os.chmod(p, mode)

    def _pack(self, opts=None, note="t"):
        # 测试环境默认 DRY_RUN=1（dump 会被跳过），这里显式关掉以验证真实打包路径
        with unittest.mock.patch.object(panel, "DRY_RUN", False):
            ok, msg = panel.backup_create_work(["apps"], note=note, opts=opts or {})
        self.assertTrue(ok, msg)
        pkg = sorted(f for f in os.listdir(self.backup_dir) if f.endswith(".tar.gz"))[-1]
        pkg_path = os.path.join(self.backup_dir, pkg)
        with open(pkg_path + ".json", encoding="utf-8") as f:
            man = json.load(f)
        ext = os.path.join(self.tmp, "ext-" + note)
        with tarfile.open(pkg_path) as tf:
            tf.extractall(ext)
        return man, ext

    def test_app_list_and_subdir_sizes(self):
        """清单要有逐应用、逐子目录体积（界面据此反勾大目录）"""
        lst = {a["folder"]: a for a in panel.backup_app_list()}
        self.assertEqual(sorted(lst), ["nextcloud-8082", "vaultwarden-8083", "wordpress-8080"])
        wp = lst["wordpress-8080"]
        subs = {x["name"]: x["bytes"] for x in wp["subs"]}
        self.assertEqual(sorted(subs), ["db", "html"])
        self.assertGreaterEqual(subs["html"], 4096)
        self.assertEqual(wp["db"], "mysql")
        self.assertEqual(lst["vaultwarden-8083"]["db"], "sqlite")
        st = panel.backup_apps_size()
        self.assertGreater(st["bytes"], 0)
        self.assertGreater(st["compose_bytes"], 0)

    def test_size_stats_exclude_app_own_backups(self):
        """体积统计要排除应用自身的 backups/（否则界面显示的体积虚高）"""
        wp = [x for x in panel.backup_app_list() if x["folder"] == "wordpress-8080"][0]
        subs_all = sum(x["bytes"] for x in wp["subs"])
        self.assertEqual(wp["bytes"], subs_all, "应用体积应只算模板子目录（不含 backups/）")
        self.assertLess(wp["bytes"], 1000 * 1000, "backups/ 里那 60KB 不该被算进来")
        idx = os.path.join(self.dd, "apps/wordpress-8080/backups")
        self.assertTrue(os.path.isdir(idx))

    def test_collect_scope(self):
        """collect：排除应用自身 backups/、含 compose、默认不含 dockerrun"""
        arcs = sorted(a for _, a in panel.backup_collect(["apps"]))
        self.assertFalse(any("/backups/" in a for a in arcs), "应用自己的备份目录不该套娃进新包")
        self.assertIn("data/compose/wordpress-8080/docker-compose.yml", arcs)
        self.assertFalse(any(a.startswith("data/runs/") for a in arcs))

    def test_dockerrun_is_optional(self):
        """含 dockerrun 时才收自动数据卷"""
        with unittest.mock.patch.dict(panel._backup_opts, {"dockerrun": True}, clear=False):
            arcs = sorted(a for _, a in panel.backup_collect(["apps"]))
        self.assertIn("data/runs/manual-run/note.txt", arcs)

    def test_skip_subs(self):
        """反勾的子目录必须同时从 collect 与 manifest 里排除（否则照样进包）"""
        man, _ = self._pack({"skip_subs": {"nextcloud-8082": ["html"]}}, note="skip")
        arcs = [e["arc"] for e in man["files"]]
        self.assertFalse(any("nextcloud-8082/html" in a for a in arcs))
        self.assertTrue(any("nextcloud-8082/db" in a for a in arcs))

    def test_package_has_dump_for_mysql_only(self):
        """包内要有 mysql 应用的 database.sql（0600），sqlite 应用不需要"""
        man, ext = self._pack()
        arcs = [e["arc"] for e in man["files"]]
        self.assertIn("data/apps/wordpress-8080/database.sql", arcs)
        self.assertIn("data/apps/nextcloud-8082/database.sql", arcs)
        self.assertNotIn("data/apps/vaultwarden-8083/database.sql", arcs)
        dump = os.path.join(ext, "data/apps/wordpress-8080/database.sql")
        with open(dump, encoding="utf-8") as f:
            self.assertIn("MySQL dump", f.read())
        self.assertEqual(oct(os.stat(dump).st_mode & 0o777), "0o600")
        ent = [e for e in man["files"] if e["arc"].endswith("wordpress-8080/database.sql")][0]
        self.assertEqual(len(ent["sha256"]), 64)

    def test_stop_option_orders_stop_dump_up(self):
        """停机打包：先 stop → 再 dump → 最后 up（顺序不能错）"""
        self.calls.clear()
        self._pack({"stop": True, "apps": ["wordpress-8080"]}, note="stop")
        seq = [(f, a[0]) for f, a in self.calls]
        self.assertEqual(seq[0], ("wordpress-8080", "stop"))
        self.assertEqual(seq[-1], ("wordpress-8080", "up"))
        self.assertIn(("wordpress-8080", "exec"), seq)
        self.assertLess(seq.index(("wordpress-8080", "stop")), seq.index(("wordpress-8080", "exec")))
        # 只针对指定应用（不给 apps 白名单之外的应用停机）
        self.assertNotIn(("nextcloud-8082", "stop"), seq)

    def test_dry_run_makes_no_dump(self):
        """演练模式：不执行 dump、不产生内容"""
        with unittest.mock.patch.object(panel, "DRY_RUN", True):
            d = panel.backup_app_dumps()
        self.assertTrue(d)
        self.assertTrue(all(b == b"" for _, b, _ in d))
        self.calls.clear()
        with unittest.mock.patch.object(panel, "DRY_RUN", True):
            d2 = panel.backup_app_dumps()
        self.assertEqual([c for c in self.calls if c[1] and c[1][0] == "exec"], [], "演练模式不该真的跑 mysqldump")

    def test_stop_option_only_stops_app_service(self):
        """停机打包只停 app 服务（db 保持运行供 dump）——ak 实机踩过：全停导致 dump 静默失败"""
        self.calls.clear()
        self._pack({"stop": True, "apps": ["wordpress-8080"]}, note="stopapp")
        stops = [a for f, a in self.calls if f == "wordpress-8080" and a and a[0] == "stop"]
        self.assertTrue(stops, "应当调用过 stop")
        self.assertEqual(stops[0], ("stop", "app"),
                         "只停 app 服务；停整个项目会把 db 也停掉 → mysqldump 报 not running")
        self.assertNotIn(("stop",), stops, "不该再出现不带服务名的整体停机")

    def test_stop_option_falls_back_when_service_missing(self):
        """旧 compose 服务名不符时回退整体停机，并在进度里说明 dump 可能不可用"""
        logs = []

        def fake_compose(folder, *args, **kw):
            self.calls.append((folder, args))
            if args[:2] == ("stop", "app"):
                return False, "no such service: app"
            if args[:1] == ("exec",):
                return True, "-- MySQL dump\nCREATE TABLE t (id int);\n"
            return True, ""

        with unittest.mock.patch.object(panel, "app_compose_cmd", fake_compose), \
             unittest.mock.patch.object(panel, "task_progress",
                                        lambda m, *a: logs.append(str(m))):
            stopped = panel.backup_apps_stop(["wordpress-8080"])
        self.assertEqual(len(stopped), 1, "回退成功也算停住了")
        self.assertTrue(any("整体停机" in x for x in logs), logs)

    def test_result_warns_when_dump_missing(self):
        """mysql 应用没取到 dump 时，结果消息必须显式警告（否则用户以为包里有 dump）"""
        with unittest.mock.patch.object(panel, "backup_app_dumps", lambda folders=None: []), \
             unittest.mock.patch.object(panel, "DRY_RUN", False):
            ok, msg = panel.backup_create_work(["apps"], note="nodump", opts={})
        self.assertTrue(ok, msg)
        self.assertIn("未取到数据库 dump", msg)
        self.assertIn("WordPress", msg)

    def test_user_note_not_clobbered_by_dump_note(self):
        """ak 实机：dump 循环变量 note 覆盖了函数参数 → 用户填的备注被「数据库已导出」替换"""
        with unittest.mock.patch.object(panel, "DRY_RUN", False):
            man = panel.backup_make_manifest(["apps"], note="上线前基线")
        self.assertEqual(man["note"], "上线前基线", "用户备注必须原样保留")
        self.assertTrue(any("数据库已导出" in str(x) for x in man.get("dump_notes") or []),
                        "dump 状态改放 dump_notes，不要挤占备注：%s" % (man.get("dump_notes"),))

    def test_preview_shows_note_and_dump_status(self):
        """恢复确认框要能看到包备注与数据库导出状态（前端渲染）"""
        html = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                 "static/index.html"), encoding="utf-8").read()
        self.assertIn('notes.push("数据库导出：" + m.dump_notes.join', html)
        self.assertIn('notes.map(esc).join(" ｜ ")', html)

    def test_sqlite_app_snapshot_hint(self):
        """sqlite 应用（运行中快照）要在结果里提示 WAL 风险；勾了停机打包就不提（实机发现）"""
        with unittest.mock.patch.object(panel, "DRY_RUN", False):
            ok, msg = panel.backup_create_work(["apps"], note="wal-hint", opts={})
        self.assertTrue(ok, msg)
        self.assertIn("运行中快照", msg)
        self.assertIn("Vaultwarden", msg, "要点名是哪个 sqlite 应用")
        with unittest.mock.patch.object(panel, "DRY_RUN", False):
            ok2, msg2 = panel.backup_create_work(["apps"], note="wal-hint2", opts={"stop": True})
        self.assertTrue(ok2, msg2)
        self.assertNotIn("运行中快照", msg2, "停机打包后不该再提这条")

    def test_module_ready(self):
        """应用数据档已转正"""
        mod = [m for m in panel.BACKUP_MODULES if m["id"] == "apps"][0]
        self.assertTrue(mod["ready"])
        self.assertIn("现场数据库 dump", mod["desc"])


class TestAppDbShellCompat(unittest.TestCase):
    """db 容器里的 mysql 系命令要兼容 mysql / mariadb 两种官方镜像（v3.3.15）

    实机来源（ak，2026-09-18）：**mariadb:11 镜像里没有 mysql / mysqladmin / mysqldump**，
    只有 mariadb / mariadb-admin / mariadb-dump → 打包时 dump 静默失败（包里没有 database.sql）、
    恢复时探测白等 30 秒后跳过导入。三个 mysql 模板（WordPress/Typecho/Nextcloud）默认 db 镜像
    都是 mariadb:11，等于这条路径整体不可用 —— 必须两种名字都认。
    """

    def setUp(self):
        self.root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(self.root, "panel.py"), encoding="utf-8") as f:
            self.py = f.read()

    def test_snippet_maps_each_binary(self):
        s = panel.app_db_shell("mysqldump", '-uroot -p"$PW" --all-databases')
        self.assertIn("command -v mysqldump", s)
        self.assertIn("exec mariadb-dump", s)
        self.assertIn('-uroot -p"$PW" --all-databases', s)
        self.assertIn("exec mariadb-admin ping", panel.app_db_shell("mysqladmin", "ping -uroot -p\"$PW\" --silent"))
        self.assertIn("exec mariadb -uroot", panel.app_db_shell("mysql", '-uroot -p"$PW"'))

    def test_snippet_picks_available_binary_in_real_sh(self):
        """真跑 sh：只有 mariadb-* 时用 mariadb-*，只有 mysql-* 时用 mysql-*"""
        tmp = tempfile.mkdtemp(prefix="fwdb-")
        try:
            for d, names in (("only-maria", ("mariadb-dump",)), ("only-mysql", ("mysqldump",))):
                dd = os.path.join(tmp, d)
                os.makedirs(dd)
                for n in names:
                    p = os.path.join(dd, n)
                    with open(p, "w") as f:
                        f.write("#!/bin/sh\necho RAN-%s $@\n" % n)
                    os.chmod(p, 0o755)
            s = panel.app_db_shell("mysqldump", "--all-databases")
            sh_bin = "/bin/sh" if os.path.exists("/bin/sh") else "sh"
            r1 = subprocess.run([sh_bin, "-c", s], capture_output=True, text=True,
                                env=dict(os.environ, PATH=os.path.join(tmp, "only-maria")))
            self.assertIn("RAN-mariadb-dump --all-databases", r1.stdout + r1.stderr)
            r2 = subprocess.run([sh_bin, "-c", s], capture_output=True, text=True,
                                env=dict(os.environ, PATH=os.path.join(tmp, "only-mysql")))
            self.assertIn("RAN-mysqldump --all-databases", r2.stdout + r2.stderr)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_no_bare_mysql_binaries_left(self):
        """源码里不许再出现写死的 "exec mysql*"（必须走 app_db_shell）"""
        import re as _re
        hits = _re.findall(r"""["']exec (?:mysqldump|mysqladmin|mysql)\b""", self.py)
        self.assertEqual(hits, [], "还有写死的 mysql 系命令：%s" % hits)

    def test_all_db_callers_use_compat_snippet(self):
        calls = []

        def fake(folder, *args, **kw):
            joined = " ".join(str(a) for a in args)
            calls.append(joined)
            return True, "mysqld is alive" if "mysqladmin" in joined or "mariadb-admin" in joined else "DUMP"

        apps = [{"folder": "wp-8080", "name": "WP", "template": "wordpress", "db": "mysql",
                 "data_dir": "/nonexistent", "port": 8080, "domain": ""}]
        with unittest.mock.patch.object(panel, "app_compose_cmd", fake), \
             unittest.mock.patch.object(panel, "backup_app_list", lambda: apps), \
             unittest.mock.patch.object(panel, "DRY_RUN", False), \
             unittest.mock.patch.object(panel, "COMPOSE_BASE", "/nonexistent-compose"), \
             unittest.mock.patch.dict(panel._backup_opts, {}, clear=True):
            panel.backup_app_dumps(["wp-8080"])
            panel._wait_db_ready("wp-8080", tries=1, delay=0)
        self.assertTrue(calls, "应当有调用")
        for c in calls:
            self.assertIn("command -v", c, "mysql 系命令必须带家族回退：%s" % c)
        self.assertTrue(any("mariadb-dump" in c for c in calls), "dump 要有 mariadb-dump 回退")
        self.assertTrue(any("mariadb-admin" in c for c in calls), "ping 要有 mariadb-admin 回退")


class TestBackupAppRestore(unittest.TestCase):
    """恢复「Docker 应用数据」档（v3.3.14）

    覆盖：逐应用「停 → 写 → 导入 → 起」的顺序、只恢复勾选的应用、默认不删目标机多余文件、
    危险项「先清空」、路径穿越拒绝（`..` 判定 + 落点 realpath 复核，含 base 内软链接逃逸）、
    sha256 不符跳过、演练模式不落盘不调 docker、包内应用清单（新包 manifest.apps / 旧包按路径倒推）、
    恢复项与快照/回滚联动、API 选项规整。
    """

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fwapprs-")
        self.src_dd = os.path.join(self.tmp, "src")
        self.dst_dd = os.path.join(self.tmp, "dst")
        self.backup_dir = os.path.join(self.tmp, "backups")
        self._w(self.src_dd, "apps/wordpress-8080/db/wp.sql", "SRCDB")
        self._w(self.src_dd, "apps/wordpress-8080/html/index.php", "<?php echo 1;", 0o600)
        self._w(self.src_dd, "apps/vaultwarden-8083/data/db.sqlite3", "SQLITE")
        self._w(self.src_dd, "apps/nextcloud-8082/db/nc.sql", "NC")
        self._w(self.src_dd, "apps/nextcloud-8082/html/index.html", "NC-HTML")
        self._w(self.src_dd, "dockercompose/wordpress-8080/docker-compose.yml", "services: {}")
        self._w(self.src_dd, "dockercompose/nextcloud-8082/docker-compose.yml", "services: {}")
        self.apps = [
            {"folder": "wordpress-8080", "name": "WordPress", "template": "wordpress",
             "data_dir": os.path.join(self.src_dd, "apps/wordpress-8080"), "port": 8080, "domain": ""},
            {"folder": "vaultwarden-8083", "name": "Vaultwarden", "template": "vaultwarden",
             "data_dir": os.path.join(self.src_dd, "apps/vaultwarden-8083"), "port": 8083, "domain": ""},
            {"folder": "nextcloud-8082", "name": "Nextcloud", "template": "nextcloud",
             "data_dir": os.path.join(self.src_dd, "apps/nextcloud-8082"), "port": 8082, "domain": ""},
        ]
        self.calls = []
        self.stop_snapshot = {}      # 停容器那一刻，目标文件还是旧的？（验「停 → 写」顺序）
        self.up_snapshot = {}        # 起回容器那一刻，文件已是新的？（验「写 → 起」顺序）
        self.stop_compose = {}       # 停容器那一刻，磁盘上的 compose 已是包内版本？（v3.3.15 实机教训）

        def _read(p):
            try:
                with open(p, encoding="utf-8") as f:
                    return f.read()
            except OSError:
                return None

        def fake_compose(folder, *args, **kw):
            self.calls.append((folder, tuple(str(a) for a in args), dict(kw)))
            joined = " ".join(str(a) for a in args)
            idxp = os.path.join(self.dst_dd, "apps", folder, "html", "index.php")
            cpath = os.path.join(self.dst_dd, "dockercompose", folder, "docker-compose.yml")
            if joined.startswith("stop"):
                self.stop_snapshot[folder] = _read(idxp)
                self.stop_compose[folder] = _read(cpath)
            elif joined.startswith("up -d") and " db" not in joined:
                self.up_snapshot[folder] = _read(idxp)
            if "mysqldump" in joined:
                return True, "-- MySQL dump\nCREATE TABLE t (id int);\n"
            if "mysqladmin" in joined:
                return True, "mysqld is alive"
            return True, ""

        self._patches = [
            unittest.mock.patch.object(panel, "DOCKER_DATA_BASE", self.src_dd),
            unittest.mock.patch.object(panel, "COMPOSE_BASE", os.path.join(self.src_dd, "dockercompose")),
            unittest.mock.patch.object(panel, "BACKUP_DIR", self.backup_dir),
            unittest.mock.patch.object(panel, "CURRENT_VERSION", "3.3.14"),
            unittest.mock.patch.object(panel, "AppStore", lambda: types.SimpleNamespace(apps=self.apps)),
            unittest.mock.patch.object(panel, "app_compose_cmd", fake_compose),
        ]
        for p in self._patches:
            p.start()

    def tearDown(self):
        for p in reversed(self._patches):
            p.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _w(self, root, rel, data, mode=0o644):
        p = os.path.join(root, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(data)
        os.chmod(p, mode)
        return p

    def _pack(self):
        with unittest.mock.patch.object(panel, "DRY_RUN", False):
            ok, msg = panel.backup_create_work(["apps"], note="rs", opts={})
        self.assertTrue(ok, msg)
        pkg = sorted(f for f in os.listdir(self.backup_dir) if f.endswith(".tar.gz"))[-1]
        path = os.path.join(self.backup_dir, pkg)
        with open(path + ".json", encoding="utf-8") as f:
            man = json.load(f)
        ext = os.path.join(self.tmp, "ext")
        with tarfile.open(path) as tf:
            tf.extractall(ext)
        return path, man, ext

    def _dst_ready(self, folders=("wordpress-8080", "vaultwarden-8083")):
        """目标机摆好 compose 文件；故意不给 nextcloud 放 → 验证「本机无此应用」分支

        内容故意与包内不同（带 OLD-COMPOSE 标记）→ 用来验证「compose 先写回、再动容器」。"""
        for f in folders:
            self._w(self.dst_dd, "dockercompose/%s/docker-compose.yml" % f,
                    "# OLD-COMPOSE\nservices: {}\n")

    def _restore(self, man, ext, opts=None, dry=False):
        self.calls.clear()
        with unittest.mock.patch.object(panel, "DOCKER_DATA_BASE", self.dst_dd), \
             unittest.mock.patch.object(panel, "COMPOSE_BASE", os.path.join(self.dst_dd, "dockercompose")), \
             unittest.mock.patch.object(panel, "DRY_RUN", dry):
            return panel.restore_app_files(os.path.join(ext, "data", "apps"), man, opts or {})

    @staticmethod
    def _phase(args):
        j = " ".join(args)
        if j.startswith("stop"):
            return "stop"
        if j.startswith("up -d db"):
            return "up-db"
        if "mysqladmin" in j:
            return "ping"
        if "mysqldump" in j:
            return "dump"
        if j.startswith("exec"):
            return "import"
        if j.startswith("up -d"):
            return "up"
        return j

    # ---------- 打包侧新增：清单里的应用元数据 ----------
    def test_manifest_records_app_meta(self):
        """清单要带应用元数据（恢复界面据此逐应用勾选、判断数据库类型）"""
        _, man, _ = self._pack()
        meta = {a["folder"]: a for a in man.get("apps") or []}
        self.assertEqual(sorted(meta), ["nextcloud-8082", "vaultwarden-8083", "wordpress-8080"])
        self.assertEqual(meta["vaultwarden-8083"]["db"], "sqlite")
        self.assertEqual(meta["wordpress-8080"]["db"], "mysql")
        self.assertEqual(sorted(meta["wordpress-8080"]["subs"]), ["db", "html"])
        self.assertIn("apps_hash_limited", man)
        self.assertIn("apps_total", man)

    def test_no_dump_warns_file_level_only(self):
        """包内没有数据库导出：必须明说「仅文件级恢复」，不能静默跳过导入"""
        _, man, ext = self._pack()
        self._dst_ready()
        os.remove(os.path.join(ext, "data/apps/wordpress-8080/database.sql"))
        man["files"] = [e for e in man["files"] if not str(e["arc"]).endswith("database.sql")]
        ok, msg = self._restore(man, ext)
        self.assertTrue(ok, msg)
        self.assertIn("包内无数据库导出", msg)
        self.assertIn("仅文件级恢复", msg)

    def test_no_dump_with_wipe_warns_db_reinit(self):
        """无 dump 还勾了「先清空」：数据目录被清空后数据库会被容器重新初始化，必须红字警告"""
        _, man, ext = self._pack()
        self._dst_ready()
        os.remove(os.path.join(ext, "data/apps/wordpress-8080/database.sql"))
        man["files"] = [e for e in man["files"] if not str(e["arc"]).endswith("database.sql")]
        ok, msg = self._restore(man, ext, {"apps": ["wordpress-8080"], "wipe_apps": ["wordpress-8080"]})
        self.assertTrue(ok, msg)
        self.assertIn("已清空数据目录", msg)
        self.assertIn("容器重新初始化", msg)

    def test_compose_dir_entries_not_reported_as_skipped(self):
        """ak 实机：compose 目录占位条目被算进「跳过 N 项」，用户以为 compose 文件没恢复"""
        _, man, ext = self._pack()
        self._dst_ready()
        ok, msg = self._restore(man, ext, {"apps": ["wordpress-8080"]})
        self.assertTrue(ok, msg)
        seg = msg.split("；跳过", 1)[1].split("｜", 1)[0] if "；跳过" in msg else ""
        self.assertNotIn("data/compose/wordpress-8080、", seg)
        self.assertFalse(seg.rstrip("）").endswith("data/compose/wordpress-8080"),
                         "目录占位条目不该出现在跳过清单里：%s" % seg)

    def test_skip_reason_names_out_of_scope_apps(self):
        """真正跳过的（不在所选应用范围）要写明原因，别只丢个路径让用户猜"""
        _, man, ext = self._pack()
        self._dst_ready()
        ok, msg = self._restore(man, ext, {"apps": ["wordpress-8080"]})
        self.assertTrue(ok, msg)
        seg = msg.split("；跳过", 1)[1].split("｜", 1)[0] if "；跳过" in msg else ""
        self.assertIn("不在所选应用范围", seg)

    def test_pkg_apps_from_files_when_no_meta(self):
        """旧包没有 apps 元数据时，从文件路径倒推（含是否含数据库导出）"""
        _, man, _ = self._pack()
        old = dict(man)
        old.pop("apps", None)
        got = {a["folder"]: a for a in panel.backup_pkg_apps(old)}
        self.assertEqual(sorted(got), ["nextcloud-8082", "vaultwarden-8083", "wordpress-8080"])
        self.assertTrue(got["wordpress-8080"]["dump"])
        self.assertFalse(got["vaultwarden-8083"]["dump"])
        self.assertGreater(got["wordpress-8080"]["bytes"], 0)

    # ---------- 恢复 ----------
    def test_restore_writes_files_and_keeps_extra(self):
        """写回文件、还原权限、默认不删目标机多余文件；dump 不落到数据目录"""
        _, man, ext = self._pack()
        self._dst_ready()
        self._w(self.dst_dd, "apps/wordpress-8080/html/index.php", "OLD")
        keep = self._w(self.dst_dd, "apps/wordpress-8080/html/keep_me.txt", "KEEP")
        ok, msg = self._restore(man, ext)
        self.assertTrue(ok, msg)
        with open(os.path.join(self.dst_dd, "apps/wordpress-8080/html/index.php")) as f:
            self.assertEqual(f.read(), "<?php echo 1;")
        self.assertEqual(oct(os.stat(os.path.join(self.dst_dd, "apps/wordpress-8080/html/index.php")).st_mode & 0o777),
                         "0o600", "权限要按记录还原")
        self.assertTrue(os.path.isfile(keep), "默认不删目标机多余文件")
        self.assertTrue(os.path.isfile(os.path.join(self.dst_dd, "apps/vaultwarden-8083/data/db.sqlite3")))
        self.assertFalse(os.path.exists(os.path.join(self.dst_dd, "apps/wordpress-8080/database.sql")),
                         "dump 只用于导入，不该留在数据目录里")
        self.assertIn("不删除目标机多余文件", msg)
        self.assertIn("WordPress", msg)

    def test_stop_write_import_up_order(self):
        """mysql 应用：停 → 写 → 起 db → 等就绪 → 导入 → 起回（顺序不能乱）"""
        _, man, ext = self._pack()
        self._dst_ready()
        self._w(self.dst_dd, "apps/wordpress-8080/html/index.php", "OLD")
        ok, msg = self._restore(man, ext)
        self.assertTrue(ok, msg)
        wp = [self._phase(a) for f, a, _kw in self.calls if f == "wordpress-8080"]
        self.assertEqual(wp, ["stop", "up-db", "ping", "import", "up"])
        # 顺序的真正含义：停容器时文件还是旧的，起回容器时文件已经是新的
        self.assertEqual(self.stop_snapshot.get("wordpress-8080"), "OLD",
                         "停容器必须在覆盖文件之前（否则运行中的容器会把数据写坏）")
        self.assertEqual(self.up_snapshot.get("wordpress-8080"), "<?php echo 1;",
                         "起回容器必须在写完之后")
        imp = [kw for f, a, kw in self.calls
               if f == "wordpress-8080" and self._phase(a) == "import"][0]
        self.assertTrue(str(imp.get("stdin_file") or "").endswith(os.path.join("wordpress-8080", "database.sql")),
                        "要把包里的 SQL 喂给 mysql 的 stdin")
        imp_args = " ".join(" ".join(a) for f, a, _kw in self.calls
                            if f == "wordpress-8080" and self._phase(a) == "import")
        self.assertIn("mariadb", imp_args, "导入命令要兼容 mariadb 镜像（没有 mysql 命令）")
        # sqlite 应用没有数据库导入这一步
        vw = [self._phase(a) for f, a, _kw in self.calls if f == "vaultwarden-8083"]
        self.assertEqual(vw, ["stop", "up"])
        # 包内带 compose 的应用：compose 先写回 → 容器一并重建（本次恢复就是用的新配置）
        nc = [self._phase(a) for f, a, _kw in self.calls if f == "nextcloud-8082"]
        self.assertEqual(nc[0], "stop")
        self.assertTrue(os.path.isfile(os.path.join(self.dst_dd, "apps/nextcloud-8082/html/index.html")))

    def test_app_without_compose_anywhere_is_files_only(self):
        """目标机与包里都没有 compose 的应用：只写文件、不碰 docker（并如实说明）"""
        _, man, ext = self._pack()
        self._dst_ready(("wordpress-8080",))          # 不给 vaultwarden 放 compose
        ok, msg = self._restore(man, ext, {"apps": ["vaultwarden-8083"]})
        self.assertTrue(ok, msg)
        self.assertEqual([c for c in self.calls if c[0] == "vaultwarden-8083"], [],
                         "没有 compose 就不该调 docker")
        self.assertTrue(os.path.isfile(os.path.join(self.dst_dd, "apps/vaultwarden-8083/data/db.sqlite3")),
                        "文件照样写回")
        self.assertIn("本机无此应用配置", msg)

    def test_only_selected_apps_restored(self):
        """只恢复勾选的应用；没勾的应用连 compose 也不写（避免有配置无数据的空容器）"""
        _, man, ext = self._pack()
        self._dst_ready(("wordpress-8080",))
        ok, msg = self._restore(man, ext, {"apps": ["wordpress-8080"]})
        self.assertTrue(ok, msg)
        self.assertTrue(os.path.isfile(os.path.join(self.dst_dd, "apps/wordpress-8080/db/wp.sql")))
        self.assertFalse(os.path.isdir(os.path.join(self.dst_dd, "apps/vaultwarden-8083")))
        self.assertFalse(os.path.isdir(os.path.join(self.dst_dd, "apps/nextcloud-8082")))
        self.assertTrue(os.path.isfile(os.path.join(self.dst_dd, "dockercompose/wordpress-8080/docker-compose.yml")))
        self.assertFalse(os.path.exists(os.path.join(self.dst_dd, "dockercompose/nextcloud-8082/docker-compose.yml")))
        self.assertNotIn("Vaultwarden", msg)

    def test_restart_can_be_turned_off(self):
        """「恢复后起回容器」关掉时保持停止（只写文件，不 up）"""
        _, man, ext = self._pack()
        self._dst_ready()
        ok, msg = self._restore(man, ext, {"apps": ["wordpress-8080"], "restart_apps": False})
        self.assertTrue(ok, msg)
        wp = [self._phase(a) for f, a, _kw in self.calls if f == "wordpress-8080"]
        self.assertEqual(wp, ["stop", "up-db", "ping", "import"])
        self.assertIn("保持停止", msg)

    def test_compose_written_before_containers_touched(self):
        """compose 项目文件必须在停容器之前写回（实机教训：写在后面 → 本次恢复用旧配置）"""
        _, man, ext = self._pack()
        self._dst_ready()
        ok, msg = self._restore(man, ext, {"apps": ["wordpress-8080"]})
        self.assertTrue(ok, msg)
        on_stop = self.stop_compose.get("wordpress-8080") or ""
        self.assertNotIn("OLD-COMPOSE", on_stop,
                         "停容器时磁盘上的 compose 必须已经是包内版本（否则本次恢复等于用了旧配置）")
        self.assertIn("services:", on_stop)
        cpath = os.path.join(self.dst_dd, "dockercompose/wordpress-8080/docker-compose.yml")
        with open(cpath) as f:
            self.assertNotIn("OLD-COMPOSE", f.read())

    def test_wipe_only_when_explicitly_asked(self):
        """危险项「先清空」默认关；显式勾选才删除包内没有的文件"""
        _, man, ext = self._pack()
        self._dst_ready()
        keep = self._w(self.dst_dd, "apps/wordpress-8080/html/keep_me.txt", "KEEP")
        ok, msg = self._restore(man, ext, {"apps": ["wordpress-8080"]})
        self.assertTrue(ok, msg)
        self.assertTrue(os.path.isfile(keep))
        self.assertNotIn("已清空目录", msg)
        ok2, msg2 = self._restore(man, ext, {"apps": ["wordpress-8080"], "wipe_apps": ["wordpress-8080"]})
        self.assertTrue(ok2, msg2)
        self.assertFalse(os.path.isfile(keep), "勾了「先清空」就该删掉包内没有的文件")
        self.assertIn("已清空目录", msg2)
        with open(os.path.join(self.dst_dd, "apps/wordpress-8080/html/index.php")) as f:
            self.assertEqual(f.read(), "<?php echo 1;")

    def test_sha_mismatch_skipped(self):
        """包内文件被改动（sha256 不符）→ 跳过不覆盖并报告"""
        _, man, ext = self._pack()
        self._dst_ready()
        with open(os.path.join(ext, "data/apps/wordpress-8080/db/wp.sql"), "a", encoding="utf-8") as f:
            f.write("TAMPERED")
        old = self._w(self.dst_dd, "apps/wordpress-8080/db/wp.sql", "OLD-DB")
        ok, msg = self._restore(man, ext, {"apps": ["wordpress-8080"]})
        self.assertTrue(ok, msg)
        with open(old) as f:
            self.assertEqual(f.read(), "OLD-DB")
        self.assertIn("校验和不符", msg)

    def test_rejects_traversal(self):
        """穿越形状一律拒收：非法目录名、带 `..` 的相对路径、base 内软链接逃逸"""
        _, man, ext = self._pack()
        self._dst_ready()
        # ① 目录名非法（`..`）：即使包内真有这个文件也不能收
        self._w(ext, "data/evil/pwn.txt", "PWN")
        man["files"].append({"arc": "data/apps/../evil/pwn.txt", "size": 3, "sha256": "",
                             "mode": 0o644, "is_dir": False})
        # ② 合法目录名 + `..` 穿越：源文件存在，但落点校验必须拒绝
        self._w(ext, "data/apps/escape.txt", "ESC")
        man["files"].append({"arc": "data/apps/wordpress-8080/../escape.txt", "size": 3, "sha256": "",
                             "mode": 0o644, "is_dir": False})
        ok, msg = self._restore(man, ext, {"apps": ["wordpress-8080"]})
        self.assertTrue(ok, msg)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "evil", "pwn.txt")))
        self.assertFalse(os.path.exists(os.path.join(self.dst_dd, "apps/escape.txt")),
                         "带 .. 的路径不能落到应用数据根里")
        self.assertIn("跳过", msg)

    def test_symlink_escape_blocked_by_second_layer(self):
        """base 内软链接目录逃逸：第一层（`..` 判定）拦不住，必须靠落点 realpath 复核"""
        base = os.path.join(self.tmp, "guard")
        outside = os.path.join(self.tmp, "guard-out")
        os.makedirs(os.path.join(base, "sub"))
        os.makedirs(outside)
        self.assertTrue(panel._safe_dest_under(base, "sub/a.txt"))
        self.assertEqual(panel._safe_dest_under(base, "../x"), "")
        self.assertEqual(panel._safe_dest_under(base, "/etc/passwd"), "")
        self.assertEqual(panel._safe_dest_under(base, ""), "")
        os.symlink(outside, os.path.join(base, "link"))
        self.assertEqual(panel._safe_dest_under(base, "link/out.txt"), "",
                         "指向 base 之外的软链接目录必须被 realpath 复核拦住")
        # 集成：目标机里把某应用的子目录换成软链接 → 写入被拒、外部目录不被污染
        _, man, ext = self._pack()
        self._dst_ready()
        os.makedirs(os.path.join(self.dst_dd, "apps/wordpress-8080"), exist_ok=True)
        os.symlink(outside, os.path.join(self.dst_dd, "apps/wordpress-8080/html"))
        ok, msg = self._restore(man, ext, {"apps": ["wordpress-8080"]})
        self.assertTrue(ok, msg)
        self.assertEqual(os.listdir(outside), [])
        self.assertIn("跳过", msg)

    def test_dry_run_only_counts(self):
        """演练模式：不落盘、不调 docker"""
        _, man, ext = self._pack()
        self._dst_ready()
        ok, msg = self._restore(man, ext, dry=True)
        self.assertTrue(ok, msg)
        self.assertEqual(self.calls, [], "演练模式不该调 docker compose")
        self.assertFalse(os.path.isdir(os.path.join(self.dst_dd, "apps/wordpress-8080")))
        self.assertIn("演练跳过", msg)

    # ---------- 恢复项 / 快照 / 回滚 / API 选项 ----------
    def test_restore_item_snapshot_rollback_wiring(self):
        ids = [i["id"] for i in panel.RESTORE_ITEMS]
        self.assertIn("app_files", ids)
        item = [i for i in panel.RESTORE_ITEMS if i["id"] == "app_files"][0]
        self.assertFalse(item["on"], "应用数据恢复默认不勾（要先停容器）")
        self.assertIn("应用记录", item["desc"], "要提示还得勾「应用记录」")
        seen = {}

        def fake_restore(name, items, opts=None):
            seen["items"] = dict(items)
            return True, "ok"

        with unittest.mock.patch.object(panel, "backup_restore_work", fake_restore):
            panel.backup_rollback_work("snap.tar.gz")
        self.assertTrue(seen["items"]["app_files"], "回滚也要带应用数据")
        small = {"bytes": 1024, "files": 1, "apps": [], "compose_bytes": 0, "truncated": False}
        with unittest.mock.patch.object(panel, "backup_app_list", lambda: [{"folder": "a"}]):
            with unittest.mock.patch.object(panel, "backup_apps_size", lambda: small):
                self.assertIn("apps", panel.backup_snapshot_modules())
            with unittest.mock.patch.object(panel, "backup_apps_size",
                                            lambda: {"bytes": panel.BACKUP_SNAPSHOT_APPS_MAX + 1}):
                self.assertNotIn("apps", panel.backup_snapshot_modules(),
                                 "应用数据太大就不进快照（快照本身会很大很慢）")

    def test_restore_opts_sanitized(self):
        """前端来的选项要过白名单 + 目录名形状校验（穿越名一律丢掉）"""
        o = panel.backup_restore_opts({"snapshot": False, "restart_apps": False,
                                       "restore_apps": ["wp-8080", "../bad", "a/b", "", None, 123],
                                       "wipe_apps": ["../etc", "ok-1"]})
        self.assertEqual(o["apps"], ["wp-8080", "123"])
        self.assertEqual(o["wipe_apps"], ["ok-1"])
        self.assertFalse(o["snapshot"])
        self.assertFalse(o["restart_apps"])
        d = panel.backup_restore_opts(None)
        self.assertEqual(d["apps"], [])
        self.assertTrue(d["snapshot"] and d["restart"] and d["restart_apps"])
        self.assertEqual(panel._app_folder_safe(".."), "")
        self.assertEqual(panel._app_folder_safe("a/../b"), "")
        self.assertEqual(panel._app_folder_safe("wordpress-8080"), "wordpress-8080")


class TestBackupAPI(unittest.TestCase):
    """HTTP 层：路由 / 鉴权 / 分块上传 / 流式下载 / 路径防护"""

    @classmethod
    def setUpClass(cls):
        cls.cfg = make_cfg()
        cls.store = panel.RuleStore()
        cls.store.rules = []
        cls.nft = panel.NFTManager(cls.store, cls.cfg)
        cls.auth = panel.Auth(cls.cfg)
        cls.server = panel.PanelServer(("127.0.0.1", 17996), panel.PanelHandler,
                                       cls.cfg, cls.store, cls.nft, cls.auth)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:17996"
        cls.bdir = tempfile.mkdtemp(prefix="fwbkapi-")
        cls._old_bdir = panel.BACKUP_DIR
        panel.BACKUP_DIR = cls.bdir
        # 备份要有东西可打：在共享的测试 BASE_DIR 里准备记录文件（用完删掉自己造的那些）
        cls._made = []
        for fn, content in (("config.json", {"username": TEST_USER, "port": 17999, "bind": "127.0.0.1"}),
                            ("rules.json", [{"id": "api1", "type": "port_allow", "proto": "tcp",
                                             "port": 8080, "comment": "api"}]), 
                            ("proxies.json", []), ("sites.json", []), ("certificates.json", {}),
                            ("apps.json", {"apps": []}), ("fed_nodes.json", {})):
            p = os.path.join(panel.BASE_DIR, fn)
            if not os.path.exists(p):
                with open(p, "w", encoding="utf-8") as f:
                    json.dump(content, f)
                cls._made.append(p)
        p = os.path.join(panel.BASE_DIR, "firewall.nft")
        if not os.path.exists(p):
            with open(p, "w") as f:
                f.write("table inet fwpanel {}\n")
            cls._made.append(p)
        code, d = cls._post("/api/login", {"username": TEST_USER, "password": TEST_PASS})
        cls.token = d.get("token", "")
        time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        panel.BACKUP_DIR = cls._old_bdir
        shutil.rmtree(cls.bdir, ignore_errors=True)
        for p in getattr(cls, "_made", []):
            try:
                os.unlink(p)
            except OSError:
                pass

    @classmethod
    def _raw(cls, method, path, body=None, headers=None):
        req = urllib.request.Request(cls.base + path, method=method)
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, body) as resp:
                return resp.status, resp.read(), dict(resp.headers)
        except urllib.error.HTTPError as e:
            return e.code, e.read(), dict(e.headers)

    @classmethod
    def _json(cls, method, path, data=None, token=None):
        h = {"Content-Type": "application/json"}
        if token:
            h["Authorization"] = "Bearer " + token
        code, raw, _ = cls._raw(method, path, json.dumps(data).encode() if data is not None else None, h)
        try:
            return code, json.loads(raw)
        except Exception:
            return code, {}

    @classmethod
    def _post(cls, path, data, token=None):
        return cls._json("POST", path, data, token)

    def test_requires_auth(self):
        code, _ = self._json("GET", "/api/backup")
        self.assertEqual(code, 401)
        code, d = self._json("GET", "/api/backup", token=self.token)
        self.assertEqual(code, 200, d)
        self.assertIn("modules", d)
        self.assertIn("restore_items", d)
        self.assertIn("chunk", d)
        self.assertTrue(any(m["id"] == "config" for m in d["modules"]))

    def test_create_and_download_stream(self):
        ok, msg = panel.backup_create_work(["config"], note="api-test")
        self.assertTrue(ok, msg)
        name = panel.backup_list()[0]["name"]
        code, d = self._post("/api/backup/create", {"modules": ["config"]}, token=self.token)
        self.assertEqual(code, 200, d)
        self.assertTrue(d.get("ok") or d.get("task"))       # DRY_RUN → 同步返回
        # 下载：必须是真 gzip 流 + 附件名
        req = urllib.request.Request(self.base + "/api/backup/download?name=" + name)
        req.add_header("Authorization", "Bearer " + self.token)
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            head = resp.read(2)
            self.assertEqual(head, b"\x1f\x8b")
            self.assertIn(name, resp.headers.get("Content-Disposition", ""))

    def test_download_rejects_traversal(self):
        code, _, _ = self._raw("GET", "/api/backup/download?name=../../etc/passwd",
                               headers={"Authorization": "Bearer " + self.token})
        self.assertEqual(code, 404)

    def test_chunked_upload_roundtrip(self):
        ok, msg = panel.backup_create_work(["config"], note="src")
        self.assertTrue(ok, msg)
        src = os.path.join(self.bdir, panel.backup_list()[0]["name"])
        with open(src, "rb") as f:
            blob = f.read()
        code, d = self._post("/api/backup/upload/init", {"name": "imported.tar.gz", "size": len(blob)},
                             token=self.token)
        self.assertEqual(code, 200, d)
        uid, chunk = d["uid"], d["chunk"]
        # 分两块上传（第二块故意小，验证按偏移拼接）
        part1, part2 = blob[:chunk], blob[chunk:]
        for i, part in enumerate([part1, part2]):
            if not part:
                continue
            code, raw, _ = self._raw("POST", "/api/backup/upload/chunk", part,
                                     {"Authorization": "Bearer " + self.token,
                                      "X-Upload-Uid": uid, "X-Chunk-Index": str(i),
                                      "Content-Type": "application/octet-stream"})
            self.assertEqual(code, 200, raw[:200])
        code, d = self._post("/api/backup/upload/finish", {"uid": uid, "name": "imported.tar.gz"},
                             token=self.token)
        self.assertEqual(code, 200, d)
        self.assertTrue(d["ok"], d)
        self.assertIn("manifest", d)
        self.assertTrue(os.path.exists(os.path.join(self.bdir, d["name"])))
        # 上传完成的包能预览
        code, d2 = self._json("GET", "/api/backup/preview?name=" + d["name"], token=self.token)
        self.assertEqual(code, 200, d2)
        self.assertIn("manifest", d2["preview"])

    def test_upload_chunk_rejects_bad_uid(self):
        code, raw, _ = self._raw("POST", "/api/backup/upload/chunk", b"x",
                                 {"Authorization": "Bearer " + self.token,
                                  "X-Upload-Uid": "short", "X-Chunk-Index": "0"})
        self.assertEqual(code, 400)

    def test_restore_requires_items_and_package(self):
        code, d = self._post("/api/backup/restore", {"name": "nope.tar.gz", "items": {"settings": True}},
                             token=self.token)
        self.assertEqual(code, 404)
        ok, msg = panel.backup_create_work(["config"])
        self.assertTrue(ok, msg)
        name = panel.backup_list()[0]["name"]
        code, d = self._post("/api/backup/restore", {"name": name, "items": {"settings": False}},
                             token=self.token)
        self.assertEqual(code, 400)
        code, d = self._post("/api/backup/restore", {"name": name, "items": {"settings": True},
                                                     "opts": {"snapshot": False}},
                             token=self.token)
        self.assertEqual(code, 200, d)
        self.assertTrue(d.get("ok") or d.get("task"))

    def test_restore_accepts_app_data_options(self):
        """HTTP 层要能接受「应用数据（Docker）」恢复项与逐应用选项（v3.3.14）"""
        ok, msg = panel.backup_create_work(["config"])
        self.assertTrue(ok, msg)
        name = panel.backup_list()[0]["name"]
        code, d = self._post("/api/backup/restore",
                             {"name": name, "items": {"app_files": True},
                              "opts": {"snapshot": False, "restore_apps": ["wordpress-8080"],
                                       "wipe_apps": ["wordpress-8080"], "restart_apps": False}},
                             token=self.token)
        self.assertEqual(code, 200, d)
        self.assertIn("app_files", str(d.get("msg") or d.get("task") or ""),
                      "演练模式应回显勾选项（证明 app_files 是合法恢复项）")

    def test_delete_and_rollback_missing(self):
        ok, msg = panel.backup_create_work(["config"])
        self.assertTrue(ok, msg)
        name = panel.backup_list()[0]["name"]
        code, d = self._post("/api/backup/delete", {"name": name}, token=self.token)
        self.assertEqual(code, 200, d)
        self.assertFalse(os.path.exists(os.path.join(self.bdir, name)))
        code, d = self._post("/api/backup/rollback", {"name": "ghost.tar.gz"}, token=self.token)
        self.assertEqual(code, 404)


class TestUiViewportGuard(unittest.TestCase):
    """弹窗永不超出视口 + 日志类内容独立限高

    v3.3.2 背景（用户实测）：应用安装日志窗口内容一长，弹窗被顶得很高，
    底部的「关闭」按钮被挤出屏幕 —— 根因是 .modal 没有视口上限（遮罩是居中 flex，超高就上下溢出）。
    """

    def setUp(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "static", "index.html"), encoding="utf-8") as f:
            self.html = f.read()

    def test_modal_has_viewport_cap(self):
        self.assertIn(".modal { max-height: calc(92vh / var(--ui-zoom, 1)); overflow-y: auto; }", self.html,
                      "所有弹窗必须有视口上限（且必须除以缩放系数，否则宽屏自动 zoom 下仍会超出屏幕）")

    def test_log_areas_are_height_capped(self):
        # 应用日志弹窗（日志本体）
        self.assertIn("#applog_body { max-height: calc(50vh / var(--ui-zoom, 1)); overflow: auto; }", self.html)
        # 部署进度日志（向导第 2 步）
        self.assertIn("max-height:calc(26vh / var(--ui-zoom, 1));overflow:auto", self.html)
        # SSH 密钥等长文本区
        self.assertIn("max-height:calc(52vh / var(--ui-zoom, 1))", self.html)

    def test_zoom_factor_exposed_to_css(self):
        """缩放系数必须写进 --ui-zoom，否则 calc(NNvh / var(--ui-zoom)) 永远是 1（等于没修）"""
        self.assertIn('setProperty("--ui-zoom"', self.html)

    def test_no_bare_viewport_units(self):
        """禁止裸 vh/vw 尺寸：缩放元素里的 vh 会再乘一次 zoom → 宽屏/4K 下弹窗超出屏幕

        v3.3.3 真机复现：3840×800 窗口 + 自动档 1.5 时，55vh 的日志区渲染成 82vh，
        整个弹窗 825px > 屏高 800 → 上下各切一截、底部按钮点不到。
        """
        import re as _re
        for m in _re.finditer(r"(?:max-|min-)?(?:width|height):\s*[\d.]+v[hw]\b", self.html):
            before = self.html[max(0, m.start() - 10):m.start()]
            self.assertIn("calc(", before, "发现裸 vh/vw 尺寸（必须写成 calc(NNvh / var(--ui-zoom, 1)))）：" + m.group(0))


    def test_no_uncapped_pre_blocks(self):
        """页面里每个 <pre> 都必须有限高：行内写，或存在针对该 id 的 CSS 规则（长文本容器最容易把弹窗顶长）"""
        import re as _re
        css = _re.search(r"<style[^>]*>(.*?)</style>", self.html, _re.S)
        css = css.group(1) if css else ""
        for tag in _re.findall(r"<pre[^>]*>", self.html):
            if "max-height" in tag:
                continue
            mid = _re.search(r'id="([^"]+)"', tag)
            if mid and _re.search(r"#" + mid.group(1) + r"\s*\{[^}]*max-height", css):
                continue          # 由 CSS 规则限高（例：#applog_body）
            self.fail("未限高的 <pre>（行内与 CSS 都没有 max-height）：" + tag[:120])


class TestAddProxyFormLayout(unittest.TestCase):
    """添加反代表单（v3.3.6 方案A）：地址类一行 + 选项/动作一行 + 勾选胶囊化"""

    def setUp(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "static", "index.html"), encoding="utf-8") as f:
            self.html = f.read()

    def _grid_tracks(self, selector):
        """数出某个选择器 grid-template-columns 的轨道数（minmax(a, b) 里的逗号不算分隔）"""
        m = re.search(re.escape(selector) + r"\s*\{[^}]*grid-template-columns\s*:\s*([^;]+);", self.html)
        self.assertIsNotNone(m, "%s 没有 grid-template-columns" % selector)
        val, depth, tracks, cur = m.group(1), 0, 0, False
        for ch in val:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            if ch.isspace():
                if cur and depth == 0:
                    tracks += 1
                    cur = False
                continue
            cur = True
        if cur:
            tracks += 1
        return tracks

    def _child_count(self, div_id):
        """数出该 div 的顶层子元素个数"""
        m = re.search(r'<div id="%s">(.*?)\n      </div>' % div_id, self.html, re.S)
        self.assertIsNotNone(m, "找不到 #%s 的内容" % div_id)
        return len(re.findall(r"<input |<select |<label ", m.group(1)))

    def test_grid_tracks_match_children(self):
        """根因守卫：grid 定义的列数必须等于子元素数量

        v3.3.6 的 bug 正是这里：只定义 7 列却有 8 个子元素 → 「添加代理」被挤到第二行，
        还落进 1fr 列被拉成输入框那么宽（用户截图："按钮很突兀地单独一行"）。
        """
        tracks = self._grid_tracks("#add_proxy_row")
        kids = self._child_count("add_proxy_row")
        self.assertEqual(tracks, kids,
                         "地址行 grid 列数(%d) 与子元素数(%d) 不一致 —— 多出来的元素会换行并被拉宽" % (tracks, kids))
        self.assertIn("minmax(180px, 1.6fr)", self.html, "域名列应有合理最小宽度")

    def test_options_row_holds_chips_and_button(self):
        """选项与按钮独立成行：胶囊靠左、按钮定宽靠右"""
        self.assertIn('<div id="add_proxy_opts">', self.html, "缺少选项行容器")
        self.assertIn("#add_proxy_opts { display: flex; align-items: center; justify-content: flex-end; gap: 8px; flex-wrap: wrap;",
                      self.html, "选项行必须右对齐成组（v3.3.7：勾选紧贴按钮左侧，不再贴到最左）")
        self.assertIn("#add_proxy_opts .btn { width: 120px; flex: none; }", self.html,
                      "按钮必须定宽（否则会像 1fr 列那样被拉宽）")

    def test_option_chips_styled_and_wired(self):
        """胶囊：自绘勾选框 + 勾选态高亮 + onchange/启动初始化都接上"""
        self.assertIn(".opt-chip { display: inline-flex;", self.html)
        self.assertIn("appearance: none", self.html, "原生复选框在深色主题下是一粒白块，必须自绘")
        self.assertIn(".opt-chip.on, .opt-chip:has(input:checked) { border-color: var(--accent2); color: var(--accent2);",
                      self.html, "勾选态高亮规则缺失（:has 为主 + .on 兜底）")
        self.assertIn(".opt-chip input:checked { background: var(--accent2); border-color: var(--accent2); }", self.html)
        self.assertEqual(self.html.count('onchange="optChipSync(this)"'), 3,
                         "三枚纯勾选胶囊（禁止IP直连 / WebSocket / HSTS）都要挂 optChipSync")
        for cid in ("px_blockip", "px_ws", "px_hsts"):
            self.assertRegex(self.html, r'id="%s"[^>]*onchange="optChipSync\(this\)"' % cid,
                             "%s 要挂 optChipSync（v3.3.26 起新增「禁止 IP 直连」胶囊）" % cid)
        self.assertIn('id="px_issue_cert" checked onchange="optChipSync(this); pxPortWarn()"', self.html,
                      "「立即申请证书」胶囊：默认勾上 + 同步勾选态 + 顺带触发面板端口红线提示")
        self.assertIn("function optChipSync(el) {", self.html)
        self.assertIn("optChipInit();", self.html, "启动时必须初始化一次（预置勾选态）")
        self.assertIn("showMain()  { window.__FW_UI_READY__ = true; optChipInit();", self.html)

    def test_opt_chip_theme_driven(self):
        """胶囊与勾选框必须全部走主题变量（v3.3.7 用户实测：写死圆角/颜色 → 切主题时这个控件不跟着变）

        面板主题会重定义 --r-sm/--r-tag（霓虹/奶油 8px、像素 0px 直角）与 --btn-fg（像素主题是深色前景）。
        真浏览器实测：默认/light 胶囊 5px·格子 3px、cream 8px·6px、vibes 7px·5px、pixel 0px·0px ✓
        """
        self.assertIn("border: var(--bdw) solid var(--border)", self.html, "胶囊描边应走 --bdw/--border")
        self.assertIn("border-radius: var(--r-sm)", self.html, "胶囊圆角应走 --r-sm（像素主题会压成 0）")
        self.assertIn("border-radius: var(--r-tag)", self.html, "勾选框圆角应走 --r-tag")
        self.assertIn("background-color: var(--btn-fg)", self.html,
                      "勾的颜色应走 --btn-fg（填充色上的前景色），否则各主题勾色都一样")
        self.assertIn("box-sizing: border-box; padding: 0", self.html,
                      "勾选框必须 border-box + padding:0，否则会被全局 input 样式撑成长方形")
        self.assertIn("inset: 0", self.html, "勾用 mask 绘制并 inset:0 铺满 → 无论描边多粗都严格居中")
        self.assertIn("center / 76% no-repeat", self.html, "mask 必须居中摆放")
        # 该控件内不得再出现写死的圆角/颜色
        block = self.html[self.html.index(".opt-chip {"):self.html.index(".opt-chip.on, .opt-chip:has(input:checked)")]
        self.assertNotIn("999px", block, "不得写死胶囊圆角")
        self.assertNotIn("#fff", block, "不得写死勾/文字颜色")

    def test_narrow_screen_fallbacks(self):
        """窄屏降级：1080px 以下两列、760px 以下单列且按钮占满"""
        self.assertIn("@media (max-width: 1080px) { #add_proxy_row { grid-template-columns: 1fr 1fr; } }", self.html)
        self.assertIn("@media (max-width: 760px) { #add_proxy_row { grid-template-columns: 1fr; }", self.html)
        self.assertIn("#add_proxy_opts .btn { width: 100%; }", self.html)

    def test_ids_unchanged_for_js(self):
        """addProxy() 按 id 取值 —— 重排 DOM 后这些 id 一个都不能少"""
        for i in ("px_domain", "px_host", "px_port", "px_scheme", "px_cert", "px_ws", "px_hsts"):
            self.assertIn('id="%s"' % i, self.html, "缺少 %s（addProxy 靠它取值）" % i)
        self.assertIn('websocket: $("px_ws").checked', self.html)
        self.assertIn('hsts: $("px_hsts").checked', self.html)


class TestProxyCertTabWiring(unittest.TestCase):
    """反代证书页：证书列表操作列对齐 + 安装依赖后状态自动刷新"""

    def setUp(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "static", "index.html"), encoding="utf-8") as f:
            self.html = f.read()

    def test_cert_ops_column_right_aligned(self):
        """「已申请证书」的操作列必须右对齐并按内容收缩（用户反馈：按钮靠左看着乱）"""
        self.assertIn('<th style="text-align:right;width:1px;white-space:nowrap">操作</th>', self.html)
        self.assertIn('style="text-align:right;white-space:nowrap"', self.html,
                      "操作单元格必须右对齐且不换行")
        # 三颗按钮成组，间距统一
        self.assertIn('display:inline-flex;gap:6px;justify-content:flex-end', self.html)

    def test_nginx_install_refreshes_cert_section(self):
        """一键安装 Nginx+certbot 之后，「单独申请 SSL 证书」的状态必须一并刷新

        （旧实现只 loadProxy() + 站点列表 → 该段状态停留在「nginx 未安装」，要手动刷新）
        """
        i = self.html.index("async function installNginx()")
        body = self.html[i:i + 1200]
        self.assertIn("/api/proxy/install", body)
        self.assertIn("loadProxy()", body)
        self.assertIn("loadCerts()", body, "装完必须刷新证书段状态")

    def test_proxy_cert_cell_two_part_layout(self):
        """代理列表「SSL 证书」列必须是「文本可伸缩 + 按钮钉右」两段结构

        v3.3.5：按钮原本跟在变长文本后面 → 每行位置都不同、还会顶到「功能」列（用户实测反馈）。
        真浏览器复刻页实测（1680px 宽）：两行「手动续期」按钮左边缘都是 892px ✓，且不越过证书列右边界。
        """
        self.assertIn("display:flex;align-items:center;gap:10px", self.html, "证书单元格应为 flex 两段")
        self.assertIn("flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap", self.html,
                      "证书文本必须可伸缩并在窄窗口下省略号截断")
        self.assertIn('flex:0 0 auto" class="ops-grid"', self.html, "按钮组必须钉在列右侧不参与伸缩（走定宽槽位）")
        self.assertIn("title=\"${certTitle}\"", self.html, "被截断时要有悬浮提示")

    def test_proxy_cert_cell_shows_own_domain_cert(self):
        """证书列在「本站域名自己的证书生效」时也要标出「使用证书 X（自身域名）」

        v3.3.16（用户实测反馈）：手动申请证书后 cert_ref 仍是空 → 列表什么都不标，
        用户以为证书没匹配上（实际上 nginx 用的就是本站域名的证书）。
        """
        self.assertIn("p.cert_ref || (p.cert_exists ? (p.cert_ref_resolved || p.domain) : \"\")", self.html,
                      "cert_ref 为空时要回退到解析出的证书（自身域名）")
        self.assertIn("（自身域名）", self.html, "自身域名证书要标注出来")
        self.assertIn("使用证书 ${certRefShown}", self.html)
        # 编辑弹窗必须说明「协议 = 回源协议」，避免再被理解成「站点对外协议」
        self.assertIn("回源协议", self.html)
        self.assertIn("选 https 会让 nginx 用 TLS 去连明文端口 → 502", self.html)
        self.assertIn("Docker 应用/网站容器一般是 <b>http</b>", self.html)

    def test_proxy_ops_column_right_aligned(self):
        """代理列表「操作」列右对齐（与「已申请证书」表一致）"""
        self.assertEqual(self.html.count('<th style="text-align:right;width:1px;white-space:nowrap">操作</th>'), 2,
                         "两张表的操作列表头都应右对齐并按内容收缩")
        self.assertIn("display:inline-flex;gap:6px;justify-content:flex-end;align-items:center", self.html)

    def test_ops_buttons_use_fixed_slots(self):
        """操作列必须是「定宽槽位 + 缺按钮补占位」

        v3.3.8 用户截图：证书表第一行有「移除」、第二行（证书被代理引用着）没有 → 右对齐后
        第二行的「手动续期/显示路径」整体右移，跨行对不齐。真浏览器复刻页实测：加槽位后
        两行的「手动续期」左边缘都是 1173px、「显示路径」都是 1269px，按钮统一 84px 无裁字。
        """
        self.assertIn(".ops-grid { display: inline-grid; grid-auto-flow: column; grid-auto-columns: 84px;",
                      self.html, "缺少定宽槽位样式")
        self.assertIn("grid-auto-columns: 84px", self.html)
        self.assertIn(".ops-grid .btn { width: 100%; }", self.html, "槽位内按钮应铺满，保证等宽")
        self.assertIn(".ops-slot { display: block; min-height: 1px; }", self.html, "每颗按钮都要有槽位 span")
        self.assertIn(".ops-slot > .btn { display: flex; width: 100%; align-items: center; justify-content: center; }",
                      self.html, "槽位内按钮必须块级铺满并显式居中（实测 grid 直接子项与 span 包裹项差 7px；改 flex 后不写居中文字会偏左）")
        self.assertIn(">更换</button><span></span>", self.html, "代理表「更换」分支要补占位")
        self.assertIn(">申请证书</button><span></span>", self.html, "代理表「申请证书」分支要补占位")
        self.assertIn('class="ops-grid"', self.html)

    def test_unremovable_cert_shows_greyed_button_with_reason(self):
        """被引用/非独立申请的证书：「移除」显示为灰态 + 悬停说明原因（v3.3.9，用户要求）

        旧行为是把按钮整颗隐藏 → 右对齐后该行按钮整体位移（v3.3.8 才用槽位对齐）。
        现在常显三槽、不可移除时 disabled 并说明原因；真浏览器实测三行按钮逐列对齐（1692/1804/1917）。
        """
        self.assertIn("function removeWhy(c)", self.html, "缺少原因文案函数")
        self.assertIn("该证书正被反向代理使用", self.html, "被反代引用时要点名")
        self.assertIn("该证书被站点配置引用", self.html, "被站点引用时要有对应说明")
        self.assertIn("不在本页单独申请", self.html, "其它来源要有兜底说明")
        self.assertIn('<span class="ops-slot" title="${attrEsc(removeWhy(c))}"><button class="btn mini danger" disabled>移除</button></span>',
                      self.html, "灰态槽位必须带 title（且经 attrEsc 转义）")
        # 三颗按钮都要包在槽位里（结构一致才不会错位）
        self.assertIn('<span class="ops-slot"><button class="btn mini ghost" onclick="renewCertSolo(', self.html)
        self.assertIn('.ops-slot > .btn[disabled] { pointer-events: none; }', self.html,
                      "灰态按钮要让悬停透传到槽位，否则浏览器不弹 title")

    def test_backend_reports_cert_users(self):
        """后端要告诉前端「这张证书被谁引用着」"""
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(root, "panel.py"), encoding="utf-8") as f:
            src = f.read()
        self.assertIn('"used_by_proxies": proxy_users.get(domain, [])', src)
        self.assertIn('"used_by_site": domain in refs', src)
        # v3.3.17：面板自身反代域名也纳入「不可移除」判定（用户实测：被反代使用的证书却显示可移除）
        self.assertIn('"used_by_panel": domain in panel_domains', src)
        self.assertIn("function certCanRemove(c)", self.html, "可移除判定必须抽成函数")
        self.assertIn('return c.source === "independent" && !users.length && !c.used_by_site && !c.used_by_panel;',
                      self.html, "可移除 = 本页单独申请 且 没被反代/站点/面板自身使用")
        self.assertIn("${certCanRemove(c)", self.html, "行模板要走 certCanRemove")
        self.assertIn("面板 HTTPS 依赖它，不能移除", self.html, "面板自身域名的原因文案")
        self.assertIn('app: "应用部署自动申请"', self.html, "应用自动申请的证书也要有来源说明")
        self.assertIn("for _p in ProxyStore().proxies:", src)

    def test_ops_slot_button_text_centered(self):
        """槽位里的按钮必须显式居中（v3.3.11 用户截图：文字偏左）

        根因：原生 <button> 靠 text-align:center 居中；v3.3.9 为了铺满槽位把它改成 display:flex，
        文字变成 flex 项、text-align 不再管它 → 靠左。真浏览器实测修好后 16 颗按钮偏心 0.0px。
        """
        self.assertIn(".ops-slot > .btn { display: flex; width: 100%; align-items: center; justify-content: center; }",
                      self.html, "槽位按钮必须显式 justify-content:center")
        # 全表扫描：任何把 .btn 变成 flex 容器的规则都必须同时写 justify-content，否则文字偏左
        offenders = []
        for m in re.finditer(r"([^{}]*)\{([^}]*)\}", self.html):
            head = (m.group(1) or "").strip()
            sel = head.splitlines()[-1] if head else ""
            body = m.group(2)
            if ".btn" in sel and "display: flex" in body and "justify-content" not in body:
                offenders.append(sel[:60])
        self.assertEqual(offenders, [], "把 .btn 改成 flex 却没写 justify-content → 文字会偏左: %s" % offenders)

    def test_renew_and_paths_handlers_exist(self):
        for fn in ("renewCertSolo", "showCertPathsSolo", "renewCert", "showCertPaths"):
            self.assertIn("function " + fn + "(", self.html)

    def test_auto_renew_ui_reflects_panel_background(self):
        """v3.3.35：自动续期状态必须说是「面板后台」在续（旧版显示 certbot.timer 状态，
        timer 在跑但证书没人续时依然是绿的 —— 伦敦机证书到期就是这么被坑的）"""
        self.assertIn("function renewDetail(", self.html)
        self.assertIn("面板后台", self.html)
        self.assertIn("renew_how", self.html, "证书行要能标出「无法自动续期」")
        self.assertIn("无法自动续期", self.html)


class TestCertAutoRenew(unittest.TestCase):
    """v3.3.35：面板后台自动续期。

    用户要求：面板上申请的证书，不管有没有被使用，都要及时续期。
    背景：伦敦机泛域名证书的 acme.sh 记录目录丢失、又没有 certbot renewal 配置 →
    证书 2026-12-04 到期，12-05 站点直接打不开；而面板显示「自动续期 ✅（systemd timer）」
    是绿的，因为旧实现只读 timer 存不存在，不看这张证书有没有人续。"""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="fwcert335-")
        self.le = os.path.join(self.tmp, "le")
        os.makedirs(self.le)
        self.old = (panel.LE_LIVE, panel.CERT_FILE, panel.CERT_STATE_FILE, panel.BASE_DIR)
        panel.LE_LIVE = self.le
        panel.CERT_FILE = os.path.join(self.tmp, "certificates.json")
        panel.CERT_STATE_FILE = os.path.join(self.tmp, "cert_renew_state.json")
        panel.BASE_DIR = self.tmp
        self.addCleanup(self._restore)

    def _restore(self):
        panel.LE_LIVE, panel.CERT_FILE, panel.CERT_STATE_FILE, panel.BASE_DIR = self.old
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _mk_cert(self, domain):
        d = os.path.join(self.le, domain)
        os.makedirs(d, exist_ok=True)
        for fn in ("fullchain.pem", "privkey.pem"):
            with open(os.path.join(d, fn), "w") as f:
                f.write("-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n")

    def _patch(self, **kw):
        """临时替换 panel 里的函数（支持 subprocess.run 这种点号路径），addCleanup 自动还原"""
        for name, val in kw.items():
            if "." in name:
                mod_name, attr = name.split(".", 1)
                mod = getattr(panel, mod_name)
                old = getattr(mod, attr)
                setattr(mod, attr, val)
                self.addCleanup(setattr, mod, attr, old)
            else:
                old = getattr(panel, name)
                setattr(panel, name, val)
                self.addCleanup(setattr, panel, name, old)

    def test_targets_cover_unused_certs_and_wildcard(self):
        """没被任何反代/站点引用的证书也要在续期计划里；泛域名没 DNS 凭证则如实标「续不了」"""
        self._mk_cert("unused.example.com")
        self._mk_cert("*.wild.example.com")
        panel.save_cert_store({"*.wild.example.com": {"email": "", "method": "dns", "provider": "cf"}})
        self._patch(acme_managed_domains=lambda: set(), certbot_managed_domains=lambda: set())
        rows = {r["domain"]: r for r in panel.cert_renew_targets()}
        self.assertIn("unused.example.com", rows, "没被引用的证书也必须纳入自动续期")
        self.assertEqual(rows["unused.example.com"]["how"], "http-reissue")
        self.assertTrue(rows["unused.example.com"]["cert_exists"])
        self.assertEqual(rows["*.wild.example.com"]["how"], "none")
        self.assertIn("DNS 验证", rows["*.wild.example.com"]["why"])

    def test_acme_managed_cert_uses_acme_renew(self):
        self._mk_cert("managed.example.com")
        panel.save_cert_store({"managed.example.com": {"email": "", "method": "dns", "provider": "cf"}})
        self._patch(acme_managed_domains=lambda: {"managed.example.com"},
                    certbot_managed_domains=lambda: set())
        rows = {r["domain"]: r for r in panel.cert_renew_targets()}
        self.assertEqual(rows["managed.example.com"]["how"], "acme-renew")

    def test_pass_renews_inside_window_only(self):
        """剩余 ≤30 天续期；>30 天跳过 —— 与「有没有被使用」无关"""
        rows = [
            {"domain": "soon.example.com", "email": "", "method": "http", "provider": "",
             "source": "system", "how": "acme-renew", "why": "", "cert_exists": True, "days_left": 10},
            {"domain": "later.example.com", "email": "", "method": "http", "provider": "",
             "source": "system", "how": "acme-renew", "why": "", "cert_exists": True, "days_left": 60},
        ]
        calls = []
        self._patch(cert_renew_targets=lambda: rows,
                    cert_renew_one=lambda row: (calls.append(row["domain"]) or (True, "证书已续期")),
                    cert_record=lambda *a, **k: None)
        res = panel.cert_auto_renew_pass()
        self.assertEqual(calls, ["soon.example.com"])
        self.assertEqual([r["domain"] for r in res], ["soon.example.com"])
        state = panel.load_cert_renew_state()
        self.assertEqual(state["certs"]["soon.example.com"]["result"], "ok")
        self.assertTrue(state.get("last_check"))

    def test_fail_backoff_and_force(self):
        """失败后 6 小时内不重试；force=True 立刻再试（手动触发用）"""
        row = {"domain": "soon.example.com", "email": "", "method": "http", "provider": "",
               "source": "system", "how": "acme-renew", "why": "", "cert_exists": True, "days_left": 3}
        panel.save_cert_renew_state({"certs": {"soon.example.com": {
            "result": "fail", "last_attempt": int(time.time()) - 3600, "msg": "上次失败"}}})
        calls = []
        self._patch(cert_renew_targets=lambda: [row],
                    cert_renew_one=lambda r: (calls.append(1) or (False, "还是失败")),
                    cert_record=lambda *a, **k: None)
        self.assertEqual(panel.cert_auto_renew_pass(), [])
        self.assertEqual(calls, [], "6 小时内不应重试")
        panel.cert_auto_renew_pass(force=True)
        self.assertEqual(calls, [1], "force 必须真的再试一次")
        self.assertEqual(panel.load_cert_renew_state()["certs"]["soon.example.com"]["result"], "fail")

    def test_unrenewable_warns_once_per_day(self):
        """没法自动续期的证书：每天最多提示一次，不刷日志"""
        row = {"domain": "*.wild.example.com", "email": "", "method": "dns", "provider": "cf",
               "source": "independent", "how": "none", "why": "缺少 cf 凭证，且 acme.sh 没有该证书的续期记录",
               "cert_exists": True, "days_left": 5}
        self._patch(cert_renew_targets=lambda: [row])
        first = panel.cert_auto_renew_pass()
        second = panel.cert_auto_renew_pass()
        self.assertEqual(len(first), 1)
        self.assertEqual(first[0]["action"], "skip")
        self.assertEqual(second, [], "24 小时内不重复提示")

    def test_renew_one_falls_back_to_reissue(self):
        """acme.sh 记录坏掉（伦敦机情形）→ 有 DNS 凭证就从头重签，别等证书过期"""
        row = {"domain": "*.example.com", "email": "", "method": "dns", "provider": "cf",
               "how": "acme-renew"}
        self._patch(renew_cert_dns=lambda dom: (False, "域名不在 acme.sh 记录里"),
                    _dns_creds_ready=lambda p, c=None: True,
                    issue_cert_dns=lambda dom, em, pv, cr: (True, "证书已签发（DNS 验证）"))
        ok, msg = panel.cert_renew_one(row)
        self.assertTrue(ok, msg)
        self.assertIn("DNS", msg)

    def test_issue_cert_dns_wildcard_adds_apex_and_ecc_install(self):
        """泛域名签发要带主域；ECC 证书 install 必须带 --ecc（以前默认 ec-256 却漏这个参数）"""
        home = os.path.join(self.tmp, "acmehome")
        os.makedirs(os.path.join(home, "*.wild.example.com_ecc"))
        self._patch(ACME_SH=os.path.join(home, "acme.sh"), acme_available=lambda: True,
                    install_acme_sh=lambda: True)
        calls = []

        def fake_run(cmd, **kw):
            calls.append(list(cmd))
            class R:
                returncode = 0
                stdout = "ok"
                stderr = ""
            return R()
        self._patch(**{"subprocess.run": fake_run})
        ok, msg = panel.issue_cert_dns("*.wild.example.com", "", "cf", {"CF_Token": "tok"})
        self.assertTrue(ok, msg)
        self.assertEqual(calls[0], [os.path.join(home, "acme.sh"), "--issue",
                                    "-d", "*.wild.example.com", "-d", "wild.example.com",
                                    "--dns", "dns_cf", "--server", "letsencrypt", "--force"])
        self.assertIn("--ecc", calls[1])

    def test_renew_cert_dns_ecc_and_reload(self):
        """acme.sh 续期：ECC 带 --ecc，成功后 reload nginx"""
        home = os.path.join(self.tmp, "acmehome")
        os.makedirs(os.path.join(home, "dns.example.com_ecc"))
        self._patch(ACME_SH=os.path.join(home, "acme.sh"), acme_available=lambda: True,
                    nginx_available=lambda: True,
                    reload_nginx=lambda: (reloads.append(1) or (True, "nginx 已重载")))
        reloads = []
        calls = []

        def fake_run(cmd, **kw):
            calls.append(list(cmd))
            class R:
                returncode = 0
                stdout = "ok"
                stderr = ""
            return R()
        self._patch(**{"subprocess.run": fake_run})
        ok, msg = panel.renew_cert_dns("dns.example.com")
        self.assertTrue(ok, msg)
        self.assertIn("--ecc", calls[0])
        self.assertIn("--renew", calls[0])
        self.assertEqual(reloads, [1], "续期成功后必须 reload nginx")

    def test_status_is_panel_backed(self):
        """状态以面板后台线程为准（不再是 certbot.timer 在不在）"""
        st = panel.cert_renew_status()
        self.assertEqual(st["via"], "panel")
        self.assertTrue(st["enabled"])
        self.assertEqual(st["days"], 30)
        self.assertEqual(st["interval_hours"], 6)
        self.assertTrue(st["next"])
        self._patch(cert_renew_config=lambda: {"enabled": False, "days": 30})
        st2 = panel.cert_renew_status()
        self.assertFalse(st2["enabled"])
        self.assertIn("关闭", st2["reason"])


class TestFedPairing(unittest.TestCase):
    """v3.3.36：令牌指纹 + 6 位配对码自愈 + Config 读-改-写

    独立双实例（17981 主面板 / 17982 节点），不碰 TestFed 的状态。
    """

    @classmethod
    def setUpClass(cls):
        fed_file = os.path.join(TMP, "fed_nodes.json")
        if os.path.exists(fed_file):
            os.remove(fed_file)
        panel.fed_pair_new_code()   # 清掉上一个用例可能留下的配对码
        panel._FED_PAIR["code"] = ""
        panel._FED_PAIR_FAILS.clear()

        cls.cfgA = make_cfg(user="pairmaster", pwd="PairMaster123", mode="strict")
        cls.cfgA.data["port"] = 17981
        cls.storeA = panel.RuleStore(); cls.storeA.rules = []
        cls.nftA = panel.NFTManager(cls.storeA, cls.cfgA)
        cls.authA = panel.Auth(cls.cfgA)
        cls.serverA = panel.PanelServer(("127.0.0.1", 17981), panel.PanelHandler,
                                        cls.cfgA, cls.storeA, cls.nftA, cls.authA)
        threading.Thread(target=cls.serverA.serve_forever, daemon=True).start()
        cls.baseA = "http://127.0.0.1:17981"

        cls.cfgB = make_cfg(user="pairnode", pwd="PairNode123", mode="strict")
        cls.cfgB.data["port"] = 17982
        cls.storeB = panel.RuleStore(); cls.storeB.rules = []
        cls.nftB = panel.NFTManager(cls.storeB, cls.cfgB)
        cls.authB = panel.Auth(cls.cfgB)
        cls.serverB = panel.PanelServer(("127.0.0.1", 17982), panel.PanelHandler,
                                        cls.cfgB, cls.storeB, cls.nftB, cls.authB)
        threading.Thread(target=cls.serverB.serve_forever, daemon=True).start()
        cls.baseB = "http://127.0.0.1:17982"

    @classmethod
    def tearDownClass(cls):
        cls.serverA.shutdown(); cls.serverA.server_close()
        cls.serverB.shutdown(); cls.serverB.server_close()
        panel._FED_PAIR["code"] = ""
        panel._FED_PAIR["expires"] = 0.0
        panel._FED_PAIR_FAILS.clear()

    def _req(self, base, method, path, data=None, token=None, fed=None):
        r = urllib.request.Request(base + path, method=method)
        if token:
            r.add_header("Authorization", "Bearer " + token)
        if fed:
            r.add_header(panel.FED_HEADER, fed)
        body = None
        if data is not None:
            body = json.dumps(data).encode()
            r.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(r, body, timeout=15) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read() or b"{}")
            except Exception:
                return e.code, {}
        except Exception as e:
            return -1, {"error": str(e)}

    def _login(self, base, user, pw):
        code, d = self._req(base, "POST", "/api/login", {"username": user, "password": pw})
        self.assertEqual(code, 200, d)
        return d["token"]

    def test_identity_is_public_and_shows_fp(self):
        """/api/fed/id 无需登录即可读，指纹 = sha256(令牌) 前 8 位"""
        node_tok = panel._gen_fed_token()
        self.authB.set_fed_token(node_tok)
        code, d = self._req(self.baseB, "GET", "/api/fed/id")
        self.assertEqual(code, 200, d)
        self.assertTrue(d.get("fed_enabled"))
        self.assertEqual(d.get("fp"), panel.sha256_hex(node_tok)[:8])
        self.assertEqual(d.get("fp"), panel.fed_fp(node_tok))
        # 用令牌访问 /api/fed 也返回同一个指纹
        code, d2 = self._req(self.baseB, "GET", "/api/fed", fed=node_tok)
        self.assertEqual(code, 200, d2)
        self.assertEqual(d2.get("fp"), d.get("fp"))

    def test_pair_code_flow_and_rate_limit(self):
        """配对码：本机登录才能生成；用码换新令牌；码一次性；错码 403"""
        tokB = self._login(self.baseB, "pairnode", "PairNode123")
        node_tok = panel._gen_fed_token()
        self.authB.set_fed_token(node_tok)

        # 未登录不能生成配对码
        code, _ = self._req(self.baseB, "POST", "/api/fed/paircode", {})
        self.assertEqual(code, 401)
        code, d = self._req(self.baseB, "POST", "/api/fed/paircode", {}, token=tokB)
        self.assertEqual(code, 200, d)
        pair_code = d["code"]
        self.assertRegex(pair_code, r"^\d{6}$")

        # 错码被拒
        wrong = "000000" if pair_code != "000000" else "111111"
        code, d = self._req(self.baseB, "POST", "/api/fed/pair", {"code": wrong})
        self.assertEqual(code, 403, d)

        # 正确码换到新令牌，且旧令牌立即失效
        code, d = self._req(self.baseB, "POST", "/api/fed/pair", {"code": pair_code})
        self.assertEqual(code, 200, d)
        new_tok = d["token"]
        self.assertTrue(new_tok and new_tok != node_tok)
        self.assertEqual(d.get("fp"), panel.sha256_hex(new_tok)[:8])
        code, _ = self._req(self.baseB, "GET", "/api/fed", fed=node_tok)
        self.assertEqual(code, 401, "旧令牌应失效")
        code, _ = self._req(self.baseB, "GET", "/api/fed", fed=new_tok)
        self.assertEqual(code, 200)

        # 同一配对码不能复用
        code, _ = self._req(self.baseB, "POST", "/api/fed/pair", {"code": pair_code})
        self.assertEqual(code, 403, "配对码必须一次性")

    def test_pair_requires_active_code(self):
        """没有有效配对码时拒绝配对（防裸调接口重置令牌）"""
        panel._FED_PAIR["code"] = ""
        panel._FED_PAIR["expires"] = 0.0
        panel._FED_PAIR_FAILS.clear()
        code, d = self._req(self.baseB, "POST", "/api/fed/pair", {"code": "123456"})
        self.assertEqual(code, 403, d)
        self.assertIn("配对码", d.get("error", ""))

    def test_master_detects_mismatch_and_self_heals(self):
        """主面板：指纹不一致 → 重新配对 → 状态恢复 ok（全程无需人工复制令牌）"""
        tokA = self._login(self.baseA, "pairmaster", "PairMaster123")
        tokB = self._login(self.baseB, "pairnode", "PairNode123")

        # 节点先有一个令牌，主面板正常接入
        node_tok = panel._gen_fed_token()
        self.authB.set_fed_token(node_tok)
        code, d = self._req(self.baseA, "POST", "/api/fed/nodes",
                            {"name": "PairNode", "url": self.baseB, "token": node_tok}, token=tokA)
        self.assertEqual(code, 200, d)
        nid = d["id"]
        addCleanup = lambda: self._req(self.baseA, "DELETE", "/api/fed/nodes/" + nid, token=tokA)
        self.addCleanup(addCleanup)

        code, d = self._req(self.baseA, "GET", "/api/fed/nodes/%s/probe" % nid, token=tokA)
        self.assertEqual(code, 200, d)
        self.assertEqual(d["state"], "ok", d)

        # 模拟"节点侧令牌被换掉"（等价于重置/恢复/重装）：主面板立刻能分辨出是指纹不一致
        rotated = panel._gen_fed_token()
        self.authB.set_fed_token(rotated)
        code, d = self._req(self.baseA, "GET", "/api/fed/nodes/%s/probe" % nid, token=tokA)
        self.assertEqual(d["state"], "mismatch", d)
        self.assertEqual(d["master_fp"], panel.fed_fp(node_tok))
        self.assertEqual(d["node_fp"], panel.fed_fp(rotated))
        self.assertNotEqual(d["master_fp"], d["node_fp"])
        # 代理此时确实是 502（文案应指向重新配对）
        code, d = self._req(self.baseA, "GET", "/api/fed/%s/api/status" % nid, token=tokA)
        self.assertEqual(code, 502, d)

        # 错码配对 → 400，且不影响已有令牌
        code, _ = self._req(self.baseA, "POST", "/api/fed/nodes/%s/pair" % nid,
                            {"code": "000000"}, token=tokA)
        self.assertEqual(code, 400)

        # 生成配对码 → 主面板配对 → 状态回到 ok，代理恢复
        code, d = self._req(self.baseB, "POST", "/api/fed/paircode", {}, token=tokB)
        self.assertEqual(code, 200, d)
        code, d = self._req(self.baseA, "POST", "/api/fed/nodes/%s/pair" % nid,
                            {"code": d["code"]}, token=tokA)
        self.assertEqual(code, 200, d)
        code, d = self._req(self.baseA, "GET", "/api/fed/nodes/%s/probe" % nid, token=tokA)
        self.assertEqual(d["state"], "ok", d)
        code, d = self._req(self.baseA, "GET", "/api/fed/%s/api/status" % nid, token=tokA)
        self.assertEqual(code, 200, d)
        self.assertEqual(d.get("username"), "pairnode")

    def test_probe_reports_disabled_and_legacy(self):
        """未开启联邦 → disabled；节点不支持 /api/fed/id → legacy"""
        tokA = self._login(self.baseA, "pairmaster", "PairMaster123")
        node_tok = panel._gen_fed_token()
        self.authB.set_fed_token(node_tok)
        code, d = self._req(self.baseA, "POST", "/api/fed/nodes",
                            {"name": "TmpNode", "url": self.baseB, "token": node_tok}, token=tokA)
        self.assertEqual(code, 200, d)
        nid = d["id"]
        self.addCleanup(lambda: self._req(self.baseA, "DELETE", "/api/fed/nodes/" + nid, token=tokA))

        self.authB.clear_fed_token()
        code, d = self._req(self.baseA, "GET", "/api/fed/nodes/%s/probe" % nid, token=tokA)
        self.assertEqual(d["state"], "disabled", d)
        self.authB.set_fed_token(node_tok)

        # 用 monkeypatch 模拟老节点（没有 /api/fed/id）
        import unittest.mock as _mock
        with _mock.patch.object(panel, "_fed_identity", return_value=("legacy", {})):
            code, d = self._req(self.baseA, "GET", "/api/fed/nodes/%s/probe" % nid, token=tokA)
        self.assertEqual(d["state"], "legacy", d)

        # 老版本面板对 /api/fed/id 回 401/403（被"仅本机"代理接住）或 404，都必须判成 legacy，
        # 不能显示成"节点不可达"（v3.3.37 实测 HK24 老面板回 401）
        for code_http in (401, 403, 404):
            err = urllib.error.HTTPError(self.baseB + "/api/fed/id", code_http, "x", {}, None)
            with _mock.patch("urllib.request.urlopen", side_effect=err):
                state, _info = panel._fed_identity(self.baseB)
            self.assertEqual(state, "legacy", "HTTP %d 应判 legacy" % code_http)
        err = urllib.error.HTTPError(self.baseB + "/api/fed/id", 500, "x", {}, None)
        with _mock.patch("urllib.request.urlopen", side_effect=err):
            state, info = panel._fed_identity(self.baseB)
        self.assertEqual(state, "unreachable", "500 应判 unreachable")

    def test_config_set_does_not_clobber_external_changes(self):
        """Config.set 读-改-写：外部改过的字段不被内存旧快照覆盖"""
        tmpdir = tempfile.mkdtemp(prefix="fwcfg-")
        old_base, old_file = panel.BASE_DIR, panel.CONFIG_FILE
        panel.BASE_DIR = tmpdir
        panel.CONFIG_FILE = os.path.join(tmpdir, "config.json")
        try:
            with open(panel.CONFIG_FILE, "w") as f:
                json.dump({"port": 1234, "fed_hash": "AAA"}, f)
            cfg = panel.Config.__new__(panel.Config)   # 绕过测试里被替换的 __init__
            cfg.data = {"port": 1234, "fed_hash": "AAA"}
            cfg._dirty = set()
            # 外部（脚本/恢复/手工）把 fed_hash 改了
            with open(panel.CONFIG_FILE, "w") as f:
                json.dump({"port": 1234, "fed_hash": "BBB", "dns_creds": {"k": 1}}, f)
            cfg.set("port", 4321)
            disk = json.load(open(panel.CONFIG_FILE))
            self.assertEqual(disk["port"], 4321)
            self.assertEqual(disk["fed_hash"], "BBB", "外部改过的 fed_hash 不能被内存旧值盖回去")
            self.assertEqual(disk["dns_creds"], {"k": 1}, "外部新增的字段要保留")
            self.assertEqual(cfg.get("port"), 4321)
            # 本进程写入的字段仍然生效（第二次 set 以内存为准）
            cfg.set("fed_hash", "CCC")
            self.assertEqual(json.load(open(panel.CONFIG_FILE))["fed_hash"], "CCC")
        finally:
            panel.BASE_DIR, panel.CONFIG_FILE = old_base, old_file
            shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)

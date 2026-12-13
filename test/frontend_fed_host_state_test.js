#!/usr/bin/env node
/*
 * 「远程管理」切换主机时，页面缓存必须跟着换（v3.3.39）
 *
 * 背景（用户真机报障）：
 *   在 CC1 主控上先看过「系统」页（sysLoaded=true），再点 SG1 卡片的「远程管理」，
 *   切到系统页时 switchTab 只判 `if (!sysLoaded) loadSystem()` —— 标记还是 true，
 *   于是不重新拉取，页面显示的内存/DNS/主机名/内核全是 CC1 自己的。
 *   「应用」页同样有 appsLoaded 标记，同一处漏（网站页 sitesLoaded 早已在 enterFed 里重置）。
 *
 * 本测试断言：
 *   1) 本机已加载过系统页 → enterFed 后切系统页，必须重新 loadSystem（节点数据）
 *   2) 远程态下 api 前缀是 /api/fed/<id>
 *   3) 返回本机后切系统页，必须再次 loadSystem（本机数据）、前缀清空
 *   4) 同一台机器内反复切 tab 不重复请求（保留原有的防抖语义，别改成每次都打接口）
 *   5) 应用页 appsLoaded 同样要失效
 *
 * 用法：node frontend_fed_host_state_test.js [index.html]   （传修复前的文件，1/3/5 会红）
 */
const fs = require("fs");
const path = require("path");
const vm = require("vm");

const file = process.argv[2] || path.join(__dirname, "..", "static", "index.html");
const html = fs.readFileSync(file, "utf8");
const scripts = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g)].map(m => m[1]);
const js = scripts.sort((a, b) => b.length - a.length)[0];

function extractFn(name) {
  const re = new RegExp("(?:async\\s+)?function\\s+" + name + "\\s*\\(");
  const m = re.exec(js);
  if (!m) return null;
  let depth = 0, started = false;
  for (let j = m.index; j < js.length; j++) {
    if (js[j] === "{") { depth++; started = true; }
    else if (js[j] === "}") { depth--; if (started && depth === 0) return js.slice(m.index, j + 1); }
  }
  return null;
}

let pass = 0, fail = 0;
function check(cond, label, extra) {
  if (cond) { pass++; console.log("  ✓ " + label); }
  else { fail++; console.log("  ✗ " + label + (extra !== undefined ? "  → " + extra : "")); }
}

const want = ["enterFed", "exitFed", "switchTab"];
const chunks = [], missing = [];
for (const n of want) { const s = extractFn(n); if (s) chunks.push(s); else missing.push(n); }
if (missing.length) { console.log("提取失败: " + missing.join(",")); process.exit(2); }
// 修复版里的统一失效函数（旧版没有 → 不存在就跳过，红的是行为不是函数缺失）
for (const n of ["invalidateHostState"]) { const s = extractFn(n); if (s) chunks.push(s); }

const calls = { sys: 0, apps: 0, sites: 0, refresh: 0, toast: [] };

function el() {
  return {
    textContent: "", value: "", style: {},
    classList: { add() {}, remove() {}, toggle() {}, contains: () => false },
  };
}

const sandbox = {
  console, setTimeout, clearTimeout, Promise, JSON, Math, Date, encodeURIComponent,
  document: {
    querySelectorAll: () => [],
    querySelector: () => null,
    getElementById: () => el(),
  },
  localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
  location: { protocol: "https:", host: "cc1panel.isusz.com", reload() {} },
  toast: (m) => calls.toast.push(m),
  setFedTabsTop() {},
  refreshAll: () => { calls.refresh++; },
  // 页面级加载器用桩记录调用（真实实现会打接口）
  loadSystem: () => { calls.sys++; vm.runInContext("sysLoaded = true;", ctx); },
  loadApps: () => { calls.apps++; vm.runInContext("appsLoaded = true;", ctx); },
  loadSites: () => { calls.sites++; vm.runInContext("sitesLoaded = true;", ctx); },
  renderFed: () => {}, refreshFedStatus: () => {},
};
sandbox.window = sandbox; sandbox.globalThis = sandbox;
sandbox.$ = () => el();

const ctx = vm.createContext(sandbox);

// 变量声明 + 函数体。api 用本地桩：只要看前缀，不需要真 fetch。
const prelude = `
  let fedNode = null, API = "", token = "TESTTOKEN";
  let sitesLoaded = false, sysLoaded = false, sysData = {}, appsLoaded = false, appList = [], appMem = {};
  let fedLoaded = false;
  let upgradeInfo = null, lastUpgradeCheck = 0;
  function api() { return Promise.resolve({}); }
`;
vm.runInContext(prelude + "\n" + chunks.join("\n"), ctx);

const read = (expr) => vm.runInContext(expr, ctx);
const run = (expr) => vm.runInContext(expr, ctx);

console.log("== 1) 本机已看过系统页 → 进入远程管理 → 切系统页 ==");
run("sysLoaded = true; appsLoaded = true; callsSys = 0;");
calls.sys = 0;
run(`enterFed({ id: "node_sg1", name: "SG1-测试", url: "https://sg1panel.isusz.com" })`);
check(read("fedNode && fedNode.id") === "node_sg1", "已进入远程管理，fedNode 指向节点");
check(read("API") === "/api/fed/node_sg1", "api 前缀切到节点", read("API"));
run("switchTab('sys')");
check(calls.sys === 1, "切系统页会重新加载（不再是 CC1 的缓存）", "loadSystem 调用 " + calls.sys + " 次");

console.log("== 2) 远程态下应用页同样要重新加载 ==");
calls.apps = 0;
run("switchTab('app')");
check(calls.apps === 1, "应用页重新加载", "loadApps 调用 " + calls.apps + " 次");

console.log("== 3) 返回本机 → 切系统页 ==");
calls.sys = 0;
run("exitFed()");
check(read("API") === "", "回到本机态，前缀清空", read("API"));
run("switchTab('sys')");
check(calls.sys === 1, "返回本机后系统页重新加载本机数据", "loadSystem 调用 " + calls.sys + " 次");

console.log("== 4) 同一台机器内反复切 tab 不重复请求（保留防抖）==");
calls.sys = 0;
run("switchTab('overview'); switchTab('sys');");
check(calls.sys === 0, "已加载过的系统页不再重复请求", "loadSystem 调用 " + calls.sys + " 次");

console.log("== 5) 应用页标记同样按主机失效 ==");
calls.apps = 0;
run(`enterFed({ id: "node_sg2", name: "SG2-测试", url: "https://sg2panel.isusz.com" })`);
run("switchTab('app')");
check(calls.apps === 1, "换节点后应用页重新加载", "loadApps 调用 " + calls.apps + " 次");

console.log(`\n结果: ${pass} 通过, ${fail} 失败`);
process.exit(fail ? 1 : 0);

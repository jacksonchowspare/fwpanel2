#!/usr/bin/env node
/* 版本卡「空闲文案」必须跟当前运行通道走（v3.3.38）
 *
 * 背景（用户实测）：面板跑的是 v3.3.37 测试版（GitHub 上 prerelease=true，
 * 正式版通道最新还是 v3.3.27），版本卡第一行正确地写着「v3.3.37 测试版」，
 * 第二行却写死「已是最新正式版」——同一张卡自相矛盾。
 *
 * 根因：renderUpgradeUi() 里空闲分支的字面量是死值
 *       latestEl.textContent = info.length ? ... : "已是最新正式版";
 *       后端其实早就返回 current_channel（stable/beta/None），前端没用上。
 *
 * 现在：beta → 「已是最新测试版（正式版 vX）」/ stable → 「已是最新正式版」
 *       / 通道未知 → 「已是最新版本」；有更新时仍是「发现 新正式版 vX · 新测试版 vY」。
 *
 * 用法：node test/frontend_version_label_test.js   （全通过退出码 0）
 */
const fs = require("fs");
const path = require("path");

const html = fs.readFileSync(path.join(__dirname, "..", "static", "index.html"), "utf8");

function extract(name) {
    const marker = "function " + name + "(";
    let start = html.indexOf(marker);
    if (start < 0) return null;
    if (html.slice(start - 6, start) === "async ") start -= 6;
    let depth = 0, end = start;
    for (; end < html.length; end++) {
        const c = html[end];
        if (c === "{") depth++;
        else if (c === "}") { depth--; if (depth === 0) { end++; break; } }
    }
    return html.slice(start, end);
}

const srcRender = extract("renderUpgradeUi");
const srcVcmp = extract("vcmp");
let failures = 0;
function check(cond, label, extra) {
    console.log((cond ? "  ✓ " : "  ✗ ") + label + (cond || extra === undefined ? "" : "   → " + extra));
    if (!cond) failures++;
}
if (!srcRender) { console.log("FAIL 找不到 renderUpgradeUi()"); process.exit(1); }
if (!srcVcmp) { console.log("FAIL 找不到 vcmp()"); process.exit(1); }

/* ---------------- 假 DOM ---------------- */
function mkEl(id) {
    return { id, textContent: "", innerHTML: "", className: "", disabled: false, title: "",
             offsetTop: 0, style: { display: "", color: "" } };
}
const ids = ["st_ver", "st_latest", "btn_check", "btn_upgrade", "btn_upgrade_beta"];
const els = {};
ids.forEach((i) => { els[i] = mkEl(i); });
global.$ = (id) => els[id] || null;

const factory = new Function(srcVcmp + "\n" + srcRender + "\nreturn {renderUpgradeUi: renderUpgradeUi};");
const renderUpgradeUi = factory().renderUpgradeUi;

function render(d) {
    renderUpgradeUi(d);
    return { ver: els.st_ver.textContent, line: els.st_latest.textContent,
             color: els.st_latest.style.color };
}

console.log("① 跑测试版、没有可升级 → 「已是最新测试版（正式版 vX）」");
let r = render({ current: "3.3.37", current_channel: "beta", latest: "3.3.27",
                 update_available: false, prerelease: { tag: "3.3.37", update_available: false } });
check(r.line === "已是最新测试版（正式版 v3.3.27）", "空闲文案按测试版通道说话", r.line);
check(/测试版/.test(r.ver) && /3\.3\.37/.test(r.ver), "第一行仍是「v3.3.37 测试版」", r.ver);
check(r.color === "", "空闲状态不标橙");
check(!/正式版$/.test(r.line), "不得再出现孤零零的「已是最新正式版」");

console.log("② 跑正式版、已是最新（也没有更新测试版）→ 「已是最新正式版」");
r = render({ current: "3.3.27", current_channel: "stable", latest: "3.3.27",
             update_available: false, prerelease: { tag: "3.3.26", update_available: false } });
check(r.line === "已是最新正式版", "正式版空闲文案不变", r.line);

console.log("③ 通道未知（GitHub 列表拉不到）→ 「已是最新版本」");
r = render({ current: "3.3.37", current_channel: null, latest: "3.3.27", update_available: false });
check(r.line === "已是最新版本", "未知通道给中性文案", r.line);

console.log("④ 有正式版可升 → 「发现 新正式版 vX」");
r = render({ current: "3.3.20", current_channel: "stable", latest: "3.3.27",
             update_available: true, prerelease: null });
check(r.line === "发现 新正式版 v3.3.27", "升级提示保持原样", r.line);
check(r.color === "#f59e0b", "升级提示标橙", r.color);

console.log("⑤ 双通道都更新 → 两个都列出来");
r = render({ current: "3.3.20", current_channel: "stable", latest: "3.3.27",
             update_available: true, prerelease: { tag: "3.3.37", update_available: true } });
check(r.line === "发现 新正式版 v3.3.27 · 新测试版 v3.3.37", "双通道并列", r.line);

console.log("⑥ 源码回归：空闲分支不得再写死「已是最新正式版」");
check(!/:\s*"已是最新正式版"/.test(srcRender), "renderUpgradeUi 里没有写死的空闲字面量");

console.log(failures ? `\nFAIL ${failures} 项` : "\n全部通过");
process.exit(failures ? 1 : 0);

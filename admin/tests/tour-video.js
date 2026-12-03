// Records the ~2 minute product tour (admin/adctl-server/static/media/adctl-tour.webm)
// with Playwright's recordVideo, 1280x720, light theme, logged in as alice.
//
//   node admin/tests/tour-audio.js synth [outdir]                                  # narration first
//   NODE_PATH=/root/FortressBackup/node_modules node admin/tests/tour-video.js [outdir]
//   node admin/tests/tour-audio.js check --offset [outdir] && node admin/tests/tour-audio.js mux [outdir]
//
// Scenes and captions come from tour-narration.json. A scene starts (caption
// shown, time noted) just before the click that leads to its page, so the
// voice leads the picture, and it is held for at least its narration clip
// (outdir/narration/durations.json) plus a pad, so the voice-over muxed in by
// tour-audio.js never runs into the next scene. The scene start times are
// written to outdir/timing.json (the manifest the mux and the WebVTT captions
// are built from).
//
// Captions and the cursor highlight are injected into the recording context
// only (addInitScript + bypassCSP); the product itself is untouched. The
// demo user and the SSH key installed on client2 are removed at the end.
// Passwords come from tests/lab/state/user_alice (never printed); the demo
// user's password is random and lives only in this process.
"use strict";
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { execFileSync } = require("child_process");
const { chromium } = require("playwright");

const BASE = process.env.ADCTL_URL || "https://10.0.11.14:8443";
const ROOT = path.resolve(__dirname, "../..");
const OUT = process.argv[2] || "/tmp/adctl-tour";
const DEMO_USER = "tourdemo";
const DEMO_GROUP = "linux-app-readers";
const DEMO_HOST = "demo-client2";
const CLIENT2_IP = "10.0.11.252";
const STATE = path.join(ROOT, "admin/state");
const SCENE_PAD = 0.5; // seconds of quiet after a narration clip before the next scene (and its page change) may start
fs.mkdirSync(OUT, { recursive: true });
const SCRIPT = JSON.parse(fs.readFileSync(path.join(__dirname, "tour-narration.json"), "utf8"));
const SCENES = Object.fromEntries(SCRIPT.scenes.map((s) => [s.id, s]));
const durFile = path.join(OUT, "narration/durations.json");
const DUR = fs.existsSync(durFile) ? JSON.parse(fs.readFileSync(durFile, "utf8")).durations : null;
if (!DUR) console.log(`no ${durFile}: run tour-audio.js synth first; scenes will not be paced to the narration`);

const pw = (u) => fs.readFileSync(path.join(ROOT, "tests/lab/state/user_" + u), "utf8").replace(/\r?\n/g, "");
const demoPassword = "Tour-" + crypto.randomBytes(12).toString("base64url") + "-9x";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sh = (cmd, args, input) => { try { return execFileSync(cmd, args, { input, stdio: ["pipe", "pipe", "pipe"] }).toString(); } catch (e) { return ""; } };

// ---- recording-only overlay: captions + cursor -------------------------------
const OVERLAY = `(() => {
  const css = \`
    #__cap { position: fixed; left: 50%; bottom: 36px; transform: translateX(-50%); max-width: 72%;
      background: rgba(17,20,28,.88); color: #fff; font: 500 21px/1.35 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      padding: 12px 20px; border-radius: 12px; box-shadow: 0 8px 28px rgba(0,0,0,.35); z-index: 2147483000;
      pointer-events: none; opacity: 0; transition: opacity .25s ease; text-align: center; letter-spacing: .01em; }
    #__cap.show { opacity: 1; }
    #__cap b { color: #ffd166; font-weight: 600; }
    #__cur { position: fixed; width: 28px; height: 28px; margin: -14px 0 0 -14px; border-radius: 50%; z-index: 2147483001;
      border: 3px solid #2f4fd0; background: rgba(47,79,208,.22); pointer-events: none; left: -100px; top: -100px;
      transition: transform .12s ease; box-shadow: 0 0 0 2px rgba(255,255,255,.9); }
    #__cur.down { transform: scale(.7); background: rgba(47,79,208,.55); }
    #__badge { position: fixed; top: 10px; right: 12px; z-index: 2147483000; pointer-events: none;
      font: 600 12px/1 system-ui, sans-serif; color: #475062; background: rgba(255,255,255,.85); border: 1px solid #c9cfd9;
      border-radius: 999px; padding: 6px 10px; letter-spacing: .06em; }
  \`;
  function mount() {
    if (document.getElementById("__cap")) return;
    const st = document.createElement("style"); st.textContent = css; document.head.appendChild(st);
    const cap = document.createElement("div"); cap.id = "__cap"; document.body.appendChild(cap);
    const cur = document.createElement("div"); cur.id = "__cur"; document.body.appendChild(cur);
    const b = document.createElement("div"); b.id = "__badge"; b.textContent = "PRODUCT TOUR"; document.body.appendChild(b);
    const t = sessionStorage.getItem("__cap_text"); if (t) { cap.innerHTML = t; cap.classList.add("show"); }
    const p = sessionStorage.getItem("__cur_pos"); if (p) { const [x, y] = p.split(","); cur.style.left = x + "px"; cur.style.top = y + "px"; }
    document.addEventListener("mousemove", (e) => { cur.style.left = e.clientX + "px"; cur.style.top = e.clientY + "px"; sessionStorage.setItem("__cur_pos", e.clientX + "," + e.clientY); }, true);
    document.addEventListener("mousedown", () => cur.classList.add("down"), true);
    document.addEventListener("mouseup", () => cur.classList.remove("down"), true);
  }
  window.__cap = (html) => { mount(); const c = document.getElementById("__cap"); c.innerHTML = html; c.classList.toggle("show", !!html); sessionStorage.setItem("__cap_text", html || ""); };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", mount); else mount();
})();`;

(async () => {
  // --- lab preparation: adctl's key on client2 (key-auth onboarding demo), no stale pin
  const pub = fs.readFileSync(path.join(STATE, "ssh/id_ed25519.pub"), "utf8");
  sh("podman", ["exec", "-i", "client2", "sh", "-c", "umask 077; mkdir -p /root/.ssh; cat >> /root/.ssh/authorized_keys"], pub);
  const kh = path.join(STATE, "ssh/known_hosts");
  if (fs.existsSync(kh)) { fs.writeFileSync(kh, fs.readFileSync(kh, "utf8").split("\n").filter((l) => !l.startsWith(CLIENT2_IP + " ") && !l.startsWith("[" + CLIENT2_IP + "]")).join("\n")); }
  sh("podman", ["exec", "dc1", "samba-tool", "user", "delete", DEMO_USER]); // leftover from an aborted run

  const browser = await chromium.launch();
  const ctx = await browser.newContext({
    viewport: { width: 1280, height: 720 }, deviceScaleFactor: 1, ignoreHTTPSErrors: true, bypassCSP: true, colorScheme: "light",
    recordVideo: { dir: OUT, size: { width: 1280, height: 720 } },
  });
  await ctx.addInitScript(() => { try { localStorage.setItem("adctl-theme", "light"); } catch (e) { } });
  await ctx.addInitScript(OVERLAY);
  const page = await ctx.newPage();
  const t0 = Date.now(); // the recording starts with the page; scene times below are relative to this
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });

  const now = () => (Date.now() - t0) / 1000;
  const log = (s) => console.log(now().toFixed(1).padStart(6) + "s  " + s);
  const timing = { recorded: new Date().toISOString(), base: BASE, scene_pad: SCENE_PAD, scenes: [], end: 0 };
  let current = null; // { id, start }
  // wait until the running scene has been on screen for its narration + pad
  const settle = async () => {
    if (!current) return;
    const need = (DUR ? DUR[current.id] || 0 : 0) + SCENE_PAD;
    const left = current.start + need - now();
    if (left > 0) await sleep(left * 1000);
  };
  // start a scene: let the previous one finish its narration, then show the caption and note the time
  const scene = async (id, hold = 0) => {
    const sc = SCENES[id]; if (!sc) throw new Error("unknown scene " + id);
    await settle();
    await page.evaluate((h) => window.__cap(h), sc.caption);
    current = { id, start: +now().toFixed(3) };
    timing.scenes.push({ id, start: current.start, narration: DUR ? DUR[id] : null });
    log(`scene ${id}: ` + sc.caption.replace(/<[^>]+>/g, ""));
    if (hold) await sleep(hold);
  };
  const cap = async (html) => { await page.evaluate((h) => window.__cap(h), html); };
  const goto = async (url) => { await page.goto(BASE + url, { waitUntil: "networkidle" }); await sleep(400); };
  const box = async (sel) => { const l = page.locator(sel).first(); await l.scrollIntoViewIfNeeded(); const b = await l.boundingBox(); if (!b) throw new Error("no box for " + sel); return b; };
  const move = async (sel) => { const b = await box(sel); await page.mouse.move(b.x + Math.min(b.width / 2, 120), b.y + b.height / 2, { steps: 28 }); await sleep(350); };
  const click = async (sel, { nav = false } = {}) => {
    await move(sel);
    if (nav) { await Promise.all([page.waitForNavigation({ waitUntil: "networkidle" }), page.mouse.down(), page.mouse.up()]); }
    else { await page.mouse.down(); await sleep(90); await page.mouse.up(); }
    await sleep(500);
  };
  const type = async (sel, text) => { await click(sel); await page.keyboard.type(text, { delay: 55 }); await sleep(300); };
  const scrollBy = async (y) => { for (let i = 0; i < 6; i++) { await page.mouse.wheel(0, y / 6); await sleep(90); } await sleep(500); };

  let poster = null;
  try {
    // Every scene() call sits right before the click that leads to its page, so
    // the narration starts as the cursor moves and the page change happens under
    // the voice; scene() first lets the previous narration finish (+ pad).
    // 1. login
    await goto("/login");
    await scene("login", 1200);
    await type("#username", "alice");
    await click("#password");
    await page.fill("#password", pw("alice"));          // masked field, never typed in the clear
    await sleep(500);

    // 2. dashboard
    await scene("dashboard");
    await click("button[type=submit]", { nav: true });
    await scrollBy(500);
    await sleep(900);
    await scrollBy(-500);

    // 3. users: create the demo user
    await scene("users");
    await click("a.nav-link[href='/users']", { nav: true });
    await click("a[href='#new-user']");
    await sleep(300);
    await type("#nu-name", DEMO_USER);
    await click("#nu-pw");
    await page.fill("#nu-pw", demoPassword);
    await type("#nu-given", "Tour");
    await type("#nu-surname", "Demo");
    await scene("user-created");
    await click("#new-user button[type=submit]", { nav: true });
    await move("#user-" + DEMO_USER);
    await sleep(800);

    // 4. groups: add the user to a group
    await scene("groups");
    await click("a.nav-link[href='/groups']", { nav: true });
    await type("#add-" + DEMO_GROUP, DEMO_USER);
    await click("form[action='/groups/" + DEMO_GROUP + "/members/add'] button", { nav: true });
    await sleep(900);

    // 5. group permissions
    await scene("permissions");
    await click("a.nav-link[href='/permissions']", { nav: true });
    await type("#perm-q", "app");
    await sleep(1200);
    await page.fill("#perm-q", "");
    await page.keyboard.press("Backspace");
    await sleep(500);
    poster = path.join(OUT, "poster.png");
    await page.screenshot({ path: poster });
    await scene("permission-detail");
    await click("a[href='/permissions/" + DEMO_GROUP + "']", { nav: true });
    await scrollBy(420);
    await sleep(1200);
    await scrollBy(400);
    await sleep(800);

    // 6. policy: preview with live log
    await scene("policy");
    await click("a.nav-link[href='/policy']", { nav: true });
    await scrollBy(300);
    await sleep(800);
    await scrollBy(-300);
    await scene("preview");
    await click("form[action='/policy/preview'] button", { nav: true });
    await sleep(6000);

    // 7. servers: onboarding wizard against client2 (stop before joining)
    await scene("servers");
    await click("a.nav-link[href='/servers']", { nav: true });
    await sleep(1200);
    await scene("onboard-connect");
    await click("a[href='/servers/onboard']", { nav: true });
    await type("#ob-name", DEMO_HOST);
    await type("#ob-address", CLIENT2_IP);
    await click("#ob-user");
    await page.fill("#ob-user", "root");
    await page.selectOption("#ob-auth", "key");
    await sleep(300);
    await click("input[name=groups][value=staging]");
    await scene("onboard-fingerprint");
    await click("form[action='/servers/onboard'] button[type=submit]", { nav: true });
    await sleep(2500);
    await scene("onboard-preflight");
    await click("form[action$='/confirm'] button", { nav: true });
    await scrollBy(450);
    await sleep(1500);

    // 8. DCs
    await scene("dcs");
    await click("a.nav-link[href='/dcs']", { nav: true });
    await scrollBy(500);
    await sleep(1500);

    // 9. help
    await scene("help");
    await click("a.nav-link[href='/help']", { nav: true });
    await scrollBy(600);
    await sleep(1500);
    await scene("outro");
    await click("a[href='/help/how-to']", { nav: true });
    await settle();
    await cap("");
    await sleep(1000);
    timing.end = +now().toFixed(3);
  } catch (e) {
    console.error("TOUR FAILED:", e.message);
    await page.screenshot({ path: path.join(OUT, "failure.png") }).catch(() => { });
    process.exitCode = 1;
  }
  const video = page.video();
  if (!timing.end) timing.end = +now().toFixed(3);
  await ctx.close();
  fs.writeFileSync(path.join(OUT, "timing.json"), JSON.stringify(timing, null, 2) + "\n");
  const raw = await video.path();
  const dest = path.join(OUT, "adctl-tour-raw.webm");
  fs.renameSync(raw, dest);
  await browser.close();

  // --- cleanup: demo user, membership, SSH key on client2, pinned key, open onboarding
  sh("podman", ["exec", "dc1", "samba-tool", "user", "delete", DEMO_USER]);
  sh("podman", ["exec", "client2", "sh", "-c", "grep -v adctl@ /root/.ssh/authorized_keys > /root/.ssh/ak.tmp; mv /root/.ssh/ak.tmp /root/.ssh/authorized_keys"]);
  if (fs.existsSync(kh)) { fs.writeFileSync(kh, fs.readFileSync(kh, "utf8").split("\n").filter((l) => !l.startsWith(CLIENT2_IP + " ") && !l.startsWith("[" + CLIENT2_IP + "]")).join("\n")); }
  sh("systemctl", ["restart", "adctl"]); // drops the open onboarding (in-memory) and sessions
  const left = sh("podman", ["exec", "dc1", "samba-tool", "user", "show", DEMO_USER]);
  console.log(`video: ${dest} (${(fs.statSync(dest).size / 1e6).toFixed(1)} MB, ${timing.end.toFixed(1)} s, ${timing.scenes.length} scenes), timing: ${path.join(OUT, "timing.json")}, poster: ${poster}, demo user removed: ${left === ""}`);
  if (errors.length) { console.log("console errors during the tour:\n  " + errors.join("\n  ")); }
})();

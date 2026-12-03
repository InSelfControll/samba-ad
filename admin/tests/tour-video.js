// Records the ~2 minute product tour (admin/adctl-server/static/media/adctl-tour.webm)
// with Playwright's recordVideo, 1280x720, light theme, logged in as alice.
//
//   NODE_PATH=/root/FortressBackup/node_modules node admin/tests/tour-video.js [outdir]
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
fs.mkdirSync(OUT, { recursive: true });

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
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });

  const t0 = Date.now();
  const log = (s) => console.log(((Date.now() - t0) / 1000).toFixed(1).padStart(6) + "s  " + s);
  const cap = async (html, hold = 0) => { await page.evaluate((h) => window.__cap(h), html); log("caption: " + html.replace(/<[^>]+>/g, "")); if (hold) await sleep(hold); };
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
    // 1. login
    await goto("/login");
    await cap("<b>Log in</b> with your AD account. adctl admits members of the admin and viewer groups only.", 1500);
    await type("#username", "alice");
    await click("#password");
    await page.fill("#password", pw("alice"));          // masked field, never typed in the clear
    await sleep(700);
    await click("button[type=submit]", { nav: true });

    // 2. dashboard
    await cap("The <b>Dashboard</b>: DC health, replication, last backup, counts, recent jobs and audit events.", 2500);
    await scrollBy(500);
    await sleep(1200);
    await scrollBy(-500);

    // 3. users: create the demo user
    await click("a.nav-link[href='/users']", { nav: true });
    await cap("<b>Users</b> are POSIX-enabled AD accounts. Create one: adctl allocates the uid, the password goes to the DC on stdin only.", 2000);
    await click("a[href='#new-user']");
    await sleep(500);
    await type("#nu-name", DEMO_USER);
    await click("#nu-pw");
    await page.fill("#nu-pw", demoPassword);
    await type("#nu-given", "Tour");
    await type("#nu-surname", "Demo");
    await click("#new-user button[type=submit]", { nav: true });
    await cap("Created. The new user cannot log in anywhere yet: a login needs a <b>login group</b>.", 2500);
    await move("#user-" + DEMO_USER);
    await sleep(1200);

    // 4. groups: add the user to a group
    await click("a.nav-link[href='/groups']", { nav: true });
    await cap("<b>Groups</b> carry the rights. Add the user to a group; the hosts pick it up within the SSSD cache window, no playbook run needed.", 2000);
    await type("#add-" + DEMO_GROUP, DEMO_USER);
    await click("form[action='/groups/" + DEMO_GROUP + "/members/add'] button", { nav: true });
    await sleep(1800);

    // 5. group permissions
    await click("a.nav-link[href='/permissions']", { nav: true });
    await cap("<b>Group permissions</b>: what every group grants, in one place — login hosts, sudo, directories, adctl role.", 2500);
    await type("#perm-q", "app");
    await sleep(1500);
    await page.fill("#perm-q", "");
    await page.keyboard.press("Backspace");
    await sleep(600);
    poster = path.join(OUT, "poster.png");
    await page.screenshot({ path: poster });
    await click("a[href='/permissions/" + DEMO_GROUP + "']", { nav: true });
    await cap("The detail page resolves inventory groups to <b>hosts</b> and names the exact <b>policy keys</b> to edit.", 2500);
    await scrollBy(420);
    await sleep(1800);
    await scrollBy(400);
    await sleep(1400);

    // 6. policy: preview with live log
    await click("a.nav-link[href='/policy']", { nav: true });
    await cap("<b>Policy</b>: the single source of Linux access rules — login groups, sudo, directories with default ACLs, per host group.", 2500);
    await scrollBy(300);
    await sleep(900);
    await scrollBy(-300);
    await click("form[action='/policy/preview'] button", { nav: true });
    await cap("<b>Preview</b> runs the playbook in check mode as a job; the log streams live and stays in the history.", 1000);
    await sleep(6500);

    // 7. servers: onboarding wizard against client2 (stop before joining)
    await click("a.nav-link[href='/servers']", { nav: true });
    await cap("<b>Servers</b>: inventory hosts with their live join state and effective policy. Add a real machine over SSH.", 2500);
    await click("a[href='/servers/onboard']", { nav: true });
    await cap("Step 1: where to connect. A one-time password or adctl's own SSH key; the first inventory group carries the connection.", 1500);
    await type("#ob-name", DEMO_HOST);
    await type("#ob-address", CLIENT2_IP);
    await click("#ob-user");
    await page.fill("#ob-user", "root");
    await page.selectOption("#ob-auth", "key");
    await sleep(300);
    await click("input[name=groups][value=staging]");
    await click("form[action='/servers/onboard'] button[type=submit]", { nav: true });
    await cap("Step 2: adctl scanned the host key. <b>Compare the fingerprint</b> with the machine before you confirm.", 3500);
    await click("form[action$='/confirm'] button", { nav: true });
    await cap("Key installed, <b>OS detected</b>, <b>preflight</b> run on the target: SRV record, clock offset, DC ports. The join would be next.", 2500);
    await scrollBy(450);
    await sleep(3000);

    // 8. DCs
    await click("a.nav-link[href='/dcs']", { nav: true });
    await cap("<b>Domain controllers</b>: health, replication, FSMO roles and backup bundles. A backup is one click and one job.", 2500);
    await scrollBy(500);
    await sleep(2000);

    // 9. help
    await click("a.nav-link[href='/help']", { nav: true });
    await cap("<b>Help</b> is built in: concepts, how-tos, the security model, limits and troubleshooting. Every page header has a “?”.", 2500);
    await scrollBy(600);
    await sleep(2000);
    await click("a[href='/help/how-to']", { nav: true });
    await sleep(1200);
    await cap("That is adctl: AD stores <b>who</b>, the policy stores <b>what</b>, and every change is a visible, audited job.", 3500);
    await cap("");
    await sleep(800);
  } catch (e) {
    console.error("TOUR FAILED:", e.message);
    await page.screenshot({ path: path.join(OUT, "failure.png") }).catch(() => { });
    process.exitCode = 1;
  }
  const video = page.video();
  await ctx.close();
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
  console.log(`video: ${dest} (${(fs.statSync(dest).size / 1e6).toFixed(1)} MB), poster: ${poster}, demo user removed: ${left === ""}`);
  if (errors.length) { console.log("console errors during the tour:\n  " + errors.join("\n  ")); }
})();

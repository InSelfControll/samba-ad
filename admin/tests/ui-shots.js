// Screenshot + layout sweep of the adctl web UI with Playwright (Chromium).
// Usage: node admin/tests/ui-shots.js <outdir> [final]
//   Needs Node >= 20 and a `playwright` module resolvable from NODE_PATH.
//   Reads lab passwords from tests/lab/state/user_<name>; never prints them.
// Checks per page and viewport: no horizontal page overflow, no console
// errors, no failed requests; writes PNGs named <user>-<page>-<device>-<theme>.png.
"use strict";
const fs = require("fs");
const path = require("path");
const { chromium, devices } = require("playwright");

const BASE = process.env.ADCTL_URL || "https://10.0.11.14:8443";
const ROOT = path.resolve(__dirname, "../..");
const OUT = process.argv[2] || "/tmp/adctl-shots";
const FINAL = process.argv[3] === "final";
fs.mkdirSync(OUT, { recursive: true });

async function goto(page, url) {
  for (let i = 0; ; i++) {
    try { return await page.goto(url, { waitUntil: "networkidle" }); }
    catch (e) { if (i >= 3 || !/ERR_NETWORK_CHANGED|ERR_CONNECTION/.test(e.message)) { throw e; } await page.waitForTimeout(1500); }
  }
}

function pw(user) { return fs.readFileSync(path.join(ROOT, "tests/lab/state/user_" + user), "utf8").replace(/\r?\n/g, ""); }

const ADMIN_PAGES = [
  ["dashboard", "/"], ["users", "/users"], ["groups", "/groups"], ["policy", "/policy"],
  ["teams", "/teams"], ["team-new", "/teams/new"], ["team", "__first_team__"],
  ["organization", "/organization"], ["organization-ou", "/organization?ou=" + encodeURIComponent("OU=Linux,OU=Computers")],
  ["organization-users", "/organization?ou=" + encodeURIComponent("CN=Users")], ["organization-root", "/organization?ou=@root"],
  ["permissions", "/permissions"], ["permission", "/permissions/linux-app-writers"],
  ["servers", "/servers"], ["onboard", "/servers/onboard"], ["windows-new", "/servers/windows/new"], ["windows", "__first_windows__"],
  ["dcs", "/dcs"], ["backups", "/dcs/backups"], ["jobs", "/jobs"],
  ["job", "__latest_job__"], ["audit", "/audit"], ["help", "/help"], ["help-howto", "/help/how-to"], ["help-windows", "/help/windows"], ["help-backups", "/help/backups"],
  ["help-organization", "/help/organization"], ["help-teams", "/help/teams"], ["help-lists", "/help/distribution-lists"], ["help-gpo", "/help/gpo-links"],
  ["users-revoke-offer", "/users?ok=dave%20disabled&revoke=dave"], ["groups-revoke-offer", "/groups?ok=removed&revoke=dave&rgroup=linux-app-writers"],
  ["windows-winrm-https", "__first_windows__?wa=10.0.11.28&wp=5986&ws=https&wf=" + "bda918b15d624725de3ba4bae05fd6a710dd17bfd922a9e71223153c45117c59" + "&wsub=CN%3DW10B-FRESH&wexp=2028-12-04&wpin=new"],
  ["windows-winrm-changed", "__first_windows__?wa=10.0.11.28&wp=5986&ws=https&wf=" + "bda918b15d624725de3ba4bae05fd6a710dd17bfd922a9e71223153c45117c59" + "&wpin=changed"],
  ["windows-winrm-http", "__first_windows__?wa=10.0.11.28&wp=5985&ws=http"],
  ["help-macos", "/help/macos"], ["help-limits", "/help/limits"],
  ["notfound", "/no/such/page"],
];
const VIEWER_PAGES = [["dashboard", "/"], ["users", "/users"], ["groups", "/groups"], ["teams", "/teams"], ["organization-ou", "/organization?ou=" + encodeURIComponent("OU=Linux,OU=Computers")], ["policy", "/policy"], ["permissions", "/permissions"], ["permission", "/permissions/linux-admins-production"], ["servers", "/servers"], ["backups", "/dcs/backups"], ["help", "/help/concepts"]];
const FINAL_PAGES = new Set(["dashboard", "users", "onboard", "policy", "job", "login", "servers", "permissions", "permission", "help", "help-howto", "windows-new", "windows", "backups", "groups", "teams", "team", "team-new", "organization", "organization-ou", "organization-users"]);

const VIEWPORTS = [
  ["desktop", { viewport: { width: 1440, height: 900 }, deviceScaleFactor: 1 }],
  ["phone", { ...devices["iPhone 13"], deviceScaleFactor: 1 }],
];
const THEMES = ["light", "dark"];

const problems = [];
let shots = 0;

async function sweep(browser, user, pages) {
  for (const [device, ctxOpts] of VIEWPORTS) {
    for (const theme of THEMES) {
      const ctx = await browser.newContext({ ...ctxOpts, ignoreHTTPSErrors: true, colorScheme: "light" });
      await ctx.addInitScript((t) => { try { window.localStorage.setItem("adctl-theme", t); } catch (e) { } }, theme);
      const page = await ctx.newPage();
      const errors = [];
      page.on("console", (m) => { if (m.type() === "error" && !(page.url().includes("/no/such/page") && /404/.test(m.text())) && !/ERR_NETWORK_CHANGED/.test(m.text())) { errors.push("console: " + m.text()); } });
      page.on("pageerror", (e) => errors.push("pageerror: " + e.message));
      page.on("requestfailed", (r) => {
        const why = (r.failure() || {}).errorText || "";
        // <video preload="metadata"> aborts its own request once it has the
        // header (ERR_ABORTED); ERR_NETWORK_CHANGED is a host flake that goto() retries
        if ((/\/static\/media\//.test(r.url()) && why === "net::ERR_ABORTED") || why === "net::ERR_NETWORK_CHANGED") { return; }
        errors.push("requestfailed: " + r.url() + " " + why);
      });
      page.on("response", (r) => { if (r.status() >= 400 && !r.url().includes("/no/such/page")) { errors.push("http " + r.status() + " " + r.url()); } });

      // login page itself (screenshot), then log in through the form
      await goto(page, BASE + "/login");
      await check(page, user, "login", device, theme, errors);
      for (let i = 0; ; i++) {
        try {
          await page.fill("#username", user);
          await page.fill("#password", pw(user));
          await Promise.all([page.waitForNavigation({ waitUntil: "networkidle" }), page.click("button[type=submit]")]);
          break;
        } catch (e) {
          if (i >= 3 || !/ERR_NETWORK_CHANGED|ERR_CONNECTION/.test(e.message)) { throw e; }
          await page.waitForTimeout(2000);
          await goto(page, BASE + "/login");
        }
      }
      if (!page.url().endsWith("/")) {
        const why = await page.locator(".alert-body").first().textContent().catch(() => "");
        throw new Error(`${user}: login did not land on / (${page.url()}): ${why}`);
      }

      let latestJob = null;
      for (const [name, url0] of pages) {
        let url = url0;
        if (url.startsWith("__first_windows__")) {
          const r = await page.request.get(BASE + "/api/v1/windows");
          const w = await r.json();
          if (!w.machines.length) { continue; }
          // the WinRM card only exists for a pending machine
          const m = w.machines.find((x) => x.status === "pending") || w.machines[0];
          url = "/servers/windows/" + m.name + url.slice("__first_windows__".length);
        }
        if (url === "__first_team__") {
          const r = await page.request.get(BASE + "/api/v1/teams");
          const t = await r.json();
          if (!t.teams.length) { continue; }
          url = "/teams/" + t.teams[0].slug;
        }
        if (url === "__latest_job__") {
          if (!latestJob) {
            const r = await page.request.get(BASE + "/api/v1/jobs");
            const jobs = await r.json();
            latestJob = jobs.length ? "/jobs/" + jobs[0].id : null;
          }
          if (!latestJob) { continue; }
          url = latestJob;
        }
        await goto(page, BASE + url);
        await check(page, user, name, device, theme, errors);
        if (name === "users" && device === "phone" && user === "alice") {
          // open the mobile menu and the New-user disclosure for a second shot
          await page.click("[data-menu-open]");
          await page.waitForTimeout(300);
          await page.screenshot({ path: path.join(OUT, `${user}-menu-${device}-${theme}.png`) });
          shots++;
          await page.keyboard.press("Escape");
          await page.click("a[href='#new-user']");
          await page.waitForTimeout(200);
          await page.screenshot({ path: path.join(OUT, `${user}-newuser-${device}-${theme}.png`), fullPage: true });
          shots++;
        }
        if (name === "organization-ou" && user === "alice") {
          // the tree is collapsible without JS (<details>); collapse and re-open one branch
          const sum = page.locator(".tree details > summary").first();
          if (await sum.count()) {
            await sum.locator(".chev").click();
            const open = await page.locator(".tree details").first().evaluate((d) => d.open);
            if (open) { problems.push(`${user}/${name}/${device}/${theme}: tree branch did not collapse`); }
            await page.screenshot({ path: path.join(OUT, `${user}-organization-collapsed-${device}-${theme}.png`), fullPage: true });
            shots++;
            await sum.locator(".chev").click();
          }
          // the New OU disclosure opens from the page-header action
          await page.click("a[href='#new-ou']");
          await page.waitForTimeout(200);
          await page.fill("#no-name", "ProdApps");
          await page.screenshot({ path: path.join(OUT, `${user}-organization-newou-${device}-${theme}.png`), fullPage: true });
          shots++;
        }
        if (name === "groups" && user === "alice" && device === "phone") {
          await page.click("a[href='#new-group']");
          await page.waitForTimeout(200);
          await page.screenshot({ path: path.join(OUT, `${user}-newgroup-${device}-${theme}.png`), fullPage: true });
          shots++;
        }
        if (name === "permissions" && user === "alice" && device === "desktop") {
          // live filter (progressive enhancement over ?q=)
          await page.fill("#perm-q", "app");
          await page.waitForTimeout(150);
          const shown = await page.locator("[data-filter-row]:not([hidden])").count();
          if (shown !== 2) { problems.push(`${user}/${name}/${device}/${theme}: live filter shows ${shown} rows for "app", expected 2`); }
          await page.screenshot({ path: path.join(OUT, `${user}-permissions-filter-${device}-${theme}.png`) });
          shots++;
          await page.fill("#perm-q", "");
        }
        if (name === "servers" && user === "alice" && device === "desktop") {
          // confirmation dialog on a destructive action
          const btn = page.locator("form[data-confirm] button").first();
          if (await btn.count()) {
            await btn.click();
            await page.waitForTimeout(200);
            await page.screenshot({ path: path.join(OUT, `${user}-confirm-${device}-${theme}.png`) });
            shots++;
            await page.click("[data-confirm-cancel]");
          }
        }
      }
      await ctx.close();
    }
  }
}

async function check(page, user, name, device, theme, errors) {
  const m = await page.evaluate(() => ({
    sw: document.scrollingElement.scrollWidth, iw: window.innerWidth,
    theme: document.documentElement.getAttribute("data-theme"),
    // smallest clickable target
    small: Array.from(document.querySelectorAll("a[href], button, input, select, summary"))
      // checkboxes sit inside a >= 44px label (the target); links inside prose are exempt (WCAG 2.5.8)
      .filter((e) => e.offsetParent !== null && !e.closest(".sprite") && e.type !== "hidden" && e.type !== "checkbox" && !e.closest("p, .lede, .alert, .card-note, .prose"))
      .map((e) => { const r = e.getBoundingClientRect(); return { h: Math.round(r.height), w: Math.round(r.width), t: (e.textContent || e.getAttribute("aria-label") || e.name || e.tagName).trim().slice(0, 30) }; })
      .filter((x) => x.h > 0 && (x.h < 44 || x.w < 44)).slice(0, 8),
  }));
  if (m.sw > m.iw) { problems.push(`${user}/${name}/${device}/${theme}: horizontal overflow ${m.sw} > ${m.iw}`); }
  if (m.theme !== theme) { problems.push(`${user}/${name}/${device}/${theme}: theme attribute is ${m.theme}`); }
  if (device === "phone" && m.small.length) { problems.push(`${user}/${name}/${device}/${theme}: targets < 44px: ${JSON.stringify(m.small)}`); }
  if (errors.length) { problems.push(`${user}/${name}/${device}/${theme}: ${errors.join(" | ")}`); errors.length = 0; }
  if (!FINAL || (FINAL_PAGES.has(name) && user === "alice")) {
    await page.screenshot({ path: path.join(OUT, `${user}-${name}-${device}-${theme}.png`), fullPage: !FINAL });
    shots++;
  }
}

(async () => {
  const browser = await chromium.launch();
  try {
    await sweep(browser, "alice", ADMIN_PAGES);
    await sweep(browser, "carol", VIEWER_PAGES);
  } finally {
    await browser.close();
  }
  console.log(`${shots} screenshots in ${OUT}`);
  if (problems.length) {
    console.log("PROBLEMS:\n" + problems.map((p) => "  - " + p).join("\n"));
    process.exitCode = 1;
  } else {
    console.log("no overflow, no console errors, no failed requests, all targets >= 44px on phone");
  }
})();

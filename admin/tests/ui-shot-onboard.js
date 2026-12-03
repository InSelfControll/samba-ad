// Screenshot the SSH-onboarding progress page (stepper) for the most recent
// onboarding known to the running server, as alice. Usage:
//   node admin/tests/ui-shot-onboard.js <outdir>
"use strict";
const fs = require("fs");
const path = require("path");
const { chromium, devices } = require("playwright");
const BASE = process.env.ADCTL_URL || "https://10.0.11.14:8443";
const ROOT = path.resolve(__dirname, "../..");
const OUT = process.argv[2] || "/tmp/adctl-shots";
fs.mkdirSync(OUT, { recursive: true });
const pw = fs.readFileSync(path.join(ROOT, "tests/lab/state/user_alice"), "utf8").replace(/\r?\n/g, "");

(async () => {
  const browser = await chromium.launch();
  for (const [device, opts] of [["desktop", { viewport: { width: 1440, height: 900 } }], ["phone", { ...devices["iPhone 13"], deviceScaleFactor: 1 }]]) {
    for (const theme of ["light", "dark"]) {
      const ctx = await browser.newContext({ ...opts, deviceScaleFactor: 1, ignoreHTTPSErrors: true });
      await ctx.addInitScript((t) => window.localStorage.setItem("adctl-theme", t), theme);
      const page = await ctx.newPage();
      await page.goto(BASE + "/login", { waitUntil: "networkidle" });
      await page.fill("#username", "alice"); await page.fill("#password", pw);
      await Promise.all([page.waitForNavigation({ waitUntil: "networkidle" }), page.click("button[type=submit]")]);
      const list = await (await page.request.get(BASE + "/api/v1/onboard")).json();
      if (!list.length) { console.log("no onboarding in progress"); await browser.close(); return; }
      const id = list[list.length - 1].id;
      await page.goto(BASE + "/servers/onboard/" + id, { waitUntil: "networkidle" });
      const m = await page.evaluate(() => [document.scrollingElement.scrollWidth, window.innerWidth]);
      if (m[0] > m[1]) { console.log("OVERFLOW", device, theme, m); }
      await page.screenshot({ path: path.join(OUT, `alice-onboard-wizard-${device}-${theme}.png`), fullPage: device === "phone" });
      await ctx.close();
    }
  }
  await browser.close();
  console.log("done");
})();

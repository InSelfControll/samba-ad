// Voice-over pipeline for the product tour (admin/tests/tour-video.js).
//
//   node admin/tests/tour-audio.js synth [outdir]   # TTS per scene -> outdir/narration/*.wav + durations.json
//   node admin/tests/tour-audio.js mux   [outdir]   # raw recording + narration (+ pad) -> adctl-tour.webm + adctl-tour.vtt
//   node admin/tests/tour-audio.js check [outdir]   # sync check: caption-region frame diffs at every scene start
//
// Order: synth -> tour-video.js (paces each scene to its narration, writes
// timing.json) -> mux -> check. Text comes from tour-narration.json; the TTS
// engine is Piper (PyPI `piper-tts`) with a voice model kept OUTSIDE the
// repository (see docs/admin-app.md "Regenerating the tour"):
//
//   PIPER_PY    python of the venv with piper-tts   (default /root/tour-tts/venv/bin/python)
//   PIPER_VOICE path of the .onnx voice model        (default /root/tour-tts/voices/en_US-ljspeech-high.onnx)
//   TOUR_MUSIC  0 to skip the synthesized pad under the voice (default on)
//   TOUR_FAST   1 for a quick, low-quality VP9 encode while testing the pipeline
//
// Everything is offline: ffmpeg-free (libvpx-vp9, libopus) and Piper only.
"use strict";
const fs = require("fs");
const path = require("path");
const { execFileSync, spawnSync } = require("child_process");

const HERE = __dirname;
const ARGS = process.argv.slice(2);
const FLAGS = new Set(ARGS.filter((a) => a.startsWith("--")));
const [CMD, OUT = "/tmp/adctl-tour"] = ARGS.filter((a) => !a.startsWith("--"));
const NARR = path.join(OUT, "narration");
const SCRIPT = JSON.parse(fs.readFileSync(path.join(HERE, "tour-narration.json"), "utf8"));
const PIPER_PY = process.env.PIPER_PY || "/root/tour-tts/venv/bin/python";
const PIPER_VOICE = process.env.PIPER_VOICE || "/root/tour-tts/voices/en_US-ljspeech-high.onnx";
const MUSIC = process.env.TOUR_MUSIC !== "0";
const FAST = process.env.TOUR_FAST === "1";
const PAD_AFTER_LAST = 1.2; // seconds of picture after the last narration ends

const run = (cmd, args, opts = {}) => execFileSync(cmd, args, { stdio: ["pipe", "pipe", "pipe"], maxBuffer: 64 << 20, ...opts }).toString();
const probe = (f) => parseFloat(run("ffprobe", ["-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", f]));
const fmtTs = (s) => { const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), x = (s % 60).toFixed(3).padStart(6, "0"); return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${x}`; };

// ---- synth -------------------------------------------------------------------
function synth() {
  fs.mkdirSync(NARR, { recursive: true });
  if (!fs.existsSync(PIPER_VOICE) || !fs.existsSync(PIPER_VOICE + ".json")) { throw new Error(`voice model missing: ${PIPER_VOICE}(.json); see docs/admin-app.md`); }
  const v = SCRIPT.voice;
  const durations = {};
  for (const s of SCRIPT.scenes) {
    const text = s.say || s.narration;
    const raw = path.join(NARR, s.id + ".raw.wav"), out = path.join(NARR, s.id + ".wav");
    const r = spawnSync(PIPER_PY, ["-m", "piper", "-m", PIPER_VOICE, "-f", raw, "--length-scale", String(v.length_scale || 1), "--sentence-silence", String(v.sentence_silence ?? 0.3)], { input: text + "\n", stdio: ["pipe", "pipe", "pipe"] });
    if (r.status !== 0) throw new Error(`piper failed for ${s.id}: ${r.stderr}`);
    // two-pass EBU R128 loudness normalisation to the target, 48 kHz mono (what Opus wants)
    let stats; try { stats = JSON.parse(run("sh", ["-c", `ffmpeg -hide_banner -nostats -i "${raw}" -af "loudnorm=I=${v.target_lufs}:TP=-1.5:LRA=11:print_format=json" -f null - 2>&1 | sed -n '/^{/,/^}/p'`])); } catch (e) { throw new Error(`loudnorm measure failed for ${s.id}: ${e.message}`); }
    const af = `loudnorm=I=${v.target_lufs}:TP=-1.5:LRA=11:measured_I=${stats.input_i}:measured_TP=${stats.input_tp}:measured_LRA=${stats.input_lra}:measured_thresh=${stats.input_thresh}:offset=${stats.target_offset}:linear=true,aresample=48000`;
    run("ffmpeg", ["-hide_banner", "-nostats", "-y", "-i", raw, "-af", af, "-ac", "1", "-ar", "48000", "-c:a", "pcm_s16le", out]);
    fs.unlinkSync(raw);
    durations[s.id] = +probe(out).toFixed(3);
    console.log(`${s.id.padEnd(20)} ${durations[s.id].toFixed(2).padStart(6)} s  ${text.split(/\s+/).length} words`);
  }
  const total = Object.values(durations).reduce((a, b) => a + b, 0);
  fs.writeFileSync(path.join(NARR, "durations.json"), JSON.stringify({ voice: v, durations }, null, 2) + "\n");
  console.log(`narration total ${total.toFixed(1)} s, ${SCRIPT.scenes.length} scenes -> ${path.join(NARR, "durations.json")}`);
}

// ---- mux ---------------------------------------------------------------------
function mux() {
  const timing = JSON.parse(fs.readFileSync(path.join(OUT, "timing.json"), "utf8"));
  const dur = JSON.parse(fs.readFileSync(path.join(NARR, "durations.json"), "utf8")).durations;
  const raw = path.join(OUT, "adctl-tour-raw.webm");
  const offset = timing.offset || 0; // recording time = script time + offset (measured by `check --offset`, see below)
  const rawLen = probe(raw);
  const last = timing.scenes[timing.scenes.length - 1];
  const end = Math.min(rawLen, Math.max(timing.end + offset, last.start + offset + dur[last.id] + PAD_AFTER_LAST));
  const by = Object.fromEntries(SCRIPT.scenes.map((s) => [s.id, s]));

  // voice track: silence until the first scene, then each clip padded to its slot (next scene start)
  const inputs = ["-f", "lavfi", "-t", String(end), "-i", "anullsrc=r=48000:cl=mono"];
  const parts = [];
  let chain = "";
  timing.scenes.forEach((sc, i) => {
    inputs.push("-i", path.join(NARR, sc.id + ".wav"));
    const start = sc.start + offset;
    const slotEnd = i + 1 < timing.scenes.length ? timing.scenes[i + 1].start + offset : end;
    const slot = Math.max(slotEnd - start, 0.05);
    if (dur[sc.id] > slot + 0.01) console.warn(`WARNING ${sc.id}: narration ${dur[sc.id]} s longer than its slot ${slot.toFixed(2)} s (will be cut)`);
    chain += `[${i + 2}:a]atrim=0:${slot.toFixed(3)},asetpts=PTS-STARTPTS,apad=whole_dur=${slot.toFixed(3)}[c${i}];`; // input 0 = raw video, 1 = silence
    parts.push(`[c${i}]`);
  });
  const lead = (timing.scenes[0].start + offset).toFixed(3);
  chain += `[1:a]atrim=0:${lead},asetpts=PTS-STARTPTS[lead];[lead]${parts.join("")}concat=n=${parts.length + 1}:v=0:a=1[voice];`;
  let audioOut = "[voice]";
  if (MUSIC) {
    // a soft synthesized pad (A minor-ish chord, slow tremolo, low-passed, a little echo), about 26 dB under the voice
    const osc = [[110, 0.11], [164.81, 0.13], [220, 0.17], [261.63, 0.19], [329.63, 0.23]]
      .map(([f, r], k) => `sine=f=${f}:r=48000:d=${end.toFixed(2)},tremolo=f=${r}:d=0.5,volume=0.5[o${k}]`).join(";");
    chain += osc + `;[o0][o1][o2][o3][o4]amix=inputs=5:normalize=0,lowpass=f=900,aecho=0.7:0.5:420|760:0.22|0.12,loudnorm=I=-16:TP=-3:LRA=7,volume=-26dB,afade=t=in:d=3,afade=t=out:st=${(end - 4).toFixed(2)}:d=4[pad];`;
    chain += `[voice][pad]amix=inputs=2:normalize=0:duration=first[mix]`;
    audioOut = "[mix]";
  } else { chain = chain.replace(/;$/, ""); }
  const dest = path.join(OUT, "adctl-tour.webm");
  const args = ["-hide_banner", "-nostats", "-y", "-i", raw, ...inputs, "-filter_complex", chain, "-map", "0:v:0", "-map", audioOut,
    "-t", end.toFixed(3), "-c:v", "libvpx-vp9", "-crf", FAST ? "45" : "34", "-b:v", "0", "-deadline", FAST ? "realtime" : "good", "-cpu-used", FAST ? "8" : "2", "-row-mt", "1", "-threads", FAST ? "2" : "4", "-pix_fmt", "yuv420p", "-g", "240",
    "-c:a", "libopus", "-b:a", "56k", "-ac", "1", "-ar", "48000", "-application", "voip", "-metadata", "title=adctl product tour", dest];
  console.log("encoding " + dest + " (" + end.toFixed(1) + " s) ...");
  const r = spawnSync("ffmpeg", args, { stdio: ["ignore", "inherit", "inherit"] });
  if (r.status !== 0) throw new Error("ffmpeg failed");

  // WebVTT captions from the same timeline: one cue per scene, the narration text (plain, no HTML)
  let vtt = "WEBVTT\n\nNOTE adctl product tour narration; generated by admin/tests/tour-audio.js from tour-narration.json\n\n";
  timing.scenes.forEach((sc, i) => {
    const start = sc.start + offset;
    const next = i + 1 < timing.scenes.length ? timing.scenes[i + 1].start + offset - 0.05 : end;
    const stop = Math.min(start + dur[sc.id] + 0.6, next);
    vtt += `${i + 1}\n${fmtTs(start)} --> ${fmtTs(stop)}\n${by[sc.id].narration}\n\n`;
  });
  fs.writeFileSync(path.join(OUT, "adctl-tour.vtt"), vtt);
  const size = fs.statSync(dest).size;
  console.log(`done: ${dest} ${(size / 1e6).toFixed(2)} MB, ${probe(dest).toFixed(1)} s; captions ${path.join(OUT, "adctl-tour.vtt")}`);
  console.log(run("ffprobe", ["-v", "error", "-show_entries", "stream=codec_type,codec_name,width,height,sample_rate,channels", "-of", "compact=p=0", dest]));
}

// ---- check -------------------------------------------------------------------
// Compares the caption region (bottom centre, where the overlay draws the
// caption) in the frames 0.5 s before and after each scene start: the caption
// changes exactly at the scene start, so the difference must be clearly
// non-zero (a steady page differs by < 1). The difference between +0.5 s and
// +1.0 s is printed for information only (page loads and scrolling make it
// large at times). The voice must start right after the scene start: RMS in
// [start+0.1, start+1.0] well above RMS just before the start.
// `check --offset` instead scans the start of the raw recording for the
// first caption (the region turns dark) and writes the measured recording
// offset into timing.json, for mux to use.
function frameMean(file, t) {
  const o = run("sh", ["-c", `ffmpeg -hide_banner -nostats -ss ${t.toFixed(3)} -i "${file}" -frames:v 1 -vf "crop=640:80:320:600,format=gray,signalstats,metadata=print" -f null - 2>&1 | grep -o 'YAVG=[0-9.]*' | head -1`]).trim();
  return parseFloat(o.split("=")[1]);
}
function frameDiff(file, t1, t2) {
  const o = run("sh", ["-c", `ffmpeg -hide_banner -nostats -ss ${t1.toFixed(3)} -i "${file}" -ss ${t2.toFixed(3)} -i "${file}" -frames:v 1 -filter_complex "[0:v]crop=640:80:320:600,format=gray[a];[1:v]crop=640:80:320:600,format=gray[b];[a][b]blend=all_mode=difference,signalstats,metadata=print" -f null - 2>&1 | grep -o 'YAVG=[0-9.]*' | head -1`]).trim();
  return parseFloat(o.split("=")[1]);
}
function check() {
  const timing = JSON.parse(fs.readFileSync(path.join(OUT, "timing.json"), "utf8"));
  const raw = path.join(OUT, "adctl-tour-raw.webm");
  if (FLAGS.has("--offset")) {
    // the first caption is set at timing.scenes[0].start (script clock); find when the caption box appears in the recording
    const t0 = timing.scenes[0].start;
    const base = frameMean(raw, Math.max(0, t0 - 1.0));
    let found = null;
    for (let t = Math.max(0, t0 - 1.0); t < t0 + 2.5; t += 0.04) {
      const m = frameMean(raw, t);
      if (Math.abs(m - base) > 25) { found = t; break; }
    }
    if (found === null) throw new Error("could not find the first caption in the recording");
    timing.offset = +(found - t0).toFixed(3);
    fs.writeFileSync(path.join(OUT, "timing.json"), JSON.stringify(timing, null, 2) + "\n");
    console.log(`first caption at ${found.toFixed(2)} s in the recording, ${t0.toFixed(2)} s on the script clock -> offset ${timing.offset} s written to timing.json`);
    return;
  }
  const file = fs.existsSync(path.join(OUT, "adctl-tour.webm")) ? path.join(OUT, "adctl-tour.webm") : raw;
  const offset = timing.offset || 0;
  const dur = JSON.parse(fs.readFileSync(path.join(NARR, "durations.json"), "utf8")).durations;
  fs.mkdirSync(path.join(OUT, "frames"), { recursive: true });
  let bad = 0;
  console.log("scene                 start   narr   caption diff(-.5s,+.5s)  info diff(+.5s,+1s)");
  for (const sc of timing.scenes) {
    const s = sc.start + offset;
    const d1 = frameDiff(file, Math.max(0, s - 0.5), s + 0.5), d2 = frameDiff(file, s + 0.5, s + 1.0);
    const ok = d1 > 3;
    if (!ok) bad++;
    console.log(`${sc.id.padEnd(20)} ${s.toFixed(2).padStart(7)} ${dur[sc.id].toFixed(2).padStart(6)} ${d1.toFixed(1).padStart(23)} ${d2.toFixed(1).padStart(19)}  ${ok ? "ok" : "??"}`);
    run("ffmpeg", ["-hide_banner", "-nostats", "-y", "-ss", (s + 0.6).toFixed(3), "-i", file, "-frames:v", "1", path.join(OUT, "frames", sc.id + ".png")]);
  }
  // audio side: the narration should start within 0.3 s after each scene start -> RMS in [start+0.1, start+0.8] well above the RMS in [start-0.4, start-0.05]
  if (file !== raw) {
    console.log("\naudio: voice RMS before/after each scene start (dB)");
    for (const sc of timing.scenes) {
      const s = sc.start + offset;
      const rms = (a, b) => parseFloat(run("sh", ["-c", `ffmpeg -hide_banner -nostats -ss ${a.toFixed(3)} -t ${(b - a).toFixed(3)} -i "${file}" -af "astats=measure_overall=RMS_level:measure_perchannel=none" -f null - 2>&1 | grep -o 'RMS level dB: [-0-9.inf]*' | head -1 | awk '{print $4}'`]).trim());
      const before = rms(Math.max(0, s - 0.45), s - 0.05), after = rms(s + 0.1, s + 1.0);
      const ok = after > before + 6;
      if (!ok) bad++;
      console.log(`${sc.id.padEnd(20)} ${s.toFixed(2).padStart(7)}  before ${before.toFixed(1).padStart(6)}  after ${after.toFixed(1).padStart(6)}  ${ok ? "ok" : "??"}`);
    }
  }
  console.log(bad ? `\n${bad} scene(s) look out of sync; frames in ${path.join(OUT, "frames")}` : `\nall ${timing.scenes.length} scenes in sync (caption change at scene start, voice starts right after); frames in ${path.join(OUT, "frames")}`);
  if (bad) process.exitCode = 1;
}

if (CMD === "synth") synth();
else if (CMD === "mux") mux();
else if (CMD === "check") check();
else { console.error("usage: tour-audio.js synth|mux|check [outdir]"); process.exit(2); }

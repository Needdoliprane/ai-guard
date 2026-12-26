#!/usr/bin/env node
/**
 * Standard v5.3 Turbo Parallel Post-Production Engine (`ffmpeg -P 4`)
 * - Encodes raw WebM -> 1920x1080 H.264 High yuv420p 30fps CRF 18 +faststart + aac 48kHz
 * - Clamps bilingual WebVTT cues to exact video duration
 * - Remuxes 2 soft `mov_text` tracks: `fra` (default) + `eng` (0 pixels burned-in!)
 * - Extracts 4 PNG keyframes per film (`01-start.png`, `02-action.png`, `03-proof.png`, `04-end.png` at 10%, 40%, 70%, 92%)
 * - Verifies `ffprobe` + `moov < mdat` + updates `<slug>.probes.json`
 * - Cleans up all `.webm` and temporary `.video.mp4` files (`0` `.webm`, `0` `.DS_Store`)
 */
import { execFile } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

const ROOT = process.env.OVPT_STAGE2_OUT_ROOT || "/Volumes/Home/MacStudioData/demo/ai-guard/user-journeys";
const args = process.argv.slice(2);
let concurrency = 4;
let filterEnv = "";
let filterSlug = "";

for (let i = 0; i < args.length; i++) {
  if (args[i] === "--concurrency" && args[i + 1]) concurrency = Math.max(1, Number(args[++i]));
  else if (args[i] === "--env" && args[i + 1]) filterEnv = args[++i];
  else if (args[i] === "--slug" && args[i + 1]) filterSlug = args[++i];
}

function findBin(name) {
  for (const p of [`/opt/homebrew/bin/${name}`, `/usr/local/bin/${name}`, `/usr/bin/${name}`]) {
    if (existsSync(p)) return p;
  }
  return name;
}

const FFMPEG = findBin("ffmpeg");
const FFPROBE = findBin("ffprobe");

function findAsciiTag(bytes, tag) {
  const limit = bytes.length - tag.length;
  for (let i = 0; i <= limit; i++) {
    let matched = true;
    for (let j = 0; j < tag.length; j++) {
      if (bytes[i + j] !== tag.charCodeAt(j)) {
        matched = false;
        break;
      }
    }
    if (matched) return i;
  }
  return -1;
}

function hasFaststartMoovBeforeMdat(mp4Path) {
  const buf = readFileSync(mp4Path).subarray(0, 65536);
  const moov = findAsciiTag(buf, "moov");
  const mdat = findAsciiTag(buf, "mdat");
  return moov !== -1 && (mdat === -1 || moov < mdat);
}

function parseVttTimeMs(ts) {
  const m = ts.trim().match(/^(\d+):(\d+):(\d+)\.(\d+)$/);
  if (!m) return 0;
  return (Number(m[1]) * 3600 + Number(m[2]) * 60 + Number(m[3])) * 1000 + Number(m[4]);
}

function formatVttTimeMs(ms) {
  const safe = Math.max(0, Math.round(ms));
  const h = Math.floor(safe / 3_600_000);
  const m = Math.floor((safe % 3_600_000) / 60_000);
  const s = Math.floor((safe % 60_000) / 1000);
  const rem = safe % 1000;
  return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}.${String(rem).padStart(3, "0")}`;
}

function clampWebVttToDuration(vttPath, maxMs) {
  const raw = readFileSync(vttPath, "utf8");
  const lines = raw.split(/\r?\n/);
  const out = [];
  let cueCount = 0;
  let lastEnd = 0;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.includes("-->")) {
      const [rawStart, rawEnd] = line.split("-->").map((s) => s.trim());
      let start = Math.max(parseVttTimeMs(rawStart), lastEnd + 50);
      let end = parseVttTimeMs(rawEnd);
      if (start >= maxMs - 400) {
        start = Math.max(lastEnd + 50, maxMs - 2000);
      }
      end = Math.min(maxMs - 100, Math.max(end, start + 1500));
      if (end <= start) end = Math.min(maxMs - 50, start + 800);
      lastEnd = end;
      cueCount += 1;
      out.push(`${formatVttTimeMs(start)} --> ${formatVttTimeMs(end)}`);
    } else {
      out.push(line);
    }
  }
  if (cueCount === 0) {
    throw new Error(`WebVTT file has 0 cues: ${vttPath}`);
  }
  writeFileSync(vttPath, `${out.join("\n").trimEnd()}\n`, "utf8");
  return cueCount;
}

async function ffprobeJson(filePath) {
  const { stdout } = await execFileAsync(
    FFPROBE,
    [
      "-v",
      "error",
      "-show_entries",
      "stream=index,codec_type,codec_name,width,height,profile,pix_fmt,r_frame_rate,sample_rate:stream_tags=language,title:stream_disposition=default",
      "-show_entries",
      "format=duration",
      "-of",
      "json",
      filePath,
    ],
    { maxBuffer: 4 * 1024 * 1024 },
  );
  return JSON.parse(stdout);
}

async function processFilm(job) {
  const { envName, slug, webmPath, outDir } = job;
  if (envName.startsWith("dev-") || envName === "dev") {
    throw new Error(`QA-ONLY POLICY VIOLATION: refusing to encode MP4 under dev-* (${webmPath})`);
  }

  const frVttPath = join(outDir, `${slug}.fr.vtt`);
  const enVttPath = join(outDir, `${slug}.en.vtt`);
  const probesPath = join(outDir, `${slug}.probes.json`);
  const tempVideoMp4 = join(outDir, `.tmp-${slug}.video.mp4`);
  const finalMp4 = join(outDir, `${slug}.mp4`);
  const keyframesDir = join(outDir, `${slug}.keyframes`);

  if (!existsSync(frVttPath) || !existsSync(enVttPath)) {
    throw new Error(`Missing .fr.vtt or .en.vtt for ${envName}/${slug}`);
  }

  console.log(`[postprod] START ${envName}/${slug}`);
  const t0 = Date.now();

  // Pass 1: Encode crisp 1920x1080 H.264 High yuv420p 30fps CRF 18 + silent stereo AAC 48kHz
  await execFileAsync(
    FFMPEG,
    [
      "-y",
      "-loglevel",
      "error",
      "-i",
      webmPath,
      "-f",
      "lavfi",
      "-i",
      "anullsrc=channel_layout=stereo:sample_rate=48000",
      "-shortest",
      "-map",
      "0:v:0",
      "-map",
      "1:a:0",
      "-vf",
      "scale=1920:1080:force_original_aspect_ratio=decrease,pad=1920:1080:(ow-iw)/2:(oh-ih)/2:color=#161714,fps=30,format=yuv420p",
      "-c:v",
      "libx264",
      "-profile:v",
      "high",
      "-level:v",
      "4.1",
      "-crf",
      "18",
      "-preset",
      "fast",
      "-pix_fmt",
      "yuv420p",
      "-c:a",
      "aac",
      "-b:a",
      "128k",
      "-ar",
      "48000",
      tempVideoMp4,
    ],
    { timeout: 300_000 },
  );

  const preProbe = await ffprobeJson(tempVideoMp4);
  const durSec = Number(preProbe.format?.duration ?? 0);
  if (!(durSec >= 3.0)) {
    throw new Error(`Encoded video too short (${durSec}s) for ${envName}/${slug}`);
  }

  // Clamp WebVTT cues to exact encoded duration
  const frCues = clampWebVttToDuration(frVttPath, Math.floor(durSec * 1000));
  const enCues = clampWebVttToDuration(enVttPath, Math.floor(durSec * 1000));

  // Pass 2: Fast stream-copy mux with 2 soft mov_text tracks (fra default + eng) + faststart (0 pixels burned-in!)
  await execFileAsync(
    FFMPEG,
    [
      "-y",
      "-loglevel",
      "error",
      "-i",
      tempVideoMp4,
      "-i",
      frVttPath,
      "-i",
      enVttPath,
      "-map",
      "0:v:0",
      "-map",
      "0:a:0",
      "-map",
      "1:0",
      "-map",
      "2:0",
      "-c:v",
      "copy",
      "-c:a",
      "copy",
      "-c:s",
      "mov_text",
      "-metadata:s:s:0",
      "language=fra",
      "-metadata:s:s:0",
      "title=Français",
      "-disposition:s:0",
      "default",
      "-metadata:s:s:1",
      "language=eng",
      "-metadata:s:s:1",
      "title=English",
      "-disposition:s:1",
      "0",
      "-movflags",
      "+faststart",
      finalMp4,
    ],
    { timeout: 120_000 },
  );

  // Extract 4 PNG keyframes at 10%, 40%, 70%, 92% of video duration (Standard v5.3 Hard Visual Gate)
  rmSync(keyframesDir, { recursive: true, force: true });
  mkdirSync(keyframesDir, { recursive: true });
  const keyframeSpecs = [
    { name: "01-start.png", ratio: 0.1 },
    { name: "02-action.png", ratio: 0.4 },
    { name: "03-proof.png", ratio: 0.7 },
    { name: "04-end.png", ratio: 0.92 },
  ];
  const keyframeStats = [];
  for (const kf of keyframeSpecs) {
    const seekSec = Math.max(0.2, Math.min(durSec - 0.25, durSec * kf.ratio)).toFixed(2);
    const pngPath = join(keyframesDir, kf.name);
    await execFileAsync(
      FFMPEG,
      ["-y", "-loglevel", "error", "-ss", seekSec, "-i", finalMp4, "-vframes", "1", pngPath],
      { timeout: 60_000 },
    );
    const sz = existsSync(pngPath) ? statSync(pngPath).size : 0;
    if (sz < 2000) {
      throw new Error(`Extracted keyframe ${pngPath} is suspiciously small (${sz} bytes)`);
    }
    keyframeStats.push({ file: `${slug}.keyframes/${kf.name}`, time_s: Number(seekSec), size_bytes: sz });
  }

  // Cleanup temp & raw WebM immediately (0 residual .webm!)
  rmSync(tempVideoMp4, { force: true });
  rmSync(webmPath, { force: true });

  // Strict mechanical ffprobe verification
  const parsed = await ffprobeJson(finalMp4);
  const streams = parsed.streams ?? [];
  const v = streams.find((s) => s.codec_type === "video") ?? {};
  const a = streams.find((s) => s.codec_type === "audio") ?? {};
  const subs = streams.filter((s) => s.codec_type === "subtitle");
  const subLangs = subs.map((s) => s.tags?.language ?? "");
  const fraDefault = subs.find((s) => s.tags?.language === "fra")?.disposition?.default === 1;
  const faststart = hasFaststartMoovBeforeMdat(finalMp4);
  const sizeBytes = statSync(finalMp4).size;
  const finalDur = Number(Number(parsed.format?.duration ?? 0).toFixed(2));

  const videoProbe = {
    file: finalMp4,
    width: Number(v.width ?? 0),
    height: Number(v.height ?? 0),
    codec_name: String(v.codec_name ?? ""),
    profile: String(v.profile ?? ""),
    pix_fmt: String(v.pix_fmt ?? ""),
    r_frame_rate: String(v.r_frame_rate ?? ""),
    audio_codec: String(a.codec_name ?? ""),
    audio_sample_rate: Number(a.sample_rate ?? 0),
    subtitle_streams: subs.length,
    subtitle_codecs: subs.map((s) => s.codec_name ?? ""),
    subtitle_languages: subLangs,
    fra_is_default: fraDefault,
    fr_vtt_cues: frCues,
    en_vtt_cues: enCues,
    keyframes: keyframeStats,
    duration_sec: finalDur,
    size_bytes: sizeBytes,
    faststart,
    pass:
      Number(v.width) === 1920 &&
      Number(v.height) === 1080 &&
      v.codec_name === "h264" &&
      String(v.profile ?? "").toLowerCase().includes("high") &&
      v.pix_fmt === "yuv420p" &&
      v.r_frame_rate === "30/1" &&
      a.codec_name === "aac" &&
      Number(a.sample_rate) === 48000 &&
      subs.length === 2 &&
      subs.every((s) => s.codec_name === "mov_text") &&
      subLangs[0] === "fra" &&
      subLangs[1] === "eng" &&
      fraDefault &&
      faststart &&
      keyframeStats.length === 4 &&
      sizeBytes > 25_000,
  };

  if (!videoProbe.pass) {
    throw new Error(`ffprobe verification FAILED for ${finalMp4}: ${JSON.stringify(videoProbe)}`);
  }

  if (existsSync(probesPath)) {
    const doc = JSON.parse(readFileSync(probesPath, "utf8"));
    doc.video = videoProbe;
    doc.postprod_at = new Date().toISOString();
    if (!videoProbe.pass) doc.verdict = "FAIL";
    writeFileSync(probesPath, `${JSON.stringify(doc, null, 2)}\n`, "utf8");
  }

  const elapsedSec = ((Date.now() - t0) / 1000).toFixed(1);
  console.log(
    `[postprod] PASS ${envName}/${slug} (${finalDur}s, ${(sizeBytes / 1024 / 1024).toFixed(2)} MiB, mov_text=[${subLangs.join(",")}], 4 PNGs, ${elapsedSec}s)`,
  );
  return videoProbe;
}

function discoverJobs() {
  const jobs = [];
  if (!existsSync(ROOT)) return jobs;
  for (const envName of readdirSync(ROOT)) {
    if (filterEnv && envName !== filterEnv) continue;
    const outDir = join(ROOT, envName);
    const stagingDir = join(outDir, ".staging");
    if (!existsSync(stagingDir)) continue;
    for (const f of readdirSync(stagingDir)) {
      if (!f.endsWith(".webm")) continue;
      const slug = basename(f, ".webm");
      if (filterSlug && slug !== filterSlug) continue;
      jobs.push({ envName, slug, webmPath: join(stagingDir, f), outDir });
    }
  }
  jobs.sort((a, b) => a.slug.localeCompare(b.slug));
  return jobs;
}

async function main() {
  const jobs = discoverJobs();
  if (jobs.length === 0) {
    console.log("[postprod] No staged .webm files found to process.");
    return;
  }
  console.log(`[postprod] Processing ${jobs.length} film(s) with concurrency=${concurrency}...`);

  const queue = [...jobs];
  const errors = [];
  const workers = Array.from({ length: Math.min(concurrency, jobs.length) }, async () => {
    while (queue.length > 0) {
      const job = queue.shift();
      if (!job) break;
      try {
        await processFilm(job);
      } catch (err) {
        console.error(`[postprod] ERROR ${job.envName}/${job.slug}:`, err);
        errors.push({ job, error: String(err) });
      }
    }
  });
  await Promise.all(workers);

  // Remove empty .staging dirs & any .DS_Store
  for (const envName of readdirSync(ROOT)) {
    const outDir = join(ROOT, envName);
    const stagingDir = join(outDir, ".staging");
    if (existsSync(stagingDir) && readdirSync(stagingDir).length === 0) {
      rmSync(stagingDir, { recursive: true, force: true });
    }
    const ds = join(outDir, ".DS_Store");
    if (existsSync(ds)) rmSync(ds, { force: true });
  }
  const rootDs = join(ROOT, ".DS_Store");
  if (existsSync(rootDs)) rmSync(rootDs, { force: true });

  if (errors.length > 0) {
    console.error(`[postprod] FAILED (${errors.length} error(s))`);
    process.exit(1);
  }
  console.log(`[postprod] ALL ${jobs.length} FILM(S) PASSED.`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});

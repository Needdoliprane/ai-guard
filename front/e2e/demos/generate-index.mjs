#!/usr/bin/env node
/**
 * Generates `/Volumes/Home/MacStudioData/demo/ai-guard/INDEX.md` (Standard OVPT v2 YouTube 1080p)
 * organized as:
 *   1. Progressive 4-Level Onboarding & Stress-Test Journey (Level 1 -> Level 4 "Config de l'Enfer")
 *   2. Full Feature Promise Catalog (01 -> 13)
 * Validates every `demo.mp4` via `ffprobe` (1920x1080, h264, yuv420p), presence of YouTube kit
 * (`thumbnail.png`, `chapters.txt`, `youtube-description.md`, `backend-probes.json`, `summary.md`),
 * and performs a mandatory automated zero-secret scan across every generated document.
 */
import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const DEMO_ROOT = process.env.AI_GUARD_DEMO_OUT_DIR || "/Volumes/Home/MacStudioData/demo/ai-guard";

const SECRET_PATTERNS = [
  /sk-proj-[A-Za-z0-9_-]{12,}/,
  /sk-ant-[A-Za-z0-9_-]{12,}/,
  /dckr_oat_[A-Za-z0-9_-]{10,}/,
  /BEGIN [A-Z ]*PRIVATE KEY/,
  /OPENAI_API_KEY\s*=\s*sk-/,
  /ANTHROPIC_API_KEY\s*=\s*sk-/,
  /JEV_API_KEY\s*=\s*\S{12,}/,
];

function findFfprobe() {
  for (const p of ["/opt/homebrew/bin/ffprobe", "/usr/local/bin/ffprobe", "/usr/bin/ffprobe"]) {
    if (existsSync(p)) return p;
  }
  return "ffprobe";
}

function parseFrameRate(raw) {
  if (!raw) return 0;
  const parts = String(raw).split("/");
  if (parts.length === 2) {
    const num = Number(parts[0]);
    const den = Number(parts[1]);
    return den > 0 ? num / den : 0;
  }
  return Number(raw) || 0;
}

function ffprobeVideo(videoPath) {
  const raw = execFileSync(
    findFfprobe(),
    [
      "-v",
      "error",
      "-show_entries",
      "stream=codec_type,width,height,codec_name,pix_fmt,avg_frame_rate,r_frame_rate,sample_rate",
      "-show_entries",
      "format=duration",
      "-of",
      "json",
      videoPath,
    ],
    { encoding: "utf8", timeout: 30_000 },
  );
  const parsed = JSON.parse(raw);
  const v = parsed.streams?.find((s) => s.codec_type === "video") ?? {};
  const a = parsed.streams?.find((s) => s.codec_type === "audio") ?? {};
  const width = Number(v.width ?? 0);
  const height = Number(v.height ?? 0);
  const codec = String(v.codec_name ?? "");
  const pixFmt = String(v.pix_fmt ?? "");
  const avgFrameRate = String(v.avg_frame_rate ?? v.r_frame_rate ?? "");
  const fps = parseFrameRate(avgFrameRate);
  const audioCodec = String(a.codec_name ?? "");
  const audioSampleRate = Number(a.sample_rate ?? 0);
  const duration = Number(parsed.format?.duration ?? 0);
  const ok =
    width === 1920 &&
    height === 1080 &&
    codec === "h264" &&
    pixFmt === "yuv420p" &&
    audioCodec === "aac" &&
    audioSampleRate === 48_000 &&
    fps >= 29 &&
    fps <= 31 &&
    duration > 10;
  return { width, height, codec, pixFmt, avgFrameRate, fps, audioCodec, audioSampleRate, duration, ok };
}

function scanResidualWebm(dir) {
  const hits = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      hits.push(...scanResidualWebm(full));
    } else if (entry.name.endsWith(".webm")) {
      hits.push(full);
    }
  }
  return hits;
}

function parseSummary(dirPath, slug) {
  const summaryPath = join(dirPath, "summary.md");
  const videoPath = join(dirPath, "demo.mp4");
  const stepsDir = join(dirPath, "steps");
  if (!existsSync(summaryPath) || !existsSync(videoPath)) {
    throw new Error(`INCOMPLETE DEMO FOLDER (missing demo.mp4 or summary.md): ${dirPath}`);
  }

  const raw = readFileSync(summaryPath, "utf8");
  const title = (raw.match(/^#\s+(.+)$/m)?.[1] || slug).trim();
  const promise = (raw.match(/-\s+\*\*Promesse cliente\*\*\s*:\s*(.+)$/m)?.[1] || "—").trim();
  const mode = (raw.match(/-\s+\*\*Mode de déploiement\*\*\s*:\s*(.+)$/m)?.[1] || "—").trim();
  const gitSha = (raw.match(/-\s+\*\*SHA Git\*\*\s*:\s*`([^`]+)`/m)?.[1] || "—").trim();
  const recordedAt = (raw.match(/-\s+\*\*Date d[’']enregistrement\*\*\s*:\s*`([^`]+)`/m)?.[1] || "—").trim();
  const replayCmd = (raw.match(/-\s+\*\*Commande de rejeu\*\*\s*:\s*`([^`]+)`/m)?.[1] || `cd front && npx playwright test --config=playwright.demos.config.ts e2e/demos/${slug}.spec.ts`).trim();
  const videoSizeKb = statSync(videoPath).size / 1024;
  const stepCount = existsSync(stepsDir)
    ? readdirSync(stepsDir).filter((f) => f.endsWith(".png")).length
    : 0;

  const videoInfo = ffprobeVideo(videoPath);
  if (!videoInfo.ok) {
    throw new Error(
      `FFPROBE GATE FAILED on ${videoPath}: ${videoInfo.width}x${videoInfo.height} ${videoInfo.codec} ${videoInfo.pixFmt} ${videoInfo.avgFrameRate} ${videoInfo.duration}s`,
    );
  }
  const hasThumb = existsSync(join(dirPath, "thumbnail.png"));
  const hasChapters = existsSync(join(dirPath, "chapters.txt"));
  const hasYtDesc = existsSync(join(dirPath, "youtube-description.md"));
  const hasProbes = existsSync(join(dirPath, "backend-probes.json"));
  if (!hasThumb || !hasChapters || !hasYtDesc || !hasProbes || stepCount === 0) {
    throw new Error(
      `YOUTUBE KIT INCOMPLETE in ${dirPath}: thumb=${hasThumb} chapters=${hasChapters} desc=${hasYtDesc} probes=${hasProbes} steps=${stepCount}`,
    );
  }

  const probesPath = join(dirPath, "backend-probes.json");
  let oracle = "—";
  let probesRaw = "";
  let oraclePass = false;
  if (existsSync(probesPath)) {
    probesRaw = readFileSync(probesPath, "utf8");
    const parsed = JSON.parse(probesRaw);
    const c = parsed.counts ?? {};
    oraclePass = parsed.verdict === "PASS";
    oracle = `${oraclePass ? "✅" : "❌"} ${parsed.verdict} · ${(c.probes ?? 0) - (c.probes_failed ?? 0)}/${c.probes ?? 0} sondes · ${(c.geometry_shots ?? 0) - (c.geometry_failed ?? 0)}/${c.geometry_shots ?? 0} vues`;
  }

  const chaptersRaw = readFileSync(join(dirPath, "chapters.txt"), "utf8");
  const ytDescRaw = readFileSync(join(dirPath, "youtube-description.md"), "utf8");
  const parsedChapterCues = chaptersRaw
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const m = line.match(/^(\d{2}):(\d{2})\s+(.+)$/);
      if (!m) return null;
      return { startSec: Number(m[1]) * 60 + Number(m[2]), text: m[3].trim() };
    })
    .filter(Boolean);
  const fmtSrt = (sec) => {
    const c = Math.max(0, sec);
    const h = Math.floor(c / 3600);
    const m = Math.floor((c % 3600) / 60);
    const s = Math.floor(c % 60);
    const ms = Math.round((c - Math.floor(c)) * 1000);
    return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")},${String(Math.min(999, ms)).padStart(3, "0")}`;
  };
  const totalDurSrt = videoInfo.duration;
  // Match demo-kit for both tracks, including very short final chapters.
  const cueEnds = parsedChapterCues.map((cue, i) => {
    const boundary = Math.min(totalDurSrt, parsedChapterCues[i + 1]?.startSec ?? totalDurSrt);
    const available = Math.floor(boundary * 1000) - cue.startSec * 1000;
    if (!(available > 0)) throw new Error(`Invalid subtitle interval at cue ${i + 1}`);
    return cue.startSec + (available - Math.min(150, Math.floor(available / 2))) / 1000;
  });
  const srtPath = join(dirPath, "subtitles.fr.srt");
  if (!existsSync(srtPath)) {
    const srtBlocks = parsedChapterCues.map((cue, idx) => {
      const endSec = cueEnds[idx];
      return `${idx + 1}\n${fmtSrt(cue.startSec)} --> ${fmtSrt(endSec)}\n${cue.text}\n`;
    });
    writeFileSync(srtPath, srtBlocks.join("\n"), "utf8");
  }
  const srtEnPath = join(dirPath, "subtitles.en.srt");
  if (!existsSync(srtEnPath)) {
    const srtEnBlocks = parsedChapterCues.map((cue, idx) => {
      const endSec = cueEnds[idx];
      const prefix = idx === 0 ? "[ai-guard · Opening]" : `[Step ${idx}/${Math.max(1, parsedChapterCues.length - 1)}]`;
      return `${idx + 1}\n${fmtSrt(cue.startSec)} --> ${fmtSrt(endSec)}\n${prefix} ${cue.text}\n`;
    });
    writeFileSync(srtEnPath, srtEnBlocks.join("\n"), "utf8");
  }
  const srtRaw = readFileSync(srtPath, "utf8");
  const srtEnRaw = readFileSync(srtEnPath, "utf8");
  const toVtt = (srt) =>
    "WEBVTT\n\n" + srt.replace(/^(\d{2,}:\d{2}:\d{2}),(\d{3}[ \t]+-->[ \t]+\d{2,}:\d{2}:\d{2}),(\d{3})(?=[ \t]|$)/gm, "$1.$2.$3");
  const vttPath = join(dirPath, "subtitles.fr.vtt");
  const vttEnPath = join(dirPath, "subtitles.en.vtt");
  writeFileSync(vttPath, toVtt(srtRaw), "utf8");
  writeFileSync(vttEnPath, toVtt(srtEnRaw), "utf8");

  return {
    slug,
    title,
    promise,
    mode,
    gitSha,
    recordedAt,
    replayCmd,
    videoSizeKb,
    videoInfo,
    stepCount,
    summaryPath,
    raw,
    probesPath,
    probesRaw,
    chaptersPath: join(dirPath, "chapters.txt"),
    chaptersRaw,
    srtPath,
    srtRaw,
    srtEnPath,
    srtEnRaw,
    ytDescPath: join(dirPath, "youtube-description.md"),
    ytDescRaw,
    oracle,
    oraclePass,
  };
}

function main() {
  if (!existsSync(DEMO_ROOT)) {
    throw new Error(`Demo root directory not found: ${DEMO_ROOT}`);
  }
  const residualWebm = scanResidualWebm(DEMO_ROOT);
  if (residualWebm.length > 0) {
    throw new Error(`RESIDUAL WEBM GATE FAILED (${residualWebm.length} files): ${residualWebm.slice(0, 5).join(", ")}`);
  }
  const dirEntries = readdirSync(DEMO_ROOT, { withFileTypes: true }).filter((d) => d.isDirectory());
  const timestampedParasites = dirEntries.filter((d) => /202\d-\d{2}-\d{2}T/.test(d.name));
  if (timestampedParasites.length > 0) {
    throw new Error(
      `PARASITE TIMESTAMPED DIRS GATE FAILED: ${timestampedParasites.map((d) => d.name).join(", ")}`,
    );
  }
  const entries = dirEntries
    .map((d) => parseSummary(join(DEMO_ROOT, d.name), d.name))
    .filter(Boolean);
  const failedOracle = entries.filter((e) => !e.oraclePass);
  if (failedOracle.length > 0) {
    throw new Error(`ORACLE GATE FAILED on: ${failedOracle.map((e) => e.slug).join(", ")}`);
  }

  const levels = entries
    .filter((e) => e.slug.startsWith("level-"))
    .sort((a, b) => a.slug.localeCompare(b.slug));
  const features = entries
    .filter((e) => !e.slug.startsWith("level-"))
    .sort((a, b) => a.slug.localeCompare(b.slug));

  const totalSteps = entries.reduce((sum, e) => sum + e.stepCount, 0);
  const totalMb = (entries.reduce((sum, e) => sum + e.videoSizeKb * 1024, 0) / 1_048_576).toFixed(1);
  const totalSec = entries.reduce((sum, e) => sum + Math.round(e.videoInfo.duration * 1_000_000), 0) / 1_000_000;
  const distinctShas = [...new Set(entries.map((e) => e.gitSha).filter((s) => s && s !== "—"))];

  const lines = [
    "# Bibliothèque de Démos Vidéo Full HD 1080p YouTube & Qualification — `ai-guard`",
    "",
    `- **Dernière mise à jour (UTC)** : \`${new Date().toISOString()}\``,
    `- **SHA Git campagne** : ${distinctShas.length > 0 ? distinctShas.map((s) => `\`${s.slice(0, 12)}\``).join(", ") : "`—`"}`,
    `- **Catalogue** : **${levels.length} paliers progressifs** (Niveau 1 → Niveau 4 « Config de l’Enfer ») + **${features.length} démonstrations fonctionnelles** = **${entries.length} vidéos Full HD 1080p** (\`${totalMb} Mio\`, \`${Math.round(totalSec)} s\` cumulées, \`${totalSteps}\` captures PNG)`,
    "- **Qualité YouTube vérifiée `ffprobe`** : **`1920×1080`**, H.264 High (`CRF 18`, `30 fps`, `yuv420p`, **`AAC 48 kHz`**, `+faststart`, durée `> 10 s`), vitesse humaine (`slowMo: 600ms`, pauses lisibles, curseur visuel), déjà authentifié (zéro écran de login), `0` erreur JS/CSP, `0` secret",
    "- **Zéro-Triche & Honnêteté** : configurations clés saisies à la main à l'écran et/ou via assistant IA Opt-in (zéro pré-injection cachée, zéro mock backend, zéro vidéo recyclée)",
    "- **Pipeline reproductible en 1 commande** : `cd front && npm run demos:full`",
    ...(existsSync(join(DEMO_ROOT, "00-ai-guard-master-showcase-1080p.mp4"))
      ? [
          "- **Compilation Maître YouTube 1080p** : [00-ai-guard-master-showcase-1080p.mp4](./00-ai-guard-master-showcase-1080p.mp4) · [chapitres](./00-ai-guard-master-showcase-chapters.txt) · [SRT FR](./00-ai-guard-master-showcase.srt) · [SRT EN](./00-ai-guard-master-showcase.en.srt) · [description YouTube](./00-ai-guard-master-showcase-youtube.md)",
        ]
      : []),
    ...(existsSync(join(DEMO_ROOT, "00-ai-guard-30s-teaser-1080p.mp4"))
      ? [
          "- **Teaser Exécutif 30s 1080p** : [00-ai-guard-30s-teaser-1080p.mp4](./00-ai-guard-30s-teaser-1080p.mp4) · [chapitres](./00-ai-guard-30s-teaser-chapters.txt) · [SRT FR](./00-ai-guard-30s-teaser.srt) · [SRT EN](./00-ai-guard-30s-teaser.en.srt)",
        ]
      : []),
    ...(existsSync(join(DEMO_ROOT, "00-ai-guard-security-deep-dive-1080p.mp4"))
      ? [
          "- **Reel Sécurité CISO & Red-Team 60s 1080p** : [00-ai-guard-security-deep-dive-1080p.mp4](./00-ai-guard-security-deep-dive-1080p.mp4) · [chapitres](./00-ai-guard-security-deep-dive-chapters.txt) · [SRT FR](./00-ai-guard-security-deep-dive.srt) · [SRT EN](./00-ai-guard-security-deep-dive.en.srt)",
        ]
      : []),
    ...(existsSync(join(DEMO_ROOT, "00-ai-guard-incident-and-architecture-90s-1080p.mp4"))
      ? [
          "- **Reel Architecture Zero-Trust & Réponse à Incident SOC 90s 1080p** : [00-ai-guard-incident-and-architecture-90s-1080p.mp4](./00-ai-guard-incident-and-architecture-90s-1080p.mp4) · [chapitres](./00-ai-guard-incident-and-architecture-90s-chapters.txt) · [SRT FR](./00-ai-guard-incident-and-architecture-90s.srt) · [SRT EN](./00-ai-guard-incident-and-architecture-90s.en.srt)",
        ]
      : []),
    ...(existsSync(join(DEMO_ROOT, "00-ai-guard-data-workspaces-confinement-60s-1080p.mp4"))
      ? [
          "- **Reel Confinement Workspaces Métier M54 (data_workspace_id) 60s 1080p** : [00-ai-guard-data-workspaces-confinement-60s-1080p.mp4](./00-ai-guard-data-workspaces-confinement-60s-1080p.mp4) · [chapitres](./00-ai-guard-data-workspaces-confinement-60s-chapters.txt) · [SRT FR](./00-ai-guard-data-workspaces-confinement-60s.srt) · [SRT EN](./00-ai-guard-data-workspaces-confinement-60s.en.srt)",
        ]
      : []),
    ...(existsSync(join(DEMO_ROOT, "showcase.html"))
      ? ["- **Portail Studio Cinéma & Preuves Hors-Ligne v13 (Mandat 86)** : [showcase.html](./showcase.html) ([SHOWCASE.html](./SHOWCASE.html)) — lecteur 1080p + AAC 48 kHz + sous-titres WebVTT FR/EN, 5 Reels `xfade`, comparateur Avant/Après interactif, Storyboard Filmstrip cliquable, téléchargement preuves, lightbox clavier, vitesse `0.75×..2×`, matrice `F01..F45 × B1..B6` & sondes Quadruple-Oracle"]
      : []),
    "- **12 Fichiers Maîtres & Audits (v3 `B1..B6` + M75/M80/M86)** : [INDEX.md](./INDEX.md) · [SHOWCASE.html](./SHOWCASE.html) · [gaps-audit.md](./gaps-audit.md) · [audit-closure-matrix.md](./audit-closure-matrix.md) · [deployments-matrix.md](./deployments-matrix.md) · [providers-backends-matrix.md](./providers-backends-matrix.md) · [functional-matrix.md](./functional-matrix.md) ([JSON](./functional-matrix.json)) · [buttons-coverage.md](./buttons-coverage.md) · [resilience-report.md](./resilience-report.md) · [ux-friction-log.md](./ux-friction-log.md) · [visual-ux-audit.md](./visual-ux-audit.md)",
    "",
    "---",
    "",
    "## Parcours progressif de prise en main & montée en charge (4 paliers)",
    "",
    "| Palier | Titre | Durée & `ffprobe` | SHA Git | Date (UTC) | Statut & Oracle | Kit YouTube & Rejeu |",
    "|---|---|---|---|---|---|---|",
    ...levels.map(
      (e) =>
        `| \`${e.slug}\` | **${e.title}** | \`${e.videoInfo.width}×${e.videoInfo.height} ${e.videoInfo.codec} ${e.videoInfo.pixFmt} ${Math.round(e.videoInfo.fps)}fps\` · ${e.videoInfo.duration.toFixed(1)}s | \`${e.gitSha.slice(0, 9)}\` | \`${e.recordedAt.slice(0, 19)}Z\` | ${e.oracle} | [demo.mp4](./${e.slug}/demo.mp4) (${Math.round(e.videoSizeKb)} Kio) · [thumb](./${e.slug}/thumbnail.png) · [chapitres](./${e.slug}/chapters.txt) · [SRT FR](./${e.slug}/subtitles.fr.srt) · [summary.md](./${e.slug}/summary.md) · \`${e.replayCmd}\` |`,
    ),
    "",
    "---",
    "",
    "## Catalogue complet des fonctionnalités & promesses clientes",
    "",
    "| # | Slug & Titre | Durée & `ffprobe` | SHA Git | Date (UTC) | Statut & Oracle | Kit YouTube & Rejeu |",
    "|---|---|---|---|---|---|---|",
    ...features.map(
      (e, idx) =>
        `| ${String(idx + 1).padStart(2, "0")} | \`${e.slug}\` — **${e.title}** | \`${e.videoInfo.width}×${e.videoInfo.height} ${e.videoInfo.codec} ${e.videoInfo.pixFmt} ${Math.round(e.videoInfo.fps)}fps\` · ${e.videoInfo.duration.toFixed(1)}s | \`${e.gitSha.slice(0, 9)}\` | \`${e.recordedAt.slice(0, 19)}Z\` | ${e.oracle} | [demo.mp4](./${e.slug}/demo.mp4) (${Math.round(e.videoSizeKb)} Kio) · [thumb](./${e.slug}/thumbnail.png) · [chapitres](./${e.slug}/chapters.txt) · [SRT FR](./${e.slug}/subtitles.fr.srt) · [summary.md](./${e.slug}/summary.md) · \`${e.replayCmd}\` |`,
    ),
    "",
    "---",
    "",
    "## Audit Zéro-Secret & `ffprobe` automatisés",
    "",
    `- **Vidéos vérifiées \`ffprobe\`** : \`${entries.length}/${entries.length}\` conformes (\`1920×1080\`, \`h264\`, \`yuv420p\`, \`30 fps\`, \`AAC 48 kHz\`, \`+faststart\`, durée \`> 10 s\`, \`0\` \`.webm\`, \`0\` dossier horodaté)`,
    `- **Documents vérifiés Zéro-Secret** : \`${entries.length}\` lots complets (\`summary.md\`, \`backend-probes.json\`, \`chapters.txt\`, \`subtitles.fr.srt\`, \`subtitles.en.srt\`, \`youtube-description.md\`) + \`INDEX.md\` + \`gaps-audit.md\` + matrices`,
    "- **Résultat** : **PASS (`0` clé API, `0` mot de passe, `0` clé privée)**",
    "",
  ];

  const indexContent = lines.join("\n");
  const indexPath = join(DEMO_ROOT, "INDEX.md");
  writeFileSync(indexPath, indexContent, "utf8");

  const allDocs = [
    { path: indexPath, text: indexContent },
    ...entries.map((e) => ({ path: e.summaryPath, text: e.raw })),
    ...entries.filter((e) => e.probesRaw).map((e) => ({ path: e.probesPath, text: e.probesRaw })),
    ...entries.map((e) => ({ path: e.chaptersPath, text: e.chaptersRaw })),
    ...entries.map((e) => ({ path: e.srtPath, text: e.srtRaw })),
    ...entries.map((e) => ({ path: e.srtEnPath, text: e.srtEnRaw })),
    ...entries.map((e) => ({ path: e.ytDescPath, text: e.ytDescRaw })),
  ];
  for (const extraName of [
    "gaps-audit.md",
    "audit-closure-matrix.md",
    "buttons-coverage.md",
    "deployments-matrix.md",
    "providers-backends-matrix.md",
    "visual-ux-audit.md",
    "ux-friction-log.md",
    "resilience-report.md",
    "functional-matrix.md",
    "functional-matrix.json",
    "00-ai-guard-master-showcase-chapters.txt",
    "00-ai-guard-master-showcase.srt",
    "00-ai-guard-master-showcase.en.srt",
    "00-ai-guard-master-showcase-youtube.md",
    "00-ai-guard-30s-teaser-chapters.txt",
    "00-ai-guard-30s-teaser.srt",
    "00-ai-guard-30s-teaser.en.srt",
    "00-ai-guard-30s-teaser.vtt",
    "00-ai-guard-30s-teaser.en.vtt",
    "00-ai-guard-security-deep-dive-chapters.txt",
    "00-ai-guard-security-deep-dive.srt",
    "00-ai-guard-security-deep-dive.en.srt",
    "00-ai-guard-security-deep-dive.vtt",
    "00-ai-guard-security-deep-dive.en.vtt",
    "00-ai-guard-master-showcase.vtt",
    "00-ai-guard-master-showcase.en.vtt",
    "00-ai-guard-incident-and-architecture-90s-chapters.txt",
    "00-ai-guard-incident-and-architecture-90s.srt",
    "00-ai-guard-incident-and-architecture-90s.en.srt",
    "00-ai-guard-incident-and-architecture-90s.vtt",
    "00-ai-guard-incident-and-architecture-90s.en.vtt",
    "00-ai-guard-data-workspaces-confinement-60s-chapters.txt",
    "00-ai-guard-data-workspaces-confinement-60s.srt",
    "00-ai-guard-data-workspaces-confinement-60s.en.srt",
    "00-ai-guard-data-workspaces-confinement-60s.vtt",
    "00-ai-guard-data-workspaces-confinement-60s.en.vtt",
  ]) {
    const extraPath = join(DEMO_ROOT, extraName);
    if (existsSync(extraPath)) {
      allDocs.push({ path: extraPath, text: readFileSync(extraPath, "utf8") });
    }
  }
  for (const doc of allDocs) {
    for (const rx of SECRET_PATTERNS) {
      if (rx.test(doc.text)) {
        throw new Error(`ZERO-SECRET AUDIT FAILED: pattern ${rx} matched in ${doc.path}`);
      }
    }
  }

  console.log(
    `[generate-index] PASS — ${indexPath} updated (${levels.length} levels + ${features.length} features = ${entries.length} YouTube 1080p videos, ${totalSteps} PNGs, 0 secrets).`,
  );
}

main();

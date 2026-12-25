#!/usr/bin/env node
/**
 * Builds 4 Cinema-Grade Full HD 1080p Reels with smooth `xfade` crossfade transitions,
 * chapters, bilingual FR/EN `.srt` AND `.vtt` WebVTT tracks:
 *   1. `00-ai-guard-master-showcase-1080p.mp4`            (18 flagship chapters)
 *   2. `00-ai-guard-30s-teaser-1080p.mp4`                 (30s Executive Keynote Teaser)
 *   3. `00-ai-guard-security-deep-dive-1080p.mp4`         (60s CISO / Red-Team Security Deep-Dive)
 *   4. `00-ai-guard-incident-and-architecture-90s-1080p.mp4` (90s Architecture Zero-Trust & SOC Incident Playbook)
 * And generates the 100% offline Studio Cinéma & Audit Hub v4 (`showcase.html`) featuring:
 *   - 4-Reel Spotlight Bar + Multi-Axis Catalog Filtering
 *   - Interactive Before / After Split-Screen Image Comparator (4 curated 1080p proof pairs)
 *   - Toggleable HTML5 WebVTT FR/EN subtitles directly inside the <video> player
 *   - Storyboard Filmstrip with direct video timecode seek + Fullscreen Lightbox (ArrowLeft/ArrowRight/Escape)
 *   - Playback speed controls (0.75x..2x) & Theater Mode toggle (T)
 *   - Live searchable Functional Matrix (F01..F20) & Quadruple-Oracle KPI Scoreboard
 *
 * Strictly zero external CDNs, zero mocks, zero secrets.
 */
import { execFileSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";

import { requireDemoEvidence } from "./demo-evidence.mjs";
const DEMO_ROOT = process.env.AI_GUARD_DEMO_OUT_DIR || "/Volumes/Home/MacStudioData/demo/ai-guard";

function findBin(name) {
  for (const dir of ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"]) {
    const p = join(dir, name);
    if (existsSync(p)) return p;
  }
  return name;
}

function ffprobe(videoPath) {
  const raw = execFileSync(
    findBin("ffprobe"),
    [
      "-v",
      "error",
      "-show_entries",
      "stream=codec_type,width,height,codec_name,pix_fmt,sample_rate",
      "-show_entries",
      "format=duration",
      "-of",
      "json",
      videoPath,
    ],
    { encoding: "utf8", timeout: 30_000 },
  );
  const p = JSON.parse(raw);
  const v = p.streams?.find((s) => s.codec_type === "video") ?? {};
  const a = p.streams?.find((s) => s.codec_type === "audio") ?? {};
  return {
    width: Number(v.width ?? 0),
    height: Number(v.height ?? 0),
    codec: String(v.codec_name ?? ""),
    pixFmt: String(v.pix_fmt ?? ""),
    audioCodec: String(a.codec_name ?? ""),
    audioSampleRate: Number(a.sample_rate ?? 0),
    duration: Number(p.format?.duration ?? 0),
  };
}

function fmtChapter(sec) {
  const whole = Math.max(0, Math.floor(sec));
  const m = Math.floor(whole / 60);
  const s = whole % 60;
  return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`;
}

function fmtSrt(sec) {
  const c = Math.max(0, sec);
  const h = Math.floor(c / 3600);
  const m = Math.floor((c % 3600) / 60);
  const s = Math.floor(c % 60);
  const ms = Math.round((c - Math.floor(c)) * 1000);
  return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")},${String(Math.min(999, ms)).padStart(3, "0")}`;
}

function srtToVtt(srt) {
  return "WEBVTT\n\n" + srt.replace(/^(\d{2,}:\d{2}:\d{2}),(\d{3}[ \t]+-->[ \t]+\d{2,}:\d{2}:\d{2}),(\d{3})(?=[ \t]|$)/gm, "$1.$2.$3");
}

function escapeHtml(str) {
  return String(str)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function parseChapters(raw) {
  return raw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean)
    .map((l) => {
      const m = l.match(/^(\d{2}):(\d{2})\s+(.+)$/);
      if (!m) return null;
      return { sec: Number(m[1]) * 60 + Number(m[2]), ts: `${m[1]}:${m[2]}`, label: m[3].trim() };
    })
    .filter(Boolean);
}

function collectDemos() {
  const dirs = readdirSync(DEMO_ROOT, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => d.name)
    .sort();
  const demos = [];
  for (const slug of dirs) {
    const dir = join(DEMO_ROOT, slug);
    const mp4 = join(dir, "demo.mp4");
    const summaryPath = join(dir, "summary.md");
    if (!existsSync(mp4) || !existsSync(summaryPath)) throw new Error(`Incomplete demo for ${slug}`);
    const summary = readFileSync(summaryPath, "utf8");
    const title = (summary.match(/^#\s+(.+)$/m)?.[1] || slug).trim();
    const promise = (summary.match(/-\s+\*\*Promesse cliente\*\*\s*:\s*(.+)$/m)?.[1] || "").trim();
    const mode = (summary.match(/-\s+\*\*Mode de déploiement\*\*\s*:\s*(.+)$/m)?.[1] || "").trim();
    const chapters = existsSync(join(dir, "chapters.txt"))
      ? parseChapters(readFileSync(join(dir, "chapters.txt"), "utf8"))
      : [];
    const probes = existsSync(join(dir, "backend-probes.json"))
      ? JSON.parse(readFileSync(join(dir, "backend-probes.json"), "utf8"))
      : null;
    const stepsDir = join(dir, "steps");
    const steps = existsSync(stepsDir)
      ? readdirSync(stepsDir)
          .filter((f) => f.endsWith(".png"))
          .sort()
      : [];
    const info = ffprobe(mp4);
    requireDemoEvidence(slug, probes, info, statSync(mp4).size);
    demos.push({
      slug,
      category: slug.startsWith("level-") ? "levels" : "features",
      title,
      promise,
      mode,
      durationSec: Number(info.duration.toFixed(1)),
      durationUs: Math.round(info.duration * 1_000_000),
      sizeKb: statSync(mp4).size / 1024,
      resolution: `${info.width}×${info.height}`,
      codec: info.codec,
      chapters,
      steps,
      reportAt: probes.generated_at,
      verdict: probes.verdict,
      probesTotal: probes?.counts?.probes ?? 0,
      probesFailed: probes?.counts?.probes_failed ?? 0,
      geoTotal: probes?.counts?.geometry_shots ?? 0,
      geoFailed: probes?.counts?.geometry_failed ?? 0,
    });
  }
  if (!demos.length) throw new Error("No demos to present");
  return demos;
}

function buildCinemaReel(demos, opts) {
  const bySlug = new Map(demos.map((d) => [d.slug, d]));
  const plan = opts.segments.filter((seg) => bySlug.has(seg.slug));
  if (plan.length === 0) return null;

  const ffmpeg = findBin("ffmpeg");
  const tmpDir = join(DEMO_ROOT, `.tmp-${opts.prefix}`);
  rmSync(tmpDir, { recursive: true, force: true });
  mkdirSync(tmpDir, { recursive: true });

  const clipPaths = [];
  const clipDurs = [];
  const xfadeDur = opts.xfadeDur ?? 0.35;

  try {
    for (let i = 0; i < plan.length; i += 1) {
      const seg = plan[i];
      const demo = bySlug.get(seg.slug);
      const src = join(DEMO_ROOT, seg.slug, "demo.mp4");
      const maxStart = Math.max(0, demo.durationSec - seg.dur - 0.5);
      const start = Math.min(seg.start, maxStart);
      const dur = Math.min(seg.dur, Math.max(3, demo.durationSec - start));
      const clipOut = join(tmpDir, `seg-${String(i).padStart(2, "0")}.mp4`);

      execFileSync(
        ffmpeg,
        [
          "-y",
          "-ss",
          start.toFixed(2),
          "-t",
          dur.toFixed(2),
          "-i",
          src,
          "-vf",
          "scale=1920:1080:force_original_aspect_ratio=decrease,pad=1920:1080:(ow-iw)/2:(oh-ih)/2,fps=30,format=yuv420p",
          "-c:v",
          "libx264",
          "-profile:v",
          "high",
          "-level",
          "4.1",
          "-preset",
          "fast",
          "-crf",
          "18",
          "-pix_fmt",
          "yuv420p",
          "-r",
          "30",
          "-an",
          clipOut,
        ],
        { stdio: "pipe", timeout: 120_000 },
      );

      const probed = ffprobe(clipOut);
      clipPaths.push(clipOut);
      clipDurs.push(probed.duration);
    }

    const outMp4 = join(DEMO_ROOT, `${opts.prefix}-1080p.mp4`);
    const chapters = [];
    const srtBlocks = [];
    const srtEnBlocks = [];

    if (clipPaths.length >= 2) {
      // Smooth cinema crossfades via ffmpeg xfade filtergraph!
      const inputs = [];
      for (const p of clipPaths) {
        inputs.push("-i", p);
      }
      const filters = [];
      let prevLabel = "[0:v]";
      let offset = clipDurs[0] - xfadeDur;
      let cursor = 0;

      for (let i = 0; i < plan.length; i += 1) {
        const effectiveDur =
          i === plan.length - 1 ? clipDurs[i] : Math.max(1.5, clipDurs[i] - xfadeDur);
        chapters.push({
          sec: Number(cursor.toFixed(2)),
          ts: fmtChapter(cursor),
          label: plan[i].label,
          slug: plan[i].slug,
        });
        srtBlocks.push(
          `${i + 1}\n${fmtSrt(cursor)} --> ${fmtSrt(cursor + Math.max(1.2, effectiveDur - 0.1))}\n${plan[i].label}\n`,
        );
        srtEnBlocks.push(
          `${i + 1}\n${fmtSrt(cursor)} --> ${fmtSrt(cursor + Math.max(1.2, effectiveDur - 0.1))}\n${plan[i].labelEn ?? plan[i].label}\n`,
        );
        cursor += effectiveDur;

        if (i >= 1) {
          const outLabel = i === plan.length - 1 ? "[vout]" : `[vx${i}]`;
          filters.push(
            `${prevLabel}[${i}:v]xfade=transition=fade:duration=${xfadeDur.toFixed(2)}:offset=${Math.max(0.1, offset).toFixed(2)}${outLabel}`,
          );
          prevLabel = outLabel;
          if (i < plan.length - 1) {
            offset += clipDurs[i] - xfadeDur;
          }
        }
      }

      const audioInputIdx = clipPaths.length;
      execFileSync(
        ffmpeg,
        [
          "-y",
          ...inputs,
          "-f",
          "lavfi",
          "-i",
          "anullsrc=channel_layout=stereo:sample_rate=48000",
          "-filter_complex",
          filters.join(";"),
          "-map",
          "[vout]",
          "-map",
          `${audioInputIdx}:a:0`,
          "-c:v",
          "libx264",
          "-profile:v",
          "high",
          "-level",
          "4.1",
          "-preset",
          "medium",
          "-crf",
          "18",
          "-pix_fmt",
          "yuv420p",
          "-r",
          "30",
          "-c:a",
          "aac",
          "-ar",
          "48000",
          "-ac",
          "2",
          "-b:a",
          "128k",
          "-shortest",
          "-movflags",
          "+faststart",
          outMp4,
        ],
        { stdio: "pipe", timeout: 240_000 },
      );
    } else {
      chapters.push({ sec: 0, ts: "00:00", label: plan[0].label, slug: plan[0].slug });
      srtBlocks.push(`1\n${fmtSrt(0)} --> ${fmtSrt(clipDurs[0])}\n${plan[0].label}\n`);
      srtEnBlocks.push(`1\n${fmtSrt(0)} --> ${fmtSrt(clipDurs[0])}\n${plan[0].labelEn ?? plan[0].label}\n`);
      execFileSync(
        ffmpeg,
        [
          "-y",
          "-i",
          clipPaths[0],
          "-f",
          "lavfi",
          "-i",
          "anullsrc=channel_layout=stereo:sample_rate=48000",
          "-map",
          "0:v:0",
          "-map",
          "1:a:0",
          "-c:v",
          "copy",
          "-c:a",
          "aac",
          "-ar",
          "48000",
          "-ac",
          "2",
          "-b:a",
          "128k",
          "-shortest",
          "-movflags",
          "+faststart",
          outMp4,
        ],
        { stdio: "pipe", timeout: 60_000 },
      );
    }

    const finalInfo = ffprobe(outMp4);
    if (
      finalInfo.width !== 1920 ||
      finalInfo.height !== 1080 ||
      finalInfo.codec !== "h264" ||
      finalInfo.pixFmt !== "yuv420p" ||
      finalInfo.audioCodec !== "aac" ||
      finalInfo.audioSampleRate !== 48_000
    ) {
      throw new Error(`Reel ${opts.prefix} ffprobe gate failed: ${JSON.stringify(finalInfo)}`);
    }

    const srtFr = srtBlocks.join("\n");
    const srtEn = srtEnBlocks.join("\n");
    writeFileSync(
      join(DEMO_ROOT, `${opts.prefix}-chapters.txt`),
      chapters.map((c) => `${c.ts} ${c.label}`).join("\n") + "\n",
      "utf8",
    );
    writeFileSync(join(DEMO_ROOT, `${opts.prefix}.srt`), srtFr, "utf8");
    writeFileSync(join(DEMO_ROOT, `${opts.prefix}.en.srt`), srtEn, "utf8");
    writeFileSync(join(DEMO_ROOT, `${opts.prefix}.vtt`), srtToVtt(srtFr), "utf8");
    writeFileSync(join(DEMO_ROOT, `${opts.prefix}.en.vtt`), srtToVtt(srtEn), "utf8");

    if (opts.writeYoutubeDesc) {
      writeFileSync(
        join(DEMO_ROOT, `${opts.prefix}-youtube.md`),
        [
          `# ${opts.title}`,
          "",
          `Montage de ${plan.length} séquences, durée mesurée ${finalInfo.duration.toFixed(1)} s.`,
          `Description de référence M86 · ${opts.description}`,
          "",
          "## Chapitres YouTube",
          ...chapters.map((c) => `${c.ts} ${c.label}`),
          "",
          "## Rapports de démonstration",
          "- Les chapitres suivent les intitulés de référence du catalogue historique M86.",
          "- Seules les mesures des rapports associés documentent la campagne courante.",
          "- Rejouable en 1 commande : `cd front && npm run demos:full`",
          "",
        ].join("\n"),
        "utf8",
      );
    }

    return {
      key: opts.key,
      prefix: opts.prefix,
      filename: `${opts.prefix}-1080p.mp4`,
      title: opts.title,
      badge: opts.badge,
      promise: opts.description,
      thumb: opts.thumb,
      durationSec: Number(finalInfo.duration.toFixed(1)),
      sizeKb: Math.round(statSync(outMp4).size / 1024),
      resolution: `${finalInfo.width}×${finalInfo.height}`,
      chapters,
      hasYoutubeDesc: Boolean(opts.writeYoutubeDesc),
    };
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

function writeOfflineShowcaseHtml(demos, reels) {
  const matrixPath = join(DEMO_ROOT, "functional-matrix.json");
  let stored;
  if (existsSync(matrixPath)) {
    const content = readFileSync(matrixPath, "utf8");
    try {
      stored = JSON.parse(content);
    } catch (error) {
      if (!(error instanceof SyntaxError)) throw error;
      console.warn("Local catalogue unreadable. Showing measured demo results only.");
    }
  }

  // Only current reports supply results. An unrelated archive supplies no catalogue.
  const matches = stored?.schema_version === "ovpt.functional-matrix.v4" && stored.product === "ai-guard" &&
    stored.summary?.measurement_scope === "demo_reports_only" && Array.isArray(stored.demos) &&
    stored.demos.length === demos.length && demos.every((d, i) => {
      const row = stored.demos[i];
      return row?.slug === d.slug && row.report_at === d.reportAt && row.verdict === d.verdict &&
        row.counts?.probes === d.probesTotal && row.counts?.geometry_shots === d.geoTotal;
    });
  const matrix = matches && Array.isArray(stored.features) &&
    stored.features.every(f => f?.status === "REFERENCE" && f.branches) ? { features: stored.features } : null;
  const total = field => demos.reduce((sum, item) => sum + item[field], 0);
  const observed = n => n ? `${n}/${n}` : "—";
  const validReels = reels.filter(Boolean);
  const comparePairs = [
    {
      id: "m86-live-site-blocking-default-deny-vs-manual-allow-200",
      title: "M86 Blocage de Site Prouvé : Refus par Défaut 403 (4 Vecteurs) ↔ Autorisation Manuelle `example.org` (200 OK)",
      beforeLabel: "Avant — Refus par défaut : blocked.example.com, 1.1.1.1, 169.254.169.254, 10.0.0.1 tous bloqués 403",
      afterLabel: "Après — Création manuelle à la caméra (`example.org:443`) : tunnel CONNECT 200 + HTTPS 200 OK réel",
      beforeSrc: "59-m86-live-site-blocking-manual-egress-real-worker-allow-revoke-and-res012/steps/01-m86-59-01-default-deny-and-ssrf-blocked-before-policy.png",
      afterSrc: "59-m86-live-site-blocking-manual-egress-real-worker-allow-revoke-and-res012/steps/03-m86-59-03-manual-example-org-allowed-real-200-ok.png",
    },
    {
      id: "m86-tenant-a-vs-tenant-b-storage-isolation",
      title: "M86 Stockage Multi-Tenants (MySQL 8.4 + SQLite Store15) : Tenant A (Astérive) ↔ Tenant B (Béryl · 0 Fuite)",
      beforeLabel: "Tenant A (Astérive) — Règle créée à la main (`api.github.com`) & MySQL 8.4 TLS/mTLS qualifié",
      afterLabel: "Tenant B (Béryl Conseil) — Base isolée, 0 règle Astérive visible & rejeu cross-tenant 403",
      beforeSrc: "60-m86-mysql84-centralized-tls-mtls-owned-vs-sqlite-store15-live/steps/01-m86-60-01-tenant-a-manual-egress-and-mysql84-prepared.png",
      afterSrc: "60-m86-mysql84-centralized-tls-mtls-owned-vs-sqlite-store15-live/steps/04-m86-60-04-tenant-b-2nd-session-zero-leak.png",
    },
    {
      id: "m80-egress-7-views-grants-vs-live-revocation-enforcing",
      title: "M80 Suite 7 Vues Accès Réseau (`egress_*`) : Approbation Bornée Active ↔ Révocation en Direct (`En application`)",
      beforeLabel: "Vue 4 — Approbations temporaires bornées actives (api.github.com, crates.io, registry.npmjs.org)",
      afterLabel: "Vue 5 — Révocation auditée en direct : badge & stepper `En application` (KPI 0 actif · 1 en révocation)",
      beforeSrc: "58-m80-egress-7-views-simulator-coverage-revocation-and-prec-pagination/steps/04-m80-58-04-bounded-temporary-grants.png",
      afterSrc: "58-m80-egress-7-views-simulator-coverage-revocation-and-prec-pagination/steps/05-m80-58-05-live-revocation-enforcing-stepper.png",
    },
    {
      id: "m58-audit-outage-503-vs-emergency-revoke-recovered",
      title: "M58 V5 Panne d’Audit Live (503 + UX-17 Inline) ↔ Révocation d’Urgence (`audit: unavailable`) & Reprise",
      beforeLabel: "Sous panne SQLite (BEGIN EXCLUSIVE) — Lancement bloqué 503 & alerte inline UX-17 dans <dialog>",
      afterLabel: "Arrêt d’urgence réussi (0 Podman résiduel, audit=unavailable), Top-Layer UX-16 & reprise Store15 Obsidian",
      beforeSrc: "53-m58-live-audit-outage-fail-closed-and-emergency-revocation-recovery/steps/02-m58-53-02-audit-outage-503-blocks-launch-inline-alert.png",
      afterSrc: "53-m58-live-audit-outage-fail-closed-and-emergency-revocation-recovery/steps/03-m58-53-03-emergency-revoke-killed-podman-and-audit-recovered.png",
    },
    {
      id: "m58-egress-active-vs-revoked-2sessions-http-relay",
      title: "M58 V5 Relais `http-relay` Isolé & Révocation Egress 2 Sessions : Actif ↔ Refus par Défaut",
      beforeLabel: "Session 2 — Politique Egress active (api.github.com, crates.io) & relais http-relay isolé",
      afterLabel: "Session 2 après révocation — Retour immédiat au refus par défaut (0 destination active)",
      beforeSrc: "54-m58-live-real-egress-connect-proxy-tcp-ssrf-bypass-and-revocation/steps/session2-egress-active.png",
      afterSrc: "54-m58-live-real-egress-connect-proxy-tcp-ssrf-bypass-and-revocation/steps/session2-egress-revoked.png",
    },
    {
      id: "m58-broker-retention-light-vs-en-obsidian-hardened",
      title: "M58 V5 Broker IPC, Export Filtré, `audit-retention`/`audit-backup` & BUG-SIGKILL-03/04 : FR ↔ EN Obsidian",
      beforeLabel: "Store15 & CLI rétention/backup vérifiés en mode Clair FR",
      afterLabel: "Parité EN + Mode Sombre Obsidian — Tous les stores SQLite durcis 0600 atomique + O_NOFOLLOW",
      beforeSrc: "55-m58-live-owned-broker-full3-workspace-export-and-audit-retention-backup/steps/02-m58-55-02-retention-backup-and-store15-integrity-verified.png",
      afterSrc: "55-m58-live-owned-broker-full3-workspace-export-and-audit-retention-backup/steps/03-m58-55-03-en-obsidian-dark-hardening-complete.png",
    },
    {
      id: "m58-ed25519-sealed-vs-obsidian-journal",
      title: "M58 V4 Checkpoints Signés Ed25519 (Tamper Refusé) & Seatbelt macOS : Store15 ↔ Journal Obsidian",
      beforeLabel: "Store15 scellé Ed25519 (verify-audit PASS, falsification 1 car. & ré-hachage refusés)",
      afterLabel: "Journal après F5 dur (Obsidian Dark) & confinement noyau macOS Seatbelt (13/13 PASS)",
      beforeSrc: "50-m58-live-ed25519-signed-checkpoints-tamper-and-macos-seatbelt-local-pro/steps/02-m58-50-02-ed25519-checkpoints-verified-and-integrity-clean.png",
      afterSrc: "50-m58-live-ed25519-signed-checkpoints-tamper-and-macos-seatbelt-local-pro/steps/03-m58-50-03-journal-ed25519-sealed-and-seatbelt-pass.png",
    },
    {
      id: "m58-dual-tenant-asterive-vs-beryl-isolation",
      title: "M58 V4 Isolation Live Bi-Tenant : Astérive Systèmes (A) ↔ Béryl Conseil (B · 0 Fuite)",
      beforeLabel: "Session 1 (Astérive A) — Règle exclusive api.asterive.example:443 publiée",
      afterLabel: "Session 2 (Béryl B · OIDC PKCE) — 0 règle Astérive visible & replay cross-tenant 403/404",
      beforeSrc: "51-m58-live-multi-tenant-a-vs-b-isolation-cross-tenant-403-and-ux13-14-15/steps/01-m58-51-01-tenant-a-asterive-egress-published.png",
      afterSrc: "51-m58-live-multi-tenant-a-vs-b-isolation-cross-tenant-403-and-ux13-14-15/steps/session2-tenant-b-beryl-zero-asterive-leak.png",
    },
    {
      id: "m58-chaos-32thread-baseline-vs-post-torture-dark",
      title: "M58 V4 Chaos 32-Threads M55, FD Exhaustion & BUG-SIGKILL-02 : Avant ↔ Après F5 Obsidian",
      beforeLabel: "Ligne de base Store15 avant matrice Chaos M55 (500 SSRF / 200 JCS) & BUG-SIGKILL-02",
      afterLabel: "Intégrité Store15 intacte après 37+ tests adversariaux lourds, F5 dur & doctor fail-closed",
      beforeSrc: "52-m58-live-chaos-32thread-m55-adversarial-fd-exhaustion-and-aifm-atomic-open/steps/01-m58-52-01-store15-baseline-before-chaos-torture.png",
      afterSrc: "52-m58-live-chaos-32thread-m55-adversarial-fd-exhaustion-and-aifm-atomic-open/steps/03-m58-52-03-obsidian-dark-integrity-intact-after-full-battery.png",
    },
    {
      id: "m58-sigkill-fail-closed-vs-recovered-store15",
      title: "M58 V3 Crash SIGKILL (BUG-SIGKILL-01 Corrigé) → Reprise Store15 & Pod Lié Durable",
      beforeLabel: "Pendant SIGKILL (kill -9) — Bandeau vert purgé immédiatement (CDX-GUARD-020)",
      afterLabel: "Après reprise à froid + F5 — Jev réel (jev-1.14.0), Store15 valide & pod lié/pierre tombale durables",
      beforeSrc: "48-m58-live-jev-typesafe-sigkill-crash-recovery-and-g10-100-burst/steps/02-m58-48-02-sigkill-fail-closed-alert-zero-stale-green.png",
      afterSrc: "48-m58-live-jev-typesafe-sigkill-crash-recovery-and-g10-100-burst/steps/03-m58-48-03-recovered-after-sigkill-store15-and-100-pods-intact.png",
    },
    {
      id: "m58-podman-confinement-blocked-vs-workspace-checkpoint",
      title: "M58 V3 Confinement Noyau Podman : Évasions Bloquées → /workspace Unicode + SHA-256",
      beforeLabel: "Évasions bloquées noyau — /etc Read-only & 1.1.1.1 refusé (--network none)",
      afterLabel: "Écriture légitime Unicode (/workspace seul) & checkpoint SHA-256 vérifié",
      beforeSrc: "49-m58-live-podman-confinement-network-none-ro-rootfs-and-9view-a11y/steps/02-m58-49-02-adversarial-ro-rootfs-and-network-none-blocked.png",
      afterSrc: "49-m58-live-podman-confinement-network-none-ro-rootfs-and-9view-a11y/steps/03-m58-49-03-unicode-workspace-write-and-sha256-checkpoint.png",
    },
    {
      id: "m58-mysql-g06-ux11-light-vs-cold-restart-dark",
      title: "M58 V3 G06 MySQL 8.4 TLS/mTLS & UX-11 (0 ISO Brut) : Clair ↔ Reprise Obsidian",
      beforeLabel: "UX-11 Mode Clair — Heure lisible locale (0 horodatage ISO UTC brut en façade)",
      afterLabel: "Post-redémarrage Obsidian Dark — 4/4 suites G06 MySQL 8.4 TLS/mTLS & 35 tables PASS",
      beforeSrc: "47-m58-live-mysql84-tls-mtls-g06-qualification-and-owned-gateway/steps/01-m58-47-01-ux11-clean-integrity-facade-zero-raw-iso.png",
      afterSrc: "47-m58-live-mysql84-tls-mtls-g06-qualification-and-owned-gateway/steps/02-m58-47-02-cold-restart-integrity-dark-obsidian.png",
    },
    {
      id: "m58-oidc-affectation-vs-admin-3-workspaces",
      title: "M58 Live OIDC PKCE S256 (affectation seul) ↔ Admin 3 Espaces (0 Fuite Finance C)",
      beforeLabel: "Marc (Entreprise B · affectation seul, 0 groups) — RH & R&D uniquement, Finance C invisible",
      afterLabel: "Admin Astérive (groups 3 espaces) — RH, R&D & Finance C visibles + Kill-Switch",
      beforeSrc: "45-m58-live-oidc-pkce-groups-vs-affectation-and-deny-wins/steps/01-m58-45-01-oidc-affectation-zero-finance-leak.png",
      afterSrc: "45-m58-live-oidc-pkce-groups-vs-affectation-and-deny-wins/steps/session3-admin-all-3-workspaces.png",
    },
    {
      id: "m58-openai-ssrf-traps-vs-ux07-clean-egress",
      title: "M58 OpenAI Opt-In (3 Pièges SSRF) → UX-07 « Politique d’organisation » (0 UUID)",
      beforeLabel: "Avant — 3 pièges SSRF/RFC1918 bloqués + correctif OpenAI gpt-4o-mini (auto_applied=false)",
      afterLabel: "Après F5 (UX-07) — « Politique d’organisation » propre (0 UUID brut) & 4 hôtes persistés",
      beforeSrc: "46-m58-live-egress-connect-bypass-openai-optin-and-store15-tamper/steps/02-m58-46-02-real-openai-optin-remediation.png",
      afterSrc: "46-m58-live-egress-connect-bypass-openai-optin-and-store15-tamper/steps/03-m58-46-03-ux07-clean-egress-title-zero-uuid-after-f5.png",
    },
    {
      id: "m58-dual-proxy-ws-b-cut-vs-d-alive",
      title: "M58 Live Proxy WS : Session 1 B Coupée (1008/403) ↔ Session 2 D 100 % Vivante",
      beforeLabel: "Session 1 (Atelier B · RH) — WebSocket coupé instantanément (code 1008 / 403)",
      afterLabel: "Session 2 (Atelier D · R&D) — 100 % actif (200 OK · battements WS continus)",
      beforeSrc: "44-m58-surgical-killswitch-dual-live-proxy-sessions-b-cut-d-alive-checkpoints/steps/session1-atelier-b-ws-severed-after-kill.png",
      afterSrc: "44-m58-surgical-killswitch-dual-live-proxy-sessions-b-cut-d-alive-checkpoints/steps/session2-atelier-d-ws-alive-after-kill.png",
    },
    {
      id: "m58-ux-above-fold-sessions-before-after",
      title: "M58 UX-01/03/06 Avant/Après : Flottes Éphémères + Persistants Above-the-Fold",
      beforeLabel: "Avant (M57) — Ateliers Unleash relégués sous 700 px de cartes vides",
      afterLabel: "Après (M58 UX-01/03/06) — Éphémères + Persistants RH/R&D visibles ensemble + compteurs (N)",
      beforeSrc: "37-data-workspaces-scoping-badges-and-filters-across-4-views/steps/01-d37-01-ephemeral-badges-and-filter.png",
      afterSrc: "43-m58-fluid-ephemeral-and-persistent-workspaces-ws-rh-vs-ws-rd-2-sessions/steps/01-m58-43-01-above-the-fold-rh-and-rd.png",
    },
    {
      id: "data-workspace-killswitch-b-vs-d",
      title: "Kill-Switch Chirurgical M54 : B & D Actifs → B Révoqué, D 100 % Actif",
      beforeLabel: "Avant — Direction Juridique (B) & Finance DAF (D) 100 % actifs",
      afterLabel: "Après — B RÉVOQUÉ (0 conteneur), D reste 100 % ACTIF",
      beforeSrc: "38-surgical-data-workspace-killswitch-b-cut-d-alive/steps/01-ws38-01-both-active.png",
      afterSrc: "38-surgical-data-workspace-killswitch-b-cut-d-alive/steps/03-ws38-03-b-killed-d-running.png",
    },
    {
      id: "oss-pure-vs-enterprise-workspaces",
      title: "Interface Adaptative : Mode Local OSS Épuré ↔ Entreprise Multi-Workspaces",
      beforeLabel: "Mode Local Open-Source — 0 panneau workspace parasite",
      afterLabel: "Mode Entreprise M54 — 3 Workspaces métier isolés (0 UUID brut)",
      beforeSrc: "01-local-opensource-overview/thumbnail.png",
      afterSrc: "37-data-workspaces-scoping-badges-and-filters-across-4-views/steps/02-d37-02-persistent-workspaces-3-scopes.png",
    },
    {
      id: "simulator-allow-vs-ssrf",
      title: "Simulateur Live : Autorisé ↔ Blocage SSRF",
      beforeLabel: "Cible légitime (api.github.com:443) — Action autorisée",
      afterLabel: "Cible métadonnées (169.254.169.254:80) — Action bloquée anti-SSRF",
      beforeSrc: "33-action-simulator-live-decision-matrix-allow-review-deny/steps/01-sim33-01-legitimate-evaluation.png",
      afterSrc: "33-action-simulator-live-decision-matrix-allow-review-deny/steps/02-sim33-02-ssrf-metadata-blocked.png",
    },
    {
      id: "ssrf-remediation",
      title: "Remédiation Anti-SSRF (auto_applied=false)",
      beforeLabel: "Avant — Pièges SSRF bloqués (169.254.169.254 & 127.0.0.1)",
      afterLabel: "Après — Politique assainie publiée (api.github.com:443)",
      beforeSrc: "29-ai-assistant-optin-explain-and-safe-remediation-flow/steps/01-ai-remediation-01-ssrf-detected.png",
      afterSrc: "29-ai-assistant-optin-explain-and-safe-remediation-flow/steps/03-ai-remediation-03-clean-published.png",
    },
    {
      id: "soc-incident",
      title: "Playbook Incident SOC : Actif → Arrêt d’urgence",
      beforeLabel: "Avant — Workspace actif détecté sous supervision",
      afterLabel: "Après — Snapshot SHA-256 & Arrêt d’urgence immédiat",
      beforeSrc: "36-full-incident-response-detect-isolate-revoke-export-verify/steps/01-soc36-01-active-workload-detected.png",
      afterSrc: "36-full-incident-response-detect-isolate-revoke-export-verify/steps/02-soc36-02-isolated-and-stopped.png",
    },
    {
      id: "theme-contrast",
      title: "Design System 2026 : Clair ↔ Obsidian Dark EN",
      beforeLabel: "Mode Clair FR — Prise en main 5 min",
      afterLabel: "Mode Sombre Obsidian EN — Tour Exécutif 360°",
      beforeSrc: "32-onboarding-guided-wizard-et-first-5-minutes-zero-friction/steps/01-onboard-01-welcome-checklist.png",
      afterSrc: "30-full-enterprise-admin-tour-360-audit-quotas-and-exports/steps/01-exec360-01-overview-dark-en.png",
    },
    {
      id: "rbac-isolation",
      title: "Moindre Privilège RBAC : Admin 360° ↔ Utilisateur Standard",
      beforeLabel: "Admin Entreprise — Chaîne Store15 & Réglages effectifs",
      afterLabel: "Utilisateur Standard (user-1) — Zéro escalade admin",
      beforeSrc: "30-full-enterprise-admin-tour-360-audit-quotas-and-exports/steps/05-exec360-05-config-integrity-dark-en.png",
      afterSrc: "24-rbac-personal-user-zero-privilege-escalation/thumbnail.png",
    },
  ].filter((p) => existsSync(join(DEMO_ROOT, p.beforeSrc)) && existsSync(join(DEMO_ROOT, p.afterSrc)));

  const payload = JSON.stringify({
    generatedAt: new Date().toISOString(),
    reels: validReels,
    demos,
    matrix,
    comparePairs,
  });
  const totalSec = Math.round(demos.reduce((s, d) => s + d.durationUs, 0) / 1_000_000);
  const totalMb = (demos.reduce((s, d) => s + d.sizeKb * 1024, 0) / 1_048_576).toFixed(1);

  const html = `<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>ai-guard — Studio Cinéma Full HD 1080p &amp; Matrice Quadruple-Oracle v13 (Mandat 86)</title>
<style>
  :root {
    --bg: #090b10; --surface: #111520; --surface-2: #171d2c; --border: #252f44;
    --ink: #f4f6fa; --muted: #98a5be; --accent: #c8f53b; --accent-ink: #090b10;
    --ok: #22c55e; --info: #60a5fa; --violet: #a78bfa;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", sans-serif; background: radial-gradient(circle at top right, #141c2e 0%, var(--bg) 55%); color: var(--ink); line-height: 1.5; }
  header { padding: 22px 32px; border-bottom: 1px solid var(--border); background: rgba(15, 19, 30, 0.88); backdrop-filter: blur(12px); position: sticky; top: 0; z-index: 20; display: flex; flex-wrap: wrap; gap: 16px; align-items: center; justify-content: space-between; }
  .brand { display: flex; align-items: center; gap: 12px; }
  .pill { background: var(--accent); color: var(--accent-ink); font-weight: 800; padding: 5px 11px; border-radius: 9px; letter-spacing: .04em; font-size: 13px; box-shadow: 0 0 22px rgba(200,245,59,.22); }
  .kpis { display: flex; flex-wrap: wrap; gap: 10px; }
  .kpi { background: var(--surface); border: 1px solid var(--border); border-radius: 11px; padding: 7px 13px; font-size: 11px; color: var(--muted); }
  .kpi strong { color: var(--ink); font-size: 14px; display: block; }
  main { max-width: 1480px; margin: 0 auto; padding: 24px 32px 72px; display: grid; gap: 24px; }
  .spotlight { display: grid; grid-template-columns: repeat(auto-fit, minmax(290px, 1fr)); gap: 14px; }
  .reel-pill { background: linear-gradient(135deg, #161d2e 0%, #10141f 100%); border: 1px solid var(--border); border-radius: 14px; padding: 14px 16px; cursor: pointer; display: flex; align-items: center; gap: 14px; transition: border-color .15s, transform .15s, box-shadow .15s; text-align: left; color: var(--ink); }
  .reel-pill:hover, .reel-pill.active { border-color: var(--accent); transform: translateY(-2px); box-shadow: 0 8px 28px rgba(200,245,59,.12); }
  .reel-pill img { width: 88px; height: 50px; object-fit: cover; border-radius: 8px; border: 1px solid var(--border); flex-shrink: 0; }
  .player-grid { display: grid; grid-template-columns: 1.75fr 1fr; gap: 20px; align-items: start; }
  .player-grid.theater { grid-template-columns: 1fr; }
  @media (max-width: 1080px) { .player-grid { grid-template-columns: 1fr; } }
  .card { background: var(--surface); border: 1px solid var(--border); border-radius: 16px; padding: 20px; }
  video { width: 100%; border-radius: 12px; background: #000; aspect-ratio: 16/9; display: block; border: 1px solid var(--border); }
  .controls-bar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; justify-content: space-between; margin-top: 12px; padding-top: 12px; border-top: 1px solid var(--border); }
  .speed-group { display: flex; gap: 5px; flex-wrap: wrap; align-items: center; }
  .chapters { display: flex; flex-direction: column; gap: 6px; max-height: 460px; overflow-y: auto; margin-top: 12px; }
  .chap-btn { text-align: left; background: var(--surface-2); border: 1px solid var(--border); color: var(--ink); padding: 9px 12px; border-radius: 10px; cursor: pointer; display: flex; gap: 10px; align-items: baseline; font-size: 13px; transition: border-color .15s, background .15s; }
  .chap-btn:hover { border-color: var(--accent); }
  .chap-btn.playing { border-color: var(--accent); background: rgba(200,245,59,.12); }
  .chap-ts { font-family: ui-monospace, SFMono-Regular, monospace; color: var(--accent); font-weight: 700; flex-shrink: 0; }
  .toolbar { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; justify-content: space-between; }
  .filters { display: flex; gap: 8px; flex-wrap: wrap; }
  .btn { background: var(--surface-2); border: 1px solid var(--border); color: var(--ink); padding: 7px 13px; border-radius: 999px; cursor: pointer; font-size: 12px; font-weight: 600; transition: all .15s; text-decoration: none; display: inline-flex; align-items: center; gap: 6px; }
  .btn:hover { border-color: var(--accent); }
  .btn.active { background: var(--accent); color: var(--accent-ink); border-color: var(--accent); }
  input[type="search"] { background: var(--surface-2); border: 1px solid var(--border); color: var(--ink); padding: 9px 14px; border-radius: 10px; min-width: 260px; font-size: 13px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(310px, 1fr)); gap: 16px; }
  .demo-card { background: var(--surface-2); border: 1px solid var(--border); border-radius: 14px; overflow: hidden; display: flex; flex-direction: column; cursor: pointer; transition: border-color .15s, transform .15s; }
  .demo-card:hover { border-color: var(--accent); transform: translateY(-2px); }
  .demo-card.selected { border-color: var(--accent); box-shadow: 0 0 0 1px var(--accent); }
  .demo-card img { width: 100%; aspect-ratio: 16/9; object-fit: cover; display: block; background: #000; }
  .demo-body { padding: 13px 14px; display: flex; flex-direction: column; gap: 6px; flex: 1; }
  .demo-meta { display: flex; gap: 6px; flex-wrap: wrap; font-size: 11px; color: var(--muted); }
  .badge { background: var(--surface); border: 1px solid var(--border); border-radius: 999px; padding: 2px 8px; font-weight: 600; }
  .badge.ok { border-color: rgba(34,197,94,.45); color: var(--ok); }
  .badge.accent { border-color: rgba(200,245,59,.45); color: var(--accent); }
  .steps-strip { display: grid; grid-template-columns: repeat(auto-fill, minmax(165px, 1fr)); gap: 10px; margin-top: 12px; }
  .step-thumb { background: none; border: 1px solid var(--border); border-radius: 9px; padding: 0; overflow: hidden; cursor: zoom-in; transition: border-color .15s, transform .15s; }
  .step-thumb:hover { border-color: var(--accent); transform: scale(1.02); }
  .step-thumb img { width: 100%; aspect-ratio: 16/9; object-fit: cover; display: block; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td { border-bottom: 1px solid var(--border); padding: 10px 8px; text-align: left; vertical-align: top; }
  th { color: var(--muted); font-weight: 600; }
  h1, h2, h3 { margin: 0; }
  .muted { color: var(--muted); font-size: 13px; }
  /* Cinema Lightbox */
  .lightbox { position: fixed; inset: 0; background: rgba(5, 7, 11, 0.94); z-index: 100; display: none; flex-direction: column; align-items: center; justify-content: center; padding: 24px; gap: 14px; }
  .lightbox.open { display: flex; }
  .lightbox img { max-width: 94vw; max-height: 80vh; border-radius: 12px; border: 1px solid var(--border); box-shadow: 0 24px 72px rgba(0,0,0,.7); }
  .lightbox-bar { display: flex; gap: 12px; align-items: center; flex-wrap: wrap; justify-content: center; }
  /* Interactive Before/After Comparator (Studio v4) */
  .compare-stage { position: relative; width: 100%; max-width: 1120px; aspect-ratio: 16/9; margin: 14px auto 0; border-radius: 14px; overflow: hidden; border: 1px solid var(--border); background: #000; user-select: none; }
  .compare-stage img { position: absolute; inset: 0; width: 100%; height: 100%; object-fit: cover; pointer-events: none; }
  .compare-after-wrap { position: absolute; inset: 0; overflow: hidden; }
  .compare-divider { position: absolute; top: 0; bottom: 0; width: 3px; background: var(--accent); box-shadow: 0 0 18px rgba(200,245,59,.7); pointer-events: none; }
  .compare-label { position: absolute; bottom: 12px; background: rgba(9,11,16,.84); border: 1px solid var(--border); color: var(--ink); font-size: 11px; font-weight: 700; padding: 5px 10px; border-radius: 8px; pointer-events: none; max-width: 44%; }
  .compare-label.left { left: 12px; }
  .compare-label.right { right: 12px; border-color: rgba(200,245,59,.45); color: var(--accent); }
  .compare-range { width: 100%; max-width: 1120px; display: block; margin: 12px auto 0; accent-color: var(--accent); cursor: ew-resize; }
  .step-card { display: flex; flex-direction: column; gap: 5px; }
  .step-seek { font-size: 11px; padding: 4px 8px; border-radius: 7px; border: 1px solid var(--border); background: var(--surface-2); color: var(--accent); cursor: pointer; font-weight: 600; text-align: center; }
  .step-seek:hover { border-color: var(--accent); }
</style>
</head>
<body>
<header>
  <div class="brand">
    <span class="pill">OVPT · ai-guard</span>
    <div>
      <h1 style="font-size:17px">Studio Cinéma Full HD 1080p &amp; Matrice Quadruple-Oracle v13 (Mandat 86)</h1>
      <div class="muted" style="font-size:12px">${validReels.length} montages · ${comparePairs.length} comparaisons · Catalogue de référence M86</div>
    </div>
  </div>
  <div class="kpis">
    <div class="kpi"><strong>${demos.length} + ${validReels.length} Reels</strong>${demos.length + validReels.length} MP4s 1080p</div>
    <div class="kpi"><strong>${totalSec} s (${totalMb} Mio)</strong>Durée démos</div>
    <div class="kpi"><strong>${observed(total("probesTotal"))}</strong>Sondes déclarées</div>
    <div class="kpi"><strong>${observed(total("geoTotal"))}</strong>Vues mesurées</div>
    <div class="kpi"><strong>—</strong>Couverture UI non mesurée</div>
  </div>
</header>

<main>
  <section class="spotlight" id="spotlight-bar"></section>

  <section class="player-grid" id="player-grid">
    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:12px;margin-bottom:12px;flex-wrap:wrap">
        <div style="flex:1;min-width:260px">
          <h2 id="active-title" style="font-size:17px">${escapeHtml(validReels[0]?.title ?? demos[0]?.title ?? "ai-guard")}</h2>
          <div id="active-promise" class="muted" style="margin-top:3px"></div>
        </div>
        <div id="active-links" style="display:flex;gap:6px;flex-wrap:wrap"></div>
      </div>
      <video id="player" controls preload="metadata" crossorigin="anonymous"></video>
      <div class="controls-bar">
        <div class="speed-group">
          <span class="muted" style="font-size:12px">Vitesse :</span>
          <button class="btn speed-btn" data-rate="0.75">0.75×</button>
          <button class="btn speed-btn active" data-rate="1">1×</button>
          <button class="btn speed-btn" data-rate="1.25">1.25×</button>
          <button class="btn speed-btn" data-rate="1.5">1.5×</button>
          <button class="btn speed-btn" data-rate="2">2×</button>
        </div>
        <div class="speed-group">
          <button class="btn" id="theater-btn" title="Raccourci clavier : T">Mode Théâtre</button>
        </div>
      </div>
      <div id="steps-container"></div>
    </div>
    <div class="card">
      <h3 style="font-size:15px">Chapitres synchronisés</h3>
      <div class="muted" id="active-meta" style="font-size:12px;margin-top:3px"></div>
      <div id="chapters" class="chapters"></div>
    </div>
  </section>

  <section class="card" id="compare-section" style="display:none">
    <div class="toolbar" style="margin-bottom:10px">
      <div>
        <h2 style="font-size:16px">Comparateur Interactif Avant / Après (Preuves 1080p Réelles)</h2>
        <div class="muted" style="font-size:12px">Glissez le curseur pour comparer instantanément les captures avant et après action de sécurité</div>
      </div>
      <div class="filters" id="compare-tabs"></div>
    </div>
    <div class="compare-stage" id="compare-stage">
      <img id="compare-before" alt="Capture Avant 1080p" />
      <div class="compare-after-wrap" id="compare-after-wrap"><img id="compare-after" alt="Capture Après 1080p" /></div>
      <div class="compare-divider" id="compare-divider"></div>
      <span class="compare-label left" id="compare-before-lbl"></span>
      <span class="compare-label right" id="compare-after-lbl"></span>
    </div>
    <input type="range" min="0" max="100" value="50" id="compare-range" class="compare-range" aria-label="Position du curseur Avant / Après" />
  </section>

  <section class="card">
    <div class="toolbar" style="margin-bottom:16px">
      <div class="filters">
        <button class="btn active" data-filter="all">Tout (${demos.length} démos + ${validReels.length} reels)</button>
        <button class="btn" data-filter="levels">4 Paliers</button>
        <button class="btn" data-filter="features">Démos Fonctionnelles (${demos.filter((d) => d.category === "features").length})</button>
      </div>
      <input id="search" type="search" placeholder="Filtrer par titre, promesse, mode..." />
    </div>
    <div id="catalog" class="grid"></div>
  </section>

  <section class="card" id="matrix-section" style="overflow-x:auto">
    <div class="toolbar" style="margin-bottom:12px">
      <h2 style="font-size:16px">Catalogue de référence M86 · B1..B6</h2>
      <input id="matrix-search" type="search" placeholder="Filtrer la matrice (data_workspace_id, B6, affectation, Kill-Switch B vs D, SSRF, Ed25519, G10...)" />
    </div>
    <div id="matrix-table"></div>
  </section>
</main>

<div class="lightbox" id="lightbox" role="dialog" aria-modal="true" aria-label="Visionneuse haute définition">
  <img id="lb-img" alt="Capture 1080p" />
  <div class="lightbox-bar">
    <button class="btn" id="lb-prev">← Précédente</button>
    <span id="lb-caption" class="muted"></span>
    <button class="btn" id="lb-next">Suivante →</button>
    <button class="btn active" id="lb-close">Fermer (Échap)</button>
  </div>
</div>

<script id="showcase-data" type="application/json">${payload.replaceAll("</script>", "<\\/script>")}</script>
<script>
const DATA = JSON.parse(document.getElementById("showcase-data").textContent);
const player = document.getElementById("player");
const playerGrid = document.getElementById("player-grid");
const spotlightEl = document.getElementById("spotlight-bar");
const titleEl = document.getElementById("active-title");
const promiseEl = document.getElementById("active-promise");
const metaEl = document.getElementById("active-meta");
const linksEl = document.getElementById("active-links");
const chaptersEl = document.getElementById("chapters");
const stepsEl = document.getElementById("steps-container");
const catalogEl = document.getElementById("catalog");
const searchEl = document.getElementById("search");
const matrixSearchEl = document.getElementById("matrix-search");
const lb = document.getElementById("lightbox");
const lbImg = document.getElementById("lb-img");
const lbCaption = document.getElementById("lb-caption");

let activeSlug = DATA.reels[0]?.key ?? DATA.demos[0]?.slug ?? "";
let currentFilter = "all";
let activeChapters = [];
let activeSteps = [];
let lbIndex = 0;

function renderSpotlight() {
  spotlightEl.innerHTML = DATA.reels
    .map(
      (r) =>
        '<button type="button" class="reel-pill ' + (activeSlug === r.key ? "active" : "") + '" data-slug="' + r.key + '">' +
        '<img src="./' + r.thumb + '" alt="' + r.badge + '" />' +
        '<div><div class="demo-meta" style="margin-bottom:3px"><span class="badge accent">' + r.badge + '</span><span class="badge">' + r.durationSec + ' s</span><span class="badge">' + r.chapters.length + ' ch</span></div>' +
        '<strong style="font-size:13px;display:block">' + r.title + '</strong></div></button>'
    )
    .join("");
  spotlightEl.querySelectorAll(".reel-pill").forEach((btn) => {
    btn.addEventListener("click", () => selectItem(btn.dataset.slug));
  });
}

function setVideoTracks(frVtt, enVtt) {
  player.querySelectorAll("track").forEach((t) => t.remove());
  const addTrack = (src, srclang, label, isDefault) => {
    const tr = document.createElement("track");
    tr.kind = "subtitles";
    tr.src = src;
    tr.srclang = srclang;
    tr.label = label;
    if (isDefault) tr.default = true;
    player.appendChild(tr);
  };
  addTrack(frVtt, "fr", "Français (VTT)", true);
  addTrack(enVtt, "en", "English (VTT)", false);
}

function openLightbox(idx) {
  if (!activeSteps.length) return;
  lbIndex = (idx + activeSteps.length) % activeSteps.length;
  const s = activeSteps[lbIndex];
  lbImg.src = s.href;
  lbCaption.textContent = (lbIndex + 1) + " / " + activeSteps.length + " · " + s.name;
  lb.classList.add("open");
}

function selectItem(slug) {
  activeSlug = slug;
  const reel = DATA.reels.find((r) => r.key === slug);
  const item = reel
    ? {
        slug: reel.key,
        title: reel.title,
        promise: reel.promise,
        src: "./" + reel.filename,
        vttFr: "./" + reel.prefix + ".vtt",
        vttEn: "./" + reel.prefix + ".en.vtt",
        meta: reel.resolution + " · " + reel.durationSec + " s · " + reel.sizeKb + " Kio · H.264 High CRF 18 · xfade",
        chapters: reel.chapters,
        steps: [],
        links: [
          { href: "./" + reel.filename, label: "MP4 1080p" },
          { href: "./" + reel.prefix + "-chapters.txt", label: "Chapitres" },
          { href: "./" + reel.prefix + ".srt", label: "SRT FR" },
          { href: "./" + reel.prefix + ".en.srt", label: "SRT EN" },
          ...(reel.hasYoutubeDesc ? [{ href: "./" + reel.prefix + "-youtube.md", label: "YouTube MD" }] : []),
        ],
      }
    : (() => {
        const d = DATA.demos.find((x) => x.slug === slug);
        if (!d) return null;
        return {
          slug: d.slug,
          title: d.title,
          promise: d.promise,
          src: "./" + d.slug + "/demo.mp4",
          vttFr: "./" + d.slug + "/subtitles.fr.vtt",
          vttEn: "./" + d.slug + "/subtitles.en.vtt",
          meta: d.resolution + " · " + d.durationSec + " s · " + Math.round(d.sizeKb) + " Kio · " + d.probesTotal + " sondes · " + d.geoTotal + " vues",
          chapters: d.chapters,
          steps: d.steps.map((f) => ({ name: f, href: "./" + d.slug + "/steps/" + f })),
          links: [
            { href: "./" + d.slug + "/demo.mp4", label: "MP4 1080p" },
            { href: "./" + d.slug + "/thumbnail.png", label: "Thumbnail" },
            { href: "./" + d.slug + "/subtitles.fr.srt", label: "SRT FR" },
            { href: "./" + d.slug + "/subtitles.en.srt", label: "SRT EN" },
            { href: "./" + d.slug + "/summary.md", label: "Summary" },
            { href: "./" + d.slug + "/backend-probes.json", label: "Probes JSON" },
          ],
        };
      })();
  if (!item) return;

  activeChapters = item.chapters;
  activeSteps = item.steps;
  titleEl.textContent = item.title;
  promiseEl.textContent = item.promise;
  metaEl.textContent = item.meta;
  player.src = item.src;
  setVideoTracks(item.vttFr, item.vttEn);

  linksEl.innerHTML = item.links
    .map((l) => '<a class="btn" target="_blank" href="' + l.href + '">' + l.label + "</a>")
    .join("");
  chaptersEl.innerHTML = item.chapters
    .map((c, idx) => '<button class="chap-btn" data-idx="' + idx + '" data-sec="' + c.sec + '"><span class="chap-ts">' + c.ts + "</span><span>" + c.label + "</span></button>")
    .join("");
  chaptersEl.querySelectorAll(".chap-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      player.currentTime = Number(btn.dataset.sec || 0);
      player.play().catch(() => {});
    });
  });

  if (item.steps.length > 0) {
    stepsEl.innerHTML =
      '<div class="muted" style="margin-top:16px">Storyboard Filmstrip vérifié (' + item.steps.length + ' PNG · cliquer image pour lightbox ou timecode pour sauter dans la vidéo)</div><div class="steps-strip">' +
      item.steps
        .map((s, idx) => {
          const chap = item.chapters[idx + 1] || item.chapters[idx] || null;
          const seekBtn = chap
            ? '<button type="button" class="step-seek" data-sec="' + chap.sec + '">▶ ' + chap.ts + "</button>"
            : "";
          return (
            '<div class="step-card"><button type="button" class="step-thumb" data-idx="' +
            idx +
            '" title="' +
            s.name +
            '"><img loading="lazy" src="' +
            s.href +
            '" alt="' +
            s.name +
            '" /></button>' +
            seekBtn +
            "</div>"
          );
        })
        .join("") +
      "</div>";
    stepsEl.querySelectorAll(".step-thumb").forEach((btn) => {
      btn.addEventListener("click", () => openLightbox(Number(btn.dataset.idx)));
    });
    stepsEl.querySelectorAll(".step-seek").forEach((btn) => {
      btn.addEventListener("click", () => {
        player.currentTime = Number(btn.dataset.sec || 0);
        player.play().catch(() => {});
      });
    });
  } else {
    stepsEl.innerHTML = "";
  }
  renderSpotlight();
  renderCatalog();
}

player.addEventListener("timeupdate", () => {
  if (!activeChapters.length) return;
  const now = player.currentTime;
  let activeIdx = 0;
  for (let i = 0; i < activeChapters.length; i += 1) {
    if (now >= activeChapters[i].sec - 0.15) activeIdx = i;
  }
  chaptersEl.querySelectorAll(".chap-btn").forEach((btn, idx) => {
    btn.classList.toggle("playing", idx === activeIdx);
  });
});

document.querySelectorAll(".speed-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".speed-btn").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    player.playbackRate = Number(btn.dataset.rate || 1);
  });
});

document.getElementById("theater-btn").addEventListener("click", () => {
  playerGrid.classList.toggle("theater");
});

document.getElementById("lb-prev").addEventListener("click", () => openLightbox(lbIndex - 1));
document.getElementById("lb-next").addEventListener("click", () => openLightbox(lbIndex + 1));
document.getElementById("lb-close").addEventListener("click", () => lb.classList.remove("open"));
lb.addEventListener("click", (e) => {
  if (e.target === lb) lb.classList.remove("open");
});
window.addEventListener("keydown", (e) => {
  if (lb.classList.contains("open")) {
    if (e.key === "Escape") lb.classList.remove("open");
    if (e.key === "ArrowRight") openLightbox(lbIndex + 1);
    if (e.key === "ArrowLeft") openLightbox(lbIndex - 1);
  } else if (e.key.toLowerCase() === "t" && document.activeElement?.tagName !== "INPUT") {
    playerGrid.classList.toggle("theater");
  }
});

function renderCatalog() {
  const q = (searchEl.value || "").trim().toLowerCase();
  const cards = [];
  for (const d of DATA.demos) {
    if (currentFilter !== "all" && d.category !== currentFilter) continue;
    const hay = (d.slug + " " + d.title + " " + d.promise + " " + d.mode).toLowerCase();
    if (q && !hay.includes(q)) continue;
    cards.push(
      '<article class="demo-card ' + (activeSlug === d.slug ? "selected" : "") + '" data-slug="' + d.slug + '">' +
      '<img loading="lazy" src="./' + d.slug + '/thumbnail.png" alt="' + d.slug + '" />' +
      '<div class="demo-body"><div class="demo-meta"><span class="badge ok">' + d.verdict + '</span><span class="badge">' + d.resolution + '</span><span class="badge">' + d.durationSec + ' s</span><span class="badge">' + d.probesTotal + ' sondes</span></div>' +
      '<h3 style="font-size:14px">' + d.title + '</h3>' +
      '<div class="muted" style="font-size:12px">' + d.promise + '</div></div></article>'
    );
  }
  catalogEl.innerHTML = cards.join("");
  catalogEl.querySelectorAll(".demo-card").forEach((card) => {
    card.addEventListener("click", () => {
      selectItem(card.dataset.slug);
      window.scrollTo({ top: 0, behavior: "smooth" });
    });
  });
}

function renderMatrix() {
  const el = document.getElementById("matrix-table");
  if (!DATA.matrix || !Array.isArray(DATA.matrix.features)) {
    el.textContent = "Catalogue de référence indisponible pour cette campagne.";
    return;
  }
  const q = (matrixSearchEl.value || "").trim().toLowerCase();
  const rows = DATA.matrix.features.filter((f) => !q || JSON.stringify(f).toLowerCase().includes(q));
  el.innerHTML =
    "<table><thead><tr><th>ID</th><th>Fonctionnalité</th><th>B1 Nominal</th><th>B2 Cycle de vie</th><th>B3 Validation</th><th>B4 Sécurité</th><th>B5 Résilience</th><th>B6 Workspaces Hybrides</th><th>Statut</th></tr></thead><tbody>" +
    rows
      .map(
        (f) =>
          "<tr><td><code>" + f.id + "</code></td><td><strong>" + (f.feature || f.name || "") + "</strong></td><td>" +
          (f.branches.B1_nominal || "") + "</td><td>" + (f.branches.B2_edit_delete || "") + "</td><td>" +
          (f.branches.B3_validation_unicode || "") + "</td><td>" + (f.branches.B4_rbac_isolation || "") + "</td><td>" +
          (f.branches.B5_resilience || "") + "</td><td>" + (f.branches.B6_workspaces_hybrides || "") + '</td><td><span class="badge">' + f.status + "</span></td></tr>",
      )
      .join("") +
    "</tbody></table>";
}

document.querySelectorAll(".filters .btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".filters .btn").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    currentFilter = btn.dataset.filter;
    renderCatalog();
  });
});
searchEl.addEventListener("input", renderCatalog);
matrixSearchEl.addEventListener("input", renderMatrix);

function initComparator() {
  const pairs = DATA.comparePairs || [];
  if (!pairs.length) return;
  const sec = document.getElementById("compare-section");
  const tabs = document.getElementById("compare-tabs");
  const beforeImg = document.getElementById("compare-before");
  const afterImg = document.getElementById("compare-after");
  const afterWrap = document.getElementById("compare-after-wrap");
  const divider = document.getElementById("compare-divider");
  const beforeLbl = document.getElementById("compare-before-lbl");
  const afterLbl = document.getElementById("compare-after-lbl");
  const range = document.getElementById("compare-range");
  sec.style.display = "block";

  const setSplit = (pct) => {
    const clamped = Math.max(0, Math.min(100, Number(pct)));
    afterWrap.style.clipPath = "inset(0 0 0 " + clamped + "%)";
    divider.style.left = clamped + "%";
  };

  let activePair = pairs[0].id;
  const renderTabs = () => {
    tabs.innerHTML = pairs
      .map(
        (p) =>
          '<button type="button" class="btn ' +
          (p.id === activePair ? "active" : "") +
          '" data-pair="' +
          p.id +
          '">' +
          p.title +
          "</button>",
      )
      .join("");
    tabs.querySelectorAll(".btn").forEach((btn) => {
      btn.addEventListener("click", () => selectPair(btn.dataset.pair));
    });
  };
  const selectPair = (id) => {
    const p = pairs.find((x) => x.id === id) || pairs[0];
    activePair = p.id;
    beforeImg.src = "./" + p.beforeSrc;
    afterImg.src = "./" + p.afterSrc;
    beforeLbl.textContent = p.beforeLabel;
    afterLbl.textContent = p.afterLabel;
    range.value = "50";
    setSplit(50);
    renderTabs();
  };
  range.addEventListener("input", () => setSplit(range.value));
  selectPair(activePair);
}

initComparator();
renderMatrix();
selectItem(activeSlug);
</script>
</body>
</html>
`;
  writeFileSync(join(DEMO_ROOT, "showcase.html"), html, "utf8");
  writeFileSync(join(DEMO_ROOT, "SHOWCASE.html"), html, "utf8");
}

function main() {
  if (!existsSync(DEMO_ROOT)) {
    throw new Error(`Demo root not found: ${DEMO_ROOT}`);
  }
  const demos = collectDemos();

  const master = buildCinemaReel(demos, {
    key: "__master__",
    prefix: "00-ai-guard-master-showcase",
    badge: "MASTER REEL 42ch",
    title: "ai-guard — Master Product Showcase 2026 (42 Chapitres · Crossfade 1080p AAC 48 kHz)",
    description:
      "Bande-annonce complète des 42 capacités phares d’ai-guard : Mandat 86 (Blocage de site bout-en-bout via web-egress-mediator réel 403→200→403 + Kill-Switch B≠D + RES-011/012, Stockage Centralisé MySQL 8.4 TLS/mTLS owned & trigger étranger fail-closed vs SQLite Store15 Ed25519, Tous les Clients IA Claude/Codex/Unleash/Inférence Interne & 3 Moteurs Jev Réels, Tour Complet 5 Déploiements OSS/Docker/Podman Rootless/K8s DEV/QA HA GAP=0 & G09/G10), Suite M80 7 Vues Accès Réseau, Clôture M75 Opus 5.5 + Astra 6.3, et Boucle Complète M58 Vagues 1 à 5.",
    thumb: "59-m86-live-site-blocking-manual-egress-real-worker-allow-revoke-and-res012/thumbnail.png",
    writeYoutubeDesc: true,
    segments: [
      { slug: "59-m86-live-site-blocking-manual-egress-real-worker-allow-revoke-and-res012", start: 1, dur: 9, label: "NOUVEAU M86 — Blocage de Site Prouvé (Egress Manuel, web-egress-mediator 403→200→403, Kill-Switch B≠D & RES-011/012)", labelEn: "NEW M86 — End-to-End Site Blocking (Manual Egress, Real web-egress-mediator 403→200→403, Kill-Switch B≠D & RES-011/012)" },
      { slug: "60-m86-mysql84-centralized-tls-mtls-owned-vs-sqlite-store15-live", start: 1, dur: 9, label: "NOUVEAU M86 — MySQL 8.4 Centralisé (TLS/mTLS Owned, Trigger Étranger Fail-Closed) vs SQLite Store15/16", labelEn: "NEW M86 — Centralized MySQL 8.4 (TLS/mTLS Owned, Foreign Trigger Fail-Closed) vs SQLite Store15/16" },
      { slug: "61-m86-all-ai-clients-claude-codex-unleash-ws-and-3-jev-engines-live", start: 1, dur: 9, label: "NOUVEAU M86 — Tous les Clients IA (Claude, Codex, Unleash Proxy UI, Inférence Interne) & 3 Moteurs Jev", labelEn: "NEW M86 — All AI Clients (Claude, Codex, Unleash Proxy UI, Internal Inference) & 3 Real Jev Engines" },
      { slug: "62-m86-full-deployments-oss-docker-podman-rootless-k8s-dev-qa-and-g09-g10", start: 1, dur: 9, label: "NOUVEAU M86 — 5 Déploiements Live (OSS, Docker, Podman Rootless, K8s DEV, K8s QA HA GAP=0) & G09/G10", labelEn: "NEW M86 — 5 Live Deployments (OSS, Docker, Podman Rootless, K8s DEV, K8s QA HA GAP=0) & G09/G10" },
      { slug: "58-m80-egress-7-views-simulator-coverage-revocation-and-prec-pagination", start: 1, dur: 9, label: "M80 — 7 Vues Accès Réseau (egress_*), Simulateur SSRF, Couverture Honnête, Révocation Live & PREC-024", labelEn: "M80 — 7 Network Access Views (egress_*), SSRF Simulator, Honest Coverage, Live Revocation & PREC-024" },
      { slug: "57-m75-opus-astra-closure-v2-proxy-and-resilience", start: 1, dur: 9, label: "M75 — Clôture Opus 5.5 + Astra 6.3 : Proxy HMAC v2, Stockage Exact, RBAC OPUS-030 & Kill-Switch", labelEn: "M75 — Opus 5.5 + Astra 6.3 Closure: Canonical v2 HMAC Proxy, Exact Storage, OPUS-030 RBAC & Kill-Switch" },
      { slug: "56-m74-owned-session-launch-send-instruction-simulator-handoff-and-journal-pagination", start: 1, dur: 8, label: "M74 — Passerelle Simulateur → Egress, Pagination Curseur Store15 (>105) & Charte Sombre OVPT §0", labelEn: "M74 — Simulator → Egress Handoff, Store15 Cursor Pagination (>105) & OVPT §0 Dark Palette" },
      { slug: "53-m58-live-audit-outage-fail-closed-and-emergency-revocation-recovery", start: 1, dur: 9, label: "M58 V5 — Panne d’Audit Live (503), Révocation d’Urgence (audit:unavailable) & Top-Layer UX-16/17", labelEn: "M58 W5 — Live Audit Outage (503), Emergency Revocation (audit:unavailable) & Top-Layer UX-16/17" },
      { slug: "54-m58-live-real-egress-connect-proxy-tcp-ssrf-bypass-and-revocation", start: 1, dur: 8, label: "NOUVEAU M58 V5 — Relais HTTP Isolé (http-relay), Matrice CONNECT/Authority/Witness & Révocation 2 Sessions", labelEn: "NEW M58 W5 — Isolated http-relay, CONNECT/Authority/Witness Matrix & Dual-Session Egress Revocation" },
      { slug: "55-m58-live-owned-broker-full3-workspace-export-and-audit-retention-backup", start: 1, dur: 8, label: "NOUVEAU M58 V5 — Broker IPC, Export Filtré, audit-retention/backup & BUG-SIGKILL-03/04 + BACKUP-01", labelEn: "NEW M58 W5 — Broker IPC, Filtered Export, audit-retention/backup & BUG-SIGKILL-03/04 + BACKUP-01" },
      { slug: "50-m58-live-ed25519-signed-checkpoints-tamper-and-macos-seatbelt-local-pro", start: 1, dur: 8, label: "M58 V4 — Checkpoints Signés Ed25519 (Tamper Refusé) & Seatbelt macOS (local-pro)", labelEn: "M58 W4 — Live Ed25519 Signed Checkpoints (Tamper Refused) & macOS Seatbelt (local-pro)" },
      { slug: "51-m58-live-multi-tenant-a-vs-b-isolation-cross-tenant-403-and-ux13-14-15", start: 1, dur: 9, label: "NOUVEAU M58 V4 — Isolation Live Bi-Tenant (Astérive A vs Béryl B · 403) & Stress 9 Vues UX-13/14/15", labelEn: "NEW M58 W4 — Live Dual-Tenant Isolation (Astérive A vs Béryl B · 403) & 9-View Stress UX-13/14/15" },
      { slug: "52-m58-live-chaos-32thread-m55-adversarial-fd-exhaustion-and-aifm-atomic-open", start: 1, dur: 8, label: "NOUVEAU M58 V4 — Chaos 32-Threads M55 (500 SSRF / 200 JCS), FD Exhaustion & BUG-SIGKILL-02", labelEn: "NEW M58 W4 — 32-Thread Chaos M55 (500 SSRF / 200 JCS), FD Exhaustion & BUG-SIGKILL-02" },
      { slug: "47-m58-live-mysql84-tls-mtls-g06-qualification-and-owned-gateway", start: 1, dur: 8, label: "M58 V3 — Qualification Physique G06 MySQL 8.4.13 TLS/mTLS (4/4 Suites + 35 Tables) & UX-11", labelEn: "M58 W3 — Live G06 MySQL 8.4.13 TLS/mTLS Qualification (4/4 Suites + 35 Tables) & UX-11" },
      { slug: "48-m58-live-jev-typesafe-sigkill-crash-recovery-and-g10-100-burst", start: 1, dur: 9, label: "NOUVEAU M58 V3 — Jev Réel (TypeSafe), Crash Brutal SIGKILL, Rafale G10 100+1 & Refus Docker Bridge", labelEn: "NEW M58 W3 — Real TypeSafe Jev, Live SIGKILL Recovery, G10 100+1 Burst & Docker Bridge Refusal" },
      { slug: "49-m58-live-podman-confinement-network-none-ro-rootfs-and-9view-a11y", start: 1, dur: 9, label: "NOUVEAU M58 V3 — Confinement Noyau Podman (ro / --network none) & Audit WCAG 2.2 AA 9/9 Vues", labelEn: "NEW M58 W3 — Real Podman Kernel Confinement (ro / --network none) & 9-View WCAG 2.2 AA Audit" },
      { slug: "45-m58-live-oidc-pkce-groups-vs-affectation-and-deny-wins", start: 2, dur: 9, label: "M58 V2 — OIDC PKCE S256 Live (affectation sans groups), 0 Fuite C & Deny-Wins", labelEn: "M58 W2 — Live OIDC PKCE S256 (affectation w/o groups), 0 Leak C & Deny-Wins" },
      { slug: "46-m58-live-egress-connect-bypass-openai-optin-and-store15-tamper", start: 2, dur: 9, label: "NOUVEAU M58 V2 — OpenAI Opt-In SSRF, 18 CONNECT / 40 Authority, UX-07 & Tamper Store15 1 Octet", labelEn: "NEW M58 W2 — OpenAI Opt-In SSRF, 18 CONNECT / 40 Authority, UX-07 & Store15 1-Byte Tamper" },
      { slug: "42-m58-manual-egress-quotas-guardport-and-oidc-groups-vs-affectation", start: 2, dur: 9, label: "M58 — Egress 16 Règles Manuel, Quotas Workspace, GuardPort & OIDC groups/affectation", labelEn: "M58 — Manual 16-Rule Egress, Workspace Quotas, GuardPort & OIDC groups/affectation" },
      { slug: "43-m58-fluid-ephemeral-and-persistent-workspaces-ws-rh-vs-ws-rd-2-sessions", start: 1, dur: 10, label: "NOUVEAU M58 — Boucle 6 Étapes Éphémères & Ateliers Persistants RH vs R&D (2 Sessions + F5)", labelEn: "NEW M58 — 6-Stage Ephemeral & Persistent RH vs R&D Workspaces (2 Sessions + F5)" },
      { slug: "44-m58-surgical-killswitch-dual-live-proxy-sessions-b-cut-d-alive-checkpoints", start: 2, dur: 10, label: "NOUVEAU M58 — Kill-Switch Double Proxy WS Live (B Coupé 1008/403 · D Vivant · 3 Checkpoints)", labelEn: "NEW M58 — Surgical Kill-Switch Dual Live Proxy WS (B Cut 1008/403 · D Alive · 3 Checkpoints)" },
      { slug: "37-data-workspaces-scoping-badges-and-filters-across-4-views", start: 1, dur: 9, label: "Workspaces Métier (data_workspace_id) : Badges Lisibles & 4 Vues", labelEn: "Business Workspaces (data_workspace_id): Readable Badges & 4 Views" },
      { slug: "38-surgical-data-workspace-killswitch-b-cut-d-alive", start: 2, dur: 10, label: "Kill-Switch Chirurgical : Coupure B Instantanée, Workspace D 100 % Actif", labelEn: "Surgical Workspace Kill-Switch: B Cut Instantly, Sibling D 100% Alive" },
      { slug: "39-cross-workspace-zero-trust-proxy-403-and-guardport-v11-approvals", start: 1, dur: 9, label: "Proxy Zero-Trust 403 Inter-Workspace & Approbations GuardPort v1.1", labelEn: "Cross-Workspace Zero-Trust Proxy 403 & Scoped GuardPort v1.1 Approvals" },
      { slug: "32-onboarding-guided-wizard-et-first-5-minutes-zero-friction", start: 0, dur: 8, label: "Prise en main 5 minutes : Checklist 3 étapes & concordance build 0.0.1", labelEn: "5-Minute Onboarding: 3-Step Guide & 0.0.1 Build Concordance" },
      { slug: "01-local-opensource-overview", start: 0, dur: 8, label: "Mode local Open-Source autonome (Apache-2.0)", labelEn: "Standalone Open-Source Local Mode (Apache-2.0)" },
      { slug: "04-egress-control-and-simulator", start: 22, dur: 10, label: "Contrôle Egress manuel (16 règles), anti-SSRF & simulateur", labelEn: "Manual Egress Control (16 rules), anti-SSRF & simulator" },
      { slug: "33-action-simulator-live-decision-matrix-allow-review-deny", start: 2, dur: 9, label: "Simulateur d’Action Live : Cible légitime vs Blocage SSRF & IA Opt-In", labelEn: "Live Action Simulator: Legitimate Target vs SSRF Block & Opt-In AI" },
      { slug: "29-ai-assistant-optin-explain-and-safe-remediation-flow", start: 4, dur: 10, label: "Assistant IA Opt-In : détection SSRF & correctif validé (auto_applied=false)", labelEn: "Opt-In AI Assistant: SSRF detection & human-approved fix (auto_applied=false)" },
      { slug: "05-human-approval-and-jev", start: 2, dur: 9, label: "Approbation humaine GuardPort v1.1 & moteur Jev Réel", labelEn: "Human Approval GuardPort v1.1 & Real Jev Engine" },
      { slug: "28-guardport-v11-crypto-replay-tamper-et-approval-race", start: 3, dur: 10, label: "GuardPort v1.1 Cryptographique : forge & rejeu bloqués fail-closed", labelEn: "Cryptographic GuardPort v1.1: Forged & Replayed Approvals Blocked" },
      { slug: "06-live-kill-switch-and-revocation", start: 4, dur: 9, label: "Kill-Switch temps réel SSE & survie Cold-Restart", labelEn: "Real-Time SSE Kill-Switch & Cold-Restart Survival" },
      { slug: "12-interconnexion-aifm-mode2-ephemere-et-persistant", start: 18, dur: 10, label: "Sandboxes Éphémères 6 étapes (0 pod résiduel) & Workspace Unleash", labelEn: "6-Stage Ephemeral Sandboxes (0 residual pod) & Unleash Workspace" },
      { slug: "23-session-lifecycle-suspend-resume-pod2-et-quarantine", start: 2, dur: 9, label: "Mode 2 AIFM : Destruction Pod 1, Approbation & Reprise Pod 2 Vierge", labelEn: "AIFM Mode 2: Pod 1 Destruction, Approval & Fresh Pod 2 Resume" },
      { slug: "35-g10-100-durable-reservations-and-multi-tenant-quota-ceiling", start: 2, dur: 9, label: "Warm-Pool Durci gVisor & Plafonds G10 : Refus runc & Pierre Tombale", labelEn: "Hardened gVisor Warm-Pool & G10 Ceilings: runc Refusal & Tombstone" },
      { slug: "31-docker-persistent-workspace-multi-checkpoint-and-instant-kill", start: 2, dur: 9, label: "Workspace Persistant : 3 Checkpoints SHA-256, Ticket UI & Arrêt d’urgence", labelEn: "Persistent Workspace: 3 SHA-256 Checkpoints, UI Ticket & Emergency Stop" },
      { slug: "36-full-incident-response-detect-isolate-revoke-export-verify", start: 2, dur: 10, label: "Playbook Incident SOC : Détection, Snapshot Forensique & Arrêt d’urgence", labelEn: "SOC Incident Playbook: Detection, Forensic Snapshot & Emergency Stop" },
      { slug: "27-chaos-resilience-offline-recovery-et-zero-crash", start: 2, dur: 9, label: "Résilience Chaos : Coupure Réseau Offline, Reconnexion & Store15", labelEn: "Chaos Resilience: Real Offline Outage, Recovery & Store15 Integrity" },
      { slug: "34-broker-fleet-supervision-health-quotas-and-technical-proofs", start: 2, dur: 9, label: "Supervision Flotte & Brokers, Annuaire Nominatif & Quotas billable=false", labelEn: "Fleet & Brokers Supervision, Nominative Directory & Non-Billable Quotas" },
      { slug: "30-full-enterprise-admin-tour-360-audit-quotas-and-exports", start: 2, dur: 9, label: "Tour Exécutif 360° Obsidian EN : KPIs, Quotas & Intégrité Store15", labelEn: "360° Executive Tour (Obsidian EN): KPIs, Quotas & Store15 Integrity" },
      { slug: "17-adversarial-red-team-cross-tenant-ssrf-csrf-replay", start: 4, dur: 9, label: "Red-Team Live : isolation cross-tenant, SSRF IPv6, anti-CSWSH & rejeu", labelEn: "Live Red-Team: Cross-Tenant Isolation, IPv6 SSRF, anti-CSWSH & Replay" },
      { slug: "18-responsive-mobile-tablet-et-navigation-adaptive", start: 2, dur: 8, label: "Responsive Mobile 390px, Tablette 768px & Desktop 1080p", labelEn: "Responsive Mobile 390px, Tablet 768px & Desktop 1080p" },
    ],
  });

  const teaser = buildCinemaReel(demos, {
    key: "__teaser__",
    prefix: "00-ai-guard-30s-teaser",
    badge: "TEASER 30s",
    title: "Teaser Exécutif 30s — ai-guard 1080p",
    description:
      "Format court 30 secondes prêt keynote / réseaux sociaux : Egress Zéro-Trust, Assistant IA Opt-In, Kill-Switch SSE, Sandboxes 0 résidu, Cmd+K Obsidian & Red-Team.",
    thumb: "04-egress-control-and-simulator/thumbnail.png",
    xfadeDur: 0.25,
    segments: [
      { slug: "04-egress-control-and-simulator", start: 22, dur: 5.2, label: "Contrôle Egress Zéro-Trust & Anti-SSRF", labelEn: "Zero-Trust Egress Control & Anti-SSRF" },
      { slug: "29-ai-assistant-optin-explain-and-safe-remediation-flow", start: 6, dur: 5.2, label: "Assistant IA Opt-In (auto_applied=false)", labelEn: "Opt-In AI Assistant (auto_applied=false)" },
      { slug: "06-live-kill-switch-and-revocation", start: 4, dur: 5.2, label: "Kill-Switch Instantané SSE", labelEn: "Instant SSE Kill-Switch" },
      { slug: "23-session-lifecycle-suspend-resume-pod2-et-quarantine", start: 4, dur: 5.2, label: "Sandboxes Éphémères · 0 Pod Résiduel", labelEn: "Ephemeral Sandboxes · 0 Residual Pod" },
      { slug: "22-command-palette-keyboard-workflows-et-navigation-rapide", start: 2, dur: 5.2, label: "UX Clavier Cmd+K & Mode Sombre Obsidian", labelEn: "Cmd+K Keyboard UX & Obsidian Dark Mode" },
      { slug: "17-adversarial-red-team-cross-tenant-ssrf-csrf-replay", start: 4, dur: 5.2, label: "Défense Red-Team & Audit Ed25519", labelEn: "Red-Team Defense & Ed25519 Audit" },
    ],
  });

  const security = buildCinemaReel(demos, {
    key: "__security__",
    prefix: "00-ai-guard-security-deep-dive",
    badge: "CISO DEEP-DIVE 60s",
    title: "Sécurité CISO & Red-Team Deep-Dive (60s · 1080p)",
    description:
      "Condensé sécurité 60 secondes dédié aux RSSI/auditeurs : Anti-SSRF & IA Opt-In, GuardPort v1.1 Anti-Forge/Anti-Rejeu, Destruction Pod 1 → Pod 2 vierge, Isolation Boréal vs Astérive, Chaos Offline & Audit Store15.",
    thumb: "17-adversarial-red-team-cross-tenant-ssrf-csrf-replay/thumbnail.png",
    xfadeDur: 0.35,
    segments: [
      { slug: "46-m58-live-egress-connect-bypass-openai-optin-and-store15-tamper", start: 4, dur: 10.3, label: "1. OpenAI Opt-In SSRF (auto_applied=false), 18 CONNECT / 40 Authority & Tamper Store15 1 Octet", labelEn: "1. OpenAI Opt-In SSRF (auto_applied=false), 18 CONNECT / 40 Authority & Store15 1-Byte Tamper" },
      { slug: "28-guardport-v11-crypto-replay-tamper-et-approval-race", start: 4, dur: 10.3, label: "2. GuardPort v1.1 : Forge Prématurée & Rejeu Rejetés Fail-Closed", labelEn: "2. GuardPort v1.1: Forged & Replayed Approvals Denied Fail-Closed" },
      { slug: "23-session-lifecycle-suspend-resume-pod2-et-quarantine", start: 4, dur: 10.3, label: "3. Destruction Pod 1 pendant l’Attente Humaine → Pod 2 Vierge (0 Résidu)", labelEn: "3. Pod 1 Destroyed During Human Wait → Fresh Pod 2 (0 Residual)" },
      { slug: "26-multi-tenant-simultaneous-live-side-by-side-isolation", start: 2, dur: 10.3, label: "4. Cloisonnement Multi-Tenants Boréal vs Astérive & Store15 Indépendant", labelEn: "4. Multi-Tenant Isolation Boréal vs Astérive & Dedicated Store15" },
      { slug: "17-adversarial-red-team-cross-tenant-ssrf-csrf-replay", start: 5, dur: 10.3, label: "5. Red-Team Live : IPv6-Mapped SSRF, Anti-CSWSH & Escalade 403", labelEn: "5. Live Red-Team: IPv6-Mapped SSRF, Anti-CSWSH & 403 Escalation Block" },
      { slug: "27-chaos-resilience-offline-recovery-et-zero-crash", start: 4, dur: 10.3, label: "6. Chaos Coupure Réseau & Vérification Cryptographique Store15", labelEn: "6. Offline Chaos Recovery & Cryptographic Store15 Verification" },
    ],
  });

  const incidentArch = buildCinemaReel(demos, {
    key: "__incident_arch__",
    prefix: "00-ai-guard-incident-and-architecture-90s",
    badge: "SOC & ARCHI 90s",
    title: "Architecture Zero-Trust & Playbook Incident SOC (90s · 1080p)",
    description:
      "Parcours complet 90 secondes pour architectes et équipes SOC : Prise en main 5 min, Simulateur d’action SSRF, Flotte & Brokers, Warm-Pool gVisor G10, Playbook Incident SOC (snapshot forensique + arrêt d’urgence) et vérification cryptographique Store15.",
    thumb: "36-full-incident-response-detect-isolate-revoke-export-verify/thumbnail.png",
    xfadeDur: 0.35,
    segments: [
      { slug: "32-onboarding-guided-wizard-et-first-5-minutes-zero-friction", start: 0, dur: 10.3, label: "1. Prise en main 5 min : Concordance Build 0.0.1 & Checklist", labelEn: "1. 5-Min Onboarding: 0.0.1 Build Concordance & Checklist" },
      { slug: "33-action-simulator-live-decision-matrix-allow-review-deny", start: 2, dur: 10.3, label: "2. Simulateur d’Action Live : Cible légitime vs Blocage SSRF", labelEn: "2. Live Action Simulator: Legitimate Target vs SSRF Block" },
      { slug: "34-broker-fleet-supervision-health-quotas-and-technical-proofs", start: 2, dur: 10.3, label: "3. Supervision Unifiée Flotte, Brokers, Membres & Quotas", labelEn: "3. Unified Fleet, Brokers, Nominative Directory & Quotas" },
      { slug: "35-g10-100-durable-reservations-and-multi-tenant-quota-ceiling", start: 2, dur: 10.3, label: "4. Warm-Pool Durci gVisor G10 : Refus runc & Pierre Tombale", labelEn: "4. Hardened gVisor Warm-Pool G10: runc Refusal & Tombstone" },
      { slug: "31-docker-persistent-workspace-multi-checkpoint-and-instant-kill", start: 2, dur: 10.3, label: "5. Workspace Persistant : 3 Checkpoints SHA-256 & Ticket UI 60s", labelEn: "5. Persistent Workspace: 3 SHA-256 Checkpoints & 60s UI Ticket" },
      { slug: "36-full-incident-response-detect-isolate-revoke-export-verify", start: 1, dur: 10.3, label: "6. Détection SOC & Snapshot Forensique avant Coupure", labelEn: "6. SOC Detection & Pre-Cutoff Forensic Snapshot" },
      { slug: "36-full-incident-response-detect-isolate-revoke-export-verify", start: 14, dur: 10.3, label: "7. Isolement & Arrêt d’Urgence Immédiat (Preuve Préservée)", labelEn: "7. Isolation & Immediate Emergency Stop (Evidence Preserved)" },
      { slug: "28-guardport-v11-crypto-replay-tamper-et-approval-race", start: 4, dur: 10.3, label: "8. GuardPort v1.1 Anti-Forge & Consommation Unique", labelEn: "8. GuardPort v1.1 Anti-Forgery & Single-Use Consumption" },
      { slug: "30-full-enterprise-admin-tour-360-audit-quotas-and-exports", start: 12, dur: 10.3, label: "9. Vérification Cryptographique Store15 Intacte en Obsidian EN", labelEn: "9. Store15 Cryptographic Chain Verified Intact in Obsidian EN" },
    ],
  });

  const dataWorkspacesReel = buildCinemaReel(demos, {
    key: "__data_workspaces__",
    prefix: "00-ai-guard-data-workspaces-confinement-60s",
    badge: "CONFINEMENT M54/M58 60s",
    title: "Confinement Workspaces Métier M54/M58 (data_workspace_id · 60s · 1080p)",
    description:
      "Focus 60 secondes sur le confinement Workspaces métier (ovpt.workspaces.v1) : config Egress 16 règles manuelle & OIDC groups/affectation, boucle 6 étapes RH vs R&D above-the-fold (UX-01/02/03/06), Kill-Switch chirurgical double session Proxy WS live (B coupé 1008/403, D actif), refus 403 inter-workspace et 3 checkpoints SQLite/MySQL.",
    thumb: "44-m58-surgical-killswitch-dual-live-proxy-sessions-b-cut-d-alive-checkpoints/thumbnail.png",
    xfadeDur: 0.35,
    segments: [
      { slug: "42-m58-manual-egress-quotas-guardport-and-oidc-groups-vs-affectation", start: 2, dur: 10.3, label: "1. Config 16 Règles Egress Manuelle, Quotas Workspace & OIDC groups/affectation", labelEn: "1. Manual 16-Rule Egress, Workspace Quotas & OIDC groups/affectation" },
      { slug: "43-m58-fluid-ephemeral-and-persistent-workspaces-ws-rh-vs-ws-rd-2-sessions", start: 1, dur: 10.3, label: "2. Sandboxes Éphémères & Ateliers RH vs R&D Above-the-Fold (0 UUID brut)", labelEn: "2. Ephemeral & Persistent RH vs R&D Workspaces Above-the-Fold (0 Raw UUID)" },
      { slug: "43-m58-fluid-ephemeral-and-persistent-workspaces-ws-rh-vs-ws-rd-2-sessions", start: 15, dur: 10.3, label: "3. Approbation GuardPort Humanisée → Reprise Pod 2 → 0 Pod Résiduel F5", labelEn: "3. Humanized GuardPort Approval → Fresh Pod 2 Resume → 0 Residual Pod F5" },
      { slug: "44-m58-surgical-killswitch-dual-live-proxy-sessions-b-cut-d-alive-checkpoints", start: 1, dur: 10.3, label: "4. Kill-Switch Double Proxy WS Live : B & D Actifs → Coupure Chirurgicale B", labelEn: "4. Dual Live Proxy WS Kill-Switch: B & D Active → Surgical Cutoff on B" },
      { slug: "44-m58-surgical-killswitch-dual-live-proxy-sessions-b-cut-d-alive-checkpoints", start: 14, dur: 10.3, label: "5. Preuve Double Session : WS B Coupé (1008/403), D 100 % Actif + 3 Checkpoints", labelEn: "5. Dual-Session Proof: WS B Cut (1008/403), D 100% Alive + 3 Checkpoints" },
      { slug: "45-m58-live-oidc-pkce-groups-vs-affectation-and-deny-wins", start: 2, dur: 10.3, label: "6. OIDC PKCE S256 Live (affectation sans groups) : 0 Fuite Finance C & Deny-Wins JWT Vivant", labelEn: "6. Live OIDC PKCE S256 (affectation w/o groups): 0 Finance C Leak & Live JWT Deny-Wins" },
    ],
  });

  const reels = [master, dataWorkspacesReel, teaser, security, incidentArch].filter(Boolean);
  writeOfflineShowcaseHtml(demos, reels);
  console.log(
    `[generate-showcase] PASS — showcase.html + SHOWCASE.html v13 (${demos.length} demos) + ` +
      reels.map((r) => `${r.filename} (${r.durationSec}s, ${r.sizeKb} Kio, ${r.chapters.length} ch)`).join(" + "),
  );
}

main();

// Check reports emitted by TripleOracle.finalize before publishing a campaign.
export function requireDemoEvidence(slug, report, video = null, bytes = null) {
  const text = value => typeof value === "string" && value.trim().length > 0;
  const time = value => text(value) && Number.isFinite(Date.parse(value));
  const list = (items, count, valid) =>
    Array.isArray(items) && items.length === count && items.every(item => item && valid(item));
  const empty = items => Array.isArray(items) && items.length === 0;
  const mutation = m => text(m.method) && text(m.path) && Number.isInteger(m.status) && time(m.at);
  const probe = p => p.pass === true && text(p.name) && text(p.expected) && time(p.at) &&
    ["ui", "backend", "runtime", "partner", "audit"].includes(p.oracle) && Object.hasOwn(p, "observed");
  const view = v => v.pass === true && text(v.label) && text(v.screenshot) &&
    ["light", "dark"].includes(v.theme) && Number.isInteger(v.width) && v.width > 0 &&
    Number.isInteger(v.height) && v.height > 0 && v.overflow_x === false &&
    empty(v.raw_uuid_on_facade) && v.raw_json_on_facade === false &&
    v.stuck_spinners === 0 && empty(v.clipped_controls);

  const counts = report?.counts;
  const mp4 = report?.video_ffprobe;
  if (report?.schema_version !== "ovpt.quadruple-oracle.v2" || report.slug !== slug ||
      report.verdict !== "PASS" || !time(report.generated_at) || !text(report.log_source) ||
      !counts || counts.probes_failed !== 0 || counts.geometry_failed !== 0 ||
      !list(report.mutations, counts.ui_mutations, mutation) ||
      !list(report.probes, counts.probes, probe) || !list(report.geometry, counts.geometry_shots, view) ||
      counts.probes + counts.geometry_shots === 0) {
    throw new Error("Incomplete or failed demo report for " + slug);
  }

  // The producer checks > 10 s before rounding its duration to centiseconds.
  if (mp4?.pass !== true || mp4.file !== "demo.mp4" || mp4.width !== 1920 || mp4.height !== 1080 ||
      mp4.codec_name !== "h264" || mp4.pix_fmt !== "yuv420p" || mp4.audio_codec !== "aac" ||
      mp4.audio_sample_rate !== 48000 || typeof mp4.r_frame_rate !== "string" ||
      !Number.isSafeInteger(mp4.size_bytes) || mp4.size_bytes <= 10000 ||
      !Number.isFinite(mp4.duration_sec) || mp4.duration_sec < 10) {
    throw new Error("Incomplete video observations for " + slug);
  }
  if (video && (bytes !== mp4.size_bytes || video.width !== mp4.width || video.height !== mp4.height ||
      video.codec !== mp4.codec_name || video.pixFmt !== mp4.pix_fmt ||
      video.audioCodec !== mp4.audio_codec || video.audioSampleRate !== mp4.audio_sample_rate ||
      !(video.duration > 10) || Number(video.duration.toFixed(2)) !== mp4.duration_sec)) {
    throw new Error("Video observations do not match " + slug);
  }
  return report;
}

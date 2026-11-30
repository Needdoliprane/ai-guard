export function formatDate(value: unknown, full = false): string {
  if (typeof value !== "string" || !Number.isFinite(Date.parse(value)))
    return "Inconnu";
  return new Intl.DateTimeFormat(
    "fr-FR",
    full
      ? { dateStyle: "medium", timeStyle: "medium" }
      : { hour: "2-digit", minute: "2-digit", second: "2-digit" },
  ).format(new Date(value));
}

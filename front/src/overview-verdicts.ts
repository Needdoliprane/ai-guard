import type { VerdictData } from "./components/charts/VerdictDistributionChart.tsx";
import type { GuardTelemetry } from "./guard-telemetry-model.ts";
import type { HumanSummary } from "./summary-model.ts";

export function overviewVerdicts(
  period: string, summary: HumanSummary | null, telemetry: GuardTelemetry | null,
): VerdictData | null {
  if (telemetry?.window === period) {
    const { allow, deny, require_approval } = telemetry.verdicts;
    return { allow, deny, requireApproval: require_approval };
  }
  const section = summary?.sections.decisions;
  if (summary?.period.window !== period || section?.status !== "ready" || !section.data.complete) return null;
  const { allow, deny, review } = section.data.by_outcome;
  return { allow: Number(allow), deny: Number(deny), review: Number(review), requireApproval: 0 };
}

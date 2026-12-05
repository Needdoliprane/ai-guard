// The dedicated test peer reads a valid TURN and exits before sending its ACK.
// Inspect only the nominative conversation projection and its matching dashboard row.
import { setTimeout as delay } from "node:timers/promises";

function requireFact(condition, code) {
  if (!condition) throw new Error(code);
}

export async function assertUncertainDelivery({ page, operationId, refresh, capture }) {
  requireFact(/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(operationId), "UNKNOWN_MESSAGE_OPERATION");
  let newSubmissions = 0;
  const countSend = request => {
    if (request.method() === "POST" && new URL(request.url()).pathname === "/api/v1/human/owned/sessions/messages") newSubmissions++;
  };
  page.on("request", countSend);
  try {
    const row = page.locator(`[data-conversation-message="${operationId}"]`);
    const uncertain = row.locator('[data-delivery-state="delivery_uncertain"]');
    const deadline = Date.now() + 60000;
    let message, channel;
    let sharedReferenceSeen = false;
    do {
      channel = await refresh();
      message = channel.messages?.find(item => item.operation_id === operationId);
      const written = message?.steps.find(step => step.state === "transmitted");
      const uncertainStep = message?.steps.find(step => step.state === "delivery_uncertain");
      if (channel.status === "closed" && written && uncertainStep) {
        if (uncertainStep.audit_seq > written.audit_seq) break;
        sharedReferenceSeen ||= uncertainStep.audit_seq === written.audit_seq;
      }
      await delay(800);
    } while (Date.now() < deadline);
    requireFact(channel.status === "closed" && message && message.input_epoch > 0, "NO_CLOSED_UNCERTAIN_LINK");
    requireFact(channel.messages.length === 1 && !channel.messages_truncated, "UNEXPECTED_MESSAGE_IN_FRESH_SESSION");
    const steps = message.steps.map(step => ({ state: step.state, audit_seq: step.audit_seq }));
    const stages = steps.map(step => step.state);
    requireFact(stages.join(",") === "queued,emission_authorized,transmitted,delivery_uncertain", "UNEXPECTED_EXIT_BEFORE_ACK_TIMELINE");
    requireFact(steps.every((step, index) => Number.isSafeInteger(step.audit_seq) &&
      (index === 0 || step.audit_seq > steps[index - 1].audit_seq)), "UNCERTAIN_RECEIPTS_OUT_OF_ORDER");
    await uncertain.waitFor({ state: "visible" });
    requireFact(await row.locator("[data-delivery-state]").evaluateAll(nodes => nodes.map(n => n.dataset.deliveryState).join(",")) === stages.join(","),
      "UNCERTAIN_DOM_AND_RECEIPTS_DIFFER");
    requireFact(await row.getByText(/Le worker a pu recevoir cette consigne/).isVisible(), "DELIVERY_CAVEAT_MISSING");
    const reread = page.getByRole("button", { name: "Relire le canal" });
    requireFact(await reread.isVisible() && !await page.locator('[data-focus-key="sm-send"]').isVisible(), "CLOSED_LINK_ACTIONS_UNAVAILABLE");
    const after = await refresh();
    const retained = after.messages?.find(item => item.operation_id === operationId);
    requireFact(after.status === "closed" && after.messages?.length === 1 && !after.messages_truncated &&
      retained?.input_epoch === message.input_epoch && retained.steps.length === steps.length &&
      retained.steps.every((step, i) => step.state === steps[i].state && step.audit_seq === steps[i].audit_seq), "UNCERTAIN_RECEIPT_CHANGED_ON_REREAD");
    await capture(page, "livraison-incertaine", uncertain);
    requireFact(newSubmissions === 0, "UNREQUESTED_SECOND_SUBMISSION");
    return { operation_id: operationId, input_epoch: message.input_epoch, stages, steps,
      shared_reference_seen_before_distinct_audit: sharedReferenceSeen,
      closed_reason: retained.closed_reason ?? after.closed_reason, resend_available: false, submissions_during_reread: newSubmissions };
  } finally { page.off("request", countSend); }
}

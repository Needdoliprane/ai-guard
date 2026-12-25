export interface SseMessage {
  event: string;
  data: string;
  id: string;
  retry: number | undefined;
}

export function createSseParser(
  onMessage: (message: SseMessage) => void,
  maxBytes = 2 * 1024 * 1024,
) {
  let buffer = "";
  let data: string[] = [];
  let event = "";
  let id = "";
  let retry: number | undefined;
  let size = 0;
  let first = true;
  let afterCR = false;
  function line(value: string) {
    if (value === "") {
      if (data.length)
        onMessage({
          event: event || "message",
          data: data.join("\n"),
          id,
          retry,
        });
      data = [];
      event = "";
      retry = undefined;
      size = 0;
      return;
    }
    if (value.startsWith(":")) return;
    const colon = value.indexOf(":");
    const field = colon < 0 ? value : value.slice(0, colon);
    let content = colon < 0 ? "" : value.slice(colon + 1);
    if (content.startsWith(" ")) content = content.slice(1);
    if (field === "data") {
      data.push(content);
      size += content.length;
    }
    if (field === "event") event = content;
    if (field === "id" && !content.includes("\0")) id = content;
    if (field === "retry" && /^\d+$/.test(content)) retry = Number(content);
  }
  return {
    feed(chunk: string) {
      if (!chunk) return;
      if (first) {
        chunk = chunk.replace(/^\uFEFF/, "");
        first = false;
      }
      // CR already completed the line. Consume only a following LF split across chunks.
      if (afterCR && chunk[0] === "\n") chunk = chunk.slice(1);
      afterCR = false;
      buffer += chunk;
      let start = 0;
      for (let index = 0; index < buffer.length; index++) {
        const char = buffer[index];
        if (char !== "\r" && char !== "\n") continue;
        afterCR = char === "\r" && index === buffer.length - 1;
        line(buffer.slice(start, index));
        if (char === "\r" && buffer[index + 1] === "\n") index++;
        start = index + 1;
        if (size > maxBytes)
          throw new Error("Événement temps réel trop volumineux.");
      }
      buffer = buffer.slice(start);
      // Only a data field extends the payload. Bound other pending lines independently.
      const pending = buffer.endsWith("\r") ? buffer.slice(0, -1) : buffer;
      const length = pending.startsWith("data:")
        ? size + pending.length - (pending[5] === " " ? 6 : 5)
        : "data:".startsWith(pending) ? 0 : pending.length;
      if (length > maxBytes)
        throw new Error("Événement temps réel trop volumineux.");
    },
  };
}

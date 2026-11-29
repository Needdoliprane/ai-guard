import assert from "node:assert/strict";
import { test } from "node:test";
import { createSseParser } from "../src/sse.ts";

test("reconstitue un événement coupé au milieu des champs et de CRLF", () => {
  const messages = [];
  const parser = createSseParser((message) => messages.push(message));
  parser.feed(": maintien\r\nevent: au");
  parser.feed("dit\r");
  parser.feed("\nid: 42\r\ndata: première ligne\r\ndata: seconde ligne\r");
  assert.equal(messages.length, 0);
  parser.feed("\n\r");
  parser.feed("\n");
  assert.deepEqual(messages, [
    {
      event: "audit",
      data: "première ligne\nseconde ligne",
      id: "42",
      retry: undefined,
    },
  ]);
});

test("ignore les commentaires, les événements incomplets et les identifiants NUL", () => {
  const messages = [];
  const parser = createSseParser((message) => messages.push(message));
  parser.feed("\uFEFF: commentaire\n\nid: 7\ndata: un\n\n");
  parser.feed("id: invalide\0\ndata: deux\n\nretry: 1500\ndata: trois\n\n");
  parser.feed("data: incomplet");
  assert.deepEqual(
    messages.map(({ id, data, retry }) => ({ id, data, retry })),
    [
      { id: "7", data: "un", retry: undefined },
      { id: "7", data: "deux", retry: undefined },
      { id: "7", data: "trois", retry: 1500 },
    ],
  );
});

test("refuse un message dont la taille dépasse la limite pour borner la mémoire", () => {
  const parser = createSseParser(() => {}, 64);
  assert.throws(() => parser.feed(`data: ${"a".repeat(65)}`), /volumineux/i);
});

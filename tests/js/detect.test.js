const test = require("node:test");
const assert = require("node:assert/strict");
const { DETECT_CHARS, detectSample } = require("../../assets/view.js");

test("the detection sample is 4096 characters", () => {
  assert.equal(DETECT_CHARS, 4096);
});

test("a text of at most 4096 characters comes back unchanged", () => {
  for (const text of ["", "x", "a".repeat(4096)]) {
    assert.equal(detectSample(text), text);
  }
});

test("a long text cuts back to its last line break when that is late enough", () => {
  const text = ("x".repeat(39) + "\n").repeat(200);
  const sample = detectSample(text);
  assert.ok(text.startsWith(sample));
  assert.equal(sample.endsWith("\n"), true);
  assert.ok(sample.length >= 2049 && sample.length <= 4096, String(sample.length));
});

test("one long line gives exactly its first 4096 characters", () => {
  const text = "a".repeat(10000);
  assert.equal(detectSample(text), text.slice(0, 4096));
});

test("a line break at index 10 followed by one long line gives the first 4096 characters", () => {
  const text = "a".repeat(10) + "\n" + "b".repeat(5000);
  assert.equal(detectSample(text), text.slice(0, 4096));
});

test("the last line break at index 2048 cuts there, and at index 2047 it does not", () => {
  const late = "a".repeat(2048) + "\n" + "b".repeat(4000);
  assert.equal(detectSample(late), late.slice(0, 2049));
  assert.equal(detectSample(late).endsWith("\n"), true);
  const early = "a".repeat(2047) + "\n" + "b".repeat(4000);
  assert.equal(detectSample(early), early.slice(0, 4096));
});

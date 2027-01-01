const test = require("node:test");
const assert = require("node:assert/strict");
const { expiresIn, serverNow } = require("../../assets/view.js");
const { openPaste } = require("./stub-page.js");

const NOW = 1798761600; // 2027-01-01T00:00:00Z
const NOW_HTTP = "Fri, 01 Jan 2027 00:00:00 GMT";
const MIN = 60;
const HOUR = 3600;
const DAY = 86400;
const GRAMMAR = /^(expired|expires in (under a minute|[1-9][0-9]* (min|h|d)))$/;

test("each unit", () => {
  assert.equal(expiresIn(NOW + 6 * DAY, NOW), "expires in 6 d");
  assert.equal(expiresIn(NOW + 3 * HOUR, NOW), "expires in 3 h");
  assert.equal(expiresIn(NOW + 12 * MIN, NOW), "expires in 12 min");
  assert.equal(expiresIn(NOW + 30, NOW), "expires in under a minute");
});

test("minutes up to 119, hours from 120 minutes", () => {
  assert.equal(expiresIn(NOW + 119 * MIN, NOW), "expires in 119 min");
  assert.equal(expiresIn(NOW + 120 * MIN - 1, NOW), "expires in 119 min");
  assert.equal(expiresIn(NOW + 120 * MIN, NOW), "expires in 2 h");
});

test("hours up to 47, days from 48 hours", () => {
  assert.equal(expiresIn(NOW + 47 * HOUR, NOW), "expires in 47 h");
  assert.equal(expiresIn(NOW + 48 * HOUR - 1, NOW), "expires in 47 h");
  assert.equal(expiresIn(NOW + 48 * HOUR, NOW), "expires in 2 d");
});

test("under a minute up to 59 seconds", () => {
  assert.equal(expiresIn(NOW + 1, NOW), "expires in under a minute");
  assert.equal(expiresIn(NOW + 59, NOW), "expires in under a minute");
  assert.equal(expiresIn(NOW + 60, NOW), "expires in 1 min");
});

test("rounds down, so it never shows more time than is left", () => {
  assert.equal(expiresIn(NOW + 7 * DAY - 1, NOW), "expires in 6 d");
  assert.equal(expiresIn(NOW + 3 * HOUR - 1, NOW), "expires in 2 h");
  assert.equal(expiresIn(NOW + 10 * MIN - 1, NOW), "expires in 9 min");
  assert.equal(expiresIn(NOW + 30 * DAY, NOW), "expires in 30 d");
});

test("an expiry now or in the past says expired", () => {
  for (const at of [NOW, NOW - 1, NOW - 400 * DAY, 0, -1]) {
    assert.equal(expiresIn(at, NOW), "expired", String(at));
  }
});

test("the digits of a header count as seconds", () => {
  assert.equal(expiresIn(String(NOW + 6 * DAY), NOW), "expires in 6 d");
  assert.equal(expiresIn(String(NOW + 6 * DAY), String(NOW)), "expires in 6 d");
});

test("input that is not a number gives an empty text", () => {
  const bad = [
    null,
    undefined,
    "",
    " ",
    "abc",
    "12abc",
    " 1798761600",
    "1798761600 ",
    "1e9",
    "0x10",
    "-5",
    "+5",
    "1.5",
    "1234567890123456",
    NaN,
    Infinity,
    -Infinity,
    1.5,
    2 ** 53,
    {},
    [],
    true,
  ];
  for (const v of bad) {
    assert.equal(expiresIn(v, NOW), "", `expiresAt ${String(v)}`);
    assert.equal(expiresIn(NOW + 3 * DAY, v), "", `now ${String(v)}`);
  }
});

test("header text never reaches the output", () => {
  for (const v of [`${NOW + DAY}<img src=x onerror=alert(1)>`, "<b>1</b>"]) {
    assert.equal(expiresIn(v, NOW), "", v);
  }
  for (let left = -2 * DAY; left <= 40 * DAY; left += 997) {
    assert.match(expiresIn(NOW + left, NOW), GRAMMAR, String(left));
  }
});

test("now comes from the Date header, whatever the local clock says", () => {
  const yearAgoMs = (NOW - 365 * DAY) * 1000;
  assert.equal(serverNow(NOW_HTTP, yearAgoMs), NOW);
  assert.equal(serverNow("Fri, 01 Jan 2027 00:00:59 GMT", yearAgoMs), NOW + 59);
});

test("without a readable Date header, now is the local clock", () => {
  for (const h of [null, undefined, "", "not a date"]) {
    assert.equal(serverNow(h, NOW * 1000 + 999), NOW, String(h));
  }
});

async function statusBar(headers, localMs) {
  const { elements } = await openPaste({ body: "a\nb\n", headers, search: "?lang=plain", localMs });
  return elements.facts.textContent;
}

test("the status bar shows the expiry after the line count", async () => {
  const text = await statusBar(
    { "X-Scrip-Expires": String(NOW + 6 * DAY), Date: NOW_HTTP },
    (NOW - 365 * DAY) * 1000,
  );
  assert.equal(text, "4 B · 2 lines · expires in 6 d");
});

test("without a Date header the status bar counts from the local clock", async () => {
  const text = await statusBar({ "X-Scrip-Expires": String(NOW + 3 * HOUR) }, NOW * 1000);
  assert.equal(text, "4 B · 2 lines · expires in 3 h");
});

test("without a usable X-Scrip-Expires the part is left out", async () => {
  for (const headers of [{ Date: NOW_HTTP }, { "X-Scrip-Expires": "soon<b>", Date: NOW_HTTP }]) {
    assert.equal(await statusBar(headers, NOW * 1000), "4 B · 2 lines", JSON.stringify(headers));
  }
});

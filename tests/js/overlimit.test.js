const test = require("node:test");
const assert = require("node:assert/strict");
const { openPaste } = require("./stub-page.js");

// One line over the limit for line numbers: render returns early and the
// paste stays one block of text.
const OVER = "ok\n".repeat(25001);

test("past the line limit a saved no-wrap setting holds", async () => {
  const { elements } = await openPaste({ body: OVER, saved: { "scrip-wrap": "off" } });
  assert.equal(elements.c.className, "hljs nowrap");
  assert.equal(elements.wraptoggle.classList.contains("off"), true);
  assert.equal(elements.linestoggle.hidden, true);
  assert.equal(elements.langpick.hidden, true);
});

test("past the line limit w still switches wrapping", async () => {
  const page = await openPaste({ body: OVER, saved: { "scrip-wrap": "off" } });
  page.press("w");
  assert.equal(page.elements.c.className, "hljs");
  assert.equal(page.storage.get("scrip-wrap"), "on");
  page.press("w");
  assert.equal(page.elements.c.className, "hljs nowrap");
  assert.equal(page.storage.get("scrip-wrap"), "off");
});

test("past the line limit l changes nothing while its button is hidden", async () => {
  for (const saved of [{}, { "scrip-lines": "on" }, { "scrip-lines": "off" }]) {
    const page = await openPaste({ body: OVER, saved });
    for (const n of [1, 2]) {
      page.press("l");
      const what = `${JSON.stringify(saved)}, press ${n}`;
      assert.equal(page.elements.c.className, "hljs", what);
      assert.equal(page.storage.get("scrip-lines"), saved["scrip-lines"], what);
    }
  }
});

test("on a small paste l still switches the line numbers", async () => {
  const page = await openPaste({ body: "a\nb\n", search: "?lang=plain" });
  assert.equal(page.elements.linestoggle.hidden, false);
  assert.equal(page.elements.c.classList.contains("lines"), true);
  page.press("l");
  assert.equal(page.elements.c.classList.contains("lines"), false);
  assert.equal(page.storage.get("scrip-lines"), "off");
  page.press("l");
  assert.equal(page.elements.c.classList.contains("lines"), true);
  assert.equal(page.storage.get("scrip-lines"), "on");
});

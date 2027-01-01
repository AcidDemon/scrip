const test = require("node:test");
const assert = require("node:assert/strict");
const { openPaste } = require("./stub-page.js");

const open = (saved = {}) => openPaste({ body: "a\nb\n", search: "?lang=plain", saved });

// aria-pressed must agree with the button's look and with the paste.
function assertShown(page, { lines, wrap }, what = "") {
  const { linestoggle, wraptoggle, c } = page.elements;
  assert.equal(linestoggle.ariaPressed, String(lines), `${what} line numbers aria-pressed`);
  assert.equal(linestoggle.classList.contains("off"), !lines, `${what} line numbers button`);
  assert.equal(c.classList.contains("lines"), lines, `${what} line numbers in the paste`);
  assert.equal(wraptoggle.ariaPressed, String(wrap), `${what} soft wrap aria-pressed`);
  assert.equal(wraptoggle.classList.contains("off"), !wrap, `${what} soft wrap button`);
  assert.equal(c.classList.contains("nowrap"), !wrap, `${what} soft wrap in the paste`);
}

test("on load both buttons say they are on", async () => {
  assertShown(await open(), { lines: true, wrap: true });
});

test("a setting saved in localStorage shows on load", async () => {
  const cases = [
    [{ "scrip-lines": "off" }, { lines: false, wrap: true }],
    [{ "scrip-wrap": "off" }, { lines: true, wrap: false }],
    [{ "scrip-lines": "off", "scrip-wrap": "off" }, { lines: false, wrap: false }],
    [{ "scrip-lines": "on", "scrip-wrap": "on" }, { lines: true, wrap: true }],
  ];
  for (const [saved, want] of cases) {
    assertShown(await open(saved), want, JSON.stringify(saved));
  }
});

test("a saved value other than off loads as on", async () => {
  for (const v of ["", "OFF", "false", "0", " off", "<b>off</b>"]) {
    const page = await open({ "scrip-lines": v, "scrip-wrap": v });
    assertShown(page, { lines: true, wrap: true }, JSON.stringify(v));
  }
});

test("a click on either button switches what it says", async () => {
  const page = await open();
  page.elements.wraptoggle.click();
  assertShown(page, { lines: true, wrap: false }, "wrap clicked");
  page.elements.linestoggle.click();
  assertShown(page, { lines: false, wrap: false }, "lines clicked");
  page.elements.wraptoggle.click();
  assertShown(page, { lines: false, wrap: true }, "wrap clicked again");
  page.elements.linestoggle.click();
  assertShown(page, { lines: true, wrap: true }, "lines clicked again");
});

test("w and l switch what the buttons say", async () => {
  const page = await open({ "scrip-lines": "off", "scrip-wrap": "off" });
  page.press("w");
  assertShown(page, { lines: false, wrap: true }, "w");
  page.press("l");
  assertShown(page, { lines: true, wrap: true }, "l");
  page.press("w");
  page.press("l");
  assertShown(page, { lines: false, wrap: false }, "w and l again");
});

test("a choice made on one load shows on the next", async () => {
  const first = await open();
  first.press("w");
  first.press("l");
  assertShown(await open(Object.fromEntries(first.storage)), { lines: false, wrap: false });
});

test("past the line limit soft wrap still says whether it is on", async () => {
  const page = await openPaste({ body: "ok\n".repeat(25001), saved: { "scrip-wrap": "off" } });
  const { c, linestoggle, wraptoggle } = page.elements;
  assert.equal(linestoggle.hidden, true);
  assert.equal(wraptoggle.ariaPressed, "false");
  page.press("w");
  assert.equal(wraptoggle.ariaPressed, "true");
  assert.equal(wraptoggle.classList.contains("off"), false);
  assert.equal(c.classList.contains("nowrap"), false);
});

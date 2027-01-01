const test = require("node:test");
const assert = require("node:assert/strict");
const { pageText, drawsNothing } = require("../../assets/view.js");
const { openPaste } = require("./stub-page.js");

const E = "\x1b";

function rows(page) {
  return page.elements.c.children.filter((el) => el.classList && el.classList.contains("line"));
}

test("pageText drops carriage returns and changes nothing else", () => {
  assert.equal(pageText(""), "");
  assert.equal(pageText("a\nb\n"), "a\nb\n");
  assert.equal(pageText("a\r\nb\r\n"), "a\nb\n");
  assert.equal(pageText("a\r\r\nb"), "a\nb");
  assert.equal(pageText("a\rb"), "ab");
  assert.equal(pageText("\r"), "");
  assert.equal(pageText("a\fb\tc\vd\u2028e"), "a\fb\tc\vd\u2028e");
});

test("drawsNothing is true only for empty text and form feeds", () => {
  for (const text of ["", "\f", "\f\f"]) {
    assert.equal(drawsNothing(text), true, JSON.stringify(text));
  }
  for (const text of [" ", "\t", "\v", "a", "\fa", "\n", "\u0085", "\u2028"]) {
    assert.equal(drawsNothing(text), false, JSON.stringify(text));
  }
});

test("a small paste with CR and form feeds keeps one row per line under plain", async () => {
  const body = "a\r\r\nb\rc\r\n\f\n\n";
  const page = await openPaste({ body, search: "?lang=plain" });
  assert.equal(
    page.elements.c.innerHTML,
    '<span class="line">a</span><span class="line">bc</span><span class="line">\f\n</span><span class="line">\n</span>',
  );
  assert.equal(page.elements.facts.textContent, "12 B · 4 lines");
  page.press("y");
  assert.deepEqual(page.copied, [body]);
  page.press("d");
  assert.equal(page.downloads.length, 1);
  assert.equal(await page.downloads[0].text(), body);
});

test("the highlighter gets the same paste without carriage returns", async () => {
  const body = "a\r\r\nb\rc\r\n\f\n\n";
  const page = await openPaste({ body });
  assert.equal(page.highlighted.length, 1);
  assert.equal(page.highlighted[0].includes("\r"), false);
});

test("over the highlight limits the rows drop CR and keep form-feed rows", async () => {
  const body = "x".repeat(131072) + "\r\nmid\rline\r\n\f\r\n\r\r\nend\r\n";
  const page = await openPaste({ body });
  assert.deepEqual(
    rows(page).slice(1).map((row) => row.textContent),
    ["midline", "\f\n", "\n", "end"],
  );
  page.press("y");
  assert.deepEqual(page.copied, [body]);
});

test("a paste ending in a line feed then carriage returns keeps its last row", async () => {
  const body = "a\nb\n\r";
  for (const search of ["", "?lang=plain"]) {
    const page = await openPaste({ body, search });
    assert.equal(
      page.elements.c.innerHTML,
      '<span class="line">a</span><span class="line">b</span><span class="line">\n</span>',
    );
    assert.equal(page.elements.facts.textContent, "5 B · 3 lines");
  }
});

test("a paste with escape sequences has no CR in the page after c", async () => {
  const body = `${E}[31mred\rline${E}[0m\r\n\f\r\nlast\r\n`;
  const page = await openPaste({ body });
  page.press("c");
  assert.equal(page.elements.c.innerHTML.includes("\r"), false);
  page.press("y");
  assert.deepEqual(page.copied, ["red\rline\r\n\f\r\nlast\r\n"]);
});

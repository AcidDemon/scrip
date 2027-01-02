const test = require("node:test");
const assert = require("node:assert/strict");
const { loadErrorText } = require("../../assets/view.js");
const { openPaste } = require("./stub-page.js");

const BURNED =
  "This paste was deleted on the server when you opened it. " +
  "Copy or download it now. A reload shows nothing.";
const IDLE =
  "This upload ended on a timeout, not when the sender closed the " +
  "connection, so it may be incomplete. With netcat, -N or -q1 closes it.";
const READ_ALREADY =
  "paste not found. It may have expired or been deleted, or it was already read.";
const CUT =
  "the paste was deleted on the server when you opened it, but its " +
  "text did not arrive. A reload shows nothing.";
const NOW = 1798761600; // 2027-01-01T00:00:00Z

const settle = () => new Promise((resolve) => setImmediate(resolve));

const openBurn = (options = {}) =>
  openPaste({ body: "secret\n", headers: { "X-Scrip-Burn": "1" }, burn: true, ...options });

// What the reader's click does: the button's click listener, then the
// fetch it starts and the render after it.
async function clickRead(page) {
  page.elements.burnread.click();
  await settle();
}

test("the page of a burn paste fetches nothing before the click", async () => {
  const page = await openBurn();
  await settle();
  assert.deepEqual(page.fetches, []);
  assert.equal(page.elements.burnread.hidden, false, "the button is shown");
  assert.equal(page.body.dataset.burn, "", "the bar waits");
  assert.equal(page.elements.rawlink.hidden, true);
  assert.equal(page.elements.rawlink.href, undefined, "no raw link");
});

test("the page of a burn paste starts its highlight worker with the read, not before", async () => {
  const page = await openBurn();
  await settle();
  assert.deepEqual(page.workers, []);
  await clickRead(page);
  assert.equal(page.workers.length, 1);
  assert.deepEqual(page.fetches, [{ method: "POST", url: "/raw/abc" }]);
});

test("no key acts before the paste is shown", async () => {
  const page = await openBurn();
  for (const key of ["y", "r", "d", "w", "l", "c"]) page.press(key);
  await settle();
  assert.deepEqual(page.fetches, []);
  assert.deepEqual(page.opened, []);
  assert.deepEqual(page.copied, []);
  assert.deepEqual(page.downloads, []);
  assert.equal(page.storage.size, 0, "w and l saved nothing");
});

test("the click reads the paste once, with POST", async () => {
  const page = await openBurn();
  page.elements.burnread.click();
  assert.equal(page.elements.c.textContent, "loading…");
  page.elements.burnread.click();
  await settle();
  page.elements.burnread.click();
  await settle();
  assert.deepEqual(page.fetches, [{ method: "POST", url: "/raw/abc" }]);
});

test("the paste shows as any paste does, with the notice above it", async () => {
  const page = await openBurn({ body: "fn main() {}\nlet x = 1;\n" });
  await clickRead(page);
  const { c, incomplete, facts } = page.elements;
  // The stub keeps the markup wrapLines writes, one block per line.
  assert.equal(c.innerHTML, '<span class="line">fn main() {}</span><span class="line">let x = 1;</span>');
  assert.deepEqual(page.highlighted, ["fn main() {}\nlet x = 1;\n"], "highlighted");
  assert.equal(incomplete.textContent, BURNED);
  assert.equal(incomplete.hidden, false);
  assert.equal(page.body.dataset.burn, undefined, "the bar is back");
  assert.equal(facts.textContent, "24 B · 2 lines");
});

test("after the read copy and download work, and raw stays off", async () => {
  const page = await openBurn();
  await clickRead(page);
  page.press("y");
  page.press("d");
  page.press("r");
  await settle();
  assert.deepEqual(page.copied, ["secret\n"]);
  assert.equal(page.downloads.length, 1);
  assert.equal(await page.downloads[0].text(), "secret\n");
  assert.deepEqual(page.opened, []);
  assert.equal(page.elements.rawlink.hidden, true);
  assert.equal(page.elements.rawlink.href, undefined);
  assert.deepEqual(page.fetches, [{ method: "POST", url: "/raw/abc" }]);
});

test("the notice shows only when the server says the read deleted the paste", async () => {
  for (const value of [null, "0", "true", "11", "1, 1", "yes"]) {
    const headers = value === null ? {} : { "X-Scrip-Burn": value };
    const page = await openBurn({ headers });
    await clickRead(page);
    assert.equal(page.elements.incomplete.textContent, "", String(value));
    assert.equal(page.elements.c.innerHTML, '<span class="line">secret</span>', String(value));
  }
});

test("a burned paste shows no expiry, a paste that was not burned does", async () => {
  const expiry = { "X-Scrip-Expires": String(NOW + 6 * 86400), Date: "Fri, 01 Jan 2027 00:00:00 GMT" };
  const burned = await openBurn({ headers: { "X-Scrip-Burn": "1", ...expiry } });
  await clickRead(burned);
  assert.equal(burned.elements.facts.textContent, "7 B · 1 lines");
  const kept = await openBurn({ headers: expiry });
  await clickRead(kept);
  assert.equal(kept.elements.facts.textContent, "7 B · 1 lines · expires in 6 d");
});

test("a burn read that a timeout ended shows both notices, the burn one first", async () => {
  const page = await openBurn({ headers: { "X-Scrip-Burn": "1", "X-Scrip-Incomplete": "idle" } });
  await clickRead(page);
  assert.equal(page.elements.incomplete.textContent, BURNED + "\n" + IDLE);
});

test("a 404 says the paste may have been read already", async () => {
  const page = await openBurn({ status: 404 });
  await clickRead(page);
  assert.equal(page.elements.c.textContent, READ_ALREADY);
  assert.equal(page.body.dataset.burn, "", "the bar stays away");
  assert.equal(page.elements.incomplete, undefined, "no notice was written");
  page.press("y");
  page.press("d");
  page.press("r");
  await settle();
  assert.deepEqual(page.copied, []);
  assert.deepEqual(page.downloads, []);
  assert.deepEqual(page.opened, []);
  assert.deepEqual(page.fetches, [{ method: "POST", url: "/raw/abc" }]);
});

test("other failures keep their own text", async () => {
  for (const status of [403, 429, 500, 503]) {
    const page = await openBurn({ status });
    await clickRead(page);
    assert.equal(page.elements.c.textContent, loadErrorText(status), String(status));
  }
});

test("a burn paste with escape sequences opens in colour", async () => {
  const page = await openBurn({ body: "\x1b[31mred\x1b[0m plain\n" });
  await clickRead(page);
  const { c, ansitoggle } = page.elements;
  assert.equal(ansitoggle.hidden, false);
  assert.equal(ansitoggle.ariaPressed, "true");
  const [row] = c.querySelectorAll(".line");
  assert.equal(row.textContent, "red plain");
  assert.equal(row.children[0].className, "ansi-fg-1");
  page.press("y");
  await settle();
  assert.deepEqual(page.copied, ["red plain\n"]);
});

test("a normal paste is fetched at once with GET and keeps r and the raw link", async () => {
  const page = await openPaste({ body: "plain\n" });
  assert.deepEqual(page.fetches, [{ method: "GET", url: "/raw/abc" }]);
  assert.equal(page.elements.rawlink.href, "/raw/abc");
  assert.equal(page.elements.rawlink.hidden, false);
  page.press("r");
  assert.deepEqual(page.opened, ["/raw/abc"]);
});

test("with burn only the text for a 404 changes", () => {
  assert.equal(loadErrorText(404, true), READ_ALREADY);
  assert.equal(loadErrorText("404", true), READ_ALREADY);
  assert.equal(loadErrorText(404), "paste not found. It may have expired or been deleted.");
  for (const status of [403, 429, 500, 502, 503, 504, 418, NaN, undefined, "<b>"]) {
    assert.equal(loadErrorText(status, true), loadErrorText(status), String(status));
  }
  for (const burn of [1, "true", "1", {}, false]) {
    assert.equal(loadErrorText(404, burn), loadErrorText(404), String(burn));
  }
});

test("the script hides the bar until the paste is shown", async () => {
  const page = await openBurn();
  assert.equal(page.elements.bar.hidden, true, "while the page waits");
  await clickRead(page);
  assert.equal(page.elements.bar.hidden, false, "with the paste");
  const gone = await openBurn({ status: 404 });
  await clickRead(gone);
  assert.equal(gone.elements.bar.hidden, true, "after a 404");
});

test("a burn read whose body breaks off says the paste is gone, with no notice and the bar hidden", async () => {
  const page = await openBurn({ bodyFails: true });
  await clickRead(page);
  assert.equal(page.elements.c.textContent, CUT);
  assert.notEqual(page.elements.c.textContent, loadErrorText(), "not the text for an unreachable server");
  const note = page.elements.incomplete;
  assert.equal(note === undefined || note.hidden, true, "no notice is shown");
  assert.doesNotMatch(note ? note.textContent : "", /Copy or download it now/);
  assert.equal(page.elements.bar.hidden, true);
  assert.equal(page.body.dataset.burn, "", "the bar stays away");
});

test("a normal paste shows the notice of an incomplete upload with its text", async () => {
  const headers = { "X-Scrip-Incomplete": "idle" };
  const page = await openPaste({ body: "cut\n", headers });
  assert.equal(page.elements.incomplete.textContent, IDLE);
  assert.equal(page.elements.incomplete.hidden, false);
  const broken = await openPaste({ body: "cut\n", headers, bodyFails: true });
  assert.equal(broken.elements.c.textContent, loadErrorText());
  const note = broken.elements.incomplete;
  assert.equal(note === undefined || note.hidden, true, "no notice is shown");
});

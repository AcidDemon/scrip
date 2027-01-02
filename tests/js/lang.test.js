const test = require("node:test");
const assert = require("node:assert/strict");
const { pickerLang, LANGS_REST } = require("../../assets/view.js");
const { openPaste } = require("./stub-page.js");

const BODY = "package main\n\nfunc main() {}\n";
const GO =
  '<span class="hljs-keyword">package</span> main\n\n' +
  '<span class="hljs-keyword">func</span> <span class="hljs-title function_">main</span>() {}\n';

const last = (list) => list[list.length - 1];
const worker = (page) => last(page.workers);
const ready = (page) => worker(page).post({ ready: true });
const answer = (page, fields) => worker(page).post({ id: last(worker(page).jobs).id, ...fields });
const open = (options = {}) => openPaste({ body: BODY, worker: "manual", clock: true, ...options });

test("the picker shows the last language class it offers, else plain", () => {
  const cases = [
    ["language-js hljs language-javascript", "javascript"],
    ["language-sh hljs language-bash lines nowrap", "bash"],
    ["language-html hljs language-xml", "xml"],
    ["language-toml hljs language-ini", "toml"],
    ["language-log hljs", "log"],
    ["hljs language-python", "python"],
    ["language-rust hljs lines", "rust"],
    ["hljs language-ini", "plain"],
    ["hljs", "plain"],
    ["", "plain"],
    ["language-plain hljs", "plain"],
    ["language- hljs", "plain"],
    ["Language-rust hljs", "plain"],
    ["language-rust-x hljs", "plain"],
  ];
  for (const [className, want] of cases) {
    assert.equal(pickerLang(className), want, JSON.stringify(className));
  }
});

test("the picker is never given a name it does not offer", () => {
  const offered = new Set(["plain", ...LANGS_REST]);
  const parts = ["hljs", "lines", "nowrap", "language-", "language-js", "language-ini", "language-sh",
    "language-__proto__", "language-constructor", "language-toString", "language-plain",
    ...LANGS_REST.map((name) => `language-${name}`)];
  let seed = 7;
  const next = (n) => {
    seed = (seed * 1103515245 + 12345) % 2147483648;
    return seed % n;
  };
  for (let i = 0; i < 2000; i++) {
    const names = Array.from({ length: next(5) }, () => parts[next(parts.length)]);
    const className = names.join(" ");
    assert.ok(offered.has(pickerLang(className)), JSON.stringify(className));
  }
});

test("a short name in the link shows its full name once the worker answers", async () => {
  // link, the name the worker found, picker before the answer, after it
  const cases = [
    ["?lang=js", "javascript", "plain", "javascript"],
    ["?lang=sh", "bash", "plain", "bash"],
    ["?lang=html", "xml", "plain", "xml"],
    ["?lang=toml", "ini", "toml", "toml"],
    ["?lang=log", "log", "log", "log"],
  ];
  for (const [search, found, before, after] of cases) {
    const page = await open({ search });
    ready(page);
    assert.equal(page.elements.langpick.value, before, search);
    answer(page, { named: true, lang: found, html: GO });
    assert.equal(page.elements.langpick.value, after, search);
  }
});

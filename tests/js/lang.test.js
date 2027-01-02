const test = require("node:test");
const assert = require("node:assert/strict");
const { startLang, pickerLang, LANGS_REST } = require("../../assets/view.js");
const { openPaste } = require("./stub-page.js");

const BODY = "package main\n\nfunc main() {}\n";
const GO =
  '<span class="hljs-keyword">package</span> main\n\n' +
  '<span class="hljs-keyword">func</span> <span class="hljs-title function_">main</span>() {}\n';

const settle = () => new Promise((resolve) => setImmediate(resolve));
const last = (list) => list[list.length - 1];
const worker = (page) => last(page.workers);
const ready = (page) => worker(page).post({ ready: true });
const answer = (page, fields) => worker(page).post({ id: last(worker(page).jobs).id, ...fields });
const jobLangs = (page) => page.workers.flatMap((w) => w.jobs.map((job) => job.lang));
const open = (options = {}) => openPaste({ body: BODY, worker: "manual", clock: true, ...options });
const hinted = (name, options = {}) => open({ headers: { "X-Scrip-Lang": name }, ...options });

test("the link's language comes first, then the uploader's, then the guess", () => {
  // link (?lang=), hint (X-Scrip-Lang), the language the job asks for
  const cases = [
    ["rust", "go", "rust"],
    ["rust", null, "rust"],
    ["plain", "go", "plain"],
    ["js", "go", "js"],
    [null, "go", "go"],
    ["", "go", "go"],
    [null, "plain", "plain"],
    [null, null, null],
    ["", null, null],
    [null, "", null],
    ["", "", null],
  ];
  for (const [link, hint, want] of cases) {
    assert.equal(startLang(link, hint), want, `${link} ${hint}`);
  }
});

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

test("a paste with the uploader's language and no ?lang= posts a job in that language", async () => {
  const page = await hinted("go");
  ready(page);
  assert.deepEqual(worker(page).jobs, [{ id: 1, text: BODY, lang: "go", sample: BODY }]);
  assert.equal(page.elements.c.className, "language-go hljs lines");
  assert.equal(page.elements.langpick.value, "go");
  answer(page, { named: true, lang: "go", html: GO });
  assert.equal(page.elements.c.className, "language-go hljs lines");
  assert.equal(page.elements.langpick.value, "go");
});

test("the reader's ?lang= beats the uploader's language, and an empty one does not", async () => {
  const link = await hinted("go", { search: "?lang=rust" });
  ready(link);
  assert.deepEqual(jobLangs(link), ["rust"]);
  assert.equal(link.elements.langpick.value, "rust");

  const empty = await hinted("go", { search: "?lang=" });
  ready(empty);
  assert.deepEqual(jobLangs(empty), ["go"]);
});

test("the uploader's plain shows plain rows with no job", async () => {
  const page = await hinted("plain");
  ready(page);
  assert.deepEqual(jobLangs(page), []);
  assert.equal(page.elements.c.className, "hljs lines");
  assert.equal(page.elements.langpick.value, "plain");
  assert.deepEqual(
    page.elements.c.children.map((row) => row.textContent),
    ["package main", "\n", "func main() {}"],
  );
});

test("without the header the worker guesses, as before", async () => {
  const page = await open();
  ready(page);
  assert.deepEqual(jobLangs(page), [null]);
  answer(page, { named: false, lang: "go", html: GO });
  assert.equal(page.elements.c.className, "hljs language-go lines");
  assert.equal(page.elements.langpick.value, "go");
});

test("the picker can still change the uploader's language", async () => {
  const page = await hinted("go");
  ready(page);
  answer(page, { named: true, lang: "go", html: GO });
  page.elements.langpick.value = "python";
  page.elements.langpick.dispatch("change");
  assert.deepEqual(jobLangs(page), ["go", "python"]);
  assert.equal(page.elements.c.className, "language-python hljs lines");
  assert.equal(page.elements.langpick.value, "python");
});

test("the read that burns a paste brings its language too", async () => {
  const page = await hinted("go", {
    headers: { "X-Scrip-Lang": "go", "X-Scrip-Burn": "1" },
    burn: true,
  });
  page.elements.burnread.click();
  await settle();
  ready(page);
  assert.deepEqual(page.fetches, [{ method: "POST", url: "/raw/abc" }]);
  assert.deepEqual(jobLangs(page), ["go"]);
  assert.equal(page.elements.langpick.value, "go");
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

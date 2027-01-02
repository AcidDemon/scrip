const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { safeMarkup, lineMarkup, HL_LIMIT_MS, HL_WAIT_MS } = require("../../assets/view.js");
const { openPaste } = require("./stub-page.js");

const ROOT = path.join(__dirname, "../..");
const read = (file) => fs.readFileSync(path.join(ROOT, file), "utf8");

// highlight.js with the two grammars of our own, loaded as the worker loads them.
function loadHljs() {
  const context = {};
  vm.createContext(context);
  for (const file of ["highlight.min.js", "nix.min.js", "log.js"]) {
    vm.runInContext(read(path.join("assets", file)), context);
  }
  return context.hljs;
}
const hljs = loadHljs();

test("the limits are 2 s for a pass and 150 ms before plain rows", () => {
  assert.equal(HL_LIMIT_MS, 2000);
  assert.equal(HL_WAIT_MS, 150);
});

test("safeMarkup passes what highlight.js writes for Rust, JavaScript and XML", () => {
  const cases = [
    ["src/http.rs", "rust"],
    ["assets/view.js", "javascript"],
    ["assets/index.html", "xml"],
  ];
  for (const [file, language] of cases) {
    const html = hljs.highlight(read(file), { language, ignoreIllegals: true }).value;
    assert.match(html, /<span class="hljs-/, file);
    assert.equal(safeMarkup(html), true, file);
  }
});

test("safeMarkup refuses any other tag, attribute, quote, case or reference", () => {
  const bad = [
    "<img src=x onerror=alert(1)>",
    "<script>",
    '<span onclick="x">',
    '<span class="a" id="b">',
    "<span class='a'>",
    '<span class="A">',
    '<SPAN class="a">',
    '<span class="a"x>',
    '<a href="#">',
    "<!--",
    "<",
    "&",
    "&nbsp;",
    "&#60;",
  ];
  for (const piece of bad) {
    assert.equal(safeMarkup(piece), false, piece);
    assert.equal(safeMarkup(`ok <span class="hljs-string">"x"</span> ${piece} ok`), false, `inside: ${piece}`);
  }
  for (const value of [undefined, null, 42, {}, ["<b>"]]) {
    assert.equal(safeMarkup(value), false, String(value));
  }
});

test("safeMarkup passes an empty string and text with >, \" and '", () => {
  assert.equal(safeMarkup(""), true);
  assert.equal(safeMarkup(`if a > b { say("it's") }`), true);
  assert.equal(safeMarkup("&amp; &lt; &gt; &quot; &#x27;"), true);
  assert.equal(safeMarkup('<span class="hljs-title function_ invoke__">x</span><span class="">y</span>'), true);
});

test("safeMarkup reads 2 MB of spans without throwing", () => {
  const unit = '<span class="hljs-keyword">x</span>';
  const big = unit.repeat(Math.ceil((2 * 1024 * 1024) / unit.length));
  assert.ok(big.length >= 2 * 1024 * 1024);
  assert.equal(safeMarkup(big), true);
  assert.equal(safeMarkup(big + "<b>"), false);
});

test("lineMarkup makes a row per line, a newline in an empty row, and no row for a trailing line break", () => {
  assert.equal(
    lineMarkup("a\n\nb\n"),
    '<span class="line">a</span><span class="line">\n</span><span class="line">b</span>',
  );
  assert.equal(lineMarkup("a\nb"), '<span class="line">a</span><span class="line">b</span>');
  assert.equal(lineMarkup(""), '<span class="line">\n</span>');
  assert.equal(lineMarkup("\f\n"), '<span class="line">\f\n</span>');
  // a paste that goes on after its last line feed with carriage returns only
  assert.equal(lineMarkup("a\n", true), '<span class="line">a</span><span class="line">\n</span>');
});

test("lineMarkup closes a span that runs over three lines at each row's end and opens it again", () => {
  const html = hljs.highlight("/* one\ntwo\nthree */\nint x;\n", { language: "cpp", ignoreIllegals: true }).value;
  assert.equal(html, '<span class="hljs-comment">/* one\ntwo\nthree */</span>\n<span class="hljs-type">int</span> x;\n');
  assert.equal(
    lineMarkup(html),
    '<span class="line"><span class="hljs-comment">/* one</span></span>' +
      '<span class="line"><span class="hljs-comment">two</span></span>' +
      '<span class="line"><span class="hljs-comment">three */</span></span>' +
      '<span class="line"><span class="hljs-type">int</span> x;</span>',
  );
  assert.equal(
    lineMarkup('<span class="a">x<span class="b">y\nz</span>w</span>'),
    '<span class="line"><span class="a">x<span class="b">y</span></span></span>' +
      '<span class="line"><span class="a"><span class="b">z</span>w</span></span>',
  );
});

test("lineMarkup of a whole file keeps its lines, and its rows stay safe", () => {
  const text = read("src/http.rs");
  const rows = lineMarkup(hljs.highlight(text, { language: "rust", ignoreIllegals: true }).value);
  assert.equal(rows.split('<span class="line">').length - 1, text.replace(/\n$/, "").split("\n").length);
  assert.equal(safeMarkup(rows), true);
});

test("view.js never touches highlight.js and writes markup in one place; the page loads no grammar", () => {
  const view = read("assets/view.js");
  // "hljs" stays as the class of the paste; no code reads the hljs object.
  assert.doesNotMatch(view, /\bhljs\s*[.[(]|\.\s*hljs\b|typeof hljs/);
  assert.equal(view.split("innerHTML").length - 1, 1);
  const page = read("assets/view.html");
  assert.doesNotMatch(page, /hl\.js|nix\.js|log\.js/);
});

// The page, with a worker the test drives and timers that run on tick().
const BODY = "fn main() {\n    let x = 1;\n}\n";
const LINES = ["fn main() {", "    let x = 1;", "}"];
const RUST =
  '<span class="hljs-keyword">fn</span> <span class="hljs-title function_">main</span>() {\n' +
  '    <span class="hljs-keyword">let</span> <span class="hljs-variable">x</span> = ' +
  '<span class="hljs-number">1</span>;\n}\n';
const FACTS = `${Buffer.byteLength(BODY)} B · 3 lines`;
const SLOW = "highlighting off, it took longer than 2 s";
const NONE = "highlighting off, not available in this browser";

const open = (options = {}) => openPaste({ body: BODY, worker: "manual", clock: true, ...options });
const last = (list) => list[list.length - 1];
const worker = (page) => last(page.workers);
const ready = (page) => worker(page).post({ ready: true });
const answer = (page, fields) => worker(page).post({ id: last(worker(page).jobs).id, ...fields });
const pick = (page, name) => {
  page.elements.langpick.value = name;
  page.elements.langpick.dispatch("change");
};
const rows = (page) => page.elements.c.children.filter((el) => el.classList && el.classList.contains("line"));
const texts = (page) => rows(page).map((row) => row.textContent);
const spans = (page) => rows(page).flatMap((row) => row.children.filter((el) => el.classList));

test("the worker starts with the page, in the theme's tagged folder, and gets the job when it is ready", async () => {
  const page = await open({ body: "a\r\nb\n", search: "?lang=rust" });
  assert.equal(page.workers.length, 1);
  assert.equal(worker(page).url, "/assets/0123456789abcdef/hlworker.js");
  assert.deepEqual(worker(page).jobs, [], "nothing before ready");
  ready(page);
  assert.deepEqual(worker(page).jobs, [{ id: 1, text: "a\nb\n", lang: "rust", sample: "a\nb\n" }]);
});

test("the job's sample is the start of the text, as detectSample cuts it", async () => {
  const body = "word ".repeat(2000) + "\n";
  const page = await open({ body });
  ready(page);
  const job = worker(page).jobs[0];
  assert.equal(job.lang, null);
  assert.equal(job.text, body);
  assert.equal(job.sample, body.slice(0, 4096));
});

test("?lang=plain starts no worker; a paste over the limits or in colour sends no job", async () => {
  const plain = await open({ search: "?lang=plain" });
  assert.equal(plain.workers.length, 0);
  assert.deepEqual(texts(plain), LINES);
  for (const body of ["x".repeat(128 * 1024 + 1), "ok\n".repeat(20001), "\x1b[31mred\x1b[0m\n"]) {
    const page = await open({ body });
    ready(page);
    assert.deepEqual(worker(page).jobs, [], JSON.stringify(body.slice(0, 12)));
  }
});

test("for 150 ms the page keeps what it shows, then draws plain rows with the language the link named", async () => {
  const page = await open({ search: "?lang=cpp" });
  ready(page);
  const { c, langpick } = page.elements;
  assert.equal(c.className, "language-cpp hljs lines");
  assert.equal(langpick.value, "cpp");
  page.tick(149);
  assert.deepEqual(rows(page), []);
  page.tick(1);
  assert.deepEqual(texts(page), LINES);
  assert.deepEqual(spans(page), []);
  assert.equal(c.className, "language-cpp hljs lines");
});

test("an answer inside 150 ms is drawn once", async () => {
  const page = await open();
  ready(page);
  page.tick(100);
  answer(page, { named: false, lang: "rust", html: RUST });
  const first = rows(page)[0];
  page.tick(5000);
  assert.equal(rows(page)[0], first, "not built again");
  assert.equal(page.elements.c.innerHTML, lineMarkup(RUST));
  assert.deepEqual(texts(page), LINES);
  assert.equal(page.elements.facts.textContent, FACTS);
});

test("a worker that is ready late gets the 150 ms from then on; plain rows do not wait for it", async () => {
  const late = await open();
  late.tick(100);
  ready(late);
  late.tick(149);
  assert.deepEqual(rows(late), [], "the wait starts again with the job");
  late.tick(1);
  assert.deepEqual(texts(late), LINES);

  const slow = await open();
  slow.tick(150);
  assert.deepEqual(worker(slow).jobs, []);
  assert.deepEqual(texts(slow), LINES, "plain rows while the worker still loads");
  ready(slow);
  answer(slow, { named: false, lang: "rust", html: RUST });
  assert.equal(slow.elements.c.innerHTML, lineMarkup(RUST));
});

test("the classes are the ones highlight.js left, and the picker shows the last one it offers", async () => {
  // link, answer, classes before the answer, classes after it, picker
  const cases = [
    ["?lang=toml", { named: true, lang: "ini" }, "language-toml hljs", "language-toml hljs language-ini", "toml"],
    ["?lang=rust", { named: true, lang: "rust" }, "language-rust hljs", "language-rust hljs", "rust"],
    ["?lang=js", { named: true, lang: "javascript" }, "hljs", "language-js hljs language-javascript", "javascript"],
    ["", { named: false, lang: "rust" }, "hljs", "hljs language-rust", "rust"],
    ["?lang=nosuch", { named: false, lang: "python" }, "hljs", "hljs language-python", "python"],
    ['?lang=x%22%3E%3Cimg', { named: false, lang: "python" }, "hljs", "hljs language-python", "python"],
  ];
  for (const [search, reply, before, after, picked] of cases) {
    const page = await open({ search });
    ready(page);
    assert.equal(page.elements.c.className, `${before} lines`, search);
    answer(page, { ...reply, html: RUST });
    assert.equal(page.elements.c.className, `${after} lines`, search);
    assert.equal(page.elements.langpick.value, picked, search);
  }
});

test("nothing detected: plain rows without spans, class hljs, picker on plain", async () => {
  const page = await open();
  ready(page);
  answer(page, { named: false, lang: null });
  assert.deepEqual(texts(page), LINES);
  assert.deepEqual(spans(page), []);
  assert.equal(page.elements.c.className, "hljs lines");
  assert.equal(page.elements.langpick.value, "plain");
  assert.equal(page.elements.facts.textContent, FACTS);
});

test("a change in the picker keeps the old rows until the new ones replace them", async () => {
  const page = await open();
  ready(page);
  answer(page, { named: false, lang: "rust", html: RUST });
  const old = rows(page);
  pick(page, "javascript");
  assert.equal(page.elements.langpick.value, "javascript");
  page.tick(100);
  assert.deepEqual(rows(page), old);
  answer(page, { named: true, lang: "javascript", html: "fn main() {\n    let x = 1;\n}\n" });
  assert.deepEqual(texts(page), LINES);
  assert.deepEqual(spans(page), []);
  assert.equal(page.elements.c.className, "language-javascript hljs lines");
});

test("the page takes only the answer to the job it sent last, and uses an idle worker again", async () => {
  const page = await open();
  ready(page);
  answer(page, { named: false, lang: "rust", html: RUST });
  pick(page, "python");
  assert.equal(page.workers.length, 1);
  assert.deepEqual(worker(page).jobs.map((job) => [job.id, job.lang]), [[1, null], [2, "python"]]);
  const shown = page.elements.c.innerHTML;
  worker(page).post({ id: 1, named: false, lang: "rust", html: '<span class="hljs-keyword">late</span>\n' });
  assert.equal(page.elements.c.innerHTML, shown, "the answer to the first job changes nothing");
  answer(page, { named: true, lang: "python", html: "py\n" });
  assert.deepEqual(texts(page), ["py"]);
});

test("a new job while one runs stops that worker and starts another", async () => {
  const page = await open();
  const first = worker(page);
  ready(page);
  pick(page, "go");
  assert.equal(first.terminated, true);
  assert.equal(page.workers.length, 2);
  assert.deepEqual(worker(page).jobs, [], "the new worker is not ready yet");
  ready(page);
  assert.deepEqual(worker(page).jobs.map((job) => [job.id, job.lang]), [[2, "go"]]);
});

test("a job that replaces one still waiting for the worker keeps that worker", async () => {
  const page = await open();
  pick(page, "go");
  assert.equal(page.workers.length, 1);
  assert.equal(worker(page).terminated, false);
  ready(page);
  assert.deepEqual(worker(page).jobs.map((job) => [job.id, job.lang]), [[2, "go"]]);
});

test("after 2 s the page stops the worker, keeps the plain rows and says so; the picker still works", async () => {
  const page = await open({ search: "?lang=cpp" });
  const slow = worker(page);
  ready(page);
  page.tick(1999);
  assert.equal(slow.terminated, false);
  assert.equal(page.elements.facts.textContent, FACTS);
  page.tick(1);
  assert.equal(slow.terminated, true);
  assert.equal(page.elements.facts.textContent, `${FACTS} · ${SLOW}`);
  assert.deepEqual(texts(page), LINES);
  assert.deepEqual(spans(page), []);
  assert.equal(page.elements.langpick.value, "cpp");

  pick(page, "plain");
  assert.equal(page.elements.facts.textContent, FACTS);
  assert.equal(page.workers.length, 1, "plain needs no worker");
  pick(page, "python");
  assert.equal(page.workers.length, 2, "a stopped worker is not used again");
  ready(page);
  answer(page, { named: true, lang: "python", html: RUST });
  assert.equal(page.elements.facts.textContent, FACTS);
  assert.notDeepEqual(spans(page), []);
});

test("the 2 s run from the moment a ready worker has the job", async () => {
  const page = await open();
  page.tick(1800);
  assert.deepEqual(texts(page), LINES, "plain rows while the worker loads");
  ready(page);
  page.tick(1999);
  assert.equal(page.elements.facts.textContent, FACTS);
  page.tick(1);
  assert.equal(page.elements.facts.textContent, `${FACTS} · ${SLOW}`);
});

test("without Worker, or when it throws, the paste is plain rows and the note says so", async () => {
  for (const kind of [null, "throws"]) {
    const page = await open({ worker: kind, hash: "#L2" });
    assert.deepEqual(texts(page), LINES, String(kind));
    assert.equal(rows(page)[1].classList.contains("hit"), true, String(kind));
    assert.equal(page.elements.facts.textContent, `${FACTS} · ${NONE}`, String(kind));
    page.press("y");
    page.press("d");
    await new Promise((resolve) => setImmediate(resolve));
    assert.deepEqual(page.copied, [BODY], String(kind));
    assert.equal(page.downloads.length, 1, String(kind));
  }
});

test("a worker whose script does not load leaves plain rows and the note", async () => {
  const page = await open({ worker: "fails" });
  assert.deepEqual(texts(page), LINES);
  assert.equal(page.elements.facts.textContent, `${FACTS} · ${NONE}`);
  // the one started with the page, then the one the job started
  assert.equal(page.workers.length, 2);
  assert.equal(page.workers.every((w) => w.terminated), true);
});

test("a worker that reports an error is stopped and not used again", async () => {
  for (const when of ["before ready", "in a pass"]) {
    const page = await open();
    const broken = worker(page);
    if (when === "in a pass") ready(page);
    broken.fail();
    assert.equal(broken.terminated, true, when);
    assert.deepEqual(texts(page), LINES, when);
    assert.equal(page.elements.facts.textContent, `${FACTS} · ${NONE}`, when);
    pick(page, "rust");
    assert.equal(page.workers.length, 2, when);
  }
});

test("markup that fails the check is never written, and its worker is stopped", async () => {
  const bad = [
    { lang: "rust", html: "<img src=x onerror=alert(1)>" },
    { lang: "rust", html: '<span class="a" onclick="x">fn</span>' },
    { lang: "rust", html: "a & b" },
    { lang: "rust" },
    { lang: "Rust Lang", html: RUST },
    { lang: 7, html: RUST },
  ];
  for (const reply of bad) {
    const page = await open();
    ready(page);
    answer(page, { named: false, ...reply });
    const what = JSON.stringify(reply);
    assert.equal(worker(page).terminated, true, what);
    assert.deepEqual(texts(page), LINES, what);
    assert.deepEqual(spans(page), [], what);
    assert.equal(page.elements.c.className, "hljs lines", what);
    assert.equal(page.elements.facts.textContent, `${FACTS} · ${NONE}`, what);
  }
});

test("text selected in plain rows holds the coloured rows until the selection is gone", async () => {
  const page = await open({ search: "?lang=rust" });
  ready(page);
  page.tick(150);
  page.select(true);
  answer(page, { named: true, lang: "rust", html: RUST });
  page.tick(2500);
  assert.deepEqual(spans(page), [], "still plain while text is selected");
  // The answer stopped the 2 s limit, which would have ended the job here.
  assert.equal(worker(page).terminated, false);
  assert.equal(page.elements.facts.textContent, FACTS);
  page.select(false);
  assert.notDeepEqual(spans(page), []);
  assert.equal(page.elements.c.className, "language-rust hljs lines");
});

test("text selected in coloured rows does not hold the rows of another language", async () => {
  const page = await open();
  ready(page);
  answer(page, { named: false, lang: "rust", html: RUST });
  page.select(true);
  pick(page, "go");
  page.tick(100);
  const go = '<span class="hljs-keyword">func</span> main() {\n    x := 1\n}\n';
  answer(page, { named: true, lang: "go", html: go });
  assert.equal(page.elements.c.innerHTML, lineMarkup(go));
  assert.equal(page.elements.c.className, "language-go hljs lines");
});

test("a message from a stopped worker is ignored, so the next one waits for its own ready", async () => {
  const page = await open();
  const first = worker(page);
  ready(page);
  pick(page, "go");
  assert.equal(first.terminated, true);
  const second = worker(page);
  assert.notEqual(second, first);
  first.postLate({ ready: true });
  assert.deepEqual(second.jobs, [], "the new worker got a job before it was ready");
  second.post({ ready: true });
  assert.deepEqual(second.jobs.map((job) => [job.id, job.lang]), [[2, "go"]]);
});

test("a later job replaces an answer that waits for a selection", async () => {
  const page = await open();
  ready(page);
  page.tick(150);
  page.select(true);
  answer(page, { named: false, lang: "rust", html: '<span class="hljs-keyword">first</span>\n' });
  pick(page, "go");
  page.select(false);
  assert.deepEqual(spans(page), [], "the held answer is gone");
  answer(page, { named: true, lang: "go", html: RUST });
  assert.deepEqual(texts(page), LINES);
  assert.equal(page.elements.c.className, "language-go hljs lines");
});

test("a line link scrolls once, to the plain rows, and the swap only paints the mark again", async () => {
  const page = await open({ hash: "#L2" });
  ready(page);
  page.tick(150);
  const plain = rows(page);
  assert.equal(plain[1].classList.contains("hit"), true);
  assert.deepEqual(plain.map((row) => row.scrolled), [0, 1, 0]);
  answer(page, { named: false, lang: "rust", html: RUST });
  const coloured = rows(page);
  assert.notEqual(coloured[1], plain[1]);
  assert.equal(coloured[1].classList.contains("hit"), true);
  assert.deepEqual(coloured.map((row) => row.scrolled), [0, 0, 0]);
});

test("when the coloured rows come first, they get the one scroll", async () => {
  const page = await open({ hash: "#L3" });
  ready(page);
  answer(page, { named: false, lang: "rust", html: RUST });
  assert.deepEqual(rows(page).map((row) => row.scrolled), [0, 0, 1]);
  pick(page, "go");
  answer(page, { named: true, lang: "go", html: RUST });
  assert.deepEqual(rows(page).map((row) => row.scrolled), [0, 0, 0]);
  assert.equal(rows(page)[2].classList.contains("hit"), true);
});

test("leaving the paste's colours draws plain rows at once, so copy shows what it copied", async () => {
  const page = await open({ body: "\x1b[30;40mhidden\x1b[0m text\n" });
  ready(page);
  page.press("y");
  assert.deepEqual(texts(page), ["hidden text"]);
  assert.deepEqual(spans(page), []);
  answer(page, { named: false, lang: "rust", html: '<span class="hljs-keyword">hidden</span> text\n' });
  assert.equal(spans(page).length, 1);
});

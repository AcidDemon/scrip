const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { lineMarkup, drawsNothing, detectSample } = require("../../assets/view.js");
const { answer: workerAnswer } = require("../../assets/hlworker.js");
const { openPaste } = require("./stub-page.js");

const ROOT = path.join(__dirname, "../..");
const read = (file) => fs.readFileSync(path.join(ROOT, file), "utf8");

function loadHljs() {
  const context = {};
  vm.createContext(context);
  for (const file of ["highlight.min.js", "nix.min.js", "log.js"]) {
    vm.runInContext(read(path.join("assets", file)), context);
  }
  return context.hljs;
}
const hljs = loadHljs();

// lineMarkup as it was before it had a budget, at d051b27.
function lineMarkupBefore(html, keepLast) {
  var openTags = [];
  var lines = html.split("\n");
  if (!keepLast && lines.length > 1 && lines[lines.length - 1].replace(/<[^>]*>/g, "") === "") lines.pop();
  var out = lines.map(function (line) {
    var prefix = openTags.join("");
    var tokens = line.match(/<span[^>]*>|<\/span>/g) || [];
    tokens.forEach(function (t) {
      if (t === "</span>") openTags.pop();
      else openTags.push(t);
    });
    var suffix = "";
    for (var i = 0; i < openTags.length; i++) suffix += "</span>";
    var body = line === "" ? "\n" : prefix + line + suffix;
    if (line !== "" && drawsNothing(line.replace(/<[^>]*>/g, ""))) body += "\n";
    return '<span class="line">' + body + "</span>";
  });
  return out.join("");
}

// The language the download table gives each extension in the repo.
const BY_EXT = {
  rs: "rust", js: "javascript", md: "markdown", toml: "toml", nix: "nix", html: "xml",
  css: "css", json: "json", sh: "bash", yml: "yaml", txt: null, svg: "xml", lock: null,
};

function textFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(path.join(ROOT, dir), { withFileTypes: true })) {
    const rel = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...textFiles(rel));
    else if (!fs.readFileSync(path.join(ROOT, rel)).includes(0)) out.push(rel);
  }
  return out;
}

test("on the repo's own files the rows are the ones they were before the budget", () => {
  const files = ["src", "tests", "assets", "docs"].flatMap(textFiles).concat(["Cargo.toml", "flake.nix"]);
  assert.ok(files.length > 60, `only ${files.length} files`);
  let compared = 0;
  for (const file of files) {
    const text = read(file);
    const langs = new Set([null, BY_EXT[path.extname(file).slice(1)] || null]);
    for (const lang of langs) {
      const got = workerAnswer(hljs, { id: 1, text, lang, sample: detectSample(text) });
      if (got.lang === null) continue;
      for (const keepLast of [false, true]) {
        const rows = lineMarkup(got.html, keepLast);
        assert.notEqual(rows, null, `${file} as ${got.lang}`);
        assert.equal(rows, lineMarkupBefore(got.html, keepLast), `${file} as ${got.lang}, keepLast ${keepLast}`);
        compared++;
      }
    }
  }
  assert.ok(compared > 120, `only ${compared} comparisons`);
});

test("the budget counts the tags the rows open and close again", () => {
  const open = '<span class="a">';
  // One span over n short lines adds the span and its closing tag to each
  // row but the first, which has them already, and the last, which closes.
  const rows = (n) => open + "x\n".repeat(n - 1) + "x</span>";
  const added = (n) => (n - 1) * 7 + (n - 1) * open.length;
  let n = 2;
  while (added(n + 1) <= rows(n + 1).length + 65536) n++;
  assert.notEqual(lineMarkup(rows(n)), null, `${n} lines`);
  assert.equal(lineMarkup(rows(n + 1)), null, `${n + 1} lines`);
  assert.equal(lineMarkup(rows(n)), lineMarkupBefore(rows(n)));
  // A closing tag with nothing open is left as it is and opens nothing.
  assert.equal(lineMarkup("</span>a\nb"), lineMarkupBefore("</span>a\nb"));
});

// Nested block comments in Rust and template strings in JavaScript: the
// start of a real file up to a line end, then 1,500 levels, then 3,000
// short lines. Each row would open every level again.
const HTTP = read("src/http.rs");
const HOSTILE = {
  rust: HTTP.slice(0, HTTP.lastIndexOf("\n", 4200) + 1) + "/*".repeat(1500) + "\nx".repeat(3000),
  javascript: "const x = 1;\n" + "`${".repeat(1500) + "\nx".repeat(3000),
};

function deepest(html) {
  let open = 0;
  let most = 0;
  for (const t of html.match(/<span[^>]*>|<\/span>/g) || []) {
    open += t === "</span>" ? -1 : 1;
    most = Math.max(most, open);
  }
  return most;
}

const rowsOf = (page) => page.elements.c.children.filter((el) => el.classList && el.classList.contains("line"));
const textsOf = (page) => rowsOf(page).map((row) => row.textContent);
const spansOf = (page) => rowsOf(page).flatMap((row) => row.children.filter((el) => el.classList));
const last = (list) => list[list.length - 1];
const NOTE = "highlighting off, nested too deeply";

async function open(body, search = "") {
  const page = await openPaste({ body, search, worker: "manual", clock: true });
  last(page.workers).post({ ready: true });
  return page;
}
const reply = (page, fields) => last(page.workers).post({ id: last(last(page.workers).jobs).id, ...fields });
const facts = (body) => `${Buffer.byteLength(body) >= 1024 ? Math.round(Buffer.byteLength(body) / 1024) + " KiB" : Buffer.byteLength(body) + " B"} · ${body.replace(/\n$/, "").split("\n").length} lines`;

// Counts how often the page splits a string of the markup's length into
// lines, which lineMarkup does first. With fail, that split throws, as a
// string past the engine's limit does.
function watchSplits(page, length, fail) {
  page.evaluate(`(() => {
    const split = String.prototype.split;
    globalThis.splits = 0;
    String.prototype.split = function (sep, limit) {
      if (sep === "\\n" && this.length === ${length}) {
        globalThis.splits++;
        if (${fail}) throw new RangeError("Invalid string length");
      }
      return split.call(this, sep, limit);
    };
  })()`);
  return () => page.evaluate("globalThis.splits");
}

for (const [lang, body] of Object.entries(HOSTILE)) {
  test(`nested ${lang} gives up at once: plain rows and the note, and no second build`, async () => {
    const got = workerAnswer(hljs, { id: 1, text: body, lang, sample: detectSample(body) });
    assert.equal(got.lang, lang);
    assert.ok(deepest(got.html) >= 1500, `the markup nests ${deepest(got.html)} deep`);
    const before = performance.now();
    const rows = lineMarkup(got.html);
    const ms = performance.now() - before;
    assert.ok(rows === null, `lineMarkup built ${rows && rows.length} bytes of rows`);
    assert.ok(ms < 1000, `lineMarkup took ${ms} ms to give up`);

    const page = await open(body);
    const splits = watchSplits(page, got.html.length, false);
    reply(page, { named: true, lang, html: got.html });
    // No tick: the answer alone drew the rows.
    assert.deepEqual(textsOf(page), body.split("\n").map((line) => line || "\n"));
    assert.deepEqual(spansOf(page), []);
    assert.equal(page.elements.facts.textContent, `${facts(body)} · ${NOTE}`);
    assert.equal(splits(), 1);
    const plain = rowsOf(page);
    page.select(true);
    page.select(false);
    page.tick(5000);
    assert.equal(splits(), 1, "a selection change built the rows again");
    assert.equal(rowsOf(page)[0], plain[0]);
    assert.equal(page.elements.facts.textContent, `${facts(body)} · ${NOTE}`);
  });
}

test("a throw from lineMarkup ends the job: plain rows, the note, no second build", async () => {
  const body = "fn main() {}\n";
  const html = '<span class="hljs-keyword">fn</span> main() {}\n\n';
  const page = await open(body);
  const splits = watchSplits(page, html.length, true);
  reply(page, { named: false, lang: "rust", html });
  assert.equal(splits(), 1);
  assert.deepEqual(textsOf(page), ["fn main() {}"]);
  assert.deepEqual(spansOf(page), []);
  assert.equal(page.elements.facts.textContent, `${facts(body)} · highlighting off, not available in this browser`);
  page.select(true);
  page.select(false);
  assert.equal(splits(), 1, "a selection change built the rows again");
});

test("after a give-up the picker still highlights", async () => {
  const body = HOSTILE.rust;
  const got = workerAnswer(hljs, { id: 1, text: body, lang: "rust", sample: "" });
  const page = await open(body);
  reply(page, { named: true, lang: "rust", html: got.html });
  assert.equal(page.elements.facts.textContent, `${facts(body)} · ${NOTE}`);
  page.elements.langpick.value = "go";
  page.elements.langpick.dispatch("change");
  last(page.workers).post({ ready: true });
  reply(page, { named: true, lang: "go", html: '<span class="hljs-keyword">x</span>\n'.repeat(3) });
  assert.equal(page.elements.facts.textContent, facts(body));
  assert.equal(spansOf(page).length, 3);
});

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { answer } = require("../../assets/hlworker.js");

const ASSETS = path.join(__dirname, "../../assets");
const WORKER = fs.readFileSync(path.join(ASSETS, "hlworker.js"), "utf8");

// highlight.js with the two grammars of our own, loaded in the order the
// worker loads them.
function loadHljs() {
  const context = {};
  vm.createContext(context);
  for (const file of ["highlight.min.js", "nix.min.js", "log.js"]) {
    vm.runInContext(fs.readFileSync(path.join(ASSETS, file), "utf8"), context);
  }
  return context.hljs;
}
const hljs = loadHljs();

const RUST = fs.readFileSync(path.join(__dirname, "../../src/http.rs"), "utf8");
const RUST_SAMPLE = RUST.slice(0, 4096);

test("a named language is used and its markup is what hljs.highlight gives", () => {
  const got = answer(hljs, { id: 1, text: RUST, lang: "rust", sample: "" });
  assert.equal(got.named, true);
  assert.equal(got.lang, "rust");
  assert.equal(got.html, hljs.highlight(RUST, { language: "rust", ignoreIllegals: true }).value);
});

test("an alias answers with the grammar's listed name", () => {
  const cases = { js: "javascript", toml: "ini", html: "xml", sh: "bash", nix: "nix", log: "log" };
  for (const [alias, name] of Object.entries(cases)) {
    const got = answer(hljs, { id: 1, text: "x = 1", lang: alias, sample: RUST_SAMPLE });
    assert.equal(got.named, true, alias);
    assert.equal(got.lang, name, alias);
    assert.ok(hljs.listLanguages().includes(got.lang), alias);
    assert.equal(
      got.html,
      hljs.highlight("x = 1", { language: name, ignoreIllegals: true }).value,
      alias,
    );
  }
});

test("a name that is not a language falls back to the guess and never throws", () => {
  for (const lang of ["nosuch", "", null, undefined, 42, { rust: true }, ["rust"], "__proto__", "constructor", "toString"]) {
    const got = answer(hljs, { id: 7, text: RUST, lang, sample: RUST_SAMPLE });
    assert.equal(got.named, false, String(lang));
    assert.equal(got.lang, "rust", String(lang));
    assert.equal(
      got.html,
      hljs.highlight(RUST, { language: "rust", ignoreIllegals: true }).value,
      String(lang),
    );
  }
});

test("the guess comes from the sample", () => {
  const got = answer(hljs, { id: 1, text: RUST, lang: null, sample: RUST_SAMPLE });
  assert.equal(got.named, false);
  assert.equal(got.lang, "rust");
});

test("the guess reads the sample and not the text", () => {
  const got = answer(hljs, { id: 1, text: "ok\n".repeat(50), lang: null, sample: RUST_SAMPLE });
  assert.equal(got.named, false);
  assert.equal(got.lang, "rust");
});

test("illegal input is still highlighted", () => {
  const text = "{ x }";
  const got = answer(hljs, { id: 1, text, lang: "json", sample: "" });
  assert.equal(got.html, hljs.highlight(text, { language: "json", ignoreIllegals: true }).value);
  assert.notEqual(got.html, hljs.highlight(text, { language: "json", ignoreIllegals: false }).value);
});

test("a job with fields missing still gets an answer", () => {
  assert.deepEqual(answer(hljs, undefined), { id: undefined, named: false, lang: null });
  assert.equal(answer(hljs, { id: 1, lang: "rust" }).html, "");
});

test("nothing detected: lang is null and there is no html", () => {
  const sample = Array(50).fill("ok").join("\n");
  const got = answer(hljs, { id: 1, text: sample, lang: null, sample });
  assert.deepEqual(got, { id: 1, named: false, lang: null });
  assert.equal(Object.hasOwn(got, "html"), false);
});

test("log is never the guess", () => {
  const sample = [
    "Sep 13 15:08:39 host sshd[1234]: Accepted publickey for root from 192.0.2.1 port 22 ssh2",
    "Sep 13 15:08:40 host systemd[1]: Started Session 5 of user root.",
    "Sep 13 15:08:41 host kernel: [12345.678] eth0: link up",
    "Sep 13 15:08:42 host cron[999]: (root) CMD (run-parts /etc/cron.hourly)",
  ].join("\n").repeat(10);
  const got = answer(hljs, { id: 1, text: sample, lang: null, sample });
  assert.notEqual(got.lang, "log");
});

test("the answer carries the job's id", () => {
  assert.equal(answer(hljs, { id: 12345, text: "", lang: "rust", sample: "" }).id, 12345);
  assert.equal(answer(hljs, { id: "a", text: "", lang: null, sample: "ok" }).id, "a");
});

test("the worker file only loads scripts once and has no other way out", () => {
  for (const word of ["eval", "fetch", "XMLHttpRequest", "innerHTML"]) {
    assert.equal(WORKER.includes(word), false, word);
  }
  assert.equal(WORKER.split("importScripts").length - 1, 1);
  assert.equal(/\b_\w*|\._/.test(WORKER.replace(/__proto__/g, "")), false, "no underscore names");
});

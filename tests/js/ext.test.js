const test = require("node:test");
const assert = require("node:assert/strict");
const { extFor, LANGS_REST } = require("../../assets/view.js");

const EXPECTED = {
  bash: "sh",
  c: "c",
  cpp: "cpp",
  csharp: "cs",
  css: "css",
  diff: "diff",
  go: "go",
  graphql: "graphql",
  java: "java",
  javascript: "js",
  json: "json",
  kotlin: "kt",
  less: "less",
  log: "log",
  lua: "lua",
  makefile: "mk",
  markdown: "md",
  nix: "nix",
  objectivec: "m",
  perl: "pl",
  php: "php",
  python: "py",
  r: "r",
  ruby: "rb",
  rust: "rs",
  scss: "scss",
  shell: "sh",
  sql: "sql",
  swift: "swift",
  toml: "toml",
  typescript: "ts",
  vbnet: "vb",
  wasm: "wat",
  xml: "xml",
  yaml: "yaml",
};

test("every language the picker offers has an extension", () => {
  for (const name of LANGS_REST) {
    const ext = extFor(name);
    assert.match(ext, /^[a-z0-9]{1,12}$/, `${name} must give a safe extension`);
    assert.notEqual(ext, "txt", `${name} must have an entry in the table`);
  }
});

test("the table maps each language to its extension", () => {
  for (const [name, ext] of Object.entries(EXPECTED)) {
    assert.equal(extFor(name), ext, name);
  }
});

test("a language without an entry gives txt", () => {
  const bad = [
    "plain",
    "",
    undefined,
    null,
    "nosuch",
    "../x",
    "a.b",
    "abcdefghijklm",
    "constructor",
    "__proto__",
    "Python",
  ];
  for (const name of bad) {
    assert.equal(extFor(name), "txt", String(name));
  }
});

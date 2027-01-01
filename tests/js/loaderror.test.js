const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { loadErrorText } = require("../../assets/view.js");

const NOT_REACHED =
  "could not reach the server. Check your connection, then reload.";

const CASES = [
  [404, "paste not found. It may have expired or been deleted."],
  [429, "too many requests from your address. Wait a minute, then reload."],
  [403, "this address is blocked on this instance."],
  [503, "the server is busy. Reload in a moment."],
  [504, "the server took too long to answer. Reload in a moment."],
  [500, "the server reported an error (500)."],
  [502, "the server reported an error (502)."],
  [418, "could not load the paste (status 418)."],
  [NaN, NOT_REACHED],
];

test("each server status gets its own text", () => {
  for (const [status, expected] of CASES) {
    assert.equal(loadErrorText(status), expected, String(status));
  }
});

test("invalid input never reaches the page", () => {
  for (const status of [undefined, null, -1, 0, 99, 600, 418.5, Infinity, ""]) {
    assert.equal(loadErrorText(status), NOT_REACHED, String(status));
  }
  for (const status of ["Failed to fetch", "418<script>", "<img src=x>"]) {
    assert.equal(loadErrorText(status), NOT_REACHED, status);
  }
});

test("a number given as a string is read as that number", () => {
  assert.equal(loadErrorText("404"), CASES[0][1]);
  assert.equal(loadErrorText("418"), "could not load the paste (status 418).");
});

function stubElement() {
  return {
    style: {},
    classList: { toggle() {}, add() {}, remove() {} },
    addEventListener() {},
    appendChild() {},
    querySelector() {
      return { textContent: "" };
    },
    textContent: "",
    disabled: false,
    hidden: false,
    value: "",
  };
}

async function runViewer(fetchImpl) {
  const elements = {};
  const element = (id) => (elements[id] ||= stubElement());
  const document = {
    getElementById: element,
    createElement: stubElement,
    addEventListener() {},
    head: { appendChild() {} },
    body: { style: {}, dataset: {}, classList: { toggle() {} }, appendChild() {}, removeChild() {} },
    execCommand: () => true,
  };
  const window = {
    matchMedia: () => ({ matches: false }),
    open() {},
    isSecureContext: false,
  };
  const context = {
    document,
    window,
    localStorage: { getItem: () => null, setItem() {} },
    location: { pathname: "/abc", search: "", hash: "" },
    navigator: {},
    URLSearchParams,
    fetch: fetchImpl,
    Promise,
    setTimeout,
  };
  vm.createContext(context);
  vm.runInContext(
    fs.readFileSync(path.join(__dirname, "../../assets/view.js"), "utf8"),
    context,
  );
  await new Promise((resolve) => setImmediate(resolve));
  return elements;
}

test("a failed fetch writes the reason and leaves the status bar empty", async () => {
  const elements = await runViewer(() =>
    Promise.resolve({ ok: false, status: 429, text: () => "" }),
  );
  assert.equal(elements.c.textContent, CASES[1][1]);
  assert.equal(elements.bar.textContent, "");
  assert.equal(elements.facts.textContent, "");
});

test("a dropped connection says the server could not be reached", async () => {
  const elements = await runViewer(() =>
    Promise.reject(new TypeError("Failed to fetch")),
  );
  assert.equal(elements.c.textContent, NOT_REACHED);
  assert.equal(elements.bar.textContent, "");
  assert.equal(elements.facts.textContent, "");
});

test("an error message with markup is never shown as markup", async () => {
  const elements = await runViewer(() =>
    Promise.reject(new Error("<b>not a status</b>")),
  );
  assert.equal(elements.c.textContent, NOT_REACHED);
  assert.equal(elements.c.innerHTML, undefined);
});

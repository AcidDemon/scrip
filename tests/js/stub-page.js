// A stub page that runs assets/view.js in Node: just enough of the DOM for
// the viewer to load a paste through a fake fetch and render it.
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const SOURCE = fs.readFileSync(path.join(__dirname, "../../assets/view.js"), "utf8");

function stubElement() {
  const classes = new Set();
  const listeners = {};
  let text = "";
  return {
    style: {},
    dataset: {},
    classList: {
      toggle(c, on) {
        if (on) classes.add(c);
        else classes.delete(c);
      },
      add(c) {
        classes.add(c);
      },
      remove(c) {
        classes.delete(c);
      },
      contains: (c) => classes.has(c),
    },
    get className() {
      return [...classes].join(" ");
    },
    set className(v) {
      classes.clear();
      for (const c of String(v).split(/\s+/)) if (c) classes.add(c);
    },
    addEventListener(type, fn) {
      (listeners[type] ||= []).push(fn);
    },
    // Like HTMLElement.click(): runs the click listeners, hidden or not.
    click() {
      for (const fn of listeners.click || []) fn({ preventDefault() {} });
    },
    appendChild() {},
    querySelector: () => null,
    querySelectorAll: () => [],
    get innerHTML() {
      return text;
    },
    set innerHTML(v) {
      text = v;
    },
    get textContent() {
      return text;
    },
    set textContent(v) {
      text = v;
    },
    disabled: false,
    hidden: false,
    value: "",
  };
}

// Opens /abc<search> with localStorage holding `saved` and the local clock
// at localMs; the fetch of the paste answers 200 with `body` and `headers`.
async function openPaste({ body, headers = {}, search = "", saved = {}, localMs = Date.now() }) {
  const elements = {};
  const element = (id) => (elements[id] ||= stubElement());
  const storage = new Map(Object.entries(saved));
  const keydown = [];
  class LocalDate extends Date {
    static now() {
      return localMs;
    }
  }
  const context = {
    document: {
      getElementById: element,
      createElement: stubElement,
      addEventListener(type, fn) {
        if (type === "keydown") keydown.push(fn);
      },
      head: { appendChild() {} },
      body: { style: {}, appendChild() {}, removeChild() {} },
    },
    window: {
      matchMedia: () => ({ matches: false }),
      addEventListener() {},
      open() {},
      isSecureContext: false,
    },
    localStorage: {
      getItem: (k) => (storage.has(k) ? storage.get(k) : null),
      setItem: (k, v) => storage.set(k, String(v)),
    },
    location: { pathname: "/abc", search, hash: "" },
    history: { replaceState() {} },
    navigator: {},
    URLSearchParams,
    Blob,
    Date: LocalDate,
    fetch: () =>
      Promise.resolve({
        ok: true,
        status: 200,
        headers: new Headers(headers),
        text: () => Promise.resolve(body),
      }),
    Promise,
    setTimeout,
  };
  vm.createContext(context);
  vm.runInContext(SOURCE, context);
  await new Promise((resolve) => setImmediate(resolve));
  // A key pressed on the page itself, not in a form control.
  const press = (key) => {
    for (const fn of keydown) fn({ key, target: { tagName: "BODY" }, preventDefault() {} });
  };
  return { elements, storage, press };
}

module.exports = { openPaste };

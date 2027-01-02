// A stub page that runs assets/view.js in Node: just enough of the DOM for
// the viewer to load a paste through a fake fetch and render it.
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const SOURCE = fs.readFileSync(path.join(__dirname, "../../assets/view.js"), "utf8");
const ANSI = fs.readFileSync(path.join(__dirname, "../../assets/ansi.js"), "utf8");

// Elements below `el` that carry every class of a ".a.b" selector.
function find(el, selector) {
  const want = selector.split(".").filter(Boolean);
  const found = [];
  const walk = (node) => {
    for (const child of node.children || []) {
      if (child.classList && want.every((c) => child.classList.contains(c))) found.push(child);
      walk(child);
    }
  };
  walk(el);
  return found;
}

function stubElement(tag = "div") {
  const classes = new Set();
  const listeners = {};
  const children = [];
  let text = "";
  const el = {
    tagName: tag.toUpperCase(),
    children,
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
    dispatch(type) {
      for (const fn of listeners[type] || []) fn({ preventDefault() {} });
    },
    // Like HTMLElement.click(): runs the click listeners, hidden or not.
    click() {
      el.dispatch("click");
    },
    appendChild(child) {
      if (child && child.isFragment) children.push(...child.children.splice(0));
      else children.push(child);
      return child;
    },
    removeChild(child) {
      const i = children.indexOf(child);
      if (i >= 0) children.splice(i, 1);
      return child;
    },
    querySelector: (selector) => find(el, selector)[0] || null,
    querySelectorAll: (selector) => find(el, selector),
    scrollIntoView() {},
    get innerHTML() {
      return text;
    },
    set innerHTML(v) {
      children.length = 0;
      text = v;
    },
    get textContent() {
      return children.length ? children.map((c) => c.textContent).join("") : text;
    },
    set textContent(v) {
      children.length = 0;
      text = String(v);
    },
    disabled: false,
    hidden: false,
    value: "",
  };
  return el;
}

// Opens /abc<search><hash> with localStorage holding `saved` and the local
// clock at localMs; the fetch of the paste answers `status` with `body` and
// `headers`. ansi.js loads before view.js, as in view.html, unless `ansi`
// is false. `copied` collects what the copy button writes, `downloads` the
// blobs the download button saves, `highlighted` the text highlight.js got,
// `fetches` the method and URL of each fetch and `opened` each URL that
// window.open got. With copyFails the clipboard refuses every write and
// `copied` stays empty. With burn the page is the one a burn paste gets:
// data-burn on the body and the button hidden, as the server sends them.
// With bodyFails the headers arrive and reading the body fails, as when
// the connection breaks.
async function openPaste({
  body,
  headers = {},
  status = 200,
  search = "",
  hash = "",
  saved = {},
  localMs = Date.now(),
  ansi = true,
  copyFails = false,
  bodyFails = false,
  detect = "python",
  burn = false,
}) {
  const elements = {};
  const element = (id) => {
    if (!elements[id]) {
      elements[id] = stubElement(id === "c" ? "code" : "span");
      if (id === "defaultTheme") elements[id].href = "/assets/0123456789abcdef/theme-github-dark.css";
      if (id === "copy") {
        const label = stubElement("span");
        label.className = "lbl";
        label.textContent = "copy";
        elements[id].appendChild(label);
      }
      // Hidden in the page the server sends, as view.html and burn.html have them.
      if (id === "burnread" || id === "incomplete") elements[id].hidden = true;
    }
    return elements[id];
  };
  const storage = new Map(Object.entries(saved));
  const keydown = [];
  const copied = [];
  const downloads = [];
  const highlighted = [];
  const detected = [];
  const fetches = [];
  const opened = [];
  class LocalDate extends Date {
    static now() {
      return localMs;
    }
  }
  const context = {
    document: {
      getElementById: element,
      createElement: (tag) => stubElement(tag),
      createDocumentFragment() {
        const frag = stubElement("#fragment");
        frag.isFragment = true;
        return frag;
      },
      createTextNode: (text) => ({ nodeType: 3, textContent: String(text) }),
      addEventListener(type, fn) {
        if (type === "keydown") keydown.push(fn);
      },
      head: { appendChild() {} },
      body: stubElement("body"),
    },
    window: {
      matchMedia: () => ({ matches: false }),
      addEventListener() {},
      open(url) {
        opened.push(url);
      },
      isSecureContext: true,
    },
    navigator: {
      clipboard: {
        writeText(text) {
          if (copyFails) return Promise.reject(new Error("NotAllowedError"));
          copied.push(text);
          return Promise.resolve();
        },
      },
    },
    hljs: {
      getLanguage: () => null,
      highlightAuto(text) {
        detected.push(text);
        return { language: detect };
      },
      highlightElement(el) {
        highlighted.push(el.textContent);
        el.classList.add("hljs");
      },
    },
    URL: {
      createObjectURL(blob) {
        downloads.push(blob);
        return "blob:stub";
      },
      revokeObjectURL() {},
    },
    localStorage: {
      getItem: (k) => (storage.has(k) ? storage.get(k) : null),
      setItem: (k, v) => storage.set(k, String(v)),
    },
    location: { pathname: "/abc", search, hash },
    history: { replaceState() {} },
    URLSearchParams,
    Blob,
    Date: LocalDate,
    fetch(url, options = {}) {
      fetches.push({ method: options.method || "GET", url });
      return Promise.resolve({
        ok: status >= 200 && status < 300,
        status,
        headers: new Headers(headers),
        text: () => (bodyFails ? Promise.reject(new TypeError("network error")) : Promise.resolve(body)),
      });
    },
    Promise,
    setTimeout,
  };
  if (burn) context.document.body.dataset.burn = "";
  vm.createContext(context);
  if (ansi) vm.runInContext(ANSI, context);
  vm.runInContext(SOURCE, context);
  await new Promise((resolve) => setImmediate(resolve));
  // A key pressed on the page itself, not in a form control.
  const press = (key) => {
    for (const fn of keydown) fn({ key, target: { tagName: "BODY" }, preventDefault() {} });
  };
  return {
    elements,
    storage,
    press,
    copied,
    downloads,
    highlighted,
    detected,
    fetches,
    opened,
    body: context.document.body,
  };
}

module.exports = { openPaste };

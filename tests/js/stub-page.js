// A stub page that runs assets/view.js in Node: just enough of the DOM for
// the viewer to load a paste through a fake fetch and render it.
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const SOURCE = fs.readFileSync(path.join(__dirname, "../../assets/view.js"), "utf8");
const ANSI = fs.readFileSync(path.join(__dirname, "../../assets/ansi.js"), "utf8");
const ORIGIN = "https://paste.example";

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

const escapeText = (text) => text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const REFS = { amp: "&", lt: "<", gt: ">", quot: '"', "#x27": "'" };

// What the HTML parser makes of markup that lib.safeMarkup passed: spans
// with a class, and text. The page writes no other markup.
function parseSpans(html) {
  const top = stubElement("#fragment");
  const open = [top];
  for (const m of html.matchAll(/<span class="([^"]*)">|<\/span>|[^<]+/g)) {
    const parent = open[open.length - 1];
    if (m[0] === "</span>") {
      if (open.length > 1) open.pop();
    } else if (m[1] !== undefined) {
      const el = stubElement("span");
      el.className = m[1];
      parent.appendChild(el);
      open.push(el);
    } else {
      const text = m[0].replace(/&(amp|lt|gt|quot|#x27);/g, (_, ref) => REFS[ref]);
      parent.appendChild({ nodeType: 3, textContent: text });
    }
  }
  return top.children;
}

// Markup as a browser writes it back: tags with their class, and text with
// &, < and > escaped.
function serialize(node) {
  if (node.nodeType === 3) return escapeText(node.textContent);
  const tag = node.tagName.toLowerCase();
  const cls = node.className ? ` class="${node.className}"` : "";
  return `<${tag}${cls}>${node.innerHTML}</${tag}>`;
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
    // How often the page scrolled to this element.
    scrolled: 0,
    scrollIntoView() {
      el.scrolled++;
    },
    get innerHTML() {
      return children.length ? children.map(serialize).join("") : escapeText(text);
    },
    set innerHTML(v) {
      children.length = 0;
      text = "";
      for (const child of parseSpans(String(v))) children.push(child);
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

// Timers that run only when the test calls tick(ms).
function fakeClock() {
  let now = 0;
  let next = 1;
  const timers = new Map();
  return {
    setTimeout(fn, ms = 0) {
      timers.set(next, { at: now + ms, fn });
      return next++;
    },
    clearTimeout(id) {
      timers.delete(id);
    },
    tick(ms) {
      const end = now + ms;
      for (;;) {
        let due = null;
        for (const [id, t] of timers) if (t.at <= end && (!due || t.at < due[1].at)) due = [id, t];
        if (!due) break;
        timers.delete(due[0]);
        now = due[1].at;
        due[1].fn();
      }
      now = end;
    },
  };
}

// Opens /abc<search><hash> on ORIGIN with localStorage holding `saved` and
// the local clock at localMs; the fetch of the paste answers `status` with
// `body` and `headers`. ansi.js loads before view.js, as in view.html,
// unless `ansi` is false. `copied` collects what the copy button writes,
// `downloads` the blobs the download button saves and `downloadNames` the
// names it saves them under, `fetches` the method and URL of each fetch,
// `opened` each URL that window.open got and `replaced` each URL that
// history.replaceState got. With copyFails the clipboard refuses every
// write and `copied` stays empty. With burn the page is the one a burn
// paste gets: data-burn on the body and the button hidden, as the server
// sends them. With bodyFails the headers arrive and reading the body fails,
// as when the connection breaks. With hold the fetch answers only when the
// test calls release().
//
// `worker` says what new Worker() gives the page. With "answer", the
// default, the worker is ready at once and answers each job as
// assets/hlworker.js would with a highlight.js that knows no language and
// guesses `detect`: the markup is the text, escaped. `detected` then
// collects the sample of each job, and `highlighted` the text of each job
// that got markup. "manual" leaves ready and the answers to the test,
// through `workers`, whose postLate(data) delivers a message even after
// terminate; "fails" reports an error as the worker loads, as when
// its script is blocked; "throws" makes the constructor throw, and null
// leaves Worker out of the page. With clock, timers run only on tick(ms).
// select(true) selects text in the paste and select(false) clears it.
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
  worker = "answer",
  clock = false,
  hold = false,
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
  const selectionchange = [];
  const copied = [];
  const downloads = [];
  const highlighted = [];
  const detected = [];
  const fetches = [];
  const opened = [];
  const downloadNames = [];
  const replaced = [];
  const workers = [];
  const held = [];
  const timers = clock ? fakeClock() : { setTimeout, clearTimeout };
  let selected = false;
  class StubWorker {
    constructor(url) {
      if (worker === "throws") throw new Error("SecurityError");
      this.url = url;
      this.jobs = [];
      this.terminated = false;
      workers.push(this);
      if (worker === "answer") queueMicrotask(() => this.post({ ready: true }));
      if (worker === "fails") queueMicrotask(() => this.fail());
    }
    postMessage(message) {
      // A worker gets a copy, as structured cloning makes one.
      const job = structuredClone(message);
      this.jobs.push(job);
      if (worker !== "answer") return;
      detected.push(job.sample);
      const reply = { id: job.id, named: false, lang: detect };
      if (detect) {
        highlighted.push(job.text);
        reply.html = escapeText(job.text);
      }
      queueMicrotask(() => this.post(reply));
    }
    terminate() {
      this.terminated = true;
    }
    // What the worker posts to the page. After terminate it posts nothing.
    post(data) {
      if (!this.terminated && this.onmessage) this.onmessage({ data });
    }
    // A message that was on its way when the page terminated the worker.
    postLate(data) {
      if (this.onmessage) this.onmessage({ data });
    }
    fail() {
      if (!this.terminated && this.onerror) this.onerror({ type: "error" });
    }
  }
  class LocalDate extends Date {
    static now() {
      return localMs;
    }
  }
  const context = {
    document: {
      getElementById: element,
      createElement(tag) {
        const el = stubElement(tag);
        // A link the page clicks is a download.
        if (tag === "a") el.click = () => downloadNames.push(el.download);
        return el;
      },
      createDocumentFragment() {
        const frag = stubElement("#fragment");
        frag.isFragment = true;
        return frag;
      },
      createTextNode: (text) => ({ nodeType: 3, textContent: String(text) }),
      addEventListener(type, fn) {
        if (type === "keydown") keydown.push(fn);
        if (type === "selectionchange") selectionchange.push(fn);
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
      getSelection: () => ({ isCollapsed: !selected, containsNode: () => selected }),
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
    location: { origin: ORIGIN, pathname: "/abc", search, hash },
    history: {
      replaceState(state, title, url) {
        replaced.push(url);
      },
    },
    URLSearchParams,
    Blob,
    Date: LocalDate,
    fetch(url, options = {}) {
      fetches.push({ method: options.method || "GET", url });
      const response = {
        ok: status >= 200 && status < 300,
        status,
        headers: new Headers(headers),
        text: () => (bodyFails ? Promise.reject(new TypeError("network error")) : Promise.resolve(body)),
      };
      if (!hold) return Promise.resolve(response);
      return new Promise((resolve) => held.push(() => resolve(response)));
    },
    Promise,
    setTimeout: timers.setTimeout,
    clearTimeout: timers.clearTimeout,
  };
  if (worker !== null) context.Worker = StubWorker;
  if (burn) context.document.body.dataset.burn = "";
  vm.createContext(context);
  if (ansi) vm.runInContext(ANSI, context);
  vm.runInContext(SOURCE, context);
  await new Promise((resolve) => setImmediate(resolve));
  // A key pressed on the page itself, not in a form control.
  const press = (key) => {
    for (const fn of keydown) fn({ key, target: { tagName: "BODY" }, preventDefault() {} });
  };
  const select = (on) => {
    selected = on;
    for (const fn of selectionchange) fn({});
  };
  return {
    elements,
    storage,
    press,
    select,
    copied,
    downloads,
    downloadNames,
    highlighted,
    detected,
    fetches,
    opened,
    replaced,
    workers,
    tick: timers.tick,
    release: () => held.splice(0).forEach((answer) => answer()),
    body: context.document.body,
    // Runs code in the page's realm, whose built-ins view.js uses.
    evaluate: (code) => vm.runInContext(code, context),
  };
}

module.exports = { openPaste, ORIGIN };

(function () {
  // Bundled languages, sorted; LANGS below puts "plain" first. An
  // unavailable language would silently fall back to auto-detection.
  var LANGS_REST = ["bash", "c", "cpp", "csharp", "css", "diff", "go", "graphql",
    "java", "javascript", "json", "kotlin", "less", "log", "lua", "makefile",
    "markdown", "nix", "objectivec", "perl", "php", "python", "r", "ruby", "rust",
    "scss", "shell", "sql", "swift", "toml", "typescript", "vbnet", "wasm", "xml",
    "yaml"].sort();
  var EXT = {
    bash: "sh", c: "c", cpp: "cpp", csharp: "cs", css: "css",
    diff: "diff", go: "go", graphql: "graphql", java: "java",
    javascript: "js", json: "json", kotlin: "kt", less: "less",
    log: "log", lua: "lua", makefile: "mk", markdown: "md", nix: "nix",
    objectivec: "m", perl: "pl", php: "php", python: "py", r: "r",
    ruby: "rb", rust: "rs", scss: "scss", shell: "sh", sql: "sql",
    swift: "swift", toml: "toml", typescript: "ts", vbnet: "vb",
    wasm: "wat", xml: "xml", yaml: "yaml"
  };
  // A time in whole seconds, or the digits of a header. Anything else is
  // NaN, a missing header included, never 0.
  function seconds(t) {
    if (typeof t === "string" && /^[0-9]{1,15}$/.test(t)) t = Number(t);
    return Number.isSafeInteger(t) ? t : NaN;
  }
  function baseColour(c) {
    return Number.isInteger(c) && c >= 0 && c <= 15;
  }
  // "rgb(r, g, b)" from three integers 0-255, else "".
  function rgb(c) {
    if (!Array.isArray(c) || c.length !== 3) return "";
    for (var k = 0; k < 3; k++) {
      if (!Number.isInteger(c[k]) || c[k] < 0 || c[k] > 255) return "";
    }
    return "rgb(" + c[0] + ", " + c[1] + ", " + c[2] + ")";
  }
  var lib = {
    LANGS_REST: LANGS_REST,
    // Detection runs every bundled grammar over its input, and cpp and csharp
    // take time in the square of the length on plain words, so read a sample.
    DETECT_CHARS: 4096,
    detectSample: function (text) {
      if (text.length <= lib.DETECT_CHARS) return text;
      var sample = text.slice(0, lib.DETECT_CHARS);
      var br = sample.lastIndexOf("\n");
      return br >= 2048 ? sample.slice(0, br + 1) : sample;
    },
    extFor: function (name) {
      if (typeof name !== "string" || !/^[a-z0-9]{1,12}$/.test(name)) return "txt";
      return Object.prototype.hasOwnProperty.call(EXT, name) ? EXT[name] : "txt";
    },
    // The language a job asks for: the reader's ?lang= in the link, else
    // the one the uploader named (X-Scrip-Lang), else null, and the worker
    // guesses. Either name goes to the worker as it came.
    startLang: function (link, hint) {
      if (typeof link === "string" && link !== "") return link;
      if (typeof hint === "string" && hint !== "") return hint;
      return null;
    },
    // What the picker shows for the classes of #c: of its language- classes,
    // the last one the picker offers, else plain. A short name from the link
    // comes first and the grammar's own name after it, as in
    // "language-js hljs language-javascript".
    pickerLang: function (className) {
      var names = String(className).split(/\s+/);
      for (var i = names.length - 1; i >= 0; i--) {
        var m = /^language-(.+)$/.exec(names[i]);
        if (m && LANGS_REST.indexOf(m[1]) >= 0) return m[1];
      }
      return "plain";
    },
    // The text without carriage returns. The HTML parser turns a "\r" into a
    // line break when the page writes markup, adding rows that are not lines
    // of the paste.
    pageText: function (text) {
      return text.replace(/\r/g, "");
    },
    // Text that draws nothing: empty, or only form feeds. Form feeds have no
    // height, so a row holding only them collapses without a newline.
    drawsNothing: function (text) {
      return /^\f*$/.test(text);
    },
    // Highlighting runs in a worker. The page gives up on a pass that takes
    // longer than HL_LIMIT_MS, and draws plain rows when no answer has come
    // after HL_WAIT_MS.
    HL_LIMIT_MS: 2000,
    HL_WAIT_MS: 150,
    // Whether html holds only what highlight.js writes: <span class="...">
    // with a-z, 0-9, "_", "-" and spaces in the class, </span>, the five
    // references &amp; &lt; &gt; &quot; &#x27;, and text without "<" or "&".
    // A sticky regex takes one piece at a time, so the time grows with the
    // length of the string.
    safeMarkup: function (html) {
      if (typeof html !== "string") return false;
      var piece = /<span class="[a-z0-9_ -]*">|<\/span>|&(?:amp|lt|gt|quot|#x27);|[^<&]+/y;
      while (piece.lastIndex < html.length) {
        if (!piece.test(html)) return false;
      }
      return true;
    },
    // Highlighted markup as rows, one block per line, so CSS counters can
    // number them. Spans may cross newlines (block comments): each row closes
    // the ones still open and the next row opens them again. A trailing line
    // break makes no row of its own unless keepLast is true.
    //
    // Some grammars nest spans as deep as the paste goes, such as nested
    // comments in Rust or template strings in JavaScript, and every row
    // opens all of them again: 1,500 spans over 3,000 lines make 150 MB of
    // rows. So the tags the rows open and close again may add up to the
    // length of the markup plus 64 KiB. Each row is checked before it is
    // built, and past the budget the result is null.
    lineMarkup: function (html, keepLast) {
      var openTags = [];
      var openLen = 0;
      var budget = html.length + 65536;
      var lines = html.split("\n");
      if (!keepLast && lines.length > 1 && lines[lines.length - 1].replace(/<[^>]*>/g, "") === "") lines.pop();
      var out = [];
      for (var n = 0; n < lines.length; n++) {
        var line = lines[n];
        // an empty block serializes to nothing on copy; a real newline inside
        // keeps blank lines present in selections
        if (line === "") {
          out.push('<span class="line">\n</span>');
          continue;
        }
        budget -= openLen;
        if (budget < 0) return null;
        var prefix = openTags.join("");
        var tokens = line.match(/<span[^>]*>|<\/span>/g) || [];
        tokens.forEach(function (t) {
          if (t !== "</span>") {
            openTags.push(t);
            openLen += t.length;
          } else if (openTags.length) {
            openLen -= openTags.pop().length;
          }
        });
        budget -= 7 * openTags.length;
        if (budget < 0) return null;
        var suffix = "";
        for (var i = 0; i < openTags.length; i++) suffix += "</span>";
        var body = prefix + line + suffix;
        if (lib.drawsNothing(line.replace(/<[^>]*>/g, ""))) body += "\n";
        out.push('<span class="line">' + body + "</span>");
      }
      // blocks break lines visually and copy as newlines; a joining "\n"
      // would double every break under pre-wrap
      return out.join("");
    },
    // Whether a paste is age armour: its first line is exactly the armour
    // line, ended by \n, \r\n or the end of the paste.
    isArmour: function (text) {
      var first = "-----BEGIN AGE ENCRYPTED FILE-----";
      if (typeof text !== "string" || text.slice(0, first.length) !== first) return false;
      var rest = text.slice(first.length);
      return rest === "" || rest.charAt(0) === "\n" || rest.slice(0, 2) === "\r\n";
    },
    // Whether the part of an address after the first "#" claims an age
    // secret key: it starts with AGE-SECRET-KEY-, in any letter case. scrip
    // get makes the same test and stops before its request when the key is
    // not whole, so a damaged key counts as one.
    claimsKey: function (fragment) {
      return typeof fragment === "string" && /^AGE-SECRET-KEY-/i.test(fragment);
    },
    // The address that copy puts on the clipboard: origin, path and
    // fragment of loc, without the query, which scrip get drops anyway.
    // Every character outside A-Z a-z 0-9 - . _ ~ : / # % is
    // percent-encoded. So nothing in the address can run a command or read
    // a variable, quoted or not, and at the prompt of sh, bash, zsh, fish or
    // csh with default options it is one word. An address that scrip get
    // takes keeps its meaning: its server, slug and key use only these
    // characters. location is ASCII; anything else becomes U+FFFD.
    copiedAddress: function (loc) {
      var address = [loc.origin, loc.pathname, loc.hash].join("");
      return address.replace(/[^A-Za-z0-9\-._~:/#%]/g, function (ch) {
        var n = ch.charCodeAt(0);
        return n < 0x80 ? "%" + (n < 0x10 ? "0" : "") + n.toString(16).toUpperCase() : "%EF%BF%BD";
      });
    },
    // The address as the page shows it. A part after "#" that starts like
    // a key, in any case, is cut after AGE-SECRET-KEY-PQ-1, AGE-SECRET-KEY-1
    // or AGE-SECRET-KEY- and ends in "…", so a screenshot of the page does
    // not give the key away.
    shownAddress: function (address) {
      var at = address.indexOf("#");
      var m = at < 0 ? null : /^AGE-SECRET-KEY-(?:PQ-1|1)?/i.exec(address.slice(at + 1));
      return m ? address.slice(0, at + 1) + m[0] + "\u2026" : address;
    },
    // burn is true for the POST that reads a burn paste, where a 404 can
    // also mean that somebody else read it first.
    loadErrorText: function (status, burn) {
      if (typeof status === "string") status = Number(status);
      if (typeof status !== "number" || !Number.isInteger(status) ||
          status < 100 || status > 599) {
        return "could not reach the server. Check your connection, then reload.";
      }
      if (status === 404 && burn === true) {
        return "paste not found. It may have expired or been deleted, or it was already read.";
      }
      var known = {
        403: "this address is blocked on this instance.",
        404: "paste not found. It may have expired or been deleted.",
        429: "too many requests from your address. Wait a minute, then reload.",
        503: "the server is busy. Reload in a moment.",
        504: "the server took too long to answer. Reload in a moment."
      };
      if (Object.prototype.hasOwnProperty.call(known, status)) return known[status];
      if (status >= 500) return "the server reported an error (" + status + ").";
      return "could not load the paste (status " + status + ").";
    },
    // The expiry for the status bar, from two Unix times in seconds. It
    // rounds down, so it never shows more time than is left. "" when a
    // time is missing or not a number, so the caller leaves the part out.
    expiresIn: function (expiresAt, now) {
      var left = seconds(expiresAt) - seconds(now);
      if (isNaN(left)) return "";
      if (left <= 0) return "expired";
      if (left < 60) return "expires in under a minute";
      if (left < 2 * 3600) return "expires in " + Math.floor(left / 60) + " min";
      if (left < 48 * 3600) return "expires in " + Math.floor(left / 3600) + " h";
      return "expires in " + Math.floor(left / 86400) + " d";
    },
    // Now in Unix seconds from a response's Date header, so a wrong clock
    // on the reader's machine does not matter; from localMs without one.
    serverNow: function (dateHeader, localMs) {
      var ms = typeof dateHeader === "string" ? Date.parse(dateHeader) : NaN;
      return Math.floor((isNaN(ms) ? localMs : ms) / 1000);
    },
    // How a run of ansi.js looks: the classes of view.css for the base
    // colours and the text styles, and inline colours for the rest. Every
    // class name is fixed here and every inline colour is three integers.
    // On a base background, black and white text (0, 7, 8, 15) take the
    // black and the white of view.css that read on it, except grey (8) on
    // black, which keeps its grey. Inverse swaps the colours and draws a
    // missing one with -rev, GitHub's colours for a dark or a light theme;
    // missing text on a base background takes the text colour of that
    // background instead.
    ansiLook: function (style) {
      var fg = style.fg, bg = style.bg, cls = [];
      if (style.inverse === true) {
        fg = style.bg;
        bg = style.fg;
        if (fg === null && !baseColour(bg)) cls.push("ansi-fg-rev");
        if (bg === null) cls.push("ansi-bg-rev");
      }
      var look = { className: "", color: "", background: "" };
      var onBase = baseColour(bg);
      if (onBase && (fg === 0 || (fg === 8 && bg !== 0))) cls.push("ansi-fg-black");
      else if (onBase && (fg === 7 || fg === 15)) cls.push("ansi-fg-white");
      else if (baseColour(fg)) cls.push("ansi-fg-" + fg); else look.color = rgb(fg);
      if (onBase) cls.push("ansi-bg-" + bg); else look.background = rgb(bg);
      if (style.bold === true) cls.push("ansi-bold");
      if (style.dim === true) cls.push("ansi-dim");
      if (style.italic === true) cls.push("ansi-italic");
      if (style.underline === true) cls.push("ansi-underline");
      look.className = cls.join(" ");
      return look;
    }
  };
  if (typeof module !== "undefined" && module.exports) { module.exports = lib; return; }
  var THEMES = {
    "github-light": { file: "theme-github-light.css", dark: false, bg: "#fff", fg: "#24292e" },
    "github-dark": { file: "theme-github-dark.css", dark: true, bg: "#0d1117", fg: "#c9d1d9" },
    "solarized-light": { file: "theme-solarized-light.css", dark: false, bg: "#fdf6e3", fg: "#586e75" },
    "solarized-dark": { file: "theme-solarized-dark.css", dark: true, bg: "#002b36", fg: "#93a1a1" },
    nord: { file: "theme-nord.css", dark: true, bg: "#2e3440", fg: "#d8dee9" },
    "catppuccin-latte": { file: "theme-catppuccin-latte.css", dark: false, bg: "#eff1f5", fg: "#4c4f69" },
    "catppuccin-mocha": { file: "theme-catppuccin-mocha.css", dark: true, bg: "#1e1e2e", fg: "#cdd6f4" }
  };
  // Matches the <link> in view.html, so no second stylesheet loads on a
  // first visit unless the reader's system asks for the light one.
  var SHIPPED_THEME = "github-dark";
  var LANGS = ["plain"].concat(LANGS_REST);

  function storageGet(k) {
    try { return localStorage.getItem(k); } catch (e) { return null; }
  }
  function storageSet(k, v) {
    try { localStorage.setItem(k, v); } catch (e) {}
  }

  var defaultLink = document.getElementById("defaultTheme");
  var userLink = null;
  var c = document.getElementById("c");
  var bar = document.getElementById("bar");

  // Backgrounds and the status-line tint come from the THEMES table, not
  // computed style: stylesheet application timing is not observable reliably.
  function applyTheme(name) {
    var t = THEMES[name];
    if (!t) return;
    if (name !== SHIPPED_THEME) {
      defaultLink.disabled = true;
      if (!userLink) {
        userLink = document.createElement("link");
        userLink.rel = "stylesheet";
        userLink.id = "userTheme";
        document.head.appendChild(userLink);
      }
      userLink.disabled = false;
      // Same tagged directory the server put the shipped theme in.
      userLink.href = defaultLink.href.replace(/[^/]+$/, t.file);
    } else {
      defaultLink.disabled = false;
      if (userLink) userLink.disabled = true;
    }
    document.body.style.background = t.bg;
    // view.css picks the terminal colours for a light or a dark theme.
    document.body.classList.toggle("light", !t.dark);
    bar.style.background = t.bg;
    bar.style.color = t.fg;
    bar.style.borderTopColor = t.dark ? "rgba(255,255,255,0.15)" : "rgba(0,0,0,0.15)";
  }

  var select = document.getElementById("themepick");
  var stored = storageGet("scrip-theme");
  // Use the system theme until the reader saves a preference.
  var systemTheme = window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches
    ? "github-light" : SHIPPED_THEME;
  var current = stored && THEMES[stored] ? stored : systemTheme;

  var groups = { Dark: [], Light: [] };
  Object.keys(THEMES).forEach(function (name) {
    (THEMES[name].dark ? groups.Dark : groups.Light).push(name);
  });
  Object.keys(groups).forEach(function (label) {
    var og = document.createElement("optgroup");
    og.label = label;
    groups[label].sort().forEach(function (name) {
      var opt = document.createElement("option");
      opt.value = name;
      opt.textContent = "• " + name; // bullet: reads as a list when open
      if (name === current) opt.selected = true;
      og.appendChild(opt);
    });
    select.appendChild(og);
  });

  applyTheme(current);

  select.addEventListener("change", function () {
    storageSet("scrip-theme", select.value);
    applyTheme(select.value);
  });

  var slug = location.pathname.slice(1).split("/")[0];
  var params = new URLSearchParams(location.search);
  var lang = params.get("lang");
  var facts = document.getElementById("facts");
  var copyBtn = document.getElementById("copy");
  var langPick = document.getElementById("langpick");
  var raw = "";
  var expiry = "";
  // Without ansi.js a paste shows as it did before colours.
  var ansi = typeof ScripAnsi === "object" && ScripAnsi ? ScripAnsi : null;
  var ansiBtn = document.getElementById("ansitoggle");
  var hasAnsi = false;
  // What copy copies: raw without escape sequences. The page drops the
  // carriage returns.
  var shown = "";
  // The runs of ansi.js when the paste can be shown in colour, else null.
  var runs = null;
  var colours = false;

  // A burn paste opens waiting: nothing is fetched until the reader clicks
  // its button, whose POST is the paste's one read, and no key acts until
  // the paste is shown. Its raw link stays hidden: before that read it
  // would use the paste up, and after it the paste is gone. The bar is
  // hidden too, here as well as in view.css, which may not be applied.
  var burn = "burn" in document.body.dataset;
  var waiting = burn;
  var rawLink = document.getElementById("rawlink");
  if (burn) {
    rawLink.hidden = true;
    bar.hidden = true;
  } else {
    rawLink.href = "/raw/" + slug;
  }

  // Which note an end-to-end encrypted paste gets in place of its text:
  // "read" when the page read armour, "gone" when that read also deleted
  // the paste, "burn" on the page of a burn paste whose address claims a
  // key, which the page never reads. "" while no note shows.
  var e2e = "";
  // What copy copies while the note shows: the address as copiedAddress
  // gives it, the whole key included, to paste where scrip get waits for
  // it. No command line, so the key stays out of the shell history. ""
  // once the paste is gone.
  var wholeAddress = "";

  var linesBtn = document.getElementById("linestoggle");
  var linesOn = storageGet("scrip-lines") !== "off";
  var wrapBtn = document.getElementById("wraptoggle");
  var wrapOn = storageGet("scrip-wrap") !== "off";

  function applyLines() {
    c.classList.toggle("lines", linesOn);
    linesBtn.classList.toggle("off", !linesOn);
    linesBtn.ariaPressed = linesOn ? "true" : "false";
  }
  function applyWrap() {
    c.classList.toggle("nowrap", !wrapOn);
    wrapBtn.classList.toggle("off", !wrapOn);
    wrapBtn.ariaPressed = wrapOn ? "true" : "false";
  }

  linesBtn.addEventListener("click", function () {
    linesOn = !linesOn;
    storageSet("scrip-lines", linesOn ? "on" : "off");
    applyLines();
  });
  wrapBtn.addEventListener("click", function () {
    wrapOn = !wrapOn;
    storageSet("scrip-wrap", wrapOn ? "on" : "off");
    applyWrap();
  });
  applyWrap();
  ansiBtn.addEventListener("click", function () {
    colours = !colours && runs !== null;
    render();
  });

  function writeClipboard(text) {
    // navigator.clipboard is undefined outside a secure context, which a
    // plain-HTTP deployment on a LAN is.
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.position = "fixed";
      ta.style.left = "-9999px";
      document.body.appendChild(ta);
      ta.select();
      var ok = false;
      try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
      document.body.removeChild(ta);
      if (ok) { resolve(); } else { reject(); }
    });
  }

  function flash(btn, cls, label) {
    var span = btn.querySelector(".lbl") || btn;
    var previous = span.textContent;
    span.textContent = label;
    btn.classList.add(cls);
    setTimeout(function () {
      span.textContent = previous;
      btn.classList.remove(cls);
    }, 1600);
  }

  // failed is what the button says when the clipboard refuses the text.
  function copyText(text, btn, failed) {
    writeClipboard(text)
      .then(function () { flash(btn, "done", "copied"); })
      .catch(function () { flash(btn, "failed", failed); });
  }

  function doCopy() {
    // While the note shows, copy takes the whole address. The page shows
    // the key in it cut short, so "select and copy" would not help.
    if (e2e) {
      if (wholeAddress) copyText(wholeAddress, copyBtn, "copy failed");
      return;
    }
    // The paste picks its own colours, so it can draw text in the colour
    // of its background. In plain text everything copy takes can be read.
    if (colours) {
      colours = false;
      render();
    }
    copyText(shown, copyBtn, "select and copy");
  }
  copyBtn.addEventListener("click", doCopy);

  function doDownload() {
    // Download the fetched body; a second /raw request would fail for a burn paste.
    // age -d reads the armour of an encrypted paste from a .age file.
    var ext = e2e ? "age" : lib.extFor(langPick.hidden ? lang : langPick.value);
    var url = URL.createObjectURL(new Blob([raw], { type: "text/plain" }));
    var a = document.createElement("a");
    a.href = url;
    a.download = slug + "." + ext;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }
  document.getElementById("download").addEventListener("click", doDownload);

  // #L7 or #L7-L9. Shift-click extends from the current first line.
  var hits = [];
  function parseHash() {
    var m = /^#L(\d+)(?:-L?(\d+))?$/.exec(location.hash);
    if (!m) return null;
    var a = parseInt(m[1], 10);
    var b = m[2] ? parseInt(m[2], 10) : a;
    return a <= b ? [a, b] : [b, a];
  }
  function paint(range) {
    hits.forEach(function (el) { el.classList.remove("hit"); });
    hits = [];
    if (!range) return;
    var lines = c.querySelectorAll(".line");
    for (var n = range[0]; n <= range[1]; n++) {
      var el = lines[n - 1];
      if (el) { el.classList.add("hit"); hits.push(el); }
    }
  }
  function selectLines(range, scroll) {
    paint(range);
    if (!range) { return; }
    var hash = range[0] === range[1] ? "#L" + range[0] : "#L" + range[0] + "-L" + range[1];
    history.replaceState(null, "", location.pathname + location.search + hash);
    if (scroll && hits.length) {
      hits[0].scrollIntoView({ block: "center" });
    }
  }
  function wireAnchors() {
    c.addEventListener("click", function (e) {
      var line = e.target.closest ? e.target.closest(".line") : null;
      if (!line) return;
      // Only the number gutter, or every click inside the paste would move
      // the anchor and fight text selection.
      if (e.clientX - line.getBoundingClientRect().left > 54) return;
      var all = Array.prototype.indexOf.call(c.querySelectorAll(".line"), line) + 1;
      var existing = parseHash();
      selectLines(e.shiftKey && existing ? [existing[0], all] : [all, all], false);
      e.preventDefault();
    });
    window.addEventListener("hashchange", function () { paint(parseHash()); });
  }

  // Save explicit choices, including "plain", in the URL. Omitting lang
  // enables auto-detection; lang=plain skips highlighting.
  function setLang(name) {
    lang = name;
    params.set("lang", name);
    var q = params.toString();
    history.replaceState(null, "", location.pathname + (q ? "?" + q : "") + location.hash);
    render();
  }
  // Measure the separator glyph separately: its fallback font can be wider
  // than the option text. Size the rule to the longest entry.
  function separatorFor(select, names) {
    var widest = names.reduce(function (a, b) { return b.length > a.length ? b : a; }, "");
    var n = 8;
    try {
      var ctx = document.createElement("canvas").getContext("2d");
      ctx.font = window.getComputedStyle(select).font;
      var dash = ctx.measureText("\u2500").width;
      var target = ctx.measureText("\u2022 " + widest).width;
      if (dash > 0 && target > 0) { n = Math.max(3, Math.round(target / dash)); }
    } catch (e) { /* keep the default */ }
    return new Array(n + 1).join("\u2500");
  }

  function langOption(name, parent) {
    var opt = document.createElement("option");
    opt.value = name;
    opt.textContent = "\u2022 " + name; // same bullet the theme picker uses
    parent.appendChild(opt);
  }
  // Use an optgroup label to separate "plain" from the sorted languages.
  langOption("plain", langPick);
  var rest = document.createElement("optgroup");
  rest.label = separatorFor(langPick, LANGS);
  LANGS_REST.forEach(function (name) { langOption(name, rest); });
  langPick.appendChild(rest);
  langPick.addEventListener("change", function () { setLang(langPick.value); });

  // The page's one write of markup: the rows of the worker's markup, and only
  // when lib.safeMarkup finds nothing in it but spans with a class and
  // escaped text. A paste that ends in carriage returns after its last line
  // feed keeps that row, as plainLines does. Returns "" once the rows are on
  // the page, else the note that says why they are not.
  function wrapLines(html) {
    if (!lib.safeMarkup(html)) return HL_NONE;
    var rows = lib.lineMarkup(html, !/\n$/.test(shown));
    if (rows === null) return HL_DEEP;
    c.innerHTML = rows;
    return "";
  }

  // Highlighting adds a node per token and wrapping adds one per line, and
  // the page builds those nodes itself. Limit both text size and line count
  // to avoid freezing the tab on minified files or newline-heavy pastes.
  var MAX_HL_CHARS = 128 * 1024;
  var MAX_HL_LINES = 20000;
  // Above the highlight limits each line still gets a plain element, for the
  // numbers and #L links. Each costs about 40 µs in Chromium to build, style
  // and lay out, which keeps this many under a second; past it the paste
  // stays one block of text.
  var MAX_NUMBERED_LINES = 25000;

  function tooBigToHighlight(t) {
    return t.length > MAX_HL_CHARS || t.split("\n").length > MAX_HL_LINES;
  }
  // In colour each run of ansi.js is an element of its own.
  var MAX_RUNS = 50000;

  // The same blocks wrapLines makes, built from the text rather than from
  // highlighter markup, so no paste byte is parsed as HTML.
  function plainLines(lines) {
    var frag = document.createDocumentFragment();
    lines.forEach(function (line) {
      var el = document.createElement("span");
      el.className = "line";
      // Chromium draws "\f" as nothing, so a block holding only form feeds
      // is zero pixels tall; a newline keeps it one row, as for an empty line.
      var text = lib.pageText(line);
      el.textContent = lib.drawsNothing(text) ? text + "\n" : text;
      frag.appendChild(el);
    });
    c.textContent = "";
    c.appendChild(frag);
  }

  // The rows of a paste in colour: a .line per line and a span per run of
  // ansi.js, built with createElement and textContent. A row holds no "\r",
  // and a row that would then draw nothing gets a newline, as above.
  function colourLines(list) {
    var frag = document.createDocumentFragment();
    var row = null;
    var drawn = false;
    var count = 0;
    function startRow() {
      row = document.createElement("span");
      row.className = "line";
      drawn = false;
    }
    function endRow() {
      if (!drawn) row.appendChild(document.createTextNode("\n"));
      frag.appendChild(row);
      row = null;
      count++;
    }
    list.forEach(function (run) {
      if (!row) startRow();
      var text = run.text;
      var nl = text.charCodeAt(text.length - 1) === 10;
      text = lib.pageText(nl ? text.slice(0, -1) : text);
      if (text) {
        var el = document.createElement("span");
        var look = lib.ansiLook(run.style);
        if (look.className) el.className = look.className;
        if (look.color) el.style.color = look.color;
        if (look.background) el.style.backgroundColor = look.background;
        el.textContent = text;
        row.appendChild(el);
        if (!lib.drawsNothing(text)) drawn = true;
      }
      if (nl) endRow();
    });
    if (row) endRow();
    if (!count) { startRow(); endRow(); }
    c.textContent = "";
    c.appendChild(frag);
  }

  // Runs once, when the paste has loaded. A paste with escape sequences
  // starts in colour when its runs fit under the limits.
  function readAnsi() {
    hasAnsi = ansi !== null && raw.indexOf("\x1b") >= 0;
    var parsed = hasAnsi ? ansi.parse(raw, MAX_RUNS) : null;
    shown = parsed ? parsed.text : raw;
    runs = parsed && !tooBigToHighlight(shown) ? parsed.runs : null;
    colours = runs !== null;
    ansiBtn.hidden = runs === null;
  }

  function humanBytes(n) {
    if (n >= 1048576) return (n / 1048576).toFixed(1) + " MiB";
    if (n >= 1024) return Math.round(n / 1024) + " KiB";
    return n + " B";
  }

  // X-Scrip-Incomplete names the timeout that ended a TCP upload. Only the
  // two known values show a notice, and only as the fixed text below.
  var INCOMPLETE = {
    idle: "This upload ended on a timeout, not when the sender closed the " +
      "connection, so it may be incomplete. With netcat, -N or -q1 closes it.",
    deadline: "This upload reached the time limit for one paste and was cut off there."
  };

  // X-Scrip-Burn: 1 comes with the read that deleted a burn paste.
  var BURNED = "This paste was deleted on the server when you opened it. " +
    "Copy or download it now. A reload shows nothing.";
  // The server deletes a burn paste as it sends the headers, so a body that
  // breaks off after them cannot be fetched again.
  var BURN_CUT = "the paste was deleted on the server when you opened it, but its " +
    "text did not arrive. A reload shows nothing.";

  // One notice above the paste, with a line for each that applies.
  function showNotices(burned, incomplete) {
    var note = document.getElementById("incomplete");
    var lines = [];
    if (burned) lines.push(BURNED);
    if (Object.prototype.hasOwnProperty.call(INCOMPLETE, incomplete)) lines.push(INCOMPLETE[incomplete]);
    if (!note || !lines.length) return;
    note.textContent = lines.join("\n");
    note.hidden = false;
  }

  // Highlighting runs in a worker: a page can stop a worker but not its own
  // thread, and some grammars take minutes on the wrong paste. There is one
  // worker at a time with one job at a time. job is the job sent last, until
  // its rows are on the page or the page gives up on it.
  var worker = null;
  var workerReady = false;
  var job = null;
  var jobCount = 0;
  // The status bar of the last render, for a note that comes after it.
  var factParts = [];
  var HL_SLOW = "highlighting off, it took longer than 2 s";
  var HL_NONE = "highlighting off, not available in this browser";
  var HL_DEEP = "highlighting off, nested too deeply";
  // Whether the rows on the page are in the paste's own colours.
  var inColour = false;
  // A #L link scrolls the page once, when the first rows are on it.
  var scrollToHash = false;

  function startWorker() {
    if (worker) return;
    var w;
    try {
      // The tagged directory of the shipped theme: a changed worker gets a new URL.
      w = new Worker(defaultLink.href.replace(/[^/]+$/, "hlworker.js"));
    } catch (e) {
      return;
    }
    w.onmessage = function (e) { if (w === worker) fromWorker(e.data); };
    w.onerror = function () { if (w === worker) failed(); };
    worker = w;
    workerReady = false;
  }

  function stopWorker() {
    if (worker) worker.terminate();
    worker = null;
  }

  // The worker did not load, or a pass threw. It is not used again.
  function failed() {
    stopWorker();
    if (job) giveUp(HL_NONE);
  }

  function fromWorker(data) {
    if (data && data.ready === true) {
      workerReady = true;
      if (job && !job.sent) postJob();
    } else if (data && job && job.sent && !job.answer && data.id === job.id) {
      clearTimeout(job.limit);
      job.answer = data;
      showAnswer();
    }
  }

  // Sends the text to the worker. Until the answer the page keeps what it
  // shows, "loading…" or the rows before, for HL_WAIT_MS, and then draws
  // plain rows. A worker that is ready late gets HL_WAIT_MS from then on.
  // Rows in the paste's own colours go at once: copy promises to show in
  // plain text what it copied.
  function highlight(lines, fromColour) {
    setClass(LANGS_REST.indexOf(lang) >= 0 ? "language-" + lang + " hljs" : "hljs");
    langPick.value = lib.pickerLang(c.className);
    job = { id: ++jobCount, text: lib.pageText(shown), lang: lang || null, lines: lines };
    if (fromColour) drawPlain();
    startWorker();
    if (!worker) {
      giveUp(HL_NONE);
      return;
    }
    job.wait = setTimeout(drawPlain, lib.HL_WAIT_MS);
    if (workerReady) postJob();
  }

  // The limit runs from here, when a worker that is ready has the job.
  function postJob() {
    job.sent = true;
    worker.postMessage({ id: job.id, text: job.text, lang: job.lang, sample: lib.detectSample(job.text) });
    job.limit = setTimeout(function () { giveUp(HL_SLOW); }, lib.HL_LIMIT_MS);
    clearTimeout(job.wait);
    job.wait = setTimeout(drawPlain, lib.HL_WAIT_MS);
  }

  function setClass(names) {
    c.className = names;
    applyLines();
    applyWrap();
  }

  function drawPlain() {
    if (!job || job.plain) return;
    job.plain = true;
    plainLines(job.lines);
    rowsShown();
  }

  // A pass that has not answered is stopped with its worker, so the tab
  // never runs two.
  function endJob() {
    if (!job) return;
    clearTimeout(job.wait);
    clearTimeout(job.limit);
    if (job.sent && !job.answer) stopWorker();
    job = null;
  }

  // The plain rows stay, or come now, and the status bar says why.
  function giveUp(note) {
    stopWorker();
    drawPlain();
    endJob();
    facts.textContent = factParts.concat(note).join(" · ");
  }

  function selecting() {
    var sel = window.getSelection ? window.getSelection() : null;
    return !!sel && !sel.isCollapsed && sel.containsNode(c, true);
  }

  function showAnswer() {
    var a = job.answer;
    if (a.lang === null) {
      // Nothing detected.
      setClass("hljs");
      langPick.value = lib.pickerLang(c.className);
      drawPlain();
      endJob();
      return;
    }
    // Plain rows with text selected in them stay until the selection is gone.
    if (job.plain && selecting()) return;
    // A refusal or a throw ends the job, so that a selection change does not
    // build the rows again.
    var why = HL_NONE;
    try {
      if (typeof a.lang === "string" && /^[a-z0-9_-]+$/.test(a.lang)) why = wrapLines(a.html);
    } catch (e) {
      why = HL_NONE;
    }
    if (why) {
      giveUp(why);
      return;
    }
    // The classes highlight.js left on the element: the name asked for, then
    // the grammar's own name if it differs; or the guess.
    setClass(a.named === true && job.lang
      ? "language-" + job.lang + " hljs" + (a.lang === job.lang ? "" : " language-" + a.lang)
      : "hljs language-" + a.lang);
    langPick.value = lib.pickerLang(c.className);
    endJob();
    rowsShown();
  }

  document.addEventListener("selectionchange", function () {
    if (job && job.answer && !selecting()) showAnswer();
  });

  function rowsShown() {
    if (scrollToHash && c.querySelector(".line")) {
      scrollToHash = false;
      selectLines(parseHash(), true);
    } else {
      paint(parseHash());
    }
  }

  // The note of an end-to-end encrypted paste. Anybody can paste text
  // that starts with the armour line, so it says what the paste looks
  // like and promises nothing about what is in it.
  var E2E_WHAT = "This paste is end-to-end encrypted with age. " +
    "Neither the server nor this page can read it.";
  var E2E_ONCE = "It can be read once, and reading it here would delete it without showing it.";
  var E2E_HOW = "To read it, run scrip get in a shell, paste the address of this page " +
    "and press Enter. Pasting the address after scrip get on the command line " +
    "would put the key in your shell history.";
  var E2E_NO_KEY = "Without a key in the address, scrip get asks for the passphrase " +
    "or uses your own age or ssh key.";
  var E2E_GONE = "This paste is end-to-end encrypted with age. " +
    "Reading it here deleted it on the server, so scrip get can no longer fetch it.";
  var E2E_SAVE = "Download it now, before you close this page: only the page's memory " +
    "still holds it. Read the file with age -d and the passphrase or your own key.";

  // Puts the note where the paste would go, with the bar that fits it,
  // and never the armour. Every sentence is fixed; the address is the one
  // part from outside, and it goes in as text.
  function showNote() {
    // load() started the worker before it knew that the paste is armour.
    // A language change while the paste loaded made a job, with no text
    // in it, whose timers would draw over the note. Both end here.
    endJob();
    stopWorker();
    bar.classList.add("e2e");
    langPick.hidden = true;
    linesBtn.hidden = true;
    wrapBtn.hidden = true;
    ansiBtn.hidden = true;
    copyBtn.hidden = e2e === "gone";
    if (e2e !== "burn") {
      var parts = [humanBytes(new Blob([raw]).size)];
      if (expiry) parts.push(expiry);
      facts.textContent = parts.join(" · ");
    }
    var address = lib.copiedAddress(location);
    wholeAddress = e2e === "gone" ? "" : address;
    var paras = e2e === "gone" ? [E2E_GONE, E2E_SAVE] :
      [e2e === "burn" ? E2E_WHAT + " " + E2E_ONCE : E2E_WHAT, E2E_HOW, null];
    if (e2e === "read" && !lib.claimsKey(location.hash.slice(1))) paras.push(E2E_NO_KEY);
    c.className = "hljs";
    c.textContent = "";
    paras.forEach(function (text, i) {
      if (i) c.appendChild(document.createTextNode("\n\n"));
      if (text !== null) {
        c.appendChild(document.createTextNode(text));
        return;
      }
      // null stands for the address and its button.
      var addr = document.createElement("span");
      addr.className = "address";
      addr.textContent = lib.shownAddress(address);
      var btn = document.createElement("button");
      btn.type = "button";
      btn.className = "getcopy";
      btn.title = "copy the whole address";
      btn.textContent = "copy";
      btn.addEventListener("click", function () { copyText(address, btn, "copy failed"); });
      c.appendChild(addr);
      c.appendChild(document.createTextNode(" "));
      c.appendChild(btn);
    });
  }

  function render() {
    // Nothing of an encrypted paste goes into the page or to the worker.
    if (e2e) return;
    // A new render replaces the job before it, answered or not.
    endJob();
    var fromColour = inColour;
    inColour = false;
    // Trailing newline trimmed first, or the count is one ahead of the rows
    // wrapLines renders.
    var lines = shown.replace(/\n$/, "").split("\n");
    var parts = [humanBytes(new Blob([raw]).size), lines.length + " lines"];
    factParts = parts;
    if (expiry) parts.push(expiry);
    // Escape sequences whose colours are over the limits.
    var coloursOff = hasAnsi && runs === null;
    ansiBtn.classList.toggle("off", !colours);
    ansiBtn.ariaPressed = colours ? "true" : "false";
    if (lines.length > MAX_NUMBERED_LINES) {
      c.className = "hljs";
      c.textContent = lib.pageText(shown);
      parts.push((coloursOff ? "highlighting, colours and line numbers off" :
        "highlighting and line numbers off") + ", over " + MAX_NUMBERED_LINES + " lines");
      linesBtn.hidden = true;
      langPick.hidden = true;
      applyWrap();
      facts.textContent = parts.join(" · ");
      return;
    }
    var big = tooBigToHighlight(shown);
    var toWorker = false;
    if (colours) {
      c.className = "hljs"; // theme colours wherever the paste sets none
      langPick.hidden = true;
      colourLines(runs);
      inColour = true;
    } else if (coloursOff || big) {
      c.className = "hljs";
      parts.push(!coloursOff ? "highlighting off, large paste" :
        big ? "highlighting and colours off, large paste" :
        "highlighting and colours off, too many colour changes");
      langPick.hidden = true;
      plainLines(lines);
    } else {
      langPick.hidden = false;
      if (lang === "plain") {
        c.className = "hljs"; // theme colours, no tokenizer pass
        langPick.value = lib.pickerLang(c.className);
        plainLines(lines);
      } else {
        toWorker = true;
      }
    }
    applyLines();
    applyWrap();
    facts.textContent = parts.join(" · ");
    if (toWorker) highlight(lines, fromColour);
    else rowsShown();
  }

  document.addEventListener("keydown", function (e) {
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    // A burn page with a key waits for good, and y copies its address.
    if (waiting && !(e2e && e.key === "y")) return;
    var t = e.target.tagName;
    if (t === "INPUT" || t === "SELECT" || t === "TEXTAREA") return;
    if (e.key === "y") { doCopy(); }
    else if (e.key === "r" && !burn) { window.open("/raw/" + slug, "_blank", "noopener"); }
    else if (e.key === "d") { doDownload(); }
    else if (e.key === "w" && !wrapBtn.hidden) { wrapBtn.click(); }
    else if (e.key === "l" && !linesBtn.hidden) { linesBtn.click(); }
    else if (e.key === "c" && !ansiBtn.hidden) { ansiBtn.click(); }
    else { return; }
    e.preventDefault();
  });

  // Fetches the paste and shows it: with GET as soon as the page of a
  // normal paste loads, with POST when the button of a burn paste is clicked.
  function load(method) {
    var burned = false;
    var incomplete = null;
    // The worker loads while the paste is fetched. ?lang=plain needs none.
    if (lang !== "plain") startWorker();
    fetch("/raw/" + slug, { method: method })
      .then(function (r) {
        if (!r.ok) throw new Error(r.status);
        burned = r.headers.get("X-Scrip-Burn") === "1";
        incomplete = r.headers.get("X-Scrip-Incomplete");
        lang = lib.startLang(params.get("lang"), r.headers.get("X-Scrip-Lang"));
        // A paste that this read deleted has no time left to show.
        expiry = burned ? "" : lib.expiresIn(r.headers.get("X-Scrip-Expires"),
          lib.serverNow(r.headers.get("Date"), Date.now()));
        return r.text();
      })
      .then(function (t) {
        raw = t;
        // The bar and the keys of a burn paste wait for the paste, and so
        // do the notices: a body that breaks off leaves nothing to copy.
        waiting = false;
        bar.hidden = false;
        delete document.body.dataset.burn;
        // The read of a burn page's button always deletes the paste. The
        // note of such a paste says so in place of the burn notice.
        if (lib.isArmour(t)) e2e = burned || burn ? "gone" : "read";
        showNotices(burned && !e2e, incomplete);
        if (e2e) {
          showNote();
          return;
        }
        readAnsi();
        scrollToHash = true;
        render();
        wireAnchors();
      })
      .catch(function (e) {
        c.textContent = burned ? BURN_CUT : lib.loadErrorText(Number(e && e.message), burn);
      });
  }

  if (burn && lib.claimsKey(location.hash.slice(1))) {
    // A link with a key is what scrip -e makes. Reading the paste here
    // would delete it and show only armour, so the page offers no read
    // and fetches nothing. A key cut short or damaged counts as well, as
    // in scrip get, so the paste waits for a link with the whole key.
    e2e = "burn";
    showNote();
  } else if (burn) {
    var readBtn = document.getElementById("burnread");
    var asked = false;
    readBtn.hidden = false;
    readBtn.addEventListener("click", function () {
      if (asked) return;
      asked = true;
      c.textContent = "loading…"; // also takes the button off the page
      load("POST");
    });
  } else {
    load("GET");
  }
})();

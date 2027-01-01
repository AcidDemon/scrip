// The theme table in assets/view.js, checked against the stylesheets it loads
// and against the base16 template the three written themes came from.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { openPaste } = require("./stub-page.js");

const ASSETS = path.join(__dirname, "../../assets");

function rules(css) {
  const out = [];
  for (const [, selectors, body] of css.replace(/\/\*[\s\S]*?\*\//g, "").matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
    const decls = {};
    for (const d of body.split(";")) {
      const i = d.indexOf(":");
      if (i > 0) decls[d.slice(0, i).trim()] = d.slice(i + 1).trim();
    }
    out.push({ selectors: selectors.split(",").map((s) => s.trim()), decls, hasBody: body.trim() !== "" });
  }
  return out;
}

function hex(c) {
  assert.match(c, /^#([0-9a-f]{3}){1,2}$/i, `not a colour: ${c}`);
  let v = c.slice(1).toLowerCase();
  if (v.length === 3) v = [...v].map((d) => d + d).join("");
  return "#" + v;
}

// The colours a stylesheet gives the .hljs element itself: code.hljs and
// .hljs both match it. Nord sets the two in separate rules, one of them
// grouped with .hljs-subst.
function hljsColours(css) {
  const found = { color: [], background: [] };
  for (const rule of rules(css)) {
    if (!rule.selectors.some((s) => /^(?:pre\s+)?(?:code)?\.hljs$/.test(s.replace(/\s+/g, " ")))) continue;
    for (const prop of Object.keys(found)) {
      if (rule.decls[prop] !== undefined) found[prop].push(rule.decls[prop]);
    }
  }
  for (const prop of Object.keys(found)) {
    assert.equal(found[prop].length, 1, `.hljs sets ${prop} ${found[prop].length} times`);
  }
  return { color: found.color[0], background: found.background[0] };
}

async function pickerThemes() {
  const page = await openPaste({ body: "x" });
  const pick = page.elements.themepick;
  const names = pick.children.flatMap((group) => group.children.map((option) => option.value));
  return names.map((name) => {
    pick.value = name;
    pick.dispatch("change");
    const link = page.elements.defaultTheme.disabled
      ? page.head.children.find((el) => el.tagName === "LINK" && !el.disabled)
      : page.elements.defaultTheme;
    assert.ok(link && link.href, `${name}: no stylesheet href`);
    return {
      name,
      file: path.basename(link.href),
      bg: page.body.style.background,
      fg: page.elements.bar.style.color,
    };
  });
}

test("each theme's stylesheet gives .hljs the background and text colour of the table", async () => {
  const themes = await pickerThemes();
  assert.equal(themes.length, 16);
  for (const t of themes) {
    const css = fs.readFileSync(path.join(ASSETS, t.file), "utf8");
    const got = hljsColours(css);
    assert.equal(hex(got.background), hex(t.bg), `${t.name}: background in ${t.file}`);
    assert.equal(hex(got.color), hex(t.fg), `${t.name}: text colour in ${t.file}`);
  }
});

const SCHEMES = {
  "theme-everforest-dark.css": [
    "#2d353b", "#343f44", "#475258", "#859289", "#9da9a0", "#d3c6aa", "#e6e2cc", "#fdf6e3",
    "#e67e80", "#e69875", "#dbbc7f", "#a7c080", "#83c092", "#7fbbb3", "#d699b6", "#9da9a0",
  ],
  "theme-kanagawa.css": [
    "#1f1f28", "#16161d", "#223249", "#54546d", "#727169", "#dcd7ba", "#c8c093", "#717c7c",
    "#c34043", "#ffa066", "#c0a36e", "#76946a", "#6a9589", "#7e9cd8", "#957fb8", "#d27e99",
  ],
  "theme-rose-pine.css": [
    "#191724", "#1f1d2e", "#26233a", "#6e6a86", "#908caa", "#e0def4", "#e0def4", "#524f67",
    "#eb6f92", "#f6c177", "#ebbcba", "#31748f", "#9ccfd8", "#c4a7e7", "#f6c177", "#524f67",
  ],
};

test("the three written themes follow the base16 template and use only their scheme's colours", () => {
  const dracula = rules(fs.readFileSync(path.join(ASSETS, "theme-dracula.css"), "utf8"))
    .filter((r) => r.hasBody)
    .flatMap((r) => r.selectors)
    .map((s) => s.replace(/\s+/g, ""));
  const expected = [...new Set(dracula)].sort();
  for (const [file, palette] of Object.entries(SCHEMES)) {
    const css = fs.readFileSync(path.join(ASSETS, file), "utf8");
    const selectors = rules(css)
      .filter((r) => r.hasBody)
      .flatMap((r) => r.selectors)
      .map((s) => s.replace(/\s+/g, ""));
    assert.deepEqual([...new Set(selectors)].sort(), expected, `${file}: selectors`);
    const allowed = new Set(palette);
    const colours = [...css.matchAll(/#[0-9a-fA-F]{3,8}\b/g)].map((m) => m[0]);
    for (const c of colours) {
      assert.ok(allowed.has(c), `${file}: colour ${c} is not in the scheme`);
    }
    for (const rule of rules(css)) {
      for (const [prop, value] of Object.entries(rule.decls)) {
        if (prop !== "color" && !prop.startsWith("background") && !prop.endsWith("color")) continue;
        assert.ok(allowed.has(value), `${file}: ${prop}: ${value} is not in the scheme`);
      }
    }
  }
});

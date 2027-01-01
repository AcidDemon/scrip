// The terminal colours of view.css checked against every theme the picker
// offers, for the numbers the comments on them promise. A span's colours
// come from its classes as a browser picks them: the rule with the higher
// specificity wins, and of two equal ones the later.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { ansiLook } = require("../../assets/view.js");
const { openPaste } = require("./stub-page.js");

const PLAIN = { fg: null, bg: null, bold: false, dim: false, italic: false, underline: false, inverse: false };
const RED = 1, GREEN = 2, YELLOW = 3, BLUE = 4;

// WCAG 2 contrast ratio of two colours written #rgb or #rrggbb.
function luminance(hex) {
  assert.match(hex, /^#([0-9a-f]{3}){1,2}$/i, `not a colour: ${hex}`);
  let v = hex.slice(1);
  if (v.length === 3) v = [...v].map((c) => c + c).join("");
  const [r, g, b] = [0, 2, 4].map((i) => {
    const c = parseInt(v.slice(i, i + 2), 16) / 255;
    return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
function contrast(a, b) {
  const [x, y] = [luminance(a), luminance(b)].sort((p, q) => q - p);
  return (x + 0.05) / (y + 0.05);
}

// Every rule of view.css for "#c .ansi-…" or "body.light #c .ansi-…", and
// for the copy button's answer "#copy.x" or "body.light #copy.x".
const RULES = [];
const COPY_RULES = [];
const css = fs.readFileSync(path.join(__dirname, "../../assets/view.css"), "utf8");
for (const [, selectors, body] of css.replace(/\/\*[\s\S]*?\*\//g, "").matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
  const decls = {};
  for (const d of body.split(";")) {
    const i = d.indexOf(":");
    if (i > 0) decls[d.slice(0, i).trim()] = d.slice(i + 1).trim();
  }
  for (const selector of selectors.split(",")) {
    const sel = selector.trim();
    const m = /^(body\.light )?#c ((?:\.ansi-[a-z0-9-]+)+)$/.exec(sel);
    if (m) {
      const light = m[1] !== undefined;
      const classes = m[2].split(".").filter(Boolean);
      const spec = [1, classes.length + (light ? 1 : 0), light ? 1 : 0];
      RULES.push({ light, classes, spec, order: RULES.length, decls });
      continue;
    }
    const copy = /^(body\.light )?#copy\.([a-z0-9-]+)$/.exec(sel);
    if (copy) {
      const light = copy[1] !== undefined;
      const spec = [1, light ? 2 : 1, light ? 1 : 0];
      COPY_RULES.push({ light, cls: copy[2], spec, order: COPY_RULES.length, decls });
    }
  }
}

function beats(a, b) {
  for (let k = 0; k < 3; k++) if (a.spec[k] !== b.spec[k]) return a.spec[k] > b.spec[k];
  return a.order > b.order;
}

// The value a span with these classes gets for prop, or undefined.
function cascade(light, classes, prop) {
  let best = null;
  for (const r of RULES) {
    if (r.light && !light) continue;
    if (!(prop in r.decls) || !r.classes.every((c) => classes.includes(c))) continue;
    if (best === null || beats(r, best)) best = r;
  }
  return best === null ? undefined : best.decls[prop];
}

// The value the copy button gets for prop when it carries class cls, or
// undefined. A light rule beats the dark one, as in a browser.
function copyCascade(light, cls, prop) {
  let best = null;
  for (const r of COPY_RULES) {
    if (r.light && !light) continue;
    if (r.cls !== cls || !(prop in r.decls)) continue;
    if (best === null || beats(r, best)) best = r;
  }
  return best === null ? undefined : best.decls[prop];
}

// How a run in this style shows in a theme: which rules set its text and
// background, and the colours it ends up with.
function shown(theme, style) {
  const look = ansiLook({ ...PLAIN, ...style });
  assert.equal(look.color + look.background, "", "base colours are classes");
  const classes = look.className.split(" ").filter(Boolean);
  const text = cascade(theme.light, classes, "color");
  const back = cascade(theme.light, classes, "background-color");
  return { classes, text: text || theme.fg, back: back || theme.bg, setText: text !== undefined };
}

// The themes of the picker, each with the colours applyTheme gives it.
async function pickerThemes() {
  const page = await openPaste({ body: "x" });
  const pick = page.elements.themepick;
  const names = pick.children.flatMap((group) => group.children.map((option) => option.value));
  return names.map((name) => {
    pick.value = name;
    pick.dispatch("change");
    return {
      name,
      light: page.body.classList.contains("light"),
      bg: page.body.style.background,
      fg: page.elements.bar.style.color,
    };
  });
}

const fmt = (r) => r.toFixed(2);

test("the picker offers seven themes, dark and light, each with its colours", async () => {
  const themes = await pickerThemes();
  assert.equal(themes.length, 7);
  assert.deepEqual([...new Set(themes.map((t) => t.light))].sort(), [false, true]);
  for (const t of themes) {
    luminance(t.bg);
    luminance(t.fg);
  }
  // the 16 base colours, once for the dark and once for the light themes
  for (const light of [false, true]) {
    for (let n = 0; n < 16; n++) {
      for (const [name, prop] of [[`ansi-fg-${n}`, "color"], [`ansi-bg-${n}`, "background-color"]]) {
        const found = RULES.filter((r) => r.light === light && r.classes.join() === name && prop in r.decls);
        assert.equal(found.length, 1, `${light ? "light" : "dark"} ${name}`);
      }
    }
  }
});

test("every text colour reads on the background of every theme, as the comment says", async () => {
  const low = [];
  for (const t of await pickerThemes()) {
    for (let n = 0; n < 16; n++) {
      const s = shown(t, { fg: n });
      assert.ok(s.setText, `${t.name}: no rule sets text ${n}`);
      const min = (!t.light && n === 0) || (t.light && (n === 7 || n === 15)) ? 3 : 4.5;
      const r = contrast(s.text, t.bg);
      if (r < min) low.push(`${t.name}: text ${n} ${s.text} on ${t.bg} is ${fmt(r)}, under ${min}`);
    }
  }
  assert.deepEqual(low, []);
});

test("each background sets white or black text, whichever reads better, at 4.5:1 or more", async () => {
  const low = [];
  for (const t of await pickerThemes()) {
    for (let n = 0; n < 16; n++) {
      // inverse text in colour n has background n and no text colour
      for (const style of [{ bg: n }, { fg: n, inverse: true }]) {
        const s = shown(t, style);
        assert.ok(s.setText, `${t.name}: background ${n} sets no text colour`);
        assert.ok(["#ffffff", "#000000"].includes(s.text), `${t.name}: text on ${n} is ${s.text}`);
        const other = s.text === "#ffffff" ? "#000000" : "#ffffff";
        const r = contrast(s.text, s.back);
        if (r < 4.5 || r < contrast(other, s.back)) {
          low.push(`${t.name}: ${JSON.stringify(style)} ${s.text} on ${s.back} is ${fmt(r)}`);
        }
      }
    }
  }
  assert.deepEqual(low, []);
});

test("a text colour the paste sets wins over the text colour of its background", async () => {
  for (const t of await pickerThemes()) {
    for (let fg = 1; fg < 15; fg++) {
      if (fg === 7 || fg === 8) continue; // black and white: the next test
      const alone = shown(t, { fg }).text;
      for (let bg = 0; bg < 16; bg++) {
        assert.equal(shown(t, { fg, bg }).text, alone, `${t.name}: text ${fg} on ${bg}`);
      }
    }
  }
});

test("black and white text on the backgrounds ls gives special files reads at 3:1 or more", async () => {
  // 30;41, 30;42, 30;43, 37;41 and 37;44, and the same with 90 and 97
  const pairs = [];
  for (const fg of [0, 8]) for (const bg of [RED, GREEN, YELLOW]) pairs.push([fg, bg]);
  for (const fg of [7, 15]) for (const bg of [RED, BLUE]) pairs.push([fg, bg]);
  const low = [];
  for (const t of await pickerThemes()) {
    for (const [fg, bg] of pairs) {
      const s = shown(t, { fg, bg });
      assert.equal(s.text, fg === 0 || fg === 8 ? "#000000" : "#ffffff", `${t.name}: ${fg} on ${bg}`);
      const r = contrast(s.text, s.back);
      if (r < 3) low.push(`${t.name}: ${fg} on ${bg}, ${s.text} on ${s.back}, is ${fmt(r)}`);
    }
  }
  assert.deepEqual(low, []);
});

test("grey text on black keeps its grey and reads at 3:1 or more", async () => {
  const low = [];
  for (const t of await pickerThemes()) {
    const s = shown(t, { fg: 8, bg: 0 });
    assert.deepEqual(s.classes, ["ansi-fg-8", "ansi-bg-0"], t.name);
    assert.equal(s.text, shown(t, { fg: 8 }).text, `${t.name}: grey on black is ${s.text}`);
    const r = contrast(s.text, s.back);
    if (r < 3) low.push(`${t.name}: 8 on 0, ${s.text} on ${s.back}, is ${fmt(r)}`);
  }
  assert.deepEqual(low, []);
});

test("the coloured text ls draws on a background reads at 3:1 or more", async () => {
  // Broken links 40;31, pipes and devices 40;33 (npm's ERR! is 31;40), and
  // folders anyone may write to 34;42, which no green can carry on the dark
  // themes while black on green keeps 3:1.
  const low = [];
  for (const t of await pickerThemes()) {
    const pairs = [[RED, 0], [YELLOW, 0]];
    if (t.light) pairs.push([BLUE, GREEN]);
    for (const [fg, bg] of pairs) {
      const s = shown(t, { fg, bg, bold: true });
      const r = contrast(s.text, s.back);
      if (r < 3) low.push(`${t.name}: ${fg} on ${bg}, ${s.text} on ${s.back}, is ${fmt(r)}`);
    }
  }
  assert.deepEqual(low, []);
});

test("inverse without colours reads at 4.5:1 or more", async () => {
  for (const t of await pickerThemes()) {
    const s = shown(t, { inverse: true });
    assert.deepEqual(s.classes, ["ansi-fg-rev", "ansi-bg-rev"]);
    assert.ok(contrast(s.text, s.back) >= 4.5, `${t.name}: ${s.text} on ${s.back}`);
  }
});

test("the copy button's answer reads on the bar in every theme, text and border", async () => {
  const themes = await pickerThemes();
  assert.ok(themes.length > 0, "the picker offers themes");
  const low = [];
  let checked = 0;
  for (const theme of themes) {
    const answers = [];
    for (const copyFails of [false, true]) {
      const seen = [];
      for (const [how, copy] of [
        ["the copy button", (page) => page.elements.copy.click()],
        ["y", (page) => page.press("y")],
      ]) {
        const page = await openPaste({ body: "x", copyFails });
        page.elements.themepick.value = theme.name;
        page.elements.themepick.dispatch("change");
        copy(page);
        await new Promise((resolve) => setImmediate(resolve));
        assert.equal(
          page.copied.length,
          copyFails ? 0 : 1,
          `${theme.name} (${how}): copy wrote ${page.copied.length} times`,
        );
        const button = page.elements.copy;
        const classes = button.className.split(/\s+/).filter(Boolean);
        assert.equal(
          classes.length,
          1,
          `${theme.name} (${how}): copy button classes are ${JSON.stringify(button.className)}`,
        );
        const label = button.querySelector(".lbl").textContent;
        assert.ok(label, `${theme.name} (${how}): copy button has no label`);
        seen.push({
          cls: classes[0],
          label,
          light: page.body.classList.contains("light"),
          bg: page.elements.bar.style.background,
        });
      }
      const [byButton, byKey] = seen;
      assert.equal(byButton.cls, byKey.cls, `${theme.name}: the button and y give different classes`);
      assert.equal(byButton.label, byKey.label, `${theme.name}: the button and y give different labels`);
      assert.equal(byButton.light, theme.light, `${theme.name}: light class`);
      assert.equal(byButton.bg, theme.bg, `${theme.name}: bar background`);
      answers.push(byButton);
    }
    assert.notEqual(answers[0].cls, answers[1].cls, `${theme.name}: both answers have the same class`);
    assert.notEqual(answers[0].label, answers[1].label, `${theme.name}: both answers have the same label`);
    for (const { cls, label, light, bg } of answers) {
      const color = copyCascade(light, cls, "color");
      assert.ok(color, `${theme.name}: no color rule for #copy.${cls}`);
      const border = copyCascade(light, cls, "border-color") || color;
      const bad = [];
      for (const [prop, value] of [["color", color], ["border-color", border]]) {
        checked += 1;
        const r = contrast(value, bg);
        if (r < 4.5) bad.push(`${prop} ${value} is ${fmt(r)}`);
      }
      if (bad.length) low.push(`${theme.name}: "${label}" on ${bg}: ${bad.join(", ")}`);
    }
  }
  assert.deepEqual(low, []);
  assert.equal(checked, themes.length * 2 * 2);
});

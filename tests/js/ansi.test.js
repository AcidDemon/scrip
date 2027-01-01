const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { parse } = require("../../assets/ansi.js");

const E = "\x1b";

// A style as a short string, "fg1 bold", so a test reads like the output.
function sum(style) {
  const colour = (c) => (Array.isArray(c) ? `(${c.join(",")})` : String(c));
  const out = [];
  if (style.fg !== null) out.push("fg" + colour(style.fg));
  if (style.bg !== null) out.push("bg" + colour(style.bg));
  for (const k of ["bold", "dim", "italic", "underline", "inverse"]) if (style[k]) out.push(k);
  return out.join(" ");
}

function runs(text, maxRuns) {
  return parse(text, maxRuns).runs.map((r) => [r.text, sum(r.style)]);
}

// The style of the first run after an SGR sequence with these parameters.
function after(params, before = "") {
  return sum(parse(`${before}${E}[${params}mx`).runs.at(-1).style);
}

test("each SGR code sets or clears its attribute", () => {
  assert.equal(after("1"), "bold");
  assert.equal(after("2"), "dim");
  assert.equal(after("3"), "italic");
  assert.equal(after("4"), "underline");
  assert.equal(after("7"), "inverse");
  const all = `${E}[1;2;3;4;7;31;42m`;
  assert.equal(after("0", all), "");
  assert.equal(after("", all), "", "an empty parameter list is a reset");
  assert.equal(after("22", all), "fg1 bg2 italic underline inverse");
  assert.equal(after("23", all), "fg1 bg2 bold dim underline inverse");
  assert.equal(after("24", all), "fg1 bg2 bold dim italic inverse");
  assert.equal(after("27", all), "fg1 bg2 bold dim italic underline");
  assert.equal(after("39", all), "bg2 bold dim italic underline inverse");
  assert.equal(after("49", all), "fg1 bold dim italic underline inverse");
});

test("each base colour code gives its number", () => {
  for (let i = 0; i < 8; i++) {
    assert.equal(after(String(30 + i)), `fg${i}`);
    assert.equal(after(String(40 + i)), `bg${i}`);
    assert.equal(after(String(90 + i)), `fg${i + 8}`);
    assert.equal(after(String(100 + i)), `bg${i + 8}`);
  }
});

test("256 colours: the base 16 stay numbers, the rest come from xterm's table", () => {
  assert.equal(after("38;5;1"), "fg1");
  assert.equal(after("48;5;15"), "bg15");
  assert.equal(after("38;5;16"), "fg(0,0,0)");
  assert.equal(after("38;5;196"), "fg(255,0,0)");
  assert.equal(after("48;5;21"), "bg(0,0,255)");
  assert.equal(after("38;5;67"), "fg(95,135,175)");
  assert.equal(after("38;5;231"), "fg(255,255,255)");
  assert.equal(after("38;5;232"), "fg(8,8,8)");
  assert.equal(after("48;5;255"), "bg(238,238,238)");
});

test("true colour sets three integers", () => {
  assert.equal(after("38;2;12;34;56"), "fg(12,34,56)");
  assert.equal(after("48;2;0;0;0"), "bg(0,0,0)");
  assert.equal(after("38;2;255;255;255;48;2;1;2;3;1"), "fg(255,255,255) bg(1,2,3) bold");
});

test("a value over 255 is ignored, not clamped, and its parameters are used up", () => {
  assert.equal(after("38;5;256"), "");
  assert.equal(after("38;2;256;0;0"), "");
  assert.equal(after("48;2;0;0;99999999999999999999"), "");
  assert.equal(after("38;5;300", `${E}[32m`), "fg2", "the colour stays as it was");
  assert.equal(after("38;5;300;1"), "bold", "the next parameter still counts");
  assert.equal(after("38;2;300;1;1;4"), "underline");
});

test("a short or unknown colour form ignores the rest of its sequence", () => {
  assert.equal(after("38;5"), "");
  assert.equal(after("38;2;1;2"), "");
  assert.equal(after("1;38"), "bold");
  assert.equal(after("38;7;1"), "", "the 1 after an unknown form is not bold");
  assert.equal(after("31;48;3;4"), "fg1");
});

test("the underline colour is skipped whole", () => {
  assert.equal(after("58;5;1"), "", "its 1 is not bold");
  assert.equal(after("58;2;1;3;4"), "", "its numbers are not dim, italic or underline");
  assert.equal(after("58;5;9;31"), "fg1");
});

test("an unknown number is ignored", () => {
  for (const n of ["5", "6", "8", "9", "21", "25", "53", "60", "99", "108", "999", "65536"]) {
    assert.equal(after(n), "", n);
  }
  assert.equal(after("5;31;53"), "fg1");
  assert.equal(after("00031"), "fg1", "leading zeros are fine");
});

test("16 parameters apply, 17 drop the whole sequence", () => {
  const sixteen = Array(15).fill("1").concat("31").join(";");
  assert.equal(after(sixteen), "fg1 bold");
  const seventeen = Array(16).fill("1").concat("31").join(";");
  assert.equal(after(seventeen), "");
  assert.equal(after(seventeen, `${E}[4m`), "underline", "and changes nothing");
  assert.equal(after(";".repeat(16), `${E}[4m`), "underline", "empty parameters count");
});

test("only digits and semicolons make an SGR sequence", () => {
  assert.equal(after(">4;2"), "", "xterm's modifyOtherKeys ends in m too");
  assert.equal(after("?1"), "");
  assert.equal(after("38:2:255:0:0"), "", "colon forms are not read");
  assert.equal(after("1 "), "");
  assert.deepEqual(runs(`${E}[>4;2ma`), [["a", ""]]);
});

test("a reset in the middle of a line", () => {
  assert.deepEqual(runs(`${E}[1;31merror${E}[0m: it broke\n`), [
    ["error", "fg1 bold"],
    [": it broke\n", ""],
  ]);
});

test("a style runs on over a line break, with a run for each line", () => {
  assert.deepEqual(runs(`a${E}[32mb\nc\nd${E}[mz`), [
    ["a", ""],
    ["b\n", "fg2"],
    ["c\n", "fg2"],
    ["d", "fg2"],
    ["z", ""],
  ]);
});

test("runs in the same style are joined, style changes without text leave no run", () => {
  assert.deepEqual(runs(`a${E}[0mb${E}[31m${E}[32m${E}[Kc${E}[32md`), [
    ["ab", ""],
    ["cd", "fg2"],
  ]);
});

test("a long line of sequences that change nothing parses in linear time", () => {
  // Joining a run and then reading its last character copied the whole
  // run each time: 1 MiB of ESC[K took 26 s.
  for (const seq of [`${E}[K`, `${E}[31m`]) {
    const text = `${seq}x`.repeat(1 << 18);
    const start = performance.now();
    const r = parse(text);
    const ms = performance.now() - start;
    assert.ok(ms < 1000, `${JSON.stringify(seq)}: ${Math.round(ms)} ms`);
    assert.equal(r.runs.length, 1);
    assert.equal(r.runs[0].text, "x".repeat(1 << 18));
  }
});

test("cursor movement and erasing are removed and change nothing", () => {
  const text = `${E}[31mred${E}[2K${E}[1G${E}[10;20H${E}[3A${E}[?25l${E}[?25h more`;
  assert.deepEqual(runs(text), [["red more", "fg1"]]);
  assert.equal(parse(`a${E}[Hb${E}[2Jc${E}[6nd`).text, "abcd");
});

test("a window title is removed, ended by BEL or by ESC backslash", () => {
  assert.equal(parse(`${E}]0;user@host: ~/src${E}\\$ ls\n`).text, "$ ls\n");
  assert.equal(parse(`${E}]2;title\x07after`).text, "after");
  assert.equal(parse(`${E}]8;;https://example.com${E}\\link${E}]8;;${E}\\`).text, "link");
  assert.equal(parse(`${E}Pq#0;2;0;0;0${E}\\x`).text, "x", "DCS too");
  assert.equal(parse(`${E}_Gf=100${E}\\y`).text, "y", "APC too");
  assert.deepEqual(runs(`${E}[34m${E}]0;t\x07blue`), [["blue", "fg4"]]);
});

test("ESC and one character is removed, with ( or # in between", () => {
  assert.equal(parse(`a${E}=b${E}>c${E}7d${E}8e${E}Mf`).text, "abcdef");
  // tput sgr0 prints ESC ( B before ESC [ m
  assert.deepEqual(runs(`${E}[31mx${E}(B${E}[my`), [
    ["x", "fg1"],
    ["y", ""],
  ]);
  assert.equal(parse(`${E}#8z`).text, "z");
});

test("a lone ESC at the very end is removed", () => {
  assert.deepEqual(parse(`done${E}`), { text: "done", runs: parse("done").runs });
  assert.equal(parse(E).text, "");
  assert.deepEqual(parse(E).runs, []);
});

test("a sequence cut off by the end of the text is removed", () => {
  for (const tail of [`${E}[`, `${E}[1;3`, `${E}[38;5;`, `${E}]0;title`, `${E}(`, `${E}]`]) {
    const r = parse(`${E}[32mok${tail}`);
    assert.deepEqual(r.runs.map((x) => [x.text, sum(x.style)]), [["ok", "fg2"]], JSON.stringify(tail));
  }
});

test("a sequence that never ends is cut at the line break, which stays", () => {
  assert.equal(parse(`a${E}[12\nb`).text, "a\nb");
  assert.equal(parse(`a${E}]0;no end\r\nb`).text, "a\nb");
  assert.equal(parse(`a${E}\nb`).text, "a\nb");
  assert.deepEqual(runs(`${E}[31mx${E}[1\ny`), [
    ["x\n", "fg1"],
    ["y", "fg1"],
  ]);
});

test("a sequence that never ends is cut at 256 characters", () => {
  const long = `${E}]` + "a".repeat(300);
  assert.equal(parse(long).text, "a".repeat(46));
  const csi = `${E}[` + "1;".repeat(200) + "31mx";
  assert.equal(parse(csi).text, csi.slice(256), "the m past the cut is text");
  // 256 characters exactly: still one sequence
  const fits = `${E}[` + "0".repeat(251) + "31m";
  assert.equal(fits.length, 256);
  assert.deepEqual(runs(fits + "x"), [["x", "fg1"]]);
  assert.equal(parse(`${E}[` + "0".repeat(253) + "31mx").text, "1mx");
});

test("an ESC inside a sequence starts the next one", () => {
  assert.deepEqual(runs(`${E}[31${E}[32mx`), [["x", "fg2"]]);
  assert.deepEqual(runs(`${E}]0;t${E}[33my`), [["y", "fg3"]]);
  assert.deepEqual(runs(`${E}${E}[34mz`), [["z", "fg4"]]);
  assert.equal(parse(`${E}]0;t${E}x`).text, "");
});

test("text with no escape comes back as one run per line, unchanged", () => {
  const text = 'fn main() {\n    println!("hi");\r\n}\n\n\ttab\fend';
  const r = parse(text);
  assert.equal(r.text, text);
  assert.deepEqual(
    r.runs.map((x) => x.text),
    ["fn main() {\n", '    println!("hi");\r\n', "}\n", "\n", "\ttab\fend"],
  );
  for (const x of r.runs) assert.equal(sum(x.style), "");
  assert.deepEqual(parse(""), { text: "", runs: [] });
});

test("input that is not text gives nothing", () => {
  for (const v of [undefined, null, 42, {}, ["a"]]) {
    assert.deepEqual(parse(v), { text: "", runs: [] }, String(v));
  }
});

test("with maxRuns the runs are null past the limit, the text is whole", () => {
  const text = `${E}[31ma${E}[32mb${E}[33mc`;
  assert.equal(parse(text, 3).runs.length, 3);
  assert.deepEqual(parse(text, 2), { text: "abc", runs: null });
  assert.deepEqual(parse("a\nb\n", 0), { text: "a\nb\n", runs: null });
  assert.deepEqual(parse("", 0), { text: "", runs: [] });
});

const FIXTURES = path.join(__dirname, "fixtures");

test("a real capture of ls --color=always", () => {
  // GNU coreutils 9.12 with the stock dircolors database
  const r = parse(fs.readFileSync(path.join(FIXTURES, "ls-color.txt"), "utf8"));
  assert.equal(r.text, "backup.tar.gz\nbroken\nbuild.sh\ndocs\nLINK\nnotes.txt\nREADME.md\nsrc\n");
  assert.deepEqual(
    r.runs.map((x) => [x.text, sum(x.style)]),
    [
      ["backup.tar.gz", "fg1 bold"],
      ["\n", ""],
      ["broken", "fg1 bg0 bold"],
      ["\n", ""],
      ["build.sh", "fg2 bold"],
      ["\n", ""],
      ["docs", "fg4 bold"],
      ["\n", ""],
      ["LINK", "fg6 bold"],
      ["\n", ""],
      ["notes.txt\n", ""],
      ["README.md\n", ""],
      ["src", "fg4 bold"],
      ["\n", ""],
    ],
  );
});

test("a real capture of a cargo error", () => {
  // cargo 1.97.0, rustc 1.97.1, cargo build --color=always; the crate's
  // directory on the Compiling line is replaced by /work/demo
  const r = parse(fs.readFileSync(path.join(FIXTURES, "cargo-error.txt"), "utf8"));
  assert.equal(
    r.text,
    [
      "   Compiling demo v0.1.0 (/work/demo)",
      "error[E0308]: mismatched types",
      " --> src/main.rs:2:22",
      "  |",
      '2 |     let count: u32 = "three";',
      "  |                ---   ^^^^^^^ expected `u32`, found `&str`",
      "  |                |",
      "  |                expected due to this",
      "",
      "For more information about this error, try `rustc --explain E0308`.",
      'error: could not compile `demo` (bin "demo") due to 1 previous error',
      "",
    ].join("\n"),
  );
  const got = r.runs.map((x) => [x.text, sum(x.style)]);
  assert.deepEqual(got.slice(0, 8), [
    ["   Compiling", "fg10 bold"],
    [" demo v0.1.0 (/work/demo)\n", ""],
    ["error[E0308]", "fg9 bold"],
    [": mismatched types", "bold"],
    ["\n", ""],
    [" ", ""],
    ["--> ", "fg12 bold"],
    ["src/main.rs:2:22\n", ""],
  ]);
  assert.ok(got.some(([t, s]) => t === "^^^^^^^" && s === "fg9 bold"));
  assert.ok(got.some(([t, s]) => t === "expected `u32`, found `&str`" && s === "fg9 bold"));
  assert.deepEqual(got.at(-2), ["error", "fg9 bold"]);
});

// The same grammar written another way, per line, to check parse against.
// It also counts the sequences it removes.
function reference(text) {
  let count = 0;
  const lines = text.split("\n").map((line) => {
    let out = "";
    let i = 0;
    while (i < line.length) {
      if (line[i] !== E) {
        out += line[i++];
        continue;
      }
      const w = line.slice(i, i + 256);
      let m;
      if (w[1] === "[") m = /^\x1b\[[^\x1b@-~]*[@-~]/.exec(w) || /^\x1b\[[^\x1b@-~]*/.exec(w);
      else if (w[1] && "]PX^_".includes(w[1])) {
        m = /^\x1b[\]PX^_][^\x07\x1b]*(\x07|\x1b\\)/.exec(w) || /^\x1b[\]PX^_][^\x07\x1b]*/.exec(w);
      } else m = /^\x1b[ -/]*[^ -/\x1b]/.exec(w) || /^\x1b[ -/]*/.exec(w);
      count++;
      i += m[0].length;
    }
    return out;
  });
  return { text: lines.join("\n"), count };
}

// mulberry32: the same inputs on every run.
function random(seed) {
  return () => {
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const PIECES = [
  E, E, E, E, "[", "[", "]", "m", "m", ";", ";", "0", "1", "3", "4", "5", "8", "9",
  "38;5;", "48;2;", "\x07", "\\", "\n", "\r", "\f", "\t", "(", " ", "P", "_", "^", "X",
  "a", "z", "H", "K", "?", ">", ":", "~", "@", "é", "😀", "\u2028", "",
];

function randomText(next) {
  const long = next() < 0.05;
  const n = Math.floor(next() * (long ? 900 : 60));
  let s = "";
  for (let k = 0; k < n; k++) {
    if (long && next() < 0.1) s += "9".repeat(Math.floor(next() * 300));
    s += PIECES[Math.floor(next() * PIECES.length)];
  }
  return s;
}

test("property: the runs join to the input without its escape sequences, and hold no ESC", () => {
  const next = random(768);
  for (let k = 0; k < 4000; k++) {
    const input = randomText(next);
    const r = parse(input);
    const ref = reference(input);
    const joined = r.runs.map((x) => x.text).join("");
    const what = JSON.stringify(input);
    assert.equal(joined, ref.text, what);
    assert.equal(r.text, joined, what);
    assert.equal(joined.indexOf(E), -1, what);
    const lines = input.split("\n").length;
    assert.ok(r.runs.length <= ref.count + lines, `${what}: ${r.runs.length} runs`);
    for (const x of r.runs) {
      assert.ok(x.text.length > 0, what);
      assert.ok(x.text.indexOf("\n") === -1 || x.text.indexOf("\n") === x.text.length - 1, what);
      for (const c of [x.style.fg, x.style.bg]) {
        const ok = c === null || (Number.isInteger(c) && c >= 0 && c <= 15) ||
          (Array.isArray(c) && c.length === 3 && c.every((v) => Number.isInteger(v) && v >= 0 && v <= 255));
        assert.ok(ok, `${what}: colour ${JSON.stringify(c)}`);
      }
    }
  }
});

test("property: a run limit never changes the text", () => {
  const next = random(862);
  for (let k = 0; k < 500; k++) {
    const input = randomText(next);
    const all = parse(input);
    const limit = Math.floor(next() * 6);
    const cut = parse(input, limit);
    assert.equal(cut.text, all.text);
    assert.deepEqual(cut.runs, all.runs.length <= limit ? all.runs : null);
  }
});

test("ansi.js puts nothing into markup and sets no attribute", () => {
  const source = fs.readFileSync(path.join(__dirname, "../../assets/ansi.js"), "utf8");
  for (const banned of ["innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "setAttribute"]) {
    assert.equal(source.includes(banned), false, banned);
  }
});

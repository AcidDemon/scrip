const test = require("node:test");
const assert = require("node:assert/strict");
const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { isArmour, claimsKey, copiedAddress, shownAddress } = require("../../assets/view.js");
const { openPaste, ORIGIN } = require("./stub-page.js");

const settle = () => new Promise((resolve) => setImmediate(resolve));

// What `age -e -a` wrote for a key made for this test and thrown away.
const ARMOUR = [
  "-----BEGIN AGE ENCRYPTED FILE-----",
  "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSBvVmxRQ09aQWdmTVIycjhy",
  "TzBCTmkxaURQdFdvT2VJNU9VNGlaeWZVS1hnCkVmSkN3ZDBiRU11Q2xWejdUdGJF",
  "djREbXNpenNuU2c3ZUhtUDBpRGUzVDgKLS0tIDE4OUpPbHZIVHUyMmZwMVgzRmtm",
  "UVdDMHZZK3FBNTBWSDl4d3R4RzV1Nm8KQfZOQEr04if0UmZTLSE9MtPLuQvorLIc",
  "BJxy06Vwe5UKoF5fyCtT7v1dF8I1+ckmV3TorWWusNtqwt2S",
  "-----END AGE ENCRYPTED FILE-----",
  "",
].join("\n");
const ARMOUR_LINES = ARMOUR.split("\n").filter(Boolean);

const WHAT =
  "This paste is end-to-end encrypted with age. " +
  "Neither the server nor this page can read it.";
const ONCE = "It can be read once, and reading it here would delete it without showing it.";
const HOW =
  "To read it, run scrip get in a shell, paste the address of this page " +
  "and press Enter. Pasting the address after scrip get on the command line " +
  "would put the key in your shell history.";
const NO_KEY =
  "Without a key in the address, scrip get asks for the passphrase " +
  "or uses your own age or ssh key.";
const GONE =
  "This paste is end-to-end encrypted with age. " +
  "Reading it here deleted it on the server, so scrip get can no longer fetch it.";
const SAVE =
  "Download it now, before you close this page: only the page's memory " +
  "still holds it. Read the file with age -d and the passphrase or your own key.";
const IDLE =
  "This upload ended on a timeout, not when the sender closed the " +
  "connection, so it may be incomplete. With netcat, -N or -q1 closes it.";

// Keys in the shape age-keygen writes, classic and post-quantum.
const BECH32 = "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L";
const keyData = (seed) => Array.from({ length: 58 }, (_, i) => BECH32[(i * 7 + seed) % 32]).join("");
const CLASSIC = "AGE-SECRET-KEY-1" + keyData(3);
const PQ = "AGE-SECRET-KEY-PQ-1" + keyData(11);

const addressFor = (hash, search = "") => `${ORIGIN}/abc${search}${hash}`;
// What copy gives for the address with hash on the stub page: no query, and
// & percent-encoded, the one character in these fragments that needs it.
const copyFor = (hash) => addressFor(hash.replace(/&/g, "%26"));
// What is left of a fragment after the part of a key that the page shows.
const keyDataOf = (hash) => hash.slice(1).replace(/^AGE-SECRET-KEY-(?:PQ-1|1)?/i, "");
const shownLine = (page) => page.elements.c.querySelector(".address");
const lineButton = (page) => page.elements.c.querySelector(".getcopy");
// The note as its text reads, the address paragraph with its button's label.
const noteOf = (...paras) => paras.join("\n\n");

// Everything the page holds as text or in an attribute, the note included.
function pageDump(page) {
  const out = [];
  const seen = new Set();
  const walk = (node) => {
    if (!node || seen.has(node)) return;
    seen.add(node);
    if (node.nodeType === 3) {
      out.push(node.textContent);
      return;
    }
    for (const key of ["innerHTML", "className", "title", "href", "value", "download"]) {
      if (typeof node[key] === "string") out.push(node[key]);
    }
    out.push(JSON.stringify(node.dataset || {}), JSON.stringify(node.style || {}));
    for (const child of node.children || []) walk(child);
  };
  for (const el of Object.values(page.elements)) walk(el);
  walk(page.body);
  return out.join("\n");
}

// No run of 8 characters of a key's data is anywhere on the page.
function assertNoKeyOnPage(page, data, what) {
  const dump = pageDump(page);
  for (let i = 0; i + 8 <= data.length; i++) {
    assert.ok(!dump.includes(data.slice(i, i + 8)), `${what}: key characters from ${i} on the page`);
  }
}

// The part after "#" stays in the browser: no request or new tab carries
// it, no setting stores it, and nothing rewrites the address.
function assertFragmentKept(page, hash, what) {
  for (const { url } of page.fetches) assert.doesNotMatch(url, /#/, `${what}: fetch ${url}`);
  for (const url of page.opened) assert.doesNotMatch(url, /#/, `${what}: opened ${url}`);
  const raw = page.elements.rawlink;
  assert.doesNotMatch(String(raw && raw.href), /#/, `${what}: raw link`);
  const fragment = hash.slice(1);
  if (fragment) {
    for (const value of page.storage.values()) assert.ok(!value.includes(fragment), `${what}: stored`);
  }
  assert.deepEqual(page.replaced, [], `${what}: the address was rewritten`);
}

// Each copy was the whole address, one line with no command around it, and
// the page offers no line for a shell either.
function assertAddressCopied(page, address, count, what) {
  assert.equal(page.copied.length, count, `${what}: copies`);
  for (const text of page.copied) {
    assert.equal(text, address, what);
    assert.doesNotMatch(text, /[\r\n]/, `${what}: one line`);
    assert.doesNotMatch(text, /^scrip get/, `${what}: a command line`);
  }
  assert.ok(!pageDump(page).includes("scrip get '"), `${what}: a command line on the page`);
}

// Clicks every control on the page and in the note, and presses every key.
async function touchEverything(page) {
  const clicked = new Set();
  const walk = (node) => {
    if (!node || clicked.has(node) || node.nodeType === 3) return;
    clicked.add(node);
    if (typeof node.click === "function") node.click();
    for (const child of node.children || []) walk(child);
  };
  for (const el of Object.values(page.elements)) walk(el);
  for (const key of ["y", "r", "d", "w", "l", "c"]) page.press(key);
  await settle();
}

// load() starts the highlight worker before it knows that the paste is
// armour. The note stops it, it got no job, so no part of the paste reached
// highlight.js, and no second worker started.
function assertWorkerStopped(page, what) {
  assert.equal(page.workers.length, 1, `${what}: workers`);
  assert.deepEqual(page.workers[0].jobs, [], `${what}: the worker got a job`);
  assert.equal(page.workers[0].terminated, true, `${what}: the worker still runs`);
}

test("armour gets the note in place of its text, with \\n or \\r\\n", async () => {
  for (const body of [ARMOUR, ARMOUR.replace(/\n/g, "\r\n")]) {
    const what = JSON.stringify(body.slice(34, 36));
    const page = await openPaste({ body });
    const { c, facts } = page.elements;
    const address = addressFor("");
    assert.equal(c.textContent, noteOf(WHAT, HOW, address + " copy", NO_KEY), what);
    assert.equal(shownLine(page).textContent, address, what);
    assert.equal(lineButton(page).title, "copy the whole address", what);
    assert.equal(c.className, "hljs", what);
    for (const id of ["linestoggle", "wraptoggle", "ansitoggle", "langpick"]) {
      assert.equal(page.elements[id].hidden, true, `${what}: ${id}`);
    }
    assert.equal(facts.textContent, `${body.length} B`, what);
    assert.equal(page.elements.copy.hidden, false, what);
    assert.equal(page.elements.bar.classList.contains("e2e"), true, `${what}: one separator`);
    const dump = pageDump(page);
    for (const l of ARMOUR_LINES) assert.ok(!dump.includes(l), `${what}: ${l}`);
    assert.deepEqual(page.highlighted, [], `${what}: highlight.js got the paste`);
    assert.deepEqual(page.detected, [], `${what}: detection got the paste`);
    assertWorkerStopped(page, what);
    assertFragmentKept(page, "", what);
  }
  // A worker that gets ready only after the note shows gets no job either,
  // whatever the reader does on the page, a language change included.
  const page = await openPaste({ body: ARMOUR, worker: "manual", clock: true });
  const note = page.elements.c.textContent;
  assertWorkerStopped(page, "before ready");
  // A message that was on its way when the note stopped the worker.
  page.workers[0].onmessage({ data: { ready: true } });
  await touchEverything(page);
  page.elements.langpick.value = "rust";
  page.elements.langpick.dispatch("change");
  page.tick(10000);
  assert.equal(page.elements.c.textContent, note, "ready late");
  assertWorkerStopped(page, "ready late");
});

test("a language change while the paste loads leaves nothing that draws over the note", async () => {
  // The note and the status bar when nothing happens while the paste loads.
  const quiet = await openPaste({ body: ARMOUR });
  const note = quiet.elements.c.textContent;
  const facts = quiet.elements.facts.textContent;
  assert.equal(facts, `${ARMOUR.length} B`);
  // The picker shows while the paste loads. A change there makes a job with
  // no text in it, which a worker that is ready gets and does not answer.
  for (const ready of [false, true]) {
    const what = ready ? "worker ready" : "worker not ready";
    const page = await openPaste({ body: ARMOUR, worker: "manual", clock: true, hold: true });
    if (ready) page.workers[0].post({ ready: true });
    page.elements.langpick.value = "rust";
    page.elements.langpick.dispatch("change");
    page.release();
    await settle();
    page.tick(10000);
    assert.equal(page.elements.c.textContent, note, what);
    assert.equal(page.elements.facts.textContent, facts, what);
    assert.deepEqual(page.workers[0].jobs.map((job) => job.text), ready ? [""] : [], `${what}: jobs`);
    assert.equal(page.workers.length, 1, `${what}: workers`);
    assert.equal(page.workers[0].terminated, true, `${what}: the worker still runs`);
  }
});

test("a paste that is only the armour line is armour too", async () => {
  for (const body of ["-----BEGIN AGE ENCRYPTED FILE-----", "-----BEGIN AGE ENCRYPTED FILE-----\n"]) {
    const page = await openPaste({ body });
    assert.equal(page.elements.c.textContent, noteOf(WHAT, HOW, addressFor("") + " copy", NO_KEY));
  }
});

test("bodies that only look like armour render as before", async () => {
  const lookalikes = [
    " -----BEGIN AGE ENCRYPTED FILE-----\nYWdl\n",
    "-----begin age encrypted file-----\nYWdl\n",
    "notes\n-----BEGIN AGE ENCRYPTED FILE-----\nYWdl\n",
    "-----BEGIN PGP MESSAGE-----\nhQEMA\n",
    "-----BEGIN AGE ENCRYPTED FILE----- \nYWdl\n",
    "-----BEGIN AGE ENCRYPTED FILE----\nYWdl\n",
    "-----BEGIN AGE ENCRYPTED FILE-----YWdl\n",
    "-----BEGIN AGE ENCRYPTED FILE-----\rYWdl\n",
  ];
  for (const body of lookalikes) {
    const what = JSON.stringify(body);
    const page = await openPaste({ body });
    const { c, facts } = page.elements;
    const text = body.replace(/\r/g, "");
    const rows = text.replace(/\n$/, "").split("\n");
    assert.deepEqual(page.highlighted, [text], what);
    assert.equal(c.innerHTML, rows.map((r) => `<span class="line">${r}</span>`).join(""), what);
    assert.equal(facts.textContent, `${Buffer.byteLength(body)} B · ${rows.length} lines`, what);
    assert.equal(shownLine(page), null, what);
    for (const id of ["linestoggle", "wraptoggle", "langpick"]) {
      assert.equal(page.elements[id].hidden, false, `${what}: ${id}`);
    }
    assert.equal(page.elements.bar.classList.contains("e2e"), false, what);
    page.press("y");
    page.press("d");
    await settle();
    assert.deepEqual(page.copied, [body], what);
    assert.deepEqual(page.downloadNames, ["abc.py"], what);
  }
});

test("copy gives the whole address and nothing else, and the page cuts the key short", async () => {
  const cases = [
    // part after "#", how the page shows it, whether it claims a key
    ["", "", false],
    ["#" + CLASSIC, "#AGE-SECRET-KEY-1…", true],
    ["#" + PQ, "#AGE-SECRET-KEY-PQ-1…", true],
    ["#L12", "#L12", false],
    ["#" + CLASSIC.slice(0, -1), "#AGE-SECRET-KEY-1…", true],
    ["#" + CLASSIC + "&L12", "#AGE-SECRET-KEY-1…", true],
    ["#" + PQ + "&L12", "#AGE-SECRET-KEY-PQ-1…", true],
    ["#" + CLASSIC.toLowerCase(), "#age-secret-key-1…", true],
    ["#" + PQ.toLowerCase(), "#age-secret-key-pq-1…", true],
    ["#AGE-SECRET-KEY-PQ-" + keyData(5), "#AGE-SECRET-KEY-…", true],
    ["#Age-Secret-Key-", "#Age-Secret-Key-…", true],
    ["#AGE-SECRET-KEY-", "#AGE-SECRET-KEY-…", true],
  ];
  for (const [hash, shownHash, claim] of cases) {
    const what = hash.slice(0, 24) || "no fragment";
    const page = await openPaste({ body: ARMOUR, hash });
    const shown = addressFor(shownHash);
    assert.equal(shownLine(page).textContent, shown, what);
    const paras = [WHAT, HOW, shown + " copy"];
    if (!claim) paras.push(NO_KEY);
    assert.equal(page.elements.c.textContent, noteOf(...paras), what);
    page.press("y");
    page.elements.copy.click();
    lineButton(page).click();
    await settle();
    assertAddressCopied(page, copyFor(hash), 3, what);
    assertNoKeyOnPage(page, keyDataOf(hash), what);
    assertFragmentKept(page, hash, what);
  }
});

test("download saves the fetched armour as <slug>.age", async () => {
  const page = await openPaste({ body: ARMOUR, search: "?lang=python", hash: "#" + CLASSIC });
  page.press("d");
  page.elements.download.click();
  await settle();
  assert.deepEqual(page.downloadNames, ["abc.age", "abc.age"]);
  assert.equal(page.downloads.length, 2);
  for (const blob of page.downloads) assert.equal(await blob.text(), ARMOUR);
  assert.deepEqual(page.copied, []);
  assert.equal(shownLine(page).textContent, addressFor("#AGE-SECRET-KEY-1…"), "no query shows");
  page.press("y");
  await settle();
  assertAddressCopied(page, copyFor("#" + CLASSIC), 1, "no query in the copy");
  assertFragmentKept(page, "#" + CLASSIC, "download");
});

test("the bar keeps the expiry, raw and the notice of a cut-off upload", async () => {
  const headers = {
    "X-Scrip-Expires": String(1798761600 + 6 * 86400),
    Date: "Fri, 01 Jan 2027 00:00:00 GMT",
    "X-Scrip-Incomplete": "idle",
  };
  const page = await openPaste({ body: ARMOUR, headers });
  const { facts, rawlink, incomplete } = page.elements;
  assert.equal(facts.textContent, `${ARMOUR.length} B · expires in 6 d`);
  assert.equal(incomplete.textContent, IDLE);
  assert.equal(incomplete.hidden, false);
  assert.equal(rawlink.href, "/raw/abc");
  assert.equal(rawlink.hidden, false);
  page.press("r");
  assert.deepEqual(page.opened, ["/raw/abc"]);
});

test("the keys of the paste's toggles do nothing on the note", async () => {
  const page = await openPaste({ body: ARMOUR, saved: { "scrip-wrap": "off" } });
  const before = page.elements.c.textContent;
  for (const key of ["w", "l", "c"]) page.press(key);
  await settle();
  assert.equal(page.elements.c.textContent, before);
  assert.equal(page.elements.c.className, "hljs", "no nowrap or lines on the note");
  assert.deepEqual(Object.fromEntries(page.storage), { "scrip-wrap": "off" });
});

test("a failed copy says so on the button that tried", async () => {
  const page = await openPaste({ body: ARMOUR, copyFails: true });
  lineButton(page).click();
  page.press("y");
  await settle();
  assert.deepEqual(page.copied, []);
  assert.equal(lineButton(page).textContent, "copy failed");
  assert.equal(lineButton(page).classList.contains("failed"), true);
  assert.equal(page.elements.copy.querySelector(".lbl").textContent, "copy failed");
});

test("a line link stays in the address of the note, and works on any other paste", async () => {
  const page = await openPaste({ body: ARMOUR, hash: "#L2" });
  await touchEverything(page);
  assert.deepEqual(page.replaced, []);
  assert.deepEqual(page.elements.c.querySelectorAll(".hit"), []);
  // A paste in colour gets a row element per line, which the stub can count.
  const plain = await openPaste({ body: "\x1b[31mone\x1b[0m\ntwo\nthree\n", hash: "#L2" });
  assert.deepEqual(plain.replaced, ["/abc#L2"]);
  const hits = plain.elements.c.querySelectorAll(".hit");
  assert.deepEqual(hits.map((row) => row.textContent), ["two"]);
});

test("a burn paste whose address claims a key is not read, and nothing reads it", async () => {
  const cases = [
    // part after "#", how the page shows it
    ["#" + CLASSIC, "#AGE-SECRET-KEY-1…"],
    ["#" + PQ, "#AGE-SECRET-KEY-PQ-1…"],
    ["#" + CLASSIC.toLowerCase(), "#age-secret-key-1…"],
    ["#" + PQ.toLowerCase(), "#age-secret-key-pq-1…"],
    ["#" + CLASSIC.slice(0, -1), "#AGE-SECRET-KEY-1…"],
    ["#" + CLASSIC + "&L12", "#AGE-SECRET-KEY-1…"],
    ["#AGE-SECRET-KEY-", "#AGE-SECRET-KEY-…"],
  ];
  for (const [hash, shownHash] of cases) {
    const what = hash.slice(0, 24);
    const page = await openPaste({ body: ARMOUR, headers: { "X-Scrip-Burn": "1" }, burn: true, hash });
    await settle();
    assert.deepEqual(page.fetches, [], what);
    const shown = addressFor(shownHash);
    assert.equal(page.elements.c.textContent, noteOf(WHAT + " " + ONCE, HOW, shown + " copy"), what);
    const burnread = page.elements.burnread;
    assert.equal(burnread === undefined || burnread.hidden, true, `${what}: no button to read it`);
    assert.equal(page.elements.bar.hidden, true, what);
    assert.equal(page.body.dataset.burn, "", `${what}: the page still waits`);
    assert.equal(page.elements.rawlink.hidden, true, what);
    assert.equal(page.elements.facts.textContent, "", `${what}: nothing was read to measure`);
    for (const k of ["y", "d", "r"]) page.press(k);
    await settle();
    assertAddressCopied(page, copyFor(hash), 1, `${what}: y`);
    assert.deepEqual(page.downloadNames, [], `${what}: d has nothing to save`);
    await touchEverything(page);
    assert.deepEqual(page.fetches, [], what);
    assert.deepEqual(page.opened, [], what);
    page.copied.length = 0;
    lineButton(page).click();
    await settle();
    assertAddressCopied(page, copyFor(hash), 1, `${what}: the button`);
    assertNoKeyOnPage(page, keyDataOf(hash), what);
    assertFragmentKept(page, hash, what);
  }
});

test("a burn paste without a key that turns out to be armour gets the note that it is gone", async () => {
  const hashes = ["", "#L2", "#L12"];
  for (const hash of hashes) {
    const what = hash || "no fragment";
    const page = await openPaste({ body: ARMOUR, headers: { "X-Scrip-Burn": "1" }, burn: true, hash });
    assert.deepEqual(page.fetches, [], what);
    assert.equal(page.elements.burnread.hidden, false, `${what}: the page offers its read`);
    page.elements.burnread.click();
    await settle();
    assert.deepEqual(page.fetches, [{ method: "POST", url: "/raw/abc" }], what);
    const { c, facts, copy, incomplete } = page.elements;
    assert.equal(c.textContent, noteOf(GONE, SAVE), what);
    assert.equal(shownLine(page), null, what);
    assert.equal(copy.hidden, true, what);
    assert.equal(facts.textContent, `${ARMOUR.length} B`, what);
    assert.equal(incomplete.textContent, "", `${what}: the note says what the notice would`);
    page.press("y");
    page.press("d");
    page.press("r");
    await settle();
    assert.deepEqual(page.copied, [], what);
    assert.deepEqual(page.opened, [], what);
    assert.deepEqual(page.downloadNames, ["abc.age"], what);
    assert.equal(await page.downloads[0].text(), ARMOUR, what);
    assertNoKeyOnPage(page, keyDataOf(hash), what);
    assertFragmentKept(page, hash, what);
    assertWorkerStopped(page, what);
  }
});

test("armour that a read deleted gets that note, on either page and with either signal", async () => {
  // The button's POST deletes a burn paste even if the header got lost on
  // the way, and a read that says it deleted the paste did so on any page.
  const cases = [
    [{ burn: true, headers: {} }, "POST"],
    [{ burn: false, headers: { "X-Scrip-Burn": "1" } }, "GET"],
  ];
  for (const [options, method] of cases) {
    const page = await openPaste({ body: ARMOUR, ...options });
    if (options.burn) page.elements.burnread.click();
    await settle();
    assert.deepEqual(page.fetches, [{ method, url: "/raw/abc" }], method);
    assert.equal(page.elements.c.textContent, noteOf(GONE, SAVE), method);
    assert.equal(page.elements.copy.hidden, true, method);
  }
});

test("a burn read of armour that a timeout ended keeps that notice", async () => {
  const headers = { "X-Scrip-Burn": "1", "X-Scrip-Incomplete": "idle" };
  const page = await openPaste({ body: ARMOUR, headers, burn: true });
  page.elements.burnread.click();
  await settle();
  assert.equal(page.elements.incomplete.textContent, IDLE);
  assert.equal(page.elements.c.textContent, noteOf(GONE, SAVE));
});

test("markup after the armour line stays text", async () => {
  const body = "-----BEGIN AGE ENCRYPTED FILE-----\n<img src=x onerror=alert(1)><b>bold</b>\n";
  const page = await openPaste({ body, hash: "#<i>x</i>" });
  const elements = page.elements.c.children.filter((node) => node.nodeType !== 3);
  assert.deepEqual(
    elements.map((el) => `${el.tagName}.${el.className}`),
    ["SPAN.address", "BUTTON.getcopy"],
  );
  const dump = pageDump(page);
  for (const bit of ["<img", "onerror", "<b>", "bold", "<i>"]) assert.ok(!dump.includes(bit), bit);
});

test("a crafted address copies as one shell word that runs nothing, the same from the button, copy and y", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "scrip-e2e-"));
  const trace = path.join(dir, "ran");
  const keyed = ORIGIN + "/abc#" + CLASSIC;
  // A command in the query, and one right after a whole key: either ran
  // when the copied address went unquoted after scrip get.
  const attacks = [
    ["?;touch${IFS}ran;", "#" + CLASSIC, keyed],
    ["", "#" + CLASSIC + "&touch${IFS}ran", keyed + "%26touch%24%7BIFS%7Dran"],
  ];
  // query, part after "#", and what copy gives where the case names it
  const cases = [
    ["", "#';id;'", ORIGIN + "/abc#%27%3Bid%3B%27"],
    ...["#\\';id;'", "#'\\''", "#$(id)`id`", "#!!", "#a b\tc", '#"x"'].map((hash) => ["", hash]),
    ["", "#%27", ORIGIN + "/abc#%27"],
    ...attacks,
    // After a whole key: every printable ASCII character outside
    // A-Z a-z 0-9 - . _ ~ : / # %, space and tab, which copy encodes, and
    // ~ and %25, which it keeps.
    [
      "",
      "#" + CLASSIC + "!\"$&'()*+,;<=>?@[\\]^`{|} \t~%25",
      keyed + "%21%22%24%26%27%28%29%2A%2B%2C%3B%3C%3D%3E%3F%40%5B%5C%5D%5E%60%7B%7C%7D%20%09~%25",
    ],
    ["?lang=python", "#" + CLASSIC, keyed],
  ];
  try {
    for (const [search, hash, expected] of cases) {
      const what = JSON.stringify(search + hash);
      const page = await openPaste({ body: ARMOUR, search, hash });
      lineButton(page).click();
      page.elements.copy.click();
      page.press("y");
      await settle();
      const copy = copiedAddress({ origin: ORIGIN, pathname: "/abc", search, hash });
      if (expected) assert.equal(copy, expected, what);
      assertAddressCopied(page, copy, 3, what);
      assert.match(copy, /^[A-Za-z0-9\-._~:/#%]*$/, what);
      assert.doesNotMatch(copy, /[;&|$()*?[\]{}<>!'"`\\=^\s]/, what);
      for (const shell of ["sh", "bash"]) {
        const words = execFileSync(shell, ["-c", `set -- ${copy}; echo $#`], { cwd: dir, encoding: "utf8" });
        assert.equal(words, "1\n", `${what}: words in ${shell}`);
        // scrip get without an argument reads the link with read -r.
        const read = execFileSync(shell, ["-c", 'read -r line; printf "%s\\n" "$line"'], {
          input: copy + "\n",
          encoding: "utf8",
        });
        assert.equal(read, copy + "\n", `${what}: read -r in ${shell}`);
      }
      assert.equal(fs.existsSync(trace), false, `${what}: the command ran`);
    }
    // Without the encoding, both attacks run their command.
    for (const [search, hash] of attacks) {
      execFileSync("sh", ["-c", `set -- ${ORIGIN}/abc${search}${hash}\nwait`], { cwd: dir, stdio: "ignore" });
      assert.equal(fs.existsSync(trace), true, `${search}${hash}: the attack did not run unencoded`);
      fs.rmSync(trace);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  const copied = (search, hash) => copiedAddress({ origin: ORIGIN, pathname: "/abc", search, hash });
  assert.equal(copied("?x=1", "#x!\\"), ORIGIN + "/abc#x%21%5C");
  assert.equal(copied("", "#\u00e9\ud83d\ude00"), ORIGIN + "/abc#%EF%BF%BD%EF%BF%BD%EF%BF%BD");
  assert.equal(copied("", ""), ORIGIN + "/abc");
});

test("isArmour takes the armour line first, ended by \\n, \\r\\n or nothing", () => {
  for (const text of [ARMOUR, ARMOUR.replace(/\n/g, "\r\n"), "-----BEGIN AGE ENCRYPTED FILE-----"]) {
    assert.equal(isArmour(text), true, JSON.stringify(text.slice(0, 40)));
  }
  const not = [
    "",
    "-----BEGIN AGE ENCRYPTED FILE-----\r",
    "-----BEGIN AGE ENCRYPTED FILE-----\r\r\n",
    "\ufeff-----BEGIN AGE ENCRYPTED FILE-----\n",
    "-----BEGIN AGE ENCRYPTED FILE-----\t\n",
    undefined,
    null,
    ["-----BEGIN AGE ENCRYPTED FILE-----\n"],
  ];
  for (const text of not) assert.equal(isArmour(text), false, JSON.stringify(text));
});

test("claimsKey takes what starts like a key, in any letter case, as scrip get does", () => {
  const claims = [
    CLASSIC,
    PQ,
    CLASSIC.toLowerCase(),
    PQ.toLowerCase(),
    CLASSIC.slice(0, -1),
    CLASSIC + "&L12",
    CLASSIC + "#L2",
    CLASSIC.slice(0, 20) + "-" + CLASSIC.slice(21),
    "AGE-SECRET-KEY-2" + keyData(3),
    "AGE-SECRET-KEY-PQ1" + keyData(3),
    "AGE-SECRET-KEY-",
    "aGe-SeCrEt-KeY-",
  ];
  for (const fragment of claims) assert.equal(claimsKey(fragment), true, fragment);
  const not = [
    "",
    "L12",
    "AGE-SECRET-KEY",
    "AGE-SECRET-KEY1" + keyData(3),
    " " + CLASSIC,
    "L2#" + CLASSIC,
    "%41GE-SECRET-KEY-1" + keyData(3),
    // The Kelvin sign, which a /u flag would take for a k.
    "AGE-SECRET-\u212aEY-1" + keyData(3),
    [CLASSIC],
    undefined,
    null,
  ];
  for (const fragment of not) assert.equal(claimsKey(fragment), false, JSON.stringify(fragment));
});

test("shownAddress cuts only a part after # that starts like a key", () => {
  const cases = [
    ["https://h/s", "https://h/s"],
    ["https://h/s#", "https://h/s#"],
    ["https://h/s#L7-L9", "https://h/s#L7-L9"],
    ["https://h/s#" + CLASSIC, "https://h/s#AGE-SECRET-KEY-1…"],
    ["https://h/s#" + PQ, "https://h/s#AGE-SECRET-KEY-PQ-1…"],
    ["https://h/s#aGe-SeCrEt-KeY-pQ-1xyz", "https://h/s#aGe-SeCrEt-KeY-pQ-1…"],
    ["https://h/s#AGE-SECRET-KEY-2xyz", "https://h/s#AGE-SECRET-KEY-…"],
    ["https://h/s#AGE-SECRET-KEY", "https://h/s#AGE-SECRET-KEY"],
    ["https://h/s?lang=rust#" + CLASSIC, "https://h/s?lang=rust#AGE-SECRET-KEY-1…"],
  ];
  for (const [address, shown] of cases) assert.equal(shownAddress(address), shown, address);
});

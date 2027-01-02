// A stray "}" drops the rule after it without a word, which once took the
// style of the theme button off the landing page.
const test = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const path = require("node:path");

for (const name of ["landing.css", "view.css"]) {
  test(name + " closes every block it opens and no other", () => {
    const css = fs.readFileSync(path.join(__dirname, "../../assets", name), "utf8")
      .replace(/\/\*[\s\S]*?\*\//g, "");
    let depth = 0;
    for (const ch of css) {
      if (ch === "{") depth++;
      if (ch === "}") depth--;
      assert.ok(depth >= 0, "a } without its {");
    }
    assert.strictEqual(depth, 0, "a { without its }");
  });
}

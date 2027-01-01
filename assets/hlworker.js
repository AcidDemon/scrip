/*
 * Runs highlight.js in a worker, off the page's thread. Some grammars take
 * a minute or more on the wrong input. A page cannot interrupt its own
 * thread, but it can terminate a worker.
 *
 * A job is { id, text, lang, sample }. The answer is { id, named, lang, html }:
 * the language the job named if highlight.js knows it, otherwise the one
 * detected from the sample. lang is always the grammar's listed name, so
 * "js" comes back as "javascript". When nothing is detected, lang is null
 * and there is no html.
 *
 * Under Node only answer() is exported, for the tests.
 */
(function () {
  // The listed name of a grammar, or null. Going through listLanguages
  // means a name such as "__proto__" can only ever reach getLanguage.
  function listedName(hljs, name) {
    if (typeof name !== "string" || name === "") return null;
    var grammar = hljs.getLanguage(name);
    if (!grammar) return null;
    var names = hljs.listLanguages();
    for (var i = 0; i < names.length; i++) {
      if (hljs.getLanguage(names[i]) === grammar) return names[i];
    }
    return null;
  }

  function answer(hljs, job) {
    job = job || {};
    var text = typeof job.text === "string" ? job.text : "";
    var sample = typeof job.sample === "string" ? job.sample : "";
    var lang = listedName(hljs, job.lang);
    var named = lang !== null;
    if (!named) lang = listedName(hljs, hljs.highlightAuto(sample).language);
    var out = { id: job.id, named: named, lang: lang };
    if (lang !== null) {
      out.html = hljs.highlight(text, { language: lang, ignoreIllegals: true }).value;
    }
    return out;
  }

  if (typeof module !== "undefined" && module.exports) {
    module.exports = { answer: answer };
    return;
  }
  // The first two resolve against this file's URL, under the same tag.
  importScripts("hl.js", "nix.js", "/assets/log.js");
  self.onmessage = function (event) {
    self.postMessage(answer(self.hljs, event.data));
  };
  self.postMessage({ ready: true });
})();

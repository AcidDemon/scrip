// Reads the ANSI escape sequences in a paste. SGR sequences set the style
// of the text after them and every other sequence is removed. It knows
// nothing of the page: view.js builds the rows from what parse returns.
(function (root) {
  "use strict";
  // A sequence that has not ended after this many characters is cut there,
  // so a stray ESC [ cannot swallow the rest of a long line.
  var LIMIT = 256;
  // An SGR sequence with more parameters than this changes nothing.
  var MAX_PARAMS = 16;
  // The steps of xterm's 6x6x6 colour cube, colours 16 to 231.
  var LEVELS = [0, 95, 135, 175, 215, 255];

  var PLAIN = Object.freeze({
    fg: null, bg: null, bold: false, dim: false, italic: false,
    underline: false, inverse: false
  });

  function copy(s) {
    return {
      fg: s.fg, bg: s.bg, bold: s.bold, dim: s.dim, italic: s.italic,
      underline: s.underline, inverse: s.inverse
    };
  }

  function sameColour(a, b) {
    if (a === b) return true;
    return Array.isArray(a) && Array.isArray(b) &&
      a[0] === b[0] && a[1] === b[1] && a[2] === b[2];
  }

  function same(a, b) {
    return sameColour(a.fg, b.fg) && sameColour(a.bg, b.bg) &&
      a.bold === b.bold && a.dim === b.dim && a.italic === b.italic &&
      a.underline === b.underline && a.inverse === b.inverse;
  }

  // 0-15 stay numbers: the theme's own base colours. 16-255 become
  // [r, g, b] from xterm's table.
  function colour256(n) {
    if (n < 16) return n;
    if (n < 232) {
      n -= 16;
      return Object.freeze([LEVELS[Math.floor(n / 36)], LEVELS[Math.floor(n / 6) % 6], LEVELS[n % 6]]);
    }
    var v = 8 + (n - 232) * 10;
    return Object.freeze([v, v, v]);
  }

  // One parameter's digits as a number, "" as 0. It stops growing past
  // 9999, which is above every code and colour, so any length is safe.
  function num(t) {
    var v = 0;
    for (var k = 0; k < t.length && v <= 9999; k++) v = v * 10 + t.charCodeAt(k) - 48;
    return v;
  }

  // The style after one SGR sequence, from its parameters ("1;31", "").
  // The same object when nothing changes, so equal runs can be joined.
  function applySgr(style, params) {
    var p = params.split(";");
    if (p.length > MAX_PARAMS) return style;
    var s = copy(style);
    for (var i = 0; i < p.length; i++) {
      var n = num(p[i]);
      if (n === 0) s = copy(PLAIN);
      else if (n === 1) s.bold = true;
      else if (n === 2) s.dim = true;
      else if (n === 3) s.italic = true;
      else if (n === 4) s.underline = true;
      else if (n === 7) s.inverse = true;
      else if (n === 22) { s.bold = false; s.dim = false; }
      else if (n === 23) s.italic = false;
      else if (n === 24) s.underline = false;
      else if (n === 27) s.inverse = false;
      else if (n >= 30 && n <= 37) s.fg = n - 30;
      else if (n === 39) s.fg = null;
      else if (n >= 40 && n <= 47) s.bg = n - 40;
      else if (n === 49) s.bg = null;
      else if (n >= 90 && n <= 97) s.fg = n - 90 + 8;
      else if (n >= 100 && n <= 107) s.bg = n - 100 + 8;
      else if (n === 38 || n === 48 || n === 58) {
        // 58 is the underline colour. It is not drawn, but its parameters
        // must not be read as codes of their own.
        var kind = i + 1 < p.length ? num(p[i + 1]) : -1;
        var c;
        if (kind === 5 && i + 2 < p.length) {
          var x = num(p[i + 2]);
          if (x <= 255) c = colour256(x);
          i += 2;
        } else if (kind === 2 && i + 4 < p.length) {
          var r = num(p[i + 2]), g = num(p[i + 3]), b = num(p[i + 4]);
          if (r <= 255 && g <= 255 && b <= 255) c = Object.freeze([r, g, b]);
          i += 4;
        } else {
          // An unknown or short form: the rest of the sequence is ignored.
          break;
        }
        if (c !== undefined && n === 38) s.fg = c;
        if (c !== undefined && n === 48) s.bg = c;
      }
    }
    return same(style, s) ? style : Object.freeze(s);
  }

  // Returns { text, runs }. text is the paste without its escape
  // sequences; runs is that text cut where the style changes and after
  // each line break, as { text, style }. With maxRuns, runs is null when
  // there would be more than that many; text is always complete.
  function parse(text, maxRuns) {
    if (typeof text !== "string") text = "";
    var room = typeof maxRuns === "number" && maxRuns >= 0 ? maxRuns : Infinity;
    var n = text.length;
    var out = "";
    var runs = [];
    var last = null;
    // Whether the last run can grow: it does not end a line. Read from
    // text, because reading the run itself would copy it on every join.
    var open = false;
    var style = PLAIN;
    var br = text.indexOf("\n");

    // The first line break at or after p, or -1. Positions only grow, so
    // the whole text is searched once.
    function lineBreak(p) {
      if (br !== -1 && br < p) br = text.indexOf("\n", p);
      return br;
    }

    // text[a, b) holds no escape sequence.
    function add(a, b) {
      if (a >= b) return;
      out += text.slice(a, b);
      while (runs !== null && a < b) {
        var nl = lineBreak(a);
        var end = nl !== -1 && nl < b ? nl + 1 : b;
        var piece = text.slice(a, end);
        if (open && last.style === style) {
          last.text += piece;
        } else if (runs.length < room) {
          last = { text: piece, style: style };
          runs.push(last);
        } else {
          runs = null;
        }
        open = text.charCodeAt(end - 1) !== 10;
        a = end;
      }
    }

    // The sequence whose ESC is at e: applies it if it is SGR and returns
    // where the text goes on. An ESC inside a sequence cuts it and starts
    // the next one, except as the ESC \ that ends a string.
    function skip(e) {
      var stop = Math.min(n, e + LIMIT);
      var nl = lineBreak(e);
      if (nl !== -1 && nl < stop) stop = nl;
      var j = e + 1;
      if (j >= stop) return stop;
      var c = text.charCodeAt(j);
      if (c === 0x5b) {
        // CSI: ESC [, then anything up to a final character from @ to ~.
        for (j = e + 2; j < stop; j++) {
          c = text.charCodeAt(j);
          if (c === 0x1b) return j;
          if (c >= 0x40 && c <= 0x7e) {
            if (c === 0x6d) {
              var params = text.slice(e + 2, j);
              if (/^[0-9;]*$/.test(params)) style = applySgr(style, params);
            }
            return j + 1;
          }
        }
        return stop;
      }
      if (c === 0x5d || c === 0x50 || c === 0x58 || c === 0x5e || c === 0x5f) {
        // OSC (ESC ]) and the other strings, DCS, SOS, PM and APC (ESC P,
        // X, ^ and _): up to BEL or ESC \.
        for (j = e + 2; j < stop; j++) {
          c = text.charCodeAt(j);
          if (c === 0x07) return j + 1;
          if (c === 0x1b) {
            return j + 1 < stop && text.charCodeAt(j + 1) === 0x5c ? j + 2 : j;
          }
        }
        return stop;
      }
      // Any other: ESC and one character. Characters from space to / before
      // it belong to the sequence too, as the ( of ESC ( B, which tput sgr0
      // prints.
      for (; j < stop; j++) {
        c = text.charCodeAt(j);
        if (c === 0x1b) return j;
        if (c < 0x20 || c > 0x2f) return j + 1;
      }
      return stop;
    }

    var i = 0;
    while (i < n) {
      var e = text.indexOf("\x1b", i);
      if (e === -1) {
        add(i, n);
        break;
      }
      add(i, e);
      i = skip(e);
    }
    return { text: out, runs: runs };
  }

  var api = { parse: parse };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.ScripAnsi = api;
})(this);

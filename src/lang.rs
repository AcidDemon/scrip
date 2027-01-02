//! The language an upload names for its paste. `?lang=` names it outright,
//! and `X-Filename` or the filename of a form upload name it by extension.
//! Only a name from [`NAMES`] is stored or sent back. A filename is read for
//! its extension and dropped.

/// The names the viewer's picker offers (`LANGS_REST` in assets/view.js),
/// and `plain`. Sorted.
pub const NAMES: [&str; 36] = [
    "bash",
    "c",
    "cpp",
    "csharp",
    "css",
    "diff",
    "go",
    "graphql",
    "java",
    "javascript",
    "json",
    "kotlin",
    "less",
    "log",
    "lua",
    "makefile",
    "markdown",
    "nix",
    "objectivec",
    "perl",
    "php",
    "plain",
    "python",
    "r",
    "ruby",
    "rust",
    "scss",
    "shell",
    "sql",
    "swift",
    "toml",
    "typescript",
    "vbnet",
    "wasm",
    "xml",
    "yaml",
];

/// Extensions and the name each gives: the viewer's download extensions
/// (`EXT` in assets/view.js) turned around, with `sh` for bash, then `html`
/// and the common second spellings. Sorted by extension.
const EXTENSIONS: [(&str, &str); 44] = [
    ("c", "c"),
    ("cc", "cpp"),
    ("cpp", "cpp"),
    ("cs", "csharp"),
    ("css", "css"),
    ("diff", "diff"),
    ("go", "go"),
    ("graphql", "graphql"),
    ("h", "c"),
    ("hpp", "cpp"),
    ("htm", "xml"),
    ("html", "xml"),
    ("java", "java"),
    ("js", "javascript"),
    ("json", "json"),
    ("jsx", "javascript"),
    ("kt", "kotlin"),
    ("less", "less"),
    ("log", "log"),
    ("lua", "lua"),
    ("m", "objectivec"),
    ("md", "markdown"),
    ("mjs", "javascript"),
    ("mk", "makefile"),
    ("nix", "nix"),
    ("php", "php"),
    ("pl", "perl"),
    ("py", "python"),
    ("r", "r"),
    ("rb", "ruby"),
    ("rs", "rust"),
    ("scss", "scss"),
    ("sh", "bash"),
    ("sql", "sql"),
    ("swift", "swift"),
    ("toml", "toml"),
    ("ts", "typescript"),
    ("tsx", "typescript"),
    ("vb", "vbnet"),
    ("wat", "wasm"),
    ("xml", "xml"),
    ("yaml", "yaml"),
    ("yml", "yaml"),
    ("zsh", "bash"),
];

/// A filename longer than this gives no name. Linux allows no longer one.
const MAX_FILENAME: usize = 255;

/// The entry of [`NAMES`] equal to `name`. `?lang=` takes only these, and
/// a stored name is looked up here again before it is sent.
pub fn named(name: &str) -> Option<&'static str> {
    NAMES.iter().copied().find(|n| *n == name)
}

/// The name a filename gives. Only the part after the last dot counts, in
/// lower case, when it is 1 to 12 characters of `a-z0-9` and in the table;
/// a file named Makefile, in any case, gives `makefile`. A filename over 255
/// bytes, not UTF-8, or with a control character or a line break anywhere
/// gives nothing, and so does every other name. None of it is an error.
pub fn from_filename(filename: &[u8]) -> Option<&'static str> {
    if filename.len() > MAX_FILENAME {
        return None;
    }
    let filename = std::str::from_utf8(filename).ok()?;
    if filename
        .chars()
        .any(|c| c.is_control() || c == '\u{2028}' || c == '\u{2029}')
    {
        return None;
    }
    if filename.eq_ignore_ascii_case("makefile") {
        return named("makefile");
    }
    let (_, ext) = filename.rsplit_once('.')?;
    if ext.is_empty() || ext.len() > 12 || !ext.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    let ext = ext.to_ascii_lowercase();
    EXTENSIONS
        .iter()
        .find(|(e, _)| *e == ext)
        .and_then(|(_, name)| named(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    const VIEW_JS: &str = include_str!("../assets/view.js");

    /// The quoted strings between `start` and the next `end` in view.js.
    fn quoted_after(start: &str, end: char) -> Vec<&'static str> {
        let from = VIEW_JS.find(start).expect(start) + start.len();
        let block = &VIEW_JS[from..from + VIEW_JS[from..].find(end).unwrap()];
        block.split('"').skip(1).step_by(2).collect()
    }

    /// `EXT` in view.js as (name, extension) pairs.
    fn view_ext() -> Vec<(&'static str, &'static str)> {
        let from = VIEW_JS.find("var EXT = {").unwrap();
        let block = &VIEW_JS[from..from + VIEW_JS[from..].find('}').unwrap()];
        block
            .split(',')
            .filter_map(|pair| {
                let (name, ext) = pair.split_once(':')?;
                let name = name
                    .trim()
                    .rsplit(|c: char| c.is_whitespace() || c == '{')
                    .next()?;
                Some((name, ext.trim().trim_matches('"')))
            })
            .collect()
    }

    #[test]
    fn the_names_are_the_pickers_and_plain() {
        let mut picker = quoted_after("var LANGS_REST = [", ']');
        assert_eq!(picker.len(), 35, "{picker:?}");
        picker.push("plain");
        picker.sort_unstable();
        assert_eq!(picker, NAMES);
    }

    #[test]
    fn every_download_extension_comes_back_to_a_name_with_that_extension() {
        let ext = view_ext();
        assert_eq!(ext.len(), 35, "{ext:?}");
        for &(name, e) in &ext {
            let back = from_filename(format!("a.{e}").as_bytes()).unwrap_or_else(|| panic!("{e}"));
            assert!(
                ext.contains(&(back, e)),
                "{e} gives {back}, which downloads as something else"
            );
            assert!(NAMES.contains(&name), "{name}");
        }
        assert_eq!(from_filename(b"a.sh"), Some("bash"));
    }

    #[test]
    fn the_table_gives_only_listed_names_and_is_sorted() {
        for (ext, name) in EXTENSIONS {
            assert!(NAMES.contains(&name), "{ext} gives {name}");
            assert_eq!(from_filename(format!("x.{ext}").as_bytes()), Some(name));
        }
        assert!(EXTENSIONS.windows(2).all(|w| w[0].0 < w[1].0));
        assert!(NAMES.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn second_spellings() {
        for (file, name) in [
            ("a.yml", "yaml"),
            ("a.h", "c"),
            ("a.hpp", "cpp"),
            ("a.cc", "cpp"),
            ("a.mjs", "javascript"),
            ("a.tsx", "typescript"),
            ("a.jsx", "javascript"),
            ("a.htm", "xml"),
            ("a.html", "xml"),
            ("a.zsh", "bash"),
        ] {
            assert_eq!(from_filename(file.as_bytes()), Some(name), "{file}");
        }
    }

    #[test]
    fn named_takes_exact_names_only() {
        for name in NAMES {
            assert_eq!(named(name), Some(name));
        }
        for bad in [
            "",
            "Rust",
            "RUST",
            " rust",
            "rust ",
            "js",
            "sh",
            "ini",
            "nosuch",
            "<script>",
            "rust\n",
            "__proto__",
        ] {
            assert_eq!(named(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_extension_decides_in_lower_case() {
        for (file, want) in [
            ("main.rs", Some("rust")),
            ("MAIN.RS", Some("rust")),
            ("archive.tar.gz", None),
            ("src/lib.rs", Some("rust")),
            ("v1.2/notes.md", Some("markdown")),
            (".bashrc", None),
            (".sh", Some("bash")),
            ("x.", None),
            ("README", None),
            ("Makefile", Some("makefile")),
            ("makefile", Some("makefile")),
            ("GNUmakefile", None),
            ("Dockerfile", None),
            ("build/Makefile", None),
            ("a.abcdefghijklm", None),
            ("a.rs1", None),
            ("a.r-s", None),
            ("a.r s", None),
            ("a.rs ", None),
            ("../../etc/passwd", None),
            ("..\\..\\boot.ini", None),
            ("résumé.md", Some("markdown")),
            ("a.ｒｓ", None),
        ] {
            assert_eq!(from_filename(file.as_bytes()), want, "{file:?}");
        }
    }

    #[test]
    fn a_bad_filename_gives_nothing_even_with_a_good_extension() {
        let long = format!("{}.rs", "a".repeat(MAX_FILENAME - 3));
        assert_eq!(from_filename(long.as_bytes()), Some("rust"), "255 bytes");
        let longer = format!("{}.rs", "a".repeat(MAX_FILENAME - 2));
        assert_eq!(from_filename(longer.as_bytes()), None, "256 bytes");
        let kib = format!("{}.rs", "a".repeat(4093));
        assert_eq!(from_filename(kib.as_bytes()), None, "4 KiB");
        for bad in [
            &b"a\n.rs"[..],
            b"a.rs\n",
            b"a\r.rs",
            b"a\0.rs",
            b"a\t.rs",
            b"a\x1b[31m.rs",
            b"a\x7f.rs",
            "a\u{85}.rs".as_bytes(),
            "a\u{2028}.rs".as_bytes(),
            "a\u{2029}.rs".as_bytes(),
            b"\xff\xfe.rs",
            b"a\xc3.rs",
            b"\xed\xa0\x80.rs",
        ] {
            assert_eq!(from_filename(bad), None, "{bad:?}");
        }
    }
}

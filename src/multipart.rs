//! Just enough `multipart/form-data` to take one file out of a
//! `curl -F file=@x` upload. Strict on the envelope, silent about the data:
//! anything the parser does not expect is refused rather than guessed at.

use std::fmt;

/// RFC 2046 allows boundaries of 1 to 70 characters.
const MAX_BOUNDARY: usize = 70;
/// Cap on a part's header block, CRLFs included, blank line excluded.
pub const MAX_HEADER_BLOCK: usize = 1024;

/// The one part of an upload. Both slices point into the body.
#[derive(Debug, PartialEq, Eq)]
pub struct Part<'a> {
    pub data: &'a [u8],
    /// Raw bytes between the quotes of `filename="..."`, escapes not undone.
    pub filename: Option<&'a [u8]>,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Error {
    NoBoundary,
    BadBoundary,
    NoOpening,
    NoPart,
    BareLf,
    HeadersTooLong,
    NoColon,
    NoBlankLine,
    OpenFilename,
    NotFormData,
    BadEncoding,
    NoClosing,
    BadDelimiter,
    SecondPart,
    TrailingData,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::NoBoundary => "multipart upload without a boundary parameter",
            Error::BadBoundary => {
                "multipart boundary must be 1 to 70 characters allowed by RFC 2046"
            }
            Error::NoOpening => "multipart body does not start with its boundary",
            Error::NoPart => "multipart body has no part",
            Error::BareLf => "multipart lines must end in CRLF, not a bare LF",
            Error::HeadersTooLong => "multipart part headers are over 1 KiB",
            Error::NoColon => "multipart part has a header line without a colon",
            Error::NoBlankLine => "multipart part headers are not followed by a blank line",
            Error::OpenFilename => "multipart filename has no closing quote",
            Error::NotFormData => "multipart part needs Content-Disposition: form-data",
            Error::BadEncoding => {
                "multipart Content-Transfer-Encoding must be binary, 8bit or 7bit"
            }
            Error::NoClosing => "multipart body has no closing boundary",
            Error::BadDelimiter => {
                "multipart boundary line has extra characters after the boundary"
            }
            Error::SecondPart => "one file per upload: the body has a second part",
            Error::TrailingData => "multipart body has data after its closing boundary",
        })
    }
}

/// True when the media type of a `Content-Type` value is
/// `multipart/form-data`, in any case.
pub fn is_form_data(content_type: &[u8]) -> bool {
    let media = content_type.split(|&b| b == b';').next().unwrap_or(&[]);
    media
        .trim_ascii()
        .eq_ignore_ascii_case(b"multipart/form-data")
}

/// Takes the `Content-Type` value and the body, returns the single part.
pub fn parse<'a>(content_type: &[u8], body: &'a [u8]) -> Result<Part<'a>, Error> {
    let boundary = boundary(content_type)?;

    // "--" boundary CRLF, at the very start: no preamble.
    let rest = body
        .strip_prefix(b"--")
        .and_then(|r| r.strip_prefix(boundary))
        .ok_or(Error::NoOpening)?;
    let heads = if let Some(r) = rest.strip_prefix(b"\r\n") {
        body.len() - r.len()
    } else if rest.starts_with(b"\n") {
        return Err(Error::BareLf);
    } else if rest.starts_with(b"--") {
        return Err(Error::NoPart);
    } else if rest.is_empty() || rest == b"\r" {
        return Err(Error::NoClosing);
    } else {
        return Err(Error::BadDelimiter);
    };

    let (data_start, filename) = headers(body, heads)?;

    // The search starts after the blank line, never on it: a file that
    // begins with "--boundary" is data.
    let Some(at) = find_delimiter(&body[data_start..], boundary) else {
        return Err(if ends_in_bare_lf_closing(&body[data_start..], boundary) {
            Error::BareLf
        } else {
            Error::NoClosing
        });
    };
    let at = data_start + at;
    let data = &body[data_start..at];

    let after = &body[at + 4 + boundary.len()..];
    if let Some(tail) = after.strip_prefix(b"--") {
        if tail.is_empty() || tail == b"\r\n" {
            Ok(Part { data, filename })
        } else {
            Err(Error::TrailingData)
        }
    } else if after.starts_with(b"\r\n") {
        Err(Error::SecondPart)
    } else if after.is_empty() || after == b"-" || after == b"\r" {
        Err(Error::NoClosing)
    } else {
        Err(Error::BadDelimiter)
    }
}

fn boundary(content_type: &[u8]) -> Result<&[u8], Error> {
    let rest = match content_type.iter().position(|&b| b == b';') {
        Some(i) => &content_type[i + 1..],
        None => return Err(Error::NoBoundary),
    };
    let mut found = None;
    for (name, value) in Params(rest) {
        if name.eq_ignore_ascii_case(b"boundary") {
            found = Some(value.ok_or(Error::BadBoundary)?);
            break;
        }
    }
    let b = found.ok_or(Error::NoBoundary)?;
    let ok = (1..=MAX_BOUNDARY).contains(&b.len())
        && b.iter().all(|&c| is_bchar(c))
        && b.last() != Some(&b' ');
    if ok {
        Ok(b)
    } else {
        Err(Error::BadBoundary)
    }
}

/// RFC 2046 `bchars`, plus the space it allows anywhere but last.
fn is_bchar(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(&c)
}

/// Reads the part's header lines from `start`. Returns where the data begins
/// and the filename, if the Content-Disposition had one. Never looks further
/// than the header cap past `start`.
fn headers(body: &[u8], start: usize) -> Result<(usize, Option<&[u8]>), Error> {
    // The cap counts the header lines; the blank line may sit just past it.
    let window = &body[start..body.len().min(start + MAX_HEADER_BLOCK + 2)];
    let mut pos = 0;
    let mut disposition: Option<Option<&[u8]>> = None;
    loop {
        let Some(nl) = window[pos..].iter().position(|&b| b == b'\n') else {
            return Err(if window.len() > MAX_HEADER_BLOCK {
                Error::HeadersTooLong
            } else {
                Error::NoBlankLine
            });
        };
        let nl = pos + nl;
        if nl == pos || window[nl - 1] != b'\r' {
            return Err(Error::BareLf);
        }
        let line = &window[pos..nl - 1];
        pos = nl + 1;
        if line.is_empty() {
            let filename = disposition.ok_or(Error::NotFormData)?;
            return Ok((start + pos, filename));
        }
        if pos > MAX_HEADER_BLOCK {
            return Err(Error::HeadersTooLong);
        }
        let colon = line.iter().position(|&b| b == b':').ok_or(Error::NoColon)?;
        let name = line[..colon].trim_ascii();
        let value = &line[colon + 1..];
        if name.eq_ignore_ascii_case(b"content-disposition") {
            // The first one decides; a second is ignored like any header.
            if disposition.is_none() {
                disposition = Some(form_data(value)?);
            }
        } else if name.eq_ignore_ascii_case(b"content-transfer-encoding") {
            let enc = value.trim_ascii();
            if !(enc.eq_ignore_ascii_case(b"binary")
                || enc.eq_ignore_ascii_case(b"8bit")
                || enc.eq_ignore_ascii_case(b"7bit"))
            {
                return Err(Error::BadEncoding);
            }
        }
    }
}

/// `form-data; name="file"; filename="f.txt"` gives `Some("f.txt")`.
fn form_data(value: &[u8]) -> Result<Option<&[u8]>, Error> {
    let (kind, rest) = match value.iter().position(|&b| b == b';') {
        Some(i) => (&value[..i], &value[i + 1..]),
        None => (value, &[][..]),
    };
    if !kind.trim_ascii().eq_ignore_ascii_case(b"form-data") {
        return Err(Error::NotFormData);
    }
    for (name, v) in Params(rest) {
        if name.eq_ignore_ascii_case(b"filename") {
            return v.map(Some).ok_or(Error::OpenFilename);
        }
    }
    Ok(None)
}

/// First `CRLF "--" boundary` in `hay`.
fn find_delimiter(hay: &[u8], boundary: &[u8]) -> Option<usize> {
    let len = 4 + boundary.len();
    hay.windows(len)
        .position(|w| w.starts_with(b"\r\n--") && &w[4..] == boundary)
}

/// True when `hay` ends in a closing line written with a bare LF, to name the
/// fault better. Lookalikes earlier in the data do not count.
fn ends_in_bare_lf_closing(hay: &[u8], boundary: &[u8]) -> bool {
    let t = hay.strip_suffix(b"\n").unwrap_or(hay);
    let t = t.strip_suffix(b"\r").unwrap_or(t);
    t.strip_suffix(b"--")
        .and_then(|t| t.strip_suffix(boundary))
        .and_then(|t| t.strip_suffix(b"\n--"))
        .is_some()
}

/// `; name=value; name="quoted value"` pairs. A value is `None` when its
/// quotes do not close. Quoted values come back raw, escapes included.
struct Params<'a>(&'a [u8]);

impl<'a> Iterator for Params<'a> {
    type Item = (&'a [u8], Option<&'a [u8]>);

    fn next(&mut self) -> Option<Self::Item> {
        let s = self.0;
        let start = s
            .iter()
            .position(|&b| b != b';' && !b.is_ascii_whitespace())?;
        let s = &s[start..];
        let end = s
            .iter()
            .position(|&b| b == b'=' || b == b';')
            .unwrap_or(s.len());
        let name = s[..end].trim_ascii();
        if s.get(end) != Some(&b'=') {
            self.0 = &s[end..];
            return Some((name, Some(&[])));
        }
        let v = &s[end + 1..];
        let lead = v.len() - v.trim_ascii_start().len();
        let v = &v[lead..];
        if let Some(q) = v.strip_prefix(b"\"") {
            let mut i = 0;
            while i < q.len() {
                match q[i] {
                    b'\\' => i += 2,
                    b'"' => {
                        self.0 = &q[i + 1..];
                        return Some((name, Some(&q[..i])));
                    }
                    _ => i += 1,
                }
            }
            self.0 = &[];
            Some((name, None))
        } else {
            let end = v.iter().position(|&b| b == b';').unwrap_or(v.len());
            self.0 = &v[end..];
            Some((name, Some(v[..end].trim_ascii())))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const CT: &[u8] =
        b"multipart/form-data; boundary=------------------------21Ct3LQ7lfqglceoISfKL9";
    const CAPTURE: &[u8] = b"--------------------------21Ct3LQ7lfqglceoISfKL9\r\n\
Content-Disposition: form-data; name=\"file\"; filename=\"f.txt\"\r\n\
Content-Type: text/plain\r\n\
\r\n\
line one\nline two\n\
\r\n\
--------------------------21Ct3LQ7lfqglceoISfKL9--\r\n";

    fn envelope(boundary: &str, headers: &str, data: &[u8]) -> Vec<u8> {
        let mut b = format!("--{boundary}\r\n{headers}\r\n").into_bytes();
        b.extend_from_slice(data);
        b.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        b
    }

    const DISP: &str = "Content-Disposition: form-data; name=\"file\"; filename=\"f.txt\"\r\n";

    #[test]
    fn curl_capture() {
        let p = parse(CT, CAPTURE).unwrap();
        assert_eq!(p.data, b"line one\nline two\n");
        assert_eq!(p.filename, Some(&b"f.txt"[..]));
    }

    #[test]
    fn media_type_check() {
        assert!(is_form_data(b"multipart/form-data; boundary=x"));
        assert!(is_form_data(b"Multipart/Form-Data"));
        assert!(is_form_data(b" multipart/form-data ;boundary=x"));
        assert!(!is_form_data(b"multipart/mixed; boundary=x"));
        assert!(!is_form_data(b"application/x-www-form-urlencoded"));
        assert!(!is_form_data(b"text/plain"));
        assert!(!is_form_data(b""));
    }

    #[test]
    fn quoted_boundary() {
        let body = envelope("a b:c", DISP, b"hi");
        let p = parse(b"multipart/form-data; boundary=\"a b:c\"", &body).unwrap();
        assert_eq!(p.data, b"hi");
        let body = envelope("xyz", DISP, b"hi");
        let p = parse(
            b"multipart/form-data; charset=utf-8; BOUNDARY=\"xyz\"",
            &body,
        )
        .unwrap();
        assert_eq!(p.data, b"hi");
    }

    #[test]
    fn missing_or_bad_boundary() {
        let body = envelope("xyz", DISP, b"hi");
        assert_eq!(parse(b"multipart/form-data", &body), Err(Error::NoBoundary));
        assert_eq!(
            parse(b"multipart/form-data; charset=x", &body),
            Err(Error::NoBoundary)
        );
        assert_eq!(
            parse(b"multipart/form-data; boundary=", &body),
            Err(Error::BadBoundary)
        );
        assert_eq!(
            parse(b"multipart/form-data; boundary=\"\"", &body),
            Err(Error::BadBoundary)
        );
        assert_eq!(
            parse(b"multipart/form-data; boundary=\"xyz", &body),
            Err(Error::BadBoundary)
        );
        assert_eq!(
            parse(b"multipart/form-data; boundary=\"a\\\"b\"", &body),
            Err(Error::BadBoundary)
        );
        assert_eq!(
            parse(b"multipart/form-data; boundary=\"xyz \"", &body),
            Err(Error::BadBoundary)
        );
        let long = "b".repeat(71);
        let body = envelope(&long, DISP, b"hi");
        let ct = format!("multipart/form-data; boundary={long}");
        assert_eq!(parse(ct.as_bytes(), &body), Err(Error::BadBoundary));
        let max = "b".repeat(70);
        let body = envelope(&max, DISP, b"hi");
        let ct = format!("multipart/form-data; boundary={max}");
        assert_eq!(parse(ct.as_bytes(), &body).unwrap().data, b"hi");
    }

    #[test]
    fn missing_closing_delimiter() {
        let mut body = envelope("xyz", DISP, b"hi");
        body.truncate(body.len() - 9); // "\r\n--xyz--\r\n" minus its tail
        assert_eq!(
            parse(b"multipart/form-data; boundary=xyz", &body),
            Err(Error::NoClosing)
        );
        let body = b"--xyz\r\nContent-Disposition: form-data\r\n\r\nhi";
        assert_eq!(
            parse(b"multipart/form-data; boundary=xyz", body),
            Err(Error::NoClosing)
        );
    }

    #[test]
    fn delimiter_at_the_very_end() {
        let ct = b"multipart/form-data; boundary=xyz";
        let body = b"--xyz\r\nContent-Disposition: form-data\r\n\r\nhi\r\n--xyz--";
        assert_eq!(parse(ct, body).unwrap().data, b"hi");
        // Cut off inside the closing line.
        for end in ["", "-", "\r"] {
            let body = format!("--xyz\r\nContent-Disposition: form-data\r\n\r\nhi\r\n--xyz{end}");
            assert_eq!(parse(ct, body.as_bytes()), Err(Error::NoClosing), "{end:?}");
        }
        let body = b"--xyz\r\nContent-Disposition: form-data\r\n\r\nhi\r\n--xyz-x";
        assert_eq!(parse(ct, body), Err(Error::BadDelimiter));
    }

    #[test]
    fn two_parts() {
        let body = b"--xyz\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\none\r\n\
--xyz\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\ntwo\r\n--xyz--\r\n";
        let e = parse(b"multipart/form-data; boundary=xyz", body).unwrap_err();
        assert_eq!(e, Error::SecondPart);
        assert!(e.to_string().contains("one file per upload"));
    }

    #[test]
    fn part_without_filename() {
        // What `curl -F 'file=<f.txt'` sends.
        let body = envelope(
            "xyz",
            "Content-Disposition: form-data; name=\"file\"\r\n",
            b"hi",
        );
        let p = parse(b"multipart/form-data; boundary=xyz", &body).unwrap();
        assert_eq!(p.data, b"hi");
        assert_eq!(p.filename, None);
    }

    #[test]
    fn filename_with_semicolon_and_escaped_quote() {
        let body = envelope(
            "xyz",
            "Content-Disposition: form-data; name=\"f\"; filename=\"a;b\\\"c.rs\"\r\n",
            b"hi",
        );
        let p = parse(b"multipart/form-data; boundary=xyz", &body).unwrap();
        assert_eq!(p.filename, Some(&b"a;b\\\"c.rs"[..]));
    }

    #[test]
    fn boundary_lookalikes_in_data_stay_data() {
        let data = b"--xyz\n--xyz--\nx--xyz\r--xyz\n\r\n-xyz\r\n--xy\r\n";
        let body = envelope("xyz", DISP, data);
        let p = parse(b"multipart/form-data; boundary=xyz", &body).unwrap();
        assert_eq!(p.data, data);
        // A file that is nothing but a closing line.
        let data = b"--xyz--\r\n";
        let body = envelope("xyz", DISP, data);
        let p = parse(b"multipart/form-data; boundary=xyz", &body).unwrap();
        assert_eq!(p.data, data);
    }

    #[test]
    fn boundary_that_prefixes_a_longer_one() {
        // "\r\n--aaa" starts with the delimiter "\r\n--aa" and is refused,
        // not read on past.
        let body = envelope("aa", DISP, b"x\r\n--aaa");
        assert_eq!(
            parse(b"multipart/form-data; boundary=aa", &body),
            Err(Error::BadDelimiter)
        );
    }

    #[test]
    fn binary_data_with_nul() {
        let data: Vec<u8> = (0..=255u8).chain([0, 0, b'\r', 0, b'\n']).collect();
        let body = envelope("xyz", DISP, &data);
        let p = parse(b"multipart/form-data; boundary=xyz", &body).unwrap();
        assert_eq!(p.data, &data[..]);
    }

    #[test]
    fn bare_lf_envelope() {
        let lf: Vec<u8> = CAPTURE
            .split(|&b| b == b'\n')
            .map(|l| l.strip_suffix(b"\r").unwrap_or(l))
            .collect::<Vec<_>>()
            .join(&b'\n');
        assert_eq!(parse(CT, &lf), Err(Error::BareLf));
        // Header line with a bare LF.
        let body = b"--xyz\r\nContent-Disposition: form-data\n\r\nhi\r\n--xyz--\r\n";
        assert_eq!(
            parse(b"multipart/form-data; boundary=xyz", body),
            Err(Error::BareLf)
        );
        // Closing line with a bare LF, with and without a lookalike before it.
        let body = b"--xyz\r\nContent-Disposition: form-data\r\n\r\nhi\n--xyz--\n";
        assert_eq!(
            parse(b"multipart/form-data; boundary=xyz", body),
            Err(Error::BareLf)
        );
        let body = b"--xyz\r\nContent-Disposition: form-data\r\n\r\na\n--xyz\nb\n--xyz--";
        assert_eq!(
            parse(b"multipart/form-data; boundary=xyz", body),
            Err(Error::BareLf)
        );
        // A lookalike in a file whose closing line is missing is no bare LF.
        let body = b"--xyz\r\nContent-Disposition: form-data\r\n\r\na\n--xyz\nb";
        assert_eq!(
            parse(b"multipart/form-data; boundary=xyz", body),
            Err(Error::NoClosing)
        );
    }

    #[test]
    fn header_block_cap() {
        let pad = |n: usize| format!("{DISP}X-Pad: {}\r\n", "p".repeat(n));
        let base = pad(0).len();
        let at_cap = pad(MAX_HEADER_BLOCK - base);
        assert_eq!(at_cap.len(), MAX_HEADER_BLOCK);
        let body = envelope("xyz", &at_cap, b"hi");
        assert_eq!(
            parse(b"multipart/form-data; boundary=xyz", &body)
                .unwrap()
                .data,
            b"hi"
        );
        let over = pad(MAX_HEADER_BLOCK - base + 1);
        let body = envelope("xyz", &over, b"hi");
        assert_eq!(
            parse(b"multipart/form-data; boundary=xyz", &body),
            Err(Error::HeadersTooLong)
        );
        // One long line with no end in sight.
        let body = format!("--xyz\r\n{DISP}X-Pad: {}", "p".repeat(5000));
        assert_eq!(
            parse(b"multipart/form-data; boundary=xyz", body.as_bytes()),
            Err(Error::HeadersTooLong)
        );
    }

    #[test]
    fn empty_part() {
        let body = envelope("xyz", DISP, b"");
        let p = parse(b"multipart/form-data; boundary=xyz", &body).unwrap();
        assert_eq!(p.data, b"");
        // The blank line is not also the CRLF of the delimiter, so this is a
        // file reading "--xyz--\r\n" with its closing line missing.
        let body = b"--xyz\r\nContent-Disposition: form-data\r\n\r\n--xyz--\r\n";
        assert_eq!(
            parse(b"multipart/form-data; boundary=xyz", body),
            Err(Error::NoClosing)
        );
        // A form with no part at all.
        assert_eq!(
            parse(b"multipart/form-data; boundary=xyz", b"--xyz--\r\n"),
            Err(Error::NoPart)
        );
    }

    #[test]
    fn part_headers() {
        let ct = b"multipart/form-data; boundary=xyz";
        let no_disp = envelope("xyz", "Content-Type: text/plain\r\n", b"hi");
        assert_eq!(parse(ct, &no_disp), Err(Error::NotFormData));
        let no_headers = envelope("xyz", "", b"hi");
        assert_eq!(parse(ct, &no_headers), Err(Error::NotFormData));
        let attachment = envelope(
            "xyz",
            "Content-Disposition: attachment; filename=a\r\n",
            b"hi",
        );
        assert_eq!(parse(ct, &attachment), Err(Error::NotFormData));
        let no_colon = envelope("xyz", &format!("{DISP}garbage\r\n"), b"hi");
        assert_eq!(parse(ct, &no_colon), Err(Error::NoColon));
        let unclosed = envelope(
            "xyz",
            "Content-Disposition: form-data; filename=\"a\r\n",
            b"hi",
        );
        assert_eq!(parse(ct, &unclosed), Err(Error::OpenFilename));
        assert_eq!(
            Error::OpenFilename.to_string(),
            "multipart filename has no closing quote"
        );
        for enc in ["binary", "8BIT", " 7bit "] {
            let h = format!("{DISP}Content-Transfer-Encoding:{enc}\r\n");
            assert_eq!(
                parse(ct, &envelope("xyz", &h, b"hi")).unwrap().data,
                b"hi",
                "{enc}"
            );
        }
        for enc in ["base64", "quoted-printable", ""] {
            let h = format!("{DISP}Content-Transfer-Encoding: {enc}\r\n");
            assert_eq!(
                parse(ct, &envelope("xyz", &h, b"hi")),
                Err(Error::BadEncoding),
                "{enc}"
            );
        }
        let other = envelope(
            "xyz",
            &format!("{DISP}X-Whatever: 1\r\nContent-Type: image/png\r\n"),
            b"hi",
        );
        assert_eq!(parse(ct, &other).unwrap().data, b"hi");
        let bare_disp = envelope("xyz", "content-disposition:FORM-DATA\r\n", b"hi");
        assert_eq!(parse(ct, &bare_disp).unwrap().filename, None);
    }

    #[test]
    fn envelope_edges() {
        let ct = b"multipart/form-data; boundary=xyz";
        let good = envelope("xyz", DISP, b"hi");
        let mut preamble = b"hello\r\n".to_vec();
        preamble.extend_from_slice(&good);
        assert_eq!(parse(ct, &preamble), Err(Error::NoOpening));
        let mut epilogue = good.clone();
        epilogue.extend_from_slice(b"more");
        assert_eq!(parse(ct, &epilogue), Err(Error::TrailingData));
        let mut double = good.clone();
        double.extend_from_slice(b"\r\n");
        assert_eq!(parse(ct, &double), Err(Error::TrailingData));
        let padded = b"--xyz \r\nContent-Disposition: form-data\r\n\r\nhi\r\n--xyz--\r\n";
        assert_eq!(parse(ct, padded), Err(Error::BadDelimiter));
        for short in [
            &b""[..],
            b"-",
            b"--",
            b"--xy",
            b"--xyz",
            b"--xyz\r",
            b"--xyz\r\n",
            b"--xyz\r\n\r",
        ] {
            assert!(parse(ct, short).is_err(), "{short:?}");
        }
        // No blank line after the headers.
        let body = b"--xyz\r\nContent-Disposition: form-data\r\n";
        assert_eq!(parse(ct, body), Err(Error::NoBlankLine));
    }

    proptest! {
        #[test]
        fn payload_round_trips(
            tail in proptest::collection::vec(any::<u8>(), 0..2048),
            boundary in "[A-Za-z0-9'()+_,./:=?-]{1,70}",
            // Random bytes never start with the boundary; make some that do.
            lookalike in 0..4usize,
        ) {
            let mut data = match lookalike {
                0 => format!("--{boundary}--\r\n").into_bytes(),
                1 => format!("\n--{boundary}\r\n").into_bytes(),
                _ => vec![],
            };
            data.extend_from_slice(&tail);
            let delim = format!("\r\n--{boundary}");
            prop_assume!(!data.windows(delim.len()).any(|w| w == delim.as_bytes()));
            let body = envelope(&boundary, DISP, &data);
            let ct = format!("multipart/form-data; boundary=\"{boundary}\"");
            let p = parse(ct.as_bytes(), &body).unwrap();
            prop_assert_eq!(p.data, &data[..]);
        }

        #[test]
        fn never_panics(ct in proptest::collection::vec(any::<u8>(), 0..100),
                        body in proptest::collection::vec(any::<u8>(), 0..300)) {
            let _ = parse(&ct, &body);
        }
    }
}

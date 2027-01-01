#![no_main]
use libfuzzer_sys::fuzz_target;

#[derive(arbitrary::Arbitrary, Debug)]
struct Input {
    content_type: Vec<u8>,
    body: Vec<u8>,
    /// Second round: `body` as the data of a well-formed upload.
    boundary: String,
}

fn inside(outer: &[u8], inner: &[u8]) -> bool {
    let o = outer.as_ptr_range();
    let i = inner.as_ptr_range();
    o.start <= i.start && i.end <= o.end
}

fuzz_target!(|input: Input| {
    // Invariant: never panics, and every slice it returns points into the body.
    if let Ok(part) = scrip::multipart::parse(&input.content_type, &input.body) {
        assert!(inside(&input.body, part.data));
        if let Some(name) = part.filename {
            assert!(inside(&input.body, name));
        }
    }

    // Invariant: a payload without CRLF "--" boundary in it comes back whole.
    let b = &input.boundary;
    let bchars = |c: char| c.is_ascii_alphanumeric() || "'()+_,-./:=?".contains(c);
    if b.is_empty() || b.len() > 70 || !b.chars().all(bchars) {
        return;
    }
    let delim = format!("\r\n--{b}");
    if input
        .body
        .windows(delim.len())
        .any(|w| w == delim.as_bytes())
    {
        return;
    }
    let mut body =
        format!("--{b}\r\nContent-Disposition: form-data; name=\"file\"\r\n\r\n").into_bytes();
    body.extend_from_slice(&input.body);
    body.extend_from_slice(format!("{delim}--\r\n").as_bytes());
    let ct = format!("multipart/form-data; boundary=\"{b}\"");
    let part = scrip::multipart::parse(ct.as_bytes(), &body).expect("well-formed upload refused");
    assert_eq!(part.data, &input.body[..]);
});

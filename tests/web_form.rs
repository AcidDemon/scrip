//! `POST /form`, the route of the form on the landing page: an unknown path
//! while `web_form` is off, and with it on the gates, the `Origin` check
//! and the limits of `POST /`.

mod support;

use std::collections::HashMap;

use scrip::config::Config;
use support::{far, get, post, request, serve, TestServer};

const ORIGIN: &str = "https://t.local";
const BAD_ORIGIN: &[u8] = b"bad origin: post the form from https://t.local/\n";

type Reply = (u16, HashMap<String, String>, Vec<u8>);

fn on(c: &mut Config) {
    c.web_form = true;
    c.rate_burst = 100.0;
}

/// A POST of `body` to `path` as a browser sends a form, with `Origin:
/// origin` unless that is None.
fn post_form_to(port: u16, path: &str, origin: Option<&str>, body: &str, extra: &str) -> Reply {
    let origin = origin
        .map(|o| format!("Origin: {o}\r\n"))
        .unwrap_or_default();
    request(
        port,
        &format!(
            "POST {path} HTTP/1.0\r\nHost: t.local\r\n{origin}{extra}\
             Content-Type: application/x-www-form-urlencoded\r\n\
             Content-Length: {}\r\n\r\n",
            body.len()
        ),
        body.as_bytes(),
    )
}

fn post_form(port: u16, origin: Option<&str>, body: &str) -> Reply {
    post_form_to(port, "/form", origin, body, "")
}

/// The slug a 303 from the form points at.
fn slug_of(reply: &Reply) -> String {
    assert_eq!(reply.0, 303, "{:?}", String::from_utf8_lossy(&reply.2));
    reply.1["location"]
        .strip_prefix("https://t.local/")
        .expect("a location under base_url")
        .to_string()
}

fn raw(port: u16, slug: &str) -> Vec<u8> {
    let (st, _, body) = get(port, &format!("/raw/{slug}"));
    assert_eq!(st, 200, "/raw/{slug}");
    body
}

fn rows(sv: &TestServer) -> i64 {
    let conn = rusqlite::Connection::open(&sv.ctx.config.db_path).unwrap();
    conn.query_row("SELECT COUNT(*) FROM paste", [], |r| r.get(0))
        .unwrap()
}

/// Every byte as `%XX`, the most a browser writes for one byte.
fn percent_all(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("%{b:02X}")).collect()
}

fn without_date(mut h: HashMap<String, String>) -> HashMap<String, String> {
    h.remove("date");
    h
}

#[tokio::test(flavor = "multi_thread")]
async fn off_by_default_the_route_answers_as_an_unknown_path() {
    let sv = serve(|_| {}).await;
    assert!(!sv.ctx.config.web_form);
    let body = "text=hello";
    let (st, h, reply) = post_form(sv.port, Some(ORIGIN), body);
    let (unknown_st, unknown_h, unknown) =
        post_form_to(sv.port, "/no/such/path", Some(ORIGIN), body, "");
    assert_eq!(unknown_st, 404);
    assert_eq!((st, &reply), (404, &unknown));
    assert_eq!(without_date(h), without_date(unknown_h));
    assert_eq!(rows(&sv), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn off_the_route_runs_no_gate_and_reads_no_body() {
    let sv = serve(|c| {
        c.rate_burst = 1.0;
        c.rate_per_minute = 0.6;
    })
    .await;
    sv.ctx
        .bans
        .replace(vec![("203.0.113.0/24".parse().unwrap(), None)]);
    let banned = "X-Forwarded-For: 203.0.113.9\r\n";
    let (st, _, _) = post_form_to(sv.port, "/form", Some(ORIGIN), "text=x", banned);
    assert_eq!(st, 404, "a banned client gets the 404, not the ban");
    for _ in 0..3 {
        let (st, _, _) = post_form(sv.port, Some(ORIGIN), "text=x");
        assert_eq!(st, 404);
    }
    let (st, _, _) = post(sv.port, b"x", "");
    assert_eq!(st, 200, "the posts to /form spent no rate token");

    // A body that is declared and never sent: the answer does not wait
    // for it.
    let (st, _, _) = request(
        sv.port,
        "POST /form HTTP/1.0\r\nHost: t.local\r\nOrigin: https://t.local\r\n\
         Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 100000000\r\n\r\n",
        b"",
    );
    assert_eq!(st, 404);
    assert_eq!(rows(&sv), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn get_head_and_delete_of_form_answer_as_for_another_unknown_slug() {
    for web_form in [false, true] {
        let sv = serve(|c| {
            c.web_form = web_form;
            c.rate_burst = 100.0;
        })
        .await;
        let same = |method: &str, extra: &str| {
            let ask = |path: &str| {
                request(
                    sv.port,
                    &format!("{method} {path} HTTP/1.0\r\nHost: t.local\r\n{extra}\r\n"),
                    b"",
                )
            };
            let (st, h, body) = ask("/form");
            let (other_st, other_h, other_body) = ask("/zzzz");
            assert_eq!(
                (st, &body),
                (other_st, &other_body),
                "{method} with web_form = {web_form}"
            );
            assert_eq!(
                without_date(h),
                without_date(other_h),
                "{method} with web_form = {web_form}"
            );
            st
        };
        assert_eq!(same("GET", ""), 404);
        assert_eq!(same("HEAD", ""), 404);
        assert_eq!(same("DELETE", ""), 400, "no token");
        assert_eq!(same("DELETE", "X-Delete-Token: 00\r\n"), 404);

        // `form` is still a slug: a paste stored under it is read there.
        let now = scrip::intake::now_epoch();
        sv.ctx
            .store
            .insert_paste("form", b"an old paste", "203.0.113.7", now, far())
            .unwrap();
        let (st, _, page) = get(sv.port, "/form");
        assert_eq!(st, 200, "web_form = {web_form}");
        assert!(String::from_utf8(page).unwrap().contains("/assets/view.js"));
        assert_eq!(raw(sv.port, "form"), b"an old paste");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_post_with_the_right_origin_stores_the_text_and_redirects_to_it() {
    let sv = serve(on).await;
    let reply = post_form(sv.port, Some(ORIGIN), "text=line+one%0D%0Aline+two%0D%0A");
    let slug = slug_of(&reply);
    let (_, h, body) = &reply;
    assert_eq!(
        String::from_utf8_lossy(body),
        format!("https://t.local/{slug}\n")
    );
    assert!(!h.contains_key("x-delete-token"), "{h:?}");
    assert_eq!(raw(sv.port, &slug), b"line one\nline two\n");
    let (st, _, _) = get(sv.port, &format!("/{slug}"));
    assert_eq!(st, 200);
    // It has a delete token like any other paste; nobody was given it.
    let conn = rusqlite::Connection::open(&sv.ctx.config.db_path).unwrap();
    let has_token: bool = conn
        .query_row(
            "SELECT delete_token_hash IS NOT NULL FROM paste WHERE slug = ?1",
            [&slug],
            |r| r.get(0),
        )
        .unwrap();
    assert!(has_token);

    // Only CRLF becomes LF: a CR on its own stays, and so does the rest.
    let reply = post_form(sv.port, Some(ORIGIN), "text=a%0Db%0D%0D%0Ac+%C3%A9%0A");
    assert_eq!(raw(sv.port, &slug_of(&reply)), "a\rb\r\nc é\n".as_bytes());
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_origin_of_base_url_may_post() {
    let sv = serve(on).await;
    for origin in [
        None,
        Some("null"),
        Some("https://evil.example"),
        Some("https://t.local:8443"),
        Some("http://t.local"),
    ] {
        let (st, _, body) = post_form(sv.port, origin, "text=x");
        assert_eq!((st, body.as_slice()), (403, BAD_ORIGIN), "{origin:?}");
    }
    assert_eq!(rows(&sv), 0);
    let reply = post_form(sv.port, Some("https://T.LOCAL"), "text=x");
    assert_eq!(raw(sv.port, &slug_of(&reply)), b"x");
}

fn referrer_policy(reply: &Reply) -> &str {
    reply.1.get("referrer-policy").map_or("", String::as_str)
}

fn ask(port: u16, method: &str, path: &str, extra: &str) -> Reply {
    request(
        port,
        &format!("{method} {path} HTTP/1.0\r\nHost: t.local\r\n{extra}\r\n"),
        b"",
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_page_with_the_form_has_same_origin() {
    // Under no-referrer a browser posts the form with `Origin: null`.
    let off = serve(|_| {}).await;
    let page_off = get(off.port, "/");
    assert_eq!(
        (page_off.0, referrer_policy(&page_off)),
        (200, "no-referrer")
    );

    let sv = serve(|c| {
        on(c);
        c.max_paste_bytes = 100;
    })
    .await;
    let page = get(sv.port, "/");
    let head = ask(sv.port, "HEAD", "/", "");
    for (method, reply) in [("GET", &page), ("HEAD", &head)] {
        assert_eq!(
            (reply.0, referrer_policy(reply)),
            (200, "same-origin"),
            "{method} /"
        );
    }
    // A header only: the page holds no <meta> for it, and every other
    // header is what the page without the form gets.
    assert!(!String::from_utf8_lossy(&page.2).contains("referrer"));
    let others = |h: &HashMap<String, String>| {
        let mut h = without_date(h.clone());
        h.remove("referrer-policy");
        h.remove("content-length");
        h
    };
    assert_eq!(others(&page.1), others(&page_off.1));

    let slug = slug_of(&post_form(sv.port, Some(ORIGIN), "text=x"));
    let burn = slug_of(&post_form(sv.port, Some(ORIGIN), "text=y&burn=1"));
    sv.ctx
        .bans
        .replace(vec![("203.0.113.0/24".parse().unwrap(), None)]);
    let banned = "X-Forwarded-For: 203.0.113.9\r\n";
    let text = |n: usize| format!("text={}", "w".repeat(n));
    let null = post_form(sv.port, Some("null"), &text(1));
    assert_eq!(null.2, BAD_ORIGIN, "Origin: null is still refused");
    let replies = [
        ("POST /", 200, post(sv.port, b"z", "")),
        ("POST / too large", 413, post(sv.port, &[b'z'; 101], "")),
        ("PUT /", 405, ask(sv.port, "PUT", "/", "")),
        ("GET /healthz", 200, get(sv.port, "/healthz")),
        ("GET /{slug}", 200, get(sv.port, &format!("/{slug}"))),
        ("GET /{burn}", 200, get(sv.port, &format!("/{burn}"))),
        (
            "GET /raw/{slug}",
            200,
            get(sv.port, &format!("/raw/{slug}")),
        ),
        (
            "POST /raw/{burn}",
            200,
            ask(sv.port, "POST", &format!("/raw/{burn}"), ""),
        ),
        ("GET /nosuch1", 404, get(sv.port, "/nosuch1")),
        ("GET /a/b/c", 404, get(sv.port, "/a/b/c")),
        (
            "DELETE /{slug}",
            404,
            ask(
                sv.port,
                "DELETE",
                &format!("/{slug}"),
                "X-Delete-Token: 00\r\n",
            ),
        ),
        ("GET /form", 404, get(sv.port, "/form")),
        ("HEAD /form", 404, ask(sv.port, "HEAD", "/form", "")),
        ("DELETE /form", 400, ask(sv.port, "DELETE", "/form", "")),
        (
            "POST /form",
            303,
            post_form(sv.port, Some(ORIGIN), &text(1)),
        ),
        ("POST /form, Origin: null", 403, null),
        (
            "POST /form, no Origin",
            403,
            post_form(sv.port, None, &text(1)),
        ),
        (
            "POST /form, banned",
            403,
            post_form_to(sv.port, "/form", Some(ORIGIN), &text(1), banned),
        ),
        (
            "POST /form, empty",
            400,
            post_form(sv.port, Some(ORIGIN), "text="),
        ),
        (
            "POST /form, bad ttl",
            400,
            post_form(sv.port, Some(ORIGIN), "text=w&ttl=x"),
        ),
        (
            "POST /form, too large",
            413,
            post_form(sv.port, Some(ORIGIN), &text(101)),
        ),
        (
            "POST /form, over the body limit",
            413,
            post_form(sv.port, Some(ORIGIN), &text(5000)),
        ),
    ];
    for (what, st, reply) in &replies {
        assert_eq!(
            (reply.0, referrer_policy(reply)),
            (*st, "no-referrer"),
            "{what}"
        );
    }
    let hl = format!("/assets/{}/hl.js", *scrip::http::VENDORED_TAG);
    for (path, st) in [
        ("/assets/landing.js", 200),
        ("/assets/landing.css", 200),
        ("/assets/view.js", 200),
        ("/assets/view.css", 200),
        ("/assets/scrip", 200),
        ("/assets/nope.js", 404),
        (hl.as_str(), 200),
    ] {
        let reply = get(sv.port, path);
        assert_eq!(
            (reply.0, referrer_policy(&reply)),
            (st, "no-referrer"),
            "GET {path}"
        );
    }

    // The 503 that the middleware sends for GET / is not the page.
    let busy = serve(|c| {
        on(c);
        c.max_conns = 1;
    })
    .await;
    let mut held = std::net::TcpStream::connect(("127.0.0.1", busy.port)).unwrap();
    std::io::Write::write_all(
        &mut held,
        b"POST / HTTP/1.0\r\nHost: t.local\r\nContent-Length: 1000\r\n\r\nx",
    )
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let reply = get(busy.port, "/");
    assert_eq!((reply.0, referrer_policy(&reply)), (503, "no-referrer"));
    drop(held);
}

#[tokio::test(flavor = "multi_thread")]
async fn banned_and_rate_limited_clients_beat_the_origin_and_size_checks() {
    // Over the route's limit of 3 * 100 + 4096 bytes, and without Origin.
    let big = format!("text={}", "a".repeat(5000));
    let banned = serve(|c| {
        c.web_form = true;
        c.max_paste_bytes = 100;
    })
    .await;
    banned
        .ctx
        .bans
        .replace(vec![("203.0.113.0/24".parse().unwrap(), None)]);
    let (st, _, body) = post_form_to(
        banned.port,
        "/form",
        None,
        &big,
        "X-Forwarded-For: 203.0.113.9\r\n",
    );
    assert_eq!(
        (st, body.as_slice()),
        (403, &b"forbidden\n"[..]),
        "banned, no Origin and an oversized body must be the ban's 403"
    );

    let limited = serve(|c| {
        c.web_form = true;
        c.max_paste_bytes = 100;
        c.rate_burst = 1.0;
        c.rate_per_minute = 0.6;
    })
    .await;
    slug_of(&post_form(limited.port, Some(ORIGIN), "text=a")); // the one token
    let (st, _, body) = post_form(limited.port, None, &big);
    assert_eq!(
        (st, body.as_slice()),
        (429, &b"rate limited, try again later\n"[..]),
        "rate limited, no Origin and an oversized body must be the 429"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_size_cap_counts_the_text_once_crlf_is_lf() {
    let sv = serve(|c| {
        on(c);
        c.max_paste_bytes = 100;
    })
    .await;
    // 150 bytes as sent, 100 once CRLF is LF.
    let at_cap = "a%0D%0A".repeat(50);
    let reply = post_form(sv.port, Some(ORIGIN), &format!("text={at_cap}"));
    assert_eq!(raw(sv.port, &slug_of(&reply)), "a\n".repeat(50).as_bytes());
    let (st, _, body) = post_form(sv.port, Some(ORIGIN), &format!("text={at_cap}b"));
    assert_eq!(
        (st, body.as_slice()),
        (413, &b"paste too large (max 100 bytes)\n"[..])
    );
    // Encoded in full, a text at the cap is three times as long, and fits.
    let reply = post_form(
        sv.port,
        Some(ORIGIN),
        &format!("text={}", percent_all(&[b'z'; 100])),
    );
    assert_eq!(raw(sv.port, &slug_of(&reply)), [b'z'; 100]);

    // The body itself may hold 3 * 100 + 4096 bytes.
    let limit = 300 + scrip::http::ENVELOPE_ALLOWANCE;
    let padded = |n: usize| format!("text=a&pad={}", "p".repeat(n - "text=a&pad=".len()));
    slug_of(&post_form(sv.port, Some(ORIGIN), &padded(limit)));
    let too_long: &[u8] = b"Failed to buffer the request body: length limit exceeded";
    let (st, _, body) = post_form(sv.port, Some(ORIGIN), &padded(limit + 1));
    assert_eq!((st, body.as_slice()), (413, too_long));
    // Also when no length is declared and the chunk that crosses it stops it.
    let mut chunked = Vec::new();
    for chunk in padded(limit + 1).as_bytes().chunks(1000) {
        chunked.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
        chunked.extend_from_slice(chunk);
        chunked.extend_from_slice(b"\r\n");
    }
    chunked.extend_from_slice(b"0\r\n\r\n");
    let (st, _, body) = request(
        sv.port,
        "POST /form HTTP/1.1\r\nHost: t.local\r\nConnection: close\r\nOrigin: https://t.local\r\n\
         Content-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n\r\n",
        &chunked,
    );
    assert_eq!((st, body.as_slice()), (413, too_long));
    // POST / keeps its own limit.
    let (st, _, _) = post(sv.port, padded(limit).as_bytes(), "");
    assert_eq!(st, 413);
    assert_eq!(rows(&sv), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_per_source_cap_and_the_quota_answer_as_on_post() {
    let capped = serve(|c| {
        on(c);
        c.max_pastes_per_source = 1;
    })
    .await;
    slug_of(&post_form(capped.port, Some(ORIGIN), "text=one"));
    let (st, _, body) = post_form(capped.port, Some(ORIGIN), "text=two");
    let (post_st, _, post_body) = post(capped.port, b"two", "");
    assert_eq!((st, &body), (429, &post_body));
    assert_eq!(post_st, 429);
    assert_eq!(body, scrip::intake::SOURCE_CAPPED_MSG.as_bytes());

    let full = serve(|c| {
        on(c);
        c.quota_bytes = 10;
    })
    .await;
    let (st, _, body) = post_form(full.port, Some(ORIGIN), "text=hello");
    let (post_st, _, post_body) = post(full.port, b"hello", "");
    assert_eq!((st, &body), (507, &post_body));
    assert_eq!(post_st, 507);
    assert_eq!(rows(&full), 0);
}

fn expiry_span(sv: &TestServer, slug: &str) -> i64 {
    let conn = rusqlite::Connection::open(&sv.ctx.config.db_path).unwrap();
    conn.query_row(
        "SELECT expires_at - created_at FROM paste WHERE slug = ?1",
        [slug],
        |r| r.get(0),
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn ttl_and_burn_work_as_on_post() {
    let sv = serve(on).await;
    let slug = slug_of(&post_form(sv.port, Some(ORIGIN), "text=x&ttl=10m"));
    assert_eq!(expiry_span(&sv, &slug), 600);
    let slug = slug_of(&post_form(sv.port, Some(ORIGIN), "text=x"));
    assert_eq!(expiry_span(&sv, &slug), 30 * 86_400);

    let slug = slug_of(&post_form(sv.port, Some(ORIGIN), "text=secret&burn=1"));
    let (st, h, body) = get(sv.port, &format!("/raw/{slug}"));
    assert_eq!((st, body.as_slice()), (200, &b"secret"[..]));
    assert_eq!(h["x-scrip-burn"], "1");
    let (st, _, _) = get(sv.port, &format!("/raw/{slug}"));
    assert_eq!(st, 404, "burned by the first read");
    // A box left empty sends no field at all.
    let slug = slug_of(&post_form(sv.port, Some(ORIGIN), "text=kept"));
    assert_eq!(raw(sv.port, &slug), b"kept");
    assert_eq!(raw(sv.port, &slug), b"kept");

    let before = rows(&sv);
    for (form, want) in [
        (
            "text=x&ttl=banana",
            &b"bad ttl: use e.g. 90, 10m, 2h, 7d\n"[..],
        ),
        ("text=x&ttl=", b"bad ttl: use e.g. 90, 10m, 2h, 7d\n"),
        ("text=x&burn=maybe", b"bad burn value: use burn=1\n"),
    ] {
        let (st, _, body) = post_form(sv.port, Some(ORIGIN), form);
        assert_eq!((st, body.as_slice()), (400, want), "{form}");
    }
    assert_eq!(rows(&sv), before);

    // Fields the form does not know are ignored, lang among them.
    let slug = slug_of(&post_form(
        sv.port,
        Some(ORIGIN),
        "lang=rust&text=fn+main%28%29+%7B%7D&x=1",
    ));
    assert_eq!(raw(sv.port, &slug), b"fn main() {}");
    let (_, h, _) = get(sv.port, &format!("/raw/{slug}"));
    assert!(!h.contains_key("x-scrip-lang"), "{h:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn every_expiry_the_page_offers_is_taken() {
    let sv = serve(on).await;
    let (_, _, page) = get(sv.port, "/");
    let page = String::from_utf8(page).unwrap();
    let values: Vec<&str> = page
        .split("<option value=\"")
        .skip(1)
        .map(|rest| rest.split('"').next().unwrap())
        .collect();
    assert_eq!(values, ["10m", "1h", "1d", "7d", "30d"]);
    for ttl in values {
        slug_of(&post_form(
            sv.port,
            Some(ORIGIN),
            &format!("text=x&ttl={ttl}"),
        ));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_not_a_form_with_text_stores_nothing() {
    let sv = serve(on).await;
    let (st, _, body) = post_form(sv.port, Some(ORIGIN), "ttl=1h");
    assert_eq!((st, body.as_slice()), (400, &b"empty paste\n"[..]));
    let (st, _, body) = post_form(sv.port, Some(ORIGIN), "text=");
    assert_eq!((st, body.as_slice()), (400, &b"empty paste\n"[..]));
    let (st, _, _) = post_form(sv.port, Some(ORIGIN), "text=a&text=b");
    assert_eq!(st, 422, "a field twice");
    let (st, _, _) = request(
        sv.port,
        "POST /form HTTP/1.0\r\nHost: t.local\r\nOrigin: https://t.local\r\n\
         Content-Type: text/plain\r\nContent-Length: 6\r\n\r\n",
        b"text=x",
    );
    assert_eq!(st, 415, "not a form");
    let (st, _, _) = request(
        sv.port,
        "POST /form HTTP/1.0\r\nHost: t.local\r\nOrigin: https://t.local\r\n\
         Content-Length: 6\r\n\r\n",
        b"text=x",
    );
    assert_eq!(st, 415, "no content type");
    assert_eq!(rows(&sv), 0);
}

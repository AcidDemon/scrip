mod support;
use scrip::protocol::EndReason;
use scrip::store::NewPaste;
use support::{far, get, post, request, serve};

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'";

fn vendored(file: &str) -> String {
    format!("/assets/{}/{file}", *scrip::http::VENDORED_TAG)
}

#[tokio::test(flavor = "multi_thread")]
async fn post_then_raw_roundtrip_byte_exact() {
    let sv = serve(|_| {}).await;
    let payload = b"fn main() {}\n\x00\xff binary";
    let (st, _, body) = post(sv.port, payload, "");
    assert_eq!(st, 200);
    let url = String::from_utf8(body).unwrap();
    assert!(url.starts_with("https://t.local/"), "{url:?}");
    let slug = url.trim().rsplit('/').next().unwrap().to_string();
    let (st, h, raw) = get(sv.port, &format!("/raw/{slug}"));
    assert_eq!(st, 200);
    assert_eq!(h["content-type"], "text/plain; charset=utf-8");
    assert_eq!(raw, payload);
}

#[tokio::test(flavor = "multi_thread")]
async fn headers_are_exact_on_every_route() {
    let sv = serve(|c| c.max_paste_bytes = 100).await;
    let (_, _, body) = post(sv.port, b"x", "");
    let slug = String::from_utf8(body)
        .unwrap()
        .trim()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    let (_, _, body) = post_path(sv.port, "/?burn=1", b"y");
    let burn = slug_of(&body);

    for path in ["/", &format!("/{slug}"), &format!("/{burn}"), "/nosuch1"] {
        let (_, h, _) = get(sv.port, path);
        assert_eq!(h["content-security-policy"], CSP, "CSP on {path}");
        assert_eq!(h["x-frame-options"], "DENY", "x-frame-options on {path}");
        assert_eq!(
            h["permissions-policy"], "camera=(), microphone=(), geolocation=()",
            "permissions-policy on {path}"
        );
        assert_eq!(h["x-content-type-options"], "nosniff", "nosniff on {path}");
        assert!(h["content-type"].starts_with("text/html"), "html on {path}");
    }
    // every non-html route still gets nosniff
    for path in [
        format!("/raw/{slug}"),
        "/healthz".into(),
        vendored("hl.js"),
        "/assets/nope.js".into(),
    ] {
        let (_, h, _) = get(sv.port, &path);
        assert_eq!(h["x-content-type-options"], "nosniff", "nosniff on {path}");
    }
    let (st, h, _) = get(sv.port, &vendored("hl.js"));
    assert_eq!(st, 200);
    assert_eq!(h["cache-control"], "public, max-age=31536000, immutable");
    // paste plaintext must never land in a browser or proxy cache
    let (st, h, _) = get(sv.port, &format!("/raw/{slug}"));
    assert_eq!(st, 200);
    assert_eq!(h["cache-control"], "no-store");
    let (st, _, _) = get(sv.port, "/healthz");
    assert_eq!(st, 200);

    for file in [
        "nix.js",
        "theme-github-light.css",
        "theme-github-dark.css",
        "theme-solarized-light.css",
        "theme-solarized-dark.css",
        "theme-nord.css",
        "theme-catppuccin-latte.css",
        "theme-catppuccin-mocha.css",
    ] {
        let path = vendored(file);
        let (st, h, _) = get(sv.port, &path);
        assert_eq!(st, 200, "{path}");
        assert_eq!(
            h["cache-control"], "public, max-age=31536000, immutable",
            "cache-control on {path}"
        );
        assert_eq!(h["x-content-type-options"], "nosniff", "nosniff on {path}");
    }

    // fallback (no route matches) and rejection paths must carry nosniff too.
    let (st, h, _) = get(sv.port, "/a/b/c");
    assert_eq!(st, 404);
    assert_eq!(
        h["x-content-type-options"], "nosniff",
        "nosniff on 404 fallback"
    );

    let (st, h, _) = request(sv.port, "PUT / HTTP/1.0\r\nHost: t.local\r\n\r\n", b"");
    assert_eq!(st, 405);
    assert_eq!(h["x-content-type-options"], "nosniff", "nosniff on 405");

    let (st, h, _) = post(sv.port, &[7u8; 200], "");
    assert_eq!(st, 413);
    assert_eq!(h["x-content-type-options"], "nosniff", "nosniff on 413");
}

#[tokio::test(flavor = "multi_thread")]
async fn view_page_exists_and_missing_slug_is_404() {
    let sv = serve(|_| {}).await;
    let (_, _, body) = post(sv.port, b"hello", "");
    let slug = String::from_utf8(body)
        .unwrap()
        .trim()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    let (st, _, page) = get(sv.port, &format!("/{slug}"));
    assert_eq!(st, 200);
    let page = String::from_utf8(page).unwrap();
    assert!(page.contains("/assets/view.js"));
    // highlight.js and its grammars run in the worker, never on the page.
    assert!(!page.contains("hl.js"), "{page}");
    assert!(!page.contains("nix.js"), "{page}");
    // The bar the viewer script wires itself to. A shell that lost one of
    // these still renders, and the feature attached to it silently stops.
    for id in [
        "themepick",
        "facts",
        "langpick",
        "linestoggle",
        "wraptoggle",
        "ansitoggle",
        "rawlink",
        "download",
        "copy",
    ] {
        assert!(page.contains(&format!(r#"id="{id}""#)), "missing {id}");
    }
    let (st, _, _) = get(sv.port, "/zzzzzzzz");
    assert_eq!(st, 404);
    let (st, _, _) = get(sv.port, "/raw/zzzzzzzz");
    assert_eq!(st, 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn oversize_post_is_413_and_empty_is_400() {
    let sv = serve(|c| c.max_paste_bytes = 100).await;
    let (st, _, _) = post(sv.port, &[7u8; 200], "");
    assert_eq!(st, 413);
    let (st, _, _) = post(sv.port, b"", "");
    assert_eq!(st, 400);
}

#[tokio::test(flavor = "multi_thread")]
async fn json_reply_has_the_exact_shape_and_works_end_to_end() {
    let sv = serve(|_| {}).await;
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let (st, h, body) = post(sv.port, b"json paste", "Accept: application/json\r\n");
    let after = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert_eq!(st, 200);
    assert_eq!(h["content-type"], "application/json");
    assert_eq!(h["cache-control"], "no-store");
    let token = h["x-delete-token"].clone();
    assert_eq!(token.len(), 32);

    let body = String::from_utf8(body).unwrap();
    let url = json_string_field(&body, "url");
    let slug = url.rsplit('/').next().unwrap().to_string();
    let raw_url = json_string_field(&body, "raw_url");
    let json_token = json_string_field(&body, "delete_token");
    let expires = json_expires_at(&body).parse::<i64>().unwrap();
    let expected = format!(
        "{{\"url\":\"https://t.local/{slug}\",\"raw_url\":\"https://t.local/raw/{slug}\",\"delete_token\":\"{token}\",\"expires_at\":{expires}}}\n"
    );
    assert_eq!(body, expected);
    assert_eq!(json_token, token.as_str());

    let retention = sv.ctx.config.retention_days as i64 * 86_400;
    assert!(expires >= before + retention, "{expires} too early");
    assert!(expires <= after + retention, "{expires} too late");

    let (st, _, _) = get(sv.port, url.strip_prefix("https://t.local").unwrap());
    assert_eq!(st, 200, "url opens the viewer");
    let raw_path = raw_url.strip_prefix("https://t.local").unwrap();
    let (st, _, raw) = get(sv.port, raw_path);
    assert_eq!(st, 200);
    assert_eq!(raw, b"json paste");

    let (st, _, _) = delete_req(sv.port, &slug, Some(json_token));
    assert_eq!(st, 200);
    let (st, _, _) = get(sv.port, raw_path);
    assert_eq!(st, 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn json_expires_at_follows_ttl_and_burn_pastes_get_json() {
    let sv = serve(|_| {}).await;
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let (st, h, body) = post_accepting_json(sv.port, "/?ttl=10m", b"ten minutes");
    let after = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert_eq!(st, 200);
    assert_eq!(h["content-type"], "application/json");
    assert_eq!(h["cache-control"], "no-store");
    let body = String::from_utf8(body).unwrap();
    let expires = json_expires_at(&body).parse::<i64>().unwrap();
    assert!(expires >= before + 600, "{expires} too early");
    assert!(expires <= after + 600, "{expires} too late");
    let url = json_string_field(&body, "url");
    let slug = url.rsplit('/').next().unwrap().to_string();
    let expected_raw = format!("https://t.local/raw/{slug}");
    assert_eq!(json_string_field(&body, "raw_url"), expected_raw);
    assert_eq!(
        json_string_field(&body, "delete_token"),
        h["x-delete-token"].as_str()
    );

    let (st, h, body) = post_accepting_json(sv.port, "/?burn=1", b"burn me");
    assert_eq!(st, 200);
    assert_eq!(h["content-type"], "application/json");
    assert_eq!(h["cache-control"], "no-store");
    let body = String::from_utf8(body).unwrap();
    let url = json_string_field(&body, "url");
    let raw_url = json_string_field(&body, "raw_url").to_string();
    let prefix = format!(
        "{{\"url\":\"{url}\",\"raw_url\":\"{raw_url}\",\"delete_token\":\"{}\",\"expires_at\":",
        h["x-delete-token"]
    );
    assert!(body.starts_with(&prefix), "{body:?}");
    let raw_path = raw_url.strip_prefix("https://t.local").unwrap();
    let (st, _, raw) = get(sv.port, raw_path);
    assert_eq!(st, 200);
    assert_eq!(raw, b"burn me");
    let (st, _, _) = get(sv.port, raw_path);
    assert_eq!(st, 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn accept_matching_decides_between_json_and_plain() {
    let sv = serve(|c| {
        c.rate_burst = 100.0;
        c.rate_per_minute = 600.0;
    })
    .await;
    for accept in [
        "Accept: application/json\r\n",
        "Accept: text/plain, application/json\r\n",
        "Accept: APPLICATION/JSON\r\n",
        "Accept: application/json;q=0.9\r\n",
        "Accept: text/plain\r\nAccept: application/json\r\n",
        "Accept:  text/plain ,  application/json ; q=0.9 \r\n",
    ] {
        let (st, h, body) = post(sv.port, b"x", accept);
        assert_eq!(st, 200, "{accept:?}");
        assert_eq!(h["content-type"], "application/json", "{accept:?}");
        assert_eq!(h["cache-control"], "no-store", "{accept:?}");
        let body = String::from_utf8(body).unwrap();
        assert!(
            body.starts_with("{\"url\":\"https://t.local/"),
            "{accept:?}: {body:?}"
        );
        assert!(body.ends_with("}\n"), "{accept:?}: {body:?}");
    }
    for accept in [
        "",
        "Accept: */*\r\n",
        "Accept: text/plain\r\n",
        "Accept: application/jsonx\r\n",
        "Accept: x-application/json\r\n",
        "Accept: application/*\r\n",
    ] {
        let (st, h, body) = post(sv.port, b"x", accept);
        assert_eq!(st, 200, "{accept:?}");
        assert_eq!(h["content-type"], "text/plain; charset=utf-8", "{accept:?}");
        let body = String::from_utf8(body).unwrap();
        assert!(body.starts_with("https://t.local/"), "{accept:?}: {body:?}");
        assert!(body.ends_with('\n'), "{accept:?}: {body:?}");
    }

    use std::io::{Read, Write};
    let mut s = std::net::TcpStream::connect(("127.0.0.1", sv.port)).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(30)))
        .unwrap();
    s.write_all(
        b"POST / HTTP/1.0\r\nHost: t.local\r\nAccept: application/\xff\r\nContent-Length: 1\r\n\r\nx",
    )
    .unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    assert!(head.starts_with("HTTP/1.0 200"), "{head:?}");
    assert!(
        head.contains("content-type: text/plain; charset=utf-8"),
        "{head:?}"
    );
    assert!(raw[split + 4..].starts_with(b"https://t.local/"));
}

#[tokio::test(flavor = "multi_thread")]
async fn json_accept_keeps_errors_plain_text() {
    let sv = serve(|c| c.max_paste_bytes = 100).await;
    let (st, h, body) = post(sv.port, b"", "Accept: application/json\r\n");
    assert_eq!(st, 400);
    assert_eq!(h["content-type"], "text/plain; charset=utf-8");
    assert_eq!(String::from_utf8_lossy(&body), "empty paste\n");

    let (st, h, body) = post(sv.port, &[7u8; 200], "Accept: application/json\r\n");
    assert_eq!(st, 413);
    assert_eq!(h["content-type"], "text/plain; charset=utf-8");
    assert_eq!(
        String::from_utf8_lossy(&body),
        "paste too large (max 100 bytes)\n"
    );

    let (st, h, body) = post_accepting_json(sv.port, "/?ttl=banana", b"x");
    assert_eq!(st, 400);
    assert_eq!(h["content-type"], "text/plain; charset=utf-8");
    assert_eq!(
        String::from_utf8_lossy(&body),
        "bad ttl: use e.g. 90, 10m, 2h, 7d\n"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn post_rate_limit_and_xff_bucketing() {
    let sv = serve(|c| {
        c.rate_burst = 1.0;
        c.rate_per_minute = 0.6;
    })
    .await;
    // Peer is loopback, so XFF is trusted: two different forwarded clients
    // get their own buckets; the same client gets limited.
    let (st, _, _) = post(sv.port, b"a", "X-Forwarded-For: 203.0.113.5\r\n");
    assert_eq!(st, 200);
    let (st, _, body) = post(sv.port, b"b", "X-Forwarded-For: 203.0.113.5\r\n");
    assert_eq!(st, 429, "{:?}", String::from_utf8_lossy(&body));
    let (st, _, _) = post(sv.port, b"c", "X-Forwarded-For: 203.0.113.6\r\n");
    assert_eq!(st, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn banned_forwarded_client_gets_403() {
    let sv = serve(|_| {}).await;
    sv.ctx
        .bans
        .replace(vec![("203.0.113.0/24".parse().unwrap(), None)]);
    let (st, _, _) = post(sv.port, b"x", "X-Forwarded-For: 203.0.113.9\r\n");
    assert_eq!(st, 403);
    let (st, _, _) = post(sv.port, b"x", "X-Forwarded-For: 198.51.100.9\r\n");
    assert_eq!(st, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn quota_full_is_507() {
    // 507 covers a paste that could never fit: body plus the 128-byte row
    // overhead above the whole quota. A merely-full store evicts pastes past
    // half their retention instead (see quota_pressure_evicts_old_pastes
    // below).
    let sv = serve(|c| {
        c.max_paste_bytes = 400;
        c.quota_bytes = 500;
    })
    .await;
    let (st, _, _) = post(sv.port, &[1u8; 400], "");
    assert_eq!(st, 507);
}

#[tokio::test(flavor = "multi_thread")]
async fn quota_pressure_evicts_old_pastes_but_never_fresh_ones() {
    let sv = serve(|c| {
        c.max_paste_bytes = 400;
        c.quota_bytes = 1100; // fits two 400-byte pastes (2 * 528), not three
    })
    .await;
    let slug_of = |body: Vec<u8>| {
        String::from_utf8(body)
            .unwrap()
            .trim()
            .rsplit('/')
            .next()
            .unwrap()
            .to_string()
    };
    // an old paste (created far past retention/2) is fair game for eviction
    sv.ctx
        .store
        .insert_paste("old00001", &[9u8; 400], "203.0.113.7", 100, far())
        .unwrap();
    let (st, _, body) = post(sv.port, &[1u8; 400], "");
    assert_eq!(st, 200);
    let fresh = slug_of(body);
    let (st, _, body) = post(sv.port, &[2u8; 400], "");
    assert_eq!(
        st, 200,
        "quota pressure with an old paste must evict, not refuse"
    );
    let newest = slug_of(body);
    let (st, _, _) = get(sv.port, "/raw/old00001");
    assert_eq!(st, 404, "the old paste must have been evicted");
    let (st, _, _) = get(sv.port, &format!("/raw/{fresh}"));
    assert_eq!(st, 200, "only the old paste should go");
    let (st, _, raw) = get(sv.port, &format!("/raw/{newest}"));
    assert_eq!(st, 200);
    assert_eq!(raw, vec![2u8; 400]);
    assert!(
        sv.ctx.store.total_size() <= 1100,
        "eviction must keep the total under quota"
    );
    // nothing old remains: the next overflow paste is refused, and the
    // fresh pastes it would have destroyed survive
    let (st, _, _) = post(sv.port, &[3u8; 400], "");
    assert_eq!(
        st, 507,
        "with only fresh pastes stored, refuse instead of evicting"
    );
    let (st, _, _) = get(sv.port, &format!("/raw/{fresh}"));
    assert_eq!(st, 200, "fresh pastes must never be evicted");
    let (st, _, _) = get(sv.port, &format!("/raw/{newest}"));
    assert_eq!(st, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn conn_permit_gates_http_when_exhausted() {
    let sv = serve(|c| c.max_conns = 1).await;
    let _p = sv.ctx.conn_sem.clone().try_acquire_owned().unwrap();
    let (st, h, _) = get(sv.port, "/");
    assert_eq!(st, 503);
    assert_eq!(h["x-content-type-options"], "nosniff");
    drop(_p);
    let (st, _, _) = get(sv.port, "/");
    assert_eq!(st, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn banned_and_rate_limited_clients_beat_the_size_check() {
    // Ban/rate policy runs before the body is collected, so an oversized
    // body from a banned or rate-limited client must not shadow the policy
    // rejection behind a 413.
    let banned = serve(|c| c.max_paste_bytes = 100).await;
    banned
        .ctx
        .bans
        .replace(vec![("203.0.113.0/24".parse().unwrap(), None)]);
    let (st, _, _) = post(banned.port, &[7u8; 200], "X-Forwarded-For: 203.0.113.9\r\n");
    assert_eq!(st, 403, "banned + oversized body must be 403, not 413");

    let limited = serve(|c| {
        c.max_paste_bytes = 100;
        c.rate_burst = 1.0;
        c.rate_per_minute = 0.6;
    })
    .await;
    let (st, _, _) = post(limited.port, b"a", ""); // consumes the single burst token
    assert_eq!(st, 200);
    let (st, _, _) = post(limited.port, &[7u8; 200], "");
    assert_eq!(
        st, 429,
        "rate limited + oversized body must be 429, not 413"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn landing_page_substitutes_base_url() {
    let sv = serve(|_| {}).await;
    let (st, _, body) = get(sv.port, "/");
    assert_eq!(st, 200);
    let body = String::from_utf8(body).unwrap();
    assert!(body.contains("https://t.local"), "{body:?}");
    // Check that the page displays this instance's configured values.
    assert!(body.contains("512 KiB"), "max_paste_bytes: {body:?}");
    assert!(body.contains("30 days"), "retention_days: {body:?}");
    assert!(body.contains("encryption off"), "encrypt_at_rest: {body:?}");
    assert!(
        body.contains("journalctl -u nginx -n 200 | nc -N t.local 9999"),
        "{body:?}"
    );
    assert!(body.contains("scrip() { nc -N t.local 9999; }"), "{body:?}");
    assert!(
        !body.contains("nc t.local"),
        "netcat command without -N: {body:?}"
    );
    assert!(body.contains("after 5 s of silence"), "{body:?}");
    // Shell examples contain braces; match the full template placeholder shape.
    assert_eq!(
        unsubstituted(&body),
        Vec::<String>::new(),
        "unsubstituted placeholders"
    );

    // The built-in defaults point at localhost:8080 and TCP port 9999.
    let defaults = serve(|c| c.base_url = "http://localhost:8080".into()).await;
    let (st, _, body) = get(defaults.port, "/");
    assert_eq!(st, 200);
    let body = String::from_utf8(body).unwrap();
    assert!(
        body.contains("journalctl -u nginx -n 200 | nc -N localhost 9999"),
        "{body:?}"
    );
    assert!(
        body.contains("scrip() { nc -N localhost 9999; }"),
        "{body:?}"
    );
    assert!(
        !body.contains("nc localhost"),
        "netcat command without -N: {body:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn landing_page_uses_the_listener_port() {
    let sv = serve(|c| c.listen_tcp = vec!["127.0.0.1:7777".parse().unwrap()]).await;
    let (st, _, body) = get(sv.port, "/");
    assert_eq!(st, 200);
    let body = String::from_utf8(body).unwrap();
    assert!(
        body.contains("journalctl -u nginx -n 200 | nc -N t.local 7777"),
        "{body:?}"
    );
    assert!(body.contains("scrip() { nc -N t.local 7777; }"), "{body:?}");
    assert!(!body.contains("9999"), "{body:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn landing_page_prefers_public_tcp_port() {
    let sv = serve(|c| {
        c.listen_tcp = vec!["127.0.0.1:7777".parse().unwrap()];
        c.public_tcp_port = Some(443);
    })
    .await;
    let (st, _, body) = get(sv.port, "/");
    assert_eq!(st, 200);
    let body = String::from_utf8(body).unwrap();
    assert!(
        body.contains("journalctl -u nginx -n 200 | nc -N t.local 443"),
        "{body:?}"
    );
    assert!(body.contains("scrip() { nc -N t.local 443; }"), "{body:?}");
    assert!(!body.contains("7777"), "{body:?}");
}

#[test]
fn landing_template_has_no_hardcoded_tcp_port() {
    let tpl =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/index.html")).unwrap();
    assert!(!tpl.contains("9999"), "hard-coded port in landing template");
}

#[tokio::test(flavor = "multi_thread")]
async fn landing_copy_commands_match_the_visible_text() {
    let sv = serve(|_| {}).await;
    let (st, _, body) = get(sv.port, "/");
    assert_eq!(st, 200);
    let body = String::from_utf8(body).unwrap();
    let cmds = copy_commands(&body);
    assert!(!cmds.is_empty(), "{body:?}");
    for (cmd, visible) in &cmds {
        assert_eq!(cmd, visible, "data-cmd and visible command differ");
    }
    assert!(
        cmds.iter()
            .any(|(cmd, _)| cmd == "journalctl -u nginx -n 200 | nc -N t.local 9999"),
        "netcat copy command: {cmds:?}"
    );
}

/// Any remaining `{lower_snake}` run, which is what a missed `.replace` in
/// `landing` leaves behind.
fn unsubstituted(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let b = body.as_bytes();
    for (i, _) in body.match_indices('{') {
        let rest = &b[i + 1..];
        let len = rest
            .iter()
            .position(|c| !(c.is_ascii_lowercase() || *c == b'_'))
            .unwrap_or(0);
        if len > 0 && rest.get(len) == Some(&b'}') {
            out.push(body[i..=i + len + 1].to_string());
        }
    }
    out
}

/// Every `<pre>` that carries a `data-cmd` attribute, as (attribute, visible text).
fn copy_commands(body: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(pos) = rest.find("<pre ") {
        let tag_start = &rest[pos..];
        let Some(tag_end) = tag_start.find('>') else {
            break;
        };
        let tag = &tag_start[..=tag_end];
        let content_start = pos + tag_end + 1;
        let Some(close) = rest[content_start..].find("</pre>") else {
            break;
        };
        let content_end = content_start + close;
        if let Some((_, after_attr)) = tag.split_once("data-cmd=\"") {
            let Some((cmd, _)) = after_attr.split_once('"') else {
                break;
            };
            let visible = strip_tags(&rest[content_start..content_end]);
            out.push((cmd.to_string(), visible));
        }
        rest = &rest[content_end + "</pre>".len()..];
    }
    out
}

fn strip_tags(html: &str) -> String {
    let mut out = String::new();
    let mut in_tag = false;
    for c in html.chars() {
        match c {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(c),
            _ => {}
        }
    }
    out
}

#[tokio::test(flavor = "multi_thread")]
async fn landing_page_states_the_configured_contact_without_the_address() {
    let sv = serve(|c| c.contact_email = Some("abuse@example.org".into())).await;
    let (st, _, body) = get(sv.port, "/");
    assert_eq!(st, 200);
    let body = String::from_utf8(body).unwrap();
    // Split across two attributes, so the page never carries the address as
    // one harvestable string.
    assert!(body.contains(r#"data-u="abuse""#), "{body:?}");
    assert!(body.contains(r#"data-d="example.org""#), "{body:?}");
    assert!(
        !body.contains("abuse@example.org"),
        "address appears verbatim: {body:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn landing_page_leaves_the_contact_empty_when_unset() {
    let sv = serve(|_| {}).await;
    let (_, _, body) = get(sv.port, "/");
    let body = String::from_utf8(body).unwrap();
    assert!(body.contains(r#"data-u="""#), "{body:?}");
    assert!(body.contains(r#"data-d="""#), "{body:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn rate_refusals_past_threshold_earn_an_immediate_ban() {
    let sv = serve(|c| {
        c.rate_burst = 1.0;
        c.rate_per_minute = 0.6;
        c.autoban_threshold = 3;
        c.autoban_window_secs = 60;
        c.autoban_minutes = 30;
    })
    .await;
    let xff = "X-Forwarded-For: 203.0.113.42\r\n";
    // The first post consumes the burst token. Posts 2..4 receive 429;
    // the third refusal triggers the ban, so post 5 receives 403.
    let (st, _, _) = post(sv.port, b"1", xff);
    assert_eq!(st, 200);
    let (st, _, _) = post(sv.port, b"2", xff);
    assert_eq!(st, 429);
    let (st, _, _) = post(sv.port, b"3", xff);
    assert_eq!(st, 429);
    let (st, _, _) = post(sv.port, b"4", xff);
    assert_eq!(st, 429);
    let (st, _, _) = post(sv.port, b"5", xff);
    assert_eq!(st, 403, "3rd refusal must have tripped an immediate ban");

    // a different source is unaffected
    let (st, _, _) = post(sv.port, b"x", "X-Forwarded-For: 198.51.100.9\r\n");
    assert_eq!(st, 200);

    let rows = sv.ctx.store.ban_rows().unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].0.starts_with("203.0.113.42"));
    assert!(rows[0].1.as_deref().unwrap_or("").contains("auto"));
}

#[tokio::test(flavor = "multi_thread")]
async fn source_cap_refuses_the_extra_paste_with_429() {
    let sv = serve(|c| c.max_pastes_per_source = 2).await;
    let (st, _, _) = post(sv.port, b"a", "");
    assert_eq!(st, 200);
    let (st, _, _) = post(sv.port, b"b", "");
    assert_eq!(st, 200);
    let (st, _, body) = post(sv.port, b"c", "");
    assert_eq!(st, 429);
    assert_eq!(
        String::from_utf8_lossy(&body),
        "scrip: paste limit reached for your network\n"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn source_cap_aggregates_across_a_48() {
    // max_pastes_per_source 1 gives the covering /48 a budget of 8: eight
    // distinct /64s in one /48 fill it, and the ninth is refused even though
    // its own /64 holds nothing.
    let sv = serve(|c| c.max_pastes_per_source = 1).await;
    for i in 0..8 {
        let (st, _, _) = post(
            sv.port,
            b"a",
            &format!("X-Forwarded-For: 2001:db8:1:{i:x}::7\r\n"),
        );
        assert_eq!(st, 200, "/64 number {i} should fit");
    }
    let (st, _, body) = post(sv.port, b"a", "X-Forwarded-For: 2001:db8:1:8::7\r\n");
    assert_eq!(st, 429);
    assert_eq!(
        String::from_utf8_lossy(&body),
        "scrip: paste limit reached for your network\n"
    );
    // a different /48 is unaffected
    let (st, _, _) = post(sv.port, b"a", "X-Forwarded-For: 2001:db8:2::7\r\n");
    assert_eq!(st, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn banned_ip_cannot_read_view_or_raw() {
    let sv = serve(|_| {}).await;
    let (_, _, body) = post(sv.port, b"secret", "");
    let slug = String::from_utf8(body)
        .unwrap()
        .trim()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    sv.ctx
        .bans
        .replace(vec![("203.0.113.0/24".parse().unwrap(), None)]);
    let banned_get = |path: &str| {
        request(
            sv.port,
            &format!(
                "GET {path} HTTP/1.0\r\nHost: t.local\r\nX-Forwarded-For: 203.0.113.9\r\n\r\n"
            ),
            b"",
        )
    };
    let (st, _, _) = banned_get(&format!("/{slug}"));
    assert_eq!(st, 403, "banned source must not read the view page");
    let (st, _, _) = banned_get(&format!("/raw/{slug}"));
    assert_eq!(st, 403, "banned source must not read raw");
    // /healthz stays ungated so monitoring keeps working from anywhere
    let (st, _, _) = banned_get("/healthz");
    assert_eq!(st, 200);
    // Bans also block static assets, preventing repeated downloads of the bundle.
    let (st, _, _) = banned_get(&vendored("hl.js"));
    assert_eq!(st, 403, "banned source must not pull assets either");
    // an unbanned client still gets them
    let (st, _, _) = get(sv.port, &vendored("hl.js"));
    assert_eq!(st, 200);
    // an unbanned client still reads
    let (st, _, _) = get(sv.port, &format!("/raw/{slug}"));
    assert_eq!(st, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn read_burst_exhaustion_is_429_and_feeds_the_autoban() {
    let sv = serve(|c| {
        c.read_burst = 1.0;
        c.read_rate_per_min = 0.6;
        c.autoban_threshold = 1;
        c.autoban_window_secs = 60;
        c.autoban_minutes = 30;
    })
    .await;
    let probe = |path: &str| {
        request(
            sv.port,
            &format!(
                "GET {path} HTTP/1.0\r\nHost: t.local\r\nX-Forwarded-For: 203.0.113.77\r\n\r\n"
            ),
            b"",
        )
    };
    let (st, _, _) = probe("/raw/zzzzzzzz");
    assert_eq!(st, 404); // consumes the single read token
    let (st, _, _) = probe("/zzzzzzzz");
    assert_eq!(st, 429, "view shares the read tier: burst exhausted");
    // the refusal fed note_rate_refusal: with threshold 1 the ban lands
    // before the 429 is even returned
    let (st, _, _) = probe("/raw/zzzzzzzz");
    assert_eq!(st, 403, "sustained probing must trip the auto-ban");
    let rows = sv.ctx.store.ban_rows().unwrap();
    assert_eq!(
        rows.len(),
        1,
        "read refusals must feed the auto-ban tracker"
    );
    assert!(rows[0].0.starts_with("203.0.113.77"));
    assert!(rows[0].1.as_deref().unwrap_or("").contains("auto"));
    // another source still reads freely
    let (st, _, _) = request(
        sv.port,
        "GET /zzzzzzzz HTTP/1.0\r\nHost: t.local\r\nX-Forwarded-For: 198.51.100.9\r\n\r\n",
        b"",
    );
    assert_eq!(st, 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn app_assets_and_html_are_not_immutably_cached() {
    // Vendored pinned files cache forever; first-party app assets and HTML
    // must revalidate, or returning browsers keep stale code across releases.
    let sv = serve(|_| {}).await;
    for path in ["/assets/view.js", "/assets/view.css"] {
        let (st, h, _) = get(sv.port, path);
        assert_eq!(st, 200, "{path}");
        assert_eq!(h["cache-control"], "no-cache", "{path}");
    }
    let (_, h, _) = get(sv.port, "/");
    assert_eq!(h["cache-control"], "no-cache", "html must revalidate");
    // vendored stays immutable
    let (_, h, _) = get(sv.port, &vendored("hl.js"));
    assert_eq!(h["cache-control"], "public, max-age=31536000, immutable");
}

fn post_path(
    port: u16,
    path: &str,
    body: &[u8],
) -> (u16, std::collections::HashMap<String, String>, Vec<u8>) {
    request(
        port,
        &format!(
            "POST {path} HTTP/1.0\r\nHost: t.local\r\nContent-Length: {}\r\n\r\n",
            body.len()
        ),
        body,
    )
}

fn post_accepting_json(
    port: u16,
    path: &str,
    body: &[u8],
) -> (u16, std::collections::HashMap<String, String>, Vec<u8>) {
    request(
        port,
        &format!(
            "POST {path} HTTP/1.0\r\nHost: t.local\r\nAccept: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        ),
        body,
    )
}

fn json_string_field<'a>(body: &'a str, key: &str) -> &'a str {
    let marker = format!("\"{key}\":\"");
    let start = body.find(&marker).unwrap() + marker.len();
    let rest = &body[start..];
    let end = rest.find('"').unwrap();
    &rest[..end]
}

fn json_expires_at(body: &str) -> &str {
    let marker = "\"expires_at\":";
    let start = body.find(marker).unwrap() + marker.len();
    let rest = &body[start..];
    let end = rest.find('}').unwrap();
    &rest[..end]
}

fn delete_req(
    port: u16,
    slug: &str,
    token: Option<&str>,
) -> (u16, std::collections::HashMap<String, String>, Vec<u8>) {
    let hdr = token
        .map(|t| format!("X-Delete-Token: {t}\r\n"))
        .unwrap_or_default();
    request(
        port,
        &format!("DELETE /{slug} HTTP/1.0\r\nHost: t.local\r\n{hdr}\r\n"),
        b"",
    )
}

fn slug_of(body: &[u8]) -> String {
    String::from_utf8(body.to_vec())
        .unwrap()
        .trim()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string()
}

fn expiry_span(sv: &support::TestServer, slug: &str) -> i64 {
    let conn = rusqlite::Connection::open(&sv.ctx.config.db_path).unwrap();
    let (created, expires): (i64, i64) = conn
        .query_row(
            "SELECT created_at, expires_at FROM paste WHERE slug = ?1",
            [slug],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    expires - created
}

#[tokio::test(flavor = "multi_thread")]
async fn ttl_param_sets_expiry_and_clamps_to_retention() {
    let sv = serve(|_| {}).await;
    let retention = sv.ctx.config.retention_days as i64 * 86_400;

    // no ttl: the configured retention
    let (st, _, body) = post(sv.port, b"x", "");
    assert_eq!(st, 200);
    assert_eq!(expiry_span(&sv, &slug_of(&body)), retention);

    let (st, _, body) = post_path(sv.port, "/?ttl=120", b"x");
    assert_eq!(st, 200);
    assert_eq!(expiry_span(&sv, &slug_of(&body)), 120);

    let (st, _, body) = post_path(sv.port, "/?ttl=2h", b"x");
    assert_eq!(st, 200);
    assert_eq!(expiry_span(&sv, &slug_of(&body)), 7_200);

    // over retention clamps down, under a minute clamps up
    let (st, _, body) = post_path(sv.port, "/?ttl=9999d", b"x");
    assert_eq!(st, 200);
    assert_eq!(expiry_span(&sv, &slug_of(&body)), retention);
    let (st, _, body) = post_path(sv.port, "/?ttl=1", b"x");
    assert_eq!(st, 200);
    assert_eq!(expiry_span(&sv, &slug_of(&body)), 60);
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_ttl_or_burn_values_are_400() {
    let sv = serve(|_| {}).await;
    for path in [
        "/?ttl=banana",
        "/?ttl=0",
        "/?ttl=-5m",
        "/?ttl=",
        "/?burn=maybe",
    ] {
        let (st, _, _) = post_path(sv.port, path, b"x");
        assert_eq!(st, 400, "{path}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn burn_paste_survives_viewing_and_dies_on_first_raw_read() {
    let sv = serve(|_| {}).await;
    let (st, h, body) = post_path(sv.port, "/?burn=1", b"secret");
    assert_eq!(st, 200);
    let slug = slug_of(&body);
    let tok = &h["x-delete-token"];
    assert_eq!(tok.len(), 32, "128-bit hex token");

    // the viewer waits for a click instead of fetching, and does not consume
    for _ in 0..2 {
        let (st, _, page) = get(sv.port, &format!("/{slug}"));
        assert_eq!(st, 200);
        let page = String::from_utf8_lossy(&page);
        assert!(
            page.contains("<body data-burn>") && page.contains("This paste can be read once."),
            "burn viewer must wait, not fetch"
        );
    }
    // first raw read returns the body, second finds nothing
    let (st, _, raw) = get(sv.port, &format!("/raw/{slug}"));
    assert_eq!(st, 200);
    assert_eq!(raw, b"secret");
    let (st, _, _) = get(sv.port, &format!("/raw/{slug}"));
    assert_eq!(st, 404);
    let (st, _, _) = get(sv.port, &format!("/{slug}"));
    assert_eq!(st, 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn burn_page_reads_by_form_post_not_by_link() {
    let sv = serve(|_| {}).await;
    let (_, _, body) = post_path(sv.port, "/?burn=1", b"secret");
    let slug = slug_of(&body);
    let (_, _, page) = get(sv.port, &format!("/{slug}"));
    let page = String::from_utf8(page).unwrap();
    // without JavaScript, the form in the noscript block reads the paste
    assert!(
        page.contains(&format!(
            r#"<noscript><form method="post" action="/raw/{slug}">"#
        )),
        "{page}"
    );
    // A crawler or mail scanner follows every link on the page, and a
    // browser loads every src; none of them may be the raw URL, and
    // following them all leaves the paste.
    for attr in [r#"href=""#, r#"src=""#] {
        for url in page.split(attr).skip(1) {
            let url = url.split('"').next().unwrap();
            assert!(!url.contains("/raw/"), "{attr}{url}");
            if url.starts_with('/') {
                get(sv.port, url);
            }
        }
    }
    // and the form's action is the one place the page names /raw
    assert_eq!(page.matches("/raw/").count(), 1, "{page}");
    // the button's POST claims it exactly once
    let (st, h, raw) = post_path(sv.port, &format!("/raw/{slug}"), b"");
    assert_eq!(st, 200);
    assert_eq!(raw, b"secret");
    assert_eq!(h["x-scrip-burn"], "1");
    let (st, _, _) = post_path(sv.port, &format!("/raw/{slug}"), b"");
    assert_eq!(st, 404);
}

/// Opening the page of a burn paste reads nothing, and neither does a HEAD
/// of it, as a link preview or a link checker sends.
#[tokio::test(flavor = "multi_thread")]
async fn opening_a_burn_page_consumes_nothing() {
    let sv = serve(|_| {}).await;
    let (_, _, body) = post_path(sv.port, "/?burn=1", b"secret");
    let slug = slug_of(&body);
    for _ in 0..10 {
        let (st, h, page) = get(sv.port, &format!("/{slug}"));
        assert_eq!(st, 200);
        assert!(h["content-type"].starts_with("text/html"), "{h:?}");
        assert!(String::from_utf8_lossy(&page).contains("<body data-burn>"));
        let (st, h, _) = head(sv.port, &format!("/{slug}"));
        assert_eq!(st, 200);
        assert!(h["content-type"].starts_with("text/html"), "{h:?}");
    }
    let (st, h, raw) = raw_req(sv.port, "POST", &slug);
    assert_eq!(st, 200);
    assert_eq!(raw, b"secret");
    assert_eq!(h["x-scrip-burn"], "1");
    // a reload after that read shows nothing
    let (st, _, _) = get(sv.port, &format!("/{slug}"));
    assert_eq!(st, 404);
}

/// The page of a burn paste is the viewer with the same scripts and bar,
/// waiting for a click: the warning where the paste goes, the button that
/// view.js shows, and the noscript form. Only the slug differs from one
/// burn paste to the next.
#[tokio::test(flavor = "multi_thread")]
async fn burn_page_is_the_viewer_waiting_for_a_click() {
    let sv = serve(|_| {}).await;
    let (_, _, body) = post_path(sv.port, "/?burn=1", b"secret");
    let slug = slug_of(&body);
    let (st, h, page) = get(sv.port, &format!("/{slug}"));
    assert_eq!(st, 200);
    assert_eq!(h["content-security-policy"], CSP);
    let page = String::from_utf8(page).unwrap();
    assert!(page.contains("<body data-burn>"), "{page}");
    assert!(
        page.contains(concat!(
            r#"<pre><code id="c" class="hljs">This paste can be read once. "#,
            r#"Opening it deletes it on the server."#,
            r#"<button id="burnread" type="button" hidden>Show it once</button>"#,
            "</code></pre>\n<noscript>",
        )),
        "{page}"
    );
    assert!(!page.contains("loading…"), "{page}");
    for script in ["/assets/ansi.js", "/assets/view.js"] {
        let tag = format!(r#"<script src="{script}"></script>"#);
        assert!(page.contains(&tag), "missing {tag}");
    }
    assert_eq!(page.matches("<script").count(), 2, "{page}");
    for id in [
        "incomplete",
        "bar",
        "themepick",
        "facts",
        "langpick",
        "linestoggle",
        "wraptoggle",
        "ansitoggle",
        "rawlink",
        "download",
        "copy",
    ] {
        assert!(page.contains(&format!(r#"id="{id}""#)), "missing {id}");
    }
    let (_, _, body) = post_path(sv.port, "/?burn=1", b"other");
    let other = slug_of(&body);
    let (_, _, page2) = get(sv.port, &format!("/{other}"));
    assert_eq!(
        String::from_utf8(page2).unwrap().replace(&other, &slug),
        page
    );
}

/// A normal paste's page is the shell exactly as the template has it.
#[tokio::test(flavor = "multi_thread")]
async fn normal_page_is_the_plain_shell() {
    let sv = serve(|_| {}).await;
    let (_, _, body) = post(sv.port, b"hello", "");
    let (st, _, page) = get(sv.port, &format!("/{}", slug_of(&body)));
    assert_eq!(st, 200);
    let shell = include_str!("../assets/view.html").replace(
        "{vendored}",
        &format!("/assets/{}", *scrip::http::VENDORED_TAG),
    );
    assert_eq!(String::from_utf8(page).unwrap(), shell);
}

/// Readers who click at the same moment: one gets the paste, every other
/// one a 404.
#[tokio::test(flavor = "multi_thread")]
async fn readers_at_the_same_moment_get_the_paste_once() {
    let sv = serve(|_| {}).await;
    for _ in 0..5 {
        let (_, _, body) = post_path(sv.port, "/?burn=1", b"secret");
        let slug = slug_of(&body);
        let start = std::sync::Arc::new(std::sync::Barrier::new(4));
        let readers: Vec<_> = (0..4)
            .map(|_| {
                let (port, slug, start) = (sv.port, slug.clone(), start.clone());
                std::thread::spawn(move || {
                    start.wait();
                    raw_req(port, "POST", &slug)
                })
            })
            .collect();
        let answers: Vec<_> = readers.into_iter().map(|r| r.join().unwrap()).collect();
        let read: Vec<_> = answers.iter().filter(|(st, _, _)| *st == 200).collect();
        assert_eq!(read.len(), 1, "{answers:?}");
        assert_eq!(read[0].2, b"secret");
        assert_eq!(read[0].1["x-scrip-burn"], "1");
        assert_eq!(
            answers.iter().filter(|(st, _, _)| *st == 404).count(),
            3,
            "{answers:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn delete_token_removes_the_paste() {
    let sv = serve(|_| {}).await;
    let (st, h, body) = post(sv.port, b"seekrit", "");
    assert_eq!(st, 200);
    let slug = slug_of(&body);
    let tok = h["x-delete-token"].clone();

    // wrong token: 404 and the paste stays
    let (st, _, _) = delete_req(sv.port, &slug, Some("00000000000000000000000000000000"));
    assert_eq!(st, 404);
    let (st, _, _) = get(sv.port, &format!("/raw/{slug}"));
    assert_eq!(st, 200);
    // no token header at all: 400
    let (st, _, _) = delete_req(sv.port, &slug, None);
    assert_eq!(st, 400);
    // right token: gone, and a second delete is a 404
    let (st, _, _) = delete_req(sv.port, &slug, Some(&tok));
    assert_eq!(st, 200);
    let (st, _, _) = get(sv.port, &format!("/raw/{slug}"));
    assert_eq!(st, 404);
    let (st, _, _) = delete_req(sv.port, &slug, Some(&tok));
    assert_eq!(st, 404);
}

fn head(port: u16, path: &str) -> (u16, std::collections::HashMap<String, String>, Vec<u8>) {
    request(
        port,
        &format!("HEAD {path} HTTP/1.0\r\nHost: t.local\r\n\r\n"),
        b"",
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn head_probe_never_consumes_a_burn_paste() {
    let sv = serve(|_| {}).await;
    let (_, _, body) = post_path(sv.port, "/?burn=1", b"secret");
    let slug = slug_of(&body);

    // a HEAD probe (curl -I, link checkers) answers 200 without claiming
    let (st, _, _) = head(sv.port, &format!("/raw/{slug}"));
    assert_eq!(st, 200);
    // the paste is still there for the real GET, exactly once
    let (st, _, raw) = get(sv.port, &format!("/raw/{slug}"));
    assert_eq!(st, 200);
    assert_eq!(raw, b"secret");
    let (st, _, _) = head(sv.port, &format!("/raw/{slug}"));
    assert_eq!(st, 404);

    // normal pastes answer HEAD too
    let (_, _, body) = post(sv.port, b"plain", "");
    let (st, _, _) = head(sv.port, &format!("/raw/{}", slug_of(&body)));
    assert_eq!(st, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn ban_outranks_a_malformed_query_string() {
    let sv = serve(|_| {}).await;
    sv.ctx.bans.insert("127.0.0.1/32".parse().unwrap(), None);
    // a duplicated ttl key rejects at the Query extractor; the ban check
    // must still come first, so this is a 403, not a 400
    let (st, _, _) = post_path(sv.port, "/?ttl=1m&ttl=2h", b"x");
    assert_eq!(st, 403);
}

#[tokio::test(flavor = "multi_thread")]
async fn encrypted_paste_roundtrips_and_the_db_holds_only_ciphertext() {
    let sv = serve(|c| c.encrypt_at_rest = true).await;
    let (st, h, body) = post(sv.port, b"secret contents", "");
    assert_eq!(st, 200);
    let token = slug_of(&body);
    assert_eq!(token.len(), 26, "URL carries the encryption token");
    assert!(h.contains_key("x-delete-token"));

    // the server decrypts on read, viewer and raw both work
    let (st, _, raw) = get(sv.port, &format!("/raw/{token}"));
    assert_eq!(st, 200);
    assert_eq!(raw, b"secret contents");
    let (st, _, _) = get(sv.port, &format!("/{token}"));
    assert_eq!(st, 200);

    // the database holds neither the token nor the plaintext
    let conn = rusqlite::Connection::open(&sv.ctx.config.db_path).unwrap();
    let (slug, blob): (String, Vec<u8>) = conn
        .query_row("SELECT slug, body FROM paste", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!(slug.len(), 64, "row is keyed by the hashed id");
    assert_ne!(slug, token);
    assert!(
        !blob
            .windows(b"secret contents".len())
            .any(|w| w == b"secret contents"),
        "body must be ciphertext"
    );

    // the stored id is not addressable from a URL
    let (st, _, _) = get(sv.port, &format!("/raw/{slug}"));
    assert_eq!(st, 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn encrypted_burn_and_delete_work_end_to_end() {
    let sv = serve(|c| c.encrypt_at_rest = true).await;

    let (_, _, body) = post_path(sv.port, "/?burn=1", b"once");
    let token = slug_of(&body);
    let (st, _, page) = get(sv.port, &format!("/{token}"));
    assert_eq!(st, 200);
    let page = String::from_utf8_lossy(&page);
    assert!(page.contains("<body data-burn>"), "{page}");
    assert!(
        page.contains(&format!(r#"action="/raw/{token}""#)),
        "{page}"
    );
    let (st, _, _) = head(sv.port, &format!("/raw/{token}"));
    assert_eq!(st, 200, "a HEAD probe must not consume");
    let (st, _, raw) = get(sv.port, &format!("/raw/{token}"));
    assert_eq!(st, 200);
    assert_eq!(raw, b"once");
    let (st, _, _) = get(sv.port, &format!("/raw/{token}"));
    assert_eq!(st, 404);

    let (_, h, body) = post(sv.port, b"gone soon", "");
    let token = slug_of(&body);
    let tok = h["x-delete-token"].clone();
    let (st, _, _) = delete_req(sv.port, &token, Some(&tok));
    assert_eq!(st, 200);
    let (st, _, _) = get(sv.port, &format!("/raw/{token}"));
    assert_eq!(st, 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn plain_pastes_stay_readable_when_encryption_turns_on() {
    let sv = serve(|c| c.encrypt_at_rest = true).await;
    // a row from before the switch, stored under a plain slug
    sv.ctx
        .store
        .insert_paste("plainold", b"legacy", "::1", 1, far())
        .unwrap();
    let (st, _, raw) = get(sv.port, "/raw/plainold");
    assert_eq!(st, 200);
    assert_eq!(raw, b"legacy");
}

#[tokio::test(flavor = "multi_thread")]
async fn encrypted_pastes_survive_the_flag_being_turned_off() {
    // The read path keys off the URL shape, not the config, so a paste
    // written under encryption stays readable after the operator switches
    // encryption off, and new pastes then land in plaintext.
    let sv = serve(|c| c.encrypt_at_rest = false).await;
    let token = scrip::crypto::token();
    let id = scrip::crypto::token_id(&token);
    sv.ctx
        .store
        .insert_paste(
            &id,
            &scrip::crypto::seal(&token, b"from before"),
            "::1",
            1,
            far(),
        )
        .unwrap();

    let (st, _, raw) = get(sv.port, &format!("/raw/{token}"));
    assert_eq!(st, 200);
    assert_eq!(raw, b"from before");

    let (_, _, body) = post(sv.port, b"after", "");
    let slug = slug_of(&body);
    assert_eq!(slug.len(), 8, "new pastes are plain again");
    let (st, _, raw) = get(sv.port, &format!("/raw/{slug}"));
    assert_eq!(st, 200);
    assert_eq!(raw, b"after");
}

#[tokio::test(flavor = "multi_thread")]
async fn assets_are_ban_gated_but_never_rate_gated() {
    // Asset fetches check bans without spending read tokens, so loading the
    // viewer's subresources does not rate-limit readers behind a shared NAT.
    let sv = serve(|c| {
        c.read_burst = 1.0;
        c.read_rate_per_min = 0.6;
    })
    .await;

    // Far past a burst of one: every asset fetch still succeeds.
    for i in 0..10 {
        let (st, _, _) = get(sv.port, "/assets/view.css");
        assert_eq!(st, 200, "asset fetch {i} was rate limited");
    }
    // The one token is still there for a real read path.
    let (st, _, _) = get(sv.port, "/aaaa");
    assert_eq!(st, 404, "assets spent the read budget");
    let (st, _, _) = get(sv.port, "/aaaa");
    assert_eq!(st, 429, "the read limiter should be exhausted now");

    // Bans still block asset requests.
    sv.ctx.bans.insert("127.0.0.1/32".parse().unwrap(), None);
    let (st, _, _) = get(sv.port, "/assets/view.css");
    assert_eq!(st, 403);
}

#[tokio::test(flavor = "multi_thread")]
async fn every_response_carries_no_referrer() {
    // Under encrypt_at_rest the URL path is the decryption key, so a
    // default referrer policy hands it to every host a paste links out to.
    let sv = serve(|_| {}).await;
    for path in ["/", "/assets/view.css", "/nosuchslug", "/raw/nosuchslug"] {
        let (_, headers, _) = get(sv.port, path);
        assert_eq!(
            headers.get("referrer-policy").map(String::as_str),
            Some("no-referrer"),
            "missing on {path}"
        );
        assert_eq!(
            headers.get("x-content-type-options").map(String::as_str),
            Some("nosniff"),
            "missing on {path}"
        );
    }

    // Responses generated by middleware need headers too. Hold the only
    // connection permit to force a 503 from the middleware.
    let busy = serve(|c| c.max_conns = 1).await;
    let mut held = std::net::TcpStream::connect(("127.0.0.1", busy.port)).unwrap();
    {
        use std::io::Write;
        held.write_all(b"POST / HTTP/1.0\r\nHost: t.local\r\nContent-Length: 1000\r\n\r\nx")
            .unwrap();
        held.flush().unwrap();
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let (st, headers, _) = get(busy.port, "/");
    assert_eq!(st, 503, "expected the global permit to be held");
    assert_eq!(
        headers.get("referrer-policy").map(String::as_str),
        Some("no-referrer"),
        "missing on the 503 the middleware builds"
    );
    assert_eq!(
        headers.get("x-content-type-options").map(String::as_str),
        Some("nosniff"),
        "missing on the 503 the middleware builds"
    );
    drop(held);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_per_source_connection_cap_covers_the_http_door() {
    use std::io::Write;

    // The per-source cap must cover slow HTTP requests to prevent one source
    // from exhausting the shared TCP and HTTP semaphore.
    let sv = serve(|c| c.max_conns_per_source = 1).await;

    // Hold one request open: complete headers, then a Content-Length the
    // body never satisfies, so the handler is still inside the body read
    // with the permit in hand.
    let mut held = std::net::TcpStream::connect(("127.0.0.1", sv.port)).unwrap();
    held.write_all(
        b"POST / HTTP/1.0\r\nHost: t.local\r\nX-Forwarded-For: 203.0.113.9\r\n\
          Content-Length: 1000\r\n\r\nx",
    )
    .unwrap();
    held.flush().unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;

    let as_client = |ip: &str| {
        request(
            sv.port,
            &format!("GET /aaaa HTTP/1.0\r\nHost: t.local\r\nX-Forwarded-For: {ip}\r\n\r\n"),
            b"",
        )
    };

    // Same source, over its cap of one.
    let (st, _, body) = as_client("203.0.113.9");
    assert_eq!(st, 503);
    assert!(
        String::from_utf8_lossy(&body).contains("too many connections"),
        "{body:?}"
    );

    // A different source is unaffected: the cap is per source, not global.
    let (st, _, _) = as_client("198.51.100.4");
    assert_eq!(st, 404);

    // And loopback is exempt. Without a forwarded header the client_ip of a
    // proxied request is the proxy itself, so capping it would cap the whole
    // site at one source's budget.
    for _ in 0..3 {
        let (st, _, _) = get(sv.port, "/aaaa");
        assert_eq!(st, 404, "loopback must not be capped");
    }

    drop(held);
}

#[tokio::test(flavor = "multi_thread")]
async fn mutable_assets_revalidate_by_etag() {
    let sv = serve(|_| {}).await;
    for path in [
        "/assets/view.js",
        "/assets/view.css",
        "/assets/landing.js",
        "/assets/ansi.js",
    ] {
        let (st, h, body) = get(sv.port, path);
        assert_eq!(st, 200, "{path}");
        assert_eq!(h.get("cache-control").map(String::as_str), Some("no-cache"));
        let etag = h.get("etag").unwrap_or_else(|| panic!("no etag on {path}"));
        assert!(!body.is_empty(), "{path}");

        // The same etag comes back as 304 with no body, so a redeploy is the
        // only thing that makes a reader download the file again.
        let (st, _, body) = support::request(
            sv.port,
            &format!("GET {path} HTTP/1.0\r\nHost: t.local\r\nIf-None-Match: {etag}\r\n\r\n"),
            b"",
        );
        assert_eq!(st, 304, "{path}");
        assert!(body.is_empty(), "304 carried a body: {path}");

        // A stale etag has to serve the new file, or the viewer runs an old
        // script against a new shell.
        let (st, _, body) = support::request(
            sv.port,
            &format!(
                "GET {path} HTTP/1.0\r\nHost: t.local\r\nIf-None-Match: \"0000000000000000\"\r\n\r\n"
            ),
            b"",
        );
        assert_eq!(st, 200, "{path}");
        assert!(!body.is_empty(), "{path}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn vendored_assets_stay_immutable() {
    let sv = serve(|_| {}).await;
    let (st, h, _) = get(sv.port, &vendored("hl.js"));
    assert_eq!(st, 200);
    // Vendored and versioned with the binary: cached for a year, so it must
    // not pay for a revalidation round trip.
    assert_eq!(
        h.get("cache-control").map(String::as_str),
        Some("public, max-age=31536000, immutable")
    );
    // An immutable URL must name one set of bytes: no stale tag, no untagged
    // path for a browser to keep the old file under.
    for path in ["/assets/0000000000000000/hl.js", "/assets/hl.js"] {
        let (st, _, _) = get(sv.port, path);
        assert_eq!(st, 404, "{path}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_highlight_worker_is_served_under_the_tag_with_its_own_policy() {
    let sv = serve(|_| {}).await;
    let (st, h, body) = get(sv.port, &vendored("hlworker.js"));
    assert_eq!(st, 200);
    assert_eq!(body, include_bytes!("../assets/hlworker.js"));
    assert_eq!(h["content-type"], "application/javascript; charset=utf-8");
    assert_eq!(h["cache-control"], "public, max-age=31536000, immutable");
    assert_eq!(h["x-content-type-options"], "nosniff");
    // A worker runs under the policy of its own file, not the page's.
    assert_eq!(
        h.get("content-security-policy").map(String::as_str),
        Some("default-src 'none'; script-src 'self'")
    );
    // Only the worker: the scripts it loads keep their plain headers.
    let (st, h, _) = get(sv.port, &vendored("hl.js"));
    assert_eq!(st, 200);
    assert_eq!(h.get("content-security-policy"), None);
    for path in [
        "/assets/0000000000000000/hlworker.js",
        "/assets/hlworker.js",
    ] {
        let (st, h, _) = get(sv.port, path);
        assert_eq!(st, 404, "{path}");
        assert_eq!(h.get("content-security-policy"), None, "{path}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_banned_client_cannot_load_the_highlight_worker() {
    let sv = serve(|_| {}).await;
    sv.ctx
        .bans
        .replace(vec![("203.0.113.0/24".parse().unwrap(), None)]);
    let path = vendored("hlworker.js");
    let (st, _, _) = request(
        sv.port,
        &format!("GET {path} HTTP/1.0\r\nHost: t.local\r\nX-Forwarded-For: 203.0.113.9\r\n\r\n"),
        b"",
    );
    assert_eq!(st, 403);
    let (st, _, _) = get(sv.port, &path);
    assert_eq!(st, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_log_grammar_is_served_and_loaded() {
    let sv = serve(|_| {}).await;
    let (st, _, body) = get(sv.port, "/assets/log.js");
    assert_eq!(st, 200);
    let js = String::from_utf8(body).unwrap();
    assert!(js.contains(r#"registerLanguage("log""#), "{js:?}");
    // Autodetect has to stay off: the grammar matches a little of almost any
    // text and would win detection on ordinary pastes.
    assert!(js.contains("disableAutodetect: true"), "{js:?}");

    // The highlight worker loads the grammar script, and the viewer page
    // does not.
    let (st, _, worker) = get(sv.port, &vendored("hlworker.js"));
    assert_eq!(st, 200);
    let worker = String::from_utf8(worker).unwrap();
    assert!(worker.contains(r#""/assets/log.js""#), "{worker:?}");
    let (_, _, body) = post(sv.port, b"hello", "");
    let slug = String::from_utf8(body)
        .unwrap()
        .trim()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    let (_, _, page) = get(sv.port, &format!("/{slug}"));
    let page = String::from_utf8(page).unwrap();
    assert!(!page.contains("log.js"), "{page:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_ansi_parser_is_served_before_the_viewer_and_ban_gated() {
    let sv = serve(|_| {}).await;
    let (st, h, body) = get(sv.port, "/assets/ansi.js");
    assert_eq!(st, 200);
    assert_eq!(h["content-type"], "application/javascript; charset=utf-8");
    assert_eq!(h["x-content-type-options"], "nosniff");
    let js = String::from_utf8(body).unwrap();
    assert!(js.contains("root.ScripAnsi = api"), "{js:?}");

    // view.js reads the parser's global when it starts, so the shell has to
    // load ansi.js first.
    let (_, _, body) = post(sv.port, b"hello", "");
    let slug = String::from_utf8(body)
        .unwrap()
        .trim()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    let (_, _, page) = get(sv.port, &format!("/{slug}"));
    let page = String::from_utf8(page).unwrap();
    let ansi = page.find(r#"<script src="/assets/ansi.js">"#);
    let view = page.find(r#"<script src="/assets/view.js">"#);
    assert!(ansi.is_some() && view.is_some() && ansi < view, "{page:?}");

    // A banned source gets the same 403 as for the other assets.
    sv.ctx
        .bans
        .replace(vec![("203.0.113.0/24".parse().unwrap(), None)]);
    let (st, _, _) = request(
        sv.port,
        "GET /assets/ansi.js HTTP/1.0\r\nHost: t.local\r\nX-Forwarded-For: 203.0.113.9\r\n\r\n",
        b"",
    );
    assert_eq!(st, 403);
    let (st, _, _) = request(
        sv.port,
        "GET /assets/view.js HTTP/1.0\r\nHost: t.local\r\nX-Forwarded-For: 203.0.113.9\r\n\r\n",
        b"",
    );
    assert_eq!(st, 403);
    let (st, _, _) = get(sv.port, "/assets/ansi.js");
    assert_eq!(st, 200, "an unbanned client still gets it");
}

fn raw_query_req(
    port: u16,
    method: &str,
    slug: &str,
    query: &str,
) -> (u16, std::collections::HashMap<String, String>, Vec<u8>) {
    request(
        port,
        &format!(
            "{method} /raw/{slug}{query} HTTP/1.0\r\nHost: t.local\r\nContent-Length: 0\r\n\r\n"
        ),
        b"",
    )
}

fn raw_req(
    port: u16,
    method: &str,
    slug: &str,
) -> (u16, std::collections::HashMap<String, String>, Vec<u8>) {
    raw_query_req(port, method, slug, "")
}

/// Only the TCP door stores a timeout, so the rows are written straight to
/// the store. GET and POST both name the timer; the body stays exact.
#[tokio::test(flavor = "multi_thread")]
async fn raw_names_the_timeout_that_ended_an_upload() {
    let sv = serve(|_| {}).await;
    for (slug, ended, want) in [
        ("eofpaste", EndReason::Eof, None),
        ("idlepast", EndReason::IdleTimeout, Some("idle")),
        ("deadpast", EndReason::TotalDeadline, Some("deadline")),
    ] {
        sv.ctx
            .store
            .insert_paste_opts(NewPaste {
                slug,
                body: b"bytes\n\x00\xff",
                source_ip: "::1",
                created_at: 1,
                expires_at: far(),
                ended,
                ..Default::default()
            })
            .unwrap();
        for method in ["GET", "POST"] {
            let (st, h, body) = raw_req(sv.port, method, slug);
            assert_eq!(st, 200, "{method} {slug}");
            assert_eq!(
                h.get("x-scrip-incomplete").map(String::as_str),
                want,
                "{method} {slug}"
            );
            assert_eq!(body, b"bytes\n\x00\xff", "{method} {slug}");
        }
    }
}

/// The read that consumes a burn paste is the only one it gets, so that
/// read has to carry the header.
#[tokio::test(flavor = "multi_thread")]
async fn burn_read_carries_the_incomplete_header() {
    let sv = serve(|_| {}).await;
    for (slug, method) in [("burnpost", "POST"), ("burnget0", "GET")] {
        sv.ctx
            .store
            .insert_paste_opts(NewPaste {
                slug,
                body: b"once",
                source_ip: "::1",
                created_at: 1,
                expires_at: far(),
                burn: true,
                ended: EndReason::IdleTimeout,
                ..Default::default()
            })
            .unwrap();
        let (st, h, body) = raw_req(sv.port, method, slug);
        assert_eq!(st, 200);
        assert_eq!(h["x-scrip-incomplete"], "idle");
        assert_eq!(body, b"once");
        let (st, _, _) = raw_req(sv.port, method, slug);
        assert_eq!(st, 404);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn http_uploads_never_carry_the_incomplete_header() {
    let sv = serve(|_| {}).await;
    let (_, _, body) = post(sv.port, b"plain", "");
    let (st, h, _) = get(sv.port, &format!("/raw/{}", slug_of(&body)));
    assert_eq!(st, 200);
    assert!(!h.contains_key("x-scrip-incomplete"), "{h:?}");
    let (_, _, body) = post_path(sv.port, "/?burn=1", b"burn");
    let (st, h, _) = raw_req(sv.port, "POST", &slug_of(&body));
    assert_eq!(st, 200);
    assert!(!h.contains_key("x-scrip-incomplete"), "{h:?}");
}

/// What curl 8.24.0 sends for `curl -F file=@f.txt`, byte for byte.
const CURL_CT: &str =
    "multipart/form-data; boundary=------------------------21Ct3LQ7lfqglceoISfKL9";
const CURL_BODY: &[u8] = b"--------------------------21Ct3LQ7lfqglceoISfKL9\r\n\
Content-Disposition: form-data; name=\"file\"; filename=\"f.txt\"\r\n\
Content-Type: text/plain\r\n\
\r\n\
line one\nline two\n\
\r\n\
--------------------------21Ct3LQ7lfqglceoISfKL9--\r\n";

fn multipart(data: &[u8]) -> Vec<u8> {
    let mut b =
        b"--xyz\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a\"\r\n\r\n".to_vec();
    b.extend_from_slice(data);
    b.extend_from_slice(b"\r\n--xyz--\r\n");
    b
}

const XYZ: &str = "Content-Type: multipart/form-data; boundary=xyz\r\n";

fn raw_of(port: u16, reply: &[u8]) -> Vec<u8> {
    let url = String::from_utf8(reply.to_vec()).unwrap();
    let slug = url.trim().rsplit('/').next().unwrap().to_string();
    let (st, _, raw) = get(port, &format!("/raw/{slug}"));
    assert_eq!(st, 200);
    raw
}

#[tokio::test(flavor = "multi_thread")]
async fn curl_form_upload_stores_the_file() {
    let sv = serve(|_| {}).await;
    let (st, h, body) = post(sv.port, CURL_BODY, &format!("Content-Type: {CURL_CT}\r\n"));
    assert_eq!(st, 200, "{:?}", String::from_utf8_lossy(&body));
    assert!(body.starts_with(b"https://t.local/"), "{body:?}");
    assert!(!h["x-delete-token"].is_empty());
    assert_eq!(raw_of(sv.port, &body), b"line one\nline two\n");
}

#[tokio::test(flavor = "multi_thread")]
async fn form_upload_media_type_ignores_case() {
    let sv = serve(|_| {}).await;
    let (st, _, body) = post(
        sv.port,
        &multipart(b"hi"),
        "Content-Type: Multipart/Form-Data; Boundary=\"xyz\"\r\n",
    );
    assert_eq!(st, 200);
    assert_eq!(raw_of(sv.port, &body), b"hi");
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_form_uploads_are_400_and_store_nothing() {
    let sv = serve(|_| {}).await;
    let two = b"--xyz\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\none\r\n\
--xyz\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\ntwo\r\n--xyz--\r\n";
    let (st, _, body) = post(sv.port, two, XYZ);
    assert_eq!(st, 400);
    assert_eq!(body, b"one file per upload: the body has a second part\n");

    let (st, _, body) = post(
        sv.port,
        &multipart(b"hi"),
        "Content-Type: multipart/form-data\r\n",
    );
    assert_eq!(st, 400);
    assert_eq!(body, b"multipart upload without a boundary parameter\n");

    let mut open = multipart(b"hi");
    open.truncate(open.len() - 11);
    let (st, _, body) = post(sv.port, &open, XYZ);
    assert_eq!(st, 400);
    assert_eq!(body, b"multipart body has no closing boundary\n");

    let (st, _, body) = post(sv.port, &multipart(b""), XYZ);
    assert_eq!(st, 400);
    assert_eq!(body, b"empty paste\n", "an empty part is an empty paste");

    assert_eq!(
        sv.ctx.store.total_size(),
        0,
        "a refused upload stored something"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn other_content_types_are_stored_as_received() {
    let sv = serve(|_| {}).await;
    for ct in [
        "Content-Type: application/x-www-form-urlencoded\r\n",
        "Content-Type: text/plain\r\n",
        "Content-Type: multipart/mixed; boundary=------------------------21Ct3LQ7lfqglceoISfKL9\r\n",
        "",
    ] {
        let (st, _, body) = post(sv.port, CURL_BODY, ct);
        assert_eq!(st, 200, "{ct:?}");
        assert_eq!(raw_of(sv.port, &body), CURL_BODY, "{ct:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn size_cap_applies_to_the_paste_not_the_envelope() {
    let sv = serve(|c| {
        c.max_paste_bytes = 100;
        c.rate_burst = 100.0;
    })
    .await;
    let at_cap = [7u8; 100];
    let (st, _, body) = post(sv.port, &multipart(&at_cap), XYZ);
    assert_eq!(st, 200, "a file of exactly max_paste_bytes, sent as a form");
    assert_eq!(raw_of(sv.port, &body), at_cap);
    let (st, _, body) = post(sv.port, &multipart(&[7u8; 101]), XYZ);
    assert_eq!(st, 413);
    assert_eq!(body, b"paste too large (max 100 bytes)\n");

    let (st, _, body) = post(sv.port, &at_cap, "");
    assert_eq!(st, 200, "a raw body of exactly max_paste_bytes");
    assert_eq!(raw_of(sv.port, &body), at_cap);
    let (st, _, _) = post(sv.port, &[7u8; 101], "");
    assert_eq!(st, 413);

    // The request itself may run 4096 bytes past the cap and no further.
    let limit = 100 + scrip::http::ENVELOPE_ALLOWANCE;
    let (st, _, body) = post(sv.port, &vec![7u8; limit + 1], "");
    assert_eq!(st, 413);
    assert_ne!(
        body, b"paste too large (max 100 bytes)\n",
        "the body limit answered"
    );
    let (st, _, _) = post(sv.port, &multipart(&vec![7u8; limit]), XYZ);
    assert_eq!(st, 413);
}

#[tokio::test(flavor = "multi_thread")]
async fn banned_and_rate_limited_form_uploads_beat_parse_and_size() {
    let big = multipart(&[7u8; 200]);
    let banned = serve(|c| c.max_paste_bytes = 100).await;
    banned
        .ctx
        .bans
        .replace(vec![("203.0.113.0/24".parse().unwrap(), None)]);
    let xff = "X-Forwarded-For: 203.0.113.9\r\n";
    let (st, _, _) = post(banned.port, &big, &format!("{XYZ}{xff}"));
    assert_eq!(st, 403, "banned + oversized form must be 403, not 413");
    let (st, _, _) = post(banned.port, b"junk", &format!("{XYZ}{xff}"));
    assert_eq!(st, 403, "banned + broken form must be 403, not 400");

    let limited = serve(|c| {
        c.max_paste_bytes = 100;
        c.rate_burst = 1.0;
        c.rate_per_minute = 0.6;
    })
    .await;
    let (st, _, _) = post(limited.port, &multipart(b"a"), XYZ);
    assert_eq!(st, 200);
    let (st, _, _) = post(limited.port, &big, XYZ);
    assert_eq!(
        st, 429,
        "rate limited + oversized form must be 429, not 413"
    );
    let (st, _, _) = post(limited.port, b"junk", XYZ);
    assert_eq!(st, 429, "rate limited + broken form must be 429, not 400");
}

fn expires_at(sv: &support::TestServer, slug: &str) -> i64 {
    let conn = rusqlite::Connection::open(&sv.ctx.config.db_path).unwrap();
    conn.query_row(
        "SELECT expires_at FROM paste WHERE slug = ?1",
        [slug],
        |r| r.get(0),
    )
    .unwrap()
}

/// GET and POST of /raw send the row's expiry, with the default retention
/// and with a ttl, next to the Date header the viewer counts from. HEAD
/// and a 404 send no expiry, and a normal paste never says it burned.
#[tokio::test(flavor = "multi_thread")]
async fn raw_sends_the_row_expiry() {
    let sv = serve(|_| {}).await;
    let retention = sv.ctx.config.retention_days as i64 * 86_400;
    for (path, span) in [("/", retention), ("/?ttl=10m", 600)] {
        let before = scrip::intake::now_epoch();
        let (st, _, body) = post_path(sv.port, path, b"x");
        let after = scrip::intake::now_epoch();
        assert_eq!(st, 200);
        let slug = slug_of(&body);
        let want = expires_at(&sv, &slug);
        assert!(
            (before + span..=after + span).contains(&want),
            "{path}: {want} not within {before}..={after} plus {span}"
        );
        for method in ["GET", "POST"] {
            let (st, h, _) = raw_req(sv.port, method, &slug);
            assert_eq!(st, 200, "{method} {path}");
            assert_eq!(h["x-scrip-expires"], want.to_string(), "{method} {path}");
            assert!(!h.contains_key("x-scrip-burn"), "{method} {path}: {h:?}");
            assert!(h.contains_key("date"), "{method} {path}: {h:?}");
        }
        let (st, h, _) = head(sv.port, &format!("/raw/{slug}"));
        assert_eq!(st, 200);
        assert!(!h.contains_key("x-scrip-expires"), "HEAD {path}: {h:?}");
        assert!(!h.contains_key("x-scrip-burn"), "HEAD {path}: {h:?}");
    }
    let (st, h, _) = get(sv.port, "/raw/nosuch00");
    assert_eq!(st, 404);
    assert!(!h.contains_key("x-scrip-expires"), "{h:?}");
    assert!(!h.contains_key("x-scrip-burn"), "{h:?}");
}

/// The read that consumes a burn paste says so and sends the expiry; the
/// read after it is a 404 with neither header. A HEAD before it consumes
/// nothing and sends neither.
#[tokio::test(flavor = "multi_thread")]
async fn burn_read_says_so_and_sends_the_expiry() {
    let sv = serve(|_| {}).await;
    for method in ["GET", "POST"] {
        let (st, _, body) = post_path(sv.port, "/?burn=1&ttl=10m", b"once");
        assert_eq!(st, 200);
        let slug = slug_of(&body);
        let want = expires_at(&sv, &slug);
        let (st, h, _) = head(sv.port, &format!("/raw/{slug}"));
        assert_eq!(st, 200);
        assert!(!h.contains_key("x-scrip-expires"), "HEAD: {h:?}");
        assert!(!h.contains_key("x-scrip-burn"), "HEAD: {h:?}");
        let (st, h, raw) = raw_req(sv.port, method, &slug);
        assert_eq!(st, 200, "{method}");
        assert_eq!(raw, b"once", "{method}");
        assert_eq!(h["x-scrip-burn"], "1", "{method}");
        assert_eq!(h["x-scrip-expires"], want.to_string(), "{method}");
        let (st, h, _) = raw_req(sv.port, method, &slug);
        assert_eq!(st, 404, "{method}");
        assert!(!h.contains_key("x-scrip-expires"), "{method}: {h:?}");
        assert!(!h.contains_key("x-scrip-burn"), "{method}: {h:?}");
    }
}

/// What curl 8.24.0 sends for `curl -F file=@b.go`, byte for byte.
const CURL_GO_CT: &str =
    "multipart/form-data; boundary=------------------------Qw6w52C9AY9N292DS5CGSN";
const CURL_GO_BODY: &[u8] = b"--------------------------Qw6w52C9AY9N292DS5CGSN\r\n\
Content-Disposition: form-data; name=\"file\"; filename=\"b.go\"\r\n\
Content-Type: application/octet-stream\r\n\
\r\n\
package main\n\nfunc main() {}\n\
\r\n\
--------------------------Qw6w52C9AY9N292DS5CGSN--\r\n";

/// Status, every X-Scrip-Lang value and body of one /raw answer. The
/// shared client keeps one value per header name, which would hide a
/// repeated header.
fn raw_langs(port: u16, method: &str, slug: &str) -> (u16, Vec<String>, Vec<u8>) {
    use std::io::{Read, Write};
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(30)))
        .unwrap();
    s.write_all(
        format!("{method} /raw/{slug} HTTP/1.0\r\nHost: t.local\r\nContent-Length: 0\r\n\r\n")
            .as_bytes(),
    )
    .unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).unwrap();
    let split = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&buf[..split]).to_string();
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    let langs = head
        .lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .filter(|(name, _)| name.eq_ignore_ascii_case("x-scrip-lang"))
        .map(|(_, v)| v.trim().to_string())
        .collect();
    (status, langs, buf[split + 4..].to_vec())
}

fn lang_column(sv: &support::TestServer, slug: &str) -> Option<String> {
    let conn = rusqlite::Connection::open(&sv.ctx.config.db_path).unwrap();
    conn.query_row("SELECT lang FROM paste WHERE slug = ?1", [slug], |r| {
        r.get(0)
    })
    .unwrap()
}

/// The row holds `want` and a GET of /raw sends it, once, or sends none.
fn assert_lang(sv: &support::TestServer, slug: &str, want: Option<&str>) {
    assert_eq!(lang_column(sv, slug).as_deref(), want, "column of {slug}");
    let (st, langs, _) = raw_langs(sv.port, "GET", slug);
    assert_eq!(st, 200, "{slug}");
    assert_eq!(langs, Vec::from_iter(want), "X-Scrip-Lang of {slug}");
}

fn paste_count(sv: &support::TestServer) -> i64 {
    let conn = rusqlite::Connection::open(&sv.ctx.config.db_path).unwrap();
    conn.query_row("SELECT COUNT(*) FROM paste", [], |r| r.get(0))
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn each_way_of_naming_the_language_works_alone() {
    let sv = serve(|c| c.rate_burst = 100.0).await;
    let (st, _, body) = post_path(sv.port, "/?lang=rust", b"fn main() {}\n");
    assert_eq!(st, 200);
    assert_lang(&sv, &slug_of(&body), Some("rust"));

    let (st, _, body) = post(sv.port, b"print(1)\n", "X-Filename: a.py\r\n");
    assert_eq!(st, 200);
    assert_lang(&sv, &slug_of(&body), Some("python"));

    let ct = format!("Content-Type: {CURL_GO_CT}\r\n");
    let (st, _, body) = post(sv.port, CURL_GO_BODY, &ct);
    assert_eq!(st, 200, "{:?}", String::from_utf8_lossy(&body));
    assert_lang(&sv, &slug_of(&body), Some("go"));
    assert_eq!(raw_of(sv.port, &body), b"package main\n\nfunc main() {}\n");

    let (st, _, body) = post(sv.port, b"no hint", "");
    assert_eq!(st, 200);
    assert_lang(&sv, &slug_of(&body), None);
}

/// The query beats X-Filename and X-Filename beats the form's filename.
/// A header that gives no name leaves the choice to the form.
#[tokio::test(flavor = "multi_thread")]
async fn the_query_beats_the_header_and_the_header_beats_the_form() {
    let sv = serve(|c| c.rate_burst = 100.0).await;
    for (path, header, want) in [
        ("/?lang=toml", "X-Filename: a.py\r\n", "toml"),
        ("/?lang=plain", "X-Filename: a.py\r\n", "plain"),
        ("/", "X-Filename: a.py\r\n", "python"),
        ("/", "X-Filename: README\r\n", "go"),
        ("/", "", "go"),
    ] {
        let (st, _, body) = request(
            sv.port,
            &format!(
                "POST {path} HTTP/1.0\r\nHost: t.local\r\n{header}Content-Type: {CURL_GO_CT}\r\nContent-Length: {}\r\n\r\n",
                CURL_GO_BODY.len()
            ),
            CURL_GO_BODY,
        );
        assert_eq!(st, 200, "{path} {header:?}");
        assert_lang(&sv, &slug_of(&body), Some(want));
    }
}

/// A ?lang= outside the list is a 400 that names the problem and not the
/// value, and stores nothing. Names are exact, in lower case. A raw `<`
/// or a second lang key is refused before the check, also without the
/// value.
#[tokio::test(flavor = "multi_thread")]
async fn a_lang_outside_the_list_is_400_and_not_repeated() {
    let sv = serve(|c| c.rate_burst = 100.0).await;
    for path in [
        "/?lang=nosuch",
        "/?lang=%3Cscript%3E",
        "/?lang=Rust",
        "/?lang=rust%0A",
        "/?lang=%FF",
        "/?lang=",
    ] {
        let (st, _, body) = post_path(sv.port, path, b"x");
        assert_eq!(st, 400, "{path}");
        assert_eq!(
            String::from_utf8_lossy(&body),
            "bad lang: use a language name such as rust, python or plain\n",
            "{path}"
        );
    }
    for (path, values) in [
        ("/?lang=<script>", &["script", "<"][..]),
        ("/?lang=nosuch&lang=zzother", &["nosuch", "zzother"][..]),
    ] {
        let (st, _, body) = post_path(sv.port, path, b"x");
        assert_eq!(st, 400, "{path}");
        let body = String::from_utf8_lossy(&body);
        for v in values {
            assert!(!body.contains(v), "{path}: {body:?}");
        }
    }
    assert_eq!(paste_count(&sv), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn ban_outranks_a_bad_lang() {
    let sv = serve(|_| {}).await;
    sv.ctx.bans.insert("127.0.0.1/32".parse().unwrap(), None);
    for path in ["/?lang=nosuch", "/?lang=rust&lang=go"] {
        let (st, _, _) = post_path(sv.port, path, b"x");
        assert_eq!(st, 403, "{path}");
    }
}

/// A filename that gives no name is no error: the paste is stored without
/// a hint. No dot, a path, line breaks that HTTP lets through (NEL and
/// U+2028), a tab, 4 KiB of name and bytes that are not UTF-8, the last
/// ones with a good extension. A raw CR or LF ends the header line, so
/// HTTP refuses that request and nothing is stored.
#[tokio::test(flavor = "multi_thread")]
async fn a_filename_that_names_nothing_stores_the_paste_without_a_hint() {
    let sv = serve(|c| c.rate_burst = 100.0).await;
    let long = format!("{}.rs", "a".repeat(4096));
    let names: [&[u8]; 11] = [
        b"README",
        b"../../etc/passwd",
        b"a\xc2\x85.rs",
        "a\u{2028}.rs".as_bytes(),
        b"a\t.rs",
        long.as_bytes(),
        b"\xff\xfe.rs",
        b"a\xc3.rs",
        b"notes.txt",
        b"archive.tar.gz",
        b"",
    ];
    let send = |name: &[u8]| {
        let mut req =
            b"POST / HTTP/1.0\r\nHost: t.local\r\nContent-Length: 5\r\nX-Filename: ".to_vec();
        req.extend_from_slice(name);
        req.extend_from_slice(b"\r\n\r\nhello");
        request(sv.port, "", &req)
    };
    for name in names {
        let (st, _, body) = send(name);
        let shown = String::from_utf8_lossy(&name[..name.len().min(40)]);
        assert_eq!(st, 200, "{shown:?}, {} bytes", name.len());
        assert_lang(&sv, &slug_of(&body), None);
    }
    let stored = paste_count(&sv);
    for name in [&b"a\r\n .rs"[..], b"a\n.rs", b"a\r.rs"] {
        let (st, _, _) = send(name);
        assert_eq!(st, 400, "{:?}", String::from_utf8_lossy(name));
    }
    assert_eq!(paste_count(&sv), stored);
}

/// GET and POST of /raw send the stored name exactly once, on a normal
/// read and on the read that burns the paste. HEAD and the 404 after the
/// burn send none.
#[tokio::test(flavor = "multi_thread")]
async fn raw_sends_the_stored_name_once() {
    let sv = serve(|_| {}).await;
    let (_, _, body) = post_path(sv.port, "/?lang=rust", b"fn x() {}");
    let slug = slug_of(&body);
    for method in ["GET", "POST"] {
        let (st, langs, raw) = raw_langs(sv.port, method, &slug);
        assert_eq!(st, 200, "{method}");
        assert_eq!(langs, ["rust"], "{method}");
        assert_eq!(raw, b"fn x() {}", "{method}");
    }
    let (st, h, _) = head(sv.port, &format!("/raw/{slug}"));
    assert_eq!(st, 200);
    assert!(!h.contains_key("x-scrip-lang"), "HEAD: {h:?}");

    for method in ["GET", "POST"] {
        let (_, _, body) = post_path(sv.port, "/?burn=1&lang=go", b"once");
        let slug = slug_of(&body);
        let (st, h, _) = head(sv.port, &format!("/raw/{slug}"));
        assert_eq!(st, 200);
        assert!(!h.contains_key("x-scrip-lang"), "HEAD: {h:?}");
        let (st, langs, raw) = raw_langs(sv.port, method, &slug);
        assert_eq!(st, 200, "{method}");
        assert_eq!(langs, ["go"], "{method}");
        assert_eq!(raw, b"once", "{method}");
        let (st, langs, _) = raw_langs(sv.port, method, &slug);
        assert_eq!(st, 404, "{method}");
        assert!(langs.is_empty(), "{method}: {langs:?}");
    }
}

/// The lang column is looked up again on every read, so a row holding
/// anything but a listed name, written here straight to the database,
/// sends no header, and its body still arrives. A listed name written the
/// same way is sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_stored_lang_outside_the_list_sends_no_header() {
    let sv = serve(|_| {}).await;
    let conn = rusqlite::Connection::open(&sv.ctx.config.db_path).unwrap();
    let values = [
        "'nosuch'",
        "'Rust'",
        "'rust '",
        "' rust'",
        "'rust' || char(13, 10) || 'x-evil: 1'",
        "''",
        "'<script>'",
        "CAST(x'ff' AS TEXT)",
        "'toml'",
    ];
    for (i, value) in values.iter().enumerate() {
        let want: &[&str] = if *value == "'toml'" { &["toml"] } else { &[] };
        for burn in [false, true] {
            let slug = format!("lang{i}{}", u8::from(burn));
            sv.ctx
                .store
                .insert_paste_opts(NewPaste {
                    slug: &slug,
                    body: b"kept",
                    source_ip: "::1",
                    created_at: 1,
                    expires_at: far(),
                    burn,
                    ..Default::default()
                })
                .unwrap();
            conn.execute(
                &format!("UPDATE paste SET lang = {value} WHERE slug = ?1"),
                [&slug],
            )
            .unwrap();
            let (st, langs, raw) = raw_langs(sv.port, "GET", &slug);
            assert_eq!(st, 200, "{value}");
            assert_eq!(langs, want, "{value} burn={burn}");
            assert_eq!(raw, b"kept", "{value}");
        }
    }
}

/// A hint changes nothing in the JSON reply.
#[tokio::test(flavor = "multi_thread")]
async fn the_json_reply_is_the_same_with_a_hint() {
    let sv = serve(|_| {}).await;
    for (path, extra) in [("/?lang=rust", ""), ("/", "X-Filename: a.py\r\n")] {
        let (st, h, body) = request(
            sv.port,
            &format!(
                "POST {path} HTTP/1.0\r\nHost: t.local\r\nAccept: application/json\r\n{extra}Content-Length: 1\r\n\r\n"
            ),
            b"x",
        );
        assert_eq!(st, 200, "{path}");
        assert_eq!(h["content-type"], "application/json");
        assert!(!h.contains_key("x-scrip-lang"), "{h:?}");
        let body = String::from_utf8(body).unwrap();
        let slug = json_string_field(&body, "url").rsplit('/').next().unwrap();
        let token = &h["x-delete-token"];
        let expires = json_expires_at(&body);
        assert_eq!(
            body,
            format!(
                "{{\"url\":\"https://t.local/{slug}\",\"raw_url\":\"https://t.local/raw/{slug}\",\"delete_token\":\"{token}\",\"expires_at\":{expires}}}\n"
            )
        );
    }
}

/// The filename goes no further than the lookup: it is not in the reply,
/// the view page, the raw answer, the row, or the database and WAL files.
#[tokio::test(flavor = "multi_thread")]
async fn the_filename_is_not_stored_or_sent_back() {
    let sv = serve(|_| {}).await;
    let form = b"--xyz\r\nContent-Disposition: form-data; name=\"file\"; filename=\"zq7fform.go\"\r\n\r\npackage main\r\n--xyz--\r\n";
    let uploads = [
        post(sv.port, b"fn main() {}", "X-Filename: zq7fhead.rs\r\n"),
        post(sv.port, form, XYZ),
    ];
    let mut seen = Vec::new();
    for (st, h, body) in uploads {
        assert_eq!(st, 200);
        let slug = slug_of(&body);
        seen.push(format!("{h:?}"));
        seen.push(String::from_utf8_lossy(&body).into_owned());
        for path in [format!("/{slug}"), format!("/raw/{slug}")] {
            let (st, h, page) = get(sv.port, &path);
            assert_eq!(st, 200, "{path}");
            seen.push(format!("{h:?}"));
            seen.push(String::from_utf8_lossy(&page).into_owned());
        }
    }
    assert_lang(
        &sv,
        &slug_of(&post(sv.port, b"x", "X-Filename: a.rs\r\n").2),
        Some("rust"),
    );
    for text in &seen {
        assert!(!text.contains("zq7f"), "{text}");
    }
    let mut files = Vec::new();
    for entry in std::fs::read_dir(sv._dir.path()).unwrap() {
        let path = entry.unwrap().path();
        files.push(path.display().to_string());
        let bytes = std::fs::read(&path).unwrap();
        assert!(
            !bytes.windows(4).any(|w| w == b"zq7f"),
            "{} holds the filename",
            path.display()
        );
    }
    assert!(files.iter().any(|f| f.ends_with("t.db-wal")), "{files:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn raw_slices_lines_and_greps_the_stored_bytes() {
    let sv = serve(|_| {}).await;
    let (_, _, body) = post(sv.port, b"one\r\ntwo\nthree\r\nfour\nfive\n", "");
    let slug = slug_of(&body);
    let raw = |query: &str| {
        let (st, h, body) = get(sv.port, &format!("/raw/{slug}{query}"));
        assert_eq!(st, 200, "{query}");
        (h, body)
    };

    let (h, body) = raw("?lines=2-4");
    assert_eq!(body, b"two\nthree\r\nfour\n");
    assert_eq!(h["content-type"], "text/plain; charset=utf-8");
    assert_eq!(h["cache-control"], "no-store");
    assert!(h.contains_key("x-scrip-expires"));
    assert!(!h.contains_key("x-scrip-truncated"));
    assert_eq!(raw("?lines=3").1, b"three\r\n");
    assert_eq!(raw("?lines=4-99").1, b"four\nfive\n");
    assert_eq!(raw("?lines=10-20").1, b"");
    assert_eq!(raw("?grep=three").1, b"three\r\n");
    assert_eq!(raw("?grep=missing").1, b"");
    assert_eq!(raw("?grep=THREE").1, b"");
    assert_eq!(raw("?lines=2-3&grep=three").1, b"three\r\n");
    assert_eq!(raw("?lines=1-2&grep=three").1, b"");
    // A trailing newline does not start an extra empty line.
    assert_eq!(raw("?lines=6-7").1, b"");
    // Unknown keys are ignored as on POST /.
    assert_eq!(raw("?foo=bar").1, b"one\r\ntwo\nthree\r\nfour\nfive\n");
    // A last line without a newline goes out without one.
    let (_, _, body) = post(sv.port, b"first\nsecond", "");
    let slug = slug_of(&body);
    let (st, _, body) = get(sv.port, &format!("/raw/{slug}?lines=2"));
    assert_eq!(st, 200);
    assert_eq!(body, b"second");
    let (st, _, body) = get(sv.port, &format!("/raw/{slug}?lines=1-2"));
    assert_eq!(st, 200);
    assert_eq!(body, b"first\nsecond");
}

#[tokio::test(flavor = "multi_thread")]
async fn raw_slice_cap_is_10000_lines() {
    let sv = serve(|_| {}).await;
    let (_, _, body) = post(sv.port, "x\n".repeat(10_001).as_bytes(), "");
    let slug = slug_of(&body);
    for query in ["?lines=1-10001", "?grep=x"] {
        let (st, h, raw) = get(sv.port, &format!("/raw/{slug}{query}"));
        assert_eq!(st, 200, "{query}");
        assert_eq!(h["x-scrip-truncated"], "1", "{query}");
        assert_eq!(raw, "x\n".repeat(10_000).as_bytes(), "{query}");
    }
    let (st, h, raw) = get(sv.port, &format!("/raw/{slug}"));
    assert_eq!(st, 200, "plain read");
    assert!(!h.contains_key("x-scrip-truncated"), "plain read: {h:?}");
    assert_eq!(raw, "x\n".repeat(10_001).as_bytes(), "plain read");

    let (_, _, body) = post(sv.port, "x\n".repeat(10_000).as_bytes(), "");
    let slug = slug_of(&body);
    for query in ["?lines=1-10000", "?grep=x"] {
        let (st, h, raw) = get(sv.port, &format!("/raw/{slug}{query}"));
        assert_eq!(st, 200, "{query}");
        assert!(!h.contains_key("x-scrip-truncated"), "{query}: {h:?}");
        assert_eq!(raw, "x\n".repeat(10_000).as_bytes(), "{query}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn raw_bad_query_values_are_400() {
    let sv = serve(|_| {}).await;
    let (_, _, body) = post(sv.port, b"one\ntwo\n", "");
    let slug = slug_of(&body);
    let bad_lines = "bad lines: use lines=120-180 or lines=42\n";
    for query in [
        "?lines=0",
        "?lines=5-3",
        "?lines=1-2,5-6",
        "?lines=-5",
        "?lines=+5",
        "?lines=%205",
        "?lines=1234567890",
        "?lines=",
        "?lines=1-2&lines=5-6",
    ] {
        let (st, _, body) = get(sv.port, &format!("/raw/{slug}{query}"));
        assert_eq!(st, 400, "{query}");
        assert_eq!(String::from_utf8_lossy(&body), bad_lines, "{query}");
    }
    let bad_grep = "bad grep: give 1 to 256 characters to look for\n";
    let too_long = "a".repeat(257);
    for query in [
        "?grep=".to_string(),
        format!("?grep={too_long}"),
        "?grep=one&grep=two".to_string(),
    ] {
        let (st, _, body) = get(sv.port, &format!("/raw/{slug}{query}"));
        assert_eq!(st, 400, "{query}");
        assert_eq!(String::from_utf8_lossy(&body), bad_grep, "{query}");
    }
    let (st, _, _) = get(sv.port, &format!("/raw/{slug}?grep={}", "a".repeat(256)));
    assert_eq!(st, 200, "a 256-byte grep is accepted");
    let (st, _, _) = get(sv.port, &format!("/raw/{slug}?lines=999999999"));
    assert_eq!(st, 200, "9 digits per number are accepted");
    let (st, h, body) = get(sv.port, &format!("/raw/{slug}?foo=1&foo=2"));
    assert_eq!(st, 200, "a repeated unknown key is ignored");
    assert_eq!(body, b"one\ntwo\n");
    assert!(!h.contains_key("x-scrip-truncated"), "{h:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn raw_grep_decodes_bytes_and_plus() {
    let sv = serve(|_| {}).await;
    let (_, _, body) = post(sv.port, b"a\xffb\na b\n", "");
    let slug = slug_of(&body);
    let (st, _, raw) = get(sv.port, &format!("/raw/{slug}?grep=%FF"));
    assert_eq!(st, 200);
    assert_eq!(raw, b"a\xffb\n");
    let (st, _, raw) = get(sv.port, &format!("/raw/{slug}?grep=%ff"));
    assert_eq!(st, 200);
    assert_eq!(raw, b"a\xffb\n");
    let (st, _, raw) = get(sv.port, &format!("/raw/{slug}?grep=a+b"));
    assert_eq!(st, 200);
    assert_eq!(raw, b"a b\n");
}

#[tokio::test(flavor = "multi_thread")]
async fn raw_query_waits_for_the_read_gate() {
    let sv = serve(|_| {}).await;
    sv.ctx.bans.insert("127.0.0.1/32".parse().unwrap(), None);
    let (st, _, _) = get(sv.port, "/raw/zzzzzzzz?lines=1-2&lines=3-4");
    assert_eq!(st, 403);
}

#[tokio::test(flavor = "multi_thread")]
async fn head_ignores_every_raw_query() {
    let sv = serve(|_| {}).await;
    let (_, _, body) = post(sv.port, b"one\ntwo\n", "");
    let slug = slug_of(&body);
    for query in ["?lines=1", "?lines=0", "?lines=1&lines=2", "?grep=one"] {
        let (st, h, raw) = head(sv.port, &format!("/raw/{slug}{query}"));
        assert_eq!(st, 200, "{query}");
        assert!(!h.contains_key("x-scrip-expires"), "{query}: {h:?}");
        assert!(raw.is_empty(), "{query}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn burn_paste_refuses_slices_without_consuming() {
    let sv = serve(|_| {}).await;
    let (_, _, body) = post_path(sv.port, "/?burn=1", b"one\ntwo\n");
    let slug = slug_of(&body);
    let burn = "burn pastes are read whole: drop ?lines and ?grep\n";
    for method in ["GET", "POST"] {
        let (st, h, body) = raw_query_req(sv.port, method, &slug, "?lines=1-2");
        assert_eq!(st, 400, "{method}");
        assert_eq!(String::from_utf8_lossy(&body), burn, "{method}");
        assert!(!h.contains_key("x-scrip-burn"), "{method}: {h:?}");
    }
    let (st, _, body) = get(sv.port, &format!("/raw/{slug}?lines=0"));
    assert_eq!(st, 400);
    assert_eq!(
        String::from_utf8_lossy(&body),
        "bad lines: use lines=120-180 or lines=42\n"
    );
    let (st, _, body) = get(sv.port, &format!("/raw/{slug}?grep=one"));
    assert_eq!(st, 400);
    assert_eq!(String::from_utf8_lossy(&body), burn);
    let (st, h, raw) = get(sv.port, &format!("/raw/{slug}"));
    assert_eq!(st, 200);
    assert_eq!(h["x-scrip-burn"], "1");
    assert_eq!(raw, b"one\ntwo\n");
    let (st, _, _) = get(sv.port, &format!("/raw/{slug}"));
    assert_eq!(st, 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn encrypted_at_rest_raw_slice_cuts_after_unsealing() {
    let sv = serve(|c| c.encrypt_at_rest = true).await;
    let (st, _, body) = post(sv.port, b"alpha\nbeta\ngamma\n", "");
    assert_eq!(st, 200);
    let token = slug_of(&body);
    assert_eq!(token.len(), 26);
    let (st, _, raw) = get(sv.port, &format!("/raw/{token}?lines=2-3"));
    assert_eq!(st, 200);
    assert_eq!(raw, b"beta\ngamma\n");
    let (st, _, raw) = get(sv.port, &format!("/raw/{token}?grep=beta"));
    assert_eq!(st, 200);
    assert_eq!(raw, b"beta\n");
}

#[tokio::test(flavor = "multi_thread")]
async fn raw_slice_keeps_the_incomplete_header() {
    let sv = serve(|_| {}).await;
    sv.ctx
        .store
        .insert_paste_opts(NewPaste {
            slug: "idlepast",
            body: b"one\ntwo\n",
            source_ip: "::1",
            created_at: 1,
            expires_at: far(),
            ended: EndReason::IdleTimeout,
            ..Default::default()
        })
        .unwrap();
    let (st, h, raw) = get(sv.port, "/raw/idlepast?lines=2");
    assert_eq!(st, 200);
    assert_eq!(h["x-scrip-incomplete"], "idle");
    assert_eq!(raw, b"two\n");
}

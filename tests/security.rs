use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use scrip::config::Config;
use scrip::intake::{accept_loop, bind_tcp, note_rate_refusal, now_epoch, Ctx};
use scrip::policy::Admit;
use scrip::store::Store;

mod support;
use support::{get, post, request, serve};

fn slug_of(body: &[u8]) -> String {
    let url = String::from_utf8(body.to_vec()).unwrap();
    url.trim().rsplit('/').next().unwrap().to_string()
}

/// A request with no header but Host and Content-Length.
fn send(
    port: u16,
    method: &str,
    path: &str,
    body: &[u8],
) -> (u16, std::collections::HashMap<String, String>, Vec<u8>) {
    request(
        port,
        &format!(
            "{method} {path} HTTP/1.0\r\nHost: t.local\r\nContent-Length: {}\r\n\r\n",
            body.len()
        ),
        body,
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn traversal_and_injection_slugs_never_reach_anything() {
    let sv = serve(|_| {}).await;
    let hostile = [
        "/raw/../../etc/passwd",
        "/raw/..%2f..%2fetc%2fpasswd",
        "/raw/%2e%2e",
        "/raw/a%00b",
        "/raw/a'or'1'='1",
        "/raw/a;DROP%20TABLE%20paste",
        "/raw/AAAAAAAA",
        "/raw/aaaaaaaaaaaaaaaaa",
        "/../../etc/passwd",
        "/%2e%2e%2f%2e%2e",
    ];
    for path in hostile {
        let (st, _, body) = get(sv.port, path);
        assert!(
            st == 404 || st == 400,
            "{path} returned {st}: {:?}",
            String::from_utf8_lossy(&body[..body.len().min(120)])
        );
        let text = String::from_utf8_lossy(&body);
        assert!(!text.contains("root:"), "{path} leaked a file");
        assert!(!text.contains("SQL"), "{path} leaked an SQL error");
        assert!(!text.contains("rusqlite"), "{path} leaked an SQL error");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn paste_bytes_never_enter_html() {
    let sv = serve(|_| {}).await;
    let marker = b"<script>alert(1)</script><!--XSSMARKER7f3a-->";
    let (st, _, body) = post(sv.port, marker, "");
    assert_eq!(st, 200);
    let slug = String::from_utf8(body)
        .unwrap()
        .trim()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();

    // /raw may echo the hostile bytes back verbatim only because text/plain
    // plus nosniff defuses them.
    let (st, h, page) = get(sv.port, &format!("/{slug}"));
    assert_eq!(st, 200);
    assert!(h["content-type"].starts_with("text/html"));
    assert!(
        !String::from_utf8_lossy(&page).contains("XSSMARKER7f3a"),
        "paste bytes leaked into HTML"
    );

    let (st, h, raw) = get(sv.port, &format!("/raw/{slug}"));
    assert_eq!(st, 200);
    assert_eq!(h["content-type"], "text/plain; charset=utf-8");
    assert_eq!(h["x-content-type-options"], "nosniff");
    assert_eq!(raw, marker);

    // A burn paste's page holds no paste byte either, and nothing in it
    // loads /raw: the one place it names /raw is the action of the noscript
    // form, which only a submit sends.
    let (st, _, body) = send(sv.port, "POST", "/?burn=1", marker);
    assert_eq!(st, 200);
    let slug = slug_of(&body);
    let (st, h, page) = get(sv.port, &format!("/{slug}"));
    assert_eq!(st, 200);
    assert!(h["content-type"].starts_with("text/html"));
    let page = String::from_utf8_lossy(&page);
    assert!(
        !page.contains("XSSMARKER7f3a"),
        "burn paste bytes leaked into HTML"
    );
    assert_eq!(page.matches("/raw/").count(), 1, "{page}");
    assert!(
        page.contains(&format!(
            r#"<noscript><form method="post" action="/raw/{slug}">"#
        )),
        "{page}"
    );
    let (st, h, raw) = send(sv.port, "POST", &format!("/raw/{slug}"), b"");
    assert_eq!(st, 200);
    assert_eq!(h["content-type"], "text/plain; charset=utf-8");
    assert_eq!(h["x-content-type-options"], "nosniff");
    assert_eq!(raw, marker);
}

#[tokio::test(flavor = "multi_thread")]
async fn opening_a_burn_page_never_consumes_the_paste() {
    // A chat's link preview, a mail scanner or a link checker loads the
    // page or sends a HEAD; only the button's POST may read the paste.
    for encrypt in [false, true] {
        let sv = serve(|c| c.encrypt_at_rest = encrypt).await;
        let (st, _, body) = send(sv.port, "POST", "/?burn=1", b"secret");
        assert_eq!(st, 200);
        let slug = slug_of(&body);
        for _ in 0..10 {
            let (st, _, page) = get(sv.port, &format!("/{slug}"));
            assert_eq!(st, 200, "GET, encrypt {encrypt}");
            assert!(!String::from_utf8_lossy(&page).contains("secret"));
            let (st, _, _) = send(sv.port, "HEAD", &format!("/{slug}"), b"");
            assert_eq!(st, 200, "HEAD, encrypt {encrypt}");
        }
        let (st, h, raw) = send(sv.port, "POST", &format!("/raw/{slug}"), b"");
        assert_eq!(st, 200, "encrypt {encrypt}");
        assert_eq!(raw, b"secret");
        assert_eq!(h["x-scrip-burn"], "1");
        let (st, _, _) = get(sv.port, &format!("/{slug}"));
        assert_eq!(st, 404, "encrypt {encrypt}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn csp_and_nosniff_asserted_here_too() {
    // Duplicated from tests/http_api.rs so a refactor of src/http.rs cannot
    // silently drop the security headers.
    let sv = serve(|_| {}).await;
    let (_, h, _) = get(sv.port, "/");
    assert_eq!(
        h["content-security-policy"],
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
         frame-ancestors 'none'; base-uri 'none'"
    );
    assert_eq!(h["x-frame-options"], "DENY");
    assert_eq!(h["x-content-type-options"], "nosniff");
}

#[tokio::test(flavor = "multi_thread")]
async fn spoofed_xff_from_non_loopback_is_ignored() {
    // In-process the peer is loopback, so this asserts the inverse property
    // reachable from here: garbage XFF falls back to the peer instead of
    // being trusted.
    let sv = serve(|c| {
        c.rate_burst = 1.0;
        c.rate_per_minute = 0.6;
    })
    .await;
    let (st, _, _) = post(sv.port, b"a", "X-Forwarded-For: not, an, ip\r\n");
    assert_eq!(st, 200);
    // same fallback bucket (the loopback peer) => limited
    let (st, _, _) = post(sv.port, b"b", "X-Forwarded-For: also-garbage\r\n");
    assert_eq!(st, 429);
}

#[tokio::test(flavor = "multi_thread")]
async fn banned_client_cannot_bypass_via_extra_leading_xff_line() {
    // HAProxy/Traefik append a new X-Forwarded-For header line rather than
    // editing one the client supplied. An attacker who supplies their own
    // first line must not be able to hide the proxy-appended (real) IP.
    let sv = serve(|_| {}).await;
    sv.ctx
        .bans
        .replace(vec![("203.0.113.0/24".parse().unwrap(), None)]);
    let (st, _, _) = post(
        sv.port,
        b"x",
        "X-Forwarded-For: 198.51.100.9\r\nX-Forwarded-For: 203.0.113.9\r\n",
    );
    assert_eq!(st, 403, "last XFF line (the banned IP) must win");
}

#[tokio::test(flavor = "multi_thread")]
async fn banned_client_cannot_bypass_via_non_ascii_entry_in_a_merged_line() {
    // nginx ($proxy_add_x_forwarded_for) and Go's ReverseProxy append the
    // client's address to the client's own header line. A byte outside
    // visible ASCII to its left must not send the answer to the peer.
    for list in [None, Some(vec!["127.0.0.1/32".to_string()])] {
        let sv = serve(|c| {
            if let Some(l) = &list {
                c.trusted_proxies = l.clone();
            }
        })
        .await;
        sv.ctx
            .bans
            .replace(vec![("203.0.113.5/32".parse().unwrap(), None)]);
        let (st, _, _) = post(sv.port, b"x", "X-Forwarded-For: \u{e9}, 203.0.113.5\r\n");
        assert_eq!(st, 403, "{list:?}");
        let (st, _, _) = post(sv.port, b"x", "X-Forwarded-For: \u{e9}, 203.0.113.6\r\n");
        assert_eq!(st, 200, "{list:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_loopback_entry_is_not_walked_past_with_the_default_list() {
    // A relay on the host (sslh, stunnel, an onion service) reaches the proxy
    // from 127.0.0.1 and writes no entry, so the proxy appends 127.0.0.1
    // after whatever the client sent. The client's own entry must buy
    // neither a bucket, nor a way round a ban, nor a ban on someone else.
    let a = "X-Forwarded-For: 203.0.113.5, 127.0.0.1\r\n";
    let b = "X-Forwarded-For: 203.0.113.6, 127.0.0.1\r\n";
    let sv = serve(|c| {
        c.rate_burst = 1.0;
        c.rate_per_minute = 0.6;
        c.autoban_threshold = 1;
    })
    .await;
    assert_eq!(post(sv.port, b"a", a).0, 200);
    assert_eq!(post(sv.port, b"b", b).0, 429, "one loopback bucket");
    assert_eq!(post(sv.port, b"a", a).0, 429);
    assert!(
        sv.ctx.store.ban_rows().unwrap().is_empty(),
        "a client's own entry got banned: {:?}",
        sv.ctx.store.ban_rows().unwrap()
    );
    let strikes = sv.ctx.store.offense_strikes().unwrap();
    assert!(
        strikes.keys().all(|k| k == "127.0.0.1/32"),
        "strikes went to a client's own entry: {strikes:?}"
    );

    let sv = serve(|_| {}).await;
    sv.ctx
        .bans
        .replace(vec![("203.0.113.5/32".parse().unwrap(), None)]);
    assert_eq!(
        post(sv.port, b"a", a).0,
        200,
        "a named ban is not the source"
    );
}

// The test peer is always 127.0.0.1. These set trusted_proxies so that it is
// either a named proxy of ours or a peer we do not trust; a peer off loopback
// cannot be had without listening outside 127.0.0.1.

#[tokio::test(flavor = "multi_thread")]
async fn trusted_proxy_chain_keeps_forwarded_clients_apart() {
    // 127.0.0.1 stands for the proxy's bridge address, 10.88.0.0/16 for a
    // second proxy of ours in front of it.
    let trust = |c: &mut Config| {
        c.trusted_proxies = vec!["127.0.0.1/32".into(), "10.88.0.0/16".into()];
        c.rate_burst = 1.0;
        c.rate_per_minute = 0.6;
    };
    let sv = serve(trust).await;
    let a = "X-Forwarded-For: 203.0.113.5, 10.88.0.2\r\n";
    let b = "X-Forwarded-For: 203.0.113.6, 10.88.0.2\r\n";
    assert_eq!(post(sv.port, b"a", a).0, 200);
    assert_eq!(post(sv.port, b"a", a).0, 429, "same client, same bucket");
    assert_eq!(post(sv.port, b"b", b).0, 200, "other client, own bucket");
    // a client-supplied entry left of the real one does not buy a new bucket
    let forged = "X-Forwarded-For: 198.51.100.1, 203.0.113.5, 10.88.0.2\r\n";
    assert_eq!(post(sv.port, b"a", forged).0, 429);

    let sv = serve(trust).await;
    sv.ctx
        .bans
        .replace(vec![("203.0.113.5/32".parse().unwrap(), None)]);
    assert_eq!(post(sv.port, b"a", a).0, 403, "banned client");
    assert_eq!(
        post(sv.port, b"b", b).0,
        200,
        "the ban does not hit the other"
    );
    assert_eq!(get(sv.port, "/healthz").0, 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn forwarded_for_from_an_untrusted_peer_changes_nothing() {
    for list in [vec!["10.88.0.0/16".to_string()], vec![]] {
        let limited = |c: &mut Config| {
            c.trusted_proxies = list.clone();
            c.rate_burst = 1.0;
            c.rate_per_minute = 0.6;
        };
        let sv = serve(limited).await;
        let (st, _, _) = post(sv.port, b"a", "X-Forwarded-For: 203.0.113.5\r\n");
        assert_eq!(st, 200, "{list:?}");
        // a different name in the header is still the same peer
        let (st, _, _) = post(sv.port, b"b", "X-Forwarded-For: 203.0.113.6\r\n");
        assert_eq!(st, 429, "{list:?}");

        let sv = serve(|c| c.trusted_proxies = list.clone()).await;
        sv.ctx
            .bans
            .replace(vec![("203.0.113.0/24".parse().unwrap(), None)]);
        // naming a banned address does not get the peer banned ...
        let (st, _, _) = post(sv.port, b"x", "X-Forwarded-For: 203.0.113.9\r\n");
        assert_eq!(st, 200, "{list:?}");
        // ... and naming another does not lift a ban on the peer
        sv.ctx
            .bans
            .replace(vec![("127.0.0.1/32".parse().unwrap(), None)]);
        let (st, _, _) = post(sv.port, b"x", "X-Forwarded-For: 198.51.100.9\r\n");
        assert_eq!(st, 403, "{list:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn view_page_of_missing_paste_carries_no_reflection() {
    let sv = serve(|_| {}).await;
    // slug is valid-shaped but absent; 404 page must be the static page,
    // not anything echoing the request
    let (st, _, body) = get(sv.port, "/qqqqqqqq");
    assert_eq!(st, 404);
    assert!(!String::from_utf8_lossy(&body).contains("qqqqqqqq"));
}

/// Binds `src:0` before connecting so the accept side sees `src` as the peer
/// address instead of the outbound interface's own address.
fn connect_from(src: &str, port: u16) -> TcpStream {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
    s.bind(
        &format!("{src}:0")
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .into(),
    )
    .unwrap();
    s.connect(
        &format!("127.0.0.1:{port}")
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .into(),
    )
    .unwrap();
    s.into()
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn dripping_sources_cannot_starve_a_compliant_client() {
    // Binding a source address other than 127.0.0.1 relies on 127/8 routing
    // entirely to lo, which holds on Linux (the deployment target) but not
    // reliably elsewhere. Skip rather than fail on a runner that can't do it.
    {
        use socket2::{Domain, Protocol, Socket, Type};
        let probe = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)).unwrap();
        let addr: std::net::SocketAddr = "127.0.0.2:0".parse().unwrap();
        if probe.bind(&addr.into()).is_err() {
            eprintln!(
                "skipping dripping_sources_cannot_starve_a_compliant_client: \
                 cannot bind 127.0.0.2 as a source address (non-Linux runner?)"
            );
            return;
        }
    }

    // This test drives the TCP intake door directly (not the HTTP door
    // `serve()` above wires up), so it builds its own Ctx the way
    // tests/integration_intake.rs does.
    let dir = tempfile::tempdir().unwrap();
    let config = Config {
        db_path: dir.path().join("t.db"),
        base_url: "https://t.local".into(),
        max_conns: 25,
        max_conns_per_source: 5,
        idle_timeout_secs: 2,
        total_deadline_secs: 4,
        rate_burst: 50.0, // generous: the property under test is the conn cap, not the rate limit
        ..Default::default()
    };
    let store = Store::open(&config.db_path).unwrap();
    let ctx = Arc::new(Ctx::new(config, store));

    let listener = bind_tcp("127.0.0.1:0".parse().unwrap()).unwrap();
    let port = listener.local_addr().unwrap().port();
    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
    let (_tx, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(accept_loop(listener, ctx.clone(), rx));

    // 4 hostile sources x 5 connections fill 20 of 25 permits; the compliant
    // client from a 5th source must still be served. TCP door only.
    let drippers = tokio::task::spawn_blocking(move || {
        let mut drippers = Vec::new();
        for i in 2..=5 {
            for _ in 0..5 {
                let mut c = connect_from(&format!("127.0.0.{i}"), port);
                c.write_all(b"x").unwrap(); // 1 byte, then silence: parked in the read loop
                drippers.push(c);
            }
        }
        // let the accept loop register every dripper before the compliant
        // client arrives. Permits are taken in the accept task, not at
        // connect()
        std::thread::sleep(Duration::from_millis(500));

        // 127.0.0.2 is now at its per-source cap (5/5); a 6th connection from
        // the same source must be refused immediately with the cap reply,
        // not parked. This is what would fail if the per-source cap regressed
        // to a no-op.
        let mut refused = connect_from("127.0.0.2", port);
        refused
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        refused.write_all(b"y").unwrap();
        let mut refused_reply = String::new();
        refused.read_to_string(&mut refused_reply).unwrap();
        assert_eq!(refused_reply, "scrip: too many connections\n");

        drippers
    })
    .await
    .unwrap();

    // compliant client from yet another source
    let reply = tokio::task::spawn_blocking(move || {
        let mut ok = connect_from("127.0.0.6", port);
        ok.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        ok.write_all(b"hello").unwrap();
        ok.shutdown(std::net::Shutdown::Write).unwrap();
        let mut reply = String::new();
        ok.read_to_string(&mut reply).unwrap();
        reply
    })
    .await
    .unwrap();

    assert!(
        reply.starts_with("https://"),
        "compliant client starved: {reply:?}"
    );
    drop(drippers); // idle timeout would have stored their 1-byte pastes; irrelevant
}

#[tokio::test(flavor = "multi_thread")]
async fn four_sibling_autobans_escalate_the_fifth_to_a_48_ban() {
    // With 4 sibling /64s inside one /48 already holding active auto-bans,
    // the next auto-ban in that /48 must land on the covering /48 rather
    // than a fifth /64 row. note_rate_refusal is the whole path under test,
    // so no listener is needed.
    let dir = tempfile::tempdir().unwrap();
    let config = Config {
        db_path: dir.path().join("t.db"),
        base_url: "https://t.local".into(),
        autoban_threshold: 1, // the first refusal trips
        autoban_window_secs: 60,
        autoban_minutes: 30,
        ..Default::default()
    };
    let store = Store::open(&config.db_path).unwrap();
    let ctx = Arc::new(Ctx::new(config, store));

    let until = now_epoch() + 3600;
    for i in 1..=4 {
        ctx.store
            .extend_ban(
                &format!("2001:db8:1:{i}::/64"),
                Some("auto: rate abuse"),
                Some(until),
            )
            .unwrap();
    }

    // a refusal from a fifth /64 in the same /48 crosses threshold 1. The
    // source tier is what refused here: the /64 spent its own budget.
    note_rate_refusal(
        &ctx,
        "2001:db8:1:5::9".parse().unwrap(),
        Admit::RefusedSource,
    )
    .await;

    let rows = ctx.store.ban_rows().unwrap();
    assert!(
        rows.iter().any(|(cidr, _, _)| cidr == "2001:db8:1::/48"),
        "expected a /48 ban, got {rows:?}"
    );
    assert!(
        !rows.iter().any(|(cidr, _, _)| cidr == "2001:db8:1:5::/64"),
        "the /48 ban must replace the fifth /64 row, got {rows:?}"
    );
    // and the in-memory list blocks the whole /48 immediately
    assert!(ctx
        .bans
        .is_banned("2001:db8:1:aaaa::1".parse().unwrap(), now_epoch()));
}

/// Waits until the per-source connection slots hold exactly `slots`,
/// instead of sleeping and hoping the accept or close has landed.
async fn wait_source_slots(ctx: &Ctx, slots: usize) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let held: usize = ctx
            .per_source
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .sum();
        if held == slots {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "per-source slots hold {held}, expected {slots}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn only_rate_limit_refusals_feed_the_autoban_tracker() {
    // "too many connections" (the per-source connection cap) and "rate
    // limited" are both refusals a client can see, but only the rate
    // limiter's own refusal is wired to note_rate_refusal. With
    // autoban_threshold = 1, repeatedly tripping the connection cap must
    // never produce a ban row; a single real rate-limit refusal must, once
    // it comes from an address that is a legitimate ban target.
    let dir = tempfile::tempdir().unwrap();
    let config = Config {
        db_path: dir.path().join("t.db"),
        base_url: "https://t.local".into(),
        max_conns_per_source: 1,
        // burst 2: the held connection itself consumes a token on accept
        // (try_acquire runs before the read loop), leaving exactly one for
        // the "first" paste below and none for the "second".
        rate_burst: 2.0,
        rate_per_minute: 0.6,
        autoban_threshold: 1,
        autoban_window_secs: 60,
        autoban_minutes: 30,
        idle_timeout_secs: 5,
        total_deadline_secs: 10,
        ..Default::default()
    };
    let store = Store::open(&config.db_path).unwrap();
    let ctx = Arc::new(Ctx::new(config, store));

    let listener = bind_tcp("127.0.0.1:0".parse().unwrap()).unwrap();
    let port = listener.local_addr().unwrap().port();
    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
    let (_tx, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(accept_loop(listener, ctx.clone(), rx));

    // Hold one connection open (parked mid-read) to occupy the per-source
    // cap of 1, then repeatedly trip "too many connections" from the same
    // source. None of this is a rate-limit refusal.
    let held = tokio::task::spawn_blocking(move || {
        let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        c.write_all(b"x").unwrap(); // 1 byte, then parks
        c
    })
    .await
    .unwrap();
    // let the accept loop register the held connection (and its per_source
    // slot) before the cap-refusal connections race in behind it.
    wait_source_slots(&ctx, 1).await;

    tokio::task::spawn_blocking(move || {
        for _ in 0..5 {
            let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut reply = String::new();
            c.read_to_string(&mut reply).unwrap();
            assert_eq!(reply, "scrip: too many connections\n");
        }
    })
    .await
    .unwrap();

    assert!(
        ctx.store.ban_rows().unwrap().is_empty(),
        "connection-cap refusals must not feed the auto-ban tracker"
    );

    drop(held); // free the per-source slot
    wait_source_slots(&ctx, 0).await; // let the server notice the close

    // Consume the single rate-limit burst token with a real paste.
    let first = tokio::task::spawn_blocking(move || {
        let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c.write_all(b"a").unwrap();
        c.shutdown(std::net::Shutdown::Write).unwrap();
        let mut reply = String::new();
        c.read_to_string(&mut reply).unwrap();
        reply
    })
    .await
    .unwrap();
    assert!(first.starts_with("https://"), "reply: {first:?}");
    // The first connection's slot is released only after its reply drains,
    // which can trail the client seeing EOF under load.
    wait_source_slots(&ctx, 0).await;

    // The very next paste is genuinely rate-limited: with threshold = 1
    // this single refusal must trip the ban immediately.
    let second = tokio::task::spawn_blocking(move || {
        let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        c.write_all(b"b").unwrap();
        c.shutdown(std::net::Shutdown::Write).unwrap();
        let mut reply = String::new();
        c.read_to_string(&mut reply).unwrap();
        reply
    })
    .await
    .unwrap();
    assert_eq!(second, "scrip: rate limited, try again later\n");

    // That refusal reached note_rate_refusal and crossed the threshold, but
    // the source is 127.0.0.1 and loopback is never a ban target: banning it
    // would 403 every local reader and export a kernel rule against our own proxy.
    assert!(
        ctx.store.ban_rows().unwrap().is_empty(),
        "loopback must never be auto-banned"
    );

    // The same refusal from a routable source does write the ban row.
    note_rate_refusal(
        &ctx,
        "203.0.113.9".parse().unwrap(),
        scrip::policy::Admit::RefusedSource,
    )
    .await;
    let rows = ctx.store.ban_rows().unwrap();
    assert_eq!(rows.len(), 1, "one real rate-limit refusal must ban");
    assert_eq!(rows[0].0, "203.0.113.9/32");
    assert!(rows[0].1.as_deref().unwrap_or("").contains("auto"));
}

/// A Ctx whose first rate refusal crosses the auto-ban threshold, with
/// `trusted` as its list of proxies. No listener: note_rate_refusal is the
/// whole path under test.
fn autoban_ctx(trusted: &[&str]) -> (tempfile::TempDir, Arc<Ctx>) {
    let dir = tempfile::tempdir().unwrap();
    let config = Config {
        db_path: dir.path().join("t.db"),
        base_url: "https://t.local".into(),
        trusted_proxies: trusted.iter().map(|s| s.to_string()).collect(),
        autoban_threshold: 1,
        autoban_window_secs: 60,
        autoban_minutes: 30,
        ..Default::default()
    };
    let store = Store::open(&config.db_path).unwrap();
    (dir, Arc::new(Ctx::new(config, store)))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_trusted_proxy_off_loopback_is_never_auto_banned() {
    // Every fallback of client_ip charges the clients behind a proxy to the
    // proxy. A ban on it, exported into nftables, drops the whole site.
    let (_dir, ctx) = autoban_ctx(&["127.0.0.0/8", "::1/128", "10.89.0.2/32"]);
    note_rate_refusal(&ctx, "10.89.0.2".parse().unwrap(), Admit::RefusedSource).await;
    assert!(
        ctx.store.ban_rows().unwrap().is_empty(),
        "the trusted proxy got banned: {:?}",
        ctx.store.ban_rows().unwrap()
    );
    assert_eq!(
        ctx.store.offense_strikes().unwrap().get("10.89.0.2/32"),
        Some(&1),
        "the strike is still recorded"
    );

    note_rate_refusal(&ctx, "203.0.113.9".parse().unwrap(), Admit::RefusedSource).await;
    let rows = ctx.store.ban_rows().unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].0, "203.0.113.9/32");
}

#[tokio::test(flavor = "multi_thread")]
async fn no_auto_ban_falls_inside_a_listed_network_wider_than_the_ban() {
    // Podman's default network listed whole: a /32 ban on one of its
    // addresses lies inside it and may be the proxy.
    let (_dir, ctx) = autoban_ctx(&["127.0.0.0/8", "::1/128", "10.88.0.0/16"]);
    note_rate_refusal(&ctx, "10.88.0.5".parse().unwrap(), Admit::RefusedSource).await;
    assert!(
        ctx.store.ban_rows().unwrap().is_empty(),
        "an address inside the listed network got banned: {:?}",
        ctx.store.ban_rows().unwrap()
    );
    assert_eq!(
        ctx.store.offense_strikes().unwrap().get("10.88.0.5/32"),
        Some(&1),
        "the strike is still recorded"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn no_v6_auto_ban_covers_a_trusted_proxy() {
    // An IPv6 ban is a /64 or a /48, so a neighbour of the proxy would take
    // the proxy down with it.
    let (_dir, ctx) = autoban_ctx(&["2001:db8:1::2/128"]);
    note_rate_refusal(
        &ctx,
        "2001:db8:1::99".parse().unwrap(),
        Admit::RefusedSource,
    )
    .await;
    assert!(
        ctx.store.ban_rows().unwrap().is_empty(),
        "the /64 of the trusted proxy got banned: {:?}",
        ctx.store.ban_rows().unwrap()
    );
    assert_eq!(
        ctx.store.offense_strikes().unwrap().get("2001:db8:1::/64"),
        Some(&1)
    );

    // the aggregate tier names the /48 that holds the proxy
    for i in 1..=scrip::policy::AGGREGATE_FACTOR {
        let ip = format!("2001:db8:1:{i:x}::9").parse().unwrap();
        note_rate_refusal(&ctx, ip, Admit::RefusedAggregate).await;
    }
    assert!(
        ctx.store.ban_rows().unwrap().is_empty(),
        "the /48 of the trusted proxy got banned: {:?}",
        ctx.store.ban_rows().unwrap()
    );
    assert_eq!(
        ctx.store.offense_strikes().unwrap().get("2001:db8:1::/48"),
        Some(&1)
    );

    // a /64 outside it is banned as before
    note_rate_refusal(
        &ctx,
        "2001:db8:2::99".parse().unwrap(),
        Admit::RefusedSource,
    )
    .await;
    let rows = ctx.store.ban_rows().unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].0, "2001:db8:2::/64");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_fifth_sibling_stays_a_64_when_the_48_holds_a_trusted_proxy() {
    let (_dir, ctx) = autoban_ctx(&["2001:db8:1:ff::2/128"]);
    let until = now_epoch() + 3600;
    for i in 1..=4 {
        ctx.store
            .extend_ban(
                &format!("2001:db8:1:{i}::/64"),
                Some("auto: rate abuse"),
                Some(until),
            )
            .unwrap();
    }
    note_rate_refusal(
        &ctx,
        "2001:db8:1:5::9".parse().unwrap(),
        Admit::RefusedSource,
    )
    .await;
    let rows = ctx.store.ban_rows().unwrap();
    assert!(
        !rows.iter().any(|(cidr, _, _)| cidr == "2001:db8:1::/48"),
        "the /48 of the trusted proxy got banned: {rows:?}"
    );
    assert!(
        rows.iter().any(|(cidr, _, _)| cidr == "2001:db8:1:5::/64"),
        "the fifth /64 must still be banned: {rows:?}"
    );
    assert!(!ctx
        .bans
        .is_banned("2001:db8:1:ff::2".parse().unwrap(), now_epoch()));
}

#[tokio::test(flavor = "multi_thread")]
async fn rotating_64s_inside_one_48_still_earns_a_ban() {
    // The aggregate tier is what refuses an attacker who rotates /64s: each
    // fresh /64 draws a full bucket of its own, so the /48 budget is the one
    // that runs out. Those refusals have to be recorded against the /48, or
    // they scatter across 65,536 keys that never reach the threshold and the
    // attacker is refused forever at no cost.
    let dir = tempfile::tempdir().unwrap();
    let config = Config {
        db_path: dir.path().join("t.db"),
        base_url: "https://t.local".into(),
        autoban_threshold: 1, // the /48 bar is AGGREGATE_FACTOR x this
        autoban_window_secs: 60,
        autoban_minutes: 30,
        ..Default::default()
    };
    let store = Store::open(&config.db_path).unwrap();
    let ctx = Arc::new(Ctx::new(config, store));

    // one short of the bar, each refusal from a different /64
    let bar = scrip::policy::AGGREGATE_FACTOR;
    for i in 1..bar {
        let ip = format!("2001:db8:7:{i}::9").parse().unwrap();
        note_rate_refusal(&ctx, ip, Admit::RefusedAggregate).await;
    }
    assert!(
        ctx.store.ban_rows().unwrap().is_empty(),
        "under the /48 bar nothing should be banned yet"
    );

    // the one that crosses it lands on the /48, not a /64
    note_rate_refusal(
        &ctx,
        format!("2001:db8:7:{bar}::9").parse().unwrap(),
        Admit::RefusedAggregate,
    )
    .await;
    let rows = ctx.store.ban_rows().unwrap();
    assert!(
        rows.iter().any(|(cidr, _, _)| cidr == "2001:db8:7::/48"),
        "expected the /48 to be banned, got {rows:?}"
    );
    assert!(
        !rows.iter().any(|(cidr, _, _)| cidr.ends_with("/64")),
        "no individual /64 should be banned, got {rows:?}"
    );
    assert!(
        ctx.bans
            .is_banned("2001:db8:7:99::1".parse().unwrap(), now_epoch()),
        "an unused /64 inside the banned /48 must be covered in memory too"
    );
}

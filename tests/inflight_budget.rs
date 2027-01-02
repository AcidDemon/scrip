//! `max_inflight_bytes` on both doors: the limit itself, and the counter
//! back at zero after every way an upload can end. Every wait is on the
//! counter, never on a fixed sleep.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use scrip::config::Config;
use scrip::intake::{accept_loop, bind_tcp, now_epoch, Ctx};
use scrip::store::Store;

mod support;
use support::{post, request, serve};

/// Sizes for the limit tests: a budget of exactly one request at the cap,
/// and a holder that takes a bit under half of it.
const CAP: u64 = 8192;
const BUDGET: usize = 8192 + scrip::http::ENVELOPE_ALLOWANCE;
const HELD: usize = 6000;

fn at_the_limit(c: &mut Config) {
    c.max_paste_bytes = CAP;
    c.max_inflight_bytes = BUDGET as u64;
    c.idle_timeout_secs = 30;
    c.total_deadline_secs = 60;
    c.rate_burst = 100.0;
}

/// Waits until the budget shows exactly `n` bytes held.
async fn wait_held(ctx: &Ctx, n: usize) {
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        let held = ctx.inflight.held();
        if held == n {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the budget holds {held} bytes, expected {n}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn rows(ctx: &Ctx) -> i64 {
    let conn = rusqlite::Connection::open(&ctx.config.db_path).unwrap();
    conn.query_row("SELECT COUNT(*) FROM paste", [], |r| r.get(0))
        .unwrap()
}

struct TcpServer {
    port: u16,
    ctx: Arc<Ctx>,
    _dir: tempfile::TempDir,
    _shutdown_tx: tokio::sync::watch::Sender<bool>,
}

async fn serve_tcp(mutate: impl FnOnce(&mut Config)) -> TcpServer {
    let dir = tempfile::tempdir().unwrap();
    let mut config = Config {
        db_path: dir.path().join("t.db"),
        base_url: "https://t.local".into(),
        ..Default::default()
    };
    mutate(&mut config);
    let store = Store::open(&config.db_path).unwrap();
    let ctx = Arc::new(Ctx::new(config, store));
    let listener = bind_tcp("127.0.0.1:0".parse().unwrap()).unwrap();
    let port = listener.local_addr().unwrap().port();
    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
    let (shutdown_tx, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(accept_loop(listener, ctx.clone(), rx));
    TcpServer {
        port,
        ctx,
        _dir: dir,
        _shutdown_tx: shutdown_tx,
    }
}

fn connect(port: u16) -> TcpStream {
    let s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    s
}

/// Sends `body` to the TCP door, closes the write side, reads the reply.
async fn tcp_paste(port: u16, body: Vec<u8>) -> String {
    tokio::task::spawn_blocking(move || {
        let mut s = connect(port);
        s.write_all(&body).unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        let mut reply = String::new();
        s.read_to_string(&mut reply).unwrap();
        reply
    })
    .await
    .unwrap()
}

async fn http_post(port: u16, body: Vec<u8>, extra: &'static str) -> (u16, String) {
    tokio::task::spawn_blocking(move || {
        let (st, _, body) = post(port, &body, extra);
        (st, String::from_utf8_lossy(&body).into_owned())
    })
    .await
    .unwrap()
}

async fn http_raw(port: u16, head: String, body: Vec<u8>) -> (u16, String) {
    tokio::task::spawn_blocking(move || {
        let (st, _, body) = request(port, &head, &body);
        (st, String::from_utf8_lossy(&body).into_owned())
    })
    .await
    .unwrap()
}

/// Ends the connection with a reset instead of a close, so the server's
/// next read fails.
fn reset(s: TcpStream) {
    socket2::SockRef::from(&s)
        .set_linger(Some(Duration::ZERO))
        .unwrap();
    drop(s);
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_upload_to_exactly_the_budget_is_stored_and_a_byte_more_is_busy() {
    let sv = serve_tcp(at_the_limit).await;

    // An open upload holds part of the budget, first so much that exactly
    // one paste at the cap still fits beside it.
    let mut holder = connect(sv.port);
    let room_for_one = BUDGET - CAP as usize;
    holder.write_all(&vec![b'a'; room_for_one]).unwrap();
    wait_held(&sv.ctx, room_for_one).await;

    // Over the size cap and the budget: too large wins, because the size
    // is checked before each read is charged.
    let reply = tcp_paste(sv.port, vec![b'd'; CAP as usize + 1]).await;
    assert_eq!(reply, format!("scrip: paste too large (max {CAP} bytes)\n"));
    wait_held(&sv.ctx, room_for_one).await;

    holder.write_all(&vec![b'a'; HELD - room_for_one]).unwrap();
    wait_held(&sv.ctx, HELD).await;

    let reply = tcp_paste(sv.port, vec![b'b'; BUDGET - HELD]).await;
    assert!(reply.starts_with("https://t.local/"), "{reply:?}");
    assert_eq!(rows(&sv.ctx), 1);
    wait_held(&sv.ctx, HELD).await;

    let reply = tcp_paste(sv.port, vec![b'c'; BUDGET - HELD + 1]).await;
    assert_eq!(reply, "scrip: busy, try again\n");
    assert_eq!(rows(&sv.ctx), 1, "a busy upload stores nothing");
    wait_held(&sv.ctx, HELD).await;

    // The holder finishes, is stored, and gives its bytes back.
    let reply = tokio::task::spawn_blocking(move || {
        holder.shutdown(Shutdown::Write).unwrap();
        let mut reply = String::new();
        holder.read_to_string(&mut reply).unwrap();
        reply
    })
    .await
    .unwrap();
    assert!(reply.starts_with("https://t.local/"), "{reply:?}");
    wait_held(&sv.ctx, 0).await;
    assert_eq!(rows(&sv.ctx), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_gives_the_bytes_back_on_every_way_out() {
    let sv = serve_tcp(|c| {
        c.max_paste_bytes = 100;
        c.idle_timeout_secs = 30;
        c.total_deadline_secs = 60;
        c.rate_burst = 100.0;
    })
    .await;
    let ctx = &sv.ctx;

    let reply = tcp_paste(sv.port, b"hello\n".to_vec()).await;
    assert!(reply.starts_with("https://t.local/"), "stored: {reply:?}");
    wait_held(ctx, 0).await;

    let reply = tcp_paste(sv.port, vec![b'x'; 101]).await;
    assert!(reply.contains("too large"), "{reply:?}");
    wait_held(ctx, 0).await;

    let reply = tcp_paste(sv.port, b"GET / HTTP/1.0\r\n\r\n".to_vec()).await;
    assert!(reply.contains("probe"), "{reply:?}");
    wait_held(ctx, 0).await;

    assert_eq!(tcp_paste(sv.port, Vec::new()).await, "", "empty");
    assert_eq!(tcp_paste(sv.port, b"\n \n".to_vec()).await, "", "blank");
    wait_held(ctx, 0).await;

    // The client closes in the middle and never reads the reply: what
    // arrived is stored, and the bytes come back.
    let mut s = connect(sv.port);
    s.write_all(b"half a paste").unwrap();
    wait_held(ctx, 12).await;
    drop(s);
    wait_held(ctx, 0).await;

    // A reset in the middle is a read error.
    let mut s = connect(sv.port);
    s.write_all(b"a paste cut off").unwrap();
    wait_held(ctx, 15).await;
    reset(s);
    wait_held(ctx, 0).await;
    assert_eq!(rows(ctx), 2, "hello and the half paste");

    let full = serve_tcp(|c| {
        c.quota_bytes = 10;
        c.rate_burst = 100.0;
    })
    .await;
    let reply = tcp_paste(full.port, b"hello\n".to_vec()).await;
    assert_eq!(reply, "scrip: storage full\n");
    wait_held(&full.ctx, 0).await;

    let capped = serve_tcp(|c| {
        c.max_pastes_per_source = 1;
        c.rate_burst = 100.0;
    })
    .await;
    let reply = tcp_paste(capped.port, b"one\n".to_vec()).await;
    assert!(reply.starts_with("https://t.local/"), "{reply:?}");
    let reply = tcp_paste(capped.port, b"two\n".to_vec()).await;
    assert_eq!(reply, scrip::intake::SOURCE_CAPPED_MSG);
    wait_held(&capped.ctx, 0).await;

    // The total deadline ends a read that is still open.
    let slow = serve_tcp(|c| {
        c.idle_timeout_secs = 1;
        c.total_deadline_secs = 1;
    })
    .await;
    let reply = tokio::task::spawn_blocking(move || {
        let mut s = connect(slow.port);
        s.write_all(b"never finished").unwrap();
        let mut reply = String::new();
        s.read_to_string(&mut reply).unwrap();
        (reply, slow)
    })
    .await
    .unwrap();
    let (reply, slow) = reply;
    assert!(reply.starts_with("https://t.local/"), "{reply:?}");
    wait_held(&slow.ctx, 0).await;
}

/// The bytes come back before the reply is written, not after the drain
/// that follows it. The client keeps its write side open, so the server
/// sits in that drain while the test checks the counter.
#[tokio::test(flavor = "multi_thread")]
async fn tcp_gives_the_bytes_back_before_the_reply() {
    let sv = serve_tcp(|c| {
        c.idle_timeout_secs = 1;
        c.rate_burst = 100.0;
    })
    .await;
    for (body, want) in [
        (&b"GET / HTTP/1.0\r\n\r\n"[..], "scrip: refused"),
        (
            &b"stored while the client still listens\n"[..],
            "https://t.local/",
        ),
    ] {
        let (reply, s) = tokio::task::spawn_blocking({
            let port = sv.port;
            move || {
                let mut s = connect(port);
                s.write_all(body).unwrap();
                let mut reply = String::new();
                s.read_to_string(&mut reply).unwrap();
                (reply, s)
            }
        })
        .await
        .unwrap();
        assert!(reply.starts_with(want), "{reply:?}");
        assert_eq!(sv.ctx.inflight.held(), 0, "held after {want:?}");
        drop(s);
    }
}

/// A chunked body of `n` bytes, so no declared length stops it early.
fn chunked(n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut left = n;
    while left > 0 {
        let len = left.min(1000);
        out.extend_from_slice(format!("{len:x}\r\n").as_bytes());
        out.extend_from_slice(&vec![b'y'; len]);
        out.extend_from_slice(b"\r\n");
        left -= len;
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

const CHUNKED_HEAD: &str = "POST / HTTP/1.1\r\nHost: t.local\r\nConnection: close\r\n\
                            Transfer-Encoding: chunked\r\n\r\n";

/// With room for exactly the request limit left, a body one byte over it
/// is over both; the size check runs first, so the answer is 413.
#[tokio::test(flavor = "multi_thread")]
async fn http_checks_the_size_before_the_budget() {
    let sv = serve(|c| {
        at_the_limit(c);
        c.max_inflight_bytes = (BUDGET + HELD) as u64;
    })
    .await;

    let mut holder = connect(sv.port);
    holder
        .write_all(
            format!("POST / HTTP/1.0\r\nHost: t.local\r\nContent-Length: {BUDGET}\r\n\r\n")
                .as_bytes(),
        )
        .unwrap();
    holder.write_all(&[b'a'; HELD]).unwrap();
    wait_held(&sv.ctx, HELD).await;

    let (st, body) = http_raw(sv.port, CHUNKED_HEAD.into(), chunked(BUDGET + 1)).await;
    assert_eq!(st, 413, "{body:?}");
    assert_eq!(
        body,
        "Failed to buffer the request body: length limit exceeded"
    );
    wait_held(&sv.ctx, HELD).await;
    drop(holder);
    wait_held(&sv.ctx, 0).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn http_upload_to_exactly_the_budget_is_stored_and_a_byte_more_is_busy() {
    let sv = serve(|c| {
        at_the_limit(c);
        c.autoban_threshold = 1;
    })
    .await;

    // The holder declares a body of the whole request limit and sends part.
    // Only the part that arrived is held.
    let mut holder = connect(sv.port);
    holder
        .write_all(
            format!("POST / HTTP/1.0\r\nHost: t.local\r\nContent-Length: {BUDGET}\r\n\r\n")
                .as_bytes(),
        )
        .unwrap();
    holder.write_all(&[b'a'; HELD]).unwrap();
    wait_held(&sv.ctx, HELD).await;

    let (st, body) = http_post(sv.port, vec![b'b'; BUDGET - HELD], "").await;
    assert_eq!(st, 200, "{body:?}");
    assert_eq!(rows(&sv.ctx), 1);
    wait_held(&sv.ctx, HELD).await;

    // From a routable source, with the auto-ban at one strike: being
    // turned away for a full server is no strike.
    let xff = "X-Forwarded-For: 203.0.113.9\r\n";
    for _ in 0..3 {
        let (st, body) = http_post(sv.port, vec![b'c'; BUDGET - HELD + 1], xff).await;
        assert_eq!(st, 503);
        assert_eq!(body, "busy, try again\n");
    }
    assert_eq!(rows(&sv.ctx), 1, "a busy upload stores nothing");
    assert!(!sv
        .ctx
        .bans
        .is_banned("203.0.113.9".parse().unwrap(), now_epoch()));
    wait_held(&sv.ctx, HELD).await;

    // A declared length over the request limit is refused before the body
    // is read, with the answer it had before the budget.
    let (st, body) = http_post(sv.port, vec![b'd'; BUDGET + 1], "").await;
    assert_eq!(st, 413);
    assert_eq!(
        body,
        "Failed to buffer the request body: length limit exceeded"
    );

    // A declared length is not charged. Once the holder is gone, a request
    // that declares the whole budget and sends nothing sits in its body
    // read, and an upload at the cap still fits beside it.
    drop(holder);
    wait_held(&sv.ctx, 0).await;
    let mut idle = connect(sv.port);
    idle.write_all(
        format!("POST / HTTP/1.0\r\nHost: t.local\r\nContent-Length: {BUDGET}\r\n\r\n").as_bytes(),
    )
    .unwrap();
    let max_conns = sv.ctx.config.max_conns;
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while sv.ctx.conn_sem.available_permits() != max_conns - 1 {
        assert!(
            std::time::Instant::now() < deadline,
            "the idle request never started"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(sv.ctx.inflight.held(), 0);
    let (st, reply) = http_post(sv.port, vec![b'e'; CAP as usize], "").await;
    assert_eq!(st, 200, "{reply:?}");
    wait_held(&sv.ctx, 0).await;
    drop(idle);
}

/// A post of the paste form with `len` bytes of body.
fn form_head(len: usize) -> String {
    format!(
        "POST /form HTTP/1.0\r\nHost: t.local\r\nOrigin: https://t.local\r\n\
         Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len}\r\n\r\n"
    )
}

/// `POST /form` reads its body through the same budget as `POST /`.
#[tokio::test(flavor = "multi_thread")]
async fn a_form_post_over_the_budget_is_busy_and_stores_nothing() {
    let form_limit = 3 * CAP as usize + scrip::http::ENVELOPE_ALLOWANCE;
    let sv = serve(|c| {
        at_the_limit(c);
        c.web_form = true;
        // The least `validate` allows with the form on.
        c.max_inflight_bytes = form_limit as u64;
    })
    .await;

    let mut holder = connect(sv.port);
    holder
        .write_all(
            format!("POST / HTTP/1.0\r\nHost: t.local\r\nContent-Length: {BUDGET}\r\n\r\n")
                .as_bytes(),
        )
        .unwrap();
    holder.write_all(&[b'a'; HELD]).unwrap();
    wait_held(&sv.ctx, HELD).await;

    // A text at the cap with every byte sent as %XX: within the route's
    // limit, and more than the budget has left.
    let form = format!("text={}", "%61".repeat(CAP as usize));
    assert!(form.len() > form_limit - HELD && form.len() <= form_limit);
    for _ in 0..3 {
        let (st, body) = http_raw(sv.port, form_head(form.len()), form.clone().into_bytes()).await;
        assert_eq!((st, body.as_str()), (503, "busy, try again\n"));
    }
    assert_eq!(rows(&sv.ctx), 0, "a busy form post stores nothing");
    wait_held(&sv.ctx, HELD).await;

    drop(holder);
    wait_held(&sv.ctx, 0).await;
    let (st, body) = http_raw(sv.port, form_head(form.len()), form.into_bytes()).await;
    assert_eq!(st, 303, "{body:?}");
    assert_eq!(rows(&sv.ctx), 1);
    wait_held(&sv.ctx, 0).await;
}

const FORM: &str = "Content-Type: multipart/form-data; boundary=xyz\r\n";

#[tokio::test(flavor = "multi_thread")]
async fn http_gives_the_bytes_back_on_every_way_out() {
    let sv = serve(|c| {
        c.max_paste_bytes = 100;
        c.rate_burst = 100.0;
    })
    .await;
    let ctx = &sv.ctx;
    let port = sv.port;

    let (st, _) = http_post(port, b"hello".to_vec(), "").await;
    assert_eq!(st, 200, "stored");
    wait_held(ctx, 0).await;

    let (st, body) = http_post(port, vec![b'x'; 101], "").await;
    assert_eq!(
        (st, body.as_str()),
        (413, "paste too large (max 100 bytes)\n")
    );
    wait_held(ctx, 0).await;

    // Over the request limit in chunks, so no declared length stops it
    // early: the frame that crosses the limit does.
    let limit = 100 + scrip::http::ENVELOPE_ALLOWANCE;
    let (st, body) = http_raw(port, CHUNKED_HEAD.into(), chunked(limit + 1)).await;
    assert_eq!(st, 413);
    assert_eq!(
        body,
        "Failed to buffer the request body: length limit exceeded"
    );
    wait_held(ctx, 0).await;

    let (st, _) = http_post(port, Vec::new(), "").await;
    assert_eq!(st, 400, "empty");
    let (st, _) = http_post(port, b"junk".to_vec(), FORM).await;
    assert_eq!(st, 400, "a broken form");
    wait_held(ctx, 0).await;

    // The client leaves in the middle of the body.
    let mut s = connect(port);
    s.write_all(b"POST / HTTP/1.0\r\nHost: t.local\r\nContent-Length: 50\r\n\r\n0123456789")
        .unwrap();
    wait_held(ctx, 10).await;
    drop(s);
    wait_held(ctx, 0).await;

    // A chunk size that does not parse is a read error.
    let mut s = connect(port);
    s.write_all(
        b"POST / HTTP/1.1\r\nHost: t.local\r\nTransfer-Encoding: chunked\r\n\r\n\
          7\r\nsome da\r\n",
    )
    .unwrap();
    wait_held(ctx, 7).await;
    s.write_all(b"zz\r\nta\r\n0\r\n\r\n").unwrap();
    wait_held(ctx, 0).await;
    drop(s);
    assert_eq!(rows(ctx), 1, "only hello was stored");

    let full = serve(|c| c.quota_bytes = 10).await;
    let (st, _) = http_post(full.port, b"hello".to_vec(), "").await;
    assert_eq!(st, 507);
    wait_held(&full.ctx, 0).await;

    let capped = serve(|c| c.max_pastes_per_source = 1).await;
    let (st, _) = http_post(capped.port, b"one".to_vec(), "").await;
    assert_eq!(st, 200);
    let (st, body) = http_post(capped.port, b"two".to_vec(), "").await;
    assert_eq!((st, body.as_str()), (429, scrip::intake::SOURCE_CAPPED_MSG));
    wait_held(&capped.ctx, 0).await;
}

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use axum::body::Body;
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequest, Path, Query, State};
use axum::handler::Handler;
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Form, Router};
use ipnet::IpNet;

use crate::config::LogPastes;
use crate::intake::{
    note_rate_refusal, now_epoch, store_paste, Ctx, PasteOpts, StoreOutcome, SOURCE_CAPPED_MSG,
};
use crate::protocol::EndReason;

/// Bounds header read time at the hyper level (installed in `serve()`).
pub const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Bounds body read + handler time (enforced by `request_deadline`).
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// Bounds a peer that stops reading the response (permit is released at
/// response construction, and hyper has no write timeout of its own, so an
/// unread response would otherwise pin the task/fd/buffer forever).
/// Keep-alive connections die at the cap and clients reconnect.
pub const CONNECTION_MAX_LIFETIME: Duration = Duration::from_secs(120);

/// Lets e2e tests shorten the request deadline without a separate build.
fn request_timeout() -> Duration {
    std::env::var("SCRIP_TEST_REQUEST_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .map(Duration::from_secs)
        .unwrap_or(REQUEST_TIMEOUT)
}

const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'";
/// A worker runs under the policy sent with its own file, not the page's.
/// This one lets the highlight worker load scripts from this origin and
/// nothing else.
const WORKER_CSP: &str = "default-src 'none'; script-src 'self'";
const PERMISSIONS_POLICY: &str = "camera=(), microphone=(), geolocation=()";

const LANDING: &str = include_str!("../assets/index.html");
const SHELL: &str = include_str!("../assets/view.html");
/// Where the shell shows the paste, and `loading…` until view.js has it.
const SHELL_LOADING: &str = r#"<pre><code id="c">loading…</code></pre>"#;
/// What a burn paste's shell has in place of `SHELL_LOADING`.
const BURN_PART: &str = include_str!("../assets/burn.html");
const NOT_FOUND_PAGE: &str = include_str!("../assets/404.html");
const VIEW_JS: &str = include_str!("../assets/view.js");
const LANDING_JS: &str = include_str!("../assets/landing.js");
const LANDING_CSS: &str = include_str!("../assets/landing.css");
const VIEW_CSS: &str = include_str!("../assets/view.css");
const LOG_JS: &str = include_str!("../assets/log.js");
const ANSI_JS: &str = include_str!("../assets/ansi.js");
const CLIENT: &str = include_str!("../client/scrip");

/// How far a request body may run past max_paste_bytes.
pub const ENVELOPE_ALLOWANCE: usize = 4096;

const JS: &str = "application/javascript; charset=utf-8";
const CSS: &str = "text/css; charset=utf-8";

/// Files served immutable under `/assets/<VENDORED_TAG>/`: highlight.js and
/// its themes, the nix grammar, and the worker that runs highlight.js.
#[rustfmt::skip]
const VENDORED: [(&str, &str, &str); 10] = [
    ("hl.js", JS, include_str!("../assets/highlight.min.js")),
    ("nix.js", JS, include_str!("../assets/nix.min.js")),
    ("theme-github-light.css", CSS, include_str!("../assets/theme-github-light.css")),
    ("theme-github-dark.css", CSS, include_str!("../assets/theme-github-dark.css")),
    ("theme-solarized-light.css", CSS, include_str!("../assets/theme-solarized-light.css")),
    ("theme-solarized-dark.css", CSS, include_str!("../assets/theme-solarized-dark.css")),
    ("theme-nord.css", CSS, include_str!("../assets/theme-nord.css")),
    ("theme-catppuccin-latte.css", CSS, include_str!("../assets/theme-catppuccin-latte.css")),
    ("theme-catppuccin-mocha.css", CSS, include_str!("../assets/theme-catppuccin-mocha.css")),
    ("hlworker.js", JS, include_str!("../assets/hlworker.js")),
];

/// Hash of every vendored file. Swapping any of them moves all their URLs,
/// so a browser holding last year's copy under `immutable` never reuses it.
/// The worker's policy is hashed as well, because a cached worker keeps the
/// policy it was first served with.
pub static VENDORED_TAG: LazyLock<String> = LazyLock::new(|| {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    for (_, _, body) in VENDORED {
        // Lengths too, so bytes moving between neighbours still change it.
        h.update((body.len() as u64).to_le_bytes());
        h.update(body);
    }
    h.update(WORKER_CSP);
    h.finalize()[..8]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
});

static SHELL_PAGE: LazyLock<String> =
    LazyLock::new(|| SHELL.replace("{vendored}", &format!("/assets/{}", *VENDORED_TAG)));

/// The shell of a burn paste before its one read: `data-burn` on the body,
/// and the warning, a button that view.js shows and a noscript form in
/// place of `loading…`. view.js fetches nothing on this page until the
/// button is clicked. `view` fills in `{slug}`.
static BURN_SHELL_PAGE: LazyLock<String> = LazyLock::new(|| {
    let page = SHELL_PAGE
        .replacen("<body>", "<body data-burn>", 1)
        .replacen(SHELL_LOADING, BURN_PART.trim_end(), 1);
    // Without data-burn, view.js would fetch /raw as the page loads and so
    // delete the paste. Without the burn part, nothing could read it.
    assert!(page.contains("<body data-burn>") && page.contains(BURN_PART.trim_end()));
    page
});

pub fn router(ctx: Arc<Ctx>) -> Router {
    // `create` reads its own body through `read_body`, which holds it to the
    // same limit and charges the upload budget; the layer stays for any
    // route that extracts a body the axum way. Such a route charges
    // nothing, so a route that takes a paste must use `read_body` too.
    let max = request_limit(&ctx.config);
    Router::new()
        .route("/", get(landing).post(create))
        .route("/healthz", get(|| async { "" }))
        .route("/assets/{file}", get(asset))
        .route("/assets/{tag}/{file}", get(vendored))
        // POST is what the button on a burn paste's page sends, by fetch or
        // by its noscript form: crawlers and mail scanners follow links, but
        // never submit forms.
        .route("/raw/{slug}", get(raw).post(raw))
        .route("/{slug}", get(view).delete(delete_paste))
        // The form needs a route of its own. GET, HEAD and DELETE of /form
        // still go where /{slug} sends them, with `form` as the slug.
        .route(
            "/form",
            get(view_form_slug)
                .delete(delete_form_slug)
                .post(web_form.layer(DefaultBodyLimit::max(form_request_limit(&ctx.config)))),
        )
        .layer(DefaultBodyLimit::max(max))
        .layer(middleware::from_fn(request_deadline))
        .layer(middleware::from_fn_with_state(ctx.clone(), conn_permit))
        // Apply headers outside the other middleware so its 503 and 504
        // responses receive them too.
        .layer(middleware::from_fn(security_headers))
        .with_state(ctx)
}

/// axum::serve builds hyper with no Timer, which silently disables
/// header_read_timeout. This loop installs one.
///
/// HTTP/1.1 only. hyper-util's `auto` builder sniffs for an h2c preface even
/// under `http1_only()` ("Does not do anything if used with
/// serve_connection_with_upgrades", still true in 0.1.20), and hyper's H2
/// path has no header_read_timeout of its own. Built off `http1::Builder`
/// instead, a preface is just a bad request line.
pub fn serve(
    listener: tokio::net::TcpListener,
    ctx: Arc<Ctx>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let app = router(ctx);
    tokio::spawn(async move {
        let mut set: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
        loop {
            // Reap finished connection tasks each iteration so the set
            // doesn't grow unboundedly on a long-lived server.
            while set.try_join_next().is_some() {}
            tokio::select! {
                _ = shutdown.changed() => break,
                r = listener.accept() => {
                    let Ok((stream, peer)) = r else {
                        tracing::error!("http accept: {}", r.unwrap_err());
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    };
                    let app = app.clone();
                    let mut rx = shutdown.clone();
                    set.spawn(async move {
                        let service = hyper_util::service::TowerToHyperService::new(app);
                        // ConnectInfo comes from the make-service in axum::serve;
                        // here the request extension is installed by hand.
                        let service = hyper::service::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
                            req.extensions_mut()
                                .insert(ConnectInfo(peer));
                            let svc = service.clone();
                            async move { hyper::service::Service::call(&svc, req).await }
                        });
                        let mut builder = hyper::server::conn::http1::Builder::new();
                        builder
                            .timer(hyper_util::rt::TokioTimer::new())
                            .header_read_timeout(HEADER_READ_TIMEOUT);
                        let conn = builder
                            .serve_connection(hyper_util::rt::TokioIo::new(stream), service);
                        tokio::pin!(conn);
                        tokio::select! {
                            _ = conn.as_mut() => {}
                            _ = rx.changed() => {
                                conn.as_mut().graceful_shutdown();
                                let _ = conn.as_mut().await;
                            }
                            _ = tokio::time::sleep(CONNECTION_MAX_LIFETIME) => {
                                // Mid-response, graceful_shutdown only turns
                                // off keep-alive: a peer that stopped reading
                                // would stall this await forever. Same 10s
                                // cap as the shutdown drain.
                                conn.as_mut().graceful_shutdown();
                                let _ = tokio::time::timeout(Duration::from_secs(10), conn.as_mut()).await;
                            }
                        }
                    });
                }
            }
        }
        // 10s cap: after graceful_shutdown a peer that stops reading would
        // stall the join forever.
        let _ = tokio::time::timeout(Duration::from_secs(10), async {
            while set.join_next().await.is_some() {}
        })
        .await;
    })
}

/// Set by `landing` on its page while `web_form` is on.
#[derive(Clone, Copy)]
struct FormPage;

/// Adds nosniff and no-referrer to every response. Encrypted paste URLs
/// contain key material, so they must not be sent in Referer headers.
///
/// The landing page with the form gets `same-origin` instead. Under
/// no-referrer a browser posts the form with `Origin: null`, which `web_form`
/// refuses. That page's URL holds no key, and `same-origin` sends nothing to
/// other hosts.
async fn security_headers(req: axum::extract::Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let policy = if res.extensions().get::<FormPage>().is_some() {
        "same-origin"
    } else {
        "no-referrer"
    };
    let h = res.headers_mut();
    h.insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    h.insert(header::REFERRER_POLICY, policy.parse().unwrap());
    res
}

/// Bounds body read + handler. Slow-header attacks are cut earlier by the
/// hyper-level header_read_timeout in serve().
async fn request_deadline(req: axum::extract::Request, next: Next) -> Response {
    match tokio::time::timeout(request_timeout(), next.run(req)).await {
        Ok(res) => res,
        Err(_) => text(StatusCode::GATEWAY_TIMEOUT, "request timed out\n".into()),
    }
}

/// The global connection semaphore bounds both listeners. Outermost
/// layer so the permit spans the whole request, including the body read.
///
/// Enforces the shared per-source cap so slow HTTP requests from one source
/// cannot exhaust the pool for TCP uploads. Uses `client_ip` to tell apart
/// clients behind a trusted proxy. A source that still resolves to loopback
/// is exempt; otherwise a missing X-Forwarded-For would cap the entire site
/// at one source's allowance.
async fn conn_permit(
    State(ctx): State<Arc<Ctx>>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    let busy = |msg: &str| text(StatusCode::SERVICE_UNAVAILABLE, msg.into());
    let Ok(_permit) = ctx.conn_sem.clone().try_acquire_owned() else {
        return busy("server busy\n");
    };
    let _source = match req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| client_ip(ci.0.ip(), req.headers(), &ctx.trusted_proxies))
    {
        Some(ip) if !ip.is_loopback() => match crate::intake::try_source(&ctx, ip) {
            Some(guard) => Some(guard),
            None => return busy("too many connections from your network\n"),
        },
        _ => None,
    };
    next.run(req).await
}

fn html(status: StatusCode, body: impl Into<Body>) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::CONTENT_SECURITY_POLICY, CSP)
        // frame-ancestors again, for anything old enough to ignore CSP
        .header(header::X_FRAME_OPTIONS, "DENY")
        // The viewer needs none of these, so a script that gets past the CSP
        // shouldn't be able to prompt for them either.
        .header("permissions-policy", PERMISSIONS_POLICY)
        .body(body.into())
        .unwrap()
}

/// Host part of base_url, for the netcat line on the landing page.
fn base_host(base_url: &str) -> &str {
    let authority = base_url
        .split_once("://")
        .map_or(base_url, |(_, rest)| rest)
        .split('/')
        .next()
        .unwrap_or(base_url);
    // A bracketed IPv6 literal is full of colons; only a port can follow the ].
    if let Some(end) = authority.find(']') {
        return &authority[..=end];
    }
    authority.rsplit_once(':').map_or(authority, |(h, _)| h)
}

fn text(status: StatusCode, body: String) -> Response {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from(body))
        .unwrap()
}

/// Whether any `Accept` line names `application/json` as one of its media
/// types. Parameters and surrounding spaces are ignored; wildcards do not
/// count, so curl's default `*/*` still gets the plain reply.
fn accepts_json(headers: &HeaderMap) -> bool {
    headers.get_all(header::ACCEPT).iter().any(|value| {
        std::str::from_utf8(value.as_bytes()).is_ok_and(|line| {
            line.split(',').any(|entry| {
                entry
                    .split(';')
                    .next()
                    .unwrap_or(entry)
                    .trim()
                    .eq_ignore_ascii_case("application/json")
            })
        })
    })
}

/// Escape a string for a JSON value. Only quotes, backslashes and bytes
/// below 0x20 change; everything else passes through as UTF-8.
fn json_string(s: &str) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Vendored files under their content tag: safe to cache forever.
fn asset_response(mime: &'static str, body: &'static str) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime)
        .header(header::CACHE_CONTROL, "public, max-age=31536000, immutable")
        .body(Body::from(body))
        .unwrap()
}

/// Content hash for cache validation. App assets keep their URLs across
/// releases, so browsers need a validator that changes with the file.
fn etag_for(body: &'static str) -> String {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    body.hash(&mut h);
    format!("\"{:016x}\"", h.finish())
}

/// Requires revalidation for app assets and supplies an ETag. This keeps
/// view.js and view.html in sync across releases without downloading
/// unchanged files again.
fn mutable_asset_response(mime: &'static str, body: &'static str, headers: &HeaderMap) -> Response {
    let etag = etag_for(body);
    if headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(',').any(|t| t.trim() == etag))
    {
        return Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(header::CACHE_CONTROL, "no-cache")
            .header(header::ETAG, &etag)
            .body(Body::empty())
            .unwrap();
    }
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime)
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::ETAG, &etag)
        .body(Body::from(body))
        .unwrap()
}

pub fn valid_slug(s: &str) -> bool {
    // Legacy plain slugs up to 16 chars, or exactly an encryption token.
    // The stored 64-hex id of an encrypted row is longer than both, so
    // ciphertext can never be addressed by id from a URL.
    ((1..=16).contains(&s.len()) || s.len() == crate::crypto::TOKEN_LEN)
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// What the database knows this URL path segment as: a token-length
/// segment is an encryption token, keyed by its hash; everything else is
/// the slug itself.
fn db_slug(slug: &str) -> String {
    if slug.len() == crate::crypto::TOKEN_LEN {
        crate::crypto::token_id(slug)
    } else {
        slug.to_string()
    }
}

/// For a token-length slug the fetched body is sealed and must be opened
/// with the URL token before it leaves the server. None means tampering or
/// corruption, never a wrong token (that hashes to a different id and
/// misses the lookup), so callers answer 500, not 404.
fn unsealed(slug: &str, body: Vec<u8>) -> Option<Vec<u8>> {
    if slug.len() != crate::crypto::TOKEN_LEN {
        return Some(body);
    }
    let plain = crate::crypto::open(slug, &body);
    if plain.is_none() {
        tracing::error!("a stored ciphertext failed to open: database corruption?");
    }
    plain
}

/// How many X-Forwarded-For entries `client_ip` walks before it gives up.
const MAX_FORWARDED_HOPS: usize = 32;

/// Who sent the request. X-Forwarded-For is read only when the peer is in a
/// `trusted` network, and then from the right: the last header line first
/// (HAProxy/Traefik append a new line rather than editing the client's) and
/// the last entry of a line first. A trusted entry that is not loopback is a
/// proxy of ours and is passed over. The first entry that is loopback or not
/// trusted is the client. Every entry to its left was written by someone we
/// do not trust, so it is never read.
///
/// A loopback entry ends the walk whatever `trusted` says. All it tells us is
/// that something on this host reached the proxy, and that may be a relay
/// that writes no header of its own (sslh, stunnel, a Tor onion service, an
/// SSH tunnel). Walking past it would believe whatever the relay's client
/// wrote. Such clients count as one loopback source instead, as they did
/// before `trusted` existed.
///
/// An entry that does not parse, a walk longer than `MAX_FORWARDED_HOPS`, or
/// a chain of nothing but trusted hops off loopback gives the peer, never a
/// partly read value.
///
/// Peer and entries are canonicalized: an IPv4-mapped ::ffff:a.b.c.d must
/// come out as its v4 address so v4 networks, bans and the loopback test
/// match it and it keys as itself, not as ::/64. `trusted` must hold mapped
/// networks in their v4 form too, as `Config::trusted_nets` returns them.
pub fn client_ip(peer: IpAddr, headers: &HeaderMap, trusted: &[IpNet]) -> IpAddr {
    let is_trusted = |ip: &IpAddr| trusted.iter().any(|n| n.contains(ip));
    let peer = peer.to_canonical();
    if !is_trusted(&peer) {
        return peer;
    }
    let mut walked = 0;
    for line in headers.get_all("x-forwarded-for").iter().rev() {
        // Split the raw bytes: a byte outside visible ASCII then only spoils
        // the entry that holds it, and only if the walk reaches that entry.
        for entry in line.as_bytes().rsplit(|&b| b == b',') {
            walked += 1;
            if walked > MAX_FORWARDED_HOPS {
                return peer;
            }
            let Some(ip) = std::str::from_utf8(entry.trim_ascii())
                .ok()
                .and_then(|e| e.parse::<IpAddr>().ok())
            else {
                return peer;
            };
            let ip = ip.to_canonical();
            if ip.is_loopback() || !is_trusted(&ip) {
                return ip;
            }
        }
    }
    peer
}

/// Trims a float for display: 6.0 reads as "6", 6.5 stays "6.5".
fn human_rate(n: f64) -> String {
    if (n - n.round()).abs() < f64::EPSILON {
        format!("{}", n.round() as i64)
    } else {
        format!("{n}")
    }
}

async fn landing(State(ctx): State<Arc<Ctx>>) -> Response {
    let c = &ctx.config;
    // The address is split here and joined by the client, so the page never
    // carries it as one harvestable string. An unset contact leaves both
    // halves empty and landing.js drops the control.
    let (user, domain) = c
        .contact_email
        .as_deref()
        .and_then(|a| a.split_once('@'))
        .unwrap_or(("", ""));
    let tcp_port = c
        .public_tcp_port
        .or_else(|| c.listen_tcp.first().map(SocketAddr::port))
        .unwrap_or_default();
    // The install line puts base_url into a shell command, so the client's
    // part of the page needs a base_url that cannot end a shell word. Over
    // plain HTTP, anyone on the way can change the script it fetches.
    let page = part(
        LANDING,
        "client",
        crate::config::base_url_is_shell_safe(&c.base_url),
    );
    let page = part(&page, "web-form", c.web_form);
    let page = part(&page, "plain-http", c.base_url.starts_with("http://"));
    let mut res = html(
        StatusCode::OK,
        page.replace("{base_url}", &c.base_url)
            .replace("{host}", base_host(&c.base_url))
            .replace("{tcp_port}", &tcp_port.to_string())
            .replace("{idle_timeout_secs}", &c.idle_timeout_secs.to_string())
            .replace(
                "{max_paste_size}",
                &crate::cli_util::human_bytes(c.max_paste_bytes),
            )
            .replace("{retention_days}", &c.retention_days.to_string())
            .replace("{rate_per_minute}", &human_rate(c.rate_per_minute))
            .replace(
                "{max_conns_per_source}",
                &c.max_conns_per_source.to_string(),
            )
            .replace(
                "{encrypt_at_rest}",
                if c.encrypt_at_rest { "on" } else { "off" },
            )
            .replace(
                "{enc_tone}",
                if c.encrypt_at_rest { "good" } else { "warn" },
            )
            .replace(
                "{log_tone}",
                match c.log_mode() {
                    crate::config::LogPastes::Off => "good",
                    _ => "warn",
                },
            )
            .replace(
                "{log_pastes}",
                match c.log_mode() {
                    crate::config::LogPastes::Off => "off",
                    crate::config::LogPastes::Url => "url only",
                    crate::config::LogPastes::Full => "full",
                },
            )
            .replace("{contact_user}", user)
            .replace("{contact_domain}", domain),
    );
    if c.web_form {
        res.extensions_mut().insert(FormPage);
    }
    res
}

/// `page` with the part between the markers `<!--name-->` and
/// `<!--/name-->`, or without it, and without the markers either way. In
/// index.html each marker ends a line, so a part that is cut leaves no
/// empty line.
fn part(page: &str, name: &str, keep: bool) -> String {
    let (open, close) = (format!("<!--{name}-->"), format!("<!--/{name}-->"));
    let Some((before, rest)) = page.split_once(&open) else {
        return page.to_string();
    };
    let Some((inner, after)) = rest.split_once(&close) else {
        return page.to_string();
    };
    format!("{before}{}{after}", if keep { inner } else { "" })
}

/// The command line client with this instance's address as its default
/// server. The address goes between single quotes in a shell script, so it
/// is written only when `base_url_is_shell_safe` rules out every character
/// that could end them. An instance left at `DEFAULT_BASE_URL` writes none
/// either.
fn client_script(base_url: &str) -> String {
    if base_url == crate::config::DEFAULT_BASE_URL
        || !crate::config::base_url_is_shell_safe(base_url)
    {
        return CLIENT.to_string();
    }
    CLIENT.replacen(
        "\ndefault_url=''\n",
        &format!("\ndefault_url='{base_url}'\n"),
        1,
    )
}

/// Checks bans on first-party assets. Asset requests do not spend read
/// tokens: a viewer can fetch up to eight, which would quickly exhaust the
/// allowance for readers behind one NAT.
async fn asset(
    State(ctx): State<Arc<Ctx>>,
    Path(file): Path<String>,
    headers: HeaderMap,
    _gate: BanGate,
) -> Response {
    match file.as_str() {
        "view.js" => mutable_asset_response(JS, VIEW_JS, &headers),
        "view.css" => mutable_asset_response(CSS, VIEW_CSS, &headers),
        "landing.js" => mutable_asset_response(JS, LANDING_JS, &headers),
        "landing.css" => mutable_asset_response(CSS, LANDING_CSS, &headers),
        "log.js" => mutable_asset_response(JS, LOG_JS, &headers),
        "ansi.js" => mutable_asset_response(JS, ANSI_JS, &headers),
        "scrip" => text(StatusCode::OK, client_script(&ctx.config.base_url)),
        _ => text(StatusCode::NOT_FOUND, "not found\n".into()),
    }
}

/// Vendored files, including the 124 KB highlight.js bundle, ban-checked
/// like `asset`. Only the current tag answers: serving today's bytes under
/// another tag would pin them in a browser cache for a year under a URL
/// that promised different ones.
async fn vendored(Path((tag, file)): Path<(String, String)>, _gate: BanGate) -> Response {
    match VENDORED.iter().find(|(name, _, _)| *name == file) {
        Some((name, mime, body)) if tag == *VENDORED_TAG => {
            let mut res = asset_response(mime, body);
            if *name == "hlworker.js" {
                res.headers_mut().insert(
                    header::CONTENT_SECURITY_POLICY,
                    header::HeaderValue::from_static(WORKER_CSP),
                );
            }
            res
        }
        _ => text(StatusCode::NOT_FOUND, "not found\n".into()),
    }
}

async fn view(State(ctx): State<Arc<Ctx>>, Path(slug): Path<String>, _gate: ReadGate) -> Response {
    if !valid_slug(&slug) {
        return html(StatusCode::NOT_FOUND, NOT_FOUND_PAGE);
    }
    let st = ctx.store.clone();
    let s = db_slug(&slug);
    match tokio::task::spawn_blocking(move || st.burn_status(&s)).await {
        // The shell fetches /raw as it loads, which would consume a burn
        // paste just by opening the page, or by a chat link preview. Burn
        // rows get the copy that waits for a click instead. The slug passed
        // valid_slug above, so it is safe in the form's action.
        Ok(Ok(Some(true))) => html(StatusCode::OK, BURN_SHELL_PAGE.replace("{slug}", &slug)),
        Ok(Ok(Some(false))) => html(StatusCode::OK, SHELL_PAGE.as_str()),
        Ok(Ok(None)) => html(StatusCode::NOT_FOUND, NOT_FOUND_PAGE),
        _ => text(StatusCode::INTERNAL_SERVER_ERROR, "internal error\n".into()),
    }
}

/// `ended` other than EOF adds `X-Scrip-Incomplete` with the timer that
/// ended the upload; the viewer shows a notice for it. A GET or POST passes
/// the row's expiry for `X-Scrip-Expires`, in Unix seconds, `burned` on the
/// read that consumed a burn paste adds `X-Scrip-Burn: 1`, and the row's
/// language adds `X-Scrip-Lang`. HEAD passes none of them.
fn raw_response(
    body: Vec<u8>,
    ended: EndReason,
    expires_at: Option<i64>,
    burned: bool,
    lang: Option<&'static str>,
) -> Response {
    let mut b = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store");
    match ended {
        EndReason::Eof => {}
        EndReason::IdleTimeout => b = b.header("x-scrip-incomplete", "idle"),
        EndReason::TotalDeadline => b = b.header("x-scrip-incomplete", "deadline"),
    }
    if let Some(t) = expires_at {
        b = b.header("x-scrip-expires", t);
    }
    if burned {
        b = b.header("x-scrip-burn", "1");
    }
    if let Some(l) = lang {
        b = b.header("x-scrip-lang", l);
    }
    b.body(Body::from(body)).unwrap()
}

async fn raw(
    State(ctx): State<Arc<Ctx>>,
    Path(slug): Path<String>,
    method: axum::http::Method,
    _gate: ReadGate,
) -> Response {
    if !valid_slug(&slug) {
        return text(StatusCode::NOT_FOUND, "not found\n".into());
    }
    // axum's get() also answers HEAD, and hyper strips the body from a HEAD
    // response, so a HEAD probe (curl -I, link checkers) reaching the claim
    // below would destroy a burn paste with the content delivered to no one.
    // HEAD gets an existence answer instead, never the claim. Content-Length
    // is 0 rather than the body size; a probe that needs the size can GET.
    if method == axum::http::Method::HEAD {
        let st = ctx.store.clone();
        let id = db_slug(&slug);
        return match tokio::task::spawn_blocking(move || st.burn_status(&id)).await {
            Ok(Ok(Some(_))) => raw_response(Vec::new(), EndReason::Eof, None, false, None),
            Ok(Ok(None)) => text(StatusCode::NOT_FOUND, "not found\n".into()),
            _ => text(StatusCode::INTERNAL_SERVER_ERROR, "internal error\n".into()),
        };
    }
    // Burn rows first: an atomic claim that only ever succeeds once. Normal
    // rows fall through to the plain read below.
    let st = ctx.store.clone();
    let id = db_slug(&slug);
    match tokio::task::spawn_blocking(move || st.claim_burn_stored(&id)).await {
        Ok(Ok(Some(p))) => {
            return match unsealed(&slug, p.body) {
                Some(plain) => raw_response(plain, p.ended, Some(p.expires_at), true, p.lang),
                None => text(StatusCode::INTERNAL_SERVER_ERROR, "internal error\n".into()),
            }
        }
        Ok(Ok(None)) => {}
        _ => return text(StatusCode::INTERNAL_SERVER_ERROR, "internal error\n".into()),
    }
    let st = ctx.store.clone();
    let id = db_slug(&slug);
    match tokio::task::spawn_blocking(move || st.get_stored(&id)).await {
        Ok(Ok(Some(p))) => match unsealed(&slug, p.body) {
            Some(plain) => raw_response(plain, p.ended, Some(p.expires_at), false, p.lang),
            None => text(StatusCode::INTERNAL_SERVER_ERROR, "internal error\n".into()),
        },
        Ok(Ok(None)) => text(StatusCode::NOT_FOUND, "not found\n".into()),
        _ => text(StatusCode::INTERNAL_SERVER_ERROR, "internal error\n".into()),
    }
}

/// Runs ban and rate policy before the body is ever collected, so the order
/// (ban, rate, size) holds for oversized uploads too. `DefaultBodyLimit`
/// would otherwise 413 an oversized body before a banned or rate-limited
/// client's policy check ever ran.
struct PolicyGate;

/// Ban + rate policy for the read paths (view, raw, assets): a banned
/// source must not keep reading, and the 41-bit slug space must not be a
/// free unthrottled 200/404 oracle. Uses the generous read-tier limiter so
/// browsing never competes with paste creation for tokens. /healthz stays
/// ungated so monitoring works from anywhere.
struct ReadGate;

/// Ban policy for `/assets/*`; asset fetches do not spend read tokens.
struct BanGate;

/// Who the request is from, once `client_ip` has read X-Forwarded-For with
/// the trusted proxy list. None means the ConnectInfo extension is missing,
/// which is a bug in `serve()`, not something a client can cause.
fn caller_ip(parts: &axum::http::request::Parts, ctx: &Ctx) -> Option<IpAddr> {
    parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| client_ip(ci.0.ip(), &parts.headers, &ctx.trusted_proxies))
}

/// Ban check alone, for the static assets: a banned source must not keep
/// pulling them, but an asset fetch must not spend a rate token (see
/// `asset`). `Some` is the rejection to send; `None` means carry on.
fn run_ban_gate(parts: &axum::http::request::Parts, ctx: &Arc<Ctx>) -> Option<Response> {
    let Some(ip) = caller_ip(parts, ctx) else {
        return Some(text(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal error\n".into(),
        ));
    };
    ctx.bans
        .is_banned(ip, now_epoch())
        .then(|| text(StatusCode::FORBIDDEN, "forbidden\n".into()))
}

/// Shared ban + rate check for both gates; `limiter` picks the tier.
/// Refusals feed the same auto-ban tracker either way, so sustained probing
/// escalates into a real ban. Same convention as `run_ban_gate`: `Some` is
/// the rejection to send, `None` means carry on.
async fn run_gate(
    parts: &mut axum::http::request::Parts,
    ctx: &Arc<Ctx>,
    limiter: &crate::policy::RateLimiter,
) -> Option<Response> {
    if let Some(rejection) = run_ban_gate(parts, ctx) {
        return Some(rejection);
    }
    let Some(ip) = caller_ip(parts, ctx) else {
        return Some(text(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal error\n".into(),
        ));
    };
    let admit = limiter.try_acquire(ip, std::time::Instant::now());
    if admit.refused() {
        note_rate_refusal(ctx, ip, admit).await;
        return Some(text(
            StatusCode::TOO_MANY_REQUESTS,
            "rate limited, try again later\n".into(),
        ));
    }
    None
}

impl axum::extract::FromRequestParts<Arc<Ctx>> for PolicyGate {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        ctx: &Arc<Ctx>,
    ) -> Result<Self, Self::Rejection> {
        match run_gate(parts, ctx, &ctx.limiter).await {
            Some(rejection) => Err(rejection),
            None => Ok(PolicyGate),
        }
    }
}

impl axum::extract::FromRequestParts<Arc<Ctx>> for ReadGate {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        ctx: &Arc<Ctx>,
    ) -> Result<Self, Self::Rejection> {
        match run_gate(parts, ctx, &ctx.read_limiter).await {
            Some(rejection) => Err(rejection),
            None => Ok(ReadGate),
        }
    }
}

impl axum::extract::FromRequestParts<Arc<Ctx>> for BanGate {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        ctx: &Arc<Ctx>,
    ) -> Result<Self, Self::Rejection> {
        match run_ban_gate(parts, ctx) {
            Some(rejection) => Err(rejection),
            None => Ok(BanGate),
        }
    }
}

/// "90" = seconds; s/m/h/d suffixes scale. None on anything else, and the
/// caller answers 400: a typo must not silently become the default TTL.
fn parse_ttl(s: &str) -> Option<i64> {
    // A bare number is seconds; everything else is the CLI's own grammar,
    // rather than a second copy of it that can drift.
    s.parse::<i64>()
        .ok()
        .filter(|n| *n > 0)
        .or_else(|| crate::cli_util::parse_duration_secs(s).ok())
}

/// Per-paste options on the HTTP door. Unknown query keys are ignored, so a
/// key meant for another route cannot break a paste; known keys with bad
/// values are 400s.
#[derive(serde::Deserialize, Default)]
struct CreateParams {
    ttl: Option<String>,
    burn: Option<String>,
    lang: Option<String>,
}

/// A `ttl` value: none keeps the configured retention. The error is the
/// line of the 400 for a value that `parse_ttl` refuses.
fn ttl_option(value: Option<&str>) -> Result<Option<i64>, &'static str> {
    value
        .map(|v| parse_ttl(v).ok_or("bad ttl: use e.g. 90, 10m, 2h, 7d\n"))
        .transpose()
}

/// A `burn` value: empty, `1` or `true` burn, none, `0` or `false` do not.
/// The error is the line of the 400 for anything else.
fn burn_option(value: Option<&str>) -> Result<bool, &'static str> {
    match value {
        None | Some("0") | Some("false") => Ok(false),
        Some("") | Some("1") | Some("true") => Ok(true),
        Some(_) => Err("bad burn value: use burn=1\n"),
    }
}

/// The most a request body may hold: room for a multipart envelope around
/// a file right at the cap. `create` holds the paste itself to
/// max_paste_bytes.
fn request_limit(config: &crate::config::Config) -> usize {
    usize::try_from(config.max_paste_bytes)
        .unwrap_or(usize::MAX)
        .saturating_add(ENVELOPE_ALLOWANCE)
}

/// The most a body to `POST /form` may hold. URL encoding writes a byte of
/// text as up to three (`%0A`), so three times max_paste_bytes, plus the
/// allowance of `request_limit` for the rest of the form. `web_form` holds
/// the text itself to max_paste_bytes.
pub(crate) fn form_request_limit(config: &crate::config::Config) -> usize {
    usize::try_from(config.max_paste_bytes)
        .unwrap_or(usize::MAX)
        .saturating_mul(3)
        .saturating_add(ENVELOPE_ALLOWANCE)
}

/// Why `read_body` stopped short.
enum BodyRead {
    /// Declared or sent past the request limit.
    TooLarge,
    /// The upload budget refused a frame.
    Busy,
    /// The body broke off, the client left, or hyper refused it.
    Failed(String),
}

impl BodyRead {
    /// The answer to a request whose body `read_body` did not finish.
    fn refusal(self, ctx: &Ctx) -> Response {
        match self {
            BodyRead::TooLarge => text(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Failed to buffer the request body: length limit exceeded".into(),
            ),
            // No strike toward an auto-ban: the server is full, not abused.
            BodyRead::Busy => {
                crate::intake::warn_budget_full(ctx);
                text(StatusCode::SERVICE_UNAVAILABLE, "busy, try again\n".into())
            }
            BodyRead::Failed(e) => text(
                StatusCode::BAD_REQUEST,
                format!("Failed to buffer the request body: {e}"),
            ),
        }
    }
}

/// Reads the body into one buffer, frame by frame. A declared length over
/// `limit` is refused before the first read. Every frame passes the size
/// check and then `budget` before it is kept; a declared length is never
/// charged, only the bytes that arrive.
async fn read_body(
    mut body: Body,
    limit: usize,
    budget: &mut crate::intake::BudgetGuard,
) -> Result<Vec<u8>, BodyRead> {
    use axum::body::HttpBody;
    if body.size_hint().lower() > limit as u64 {
        return Err(BodyRead::TooLarge);
    }
    let mut data = Vec::new();
    while let Some(frame) =
        std::future::poll_fn(|cx| std::pin::Pin::new(&mut body).poll_frame(cx)).await
    {
        let frame = frame.map_err(|e| BodyRead::Failed(e.to_string()))?;
        let Ok(chunk) = frame.into_data() else {
            continue; // trailers carry no paste
        };
        if data.len() + chunk.len() > limit {
            return Err(BodyRead::TooLarge);
        }
        if !budget.take(chunk.len()) {
            return Err(BodyRead::Busy);
        }
        data.extend_from_slice(&chunk);
    }
    Ok(data)
}

/// Where `inner`, a slice borrowed from `outer`, sits in it.
fn subslice_range(outer: &[u8], inner: &[u8]) -> std::ops::Range<usize> {
    let start = (inner.as_ptr() as usize) - (outer.as_ptr() as usize);
    assert!(start + inner.len() <= outer.len(), "not a subslice");
    start..start + inner.len()
}

async fn create(
    State(ctx): State<Arc<Ctx>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    // The gate must run before Query: extractors run in declaration order,
    // and a query string that serde rejects (a duplicated ?ttl, say) would
    // otherwise answer 400 before the ban and rate checks ever ran.
    _gate: PolicyGate,
    Query(params): Query<CreateParams>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    // Ban + rate already ran in PolicyGate, before the body was collected.
    let ip = client_ip(peer.ip(), &headers, &ctx.trusted_proxies);
    // Holds the bytes of this upload until `store_paste` returns. A 504
    // from `request_deadline` drops it with the rest of this future.
    let mut budget = ctx.inflight.guard();
    let mut body = match read_body(body, request_limit(&ctx.config), &mut budget).await {
        Ok(b) => b,
        Err(e) => return e.refusal(&ctx),
    };
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .map(|v| v.as_bytes())
        .unwrap_or_default();
    // `curl -F file=@x`: the paste is the file, not the form around it. It
    // is cut out of the same buffer, so the body is never held twice. Of the
    // part's filename only a language name from `lang::NAMES` is kept.
    let mut form_lang = None;
    if crate::multipart::is_form_data(content_type) {
        let part = match crate::multipart::parse(content_type, &body) {
            Ok(part) => {
                form_lang = part.filename.and_then(crate::lang::from_filename);
                subslice_range(&body, part.data)
            }
            Err(e) => return text(StatusCode::BAD_REQUEST, format!("{e}\n")),
        };
        body.truncate(part.end);
        body.drain(..part.start);
    }
    let cap = ctx.config.max_paste_bytes;
    if body.len() as u64 > cap {
        return text(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("paste too large (max {cap} bytes)\n"),
        );
    }
    if body.is_empty() {
        return text(StatusCode::BAD_REQUEST, "empty paste\n".into());
    }
    let ttl_secs = match ttl_option(params.ttl.as_deref()) {
        Ok(t) => t,
        Err(line) => return text(StatusCode::BAD_REQUEST, line.into()),
    };
    let burn = match burn_option(params.burn.as_deref()) {
        Ok(b) => b,
        Err(line) => return text(StatusCode::BAD_REQUEST, line.into()),
    };
    // ?lang= is checked; a filename is only a hint, and one that names no
    // language is not an error. The answer never repeats what was sent.
    let lang = match params.lang.as_deref() {
        Some(v) => match crate::lang::named(v) {
            Some(l) => Some(l),
            None => {
                return text(
                    StatusCode::BAD_REQUEST,
                    "bad lang: use a language name such as rust, python or plain\n".into(),
                )
            }
        },
        None => headers
            .get("x-filename")
            .and_then(|v| crate::lang::from_filename(v.as_bytes()))
            .or(form_lang),
    };
    let opts = PasteOpts {
        ttl_secs,
        burn,
        lang,
        ..Default::default()
    };
    let stored = store_paste(&ctx, ip, Arc::new(body), opts).await;
    drop(budget);
    match stored {
        StoreOutcome::Stored {
            slug,
            delete_token,
            expires_at,
        } => {
            let url = format!("{}/{}", ctx.config.base_url, slug);
            if accepts_json(&headers) {
                let raw_url = format!("{}/raw/{}", ctx.config.base_url, slug);
                let body = format!(
                    "{{\"url\":\"{}\",\"raw_url\":\"{}\",\"delete_token\":\"{}\",\"expires_at\":{}}}\n",
                    json_string(&url),
                    json_string(&raw_url),
                    json_string(&delete_token),
                    expires_at
                );
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::CACHE_CONTROL, "no-store")
                    .header("x-delete-token", delete_token)
                    .body(Body::from(body))
                    .unwrap()
            } else {
                Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                    .header("x-delete-token", delete_token)
                    .body(Body::from(format!("{url}\n")))
                    .unwrap()
            }
        }
        StoreOutcome::QuotaFull => text(StatusCode::INSUFFICIENT_STORAGE, "storage full\n".into()),
        StoreOutcome::SourceCapped => text(StatusCode::TOO_MANY_REQUESTS, SOURCE_CAPPED_MSG.into()),
        StoreOutcome::Error => text(StatusCode::INTERNAL_SERVER_ERROR, "internal error\n".into()),
    }
}

/// DELETE /{slug} with the X-Delete-Token handed out at creation. One SQL
/// statement decides: a wrong token and a missing paste are the same 404,
/// which tells a prober nothing GET does not already tell them.
async fn delete_paste(
    State(ctx): State<Arc<Ctx>>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    _gate: PolicyGate,
) -> Response {
    if !valid_slug(&slug) {
        return text(StatusCode::NOT_FOUND, "not found\n".into());
    }
    let Some(token) = headers.get("x-delete-token").and_then(|v| v.to_str().ok()) else {
        return text(
            StatusCode::BAD_REQUEST,
            "missing X-Delete-Token header\n".into(),
        );
    };
    let hash = {
        use sha2::Digest;
        sha2::Sha256::digest(token.as_bytes()).to_vec()
    };
    let st = ctx.store.clone();
    let id = db_slug(&slug);
    let logged = id.clone();
    match tokio::task::spawn_blocking(move || st.delete_by_token(&id, &hash)).await {
        Ok(Ok(true)) => {
            // Same journald-retention rule as the stored line: off = no
            // slug. The logged name is the stored id, never the URL token,
            // for the same reason the stored line never logs the token.
            match ctx.config.log_mode() {
                LogPastes::Off => tracing::info!("deleted a paste via its token"),
                _ => tracing::info!("deleted paste {logged} via its token"),
            }
            text(StatusCode::OK, "deleted\n".into())
        }
        Ok(Ok(false)) => text(StatusCode::NOT_FOUND, "not found\n".into()),
        _ => text(StatusCode::INTERNAL_SERVER_ERROR, "internal error\n".into()),
    }
}

/// `GET` and `HEAD /form`: `view` with `form` as the slug, as before the
/// form had a route.
async fn view_form_slug(state: State<Arc<Ctx>>, gate: ReadGate) -> Response {
    view(state, Path("form".into()), gate).await
}

/// `DELETE /form`: `delete_paste` with `form` as the slug.
async fn delete_form_slug(
    state: State<Arc<Ctx>>,
    headers: HeaderMap,
    gate: PolicyGate,
) -> Response {
    delete_paste(state, Path("form".into()), headers, gate).await
}

/// What `POST /form` reads from the form. Other fields are ignored, as
/// unknown query keys are on `POST /`.
#[derive(serde::Deserialize)]
struct FormFields {
    text: Option<String>,
    ttl: Option<String>,
    burn: Option<String>,
}

/// `POST /form`, where the form on the landing page posts. With `web_form`
/// off it answers as a path the router does not know, before it looks at
/// the request. With it on: the ban and rate gate of `POST /`, then
/// `Origin`, then the body through `read_body`, then the size cap, and the
/// text is stored like any other paste.
async fn web_form(State(ctx): State<Arc<Ctx>>, req: axum::extract::Request) -> Response {
    if !ctx.config.web_form {
        return StatusCode::NOT_FOUND.into_response();
    }
    // The gate is called here and is no extractor, so that it never runs
    // with the form off.
    let (mut parts, body) = req.into_parts();
    if let Some(refusal) = run_gate(&mut parts, &ctx, &ctx.limiter).await {
        return refusal;
    }
    // A form post carries no token, so this check is what keeps another
    // site from posting the form in a visitor's browser.
    if !origin_matches(&parts.headers, &ctx.config.base_url) {
        return text(
            StatusCode::FORBIDDEN,
            format!("bad origin: post the form from {}/\n", ctx.config.base_url),
        );
    }
    let Some(ip) = caller_ip(&parts, &ctx) else {
        return text(StatusCode::INTERNAL_SERVER_ERROR, "internal error\n".into());
    };
    // Held until `store_paste` returns, as in `create`.
    let mut budget = ctx.inflight.guard();
    let bytes = match read_body(body, form_request_limit(&ctx.config), &mut budget).await {
        Ok(b) => b,
        Err(e) => return e.refusal(&ctx),
    };
    // Form would read the body itself, so it gets the bytes read above.
    // The parts carry the body limit of this route, and they are within it.
    let req = axum::extract::Request::from_parts(parts, Body::from(bytes));
    let fields = match Form::<FormFields>::from_request(req, &()).await {
        Ok(Form(fields)) => fields,
        Err(rejection) => return rejection.into_response(),
    };
    let paste = crlf_to_lf(fields.text.unwrap_or_default());
    let cap = ctx.config.max_paste_bytes;
    if paste.len() as u64 > cap {
        return text(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("paste too large (max {cap} bytes)\n"),
        );
    }
    if paste.is_empty() {
        return text(StatusCode::BAD_REQUEST, "empty paste\n".into());
    }
    let ttl_secs = match ttl_option(fields.ttl.as_deref()) {
        Ok(t) => t,
        Err(line) => return text(StatusCode::BAD_REQUEST, line.into()),
    };
    let burn = match burn_option(fields.burn.as_deref()) {
        Ok(b) => b,
        Err(line) => return text(StatusCode::BAD_REQUEST, line.into()),
    };
    let opts = PasteOpts {
        ttl_secs,
        burn,
        ..Default::default()
    };
    let stored = store_paste(&ctx, ip, Arc::new(paste), opts).await;
    drop(budget);
    match stored {
        // The paste has a delete token like any other, but a redirect has
        // no place to hand it over.
        StoreOutcome::Stored { slug, .. } => {
            let url = format!("{}/{}", ctx.config.base_url, slug);
            Response::builder()
                .status(StatusCode::SEE_OTHER)
                .header(header::LOCATION, url.as_str())
                .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                .body(Body::from(format!("{url}\n")))
                .unwrap_or_else(|_| {
                    text(StatusCode::INTERNAL_SERVER_ERROR, "internal error\n".into())
                })
        }
        StoreOutcome::QuotaFull => text(StatusCode::INSUFFICIENT_STORAGE, "storage full\n".into()),
        StoreOutcome::SourceCapped => text(StatusCode::TOO_MANY_REQUESTS, SOURCE_CAPPED_MSG.into()),
        StoreOutcome::Error => text(StatusCode::INTERNAL_SERVER_ERROR, "internal error\n".into()),
    }
}

/// Whether the request has one `Origin` header and it names the origin of
/// `base_url`: the same scheme, host and port. A browser writes an origin
/// with nothing after the port, so one with a path does not match.
fn origin_matches(headers: &HeaderMap, base_url: &str) -> bool {
    let mut values = headers.get_all(header::ORIGIN).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return false;
    };
    let Some((origin, "")) = value.to_str().ok().and_then(url_origin) else {
        return false;
    };
    url_origin(base_url).is_some_and(|(base, _)| base == origin)
}

/// The scheme, host and port of an `http` or `https` URL, and what follows
/// them. Scheme and host come back in lower case, and a missing port as the
/// default of the scheme. None for anything else, a URL with a user name
/// included.
fn url_origin(url: &str) -> Option<((String, String, u16), &str)> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port = match scheme.as_str() {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    let (authority, tail) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    // A bracketed IPv6 literal is full of colons; only a port can follow the ].
    let (host, port) = if authority.starts_with('[') {
        let (host, after) = authority.split_at(authority.find(']')? + 1);
        match after {
            "" => (host, None),
            _ => (host, Some(after.strip_prefix(':')?)),
        }
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    if host.is_empty() || host.contains('@') {
        return None;
    }
    let port = match port {
        None => default_port,
        // Digits only: u16's own parser also takes a leading `+`.
        Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => p.parse().ok()?,
        Some(_) => return None,
    };
    Some(((scheme, host.to_ascii_lowercase(), port), tail))
}

/// `text` with every CRLF turned into LF, in place. A CR on its own stays.
fn crlf_to_lf(text: String) -> Vec<u8> {
    let mut bytes = text.into_bytes();
    let mut kept = 0;
    for i in 0..bytes.len() {
        if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
            continue;
        }
        bytes[kept] = bytes[i];
        kept += 1;
    }
    bytes.truncate(kept);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_gate() {
        assert!(valid_slug("a"));
        assert!(valid_slug("abcd1234"));
        assert!(valid_slug("aaaaaaaaaaaaaaaa")); // 16
        assert!(valid_slug(&"a".repeat(crate::crypto::TOKEN_LEN)));
        assert!(!valid_slug(&"a".repeat(17))); // between slug and token
        assert!(!valid_slug(&"a".repeat(crate::crypto::TOKEN_LEN + 1)));
        assert!(!valid_slug(&"a".repeat(64))); // a stored encrypted id
        assert!(!valid_slug(""));
        assert!(!valid_slug("aaaaaaaaaaaaaaaaa")); // 17
        assert!(!valid_slug("ABCD1234"));
        assert!(!valid_slug("../etc"));
        assert!(!valid_slug("a b"));
        assert!(!valid_slug("a\0b"));
        assert!(!valid_slug("a'or'1"));
    }

    /// The burn page is the viewer with the same scripts, styles and bar,
    /// and only the body's mark and the paste area changed.
    #[test]
    fn burn_shell_is_the_shell_with_two_changes() {
        let page = BURN_SHELL_PAGE.as_str();
        assert_eq!(page.matches("<body data-burn>").count(), 1);
        assert_eq!(page.matches(BURN_PART.trim_end()).count(), 1);
        let undone = page.replacen("<body data-burn>", "<body>", 1).replacen(
            BURN_PART.trim_end(),
            SHELL_LOADING,
            1,
        );
        assert_eq!(undone, *SHELL_PAGE);
        // `view` fills in the one placeholder left, in the form's action.
        assert_eq!(page.matches('{').count(), 1, "{page}");
        assert_eq!(page.matches("{slug}").count(), 1, "{page}");
        assert!(page.contains(r#"<form method="post" action="/raw/{slug}">"#));
    }

    #[test]
    fn json_string_escapes_specials_and_controls() {
        assert_eq!(json_string(""), "");
        assert_eq!(json_string("\"quoted\""), "\\\"quoted\\\"");
        assert_eq!(json_string("a\\b"), "a\\\\b");
        assert_eq!(json_string("line\nbreak"), "line\\u000Abreak");
        assert_eq!(json_string("tab\there"), "tab\\u0009here");
        assert_eq!(json_string("nul\0byte"), "nul\\u0000byte");
        assert_eq!(json_string("héllo, 世界 🌍"), "héllo, 世界 🌍");
        let controls: String = (0u8..0x20).map(char::from).collect();
        let escaped: String = (0u8..0x20).map(|b| format!("\\u00{b:02X}")).collect();
        assert_eq!(json_string(&controls), escaped);
    }

    proptest::proptest! {
        /// The same route-safety invariant `fuzz_slug_path` asserts, kept
        /// here too so that widening `valid_slug` fails the fast suite
        /// instead of only the nightly fuzz run.
        #[test]
        fn accepted_slugs_are_route_safe(s in "[a-z0-9]{0,80}") {
            // Drawn from the accepted alphabet on purpose: a generator of
            // arbitrary strings almost never produces one `valid_slug`
            // takes, so the body would pass without ever running.
            if valid_slug(&s) {
                assert!(!s.is_empty());
                assert!(s.len() <= 16 || s.len() == crate::crypto::TOKEN_LEN);
                assert!(!s.contains(['/', '.', '%', '\0']));
            }
        }
    }

    #[test]
    fn ttl_grammar() {
        assert_eq!(parse_ttl("90"), Some(90));
        assert_eq!(parse_ttl("90s"), Some(90));
        assert_eq!(parse_ttl("10m"), Some(600));
        assert_eq!(parse_ttl("2h"), Some(7_200));
        assert_eq!(parse_ttl("7d"), Some(604_800));
        assert_eq!(parse_ttl(""), None);
        assert_eq!(parse_ttl("m"), None);
        assert_eq!(parse_ttl("0"), None);
        assert_eq!(parse_ttl("-5m"), None);
        assert_eq!(parse_ttl("banana"), None);
        assert_eq!(parse_ttl("1e3"), None);
        assert_eq!(parse_ttl("9223372036854775807d"), None); // would overflow
    }

    #[test]
    fn base_host_strips_scheme_port_and_path() {
        assert_eq!(base_host("http://localhost:8080"), "localhost");
        assert_eq!(base_host("https://paste.example.com"), "paste.example.com");
        assert_eq!(
            base_host("https://paste.example.com:8443"),
            "paste.example.com"
        );
        assert_eq!(base_host("http://[::1]:8080"), "[::1]");
        assert_eq!(base_host("http://[::1]"), "[::1]");
    }

    fn nets(v: &[&str]) -> Vec<IpNet> {
        v.iter().map(|s| s.parse().unwrap()).collect()
    }

    fn default_nets() -> Vec<IpNet> {
        crate::config::Config::default().trusted_nets().unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// One X-Forwarded-For line per element, in order.
    fn xff(lines: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for l in lines {
            h.append("x-forwarded-for", l.parse().unwrap());
        }
        h
    }

    #[test]
    fn forwarded_for_only_from_loopback() {
        let d = default_nets();
        let hm = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert("x-forwarded-for", v.parse().unwrap());
            h
        };
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let ext: IpAddr = "198.51.100.7".parse().unwrap();
        // loopback peer: last XFF entry wins
        assert_eq!(
            client_ip(lo, &hm("203.0.113.5"), &d),
            "203.0.113.5".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            client_ip(lo, &hm("10.0.0.1, 203.0.113.5"), &d),
            "203.0.113.5".parse::<IpAddr>().unwrap()
        );
        // non-loopback peer: header ignored entirely
        assert_eq!(client_ip(ext, &hm("203.0.113.5"), &d), ext);
        // garbage header: fall back to peer
        assert_eq!(client_ip(lo, &hm("not-an-ip"), &d), lo);
        assert_eq!(client_ip(lo, &HeaderMap::new(), &d), lo);
        // multiple XFF lines: the last is the proxy's, not the attacker's first
        let mut multi = HeaderMap::new();
        multi.append("x-forwarded-for", "203.0.113.5".parse().unwrap());
        multi.append("x-forwarded-for", "198.51.100.7".parse().unwrap());
        assert_eq!(
            client_ip(lo, &multi, &d),
            "198.51.100.7".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn forwarded_for_a_loopback_entry_ends_the_walk() {
        // A relay on this host (sslh, stunnel, an onion service) reaches the
        // proxy from loopback and writes no entry. The proxy then appends
        // loopback after whatever the client sent, so the client's own entry
        // must not be believed. This is what believing the last entry gives.
        let d = default_nets();
        let lo = ip("127.0.0.1");
        assert_eq!(
            client_ip(lo, &xff(&["203.0.113.5, 127.0.0.1"]), &d),
            ip("127.0.0.1")
        );
        assert_eq!(
            client_ip(ip("::1"), &xff(&["2001:db8::5, ::1"]), &d),
            ip("::1")
        );
        assert_eq!(
            client_ip(lo, &xff(&["203.0.113.5, ::ffff:127.0.0.1"]), &d),
            ip("127.0.0.1")
        );
        // also when the list trusts a proxy on a bridge and that proxy is
        // the peer
        let t = nets(&["127.0.0.0/8", "::1/128", "10.89.0.2/32"]);
        assert_eq!(
            client_ip(ip("10.89.0.2"), &xff(&["203.0.113.5, 127.0.0.1"]), &t),
            ip("127.0.0.1")
        );
        assert_eq!(
            client_ip(ip("10.89.0.2"), &xff(&["203.0.113.5", "::1"]), &t),
            ip("::1")
        );
    }

    #[test]
    fn forwarded_for_ignored_from_an_untrusted_peer() {
        let t = nets(&["10.88.0.0/16"]);
        for peer in [
            "127.0.0.1",
            "198.51.100.7",
            "10.89.0.1",
            "::1",
            "2001:db8::1",
        ] {
            let peer = ip(peer);
            for h in [
                xff(&["203.0.113.5"]),
                xff(&["10.88.0.2"]),
                xff(&["203.0.113.5, 10.88.0.2", "192.0.2.1"]),
                xff(&["garbage"]),
                HeaderMap::new(),
            ] {
                assert_eq!(client_ip(peer, &h, &t), peer, "{peer} {h:?}");
            }
        }
    }

    #[test]
    fn forwarded_for_one_trusted_proxy_believes_only_its_own_entry() {
        let t = nets(&["10.88.0.0/16"]);
        let proxy = ip("10.88.0.2");
        assert_eq!(
            client_ip(proxy, &xff(&["203.0.113.5"]), &t),
            ip("203.0.113.5")
        );
        // a client-supplied first entry does not win
        assert_eq!(
            client_ip(proxy, &xff(&["192.0.2.66, 203.0.113.5"]), &t),
            ip("203.0.113.5")
        );
        // nor does a client-supplied first line
        assert_eq!(
            client_ip(proxy, &xff(&["192.0.2.66", "203.0.113.5"]), &t),
            ip("203.0.113.5")
        );
        // a forged entry that looks like one of our proxies, left of the
        // client, is never reached
        assert_eq!(
            client_ip(proxy, &xff(&["10.88.0.9, 203.0.113.5"]), &t),
            ip("203.0.113.5")
        );
    }

    #[test]
    fn forwarded_for_two_trusted_proxies_give_the_entry_before_both() {
        // a CDN range of our own in front of a local proxy on a bridge
        let t = nets(&["10.88.0.0/16", "192.0.2.0/24", "2001:db8:cd::/48"]);
        let proxy = ip("10.88.0.2");
        assert_eq!(
            client_ip(proxy, &xff(&["198.51.100.1, 203.0.113.5, 192.0.2.10"]), &t),
            ip("203.0.113.5")
        );
        // the same chain split over lines
        assert_eq!(
            client_ip(
                proxy,
                &xff(&["198.51.100.1, 203.0.113.5", "192.0.2.10"]),
                &t
            ),
            ip("203.0.113.5")
        );
        assert_eq!(
            client_ip(proxy, &xff(&["2001:db8:1::5, 2001:db8:cd::1"]), &t),
            ip("2001:db8:1::5")
        );
    }

    #[test]
    fn forwarded_for_without_an_untrusted_entry_gives_the_peer() {
        let t = nets(&["10.88.0.0/16", "192.0.2.0/24"]);
        let proxy = ip("10.88.0.2");
        for h in [
            xff(&["192.0.2.10, 10.88.0.3"]),
            xff(&["192.0.2.10", "10.88.0.3"]),
            xff(&[""]),
            xff(&[" , ,, "]),
            xff(&[",", " "]),
            HeaderMap::new(),
        ] {
            assert_eq!(client_ip(proxy, &h, &t), proxy, "{h:?}");
        }
    }

    #[test]
    fn forwarded_for_unparsable_entry_the_walk_reaches_gives_the_peer() {
        let t = nets(&["10.88.0.0/16", "192.0.2.0/24"]);
        let proxy = ip("10.88.0.2");
        for h in [
            xff(&["nope"]),
            xff(&["203.0.113.5, nope"]),
            xff(&["203.0.113.5, nope, 192.0.2.10"]),
            xff(&["203.0.113.5, , 192.0.2.10"]),
            xff(&["203.0.113.5", "192.0.2.10, nope"]),
            xff(&["203.0.113.5", "nope", "192.0.2.10"]),
            xff(&["203.0.113.5:4711"]),
            xff(&["[2001:db8::5]"]),
            xff(&["fe80::1%eth0"]),
        ] {
            assert_eq!(client_ip(proxy, &h, &t), proxy, "{h:?}");
        }
        // an entry that is not visible ASCII is an entry that does not parse
        use axum::http::HeaderValue;
        let raw = |lines: &[&[u8]]| {
            let mut h = HeaderMap::new();
            for l in lines {
                h.append("x-forwarded-for", HeaderValue::from_bytes(l).unwrap());
            }
            h
        };
        assert_eq!(
            client_ip(proxy, &raw(&[b"203.0.113.5", b"\xff"]), &t),
            proxy
        );
        assert_eq!(client_ip(proxy, &raw(&[b"203.0.113.5, \xff"]), &t), proxy);
        assert_eq!(
            client_ip(proxy, &raw(&[b"203.0.113.5, \xc3\xa9, 192.0.2.10"]), &t),
            proxy
        );
        // a proxy that merges the client's header into its own line puts the
        // client's bytes to the left of the entry it appends
        assert_eq!(
            client_ip(proxy, &raw(&[b"\xc3\xa9, 203.0.113.5"]), &t),
            ip("203.0.113.5")
        );
        assert_eq!(
            client_ip(proxy, &raw(&[b"\xff", b"203.0.113.5, 192.0.2.10"]), &t),
            ip("203.0.113.5")
        );
        // one the walk never reaches does not matter
        assert_eq!(
            client_ip(proxy, &xff(&["nope", "nope, 203.0.113.5, 192.0.2.10"]), &t),
            ip("203.0.113.5")
        );
    }

    #[test]
    fn forwarded_for_walk_stops_after_32_entries() {
        let t = nets(&["10.88.0.0/16"]);
        let proxy = ip("10.88.0.2");
        let chain = |hops: usize| {
            let mut v = vec!["203.0.113.5".to_string()];
            v.extend((0..hops).map(|i| format!("10.88.1.{i}")));
            v.join(", ")
        };
        // client as the 32nd entry from the right: still reached
        assert_eq!(client_ip(proxy, &xff(&[&chain(31)]), &t), ip("203.0.113.5"));
        // client as the 33rd: the walk gives up
        assert_eq!(client_ip(proxy, &xff(&[&chain(32)]), &t), proxy);
        // also when the 33 entries are spread over lines
        let lines: Vec<String> = chain(32).split(", ").map(str::to_string).collect();
        let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
        assert_eq!(client_ip(proxy, &xff(&lines), &t), proxy);
    }

    #[test]
    fn forwarded_for_mapped_entries_and_peers_match_v4_networks() {
        let c = crate::config::Config {
            trusted_proxies: vec!["10.88.0.0/16".into(), "::ffff:192.0.2.0/120".into()],
            ..Default::default()
        };
        let t = c.trusted_nets().unwrap();
        // mapped peer in a v4 network is believed
        assert_eq!(
            client_ip(ip("::ffff:10.88.0.2"), &xff(&["203.0.113.5"]), &t),
            ip("203.0.113.5")
        );
        // a mapped trusted entry is walked past; a mapped client comes out v4
        assert_eq!(
            client_ip(
                ip("10.88.0.2"),
                &xff(&["::ffff:203.0.113.5, ::ffff:192.0.2.7"]),
                &t
            ),
            ip("203.0.113.5")
        );
        // a plain v4 peer matches the net written in mapped form
        assert_eq!(
            client_ip(ip("192.0.2.9"), &xff(&["198.51.100.4"]), &t),
            ip("198.51.100.4")
        );
        // a mapped peer outside every network is itself, in v4 form
        assert_eq!(
            client_ip(ip("::ffff:198.51.100.7"), &xff(&["203.0.113.5"]), &t),
            ip("198.51.100.7")
        );
    }

    #[test]
    fn forwarded_for_empty_trust_list_always_gives_the_peer() {
        for peer in ["127.0.0.1", "::1", "::ffff:127.0.0.1", "10.88.0.2"] {
            let h = xff(&["203.0.113.5"]);
            assert_eq!(client_ip(ip(peer), &h, &[]), ip(peer).to_canonical());
        }
    }

    #[test]
    fn mapped_v4_is_canonicalized_and_matches_v4_bans() {
        let d = default_nets();
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "::ffff:1.2.3.9".parse().unwrap());
        // proxy-forwarded mapped v4 canonicalizes to the plain v4 address
        assert_eq!(client_ip(lo, &h, &d), "1.2.3.9".parse::<IpAddr>().unwrap());
        // so a v4 CIDR ban matches it through the client_ip path
        let bans = crate::policy::BanList::new();
        bans.insert("1.2.3.0/24".parse().unwrap(), None);
        assert!(bans.is_banned(client_ip(lo, &h, &d), 0));
        // the peer fallback canonicalizes too
        let mapped_peer: IpAddr = "::ffff:198.51.100.7".parse().unwrap();
        assert_eq!(
            client_ip(mapped_peer, &HeaderMap::new(), &d),
            "198.51.100.7".parse::<IpAddr>().unwrap()
        );
    }

    mod forwarded_for_props {
        use super::*;
        use proptest::prelude::*;

        const ADDRS: &[&str] = &[
            "127.0.0.1",
            "127.9.9.9",
            "::1",
            "::ffff:127.0.0.1",
            "10.88.0.2",
            "10.88.7.7",
            "::ffff:10.88.0.3",
            "192.0.2.10",
            "203.0.113.5",
            "203.0.113.6",
            "::ffff:203.0.113.5",
            "198.51.100.7",
            "2001:db8::1",
            "2001:db8:cd::1",
        ];
        const JUNK: &[&str] = &["", " ", "x", "1.2.3.4:80", "[::1]", "unknown", "é"];
        const NETS: &[&str] = &[
            "127.0.0.0/8",
            "::1/128",
            "10.88.0.0/16",
            "192.0.2.0/24",
            "203.0.113.5/32",
            "2001:db8:cd::/48",
        ];

        fn entry() -> impl Strategy<Value = String> {
            prop_oneof![
                8 => proptest::sample::select(ADDRS).prop_map(str::to_string),
                1 => proptest::sample::select(JUNK).prop_map(str::to_string),
            ]
        }

        proptest! {
            #[test]
            fn answer_is_the_peer_or_the_first_loopback_or_untrusted_entry(
                peer in proptest::sample::select(ADDRS),
                trusted in proptest::sample::subsequence(NETS, 0..=NETS.len()),
                lines in prop::collection::vec(
                    prop::collection::vec(entry(), 1..12), 0..5),
                sep in proptest::sample::select(&[",", ", ", " ,  "][..]),
            ) {
                let t = nets(&trusted);
                let peer = ip(peer).to_canonical();
                let joined: Vec<String> = lines.iter().map(|l| l.join(sep)).collect();
                let joined: Vec<&str> = joined.iter().map(String::as_str).collect();
                let got = client_ip(peer, &xff(&joined), &t);
                let is_trusted = |a: &IpAddr| t.iter().any(|n| n.contains(a));

                if got == peer {
                    return Ok(());
                }
                // not the peer: then an entry of the header that is loopback
                // or outside every trusted network, with nothing but trusted
                // hops that are not loopback to its right, within the first
                // 32 entries of the walk
                prop_assert!(is_trusted(&peer));
                prop_assert!(got.is_loopback() || !is_trusted(&got), "{got} is a trusted proxy");
                let walk: Vec<&String> = lines.iter().rev().flat_map(|l| l.iter().rev()).collect();
                let pos = walk
                    .iter()
                    .position(|e| e.trim().parse::<IpAddr>().map(|a| a.to_canonical()) == Ok(got));
                prop_assert!(pos.is_some(), "{got} is not in the header");
                let pos = pos.unwrap();
                prop_assert!(pos < 32);
                for e in &walk[..pos] {
                    let a = e.trim().parse::<IpAddr>();
                    prop_assert!(
                        a.is_ok_and(|a| {
                            let a = a.to_canonical();
                            is_trusted(&a) && !a.is_loopback()
                        }),
                        "{e} right of {got}"
                    );
                }
            }
        }
    }

    #[test]
    fn crlf_becomes_lf_and_nothing_else_changes() {
        let lf = |s: &str| String::from_utf8(crlf_to_lf(s.into())).unwrap();
        assert_eq!(lf(""), "");
        assert_eq!(lf("a\r\nb\r\n"), "a\nb\n");
        assert_eq!(lf("\r\n\r\n"), "\n\n");
        // a CR on its own stays, at the start, in the middle and at the end
        assert_eq!(lf("\ra\rb\r"), "\ra\rb\r");
        assert_eq!(lf("a\n\rb"), "a\n\rb");
        // of CR CR LF only the last two are a line end
        assert_eq!(lf("a\r\r\nb"), "a\r\nb");
        assert_eq!(lf("héllo\r\n世界\r\n"), "héllo\n世界\n");
    }

    fn origin(values: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in values {
            h.append(header::ORIGIN, v.parse().unwrap());
        }
        h
    }

    #[test]
    fn origin_has_to_name_the_origin_of_base_url() {
        let base = "https://t.local";
        for ok in [
            "https://t.local",
            "https://T.LOCAL",
            "HTTPS://t.local",
            "https://t.local:443",
        ] {
            assert!(origin_matches(&origin(&[ok]), base), "{ok}");
        }
        for bad in [
            "null",
            "",
            "t.local",
            "http://t.local",
            "https://t.local:8443",
            "https://t.local:80",
            "https://t.local:",
            "https://t.local:+443",
            "https://t.local:0443x",
            "https://t.local:99999",
            "https://t.local/",
            "https://t.local/form",
            "https://t.local?x",
            "https://t.local#x",
            "https://t.local.",
            "https://t.local.evil.example",
            "https://evil.t.local",
            "https://xt.local",
            "https://t.loca",
            "https://user@t.local",
            "https://user:pw@t.local",
            "ftp://t.local",
        ] {
            assert!(!origin_matches(&origin(&[bad]), base), "{bad:?}");
        }
        assert!(!origin_matches(&HeaderMap::new(), base), "no Origin");
        assert!(
            !origin_matches(&origin(&["https://t.local", "https://t.local"]), base),
            "two Origin headers"
        );
        let mut raw = HeaderMap::new();
        raw.insert(
            header::ORIGIN,
            header::HeaderValue::from_bytes(b"https://t.local\xff").unwrap(),
        );
        assert!(!origin_matches(&raw, base), "not visible ASCII");
    }

    #[test]
    fn origin_of_a_base_url_with_port_path_or_ipv6_host() {
        let with_port = "http://localhost:8080";
        assert!(origin_matches(
            &origin(&["http://localhost:8080"]),
            with_port
        ));
        assert!(!origin_matches(&origin(&["http://localhost"]), with_port));
        assert!(!origin_matches(
            &origin(&["http://localhost:80"]),
            with_port
        ));
        assert!(!origin_matches(
            &origin(&["https://localhost:8080"]),
            with_port
        ));

        let with_path = "https://paste.example/p";
        assert!(origin_matches(
            &origin(&["https://paste.example"]),
            with_path
        ));
        assert!(!origin_matches(
            &origin(&["https://paste.example/p"]),
            with_path
        ));

        let v6 = "http://[::1]:8080";
        assert!(origin_matches(&origin(&["http://[::1]:8080"]), v6));
        assert!(!origin_matches(&origin(&["http://[::1]"]), v6));
        assert!(!origin_matches(&origin(&["http://[::2]:8080"]), v6));
        assert!(!origin_matches(&origin(&["http://[::1:8080"]), v6));
        assert!(!origin_matches(&origin(&["http://[::1]x:8080"]), v6));
        assert!(origin_matches(
            &origin(&["http://[2001:DB8::1]"]),
            "http://[2001:db8::1]"
        ));

        // a base_url that no browser origin can name matches nothing
        assert!(!origin_matches(
            &origin(&["https://t.local"]),
            "https://u@t.local"
        ));
    }

    #[test]
    fn the_form_may_carry_three_times_the_cap_plus_the_allowance() {
        let c = crate::config::Config {
            max_paste_bytes: 100,
            ..Default::default()
        };
        assert_eq!(form_request_limit(&c), 300 + ENVELOPE_ALLOWANCE);
        assert_eq!(request_limit(&c), 100 + ENVELOPE_ALLOWANCE);
        let huge = crate::config::Config {
            max_paste_bytes: u64::MAX,
            ..Default::default()
        };
        assert_eq!(form_request_limit(&huge), usize::MAX);
    }
}

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

use crate::config::{Config, LogPastes};
use crate::policy::{
    escalated_minutes, source_key, source_key48, Admit, BanList, RateLimiter, ViolationTracker,
    AGGREGATE_FACTOR,
};
use crate::protocol::{
    probe_kind, read_paste, read_proxy_header, EndReason, ProxyRead, ReadOutcome,
};
use crate::slug::{random_base36, SLUG_LEN};
use crate::store::{NewPaste, RoomOutcome, Store, ROW_OVERHEAD};

pub struct Ctx {
    pub config: Config,
    pub store: Store,
    /// Slug generator. Tests replace it to force collisions and check the retry.
    pub slugs: Box<dyn Fn() -> String + Send + Sync>,
    pub limiter: RateLimiter,
    /// Separate read limiter for GET /{slug} and /raw/{slug}, limiting slug probes.
    pub read_limiter: RateLimiter,
    pub bans: BanList,
    pub conn_sem: Arc<Semaphore>,
    pub per_source: Mutex<HashMap<IpAddr, usize>>,
    pub violations: ViolationTracker,
    /// `config.trusted_proxies`, parsed once for `http::client_ip`, the
    /// PROXY protocol on the TCP door, and the auto-ban exemption in
    /// `note_rate_refusal`.
    pub trusted_proxies: Vec<ipnet::IpNet>,
    /// When a missing or bad PROXY protocol header was last logged.
    pub proxy_warned: Mutex<Option<std::time::Instant>>,
    /// Upload bytes held in memory by both doors, up to `max_inflight_bytes`.
    pub inflight: Arc<ByteBudget>,
    /// When a refusal by `inflight` was last logged.
    pub budget_warned: Mutex<Option<std::time::Instant>>,
    /// The vendored tag and the shells, from `config.asset_epoch`.
    pub pages: crate::http::Pages,
}

impl Ctx {
    /// Builds the shared limits from config. Tests can override the slug source.
    pub fn new(config: Config, store: Store) -> Ctx {
        Ctx {
            // `validate` refuses a list that does not parse before we get
            // here; a config that skipped it believes no proxy at all.
            trusted_proxies: config.trusted_nets().unwrap_or_default(),
            limiter: RateLimiter::new(config.rate_per_minute, config.rate_burst),
            read_limiter: RateLimiter::new(config.read_rate_per_min, config.read_burst),
            bans: BanList::new(),
            conn_sem: Arc::new(Semaphore::new(config.max_conns)),
            per_source: Mutex::new(HashMap::new()),
            violations: ViolationTracker::new(),
            proxy_warned: Mutex::new(None),
            inflight: Arc::new(ByteBudget::new(
                usize::try_from(config.max_inflight_bytes).unwrap_or(usize::MAX),
            )),
            budget_warned: Mutex::new(None),
            pages: crate::http::Pages::new(config.asset_epoch),
            slugs: Box::new(|| random_base36(SLUG_LEN)),
            store,
            config,
        }
    }
}

/// v6 sockets are v6-only so a v4+v6 pair on one port binds on every OS;
/// SO_REUSEADDR so restarts do not trip on TIME_WAIT.
pub fn bind_tcp(addr: SocketAddr) -> std::io::Result<std::net::TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let s = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        s.set_only_v6(true)?;
    }
    s.set_reuse_address(true)?;
    s.bind(&addr.into())?;
    s.listen(1024)?;
    s.set_nonblocking(true)?;
    Ok(s.into())
}

pub async fn accept_loop(
    listener: tokio::net::TcpListener,
    ctx: Arc<Ctx>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    // At capacity, clients see a close with no reply. Log refusals for operators,
    // throttled to avoid one log entry per rejected connection.
    let mut last_full: Option<std::time::Instant> = None;
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            r = listener.accept() => match r {
                Ok((stream, peer)) => {
                    // Global cap. The permit rides into the task; main drains
                    // by reacquiring every permit at shutdown.
                    let permit = match ctx.conn_sem.clone().try_acquire_owned() {
                        Ok(p) => p,
                        Err(_) => {
                            let now = std::time::Instant::now();
                            if last_full.is_none_or(|t| now.duration_since(t) >= Duration::from_secs(10)) {
                                last_full = Some(now);
                                tracing::warn!(
                                    "connection cap ({}) reached, dropping new connections",
                                    ctx.config.max_conns
                                );
                            }
                            continue; // at capacity: drop the connection
                        }
                    };
                    let ctx = ctx.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        // Canonical like the HTTP door's client_ip, so v4
                        // bans hold even if a listener ever goes dual-stack.
                        handle(stream, peer.ip().to_canonical(), ctx).await;
                    });
                }
                Err(e) => {
                    // Back off to avoid a busy loop and repeated error logs.
                    tracing::error!("accept: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
}

pub struct SourceGuard {
    ctx: Arc<Ctx>,
    key: IpAddr,
}

/// Takes one of this source's `max_conns_per_source` slots, released when the
/// guard drops. Shared by both doors: the cap is per source, not per door, or
/// one door's clients could drain the global pool out from under the other.
pub fn try_source(ctx: &Arc<Ctx>, ip: IpAddr) -> Option<SourceGuard> {
    let key = source_key(ip);
    let mut m = ctx.per_source.lock().unwrap_or_else(|e| e.into_inner());
    let n = m.entry(key).or_insert(0);
    if *n >= ctx.config.max_conns_per_source {
        return None;
    }
    *n += 1;
    Some(SourceGuard {
        ctx: ctx.clone(),
        key,
    })
}

impl Drop for SourceGuard {
    fn drop(&mut self) {
        let mut m = self
            .ctx
            .per_source
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.key);
            }
        }
    }
}

/// A count of bytes held against a fixed maximum. A plain atomic rather than
/// a semaphore: nothing ever waits for room, a step is taken whole or not at
/// all, and the count can be read as it is.
pub struct ByteBudget {
    held: AtomicUsize,
    max: usize,
}

impl ByteBudget {
    pub fn new(max: usize) -> ByteBudget {
        ByteBudget {
            held: AtomicUsize::new(0),
            max,
        }
    }

    /// Bytes held right now, by every guard together.
    pub fn held(&self) -> usize {
        self.held.load(Ordering::Acquire)
    }

    /// A guard that holds nothing yet.
    pub fn guard(self: &Arc<Self>) -> BudgetGuard {
        BudgetGuard {
            budget: self.clone(),
            taken: 0,
        }
    }
}

/// Bytes one upload holds, taken in steps and all given back on drop.
pub struct BudgetGuard {
    budget: Arc<ByteBudget>,
    taken: usize,
}

impl BudgetGuard {
    /// Takes `n` more bytes if the total stays within the maximum. On
    /// refusal nothing changes.
    pub fn take(&mut self, n: usize) -> bool {
        // Written out rather than `fetch_update`, which newer Rust deprecates
        // in favour of a `try_update` that the MSRV does not have.
        let held = &self.budget.held;
        let mut now = held.load(Ordering::Acquire);
        loop {
            match now.checked_add(n).filter(|&total| total <= self.budget.max) {
                None => return false,
                Some(total) => match held.compare_exchange_weak(
                    now,
                    total,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(seen) => now = seen,
                },
            }
        }
        self.taken += n;
        true
    }
}

impl Drop for BudgetGuard {
    fn drop(&mut self) {
        self.budget.held.fetch_sub(self.taken, Ordering::AcqRel);
    }
}

/// Logs a refusal by `Ctx::inflight`, at most once in ten seconds, like the
/// connection cap in `accept_loop`. The server is full; no source is to blame,
/// so none is named.
pub fn warn_budget_full(ctx: &Ctx) {
    let now = std::time::Instant::now();
    {
        let mut last = ctx.budget_warned.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_some_and(|t| now.duration_since(t) < Duration::from_secs(10)) {
            return;
        }
        *last = Some(now);
    }
    tracing::warn!(
        "upload budget full: uploads in memory already hold close to max_inflight_bytes \
         ({} bytes), so new uploads get a busy reply until some finish",
        ctx.config.max_inflight_bytes
    );
}

/// Bounds the write-reply-then-drain sequence in `reply_and_close`.
const REPLY_DEADLINE: Duration = Duration::from_secs(2);

/// Lets e2e tests shorten the reply deadline without a separate build.
fn reply_deadline() -> Duration {
    std::env::var("SCRIP_TEST_REPLY_DEADLINE_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .map(Duration::from_secs)
        .unwrap_or(REPLY_DEADLINE)
}

/// Write the reply, half-close, then drain what the client is still sending
/// so the kernel sends FIN, not RST. An RST discards the reply in flight.
async fn reply_and_close(stream: &mut TcpStream, msg: &[u8]) {
    // Everything bounded by one deadline: a peer with a zero receive window
    // must not pin this connection's permit on the write either.
    let deadline = tokio::time::Instant::now() + reply_deadline();
    if tokio::time::timeout_at(deadline, stream.write_all(msg))
        .await
        .is_err()
    {
        return; // write stalled out; drop without draining
    }
    let _ = tokio::time::timeout_at(deadline, stream.shutdown()).await;
    let mut scratch = [0u8; 8192];
    loop {
        match tokio::time::timeout_at(deadline, stream.read(&mut scratch)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(_)) => {}
        }
    }
}

pub fn now_epoch() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

pub enum StoreOutcome {
    Stored {
        slug: String,
        /// Hex token whose SHA-256 the row stores; presenting it authorizes
        /// HTTP DELETE. The TCP door puts it in the reply only when
        /// `tcp_delete_hint` is on.
        delete_token: String,
        /// The row's expiry, in Unix seconds.
        expires_at: i64,
    },
    QuotaFull,
    SourceCapped,
    Error,
}

/// Per-paste knobs. The HTTP door fills them from the request. The TCP door
/// sets only `ended`: raw bytes until EOF leave no room for options without
/// corrupting pastes that happen to start with an option line. Build one
/// with the fields you set and `..Default::default()`.
#[derive(Default, Clone, Copy)]
pub struct PasteOpts {
    /// Requested lifetime in seconds; clamped between one minute and the
    /// configured retention. None = the configured retention.
    pub ttl_secs: Option<i64>,
    /// Destroy on first /raw read.
    pub burn: bool,
    /// How the TCP read ended. HTTP always stores EOF: a slow request ends
    /// in a 504 and stores nothing.
    pub ended: EndReason,
    /// The language the upload named, one of `lang::NAMES`.
    pub lang: Option<&'static str>,
}

/// 128-bit hex delete token and the SHA-256 of its hex form (what the
/// client will send back) for the row.
fn delete_token() -> (String, Vec<u8>) {
    use sha2::Digest;
    let mut buf = [0u8; 16];
    getrandom::fill(&mut buf).expect("OS RNG unavailable");
    let tok: String = buf.iter().map(|b| format!("{b:02x}")).collect();
    let hash = sha2::Sha256::digest(tok.as_bytes()).to_vec();
    (tok, hash)
}

/// Reply text for both doors when a source is over `max_pastes_per_source`.
pub const SOURCE_CAPPED_MSG: &str = "scrip: paste limit reached for your network\n";

/// TCP reply when an upload would take `max_inflight_bytes` past its limit.
pub const BUSY_MSG: &str = "scrip: busy, try again\n";

fn success_reply(base_url: &str, slug: &str, delete_token: &str, tcp_delete_hint: bool) -> String {
    let url = format!("{base_url}/{slug}");
    if tcp_delete_hint {
        format!("{url}\ndelete: curl -X DELETE -H 'X-Delete-Token: {delete_token}' '{url}'\n")
    } else {
        format!("{url}\n")
    }
}

/// Whether an address may ever reach the ban list. Loopback is how the local
/// proxy and every health check appear; the unspecified, link-local and
/// broadcast ranges are never a real remote client. `client_ip` will hand us
/// any of them if the proxy forwards one, and a ban on them is a self-inflicted
/// outage: the list gates every connection and is exported into nftables.
fn bannable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast())
        }
        // is_unicast_link_local is still unstable, so match fe80::/10 directly.
        IpAddr::V6(v6) => {
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xffc0) == 0xfe80)
        }
    }
}

/// Whether `net` shares an address with a network in `trusted`. Two CIDR
/// networks either nest or are disjoint, so one holds the other's first
/// address exactly when they overlap.
fn holds_trusted_proxy(trusted: &[ipnet::IpNet], net: ipnet::IpNet) -> bool {
    trusted
        .iter()
        .any(|t| t.contains(&net.network()) || net.contains(&t.network()))
}

/// Tracks rate-limit refusals per source and, past `autoban_threshold`
/// refusals inside `autoban_window_secs`, writes a real ban row with
/// fail2ban-style escalating duration. No-op when autoban is disabled
/// (autoban_minutes == 0). Called from both front doors wherever the rate
/// limiter itself refuses.
pub async fn note_rate_refusal(ctx: &Arc<Ctx>, ip: IpAddr, tier: Admit) {
    if ctx.config.autoban_minutes == 0 {
        return;
    }
    // Charge refusals to the tier that rejected the request. Charging /48
    // refusals to individual /64s would spread strikes across 65,536 counters.
    // Scale the /48 threshold by AGGREGATE_FACTOR to match its larger budget.
    // Select the prefix with the key so an IPv4 tier mismatch cannot pass a
    // /48 prefix to IpNet::new and panic.
    let (key_ip, prefix, threshold) = match (tier, source_key48(ip)) {
        (Admit::RefusedAggregate, Some(k48)) => (
            IpAddr::V6(k48),
            48,
            ctx.config
                .autoban_threshold
                .saturating_mul(AGGREGATE_FACTOR),
        ),
        // IPv4 has no aggregate tier, so a tier mismatch can only mean the
        // source's own bucket refused.
        _ => {
            let key = source_key(ip);
            let prefix = if key.is_ipv4() { 32 } else { 64 };
            (key, prefix, ctx.config.autoban_threshold)
        }
    };
    let net = ipnet::IpNet::new(key_ip, prefix)
        .expect("prefix is 32 for v4, 48 or 64 for v6")
        .trunc();
    // Include the prefix length: source_key48 and source_key return the same
    // address for a /48's zeroth /64. Separate counters prevent /48 strikes
    // from banning that /64 and /64 strikes from resetting the /48 counter.
    let key_str = net.to_string();
    let crossed = ctx.violations.record_refusal(
        &key_str,
        std::time::Instant::now(),
        Duration::from_secs(ctx.config.autoban_window_secs),
        threshold,
    );
    if !crossed {
        return;
    }

    let now = now_epoch();
    let st = ctx.store.clone();
    let key_for_offense = key_str.clone();
    let strikes =
        match tokio::task::spawn_blocking(move || st.record_offense(&key_for_offense, now)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                tracing::error!("record_offense failed: {e}");
                return;
            }
            Err(e) => {
                tracing::error!("record_offense failed: task panicked: {e}");
                return;
            }
        };

    // Keep strikes from non-routable sources for diagnosing proxy mistakes,
    // but never ban them. A loopback ban would block the local proxy both
    // here and through the nftables export.
    if !bannable(key_ip) {
        tracing::warn!(
            "{net} crossed the auto-ban threshold at {strikes} strikes; not banning, \
             the address is not a routable remote client"
        );
        return;
    }
    // Every fallback of client_ip charges the clients behind a proxy to the
    // proxy itself, and a ban on it takes the site down.
    if holds_trusted_proxy(&ctx.trusted_proxies, net) {
        tracing::warn!(
            "{net} crossed the auto-ban threshold at {strikes} strikes; not banning, \
             the network holds a trusted proxy"
        );
        return;
    }

    let minutes = escalated_minutes(
        ctx.config.autoban_minutes,
        ctx.config.autoban_factor,
        strikes,
        ctx.config.autoban_max_minutes,
    );
    let mut net = net;
    // With >= 4 sibling /64s in the same /48 already under active auto-bans,
    // ban the covering /48 instead: one routed /48 must not cost 65,536
    // individual /64 rows to contain. Best-effort: a failed count just falls
    // back to banning the /64. Only the /64 tier promotes; the aggregate
    // tier already names the /48, and its strikes are recorded against that
    // /48's own offense row rather than the promoted one.
    // The four-sibling threshold is fixed; make it configurable if needed.
    // A /48 that holds a trusted proxy is never promoted to; the /64 is
    // banned instead.
    let key48 = source_key48(key_ip).filter(|&k| {
        prefix != 48
            && !holds_trusted_proxy(
                &ctx.trusted_proxies,
                ipnet::IpNet::new(IpAddr::V6(k), 48).unwrap().trunc(),
            )
    });
    if let Some(key48) = key48 {
        let st = ctx.store.clone();
        let own = net.to_string();
        match tokio::task::spawn_blocking(move || st.count_sibling_autobans48(key48, &own, now))
            .await
        {
            Ok(Ok(n)) if n >= 4 => {
                net = ipnet::IpNet::new(IpAddr::V6(key48), 48).unwrap().trunc();
            }
            Ok(Ok(_)) => {}
            Ok(Err(e)) => tracing::error!("sibling auto-ban count failed: {e}"),
            Err(e) => tracing::error!("sibling auto-ban count failed: task panicked: {e}"),
        }
    }
    let until = now + minutes as i64 * 60;

    // extend_ban, not add_ban: an auto-ban must never shorten an existing
    // (possibly operator-set, possibly permanent) ban for the same net.
    let st = ctx.store.clone();
    let cidr_str = net.to_string();
    let for_db = cidr_str.clone();
    match tokio::task::spawn_blocking(move || {
        st.extend_ban(&for_db, Some("auto: rate abuse"), Some(until))
    })
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            tracing::error!("auto-ban extend_ban failed: {e}");
            return;
        }
        Err(e) => {
            tracing::error!("auto-ban extend_ban failed: task panicked: {e}");
            return;
        }
    }
    ctx.bans.insert(net, Some(until));
    tracing::warn!("auto-ban {cidr_str}: strikes={strikes} minutes={minutes}");
}

/// How a source is named in a log line that is not the stored-paste line:
/// the address under "full", and the coarse key otherwise, so journald
/// keeps no more about an author than `log_pastes` allows. Quota pressure
/// and refusals still need something to correlate on, so "off" degrades to
/// the /64 or /32 rather than to nothing.
fn log_source(mode: LogPastes, ip: IpAddr) -> String {
    match mode {
        LogPastes::Full => ip.to_string(),
        _ => source_key(ip).to_string(),
    }
}

/// Logs stored pastes according to `log_pastes` for both upload paths.
fn stored_log_line(
    mode: LogPastes,
    slug: &str,
    ip: IpAddr,
    size: usize,
    ended: EndReason,
) -> String {
    let line = match mode {
        LogPastes::Full => format!("stored paste as {slug} ({size} bytes) from {ip}"),
        LogPastes::Url => format!("stored paste as {slug} ({size} bytes)"),
        LogPastes::Off => format!("stored a paste of {size} bytes"),
    };
    let timer = match ended {
        EndReason::Eof => return line,
        EndReason::IdleTimeout => "idle timeout",
        EndReason::TotalDeadline => "total deadline",
    };
    format!("{line}, ended by the {timer}: may be incomplete")
}

/// Shared TCP and HTTP write path: check quota, then insert, regenerating
/// the slug once on conflict.
pub async fn store_paste(
    ctx: &Arc<Ctx>,
    ip: IpAddr,
    body: Arc<Vec<u8>>,
    opts: PasteOpts,
) -> StoreOutcome {
    if ctx.config.max_pastes_per_source > 0 {
        let key = source_key(ip).to_string();
        let st = ctx.store.clone();
        match tokio::task::spawn_blocking(move || st.count_by_source_key(&key)).await {
            Ok(Ok(n)) if n >= ctx.config.max_pastes_per_source => {
                return StoreOutcome::SourceCapped
            }
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                tracing::error!("source cap query failed: {e}");
                return StoreOutcome::Error;
            }
            Err(e) => {
                tracing::error!("source cap query failed: task panicked: {e}");
                return StoreOutcome::Error;
            }
        }
        // Aggregate tier: one routed /48 must not multiply the per-/64 cap
        // 65,536x by rotating /64s.
        if let Some(key48) = source_key48(ip) {
            let cap48 = ctx
                .config
                .max_pastes_per_source
                .saturating_mul(AGGREGATE_FACTOR);
            let st = ctx.store.clone();
            match tokio::task::spawn_blocking(move || st.count_by_source_key48(key48)).await {
                Ok(Ok(n)) if n >= cap48 => return StoreOutcome::SourceCapped,
                Ok(Ok(_)) => {}
                Ok(Err(e)) => {
                    tracing::error!("/48 source cap query failed: {e}");
                    return StoreOutcome::Error;
                }
                Err(e) => {
                    tracing::error!("/48 source cap query failed: task panicked: {e}");
                    return StoreOutcome::Error;
                }
            }
        }
    }
    // Reject pastes that cannot fit even in an empty store. Otherwise make_room
    // can evict expired rows and live pastes older than half their retention.
    // If that cannot free enough space, refuse the upload and keep fresh pastes.
    let seal_overhead = if ctx.config.encrypt_at_rest {
        crate::crypto::SEAL_OVERHEAD
    } else {
        0
    };
    let need = body.len() as u64 + seal_overhead + ROW_OVERHEAD;
    if need > ctx.config.quota_bytes {
        tracing::error!(
            "paste of {} bytes cannot fit the quota at all, refusing paste from {}",
            body.len(),
            log_source(ctx.config.log_mode(), ip)
        );
        return StoreOutcome::QuotaFull;
    }
    // Make-room-then-insert races by at most one in-flight paste per
    // connection. Bounded overshoot beats a transaction on every paste.
    let st = ctx.store.clone();
    let quota = ctx.config.quota_bytes;
    let retention_days = ctx.config.retention_days;
    match tokio::task::spawn_blocking(move || st.make_room(need, quota, retention_days)).await {
        Ok(Ok(RoomOutcome::Fits { evicted: 0, .. })) => {}
        Ok(Ok(RoomOutcome::Fits { evicted, bytes })) => {
            // warn, not info: an attacker-inducible destruction event that
            // operators must see.
            tracing::warn!(
                "quota pressure: evicted {evicted} oldest pastes ({bytes} bytes) for {}",
                log_source(ctx.config.log_mode(), ip)
            );
        }
        Ok(Ok(RoomOutcome::Full)) => {
            tracing::warn!(
                "quota full and nothing old enough to evict, refusing paste from {}",
                log_source(ctx.config.log_mode(), ip)
            );
            return StoreOutcome::QuotaFull;
        }
        Ok(Err(e)) => {
            tracing::error!("quota eviction failed: {e}");
            return StoreOutcome::Error;
        }
        Err(e) => {
            tracing::error!("quota eviction failed: task panicked: {e}");
            return StoreOutcome::Error;
        }
    }
    let created = now_epoch();
    // Clamp here, in the single write path, so both doors agree: never past
    // the configured retention, never under a minute (a typoed ttl must not
    // create a paste that is dead before its URL prints).
    let max_ttl = ctx.config.retention_days as i64 * 86_400;
    let ttl = opts
        .ttl_secs
        .unwrap_or(max_ttl)
        .min(max_ttl)
        .max(60.min(max_ttl));
    let expires = created + ttl;
    let (token, token_hash) = delete_token();
    for attempt in 0..2 {
        // Fresh material each attempt: on a conflict the whole identity is
        // regenerated, plain slug and encryption token alike.
        let (url_slug, db_slug, stored) = if ctx.config.encrypt_at_rest {
            // The URL token is the key; the row keeps only its hashed id
            // and the sealed body. Log lines below carry the id, never the
            // token: journald must not hold what decrypts the database.
            let t = crate::crypto::token();
            let id = crate::crypto::token_id(&t);
            let sealed = Arc::new(crate::crypto::seal(&t, &body));
            (t, id, sealed)
        } else {
            let s = (ctx.slugs)();
            (s.clone(), s, body.clone())
        };
        let st = ctx.store.clone();
        let (s, b, ipstr, th) = (
            db_slug.clone(),
            stored.clone(),
            ip.to_string(),
            token_hash.clone(),
        );
        match tokio::task::spawn_blocking(move || {
            st.insert_paste_opts(NewPaste {
                slug: &s,
                body: &b[..],
                source_ip: &ipstr,
                created_at: created,
                expires_at: expires,
                burn: opts.burn,
                delete_token_hash: Some(&th),
                ended: opts.ended,
                lang: opts.lang,
            })
        })
        .await
        {
            Ok(Ok(true)) => {
                tracing::info!(
                    "{}",
                    stored_log_line(ctx.config.log_mode(), &db_slug, ip, body.len(), opts.ended)
                );
                return StoreOutcome::Stored {
                    slug: url_slug,
                    delete_token: token,
                    expires_at: expires,
                };
            }
            Ok(Ok(false)) if attempt == 0 => {}
            Ok(Ok(false)) => {
                tracing::error!("slug conflict twice in a row, refusing paste");
                return StoreOutcome::Error;
            }
            Ok(Err(e)) => {
                tracing::error!("insert failed: {e}");
                return StoreOutcome::Error;
            }
            Err(e) => {
                tracing::error!("insert failed: task panicked: {e}");
                return StoreOutcome::Error;
            }
        }
    }
    StoreOutcome::Error
}

/// The most a PROXY protocol header may take to arrive.
const PROXY_HEADER_LIMIT: Duration = Duration::from_secs(5);

/// The header's own limit: five seconds, or the idle timeout if shorter.
fn proxy_header_limit(idle: Duration) -> Duration {
    PROXY_HEADER_LIMIT.min(idle)
}

/// Logs a connection dropped for its PROXY protocol header, at most once in
/// ten seconds, like the connection cap in `accept_loop`.
fn warn_proxy_header(ctx: &Ctx, peer: IpAddr, read: &ProxyRead) {
    let why = match read {
        ProxyRead::TimedOut => "no PROXY protocol header arrived in time",
        ProxyRead::Truncated => "it closed inside its PROXY protocol header",
        _ => "it did not start with a valid PROXY protocol header",
    };
    let now = std::time::Instant::now();
    {
        let mut last = ctx.proxy_warned.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_some_and(|t| now.duration_since(t) < Duration::from_secs(10)) {
            return;
        }
        *last = Some(now);
    }
    tracing::warn!(
        "closed a TCP connection from {} without a reply: {why}. With tcp_proxy_protocol \
         on, a peer in trusted_proxies must start each connection with a PROXY protocol header",
        log_source(ctx.config.log_mode(), peer)
    );
}

async fn handle(mut stream: TcpStream, peer: IpAddr, ctx: Arc<Ctx>) {
    let started = tokio::time::Instant::now();
    // Bytes that came in with the PROXY header and belong to the paste.
    let mut early = Vec::new();
    let ip =
        if ctx.config.tcp_proxy_protocol && ctx.trusted_proxies.iter().any(|n| n.contains(&peer)) {
            let limit = proxy_header_limit(Duration::from_secs(ctx.config.idle_timeout_secs));
            match read_proxy_header(&mut stream, limit).await {
                Ok(ProxyRead::Header { source, rest }) => {
                    early = rest;
                    source.unwrap_or(peer)
                }
                // Connected and closed, as a plain TCP health check does.
                Ok(ProxyRead::Closed) => return,
                Ok(bad) => {
                    warn_proxy_header(&ctx, peer, &bad);
                    return;
                }
                Err(e) => {
                    tracing::debug!("read from {}: {e}", log_source(ctx.config.log_mode(), peer));
                    return;
                }
            }
        } else {
            peer
        };

    // Policy order: ban, rate, size and then the upload budget (both inside
    // the read), probe, quota.
    if ctx.bans.is_banned(ip, now_epoch()) {
        return; // banned sources get silence, not a protocol
    }
    let _guard = match try_source(&ctx, ip) {
        Some(g) => g,
        None => {
            reply_and_close(&mut stream, b"scrip: too many connections\n").await;
            return;
        }
    };
    let admit = ctx.limiter.try_acquire(ip, std::time::Instant::now());
    if admit.refused() {
        note_rate_refusal(&ctx, ip, admit).await;
        reply_and_close(&mut stream, b"scrip: rate limited, try again later\n").await;
        return;
    }

    let cap = ctx.config.max_paste_bytes as usize;
    // The total deadline counts from the accept, header time included.
    let total =
        Duration::from_secs(ctx.config.total_deadline_secs).saturating_sub(started.elapsed());
    // Holds the bytes of this upload until `store_paste` returns. Every way
    // out drops it before writing a reply, which may take seconds.
    let mut budget = ctx.inflight.guard();
    let outcome = match read_paste(
        &mut (&early[..]).chain(&mut stream),
        cap,
        Duration::from_secs(ctx.config.idle_timeout_secs),
        total,
        &mut |n| budget.take(n),
    )
    .await
    {
        Ok(o) => o,
        Err(e) => {
            tracing::debug!("read from {}: {e}", log_source(ctx.config.log_mode(), ip));
            return;
        }
    };

    let (body, ended) = match outcome {
        ReadOutcome::Empty => return,
        ReadOutcome::TooLarge => {
            drop(budget);
            let msg = format!("scrip: paste too large (max {cap} bytes)\n");
            reply_and_close(&mut stream, msg.as_bytes()).await;
            return;
        }
        // No strike toward an auto-ban: the server is full, not abused.
        ReadOutcome::Busy => {
            drop(budget);
            warn_budget_full(&ctx);
            reply_and_close(&mut stream, BUSY_MSG.as_bytes()).await;
            return;
        }
        // Scanners send blank lines; treat them like an empty read.
        ReadOutcome::Complete(b, _) if b.trim_ascii().is_empty() => return,
        ReadOutcome::Complete(b, ended) => (Arc::new(b), ended),
    };

    if let Some(kind) = probe_kind(&body) {
        drop((body, budget));
        tracing::info!(
            "refused {kind} probe from {}",
            log_source(ctx.config.log_mode(), ip)
        );
        let msg = format!("scrip: refused {kind} probe; prepend a line to paste it anyway\n");
        reply_and_close(&mut stream, msg.as_bytes()).await;
        return;
    }

    let opts = PasteOpts {
        ended,
        ..Default::default()
    };
    let stored = store_paste(&ctx, ip, body, opts).await;
    drop(budget);
    match stored {
        StoreOutcome::Stored {
            slug, delete_token, ..
        } => {
            let reply = success_reply(
                &ctx.config.base_url,
                &slug,
                &delete_token,
                ctx.config.tcp_delete_hint,
            );
            reply_and_close(&mut stream, reply.as_bytes()).await;
        }
        StoreOutcome::QuotaFull => reply_and_close(&mut stream, b"scrip: storage full\n").await,
        StoreOutcome::SourceCapped => {
            reply_and_close(&mut stream, SOURCE_CAPPED_MSG.as_bytes()).await
        }
        StoreOutcome::Error => reply_and_close(&mut stream, b"scrip: internal error\n").await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_takes_up_to_exactly_its_max_and_refuses_a_byte_more() {
        let budget = Arc::new(ByteBudget::new(100));
        let mut a = budget.guard();
        assert!(a.take(60));
        let mut b = budget.guard();
        assert!(b.take(40), "a step to exactly the max is taken");
        assert_eq!(budget.held(), 100);
        assert!(!b.take(1), "one byte more is refused");
        assert!(!a.take(1));
        assert_eq!(budget.held(), 100, "a refusal changes nothing");
        drop(b);
        assert_eq!(budget.held(), 60);
        assert!(!a.take(41));
        assert_eq!(budget.held(), 60, "a refused step is not taken in part");
        assert!(a.take(40));
        assert_eq!(budget.held(), 100);
        drop(a);
        assert_eq!(budget.held(), 0, "a dropped guard gives back all it took");
    }

    #[test]
    fn budget_refuses_a_step_that_would_overflow() {
        let budget = Arc::new(ByteBudget::new(usize::MAX));
        let mut a = budget.guard();
        assert!(a.take(usize::MAX - 1));
        assert!(!budget.guard().take(2));
        assert_eq!(budget.held(), usize::MAX - 1);
        let mut empty = budget.guard();
        assert!(empty.take(0));
        drop(empty);
        drop(a);
        assert_eq!(budget.held(), 0);
    }

    #[test]
    fn budget_holds_across_threads() {
        let budget = Arc::new(ByteBudget::new(1000));
        let taken: usize = std::thread::scope(|s| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let budget = budget.clone();
                    s.spawn(move || {
                        let mut g = budget.guard();
                        let mut n = 0;
                        for _ in 0..100 {
                            if g.take(3) {
                                n += 3;
                            }
                        }
                        // The guard goes back with the count, so it lives
                        // until every thread has finished.
                        (n, g)
                    })
                })
                .collect();
            let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
            let sum = results.iter().map(|(n, _)| n).sum();
            assert_eq!(budget.held(), sum);
            sum
        });
        assert!(taken <= 1000 && taken > 1000 - 3, "{taken}");
        assert_eq!(budget.held(), 0);
    }

    #[test]
    fn proxy_header_limit_is_five_seconds_or_the_idle_timeout() {
        let s = Duration::from_secs;
        assert_eq!(proxy_header_limit(s(1)), s(1));
        assert_eq!(proxy_header_limit(s(5)), s(5));
        assert_eq!(proxy_header_limit(s(30)), s(5));
    }

    #[test]
    fn log_source_follows_the_knob_too() {
        let v4: IpAddr = "203.0.113.5".parse().unwrap();
        let v6: IpAddr = "2001:db8:1:2:3:4:5:6".parse().unwrap();
        // "full" is the only mode that may name the exact address
        assert_eq!(log_source(LogPastes::Full, v4), "203.0.113.5");
        assert_eq!(log_source(LogPastes::Full, v6), "2001:db8:1:2:3:4:5:6");
        // the others degrade to the key the limits are enforced on, which
        // is still correlatable but is not the author's address
        assert_eq!(log_source(LogPastes::Url, v6), "2001:db8:1:2::");
        assert_eq!(log_source(LogPastes::Off, v6), "2001:db8:1:2::");
        for mode in [LogPastes::Url, LogPastes::Off] {
            assert!(
                !log_source(mode, v6).contains("3:4:5:6"),
                "{mode:?} must not log the host part of a v6 address"
            );
        }
    }

    #[test]
    fn stored_log_line_shapes_follow_the_knob() {
        let ip: IpAddr = "203.0.113.5".parse().unwrap();
        let eof = EndReason::Eof;
        assert_eq!(
            stored_log_line(LogPastes::Full, "abcd1234", ip, 7, eof),
            "stored paste as abcd1234 (7 bytes) from 203.0.113.5"
        );
        let url = stored_log_line(LogPastes::Url, "abcd1234", ip, 7, eof);
        assert_eq!(url, "stored paste as abcd1234 (7 bytes)");
        assert!(!url.contains("203.0.113.5"), "url mode must not log the IP");
        let off = stored_log_line(LogPastes::Off, "abcd1234", ip, 7, eof);
        assert_eq!(off, "stored a paste of 7 bytes");
        assert!(!off.contains("abcd1234"), "off mode must not log the slug");

        let idle = EndReason::IdleTimeout;
        assert_eq!(
            stored_log_line(LogPastes::Full, "abcd1234", ip, 7, idle),
            "stored paste as abcd1234 (7 bytes) from 203.0.113.5, \
             ended by the idle timeout: may be incomplete"
        );
        let url = stored_log_line(LogPastes::Url, "abcd1234", ip, 7, idle);
        assert_eq!(
            url,
            "stored paste as abcd1234 (7 bytes), ended by the idle timeout: may be incomplete"
        );
        assert!(!url.contains("203.0.113.5"), "url mode must not log the IP");
        let off = stored_log_line(LogPastes::Off, "abcd1234", ip, 7, idle);
        assert_eq!(
            off,
            "stored a paste of 7 bytes, ended by the idle timeout: may be incomplete"
        );
        assert!(!off.contains("abcd1234"), "off mode must not log the slug");
        assert!(!off.contains("203.0.113.5"), "off mode must not log the IP");

        let deadline = EndReason::TotalDeadline;
        assert_eq!(
            stored_log_line(LogPastes::Full, "abcd1234", ip, 7, deadline),
            "stored paste as abcd1234 (7 bytes) from 203.0.113.5, \
             ended by the total deadline: may be incomplete"
        );
        let url = stored_log_line(LogPastes::Url, "abcd1234", ip, 7, deadline);
        assert_eq!(
            url,
            "stored paste as abcd1234 (7 bytes), ended by the total deadline: may be incomplete"
        );
        assert!(!url.contains("203.0.113.5"), "url mode must not log the IP");
        let off = stored_log_line(LogPastes::Off, "abcd1234", ip, 7, deadline);
        assert_eq!(
            off,
            "stored a paste of 7 bytes, ended by the total deadline: may be incomplete"
        );
        assert!(!off.contains("abcd1234"), "off mode must not log the slug");
        assert!(!off.contains("203.0.113.5"), "off mode must not log the IP");
    }

    #[test]
    fn success_reply_shape_follows_the_hint() {
        let url = "https://t.local/abcd1234";
        assert_eq!(
            success_reply("https://t.local", "abcd1234", "deadbeef", false),
            format!("{url}\n")
        );
        assert_eq!(
            success_reply("https://t.local", "abcd1234", "deadbeef", true),
            format!("{url}\ndelete: curl -X DELETE -H 'X-Delete-Token: deadbeef' '{url}'\n")
        );
    }

    #[tokio::test]
    async fn burn_paste_uses_the_two_line_reply_when_the_hint_is_on() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            db_path: dir.path().join("t.db"),
            base_url: "https://t.local".into(),
            tcp_delete_hint: true,
            ..Default::default()
        };
        let store = crate::store::Store::open(&config.db_path).unwrap();
        let ctx = Arc::new(Ctx::new(config, store));
        let outcome = store_paste(
            &ctx,
            "::1".parse().unwrap(),
            Arc::new(b"burn".to_vec()),
            PasteOpts {
                burn: true,
                ..Default::default()
            },
        )
        .await;
        let StoreOutcome::Stored {
            slug, delete_token, ..
        } = outcome
        else {
            panic!("burn paste was not stored");
        };
        let reply = success_reply(
            &ctx.config.base_url,
            &slug,
            &delete_token,
            ctx.config.tcp_delete_hint,
        );
        assert_eq!(reply.lines().count(), 2, "{reply:?}");
        assert_eq!(
            reply.lines().next().unwrap(),
            format!("https://t.local/{slug}")
        );
        assert!(reply.lines().nth(1).unwrap().starts_with("delete: curl "));
    }
}

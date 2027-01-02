//! The command line client, `client/scrip`, run with `sh` against a test
//! server on 127.0.0.1, with HOME and XDG_STATE_HOME in a temporary folder.
//! A test that runs the script skips itself, with a line on stderr, when `sh`
//! or `curl` is not on the PATH. One that is there and fails fails the test.
#![cfg(unix)]

mod support;

use std::ffi::OsString;
use std::fs::Permissions;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use support::{far, get, request, serve, TestServer};

const SCRIPT: &str = include_str!("../client/scrip");
const SCRIPT_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/client/scrip");
const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// Why the script cannot run here, if it cannot. Only a program that is not
/// there counts: a curl that is there but broken fails the tests.
fn missing_tool() -> Option<String> {
    let probes: [(&str, &[&str]); 2] = [("sh", &["-c", "exit 0"]), ("curl", &["--version"])];
    for (tool, args) in probes {
        let started = Command::new(tool)
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        match started {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Some(format!("no {tool} on the PATH"));
            }
            Err(e) => panic!("{tool} is on the PATH but does not start: {e}"),
            Ok(_) => {}
        }
    }
    None
}

/// True when `test` cannot run here. The reason goes to stderr past the
/// harness's capture, so that it shows in the log of a passing run too.
fn skip(test: &str) -> bool {
    let Some(why) = missing_tool() else {
        return false;
    };
    let _ = writeln!(std::io::stderr(), "skipping {test}: {why}");
    true
}

/// A test server that takes as many pastes a minute as a test sends.
async fn server() -> TestServer {
    serve(|c| {
        c.rate_per_minute = 6000.0;
        c.rate_burst = 1000.0;
    })
    .await
}

/// One user of the client, with a home of their own in a temporary folder
/// and SCRIP_URL pointing at a server on 127.0.0.1.
struct User {
    dir: tempfile::TempDir,
    url: Option<String>,
    /// XDG_STATE_HOME, or None to leave it unset.
    state_home: Option<PathBuf>,
    path: OsString,
}

impl User {
    fn new(port: u16) -> User {
        let dir = tempfile::tempdir().unwrap();
        for sub in ["home", "work"] {
            std::fs::create_dir(dir.path().join(sub)).unwrap();
        }
        let state_home = Some(dir.path().join("state"));
        User {
            dir,
            url: Some(format!("http://127.0.0.1:{port}")),
            state_home,
            path: std::env::var_os("PATH").unwrap_or_default(),
        }
    }

    fn home(&self) -> PathBuf {
        self.dir.path().join("home")
    }

    /// The folder the script runs in.
    fn work(&self) -> PathBuf {
        self.dir.path().join("work")
    }

    /// Where the script keeps the tokens. A relative XDG_STATE_HOME does not
    /// count, as the XDG spec says.
    fn folder(&self) -> PathBuf {
        match &self.state_home {
            Some(p) if p.is_absolute() => p.join("scrip"),
            _ => self.home().join(".local/state/scrip"),
        }
    }

    fn tokens(&self) -> PathBuf {
        self.folder().join("tokens")
    }

    /// A file in the work folder with these bytes, as an argument.
    fn file(&self, name: &str, bytes: &[u8]) -> String {
        let p = self.work().join(name);
        std::fs::write(&p, bytes).unwrap();
        p.to_str().unwrap().to_string()
    }

    /// Writes the token file the way earlier runs would have, and returns
    /// its bytes.
    fn seed(&self, text: &str) -> Vec<u8> {
        std::fs::create_dir_all(self.folder()).unwrap();
        std::fs::set_permissions(self.folder(), Permissions::from_mode(0o700)).unwrap();
        std::fs::write(self.tokens(), text).unwrap();
        std::fs::set_permissions(self.tokens(), Permissions::from_mode(0o600)).unwrap();
        text.as_bytes().to_vec()
    }

    /// Starts `script` with sh, in a clean environment, with `input` on its
    /// standard input.
    fn spawn(&self, script: &Path, args: &[&str], input: &[u8]) -> Child {
        let mut cmd = Command::new("sh");
        cmd.arg(script)
            .args(args)
            .env_clear()
            .env("PATH", &self.path)
            .env("HOME", self.home())
            .current_dir(self.work())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(state_home) = &self.state_home {
            cmd.env("XDG_STATE_HOME", state_home);
        }
        if let Some(url) = &self.url {
            cmd.env("SCRIP_URL", url);
        }
        let mut child = cmd.spawn().unwrap();
        // The script may exit without reading its input.
        let _ = child.stdin.take().unwrap().write_all(input);
        child
    }

    fn run_script(&self, script: &Path, args: &[&str], input: &[u8]) -> Output {
        finish(self.spawn(script, args, input))
    }

    fn run(&self, args: &[&str], input: &[u8]) -> Output {
        self.run_script(Path::new(SCRIPT_PATH), args, input)
    }
}

/// Waits for a run of the script and collects its output. A run that takes
/// more than a minute is killed, so that a hang fails the test and not the
/// whole CI job.
fn finish(mut child: Child) -> Output {
    let drain = |mut pipe: Box<dyn Read + Send>| {
        std::thread::spawn(move || {
            let mut v = Vec::new();
            let _ = pipe.read_to_end(&mut v);
            v
        })
    };
    let stdout = drain(Box::new(child.stdout.take().unwrap()));
    let stderr = drain(Box::new(child.stderr.take().unwrap()));
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("the script ran for more than a minute");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    Output {
        status,
        stdout: stdout.join().unwrap(),
        stderr: stderr.join().unwrap(),
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The link a paste printed, which has to be all it printed.
fn printed_url(o: &Output) -> String {
    assert!(
        o.status.success(),
        "{:?}, stderr {:?}",
        o.status,
        text(&o.stderr)
    );
    assert!(o.stderr.is_empty(), "stderr {:?}", text(&o.stderr));
    let out = text(&o.stdout);
    let url = out
        .strip_suffix('\n')
        .unwrap_or_else(|| panic!("no newline after the link: {out:?}"));
    assert!(!url.contains('\n'), "more than the link: {out:?}");
    assert!(url.starts_with("https://t.local/"), "{url:?}");
    url.to_string()
}

fn slug_of(url: &str) -> String {
    url.rsplit('/').next().unwrap().to_string()
}

fn raw(port: u16, slug: &str) -> (u16, Vec<u8>) {
    let (st, _, body) = get(port, &format!("/raw/{slug}"));
    (st, body)
}

/// The token file as (slug, token, expiry) lines.
fn lines(user: &User) -> Vec<(String, String, i64)> {
    let file = std::fs::read_to_string(user.tokens()).unwrap();
    assert!(file.is_empty() || file.ends_with('\n'), "{file:?}");
    file.lines()
        .map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            assert_eq!(f.len(), 3, "not slug, token and expiry: {l:?}");
            (f[0].to_string(), f[1].to_string(), f[2].parse().unwrap())
        })
        .collect()
}

fn slugs(user: &User) -> Vec<String> {
    lines(user).into_iter().map(|l| l.0).collect()
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

/// The names in a folder, sorted.
fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn which(tool: &str, path: &OsString) -> Option<PathBuf> {
    std::env::split_paths(path)
        .map(|dir| dir.join(tool))
        .find(|p| {
            std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
}

/// A server on 127.0.0.1 that gives every request the same answer, for
/// replies a real scrip never sends. Dropping it stops it.
struct FakeServer {
    port: u16,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl FakeServer {
    fn new(status: u16, body: Vec<u8>) -> FakeServer {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = std::thread::spawn({
            let (hits, stop) = (hits.clone(), stop.clone());
            move || {
                for conn in listener.incoming() {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    if let Ok(mut conn) = conn {
                        answer(&mut conn, status, &body, &hits);
                    }
                }
            }
        });
        FakeServer {
            port,
            hits,
            stop,
            thread: Some(thread),
        }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// How many requests arrived in full.
    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }
}

impl Drop for FakeServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wakes the accept, which then sees the flag.
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Reads a whole request, counts it, then answers it. The count comes
/// first, so it is in place before the client can see the answer.
fn answer(conn: &mut TcpStream, status: u16, body: &[u8], hits: &AtomicUsize) {
    let _ = conn.set_read_timeout(Some(Duration::from_secs(10)));
    let mut req = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut want = None;
    loop {
        if want.is_none() {
            if let Some(end) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&req[..end]).to_ascii_lowercase();
                let len = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                want = Some(end + 4 + len);
            }
        }
        if want.is_some_and(|w| req.len() >= w) {
            break;
        }
        match conn.read(&mut chunk) {
            Ok(n) if n > 0 => req.extend_from_slice(&chunk[..n]),
            _ => return,
        }
    }
    hits.fetch_add(1, Ordering::SeqCst);
    let head = format!(
        "HTTP/1.1 {status} Fake\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = conn
        .write_all(head.as_bytes())
        .and_then(|()| conn.write_all(body));
}

/// A reply in the shape of the JSON reply to a paste, with these values.
fn reply(v: &[String; 4]) -> Vec<u8> {
    format!(
        "{{\"url\":\"{}\",\"raw_url\":\"{}\",\"delete_token\":\"{}\",\"expires_at\":{}}}\n",
        v[0], v[1], v[2], v[3]
    )
    .into_bytes()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_server_serves_the_client_with_its_base_url_as_default() {
    for base in [
        "https://t.local",
        "http://paste.example.com:8080/p/a_b~c.d-e",
    ] {
        let sv = serve(|c| c.base_url = base.into()).await;
        let (st, h, body) = get(sv.port, "/assets/scrip");
        assert_eq!(st, 200, "{base}");
        assert_eq!(h["content-type"], "text/plain; charset=utf-8");
        assert_eq!(h["x-content-type-options"], "nosniff");
        let expected = SCRIPT.replacen(
            "\ndefault_url=''\n",
            &format!("\ndefault_url='{base}'\n"),
            1,
        );
        assert_ne!(expected, SCRIPT, "the script has lost its default_url line");
        assert_eq!(text(&body), expected, "{base}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_default_stays_empty_for_a_base_url_off_the_pattern() {
    for base in [
        "https://t.local/it's",
        "https://t.local/$(touch x)",
        "https://t.local/`touch x`",
        "https://t.local/a b",
        "https://t.local/a\nb",
        "http://[::1]:8080",
        "https://t.local:8080x",
    ] {
        let sv = serve(|c| c.base_url = base.into()).await;
        let (st, _, body) = get(sv.port, "/assets/scrip");
        assert_eq!(st, 200, "{base:?}");
        assert_eq!(text(&body), SCRIPT, "{base:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_banned_client_does_not_get_the_client() {
    let sv = serve(|_| {}).await;
    sv.ctx
        .bans
        .replace(vec![("203.0.113.0/24".parse().unwrap(), None)]);
    let (st, _, body) = request(
        sv.port,
        "GET /assets/scrip HTTP/1.0\r\nHost: t.local\r\nX-Forwarded-For: 203.0.113.9\r\n\r\n",
        b"",
    );
    assert_eq!(st, 403);
    assert!(!text(&body).contains("default_url"), "{body:?}");
    let (st, _, _) = get(sv.port, "/assets/scrip");
    assert_eq!(st, 200, "an unbanned client still gets it");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_landing_page_shows_the_install_line() {
    let sv = serve(|_| {}).await;
    let (st, _, body) = get(sv.port, "/");
    assert_eq!(st, 200);
    let page = text(&body);
    let line = "curl -o ~/.local/bin/scrip https://t.local/assets/scrip &amp;&amp; chmod +x ~/.local/bin/scrip";
    assert!(page.contains(&format!("data-cmd=\"{line}\"")), "{page}");
    assert!(!page.contains("| sh"), "a pipe into a shell: {page}");
}

#[tokio::test(flavor = "multi_thread")]
async fn pastes_a_file_and_standard_input() {
    if skip("pastes_a_file_and_standard_input") {
        return;
    }
    let sv = server().await;
    let user = User::new(sv.port);
    let bytes = b"fn main() {}\n\x00\xff and no newline at the end";
    let file = user.file("main.rs", bytes);

    let from_file = printed_url(&user.run(&[&file], b""));
    let from_stdin = printed_url(&user.run(&[], bytes));
    assert_ne!(from_file, from_stdin);
    for url in [&from_file, &from_stdin] {
        assert_eq!(raw(sv.port, &slug_of(url)), (200, bytes.to_vec()), "{url}");
    }

    assert_eq!(mode(&user.folder()), 0o700);
    assert_eq!(mode(&user.tokens()), 0o600);
    assert_eq!(slugs(&user), [slug_of(&from_file), slug_of(&from_stdin)]);
    for (slug, token, expires) in lines(&user) {
        assert_eq!(token.len(), 32);
        let stored = sv.ctx.store.get_stored(&slug).unwrap().unwrap();
        assert_eq!(expires, stored.expires_at);
    }
    assert_eq!(
        entries(&user.folder()),
        ["tokens"],
        "a temporary file or the lock is left"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn ttl_and_burn_reach_the_server() {
    if skip("ttl_and_burn_reach_the_server") {
        return;
    }
    let sv = server().await;
    let user = User::new(sv.port);
    let file = user.file("f", b"hello\n");
    let near = |expires: i64, secs: i64| (now() + secs - 10..=now() + secs + 10).contains(&expires);

    let slug = slug_of(&printed_url(&user.run(&["-t", "10m", &file], b"")));
    let stored = sv.ctx.store.get_stored(&slug).unwrap().unwrap();
    assert!(near(stored.expires_at, 600), "{}", stored.expires_at);
    assert_eq!(sv.ctx.store.burn_status(&slug).unwrap(), Some(false));

    let slug = slug_of(&printed_url(&user.run(&["-b", &file], b"")));
    assert_eq!(sv.ctx.store.burn_status(&slug).unwrap(), Some(true));

    let slug = slug_of(&printed_url(&user.run(&["-b", "-t", "2h", &file], b"")));
    assert_eq!(sv.ctx.store.burn_status(&slug).unwrap(), Some(true));

    // Each line keeps the expiry the server answered with.
    let l = lines(&user);
    assert!(near(l[0].2, 600), "{l:?}");
    assert!(near(l[1].2, 30 * 86_400), "{l:?}");
    assert!(near(l[2].2, 7_200), "{l:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn rm_by_link_or_slug_deletes_the_paste_and_its_line() {
    if skip("rm_by_link_or_slug_deletes_the_paste_and_its_line") {
        return;
    }
    let sv = server().await;
    let user = User::new(sv.port);
    let urls: Vec<String> = (0..3)
        .map(|i| printed_url(&user.run(&[], format!("paste {i}\n").as_bytes())))
        .collect();
    let ids: Vec<String> = urls.iter().map(|u| slug_of(u)).collect();
    let deleted = |o: Output, slug: &str| {
        assert!(o.status.success(), "{:?}: {}", o.status, text(&o.stderr));
        assert!(o.stdout.is_empty() && o.stderr.is_empty(), "{o:?}");
        assert_eq!(raw(sv.port, slug).0, 404, "{slug} is still there");
    };

    deleted(user.run(&["rm", &urls[0]], b""), &ids[0]);
    assert_eq!(slugs(&user), [ids[1].clone(), ids[2].clone()]);
    deleted(user.run(&["rm", &ids[1]], b""), &ids[1]);
    assert_eq!(slugs(&user), [ids[2].clone()]);
    // A link to a line range still names the paste.
    deleted(
        user.run(&["rm", &format!("{}#L1-L2", urls[2])], b""),
        &ids[2],
    );
    assert!(slugs(&user).is_empty());
    assert_eq!(entries(&user.folder()), ["tokens"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn rm_of_a_paste_already_gone_drops_its_line() {
    if skip("rm_of_a_paste_already_gone_drops_its_line") {
        return;
    }
    let sv = server().await;
    let user = User::new(sv.port);
    let slug = slug_of(&printed_url(&user.run(&[], b"soon gone\n")));
    assert!(sv.ctx.store.delete_paste(&slug).unwrap());

    let o = user.run(&["rm", &slug], b"");
    assert!(o.status.success(), "{:?}: {}", o.status, text(&o.stderr));
    assert!(o.stdout.is_empty());
    assert!(
        text(&o.stderr).contains("was already gone"),
        "{}",
        text(&o.stderr)
    );
    assert!(slugs(&user).is_empty());

    // With the line gone, there is nothing left to send.
    let o = user.run(&["rm", &slug], b"");
    assert_eq!(o.status.code(), Some(1));
    assert!(
        text(&o.stderr).contains("no delete token for"),
        "{}",
        text(&o.stderr)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_error_reply_leaves_the_token_file_alone() {
    if skip("an_error_reply_leaves_the_token_file_alone") {
        return;
    }
    let sv = serve(|c| c.max_paste_bytes = 16).await;
    let mut user = User::new(sv.port);
    // The expired line stays too: a run that fails does not rewrite the file.
    let seeded = user.seed(&format!("live1 {TOKEN} {}\nold1 {TOKEN} 1\n", far()));
    let untouched = |user: &User| {
        assert_eq!(std::fs::read(user.tokens()).unwrap(), seeded);
        assert_eq!(entries(&user.folder()), ["tokens"]);
    };

    let o = user.run(&[&user.file("big", &[b'x'; 100])], b"");
    assert_eq!(o.status.code(), Some(1));
    assert!(o.stdout.is_empty());
    let err = text(&o.stderr);
    assert!(
        err.contains("413") && err.contains("paste too large"),
        "{err:?}"
    );
    untouched(&user);

    // Only the printable ASCII of the first line of an error page reaches
    // the terminal.
    let fake = FakeServer::new(
        500,
        b"\x1b]0;owned\x07\x1b[2J\xc2\x9b31m\x9bboom\r\nsecond line\n".to_vec(),
    );
    user.url = Some(fake.url());
    let o = user.run(&[&user.file("small", b"hi\n")], b"");
    assert_eq!(o.status.code(), Some(1));
    assert!(o.stdout.is_empty());
    assert_eq!(
        text(&o.stderr),
        "scrip: the server answered 500: ]0;owned[2J31mboom\n"
    );
    untouched(&user);

    // A delete that fails keeps the line.
    let o = user.run(&["rm", "live1"], b"");
    assert_eq!(o.status.code(), Some(1));
    assert!(
        text(&o.stderr).contains("answered 500"),
        "{}",
        text(&o.stderr)
    );
    assert_eq!(fake.hits(), 2);
    untouched(&user);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_expired_line_is_dropped_on_the_next_run() {
    if skip("an_expired_line_is_dropped_on_the_next_run") {
        return;
    }
    let sv = server().await;
    let user = User::new(sv.port);
    // The last line has no newline, as after an edit by hand, and stays.
    user.seed(&format!(
        "old1 {TOKEN} 1\nnot a line\nkeep1 {TOKEN} {}",
        far()
    ));
    let slug = slug_of(&printed_url(&user.run(&[], b"new\n")));
    assert_eq!(slugs(&user), ["keep1".to_string(), slug]);
}

#[test]
fn a_fake_reply_cannot_run_anything() {
    if skip("a_fake_reply_cannot_run_anything") {
        return;
    }
    let mut user = User::new(0);
    let root = user.dir.path().to_path_buf();
    let victim = root.join("victim");
    std::fs::create_dir(&victim).unwrap();
    std::fs::write(victim.join("keep"), b"").unwrap();
    let file = user.file("f", b"hello\n");
    let seeded = user.seed(&format!("keep1 {TOKEN} {}\n", far()));
    let good = [
        "https://t.local/abcd1234".to_string(),
        "https://t.local/raw/abcd1234".to_string(),
        TOKEN.to_string(),
        far().to_string(),
    ];

    for (f, field) in ["url", "raw_url", "delete_token", "expires_at"]
        .into_iter()
        .enumerate()
    {
        for i in 0..5 {
            let marker = root.join(format!("ran-{field}-{i}"));
            let m = marker.display();
            let payload = match i {
                0 => format!("$(touch {m})"),
                1 => format!("`touch {m}`"),
                2 => format!("'; rm -rf {}; touch {m}; '", victim.display()),
                3 => format!("\ntouch {m}\n"),
                _ => format!("\\\"; touch {m}; \\\""),
            };
            let mut values = good.clone();
            values[f].push_str(&payload);
            let fake = FakeServer::new(200, reply(&values));
            user.url = Some(fake.url());
            let o = user.run(&[&file], b"");
            let case = format!("{field} + {payload:?}");
            assert_eq!(o.status.code(), Some(1), "{case}: {}", text(&o.stderr));
            assert!(o.stdout.is_empty(), "{case}: {}", text(&o.stdout));
            assert!(
                text(&o.stderr).contains("not the one scrip expects"),
                "{case}: {}",
                text(&o.stderr)
            );
            assert_eq!(fake.hits(), 1, "{case}: the reply never reached the script");
            assert!(!marker.exists(), "{case} ran");
            assert!(victim.join("keep").exists(), "{case} deleted the victim");
            assert_eq!(std::fs::read(user.tokens()).unwrap(), seeded, "{case}");
            assert_eq!(entries(&user.folder()), ["tokens"], "{case}");
            assert_eq!(entries(&user.work()), ["f"], "{case}");
        }
    }

    // The same fake server with clean values is believed, so the refusals
    // above came from the values.
    let fake = FakeServer::new(200, reply(&good));
    user.url = Some(fake.url());
    assert_eq!(printed_url(&user.run(&[&file], b"")), good[0]);
    assert_eq!(slugs(&user), ["keep1", "abcd1234"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn no_command_line_carries_a_token() {
    if skip("no_command_line_carries_a_token") {
        return;
    }
    let sv = server().await;
    let mut user = User::new(sv.port);
    // Every program the script runs goes through a shim that logs its
    // arguments: what `ps` would show.
    let log = user.dir.path().join("argv.log");
    let shims = user.dir.path().join("shims");
    std::fs::create_dir(&shims).unwrap();
    let tools = [
        "curl", "sed", "cat", "head", "tr", "date", "mkdir", "chmod", "mv", "rm", "rmdir", "sleep",
        "printf",
    ];
    for tool in tools {
        let Some(real) = which(tool, &user.path) else {
            continue;
        };
        let shim = shims.join(tool);
        std::fs::write(
            &shim,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"{tool} $*\" >>'{}'\nexec '{}' \"$@\"\n",
                log.display(),
                real.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&shim, Permissions::from_mode(0o755)).unwrap();
    }
    let mut path = OsString::from(&shims);
    path.push(":");
    path.push(&user.path);
    user.path = path;

    let first = printed_url(&user.run(&[], b"one\n"));
    let second = printed_url(&user.run(&["-b", "-t", "1h"], b"two\n"));
    let l = lines(&user);
    let argv = std::fs::read_to_string(&log).unwrap();
    assert_eq!(
        argv.lines().filter(|a| a.starts_with("curl ")).count(),
        2,
        "{argv}"
    );
    // A link from the server is as private as the token until it is shared.
    for secret in [&l[0].1, &l[1].1, &slug_of(&first), &slug_of(&second)] {
        assert!(
            !argv.contains(secret.as_str()),
            "{secret} on a command line:\n{argv}"
        );
    }

    assert!(user.run(&["rm", &first], b"").status.success());
    assert!(sv.ctx.store.delete_paste(&slug_of(&second)).unwrap());
    assert!(user.run(&["rm", &second], b"").status.success());
    let argv = std::fs::read_to_string(&log).unwrap();
    assert_eq!(
        argv.lines().filter(|a| a.starts_with("curl ")).count(),
        4,
        "{argv}"
    );
    for token in [&l[0].1, &l[1].1] {
        assert!(
            !argv.contains(token.as_str()),
            "{token} on a command line:\n{argv}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn pastes_that_end_at_once_keep_every_line() {
    if skip("pastes_that_end_at_once_keep_every_line") {
        return;
    }
    let sv = server().await;
    let user = User::new(sv.port);
    let runs: Vec<Child> = (0..8)
        .map(|i| {
            user.spawn(
                Path::new(SCRIPT_PATH),
                &[],
                format!("paste {i}\n").as_bytes(),
            )
        })
        .collect();
    let mut want: Vec<String> = runs
        .into_iter()
        .map(|run| slug_of(&printed_url(&finish(run))))
        .collect();
    let mut got = slugs(&user);
    want.sort();
    got.sort();
    assert_eq!(got, want);
    assert_eq!(entries(&user.folder()), ["tokens"]);
}

/// A run that receives a trapped signal while its release `rmdir` is running
/// has saved its token and its lock is gone. Cleanup must not remove the lock
/// a second run has taken, and must not report the saved token as lost.
#[tokio::test(flavor = "multi_thread")]
async fn a_signal_while_releasing_the_lock_does_not_delete_the_next_lock() {
    if skip("a_signal_while_releasing_the_lock_does_not_delete_the_next_lock") {
        return;
    }
    let sv = server().await;
    let mut user = User::new(sv.port);
    let real = which("rmdir", &user.path).expect("rmdir on the PATH");
    let shims = user.dir.path().join("shims");
    std::fs::create_dir(&shims).unwrap();
    let flags = user.dir.path().join("flags");
    std::fs::create_dir(&flags).unwrap();
    let shim = shims.join("rmdir");
    std::fs::write(
        &shim,
        format!(
            r#"#!/bin/sh
real='{}'
flags='{}'
case "$1" in */lock) ;; *) exec "$real" "$@" ;; esac
if [ ! -e "$flags/started" ]; then
  : > "$flags/started"
  printf '%s\n' "$PPID" > "$flags/parent"
  "$real" "$@" || exit $?
  : > "$flags/removed"
  i=0
  while [ ! -d "$1" ] && [ "$i" -lt 200 ]; do
    sleep 0.05
    i=$((i + 1))
  done
  if [ -d "$1" ]; then : > "$flags/next"; fi
  kill -TERM "$PPID" 2>/dev/null
  exit 0
fi
if [ "$PPID" = "$(cat "$flags/parent" 2>/dev/null)" ]; then
  exec "$real" "$@"
fi
i=0
while [ ! -e "$flags/last" ] && [ "$i" -lt 200 ]; do
  sleep 0.05
  i=$((i + 1))
done
exec "$real" "$@"
"#,
            real.display(),
            flags.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&shim, Permissions::from_mode(0o755)).unwrap();
    let mut path = OsString::from(&shims);
    path.push(":");
    path.push(&user.path);
    user.path = path;

    let first = user.spawn(Path::new(SCRIPT_PATH), &[], b"first\n");
    let removed = flags.join("removed");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !removed.exists() {
        assert!(
            Instant::now() < deadline,
            "run A did not reach the lock release"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let second = user.spawn(Path::new(SCRIPT_PATH), &[], b"second\n");
    let first = finish(first);
    std::fs::write(flags.join("last"), b"").unwrap();
    let second = finish(second);

    assert!(
        flags.join("next").exists(),
        "run B did not take the lock before run A was signalled"
    );
    assert_eq!(
        first.status.code(),
        Some(1),
        "run A did not exit with 1: {:?}",
        first.status
    );
    let first_out = text(&first.stdout);
    let first_url = first_out.trim_end();
    assert!(
        first_url.starts_with("https://t.local/"),
        "run A stdout {first_out:?}"
    );
    assert!(
        text(&first.stderr).is_empty(),
        "run A reported {:?}",
        text(&first.stderr)
    );
    let second_url = printed_url(&second);
    let mut want = vec![slug_of(first_url), slug_of(&second_url)];
    want.sort();
    let mut got = slugs(&user);
    got.sort();
    assert_eq!(got, want);
    assert_eq!(entries(&user.folder()), ["tokens"]);
}

/// Ubuntu 26.04's `mkdir` (uutils coreutils 0.10.0) can exit 0 when another
/// process created the directory between its existence check and its mkdir
/// call. The lock must still let only one run into `save()`.
#[tokio::test(flavor = "multi_thread")]
async fn a_mkdir_that_says_yes_to_two_runs_still_takes_turns() {
    if skip("a_mkdir_that_says_yes_to_two_runs_still_takes_turns") {
        return;
    }
    let sv = server().await;
    let mut user = User::new(sv.port);
    let real_mkdir = which("mkdir", &user.path).expect("mkdir on the PATH");
    let real_mv = which("mv", &user.path).expect("mv on the PATH");
    let shims = user.dir.path().join("shims");
    std::fs::create_dir(&shims).unwrap();
    let flags = user.dir.path().join("flags");
    std::fs::create_dir(&flags).unwrap();
    let mkdir = shims.join("mkdir");
    std::fs::write(
        &mkdir,
        format!(
            r#"#!/bin/sh
case "$1" in */lock) ;; *) exec '{}' "$@" ;; esac
'{}' "$@" 2>/dev/null
exit 0
"#,
            real_mkdir.display(),
            real_mkdir.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&mkdir, Permissions::from_mode(0o755)).unwrap();
    let mv = shims.join("mv");
    std::fs::write(
        &mv,
        format!(
            r#"#!/bin/sh
if [ ! -e '{}/one' ]; then
  : > '{}/one'
  i=0
  while [ ! -e '{}/two' ] && [ "$i" -lt 50 ]; do
    sleep 0.01
    i=$((i + 1))
  done
else
  : > '{}/two'
fi
exec '{}' "$@"
"#,
            flags.display(),
            flags.display(),
            flags.display(),
            flags.display(),
            real_mv.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&mv, Permissions::from_mode(0o755)).unwrap();
    let mut path = OsString::from(&shims);
    path.push(":");
    path.push(&user.path);
    user.path = path;

    let first = user.spawn(Path::new(SCRIPT_PATH), &[], b"first\n");
    let second = user.spawn(Path::new(SCRIPT_PATH), &[], b"second\n");
    let first_url = printed_url(&finish(first));
    let second_url = printed_url(&finish(second));

    let mut want = vec![slug_of(&first_url), slug_of(&second_url)];
    want.sort();
    let mut got = slugs(&user);
    got.sort();
    assert_eq!(got, want);
    assert_eq!(entries(&user.folder()), ["tokens"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn tokens_go_under_home_without_an_absolute_xdg_state_home() {
    if skip("tokens_go_under_home_without_an_absolute_xdg_state_home") {
        return;
    }
    let sv = server().await;
    for state_home in [None, Some(PathBuf::from("relative/state"))] {
        let mut user = User::new(sv.port);
        user.state_home = state_home;
        let slug = slug_of(&printed_url(&user.run(&[], b"x\n")));
        assert_eq!(user.folder(), user.home().join(".local/state/scrip"));
        assert_eq!(slugs(&user), [slug]);
        for dir in [".local", ".local/state", ".local/state/scrip"] {
            assert_eq!(mode(&user.home().join(dir)), 0o700, "{dir}");
        }
        assert_eq!(mode(&user.tokens()), 0o600);
        assert!(!user.work().join("relative").exists());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn usage_and_refused_arguments() {
    if skip("usage_and_refused_arguments") {
        return;
    }
    let sv = server().await;
    let mut user = User::new(sv.port);

    let o = user.run(&["-h"], b"");
    assert!(o.status.success());
    assert!(o.stderr.is_empty());
    let help = text(&o.stdout);
    assert!(
        help.starts_with("usage: scrip [-t TTL] [-b] [file]\n"),
        "{help}"
    );
    assert!(
        help.contains("Set SCRIP_URL to the address of the scrip server."),
        "{help}"
    );

    for args in [&["-x"][..], &["a", "b"], &["rm"], &["rm", "a", "b"]] {
        let o = user.run(args, b"");
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        assert!(o.stdout.is_empty(), "{args:?}");
        assert!(text(&o.stderr).contains("usage: scrip"), "{args:?}");
    }

    let refused = |o: Output, msg: &str| {
        assert_eq!(o.status.code(), Some(1), "{}", text(&o.stderr));
        assert!(o.stdout.is_empty());
        let err = text(&o.stderr);
        assert!(
            err.starts_with("scrip: ") && err.contains(msg),
            "{err:?} lacks {msg:?}"
        );
    };
    let file = user.file("f", b"x\n");
    for ttl in ["10x", "m", "1h30m", "-5m", "10 m"] {
        refused(user.run(&["-t", ttl, &file], b""), "-t takes");
    }
    refused(user.run(&["/nonexistent/file"], b""), "cannot read");
    refused(
        user.run(&[user.work().to_str().unwrap()], b""),
        "cannot read",
    );
    refused(
        user.run(&["rm", "https://t.local/"], b""),
        "not a paste link or slug",
    );
    refused(user.run(&["rm", "ABC"], b""), "not a paste link or slug");
    refused(user.run(&["rm", "abc"], b""), "no delete token for abc");
    user.url = None;
    refused(user.run(&[&file], b""), "set SCRIP_URL");
    for bad in [
        "ftp://t.local",
        "https://t.local/it's",
        "https://t.local/a b",
        "http://[::1]:8080",
        "https://t.local\n/x",
    ] {
        user.url = Some(bad.into());
        refused(user.run(&[&file], b""), "SCRIP_URL has to look like");
    }
    assert!(!user.tokens().exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_served_client_pastes_to_its_own_server_by_default() {
    if skip("the_served_client_pastes_to_its_own_server_by_default") {
        return;
    }
    let target = server().await;
    let origin = serve(|c| c.base_url = format!("http://127.0.0.1:{}", target.port)).await;
    let (st, _, body) = get(origin.port, "/assets/scrip");
    assert_eq!(st, 200);
    let mut user = User::new(0);
    user.url = None;
    let script = user.dir.path().join("scrip");
    std::fs::write(&script, &body).unwrap();

    let help = text(&user.run_script(&script, &["-h"], b"").stdout);
    let default = format!("The server is http://127.0.0.1:{}, unless", target.port);
    assert!(help.contains(&default), "{help}");

    let bytes = b"hello from the served client\n";
    let url = printed_url(&user.run_script(&script, &[], bytes));
    assert_eq!(raw(target.port, &slug_of(&url)), (200, bytes.to_vec()));
    let o = user.run_script(&script, &["rm", &url], b"");
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert_eq!(raw(target.port, &slug_of(&url)).0, 404);
}

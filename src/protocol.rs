use std::net::IpAddr;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::time::{timeout_at, Instant};

use crate::proxy_protocol::{self, Parsed};

/// Why a read stopped. A netcat that never closes its write side also ends
/// on the idle timeout, so a timeout means the paste may be incomplete, not
/// that it is. The discriminants are what the `ended` column stores.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EndReason {
    #[default]
    Eof = 0,
    IdleTimeout = 1,
    TotalDeadline = 2,
}

impl EndReason {
    /// An unknown value reads as EOF, so a row never claims a timeout it
    /// did not have.
    pub fn from_db(v: i64) -> EndReason {
        match v {
            1 => EndReason::IdleTimeout,
            2 => EndReason::TotalDeadline,
            _ => EndReason::Eof,
        }
    }
}

#[derive(Debug, PartialEq)]
pub enum ReadOutcome {
    Complete(Vec<u8>, EndReason),
    TooLarge,
    /// `charge` refused a read: the server holds too many upload bytes.
    Busy,
    Empty,
}

/// EOF, idle timeout, or the total deadline returns the bytes received so far
/// and which of the three ended the read. Exceeding the size cap aborts. The
/// total deadline prevents a client from keeping the connection open
/// indefinitely by sending just before each idle timeout.
///
/// Each read is passed to `charge` before its bytes are kept, after the size
/// check, so an upload over both gets `TooLarge`. A `false` aborts with `Busy`.
pub async fn read_paste<R: AsyncRead + Unpin>(
    stream: &mut R,
    cap: usize,
    idle: Duration,
    total: Duration,
    charge: &mut impl FnMut(usize) -> bool,
) -> std::io::Result<ReadOutcome> {
    let deadline = Instant::now() + total;
    let mut data = Vec::new();
    let mut buf = [0u8; 8192];
    let ended = loop {
        let next = (Instant::now() + idle).min(deadline);
        match timeout_at(next, stream.read(&mut buf)).await {
            // What arrived is the paste. When both timers fall on the same
            // instant, `next` is the deadline and the deadline wins.
            Err(_) if next == deadline => break EndReason::TotalDeadline,
            Err(_) => break EndReason::IdleTimeout,
            Ok(Ok(0)) => break EndReason::Eof,
            Ok(Ok(n)) => {
                if data.len() + n > cap {
                    return Ok(ReadOutcome::TooLarge);
                }
                if !charge(n) {
                    return Ok(ReadOutcome::Busy);
                }
                data.extend_from_slice(&buf[..n]);
            }
            Ok(Err(e)) => return Err(e),
        }
    };
    if data.is_empty() {
        Ok(ReadOutcome::Empty)
    } else {
        Ok(ReadOutcome::Complete(data, ended))
    }
}

/// How reading a PROXY protocol header ended.
#[derive(Debug, PartialEq)]
pub enum ProxyRead {
    /// A whole header. `source` is what it names, if anything; `rest` is
    /// what arrived after it and belongs to the paste.
    Header {
        source: Option<IpAddr>,
        rest: Vec<u8>,
    },
    /// The connection closed before sending a byte.
    Closed,
    /// No header arrived within the limit.
    TimedOut,
    /// The connection closed part way into a header.
    Truncated,
    /// What arrived is not a header.
    Invalid,
}

/// Reads until `buf` holds a whole PROXY protocol header, within `limit`.
/// The parser answers "need more" only under `proxy_protocol::MAX_LEN`
/// bytes, so the buffer never grows past that plus one read.
pub async fn read_proxy_header<R: AsyncRead + Unpin>(
    stream: &mut R,
    limit: Duration,
) -> std::io::Result<ProxyRead> {
    let deadline = Instant::now() + limit;
    let mut data = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = match timeout_at(deadline, stream.read(&mut buf)).await {
            Err(_) => return Ok(ProxyRead::TimedOut),
            Ok(r) => r?,
        };
        if n == 0 {
            return Ok(if data.is_empty() {
                ProxyRead::Closed
            } else {
                ProxyRead::Truncated
            });
        }
        data.extend_from_slice(&buf[..n]);
        match proxy_protocol::parse(&data) {
            Parsed::Header { len, source } => {
                data.drain(..len);
                return Ok(ProxyRead::Header { source, rest: data });
            }
            Parsed::NeedMore => {}
            Parsed::Invalid => return Ok(ProxyRead::Invalid),
        }
    }
}

/// Every rule reads only the first line, so any leading line lets a body
/// through.
pub fn probe_kind(body: &[u8]) -> Option<&'static str> {
    let first = body.split(|&c| c == b'\n').next().unwrap_or_default();
    // Text never holds NUL or these C0 controls; terminal output keeps BEL,
    // BS, TAB, VT, FF, CR, SO, SI (tput sgr0 under tmux and screen ends in
    // SI) and ESC. This catches TLS and nearly every binary service probe,
    // nmap's included.
    let binary = first
        .iter()
        .any(|&c| matches!(c, 0x00..=0x06 | 0x10..=0x1a | 0x1c..=0x1f));
    let ssh = (body.starts_with(b"SSH-2.0-") || body.starts_with(b"SSH-1."))
        && body.len() <= 255
        && body.iter().position(|&c| c == b'\n') == Some(body.len() - 1);
    if binary {
        Some("binary")
    } else if ssh {
        Some("SSH")
    } else if body == b"HELP\r\n" {
        Some("scanner") // nmap's one text probe the other rules miss
    } else {
        request_line(body)
    }
}

/// CRLF only: a terminal sends LF, so typed text never matches.
fn request_line(body: &[u8]) -> Option<&'static str> {
    let end = body.iter().position(|&c| c == b'\n')?;
    let line = body[..end].strip_suffix(b"\r")?;
    let mut parts = line.splitn(3, |&c| c == b' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    if !(3..=10).contains(&method.len())
        || !method.iter().all(u8::is_ascii_uppercase)
        || target.is_empty()
        || target.contains(&b'\r')
    {
        return None;
    }
    ["HTTP", "RTSP", "SIP"].into_iter().find(|proto| {
        matches!(
            version.strip_prefix(proto.as_bytes()),
            Some([b'/', major, b'.', minor]) if major.is_ascii_digit() && minor.is_ascii_digit()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;

    const LONG: Duration = Duration::from_secs(30);

    #[tokio::test]
    async fn eof_completes_with_all_bytes() {
        let (mut w, mut r) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            w.write_all(b"hello world").await.unwrap();
            // dropping w = EOF
        });
        let out = read_paste(&mut r, 1024, LONG, LONG, &mut |_| true)
            .await
            .unwrap();
        writer.await.unwrap();
        assert_eq!(
            out,
            ReadOutcome::Complete(b"hello world".to_vec(), EndReason::Eof)
        );
    }

    #[tokio::test]
    async fn zero_bytes_is_empty() {
        let (w, mut r) = tokio::io::duplex(64);
        drop(w);
        let out = read_paste(&mut r, 1024, LONG, LONG, &mut |_| true)
            .await
            .unwrap();
        assert_eq!(out, ReadOutcome::Empty);
    }

    #[tokio::test]
    async fn over_cap_is_too_large() {
        let (mut w, mut r) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            let _ = w.write_all(&[7u8; 200]).await;
        });
        let out = read_paste(&mut r, 100, LONG, LONG, &mut |_| true)
            .await
            .unwrap();
        writer.abort();
        assert_eq!(out, ReadOutcome::TooLarge);
    }

    #[tokio::test]
    async fn exactly_cap_is_complete() {
        let (mut w, mut r) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            w.write_all(&[7u8; 100]).await.unwrap();
        });
        let out = read_paste(&mut r, 100, LONG, LONG, &mut |_| true)
            .await
            .unwrap();
        writer.await.unwrap();
        assert_eq!(out, ReadOutcome::Complete(vec![7u8; 100], EndReason::Eof));
    }

    /// Every byte kept was charged first, and a refusal ends the read.
    #[tokio::test]
    async fn a_refused_charge_is_busy() {
        let (mut w, mut r) = tokio::io::duplex(16);
        let writer = tokio::spawn(async move {
            let _ = w.write_all(&[7u8; 100]).await;
        });
        let mut charged = 0;
        let out = read_paste(&mut r, 1024, LONG, LONG, &mut |n| {
            if charged + n > 40 {
                return false;
            }
            charged += n;
            true
        })
        .await
        .unwrap();
        writer.abort();
        assert_eq!(out, ReadOutcome::Busy);
        assert!(charged <= 40, "{charged}");

        let (mut w, mut r) = tokio::io::duplex(16);
        let writer = tokio::spawn(async move {
            w.write_all(&[7u8; 100]).await.unwrap();
        });
        let mut charged = 0;
        let out = read_paste(&mut r, 1024, LONG, LONG, &mut |n| {
            charged += n;
            true
        })
        .await
        .unwrap();
        writer.await.unwrap();
        assert_eq!(out, ReadOutcome::Complete(vec![7u8; 100], EndReason::Eof));
        assert_eq!(charged, 100, "each byte is charged once");
    }

    /// An upload over the size cap and the budget is too large, not busy,
    /// and the read that crosses the cap is never charged.
    #[tokio::test]
    async fn the_size_cap_is_checked_before_the_charge() {
        let (mut w, mut r) = tokio::io::duplex(64);
        w.write_all(&[7u8; 64]).await.unwrap();
        let mut asked = Vec::new();
        let out = read_paste(&mut r, 10, LONG, LONG, &mut |n| {
            asked.push(n);
            false
        })
        .await
        .unwrap();
        assert_eq!(out, ReadOutcome::TooLarge);
        assert!(asked.is_empty(), "{asked:?}");
    }

    #[tokio::test]
    async fn idle_timeout_ends_read_with_data_so_far() {
        let (mut w, mut r) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            w.write_all(b"partial").await.unwrap();
            tokio::time::sleep(Duration::from_secs(60)).await; // never finishes
            drop(w);
        });
        let start = std::time::Instant::now();
        let out = read_paste(&mut r, 1024, Duration::from_millis(200), LONG, &mut |_| {
            true
        })
        .await
        .unwrap();
        writer.abort();
        assert_eq!(
            out,
            ReadOutcome::Complete(b"partial".to_vec(), EndReason::IdleTimeout)
        );
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn total_deadline_stops_a_dripper() {
        let (mut w, mut r) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            loop {
                if w.write_all(b"x").await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await; // stays under idle
            }
        });
        let start = std::time::Instant::now();
        let out = read_paste(
            &mut r,
            100_000,
            Duration::from_millis(200),
            Duration::from_millis(700),
            &mut |_| true,
        )
        .await
        .unwrap();
        writer.abort();
        // deadline fired near 700ms, well before the dripper could ever stop on its own
        assert!(start.elapsed() >= Duration::from_millis(600));
        assert!(start.elapsed() < Duration::from_secs(5));
        assert!(matches!(
            out,
            ReadOutcome::Complete(_, EndReason::TotalDeadline)
        ));
    }

    /// Idle timer and deadline on the same instant: the deadline wins.
    #[tokio::test]
    async fn deadline_wins_a_tie_with_the_idle_timer() {
        let (mut w, mut r) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            w.write_all(b"partial").await.unwrap();
            tokio::time::sleep(Duration::from_secs(60)).await;
            drop(w);
        });
        let t = Duration::from_millis(200);
        let out = read_paste(&mut r, 1024, t, t, &mut |_| true).await.unwrap();
        writer.abort();
        assert_eq!(
            out,
            ReadOutcome::Complete(b"partial".to_vec(), EndReason::TotalDeadline)
        );
    }

    #[test]
    fn end_reason_round_trips_through_the_column() {
        for e in [
            EndReason::Eof,
            EndReason::IdleTimeout,
            EndReason::TotalDeadline,
        ] {
            assert_eq!(EndReason::from_db(e as i64), e);
        }
        assert_eq!(EndReason::from_db(7), EndReason::Eof);
        assert_eq!(EndReason::from_db(-1), EndReason::Eof);
        assert_eq!(EndReason::default(), EndReason::Eof);
    }

    #[test]
    fn probe_gate() {
        let chrome = b"GET / HTTP/1.1\r\nHost: 203.0.113.5:9999\r\nConnection: keep-alive\r\n\
            User-Agent: Mozilla/5.0 (X11; Linux x86_64) Chrome/124.0.0.0 Safari/537.36\r\n\r\n";
        let probes: &[(&[u8], &str)] = &[
            (b"GET / HTTP/1.0\r\n\r\n", "HTTP"),
            (b"OPTIONS / HTTP/1.0\r\n\r\n", "HTTP"),
            (
                b"GET /nice%20ports%2C/Tri%6Eity.txt%2ebak HTTP/1.0\r\n\r\n",
                "HTTP",
            ),
            (chrome, "HTTP"),
            (b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "HTTP"),
            (b"OPTIONS / RTSP/1.0\r\n\r\n", "RTSP"),
            (
                b"OPTIONS sip:nm SIP/2.0\r\nVia: SIP/2.0/TCP nm;branch=foo\r\n",
                "SIP",
            ),
            // TLS, SSLv2, SSLv2-compatible TLS ClientHellos
            (b"\x16\x03\0\0S\x01\0\0O\x03\0", "binary"),
            (b"\x16\x03\x01\x06\xc0\x01\0\x06\xbc\x03\x03", "binary"),
            (b"\x80\x2e\x01\0\x02\0\x15", "binary"),
            (b"\x80\x9e\x01\x03\x01\0u", "binary"),
            // nmap RPCCheck, LPDString, JRMI, GIOP
            (b"\x80\0\0(r\xfe\x1d\x13\0\0\0\0\0\0\0\x02", "binary"),
            (b"\x01default\n", "binary"),
            (b"JRMI\0\x02K", "binary"),
            (b"GIOP\x01\0\x01\0$\0\0\0", "binary"),
            // seen on a live door: TP-Link Kasa, PostgreSQL, Modbus, libp2p
            (
                b"\0\0\0\x1d\xd0\xf2\x81\xf8\x8b\xff\x9a\xf7\xd5\xef",
                "binary",
            ),
            (b"\0\0\0\x09\0\x03\0\0\0", "binary"),
            (b"\x04\xab\0\0\0\x05\x01+\x0e\x01\0", "binary"),
            (b"\x13/multistream/1.0.0\n", "binary"),
            // binary files too; the HTTP door takes those
            (b"\x1f\x8b\x08\0\0\0\0\0\0\x03", "binary"),
            (b"\x7fELF\x02\x01\x01\0", "binary"),
            (b"SSH-2.0-OpenSSH_9.6\r\n", "SSH"),
            (b"SSH-2.0-Go\r\n", "SSH"),
            (b"HELP\r\n", "scanner"),
        ];
        for (body, kind) in probes {
            assert_eq!(probe_kind(body), Some(*kind), "{body:?}");
        }
        for body in [
            &b"GET /api HTTP/1.1\n"[..],
            b"GET / HTTP/1.0\nHost: x\n\nnotes\n",
            b"get / http/1.0\r\n\r\n",
            b"GET / HTTP/1.0 \r\n",
            b"GET /\r\n",
            b"# notes\n\n- *one*\n",
            b"fn main() {}\n\x00binary too\xff",
            b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR",
            "äöü\n".as_bytes(),
            "日本語\n".as_bytes(),
            // Latin-1, CRLF, color, an OSC title, overstrike, a progress bar, a form feed
            b"Gr\xfc\xdfe aus K\xf6ln\n",
            b"line one\r\nline two\r\n",
            b"\x1b[1;32mok\x1b[0m test\n",
            b"\x1b[32mPASS\x1b[m\x0f build ok\n",
            b"\x1b]0;user@host:~\x07$ ls\r\n",
            b"N\x08NA\x08AM\x08ME\x08E\n",
            b"  10%\r  50%\r 100%\n",
            b"\x0cpage 2\x0b\n",
            b"SSH-2.0-OpenSSH_9.6\r\nmore\n",
            b"SSH-2.0-OpenSSH_9.6",
            b"SSH-Zugang: ssh -p 2222 admin@10.0.0.5\n",
            b"SSH-agent forwarding broken on bastion\n",
            b"HELP\n",
        ] {
            assert_eq!(probe_kind(body), None, "{body:?}");
        }
    }

    const V1: &[u8] = b"PROXY TCP4 203.0.113.7 192.0.2.10 40000 9999\r\n";

    fn header(source: &str, rest: &[u8]) -> ProxyRead {
        ProxyRead::Header {
            source: Some(source.parse().unwrap()),
            rest: rest.to_vec(),
        }
    }

    #[tokio::test]
    async fn proxy_header_keeps_what_follows_it() {
        let (mut w, mut r) = tokio::io::duplex(1024);
        let mut sent = V1.to_vec();
        sent.extend_from_slice(b"first line\nsecond");
        w.write_all(&sent).await.unwrap();
        let out = read_proxy_header(&mut r, LONG).await.unwrap();
        assert_eq!(out, header("203.0.113.7", b"first line\nsecond"));
    }

    #[tokio::test]
    async fn proxy_header_across_many_reads() {
        let (mut w, mut r) = tokio::io::duplex(1024);
        let writer = tokio::spawn(async move {
            for b in V1 {
                w.write_all(&[*b]).await.unwrap();
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            w.write_all(b"x").await.unwrap();
            w
        });
        let out = read_proxy_header(&mut r, LONG).await.unwrap();
        // whatever the split, nothing after the header is lost: the paste
        // byte is either in `rest` or still on the stream
        let _w = writer.await.unwrap();
        let ProxyRead::Header { source, mut rest } = out else {
            panic!("{out:?}");
        };
        assert_eq!(source, Some("203.0.113.7".parse().unwrap()));
        if rest.is_empty() {
            let mut b = [0u8; 1];
            r.read_exact(&mut b).await.unwrap();
            rest.push(b[0]);
        }
        assert_eq!(rest, b"x");
    }

    #[tokio::test]
    async fn proxy_header_endings() {
        let (w, mut r) = tokio::io::duplex(64);
        drop(w);
        assert_eq!(
            read_proxy_header(&mut r, LONG).await.unwrap(),
            ProxyRead::Closed
        );

        let (mut w, mut r) = tokio::io::duplex(64);
        w.write_all(&V1[..20]).await.unwrap();
        drop(w);
        assert_eq!(
            read_proxy_header(&mut r, LONG).await.unwrap(),
            ProxyRead::Truncated
        );

        let (mut w, mut r) = tokio::io::duplex(64);
        w.write_all(b"hello\n").await.unwrap();
        assert_eq!(
            read_proxy_header(&mut r, LONG).await.unwrap(),
            ProxyRead::Invalid
        );
    }

    #[tokio::test]
    async fn proxy_header_times_out_half_way() {
        let (mut w, mut r) = tokio::io::duplex(64);
        w.write_all(&V1[..20]).await.unwrap();
        let start = std::time::Instant::now();
        let out = read_proxy_header(&mut r, Duration::from_millis(200))
            .await
            .unwrap();
        assert_eq!(out, ProxyRead::TimedOut);
        assert!(start.elapsed() >= Duration::from_millis(150));
        assert!(start.elapsed() < Duration::from_secs(5));
        drop(w);
    }

    proptest! {
        /// A header and a paste, split at any points: the header is found
        /// and the paste comes out whole from `rest` plus the stream.
        #[test]
        fn proxy_header_then_paste_in_any_chunking(
            paste in proptest::collection::vec(any::<u8>(), 0..20_000),
            v2 in any::<bool>(),
            cut_points in proptest::collection::vec(any::<prop::sample::Index>(), 0..16),
        ) {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap();
            rt.block_on(async {
                let mut data = if v2 {
                    b"\r\n\r\n\0\r\nQUIT\n\x21\x11\x00\x0c\
                      \xcb\x00\x71\x07\xc0\x00\x02\x0a\x9c\x40\x27\x0f"
                        .to_vec()
                } else {
                    V1.to_vec()
                };
                data.extend_from_slice(&paste);
                let mut cuts: Vec<usize> = cut_points.iter().map(|i| i.index(data.len())).collect();
                cuts.push(0);
                cuts.push(data.len());
                cuts.sort_unstable();
                cuts.dedup();
                let chunks: Vec<Vec<u8>> = cuts.windows(2).map(|p| data[p[0]..p[1]].to_vec()).collect();
                let (mut w, mut r) = tokio::io::duplex(1024);
                let writer = tokio::spawn(async move {
                    for c in chunks {
                        w.write_all(&c).await.unwrap();
                    }
                });
                let out = read_proxy_header(&mut r, LONG).await.unwrap();
                let ProxyRead::Header { source, rest } = out else {
                    panic!("{out:?}");
                };
                assert_eq!(source, Some("203.0.113.7".parse().unwrap()));
                let got = read_paste(&mut (&rest[..]).chain(&mut r), 20_000, LONG, LONG, &mut |_| true)
                    .await
                    .unwrap();
                writer.await.unwrap();
                if paste.is_empty() {
                    assert_eq!(got, ReadOutcome::Empty);
                } else {
                    assert_eq!(got, ReadOutcome::Complete(paste, EndReason::Eof));
                }
            });
        }

        #[test]
        fn a_leading_line_disarms_the_probe_gate(
            body in proptest::collection::vec(any::<u8>(), 0..512),
        ) {
            let _ = probe_kind(&body);
            for line in [&b"\n"[..], b"# note\n"] {
                let mut armed = line.to_vec();
                armed.extend_from_slice(&body);
                assert_eq!(probe_kind(&armed), None);
            }
        }

        /// Any payload under the cap, split at any chunk boundaries, comes
        /// out byte-identical. The duplex buffer is smaller than most
        /// payloads, so backpressure forces real interleaving.
        #[test]
        fn reassembles_any_chunking(
            data in proptest::collection::vec(any::<u8>(), 1..20_000),
            cut_points in proptest::collection::vec(any::<prop::sample::Index>(), 0..16),
        ) {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap();
            rt.block_on(async {
                let mut cuts: Vec<usize> = cut_points.iter().map(|i| i.index(data.len())).collect();
                cuts.push(0);
                cuts.push(data.len());
                cuts.sort_unstable();
                cuts.dedup();

                let (mut w, mut r) = tokio::io::duplex(1024);
                let chunks: Vec<Vec<u8>> = cuts.windows(2).map(|p| data[p[0]..p[1]].to_vec()).collect();
                let writer = tokio::spawn(async move {
                    for c in chunks {
                        w.write_all(&c).await.unwrap();
                    }
                });
                let out = read_paste(&mut r, 20_000, LONG, LONG, &mut |_| true).await.unwrap();
                writer.await.unwrap();
                assert_eq!(out, ReadOutcome::Complete(data, EndReason::Eof));
            });
        }
    }
}

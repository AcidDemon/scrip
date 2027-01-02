//! The HTTP 504 gives back the upload budget. Its own test binary: the
//! request deadline comes from an environment variable, which would cut
//! short every other request in the same process.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

mod support;
use support::serve;

#[tokio::test(flavor = "multi_thread")]
async fn the_request_deadline_gives_the_bytes_back() {
    std::env::set_var("SCRIP_TEST_REQUEST_TIMEOUT_SECS", "1");
    let sv = serve(|_| {}).await;

    let mut s = TcpStream::connect(("127.0.0.1", sv.port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    s.write_all(b"POST / HTTP/1.0\r\nHost: t.local\r\nContent-Length: 50\r\n\r\n0123456789")
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while sv.ctx.inflight.held() != 10 {
        assert!(
            std::time::Instant::now() < deadline,
            "the body never arrived"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    let reply = tokio::task::spawn_blocking(move || {
        let mut reply = Vec::new();
        s.read_to_end(&mut reply).unwrap();
        reply
    })
    .await
    .unwrap();
    let reply = String::from_utf8_lossy(&reply);
    assert!(reply.starts_with("HTTP/1.0 504"), "{reply:?}");
    assert_eq!(sv.ctx.inflight.held(), 0);
}

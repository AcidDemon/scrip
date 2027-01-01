#![no_main]
use libfuzzer_sys::fuzz_target;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use http::{HeaderMap, HeaderValue};
use ipnet::IpNet;

#[derive(arbitrary::Arbitrary, Debug)]
struct Net {
    v6: bool,
    octets: [u8; 16],
    prefix: u8,
}

#[derive(arbitrary::Arbitrary, Debug)]
struct Input {
    v6: bool,
    octets: [u8; 16],
    trusted: Vec<Net>,
    values: Vec<Vec<u8>>,
}

fn addr(v6: bool, o: [u8; 16]) -> IpAddr {
    if v6 {
        Ipv6Addr::from(o).into()
    } else {
        Ipv4Addr::new(o[0], o[1], o[2], o[3]).into()
    }
}

fuzz_target!(|input: Input| {
    let peer = addr(input.v6, input.octets);

    // The list goes through the same parser and checks as the config file,
    // so it holds only what `validate` lets through.
    let config = scrip::config::Config {
        trusted_proxies: input
            .trusted
            .iter()
            .map(|n| {
                let max = if n.v6 { 129 } else { 33 };
                format!("{}/{}", addr(n.v6, n.octets), n.prefix % max)
            })
            .collect(),
        ..Default::default()
    };
    let trusted: Vec<IpNet> = config.trusted_nets().unwrap_or_default();

    let mut headers = HeaderMap::new();
    for v in &input.values {
        if let Ok(hv) = HeaderValue::from_bytes(v) {
            headers.append("x-forwarded-for", hv);
        }
    }

    // Invariant: client_ip never panics on arbitrary input (implicit: the
    // fuzzer catches a panic here as a crash).
    let result = scrip::http::client_ip(peer, &headers, &trusted);

    // client_ip maps ::ffff:a.b.c.d to a.b.c.d, so compare with the
    // canonical peer.
    let peer = peer.to_canonical();
    if result == peer {
        return;
    }

    // Invariant: anything but the peer is an address written in the header
    // that is loopback or lies in no trusted network.
    assert!(
        result.is_loopback() || !trusted.iter().any(|n| n.contains(&result)),
        "{result} is a trusted proxy"
    );
    let in_header = headers
        .get_all("x-forwarded-for")
        .iter()
        .flat_map(|v| v.as_bytes().split(|&b| b == b','))
        .filter_map(|e| {
            std::str::from_utf8(e.trim_ascii())
                .ok()?
                .parse::<IpAddr>()
                .ok()
        })
        .any(|e| e.to_canonical() == result);
    assert!(in_header, "{result} is not in the header");

    // Invariant: an untrusted peer is never overridden by the header.
    assert!(trusted.iter().any(|n| n.contains(&peer)));
});

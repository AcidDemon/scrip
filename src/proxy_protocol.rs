//! PROXY protocol, versions 1 and 2, as a proxy writes it in front of a TCP
//! connection to say who the client is. The parser does no I/O: it looks at
//! the bytes read so far and says whether they hold a whole header.
//!
//! Reference: "The PROXY protocol, Versions 1 & 2", Willy Tarreau, HAProxy
//! Technologies, 2020/03/05 (haproxy's doc/proxy-protocol.txt).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Section 2.1: a version 1 line, CRLF included, is at most 107 bytes.
pub const V1_MAX_LEN: usize = 107;
/// The largest address block taken in version 2. Enough for every family the
/// specification defines (216 for UNIX) with room for extension fields.
pub const V2_MAX_BLOCK: usize = 512;
/// Signature, version and command, family, and the length field.
pub const V2_FIXED_LEN: usize = 16;
/// No header is longer, so a reader never needs to hold more than this
/// before it has an answer.
pub const MAX_LEN: usize = V2_FIXED_LEN + V2_MAX_BLOCK;

const V1_PREFIX: &[u8] = b"PROXY ";
const V2_SIG: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Parsed {
    /// The first `len` bytes are the header. `source` is the client's
    /// address, canonical; None when the header carries none (version 2
    /// LOCAL, version 1 UNKNOWN, or a family other than TCP over IPv4 or
    /// IPv6), and the peer stays the source.
    Header { len: usize, source: Option<IpAddr> },
    /// Everything so far fits a header; read more.
    NeedMore,
    /// Not a header, or one this parser refuses.
    Invalid,
}

/// Parses the start of `buf`. Bytes after the header are not looked at.
pub fn parse(buf: &[u8]) -> Parsed {
    if starts_like(buf, V2_SIG) {
        parse_v2(buf)
    } else if starts_like(buf, V1_PREFIX) {
        parse_v1(buf)
    } else {
        Parsed::Invalid
    }
}

/// Whether `buf` and `prefix` agree on every byte they both have.
fn starts_like(buf: &[u8], prefix: &[u8]) -> bool {
    let n = buf.len().min(prefix.len());
    buf[..n] == prefix[..n]
}

fn parse_v1(buf: &[u8]) -> Parsed {
    let window = &buf[..buf.len().min(V1_MAX_LEN)];
    let Some(lf) = window.iter().position(|&b| b == b'\n') else {
        return if buf.len() < V1_MAX_LEN {
            Parsed::NeedMore
        } else {
            Parsed::Invalid
        };
    };
    let Some(line) = window[..lf].strip_suffix(b"\r") else {
        return Parsed::Invalid;
    };
    let Some(source) = v1_source(line) else {
        return Parsed::Invalid;
    };
    Parsed::Header {
        len: lf + 1,
        source,
    }
}

/// The source of a version 1 line without its CRLF: Some(None) for UNKNOWN,
/// None when the line is malformed.
fn v1_source(line: &[u8]) -> Option<Option<IpAddr>> {
    let rest = line.strip_prefix(V1_PREFIX)?;
    // Section 2.1: after UNKNOWN the receiver ignores the rest of the line.
    if rest == b"UNKNOWN" || rest.starts_with(b"UNKNOWN ") {
        return Some(None);
    }
    let text = std::str::from_utf8(rest).ok()?;
    let mut parts = text.split(' ');
    let (proto, src, dst, sport, dport) = (
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
    );
    if parts.next().is_some() || !port(sport) || !port(dport) {
        return None;
    }
    let src: IpAddr = match proto {
        "TCP4" => {
            dst.parse::<Ipv4Addr>().ok()?;
            src.parse::<Ipv4Addr>().ok()?.into()
        }
        "TCP6" => {
            dst.parse::<Ipv6Addr>().ok()?;
            src.parse::<Ipv6Addr>().ok()?.into()
        }
        _ => return None,
    };
    Some(Some(src.to_canonical()))
}

/// A decimal port from 0 to 65535, without a sign or leading zeros.
fn port(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 5
        && s.bytes().all(|b| b.is_ascii_digit())
        && (s == "0" || !s.starts_with('0'))
        && s.parse::<u16>().is_ok()
}

fn parse_v2(buf: &[u8]) -> Parsed {
    // Refuse what the first bytes already rule out, before the rest arrives.
    if let Some(&ver_cmd) = buf.get(12) {
        // Section 2.2: version 2 only; command LOCAL (0) or PROXY (1).
        if ver_cmd >> 4 != 2 || ver_cmd & 0x0f > 1 {
            return Parsed::Invalid;
        }
    }
    if let Some(&fam) = buf.get(13) {
        // Section 2.2: families 0 to 3 and protocols 0 to 2 are defined;
        // "other values ... must be rejected as invalid by receivers".
        if fam >> 4 > 3 || fam & 0x0f > 2 {
            return Parsed::Invalid;
        }
    }
    if buf.len() < V2_FIXED_LEN {
        return Parsed::NeedMore;
    }
    let block_len = u16::from_be_bytes([buf[14], buf[15]]) as usize;
    if block_len > V2_MAX_BLOCK {
        return Parsed::Invalid;
    }
    let len = V2_FIXED_LEN + block_len;
    let Some(block) = buf.get(V2_FIXED_LEN..len) else {
        return Parsed::NeedMore;
    };
    if buf[12] & 0x0f == 0 {
        // LOCAL: the proxy's own connection, a health check. The family and
        // the block are ignored.
        return Parsed::Header { len, source: None };
    }
    // Extension fields follow the address inside `block_len`; only the
    // source address at its start is read.
    let source: IpAddr = match buf[13] {
        0x11 => match block.first_chunk::<4>() {
            Some(a) if block_len >= 12 => Ipv4Addr::from(*a).into(),
            _ => return Parsed::Invalid,
        },
        0x21 => match block.first_chunk::<16>() {
            Some(a) if block_len >= 36 => Ipv6Addr::from(*a).into(),
            _ => return Parsed::Invalid,
        },
        // UNSPEC, UDP and UNIX carry no address a client can be counted by.
        _ => return Parsed::Header { len, source: None },
    };
    Parsed::Header {
        len,
        source: Some(source.to_canonical()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> Option<IpAddr> {
        Some(s.parse().unwrap())
    }

    fn header(len: usize, source: Option<IpAddr>) -> Parsed {
        Parsed::Header { len, source }
    }

    /// A version 2 header: signature, version 2 with `cmd`, `fam`, and
    /// `block` behind its length.
    fn v2(cmd: u8, fam: u8, block: &[u8]) -> Vec<u8> {
        let mut h = V2_SIG.to_vec();
        h.push(0x20 | cmd);
        h.push(fam);
        h.extend_from_slice(&(block.len() as u16).to_be_bytes());
        h.extend_from_slice(block);
        h
    }

    fn v4_block(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16) -> Vec<u8> {
        let mut b = src.to_vec();
        b.extend_from_slice(&dst);
        b.extend_from_slice(&sport.to_be_bytes());
        b.extend_from_slice(&dport.to_be_bytes());
        b
    }

    fn v6_block(src: &str, dst: &str, sport: u16, dport: u16) -> Vec<u8> {
        let mut b = src.parse::<Ipv6Addr>().unwrap().octets().to_vec();
        b.extend_from_slice(&dst.parse::<Ipv6Addr>().unwrap().octets());
        b.extend_from_slice(&sport.to_be_bytes());
        b.extend_from_slice(&dport.to_be_bytes());
        b
    }

    /// Every strict prefix of a valid header needs more bytes; the whole
    /// header, and the header followed by anything, is that header.
    fn assert_header(bytes: &[u8], source: Option<IpAddr>) {
        for n in 0..bytes.len() {
            assert_eq!(parse(&bytes[..n]), Parsed::NeedMore, "prefix of {n} bytes");
        }
        let want = header(bytes.len(), source);
        assert_eq!(parse(bytes), want);
        let mut more = bytes.to_vec();
        more.extend_from_slice(b"PROXY TCP4 paste text\r\n\0\xff");
        assert_eq!(parse(&more), want, "bytes after the header");
    }

    // The specification's own examples. Section 2.1 gives this line as
    // what a proxy sends in front of a request; section 2.1 also lists the
    // longest line of each kind, with "ffff:f...f:ffff" written out; the
    // UNKNOWN one is the worst case of 107 bytes with CRLF.
    #[test]
    fn v1_examples_from_the_specification() {
        assert_header(
            b"PROXY TCP4 192.168.0.1 192.168.0.11 56324 443\r\n",
            ip("192.168.0.1"),
        );
        assert_header(
            b"PROXY TCP4 255.255.255.255 255.255.255.255 65535 65535\r\n",
            ip("255.255.255.255"),
        );
        let tcp6 = b"PROXY TCP6 ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff \
            ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 65535 65535\r\n";
        assert_eq!(tcp6.len(), 104);
        assert_header(tcp6, ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"));
        assert_header(b"PROXY UNKNOWN\r\n", None);
        let worst = b"PROXY UNKNOWN ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff \
            ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 65535 65535\r\n";
        assert_eq!(worst.len(), V1_MAX_LEN);
        assert_header(worst, None);
    }

    // The specification has no byte dump of a version 2 header. These are
    // built field by field from section 2.2 (signature, \x21 for PROXY,
    // \x11 TCP over IPv4 with a 12-byte block, \x21 TCP over IPv6 with a
    // 36-byte block), carrying the addresses of the section 2.1 example.
    #[test]
    fn v2_as_the_specification_lays_it_out() {
        let tcp4 = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\x00\x0c\
            \xc0\xa8\x00\x01\xc0\xa8\x00\x0b\xdc\x04\x01\xbb";
        assert_eq!(
            &tcp4[..],
            v2(
                1,
                0x11,
                &v4_block([192, 168, 0, 1], [192, 168, 0, 11], 56324, 443)
            )
        );
        assert_header(tcp4, ip("192.168.0.1"));

        let tcp6 = v2(
            1,
            0x21,
            &v6_block("2001:db8::1", "2001:db8::11", 56324, 443),
        );
        assert_eq!(tcp6.len(), 16 + 36);
        assert_header(&tcp6, ip("2001:db8::1"));
    }

    #[test]
    fn v1_tcp4_and_tcp6() {
        assert_header(
            b"PROXY TCP4 203.0.113.7 192.0.2.10 0 9999\r\n",
            ip("203.0.113.7"),
        );
        assert_header(
            b"PROXY TCP6 2001:db8:1:2::7 2001:db8::10 40000 9999\r\n",
            ip("2001:db8:1:2::7"),
        );
        // canonical like every other source: a mapped address is IPv4
        assert_header(
            b"PROXY TCP6 ::ffff:203.0.113.7 ::ffff:192.0.2.10 40000 9999\r\n",
            ip("203.0.113.7"),
        );
        // a loopback address in the header is the source, as the header says
        assert_header(b"PROXY TCP4 127.0.0.1 127.0.0.1 1 2\r\n", ip("127.0.0.1"));
    }

    #[test]
    fn v1_unknown_keeps_the_peer() {
        assert_header(b"PROXY UNKNOWN\r\n", None);
        assert_header(b"PROXY UNKNOWN whatever follows\r\n", None);
        assert_eq!(parse(b"PROXY UNKNOWNX\r\n"), Parsed::Invalid);
    }

    #[test]
    fn v1_length_limit() {
        // UNKNOWN takes any tail, so it can fill a line to any length.
        let mut line = b"PROXY UNKNOWN ".to_vec();
        line.resize(V1_MAX_LEN - 2, b'x');
        line.extend_from_slice(b"\r\n");
        assert_eq!(line.len(), 107);
        assert_eq!(parse(&line), header(107, None));

        let mut long = b"PROXY UNKNOWN ".to_vec();
        long.resize(V1_MAX_LEN - 1, b'x');
        long.extend_from_slice(b"\r\n");
        assert_eq!(long.len(), 108);
        assert_eq!(parse(&long), Parsed::Invalid);
        // and without a line end at all: need more until 107, then refused
        assert_eq!(parse(&long[..106]), Parsed::NeedMore);
        assert_eq!(parse(&long[..107]), Parsed::Invalid);
    }

    #[test]
    fn v1_line_end_must_be_crlf() {
        assert_eq!(
            parse(b"PROXY TCP4 203.0.113.7 192.0.2.10 1 2\n"),
            Parsed::Invalid
        );
        assert_eq!(
            parse(b"PROXY TCP4 203.0.113.7 192.0.2.10 1 2\r"),
            Parsed::NeedMore
        );
        assert_eq!(
            parse(b"PROXY TCP4 203.0.113.7 192.0.2.10 1 2\rX\r\n"),
            Parsed::Invalid
        );
        assert_eq!(
            parse(b"PROXY TCP4 203.0.113.7 192.0.2.10 1 2"),
            Parsed::NeedMore
        );
    }

    #[test]
    fn v1_bad_addresses_and_ports() {
        for line in [
            &b"PROXY TCP4 256.0.0.1 192.0.2.10 1 2\r\n"[..],
            b"PROXY TCP4 203.0.113 192.0.2.10 1 2\r\n",
            b"PROXY TCP4 2001:db8::1 192.0.2.10 1 2\r\n",
            b"PROXY TCP4 203.0.113.7 2001:db8::1 1 2\r\n",
            b"PROXY TCP4 203.0.113.7 192.0.2.x 1 2\r\n",
            b"PROXY TCP6 203.0.113.7 2001:db8::1 1 2\r\n",
            b"PROXY TCP6 2001:db8::1 192.0.2.10 1 2\r\n",
            b"PROXY TCP6 2001:db8:::1 2001:db8::1 1 2\r\n",
            b"PROXY TCP6 [2001:db8::1] 2001:db8::1 1 2\r\n",
            b"PROXY TCP4 203.0.113.7 192.0.2.10 65536 2\r\n",
            b"PROXY TCP4 203.0.113.7 192.0.2.10 1 99999\r\n",
            b"PROXY TCP4 203.0.113.7 192.0.2.10 -1 2\r\n",
            b"PROXY TCP4 203.0.113.7 192.0.2.10 +1 2\r\n",
            b"PROXY TCP4 203.0.113.7 192.0.2.10 01 2\r\n",
            b"PROXY TCP4 203.0.113.7 192.0.2.10 1 \r\n",
            b"PROXY TCP4 203.0.113.7 192.0.2.10 1\r\n",
            b"PROXY TCP4 203.0.113.7 192.0.2.10 1 2 3\r\n",
            b"PROXY TCP4  203.0.113.7 192.0.2.10 1 2\r\n",
            b"PROXY TCP4 203.0.113.7 192.0.2.10 1 2 \r\n",
            b"PROXY UDP4 203.0.113.7 192.0.2.10 1 2\r\n",
            b"PROXY tcp4 203.0.113.7 192.0.2.10 1 2\r\n",
            b"PROXY \r\n",
            b"PROXY TCP4 203.0.113.7\xff 192.0.2.10 1 2\r\n",
        ] {
            assert_eq!(
                parse(line),
                Parsed::Invalid,
                "{:?}",
                String::from_utf8_lossy(line)
            );
        }
    }

    #[test]
    fn neither_version() {
        for buf in [
            &b"hello\n"[..],
            b"GET / HTTP/1.0\r\n\r\n",
            b"proxy TCP4 203.0.113.7 192.0.2.10 1 2\r\n",
            b"PROXYTCP4",
            b"\r\n\r\n\0\r\nQUIX\n\x21\x11\x00\x0c",
            b"\r\n\r\n\n",
            b"\0",
        ] {
            assert_eq!(parse(buf), Parsed::Invalid, "{buf:?}");
        }
        assert_eq!(parse(b""), Parsed::NeedMore);
        assert_eq!(parse(b"PRO"), Parsed::NeedMore);
        assert_eq!(parse(b"\r\n\r\n"), Parsed::NeedMore);
    }

    #[test]
    fn v2_tcp4_and_tcp6() {
        let h = v2(
            1,
            0x11,
            &v4_block([203, 0, 113, 7], [192, 0, 2, 10], 40000, 9999),
        );
        assert_header(&h, ip("203.0.113.7"));
        let h = v2(
            1,
            0x21,
            &v6_block("2001:db8:1:2::7", "2001:db8::10", 40000, 9999),
        );
        assert_header(&h, ip("2001:db8:1:2::7"));
        let h = v2(1, 0x21, &v6_block("::ffff:203.0.113.7", "::1", 40000, 9999));
        assert_header(&h, ip("203.0.113.7"));
    }

    #[test]
    fn v2_local_keeps_the_peer() {
        // LOCAL ignores the family and the block, whatever they hold
        assert_header(&v2(0, 0x00, &[]), None);
        let block = v4_block([203, 0, 113, 7], [192, 0, 2, 10], 1, 2);
        assert_header(&v2(0, 0x11, &block), None);
        assert_header(&v2(0, 0x21, &[1, 2, 3]), None);
    }

    #[test]
    fn v2_other_families_keep_the_peer() {
        let unix = vec![b'/'; 216];
        assert_header(&v2(1, 0x31, &unix), None);
        assert_header(&v2(1, 0x32, &unix), None);
        assert_header(&v2(1, 0x00, &[]), None);
        // UDP over IP carries an address, but not of a TCP client
        let block = v4_block([203, 0, 113, 7], [192, 0, 2, 10], 1, 2);
        assert_header(&v2(1, 0x12, &block), None);
        // TCP with an unspecified family: no address to read
        assert_header(&v2(1, 0x01, &[]), None);
    }

    #[test]
    fn v2_length_limit() {
        let block = vec![0u8; V2_MAX_BLOCK];
        assert_eq!(parse(&v2(1, 0x31, &block)), header(MAX_LEN, None));
        let mut over = v2(1, 0x31, &[]);
        over[14..16].copy_from_slice(&((V2_MAX_BLOCK + 1) as u16).to_be_bytes());
        // refused from the length field alone, before the block arrives
        assert_eq!(parse(&over), Parsed::Invalid);
        over[14..16].copy_from_slice(&u16::MAX.to_be_bytes());
        assert_eq!(parse(&over), Parsed::Invalid);
    }

    #[test]
    fn v2_length_shorter_than_the_address() {
        let full = v4_block([203, 0, 113, 7], [192, 0, 2, 10], 1, 2);
        for n in [0, 4, 11] {
            assert_eq!(parse(&v2(1, 0x11, &full[..n])), Parsed::Invalid, "{n}");
        }
        let full6 = v6_block("2001:db8::7", "2001:db8::10", 1, 2);
        for n in [0, 16, 35] {
            assert_eq!(parse(&v2(1, 0x21, &full6[..n])), Parsed::Invalid, "{n}");
        }
    }

    #[test]
    fn v2_extension_fields_are_skipped() {
        let mut block = v4_block([203, 0, 113, 7], [192, 0, 2, 10], 1, 2);
        // PP2_TYPE_ALPN "h2", PP2_TYPE_AUTHORITY, and a NOOP
        block.extend_from_slice(b"\x01\x00\x02h2");
        block.extend_from_slice(b"\x02\x00\x0bexample.com");
        block.extend_from_slice(b"\x04\x00\x03\0\0\0");
        let h = v2(1, 0x11, &block);
        assert_header(&h, ip("203.0.113.7"));
        // a field whose own length runs past the block is not read either
        let mut odd = v4_block([203, 0, 113, 7], [192, 0, 2, 10], 1, 2);
        odd.extend_from_slice(b"\x01\xff\xff");
        assert_header(&v2(1, 0x11, &odd), ip("203.0.113.7"));
    }

    #[test]
    fn v2_wrong_signature() {
        let mut h = v2(1, 0x11, &v4_block([203, 0, 113, 7], [192, 0, 2, 10], 1, 2));
        for i in 0..12 {
            let mut bad = h.clone();
            bad[i] ^= 0x01;
            assert_eq!(parse(&bad), Parsed::Invalid, "byte {i}");
            assert_eq!(parse(&bad[..=i]), Parsed::Invalid, "prefix to byte {i}");
        }
        h.truncate(11);
        assert_eq!(parse(&h), Parsed::NeedMore);
    }

    #[test]
    fn v2_wrong_version_or_command() {
        let good = v2(1, 0x11, &v4_block([203, 0, 113, 7], [192, 0, 2, 10], 1, 2));
        for ver_cmd in [0x11, 0x31, 0x01, 0xf1, 0x10, 0x22, 0x2f] {
            let mut bad = good.clone();
            bad[12] = ver_cmd;
            assert_eq!(parse(&bad), Parsed::Invalid, "{ver_cmd:#x}");
            assert_eq!(parse(&bad[..13]), Parsed::Invalid, "{ver_cmd:#x} early");
        }
        for fam in [0x41, 0xf1, 0x13, 0x1f] {
            let mut bad = good.clone();
            bad[13] = fam;
            assert_eq!(parse(&bad), Parsed::Invalid, "{fam:#x}");
        }
    }
}

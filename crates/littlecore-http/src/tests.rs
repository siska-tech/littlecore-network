#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects)]
extern crate std;
use std::vec::Vec;

use crate::response::{Event, Framing, Limits, ResponseDecoder};
use crate::{Exchange, Header, HttpError, Request};
use littlecore_net::Instant;
use littlecore_net::io::{IoError, NbStream};
use littlecore_uri::UriRef;
use littlecore_uri::policy::Rules;

/// Decode `wire` split into pieces of `step` bytes. Returns status, body
/// and keep-alive, or the error.
fn decode(wire: &[u8], step: usize, limits: Limits) -> Result<(u16, Vec<u8>, bool), HttpError> {
    let mut head = [0u8; 512];
    let mut d = ResponseDecoder::new(&mut head, limits, false);
    let mut body = Vec::new();
    let mut status = 0;
    let mut keep = false;
    for piece in wire.chunks(step.max(1)) {
        let mut p = piece;
        loop {
            let (used, ev) = d.decode(p)?;
            p = &p[used..];
            match ev {
                Event::NeedMore => break,
                Event::Head => {
                    let h = d.head().unwrap();
                    status = h.status;
                    keep = h.keep_alive;
                }
                Event::Body(b) => body.extend_from_slice(b),
                Event::End => {
                    assert!(p.is_empty(), "bytes after end");
                    return Ok((status, body, keep));
                }
            }
        }
    }
    d.finish()?;
    Ok((status, body, keep))
}

fn all_splits(wire: &[u8]) -> Result<(u16, Vec<u8>, bool), HttpError> {
    let whole = decode(wire, wire.len(), Limits::default());
    for step in 1..wire.len().min(64) {
        assert_eq!(decode(wire, step, Limits::default()), whole, "split {step}");
    }
    whole
}

#[test]
fn content_length_and_chunked() {
    let r = all_splits(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nhello").unwrap();
    assert_eq!(r, (200, b"hello".to_vec(), true));
    let r = all_splits(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;ext=1\r\nhello\r\n1A\r\nabcdefghijklmnopqrstuvwxyz\r\n0\r\nX-T: 1\r\n\r\n").unwrap();
    assert_eq!(r.1, b"helloabcdefghijklmnopqrstuvwxyz");
    let r = all_splits(b"HTTP/1.0 200 OK\r\n\r\nuntil close").unwrap();
    assert_eq!(r, (200, b"until close".to_vec(), false));
    let r = all_splits(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 No Content\r\nContent-Length: 7\r\n\r\n").unwrap();
    assert_eq!(r, (204, Vec::new(), true));
    let r = all_splits(b"HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n").unwrap();
    assert_eq!(r, (304, Vec::new(), false));
    // Equal duplicate lengths are one length.
    assert_eq!(all_splits(b"HTTP/1.1 200 OK\r\nContent-Length: 2, 2\r\nContent-Length: 2\r\n\r\nok").unwrap().1, b"ok");
}

#[test]
fn ambiguous_framing_is_rejected() {
    let cases: [(&[u8], HttpError); 15] = [
        (b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n", HttpError::BadFraming),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n", HttpError::BadFraming),
        (b"HTTP/1.1 200 OK\r\nContent-Length: +1\r\n\r\n", HttpError::BadFraming),
        (b"HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999\r\n\r\n", HttpError::BadFraming),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", HttpError::UnsupportedCoding),
        (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n", HttpError::UnsupportedCoding),
        (b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", HttpError::BadFraming),
        (b"HTTP/1.1 200 OK\r\nContent-Length : 1\r\n\r\n", HttpError::BadHeader),
        (b"HTTP/1.1 200 OK\r\nA: b\r\n c\r\n\r\n", HttpError::ObsoleteFold),
        (b"HTTP/1.1 200 OK\nA: b\r\n\r\n", HttpError::BadHead),
        (b"HTTP/1.1 200 OK\r\nA: b\rc\r\n\r\n", HttpError::BadHead),
        (b"HTTP/2.0 200 OK\r\n\r\n", HttpError::BadVersion),
        (b"HTTP/1.1 20 OK\r\n\r\n", HttpError::BadStatusLine),
        (b"HTTP/1.1 101 Switching\r\n\r\n", HttpError::Unsupported),
        (b"HTTP/1.1 200 OK\r\nA: \x01\r\n\r\n", HttpError::BadHeader),
    ];
    for (wire, want) in cases {
        for step in [1, 3, wire.len()] {
            assert_eq!(decode(wire, step, Limits::default()), Err(want), "{}", std::string::String::from_utf8_lossy(wire));
        }
    }
}

#[test]
fn chunk_framing_errors() {
    let pre = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    let bad: [&[u8]; 8] = [b"x\r\n", b"\r\n", b"5\r\nhelloX", b"5\nhello", b"1ffffffffffffffff\r\n", b"0\r\n a\r\n\r\n", b"0\r\nA\n\r\n", b"5;\x01\r\n"];
    for b in bad {
        let wire = [&pre[..], b, b"\r\n\r\n"].concat();
        let r = decode(&wire, 1, Limits::default());
        assert!(matches!(r, Err(HttpError::BadChunk | HttpError::BodyTooLarge | HttpError::BadTrailer | HttpError::ObsoleteFold)), "{:?} {r:?}", std::string::String::from_utf8_lossy(b));
    }
}

#[test]
fn limits_and_truncation() {
    let small = Limits { max_body: 4, ..Limits::default() };
    assert_eq!(decode(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", 1, small), Err(HttpError::BodyTooLarge));
    assert_eq!(decode(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n", 1, small), Err(HttpError::BodyTooLarge));
    assert_eq!(decode(b"HTTP/1.0 200 OK\r\n\r\nhello", 2, small), Err(HttpError::BodyTooLarge));
    let ext = Limits { max_chunk_ext: 3, ..Limits::default() };
    assert_eq!(decode(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1;abcd\r\n", 1, ext), Err(HttpError::BadChunk));
    let tr = Limits { max_trailer: 4, ..Limits::default() };
    assert_eq!(decode(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nAbcdef: 1\r\n\r\n", 1, tr), Err(HttpError::BadTrailer));
    let one = Limits { max_interim: 1, ..Limits::default() };
    assert_eq!(decode(b"HTTP/1.1 100 A\r\n\r\nHTTP/1.1 103 B\r\n\r\n", 1, one), Err(HttpError::Unsupported));
    // Truncated: head, length body, chunk.
    for w in [&b"HTTP/1.1 200 OK\r\nContent-Le"[..], b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhel", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel"] {
        assert_eq!(decode(w, 1, Limits::default()), Err(HttpError::Truncated));
    }
    // Head larger than the buffer.
    let mut head = [0u8; 16];
    let mut d = ResponseDecoder::new(&mut head, Limits::default(), false);
    assert_eq!(d.decode(b"HTTP/1.1 200 OK\r\nX: y\r\n\r\n"), Err(HttpError::HeadTooLarge));
    assert_eq!(d.decode(b""), Err(HttpError::HeadTooLarge), "latched");
}

#[test]
fn head_accessors() {
    let mut buf = [0u8; 256];
    let mut d = ResponseDecoder::new(&mut buf, Limits::default(), false);
    let (_, ev) = d.decode(b"HTTP/1.1 404 Not Found\r\nX-A:  v1 \r\nx-a: v2\r\nContent-Length: 0\r\n\r\n").unwrap();
    assert_eq!(ev, Event::Head);
    let h = d.head().unwrap();
    assert_eq!((h.status, h.minor, h.reason()), (404, 1, &b"Not Found"[..]));
    assert_eq!(h.header("x-a"), Some(&b"v1"[..]));
    assert_eq!(h.headers().count(), 3);
    assert_eq!(h.framing, Framing::Length(0));
    assert_eq!(h.content_length(), Some(0));
    assert_eq!(d.decode(b"").unwrap(), (0, Event::End));
    // HEAD response: no body despite a length.
    let mut buf = [0u8; 128];
    let mut d = ResponseDecoder::new(&mut buf, Limits::default(), true);
    assert_eq!(d.decode(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n").unwrap().1, Event::Head);
    assert_eq!(d.decode(b"").unwrap().1, Event::End);
}

fn uri(s: &str) -> UriRef<'_> {
    UriRef::parse(s).unwrap()
}

#[test]
fn request_heads() {
    let mut out = [0u8; 256];
    let u = uri("https://Example.com/a/b?x=1&y#frag");
    let n = Request::get(&u, &Rules::RELEASE).unwrap().write_head(&mut out).unwrap();
    assert_eq!(&out[..n], b"GET /a/b?x=1&y HTTP/1.1\r\nHost: Example.com\r\n\r\n");
    let u = uri("http://192.0.2.1:8080");
    let h = [Header { name: "Content-Type", value: "application/json" }];
    // 192.0.2.1 is not public: the release policy refuses it.
    assert!(matches!(Request::post(&u, &Rules::RELEASE, 7), Err(HttpError::Policy(_))));
    let rules = Rules { deny_non_public_ip: false, ..Rules::RELEASE };
    let mut r = Request::post(&u, &rules, 7).unwrap().with_headers(&h);
    r.keep_alive = false;
    let n = r.write_head(&mut out).unwrap();
    assert_eq!(&out[..n], b"POST / HTTP/1.1\r\nHost: 192.0.2.1:8080\r\nContent-Type: application/json\r\nContent-Length: 7\r\nConnection: close\r\n\r\n");
    let u6 = uri("http://[2001:db8::1]/");
    let n = Request::get(&u6, &rules).unwrap().write_head(&mut out).unwrap();
    assert!(out[..n].starts_with(b"GET / HTTP/1.1\r\nHost: [2001:db8::1]\r\n"));
    // Refusals.
    assert!(matches!(Request::get(&uri("http://10.0.0.1/"), &Rules::RELEASE), Err(HttpError::Policy(_))));
    assert_eq!(Request::get(&uri("mqtt://example.com/"), &rules).err(), Some(HttpError::UnsupportedScheme));
    let get = Request::get(&uri("http://example.com/"), &rules).unwrap();
    for (name, value) in [("Host", "x"), ("transfer-encoding", "chunked"), ("X", "a\r\nInjected: 1"), ("X Y", "1"), ("", "1"), ("X", " lead")] {
        let h = [Header { name, value }];
        assert_eq!(get.with_headers(&h).write_head(&mut out), Err(HttpError::InvalidRequest), "{name}: {value}");
    }
    assert_eq!(get.write_head(&mut out[..20]), Err(HttpError::BufferFull));
    let mut g = get;
    g.content_length = 1;
    assert_eq!(g.write_head(&mut out), Err(HttpError::InvalidRequest));
}

/// Scripted stream: reads come from `rx` in pieces, with WouldBlock between.
struct Script {
    rx: Vec<u8>,
    pos: usize,
    piece: usize,
    block: bool,
    end: Result<(), IoError>,
    tx: Vec<u8>,
    tx_cap: usize,
}

impl NbStream for Script {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, IoError> {
        self.block = !self.block;
        if self.block {
            return Err(IoError::WouldBlock);
        }
        if self.pos == self.rx.len() {
            return self.end.map(|_| 0).and(Err(IoError::Finished));
        }
        let n = self.piece.min(buf.len()).min(self.rx.len() - self.pos);
        buf[..n].copy_from_slice(&self.rx[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
    fn write(&mut self, data: &[u8]) -> Result<usize, IoError> {
        let n = data.len().min(self.tx_cap);
        self.tx.extend_from_slice(&data[..n]);
        Ok(n)
    }
    fn close(&mut self) {}
}

fn run(s: &mut Script, rx: &mut [u8], limits: Limits) -> Result<(u16, Vec<u8>), HttpError> {
    let mut head = [0u8; 256];
    let mut x = Exchange::new(&mut head, limits);
    let req = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    while !x.send(Instant(0), s, req, true)? {}
    let mut body = Vec::new();
    let mut status = 0;
    for _ in 0..100_000 {
        match x.recv(Instant(0), s, rx)? {
            Event::Head => status = x.head().unwrap().status,
            Event::Body(b) => body.extend_from_slice(b),
            Event::NeedMore => {}
            Event::End => return Ok((status, body)),
        }
    }
    panic!("no progress");
}

fn script(rx: &[u8], piece: usize, end: Result<(), IoError>) -> Script {
    Script { rx: rx.to_vec(), pos: 0, piece, block: false, end, tx: Vec::new(), tx_cap: 5 }
}

#[test]
fn exchange_over_stream() {
    let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n";
    for piece in [1, 7, 64] {
        let mut s = script(wire, piece, Ok(()));
        let mut rx = [0u8; 16];
        assert_eq!(run(&mut s, &mut rx, Limits::default()).unwrap(), (200, b"abc".to_vec()));
        assert_eq!(s.tx, b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    }
    // Close-delimited body ends at an orderly Finished...
    let mut s = script(b"HTTP/1.1 200 OK\r\n\r\nall", 4, Ok(()));
    assert_eq!(run(&mut s, &mut [0u8; 8], Limits::default()).unwrap().1, b"all");
    // ...but a reset (e.g. TLS truncation) is an error, never a short body.
    let mut s = script(b"HTTP/1.1 200 OK\r\n\r\nall", 4, Err(IoError::Reset));
    assert_eq!(run(&mut s, &mut [0u8; 8], Limits::default()), Err(HttpError::Io(IoError::Reset)));
    let mut s = script(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nall", 4, Ok(()));
    assert_eq!(run(&mut s, &mut [0u8; 8], Limits::default()), Err(HttpError::Truncated));
    // Keep-alive: the server sends nothing after the response and keeps
    // the connection open; the exchange must end without waiting.
    for wire in [&b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc"[..], b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", b"HTTP/1.1 204 No Content\r\n\r\n"] {
        let mut s = script(wire, 1460, Err(IoError::WouldBlock));
        assert!(run(&mut s, &mut [0u8; 1460], Limits::default()).is_ok(), "{}", std::string::String::from_utf8_lossy(wire));
    }
    let mut s = script(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nab", 64, Ok(()));
    assert_eq!(run(&mut s, &mut [0u8; 64], Limits::default()), Err(HttpError::TrailingData));
}

#[test]
fn exchange_deadline_and_reuse() {
    let mut head = [0u8; 128];
    let mut x = Exchange::new(&mut head, Limits::default());
    x.set_deadline(Some(Instant(100)));
    let mut s = script(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na", 64, Ok(()));
    assert!(x.send(Instant(0), &mut s, b"GET", true).unwrap());
    assert_eq!(x.recv(Instant(100), &mut s, &mut [0u8; 64]), Err(HttpError::TimedOut));
    assert_eq!(x.reuse(), Err(HttpError::InvalidState));

    let mut head = [0u8; 128];
    let mut x = Exchange::new(&mut head, Limits::default());
    let two = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\na";
    let mut s = script(two, 64, Ok(()));
    let mut rx = [0u8; 64];
    assert_eq!(x.recv(Instant(0), &mut s, &mut rx), Err(HttpError::InvalidState), "recv before send");
    let mut head = [0u8; 128];
    let mut x = Exchange::new(&mut head, Limits::default());
    for round in 0..2 {
        s.pos = 0;
        while !x.send(Instant(0), &mut s, b"GET / HTTP/1.1\r\n\r\n", true).unwrap() {}
        let mut got = Vec::new();
        loop {
            match x.recv(Instant(0), &mut s, &mut rx).unwrap() {
                Event::Body(b) => got.extend_from_slice(b),
                Event::End => break,
                _ => {}
            }
        }
        assert_eq!(got, b"a", "round {round}");
        x.reuse().unwrap();
    }
}

#[cfg(feature = "json")]
#[test]
fn json_body_streams_into_tinyjson() {
    use crate::json;
    let wire = b"HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nTransfer-Encoding: chunked\r\n\r\n6\r\n{\"t\":2\r\n4\r\n1.5}\r\n0\r\n\r\n";
    let mut head = [0u8; 256];
    let mut d = ResponseDecoder::new(&mut head, Limits::default(), false);
    let mut scratch = [0u8; 16];
    let mut j = littlecore_json::Decoder::new(&mut scratch);
    let mut events = Vec::new();
    let mut input = &wire[..];
    loop {
        let (used, ev) = d.decode(input).unwrap();
        input = &input[used..];
        match ev {
            Event::Head => assert!(json::is_json(&d.head().unwrap())),
            Event::Body(b) => json::feed::<()>(&mut j, b, |ev, dec| {
                events.push((ev, dec.token().to_vec()));
                Ok(())
            })
            .unwrap(),
            Event::End => break,
            Event::NeedMore => panic!(),
        }
    }
    json::finish::<()>(&mut j, |ev, _| {
        events.push((ev, Vec::new()));
        Ok(())
    })
    .unwrap();
    assert!(events.iter().any(|(e, t)| *e == littlecore_json::Event::Number && t == b"21.5"));
    assert_eq!(events.last().unwrap().0, littlecore_json::Event::EndDocument);
}


/// LN5: the tchar table agrees with the RFC 9110 definition for every byte.
#[test]
fn tchar_table_matches_its_definition() {
    for b in 0..=255u8 {
        let tchar = b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
        assert_eq!(crate::response::is_tchar(b), tchar, "{b}");
    }
}

/// LN6: `scrub` erases delivered body bytes without disturbing the
/// exchange; `wipe` erases rx and the head (cookies) and tells whether the
/// connection may be reused.
#[test]
fn scrub_and_wipe_erase_received_plaintext() {
    // Body bytes 0xa5 do not occur in the head; rx starts with stale 0xa5
    // (a previous response) that must be scrubbed too.
    let mut wire = b"HTTP/1.1 200 OK\r\nSet-Cookie: s3cret\r\nContent-Length: 12\r\n\r\n".to_vec();
    wire.extend_from_slice(&[0xa5; 12]);
    for piece in [1usize, 5, 64] {
        let mut head = [0u8; 128];
        let mut rx = [0xa5u8; 32];
        let mut x = Exchange::new(&mut head, Limits::default());
        let mut s = script(&wire, piece, Err(IoError::WouldBlock));
        while !x.send(Instant(0), &mut s, b"GET / HTTP/1.1\r\n\r\n", true).unwrap() {}
        let mut got = Vec::new();
        loop {
            let ev = x.recv(Instant(0), &mut s, &mut rx).unwrap();
            let end = ev == Event::End;
            if let Event::Body(b) = ev {
                got.extend_from_slice(b);
            }
            x.scrub(&mut rx);
            // Delivered and stale body bytes are gone; only unread ones remain.
            let left = rx.iter().filter(|&&b| b == 0xa5).count();
            assert!(left <= 12 - got.len(), "piece {piece}: {left} body bytes left after {} delivered", got.len());
            if end {
                break;
            }
        }
        assert_eq!(got, [0xa5; 12], "piece {piece}");
        assert!(rx.iter().all(|&b| b == 0), "piece {piece}: rx scrubbed at the end");
        assert_eq!(x.head().unwrap().header("set-cookie"), Some(&b"s3cret"[..]), "scrub keeps the head");
        assert!(x.wipe(&mut rx), "completed keep-alive response: reusable");
        assert!(x.head().is_none());
        assert!(head.iter().all(|&b| b == 0), "piece {piece}: head buffer wiped");
    }
    // A failed exchange is wiped and stays ended.
    let mut head = [0u8; 128];
    let mut rx = [0u8; 32];
    let mut x = Exchange::new(&mut head, Limits::default());
    let mut s = script(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nSECR", 64, Err(IoError::Reset));
    while !x.send(Instant(0), &mut s, b"GET / HTTP/1.1\r\n\r\n", true).unwrap() {}
    let err = loop {
        match x.recv(Instant(0), &mut s, &mut rx) {
            Ok(_) => {}
            Err(e) => break e,
        }
    };
    assert!(!x.wipe(&mut rx));
    assert!(rx.iter().all(|&b| b == 0));
    assert_eq!(x.send(Instant(0), &mut s, b"GET", true), Err(err));
    assert_eq!(x.reuse(), Err(HttpError::InvalidState));
    assert!(head.iter().all(|&b| b == 0));
}

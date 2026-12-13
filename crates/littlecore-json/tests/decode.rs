//! Decoder behaviour. Vectors marked "KotoOS" are ported from
//! `koto-core/src/json.rs` tests at KotoOS d67632b (MIT OR Apache-2.0).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use littlecore_netsim::{ChunkPlan, SplitMode, StreamSim};
use littlecore_json::{Advice, Decoder, Error, ErrorKind, Event, Limits, Segment, Selection, Selector};

#[derive(Debug, Clone, PartialEq)]
enum Owned {
    BeginObject,
    EndObject,
    BeginArray,
    EndArray,
    Key(String),
    Str(String),
    Num(String),
    Bool(bool),
    Null,
}

fn own(d: &Decoder<'_>, ev: Event, out: &mut Vec<Owned>, part: &mut String) {
    let tok = || d.token_str().expect("token is utf-8").to_owned();
    match ev {
        Event::BeginObject => out.push(Owned::BeginObject),
        Event::EndObject => out.push(Owned::EndObject),
        Event::BeginArray => out.push(Owned::BeginArray),
        Event::EndArray => out.push(Owned::EndArray),
        Event::Key => out.push(Owned::Key(tok())),
        Event::StringPart => part.push_str(&tok()),
        Event::String => {
            part.push_str(&tok());
            out.push(Owned::Str(core::mem::take(part)));
        }
        Event::Number => out.push(Owned::Num(tok())),
        Event::Bool(b) => out.push(Owned::Bool(b)),
        Event::Null => out.push(Owned::Null),
        Event::NeedMore | Event::Skipped | Event::EndDocument => {}
    }
}

/// Decode `input` delivered as `chunks`, enforcing the progress guarantee.
fn run<'c>(
    scratch: &mut [u8],
    limits: Limits,
    chunks: impl Iterator<Item = &'c [u8]>,
) -> Result<Vec<Owned>, Error> {
    let mut d = Decoder::with_limits(scratch, limits)?;
    let mut out = Vec::new();
    let mut part = String::new();
    for chunk in chunks {
        let mut pos = 0;
        loop {
            let (n, ev) = d.next(&chunk[pos..])?;
            assert!(n > 0 || ev != Event::NeedMore || chunk[pos..].is_empty(), "no progress");
            pos += n;
            if ev == Event::NeedMore {
                assert_eq!(pos, chunk.len());
                break;
            }
            own(&d, ev, &mut out, &mut part);
        }
    }
    loop {
        match d.finish()? {
            Event::EndDocument => return Ok(out),
            ev => own(&d, ev, &mut out, &mut part),
        }
    }
}

fn collect(input: &[u8]) -> Result<Vec<Owned>, Error> {
    let mut scratch = [0u8; 256];
    run(&mut scratch, Limits::DEFAULT, core::iter::once(input))
}

fn key(s: &str) -> Owned {
    Owned::Key(s.into())
}
fn str_(s: &str) -> Owned {
    Owned::Str(s.into())
}
fn num(s: &str) -> Owned {
    Owned::Num(s.into())
}

#[test]
fn kotoos_scalars_objects_and_arrays() {
    let events = collect(br#"{"a":1,"b":[true,false,null],"c":"hi"}"#).unwrap();
    assert_eq!(
        events,
        vec![
            Owned::BeginObject,
            key("a"),
            num("1"),
            key("b"),
            Owned::BeginArray,
            Owned::Bool(true),
            Owned::Bool(false),
            Owned::Null,
            Owned::EndArray,
            key("c"),
            str_("hi"),
            Owned::EndObject,
        ]
    );
}

#[test]
fn kotoos_number_grammar() {
    for lit in
        ["0", "-0", "42", "-42", "3.14", "-3.14", "0.5", "1e10", "1E10", "1e+10", "1e-10", "-2.5e-3", "12345678901234567890"]
    {
        assert_eq!(collect(lit.as_bytes()).unwrap(), vec![num(lit)], "{lit}");
    }
}

#[test]
fn kotoos_whitespace_escapes_unicode() {
    assert_eq!(collect(b"  {\n\t}  ").unwrap(), vec![Owned::BeginObject, Owned::EndObject]);
    assert_eq!(collect(b"[\r\n]").unwrap(), vec![Owned::BeginArray, Owned::EndArray]);
    assert_eq!(collect(br#""a\"b\\c\/d\n\t\r\b\f""#).unwrap(), vec![str_("a\"b\\c/d\n\t\r\u{08}\u{0C}")]);
    assert_eq!(collect(b"\"caf\\u00e9 \\ud83d\\ude00\"").unwrap(), vec![str_("caf\u{e9} \u{1f600}")]);
    assert_eq!(collect("\"日本語\"".as_bytes()).unwrap(), vec![str_("日本語")]);
    assert_eq!(collect(b"\"\\u00E9\\u0000\"").unwrap(), vec![str_("\u{e9}\u{0}")]);
}

#[test]
fn kotoos_adversarial_inputs() {
    use ErrorKind::*;
    let cases: &[(&[u8], ErrorKind)] = &[
        (b"01", InvalidNumber),
        (b"-", UnexpectedEnd),
        (b"1.", UnexpectedEnd),
        (b"1.2.3", InvalidNumber),
        (b"1e", UnexpectedEnd),
        (b"1e+", UnexpectedEnd),
        (br#""\x""#, InvalidEscape),
        (br#""\u12g4""#, InvalidUnicode),
        (br#""\ud83d""#, InvalidUnicode),
        (br#""\ud83dx""#, InvalidUnicode),
        (br#""\ud83d"#, UnexpectedEnd),
        (br#""\udc00""#, InvalidUnicode),
        (b"\"\x01\"", InvalidString),
        (b"\"\xff\"", InvalidUtf8),
        (b"{\"a\":1,}", UnexpectedByte),
        (b"[1,]", UnexpectedByte),
        (b"[1 2]", UnexpectedByte),
        (b"{\"a\" 1}", UnexpectedByte),
        (b"[1}", UnexpectedByte),
        (b"tru", UnexpectedEnd),
        (b"nul", UnexpectedEnd),
        (b"truex", TrailingData),
        (b"1 2", TrailingData),
        (b"{}x", TrailingData),
        (b"", UnexpectedEnd),
        (b"}", UnexpectedByte),
    ];
    for (input, expected) in cases {
        let e = collect(input).unwrap_err();
        assert_eq!(e.kind, *expected, "{:?}", String::from_utf8_lossy(input));
        assert!(e.offset as usize <= input.len());
    }
}

#[test]
fn utf8_errors_point_at_the_offending_byte() {
    // Overlong (E0 80), surrogate (ED A0), above U+10FFFF (F4 90), bare
    // continuation, truncated sequence before the quote.
    for (input, offset) in [
        (&b"\"\xe0\x80\x80\""[..], 2u32),
        (b"\"\xed\xa0\x80\"", 2),
        (b"\"\xf4\x90\x80\x80\"", 2),
        (b"\"\x80\"", 1),
        (b"\"\xc3\"", 2),
        (b"\"\xc0\xaf\"", 1),
    ] {
        let e = collect(input).unwrap_err();
        assert_eq!((e.kind, e.offset), (ErrorKind::InvalidUtf8, offset), "{input:x?}");
    }
    // Largest valid code point and U+FFFF noncharacter are accepted.
    assert_eq!(collect(b"\"\xf4\x8f\xbf\xbf\xef\xbf\xbf\"").unwrap(), vec![str_("\u{10ffff}\u{ffff}")]);
}

#[test]
fn every_split_point_and_random_dribble_match_whole() {
    let input = "{\"nested\":{\"list\":[1,-2.5e3,\"x\\u00e9y\",true,\"日本\\ud83d\\ude00\"],\"n\":null},\"end\":0}".as_bytes();
    let whole = collect(input).unwrap();
    for a in 0..=input.len() {
        for b in a..=input.len() {
            let parts = [&input[..a], &input[a..b], &input[b..]];
            let mut s = [0u8; 256];
            assert_eq!(run(&mut s, Limits::DEFAULT, parts.into_iter()).unwrap(), whole, "split {a},{b}");
        }
    }
    for seed in 0..200 {
        let mut sim = StreamSim::new(
            input,
            ChunkPlan::new(SplitMode::Random { max: 5, empty_per_256: 40 }, seed),
            littlecore_netsim::StreamFault::None,
        );
        let chunks: Vec<&[u8]> = core::iter::from_fn(|| sim.next_slice()).collect();
        let mut s = [0u8; 256];
        assert_eq!(run(&mut s, Limits::DEFAULT, chunks.into_iter()).unwrap(), whole, "seed {seed}");
    }
}

#[test]
fn depth_limit_is_exact_and_configurable() {
    for depth in [1u8, 16, 32, 64] {
        let ok: Vec<u8> = std::iter::repeat_n(b'[', depth.into()).chain(std::iter::repeat_n(b']', depth.into())).collect();
        let mut s = [0u8; 8];
        let lim = Limits { max_depth: depth, ..Limits::DEFAULT };
        assert!(run(&mut s, lim, core::iter::once(&ok[..])).is_ok(), "depth {depth}");
        let deep: Vec<u8> = std::iter::repeat_n(b'[', usize::from(depth) + 1).collect();
        let e = run(&mut s, lim, core::iter::once(&deep[..])).unwrap_err();
        assert_eq!((e.kind, e.offset), (ErrorKind::DepthExceeded, u32::from(depth)));
    }
    let mut s = [0u8; 8];
    assert_eq!(Decoder::with_limits(&mut s, Limits { max_depth: 65, ..Limits::DEFAULT }).unwrap_err().kind, ErrorKind::InvalidLimits);
}

#[test]
fn token_limits_follow_scratch() {
    let mut s = [0u8; 8];
    let ok = run(&mut s, Limits::DEFAULT, core::iter::once(&b"[\"12345678\",12345678]"[..])).unwrap();
    assert_eq!(ok.len(), 4);
    let e = run(&mut s, Limits::DEFAULT, core::iter::once(&b"[\"123456789\"]"[..])).unwrap_err();
    assert_eq!((e.kind, e.offset), (ErrorKind::TokenTooLong, 10));
    let e = run(&mut s, Limits::DEFAULT, core::iter::once(&b"[123456789]"[..])).unwrap_err();
    assert_eq!(e.kind, ErrorKind::NumberTooLong);
    let lim = Limits { max_number_bytes: 3, ..Limits::DEFAULT };
    assert_eq!(run(&mut s, lim, core::iter::once(&b"1234"[..])).unwrap_err().kind, ErrorKind::NumberTooLong);
}

#[test]
fn fragmented_strings_reassemble_on_code_point_boundaries() {
    let value = "ab日本語\u{1f600}cdé\"\\\u{10ffff}xyz".repeat(5);
    let mut enc = [0u8; 512];
    let mut e = littlecore_json::Encoder::new(&mut enc, 4);
    e.begin_object().unwrap();
    e.key("k").unwrap();
    e.string(&value).unwrap();
    e.end_object().unwrap();
    let doc = e.finish().unwrap().to_vec();
    let lim = Limits { fragment_strings: true, ..Limits::DEFAULT };
    for cap in 4..=12 {
        let mut s = vec![0u8; cap];
        let mut d = Decoder::with_limits(&mut s, lim).unwrap();
        let mut pos = 0;
        let mut got = String::new();
        let mut parts = 0;
        loop {
            let (n, ev) = d.next(&doc[pos..]).unwrap();
            pos += n;
            match ev {
                Event::StringPart => {
                    parts += 1;
                    assert!(!d.token().is_empty() && d.token().len() <= cap);
                    got.push_str(d.token_str().expect("fragment is whole code points"));
                }
                Event::String => {
                    got.push_str(d.token_str().unwrap());
                }
                Event::NeedMore => break,
                _ => {}
            }
        }
        assert_eq!(got, value, "cap {cap}");
        assert!(parts > 0);
    }
    // Keys never fragment.
    let mut s = [0u8; 4];
    let e = run(&mut s, lim, core::iter::once(&b"{\"long-key\":1}"[..])).unwrap_err();
    assert_eq!(e.kind, ErrorKind::TokenTooLong);
    let mut s = [0u8; 3];
    assert_eq!(Decoder::with_limits(&mut s, lim).unwrap_err().kind, ErrorKind::InvalidLimits);
}

/// Drive to the next non-NeedMore event over a fully buffered input.
fn pull(d: &mut Decoder<'_>, input: &[u8], pos: &mut usize) -> Result<Event, Error> {
    let (n, ev) = d.next(&input[*pos..])?;
    *pos += n;
    if ev == Event::NeedMore { d.finish() } else { Ok(ev) }
}

#[test]
fn skip_member_value_and_container_rest_without_storage() {
    let long = "x".repeat(10_000);
    let input = format!("{{\"skip\":{{\"a\":[1,{{\"b\":\"{long}\"}}],\"c\":\"{long}\"}},\"keep\":7,\"arr\":[\"{long}\",8]}}");
    let input = input.as_bytes();
    let mut s = [0u8; 8];
    let mut d = Decoder::new(&mut s);
    let mut p = 0;
    assert_eq!(pull(&mut d, input, &mut p), Ok(Event::BeginObject));
    assert_eq!(pull(&mut d, input, &mut p), Ok(Event::Key));
    d.skip_value().unwrap();
    assert_eq!(pull(&mut d, input, &mut p), Ok(Event::Skipped));
    assert_eq!(pull(&mut d, input, &mut p), Ok(Event::Key));
    assert_eq!(d.token(), b"keep");
    assert_eq!(pull(&mut d, input, &mut p), Ok(Event::Number));
    assert_eq!(d.token(), b"7");
    // No value follows here (object member boundary); misuse is not latched.
    assert_eq!(d.skip_value().unwrap_err().kind, ErrorKind::SkipNotAllowed);
    assert_eq!(pull(&mut d, input, &mut p), Ok(Event::Key));
    assert_eq!(pull(&mut d, input, &mut p), Ok(Event::BeginArray));
    // Skip the first element (a 10 kB string), keep the second.
    d.skip_value().unwrap();
    assert_eq!(pull(&mut d, input, &mut p), Ok(Event::Skipped));
    assert_eq!(pull(&mut d, input, &mut p), Ok(Event::Number));
    assert_eq!(d.token(), b"8");
    // Next-element skip at the array end is cancelled; EndArray is reported.
    d.skip_value().unwrap();
    assert_eq!(pull(&mut d, input, &mut p), Ok(Event::EndArray));
    assert_eq!(d.depth(), 1);
    assert_eq!(pull(&mut d, input, &mut p), Ok(Event::EndObject));
    assert_eq!(pull(&mut d, input, &mut p), Ok(Event::EndDocument));

    // Skipped scalars of every kind, including a number closed by '}'.
    for v in ["1.5e3", "true", "null", "\"s\"", "[]", "{}"] {
        let doc = format!("{{\"a\":{v}}}");
        let mut s = [0u8; 8];
        let mut d = Decoder::new(&mut s);
        let mut p = 0;
        assert_eq!(pull(&mut d, doc.as_bytes(), &mut p), Ok(Event::BeginObject));
        assert_eq!(pull(&mut d, doc.as_bytes(), &mut p), Ok(Event::Key));
        d.skip_value().unwrap();
        assert_eq!(pull(&mut d, doc.as_bytes(), &mut p), Ok(Event::Skipped), "{v}");
        assert_eq!(pull(&mut d, doc.as_bytes(), &mut p), Ok(Event::EndObject));
    }
}

#[test]
fn skipped_bytes_are_still_validated() {
    for bad in [&b"{\"a\":[1,\"\\q\"],\"b\":1}"[..], b"{\"a\":[01]}", b"{\"a\":\"\xff\"}", b"{\"a\":[1,]}"] {
        let mut s = [0u8; 8];
        let mut d = Decoder::new(&mut s);
        let mut p = 0;
        pull(&mut d, bad, &mut p).unwrap();
        pull(&mut d, bad, &mut p).unwrap();
        d.skip_value().unwrap();
        let mut r = Ok(Event::NeedMore);
        for _ in 0..8 {
            r = pull(&mut d, bad, &mut p);
            if r.is_err() {
                break;
            }
        }
        assert!(r.is_err(), "{:?}", String::from_utf8_lossy(bad));
    }
}

#[test]
fn errors_are_latched_until_reset() {
    let mut s = [0u8; 16];
    let mut d = Decoder::new(&mut s);
    let e = d.next(b"[1,]").and_then(|_| d.next(b"1,]")).and_then(|_| d.next(b",]"));
    let e = match e {
        Err(e) => e,
        Ok(_) => d.next(b"]").and_then(|_| d.next(b"]")).unwrap_err(),
    };
    assert_eq!(e.kind, ErrorKind::UnexpectedByte);
    assert_eq!(d.next(b"[]"), Err(e));
    assert_eq!(d.finish(), Err(e));
    d.reset();
    let mut p = 0;
    assert_eq!(pull(&mut d, b"[2]", &mut p), Ok(Event::BeginArray));
}

const WEATHER: &[u8] = br#"{
  "location":{"name":"Kyoto","lat":35.0,"lon":135.8},
  "current":{"temp_c":24.5,"humidity":60,"conditions":["cloudy","mild"]},
  "hourly":[{"t":0,"temp_c":24.0},{"t":1,"temp_c":23.5},{"t":2,"temp_c":23.0}],
  "ok":true
}"#;

/// Collect the tokens of values selected by `path`, pruning with skip_value.
fn select(path: &[Segment<'_>], input: &[u8], prune: bool) -> Vec<String> {
    let mut s = [0u8; 32];
    let mut d = Decoder::new(&mut s);
    let mut sel = Selector::new(path).unwrap();
    let mut p = 0;
    let mut out = Vec::new();
    loop {
        let ev = pull(&mut d, input, &mut p).unwrap();
        if ev == Event::EndDocument {
            return out;
        }
        match sel.feed(ev, d.token()) {
            Selection::Start | Selection::Inside => {
                out.push(match ev {
                    Event::Key | Event::String | Event::Number => d.token_str().unwrap().to_owned(),
                    other => format!("{other:?}"),
                });
            }
            _ => {}
        }
        if prune {
            match sel.advice() {
                Advice::SkipValue => d.skip_value().unwrap(),
                Advice::SkipRest => d.skip_rest().unwrap(),
                Advice::Continue => {}
            }
        }
    }
}

#[test]
fn selector_paths_with_and_without_pruning() {
    use Segment::*;
    for prune in [false, true] {
        assert_eq!(select(&[Key("current"), Key("temp_c")], WEATHER, prune), ["24.5"]);
        assert_eq!(select(&[Key("hourly"), AnyIndex, Key("temp_c")], WEATHER, prune), ["24.0", "23.5", "23.0"]);
        assert_eq!(select(&[Key("hourly"), Index(1), Key("t")], WEATHER, prune), ["1"]);
        assert_eq!(select(&[Key("current"), Key("conditions"), Index(1)], WEATHER, prune), ["mild"]);
        assert_eq!(select(&[Key("location")], WEATHER, prune), ["BeginObject", "name", "Kyoto", "lat", "35.0", "lon", "135.8", "EndObject"]);
        assert_eq!(select(&[AnyKey, Key("name")], WEATHER, prune), ["Kyoto"]);
        assert_eq!(select(&[Key("ok")], WEATHER, prune), ["Bool(true)"]);
        assert!(select(&[Key("missing"), Key("x")], WEATHER, prune).is_empty());
        // A nested key with the same name is not a root match (KotoOS manifest rule).
        assert_eq!(select(&[Key("name")], br#"{"x":{"name":1},"name":2}"#, prune), ["2"]);
        assert_eq!(select(&[], b"[1]", prune), ["BeginArray", "1", "EndArray"]);
    }
}

#[test]
fn pruning_lets_tiny_scratch_select_from_huge_documents() {
    let big = "y".repeat(5_000);
    let doc = format!("{{\"blob\":\"{big}\",\"list\":[\"{big}\",{{\"id\":42}}],\"id\":1}}");
    // Without pruning an 8-byte scratch cannot hold the blob.
    let mut s = [0u8; 8];
    let mut d = Decoder::new(&mut s);
    let mut p = 0;
    let mut res = Ok(Event::NeedMore);
    while res.is_ok() && res != Ok(Event::EndDocument) {
        res = pull(&mut d, doc.as_bytes(), &mut p);
    }
    assert_eq!(res.unwrap_err().kind, ErrorKind::TokenTooLong);
    // With pruning it can.
    let mut s = [0u8; 8];
    let mut d = Decoder::new(&mut s);
    let path = [Segment::Key("list"), Segment::Index(1), Segment::Key("id")];
    let mut sel = Selector::new(&path).unwrap();
    let mut p = 0;
    let mut found = None;
    loop {
        let ev = pull(&mut d, doc.as_bytes(), &mut p).unwrap();
        if ev == Event::EndDocument {
            break;
        }
        if sel.feed(ev, d.token()) == Selection::Start {
            found = Some(d.token().to_vec());
        }
        match sel.advice() {
            Advice::SkipValue => d.skip_value().unwrap(),
            Advice::SkipRest => d.skip_rest().unwrap(),
            Advice::Continue => {}
        }
    }
    assert_eq!(found.as_deref(), Some(&b"42"[..]));
}

#[test]
fn skip_rest_returns_the_containers_end_event() {
    let doc = br#"{"a":1,"b":{"c":[1,2,{"d":"x"}],"e":2},"f":[1,2,3]}"#;
    let mut s = [0u8; 8];
    let mut d = Decoder::new(&mut s);
    let mut p = 0;
    let mut seq = Vec::new();
    loop {
        let ev = pull(&mut d, doc, &mut p).unwrap();
        seq.push(ev);
        match ev {
            Event::EndDocument => break,
            // Skip the rest of "b" right after it opens, and the rest of "f"
            // after its first element.
            Event::BeginObject if d.depth() == 2 => d.skip_rest().unwrap(),
            Event::Number if d.depth() == 2 && d.token() == b"1" => d.skip_rest().unwrap(),
            _ => {}
        }
    }
    use Event::*;
    assert_eq!(
        seq,
        [BeginObject, Key, Number, Key, BeginObject, EndObject, Key, BeginArray, Number, EndArray, EndObject, EndDocument]
    );
    // Not allowed mid-key or at the root.
    let mut s = [0u8; 8];
    let mut d = Decoder::new(&mut s);
    assert_eq!(d.skip_rest().unwrap_err().kind, ErrorKind::SkipNotAllowed);
    let mut p = 0;
    pull(&mut d, b"{\"k\":1}", &mut p).unwrap();
    pull(&mut d, b"{\"k\":1}", &mut p).unwrap();
    assert_eq!(d.skip_rest().unwrap_err().kind, ErrorKind::SkipNotAllowed);
}

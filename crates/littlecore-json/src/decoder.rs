//! Incremental decoder.
//!
//! State machine lineage: KotoOS `koto-core::json::JsonDecoder` (KOTO-0246).
//! Changes for LittleCore-Network: caller-owned scratch, bit-packed nesting
//! stack (64 levels in 8 bytes), `Result` API, per-byte UTF-8 validation with
//! exact error offsets, value skipping without token storage, string-value
//! fragmentation and configurable limits.

/// Hard upper bound on nesting depth (one bit per level in a `u64`).
pub const MAX_DEPTH_LIMIT: u8 = 64;
/// Default nesting limit.
pub const DEFAULT_MAX_DEPTH: u8 = 32;
/// Default bound on a number literal's length in bytes.
pub const DEFAULT_MAX_NUMBER_BYTES: u16 = 64;
/// Smallest scratch that can hold any single UTF-8 code point; required for
/// string fragmentation.
pub const MIN_FRAGMENT_SCRATCH: usize = 4;

/// Decoder limits. Token capacity is the scratch length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// Maximum container nesting (1..=[`MAX_DEPTH_LIMIT`]).
    pub max_depth: u8,
    /// Maximum number literal length (also bounded by scratch length).
    pub max_number_bytes: u16,
    /// Deliver string values longer than scratch as [`Event::StringPart`]s
    /// instead of failing with [`ErrorKind::TokenTooLong`]. Keys never
    /// fragment.
    pub fragment_strings: bool,
}

impl Limits {
    /// Default limits: depth 32, numbers up to 64 bytes, no fragmentation.
    pub const DEFAULT: Limits = Limits {
        max_depth: DEFAULT_MAX_DEPTH,
        max_number_bytes: DEFAULT_MAX_NUMBER_BYTES,
        fragment_strings: false,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Failure category. Stable `#[repr(u8)]` codes for ABI use.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum ErrorKind {
    /// A byte was not valid at this structural position.
    UnexpectedByte = 1,
    /// A number violated the RFC 8259 number grammar.
    InvalidNumber = 2,
    /// A string contained an unescaped control character (< 0x20).
    InvalidString = 3,
    /// An undefined `\` escape.
    InvalidEscape = 4,
    /// A malformed `\u` escape or an unpaired surrogate.
    InvalidUnicode = 5,
    /// Raw bytes were not well-formed UTF-8 (RFC 3629).
    InvalidUtf8 = 6,
    /// Nesting exceeded [`Limits::max_depth`].
    DepthExceeded = 7,
    /// A key, or a string value without fragmentation, exceeded scratch.
    TokenTooLong = 8,
    /// A number literal exceeded its limit.
    NumberTooLong = 9,
    /// Non-whitespace followed the complete top-level value.
    TrailingData = 10,
    /// Input ended inside a value.
    UnexpectedEnd = 11,
    /// Limits were invalid for the scratch provided.
    InvalidLimits = 12,
    /// [`Decoder::skip_value`] called where nothing can be skipped (not
    /// latched: the decoder stays usable).
    SkipNotAllowed = 13,
}

/// Decoder error with the absolute byte offset of the offending byte (or of
/// the end of input for [`ErrorKind::UnexpectedEnd`]). Offsets saturate at
/// `u32::MAX`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Error {
    /// What went wrong.
    pub kind: ErrorKind,
    /// Where.
    pub offset: u32,
}

/// Decoder event. Token bytes for `Key`, `String`, `StringPart` and `Number`
/// are read from [`Decoder::token`] and stay valid until the next call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    /// All supplied input was consumed; supply more or call
    /// [`Decoder::finish`].
    NeedMore,
    /// `{`
    BeginObject,
    /// `}`
    EndObject,
    /// `[`
    BeginArray,
    /// `]`
    EndArray,
    /// Member name (complete, decoded UTF-8).
    Key,
    /// String value, or the final part of a fragmented one.
    String,
    /// A non-final part of a fragmented string value.
    StringPart,
    /// Number literal (raw, grammar-checked ASCII).
    Number,
    /// `true` / `false`.
    Bool(bool),
    /// `null`.
    Null,
    /// The value selected by [`Decoder::skip_value`] has been consumed.
    Skipped,
    /// The document is complete (from [`Decoder::finish`]).
    EndDocument,
}

/// The kind of value an event starts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ValueKind {
    /// Object.
    Object,
    /// Array.
    Array,
    /// String.
    String,
    /// Number.
    Number,
    /// Boolean.
    Bool,
    /// Null.
    Null,
}

impl Event {
    /// The kind of value this event starts, if any. `StringPart` counts as a
    /// string start only for the first part; callers that need that
    /// distinction use [`crate::Selector`].
    pub const fn value_kind(self) -> Option<ValueKind> {
        match self {
            Event::BeginObject => Some(ValueKind::Object),
            Event::BeginArray => Some(ValueKind::Array),
            Event::String | Event::StringPart => Some(ValueKind::String),
            Event::Number => Some(ValueKind::Number),
            Event::Bool(_) => Some(ValueKind::Bool),
            Event::Null => Some(ValueKind::Null),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Next {
    Value,
    ArrayValueOrEnd,
    KeyOrEnd,
    Key,
    Colon,
    CommaOrEnd,
    DocEnd,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Lex {
    None,
    Str,
    Num,
    Kw,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StrState {
    Normal,
    Escape,
    Unicode { acc: u16, count: u8 },
    SurHigh { high: u16 },
    SurBackslash { high: u16 },
    SurLow { high: u16, acc: u16, count: u8 },
    /// Inside a raw multi-byte sequence: `have` bytes of `need` buffered;
    /// the next byte must be in `lo..=hi`.
    Utf8 { buf: [u8; 4], have: u8, need: u8, lo: u8, hi: u8 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NumState {
    Sign,
    IntZero,
    IntDigits,
    DotFirst,
    Frac,
    ExpSign,
    ExpFirst,
    ExpDigits,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Keyword {
    True,
    False,
    Null,
}

impl Keyword {
    const fn bytes(self) -> &'static [u8] {
        match self {
            Keyword::True => b"true",
            Keyword::False => b"false",
            Keyword::Null => b"null",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SkipMode {
    /// One value: a member value after `Key`, or the next array element.
    Value,
    /// The rest of the current container; completes with its End event.
    Rest,
}

enum Step {
    Advance,
    Emit(Event),
    /// Emit without consuming the byte (number terminated by a delimiter).
    EmitHold(Event),
    Fail(ErrorKind),
}

enum Push {
    Stored,
    Flush,
}

/// Incremental JSON decoder over a caller-owned scratch buffer.
#[derive(Debug)]
pub struct Decoder<'s> {
    scratch: &'s mut [u8],
    len: usize,
    carry: [u8; 4],
    carry_len: u8,
    clear_pending: bool,
    stack: u64,
    depth: u8,
    limits: Limits,
    next: Next,
    lex: Lex,
    str_state: StrState,
    str_is_key: bool,
    num_state: NumState,
    kw: Keyword,
    kw_matched: u8,
    offset: u32,
    failed: Option<Error>,
    skip_target: Option<u8>,
    skip_done: bool,
    skip_mode: SkipMode,
}

impl<'s> Decoder<'s> {
    /// Decoder with [`Limits::DEFAULT`].
    pub fn new(scratch: &'s mut [u8]) -> Self {
        Self::build(scratch, Limits::DEFAULT)
    }

    /// Decoder with explicit limits. Fails with [`ErrorKind::InvalidLimits`]
    /// if `max_depth` is 0 or above [`MAX_DEPTH_LIMIT`], or fragmentation is
    /// requested with scratch smaller than [`MIN_FRAGMENT_SCRATCH`].
    pub fn with_limits(scratch: &'s mut [u8], limits: Limits) -> Result<Self, Error> {
        if limits.max_depth == 0
            || limits.max_depth > MAX_DEPTH_LIMIT
            || (limits.fragment_strings && scratch.len() < MIN_FRAGMENT_SCRATCH)
        {
            return Err(Error { kind: ErrorKind::InvalidLimits, offset: 0 });
        }
        Ok(Self::build(scratch, limits))
    }

    fn build(scratch: &'s mut [u8], limits: Limits) -> Self {
        Self {
            scratch,
            len: 0,
            carry: [0; 4],
            carry_len: 0,
            clear_pending: false,
            stack: 0,
            depth: 0,
            limits,
            next: Next::Value,
            lex: Lex::None,
            str_state: StrState::Normal,
            str_is_key: false,
            num_state: NumState::Sign,
            kw: Keyword::True,
            kw_matched: 0,
            offset: 0,
            failed: None,
            skip_target: None,
            skip_done: false,
            skip_mode: SkipMode::Value,
        }
    }

    /// Reset for a new document, keeping scratch and limits. Scratch is
    /// zeroed so no token of the previous document remains.
    pub fn reset(&mut self) {
        self.scratch.fill(0);
        let limits = self.limits;
        let scratch = core::mem::take(&mut self.scratch);
        *self = Self::build(scratch, limits);
    }

    /// Bytes of the most recent token event.
    pub fn token(&self) -> &[u8] {
        self.scratch.get(..self.len).unwrap_or(&[])
    }

    /// [`Decoder::token`] as `&str`. Key/string tokens are always valid
    /// UTF-8 and numbers ASCII, so this is `Some` for every token event.
    pub fn token_str(&self) -> Option<&str> {
        core::str::from_utf8(self.token()).ok()
    }

    /// Current container depth.
    pub const fn depth(&self) -> usize {
        self.depth as usize
    }

    /// Bytes consumed so far.
    pub const fn offset(&self) -> u32 {
        self.offset
    }

    /// The latched error, if any.
    pub const fn failed(&self) -> Option<Error> {
        self.failed
    }

    /// The active limits.
    pub const fn limits(&self) -> Limits {
        self.limits
    }

    /// True once the top-level value is complete (only whitespace may
    /// follow). `finish` will then return `EndDocument`.
    pub fn is_complete(&self) -> bool {
        self.next == Next::DocEnd && self.lex == Lex::None
    }

    /// Skip the **next value** without storing its tokens. Valid
    ///
    /// * right after [`Event::Key`] (skips that member's value), or
    /// * between elements of an array (after `BeginArray` or after an
    ///   element): skips the next element. If the array ends instead, the
    ///   skip is cancelled and `EndArray` is reported normally.
    ///
    /// The skipped bytes are still fully validated. When the value has been
    /// consumed the decoder emits a single [`Event::Skipped`] in place of
    /// the events it would have produced.
    pub fn skip_value(&mut self) -> Result<(), Error> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        let allowed = self.lex == Lex::None
            && self.skip_target.is_none()
            && (self.next == Next::Colon
                || (self.depth > 0
                    && !self.top_is_object()
                    && matches!(self.next, Next::ArrayValueOrEnd | Next::CommaOrEnd)));
        if !allowed {
            return Err(Error { kind: ErrorKind::SkipNotAllowed, offset: self.offset });
        }
        self.skip_target = Some(self.depth);
        self.skip_mode = SkipMode::Value;
        self.skip_done = false;
        Ok(())
    }

    /// Skip the **rest of the current container** (after its `Begin*` event
    /// or after any of its complete members/elements). The skipped bytes are
    /// validated; the next event is the container's own `EndObject` /
    /// `EndArray`.
    pub fn skip_rest(&mut self) -> Result<(), Error> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        let allowed = self.lex == Lex::None
            && self.skip_target.is_none()
            && self.depth > 0
            && matches!(self.next, Next::KeyOrEnd | Next::ArrayValueOrEnd | Next::CommaOrEnd);
        if !allowed {
            return Err(Error { kind: ErrorKind::SkipNotAllowed, offset: self.offset });
        }
        self.skip_target = Some(self.depth.saturating_sub(1));
        self.skip_mode = SkipMode::Rest;
        self.skip_done = false;
        Ok(())
    }

    /// Feed the next chunk. Returns the bytes consumed and the next event.
    /// On [`Event::NeedMore`] the whole chunk was consumed; otherwise advance
    /// the input by the returned count and call again. Each call either
    /// consumes at least one byte or returns an event, so a driving loop
    /// always terminates. Errors are latched until [`Decoder::reset`].
    pub fn next(&mut self, input: &[u8]) -> Result<(usize, Event), Error> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        if self.clear_pending {
            self.load_carry();
        }
        let mut i = 0usize;
        while let Some(&b) = input.get(i) {
            let step = match self.lex {
                Lex::None => self.step_between(b),
                Lex::Str => self.step_string(b),
                Lex::Num => self.step_number(b),
                Lex::Kw => self.step_keyword(b),
            };
            match step {
                Step::Advance => {
                    i = i.saturating_add(1);
                    self.offset = self.offset.saturating_add(1);
                }
                Step::Emit(ev) => {
                    i = i.saturating_add(1);
                    self.offset = self.offset.saturating_add(1);
                    if let Some(ev) = self.filter(ev) {
                        return Ok((i, ev));
                    }
                }
                Step::EmitHold(ev) => {
                    if let Some(ev) = self.filter(ev) {
                        return Ok((i, ev));
                    }
                }
                Step::Fail(kind) => return Err(self.fail(kind)),
            }
        }
        Ok((i, Event::NeedMore))
    }

    /// Signal end of input. Flushes a trailing top-level number (returned as
    /// [`Event::Number`]; call again for `EndDocument`), then requires a
    /// complete document.
    pub fn finish(&mut self) -> Result<Event, Error> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        if self.clear_pending {
            self.load_carry();
        }
        match self.lex {
            Lex::Num if self.num_accepting() => {
                self.lex = Lex::None;
                self.after_value();
                match self.filter(Event::Number) {
                    Some(ev) => Ok(ev),
                    None => self.finish(),
                }
            }
            Lex::None if self.next == Next::DocEnd => Ok(Event::EndDocument),
            _ => Err(self.fail(ErrorKind::UnexpectedEnd)),
        }
    }

    fn load_carry(&mut self) {
        self.clear_pending = false;
        self.len = 0;
        let n = usize::from(self.carry_len);
        if n > 0 {
            if let (Some(dst), Some(src)) = (self.scratch.get_mut(..n), self.carry.get(..n)) {
                copy(dst, src);
                self.len = n;
            }
            self.carry_len = 0;
        }
    }

    fn filter(&mut self, ev: Event) -> Option<Event> {
        if self.skip_target.is_some() {
            if self.skip_done {
                self.skip_target = None;
                self.skip_done = false;
                return Some(match self.skip_mode {
                    SkipMode::Value => Event::Skipped,
                    SkipMode::Rest => ev,
                });
            }
            return None;
        }
        if matches!(ev, Event::Key | Event::String | Event::StringPart | Event::Number) {
            self.clear_pending = true;
        }
        Some(ev)
    }

    fn fail(&mut self, kind: ErrorKind) -> Error {
        let e = Error { kind, offset: self.offset };
        self.failed = Some(e);
        e
    }

    fn skipping(&self) -> bool {
        self.skip_target.is_some()
    }

    fn top_is_object(&self) -> bool {
        match self.depth.checked_sub(1) {
            Some(d) => (self.stack >> d) & 1 == 1,
            None => false,
        }
    }

    fn after_value(&mut self) {
        self.next = if self.depth == 0 { Next::DocEnd } else { Next::CommaOrEnd };
        if self.skip_target == Some(self.depth) {
            self.skip_done = true;
        }
    }

    fn step_between(&mut self, b: u8) -> Step {
        if is_ws(b) {
            return Step::Advance;
        }
        match self.next {
            Next::Value => self.start_value(b),
            Next::ArrayValueOrEnd => {
                if b == b']' {
                    self.close(false)
                } else {
                    self.start_value(b)
                }
            }
            Next::KeyOrEnd => match b {
                b'}' => self.close(true),
                b'"' => self.begin_string(true),
                _ => Step::Fail(ErrorKind::UnexpectedByte),
            },
            Next::Key => {
                if b == b'"' {
                    self.begin_string(true)
                } else {
                    Step::Fail(ErrorKind::UnexpectedByte)
                }
            }
            Next::Colon => {
                if b == b':' {
                    self.next = Next::Value;
                    Step::Advance
                } else {
                    Step::Fail(ErrorKind::UnexpectedByte)
                }
            }
            Next::CommaOrEnd => match b {
                b',' => {
                    self.next = if self.top_is_object() { Next::Key } else { Next::Value };
                    Step::Advance
                }
                b'}' => self.close(true),
                b']' => self.close(false),
                _ => Step::Fail(ErrorKind::UnexpectedByte),
            },
            Next::DocEnd => Step::Fail(ErrorKind::TrailingData),
        }
    }

    fn start_value(&mut self, b: u8) -> Step {
        match b {
            b'{' => self.open(true),
            b'[' => self.open(false),
            b'"' => self.begin_string(false),
            b'-' | b'0'..=b'9' => self.begin_number(b),
            b't' => self.begin_keyword(Keyword::True),
            b'f' => self.begin_keyword(Keyword::False),
            b'n' => self.begin_keyword(Keyword::Null),
            _ => Step::Fail(ErrorKind::UnexpectedByte),
        }
    }

    fn open(&mut self, object: bool) -> Step {
        if self.depth >= self.limits.max_depth || self.depth >= MAX_DEPTH_LIMIT {
            return Step::Fail(ErrorKind::DepthExceeded);
        }
        let bit = 1u64 << self.depth;
        if object {
            self.stack |= bit;
        } else {
            self.stack &= !bit;
        }
        self.depth = self.depth.saturating_add(1);
        if object {
            self.next = Next::KeyOrEnd;
            Step::Emit(Event::BeginObject)
        } else {
            self.next = Next::ArrayValueOrEnd;
            Step::Emit(Event::BeginArray)
        }
    }

    fn close(&mut self, object: bool) -> Step {
        if self.depth == 0 || self.top_is_object() != object {
            return Step::Fail(ErrorKind::UnexpectedByte);
        }
        // A pending next-element skip is cancelled when the array ends first.
        if self.skip_mode == SkipMode::Value && self.skip_target == Some(self.depth) {
            self.skip_target = None;
        }
        self.depth = self.depth.saturating_sub(1);
        self.after_value();
        Step::Emit(if object { Event::EndObject } else { Event::EndArray })
    }

    fn begin_string(&mut self, is_key: bool) -> Step {
        self.lex = Lex::Str;
        self.str_state = StrState::Normal;
        self.str_is_key = is_key;
        self.len = 0;
        Step::Advance
    }

    fn begin_number(&mut self, b: u8) -> Step {
        self.lex = Lex::Num;
        self.len = 0;
        self.num_state = match b {
            b'-' => NumState::Sign,
            b'0' => NumState::IntZero,
            _ => NumState::IntDigits,
        };
        match self.push_number(b) {
            Ok(()) => Step::Advance,
            Err(k) => Step::Fail(k),
        }
    }

    fn begin_keyword(&mut self, kw: Keyword) -> Step {
        self.lex = Lex::Kw;
        self.kw = kw;
        self.kw_matched = 1;
        Step::Advance
    }

    fn step_keyword(&mut self, b: u8) -> Step {
        let word = self.kw.bytes();
        if word.get(usize::from(self.kw_matched)) != Some(&b) {
            return Step::Fail(ErrorKind::UnexpectedByte);
        }
        self.kw_matched = self.kw_matched.saturating_add(1);
        if usize::from(self.kw_matched) == word.len() {
            self.lex = Lex::None;
            self.after_value();
            Step::Emit(match self.kw {
                Keyword::True => Event::Bool(true),
                Keyword::False => Event::Bool(false),
                Keyword::Null => Event::Null,
            })
        } else {
            Step::Advance
        }
    }

    fn step_number(&mut self, b: u8) -> Step {
        if !is_number_char(b) {
            return if self.num_accepting() {
                self.lex = Lex::None;
                self.after_value();
                Step::EmitHold(Event::Number)
            } else {
                Step::Fail(ErrorKind::InvalidNumber)
            };
        }
        let Some(next) = num_transition(self.num_state, b) else {
            return Step::Fail(ErrorKind::InvalidNumber);
        };
        self.num_state = next;
        match self.push_number(b) {
            Ok(()) => Step::Advance,
            Err(k) => Step::Fail(k),
        }
    }

    fn push_number(&mut self, b: u8) -> Result<(), ErrorKind> {
        if self.skipping() {
            return Ok(());
        }
        let cap = self.scratch.len().min(usize::from(self.limits.max_number_bytes));
        if self.len >= cap {
            return Err(ErrorKind::NumberTooLong);
        }
        let slot = self.scratch.get_mut(self.len).ok_or(ErrorKind::NumberTooLong)?;
        *slot = b;
        self.len = self.len.saturating_add(1);
        Ok(())
    }

    const fn num_accepting(&self) -> bool {
        matches!(
            self.num_state,
            NumState::IntZero | NumState::IntDigits | NumState::Frac | NumState::ExpDigits
        )
    }

    /// Store a complete code point's UTF-8 bytes.
    fn push_bytes(&mut self, bytes: &[u8]) -> Result<Push, ErrorKind> {
        if self.skipping() {
            return Ok(Push::Stored);
        }
        let end = self.len.saturating_add(bytes.len());
        if let Some(dst) = self.scratch.get_mut(self.len..end) {
            copy(dst, bytes);
            self.len = end;
            return Ok(Push::Stored);
        }
        if self.limits.fragment_strings
            && !self.str_is_key
            && let Some(dst) = self.carry.get_mut(..bytes.len())
        {
            copy(dst, bytes);
            self.carry_len = bytes.len() as u8;
            return Ok(Push::Flush);
        }
        Err(ErrorKind::TokenTooLong)
    }

    fn store(&mut self, bytes: &[u8]) -> Step {
        match self.push_bytes(bytes) {
            Ok(Push::Stored) => Step::Advance,
            Ok(Push::Flush) => Step::Emit(Event::StringPart),
            Err(k) => Step::Fail(k),
        }
    }

    fn store_code_point(&mut self, cp: u32) -> Step {
        let mut buf = [0u8; 4];
        let n = encode_utf8(cp, &mut buf);
        self.store(buf.get(..n).unwrap_or(&[]))
    }

    fn step_string(&mut self, b: u8) -> Step {
        match self.str_state {
            StrState::Normal => match b {
                b'"' => {
                    self.lex = Lex::None;
                    if self.str_is_key {
                        self.next = Next::Colon;
                        Step::Emit(Event::Key)
                    } else {
                        self.after_value();
                        Step::Emit(Event::String)
                    }
                }
                b'\\' => {
                    self.str_state = StrState::Escape;
                    Step::Advance
                }
                0x00..=0x1f => Step::Fail(ErrorKind::InvalidString),
                0x20..=0x7f => self.store(&[b]),
                _ => match utf8_lead(b) {
                    Some((need, lo, hi)) => {
                        self.str_state =
                            StrState::Utf8 { buf: [b, 0, 0, 0], have: 1, need, lo, hi };
                        Step::Advance
                    }
                    None => Step::Fail(ErrorKind::InvalidUtf8),
                },
            },
            StrState::Escape => {
                let decoded = match b {
                    b'"' => b'"',
                    b'\\' => b'\\',
                    b'/' => b'/',
                    b'b' => 0x08,
                    b'f' => 0x0c,
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'u' => {
                        self.str_state = StrState::Unicode { acc: 0, count: 0 };
                        return Step::Advance;
                    }
                    _ => return Step::Fail(ErrorKind::InvalidEscape),
                };
                self.str_state = StrState::Normal;
                self.store(&[decoded])
            }
            StrState::Unicode { acc, count } => {
                let Some(n) = hex(b) else {
                    return Step::Fail(ErrorKind::InvalidUnicode);
                };
                let acc = (acc << 4) | u16::from(n);
                let count = count.saturating_add(1);
                if count < 4 {
                    self.str_state = StrState::Unicode { acc, count };
                    Step::Advance
                } else if (0xd800..=0xdbff).contains(&acc) {
                    self.str_state = StrState::SurHigh { high: acc };
                    Step::Advance
                } else if (0xdc00..=0xdfff).contains(&acc) {
                    Step::Fail(ErrorKind::InvalidUnicode)
                } else {
                    self.str_state = StrState::Normal;
                    self.store_code_point(u32::from(acc))
                }
            }
            StrState::SurHigh { high } => {
                if b == b'\\' {
                    self.str_state = StrState::SurBackslash { high };
                    Step::Advance
                } else {
                    Step::Fail(ErrorKind::InvalidUnicode)
                }
            }
            StrState::SurBackslash { high } => {
                if b == b'u' {
                    self.str_state = StrState::SurLow { high, acc: 0, count: 0 };
                    Step::Advance
                } else {
                    Step::Fail(ErrorKind::InvalidUnicode)
                }
            }
            StrState::SurLow { high, acc, count } => {
                let Some(n) = hex(b) else {
                    return Step::Fail(ErrorKind::InvalidUnicode);
                };
                let acc = (acc << 4) | u16::from(n);
                let count = count.saturating_add(1);
                if count < 4 {
                    self.str_state = StrState::SurLow { high, acc, count };
                    return Step::Advance;
                }
                if !(0xdc00..=0xdfff).contains(&acc) {
                    return Step::Fail(ErrorKind::InvalidUnicode);
                }
                let cp = 0x1_0000u32
                    + ((u32::from(high) - 0xd800) << 10)
                    + (u32::from(acc) - 0xdc00);
                self.str_state = StrState::Normal;
                self.store_code_point(cp)
            }
            StrState::Utf8 { mut buf, have, need, lo, hi } => {
                if b < lo || b > hi {
                    return Step::Fail(ErrorKind::InvalidUtf8);
                }
                if let Some(slot) = buf.get_mut(usize::from(have)) {
                    *slot = b;
                }
                let have = have.saturating_add(1);
                if have < need {
                    self.str_state = StrState::Utf8 { buf, have, need, lo: 0x80, hi: 0xbf };
                    return Step::Advance;
                }
                self.str_state = StrState::Normal;
                self.store(buf.get(..usize::from(need)).unwrap_or(&[]))
            }
        }
    }
}

const fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

const fn is_number_char(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
}

const fn num_transition(state: NumState, b: u8) -> Option<NumState> {
    Some(match (state, b) {
        (NumState::Sign, b'0') => NumState::IntZero,
        (NumState::Sign, b'1'..=b'9') => NumState::IntDigits,
        (NumState::IntZero, b'.') | (NumState::IntDigits, b'.') => NumState::DotFirst,
        (NumState::IntZero | NumState::IntDigits | NumState::Frac, b'e' | b'E') => {
            NumState::ExpSign
        }
        (NumState::IntDigits, b'0'..=b'9') => NumState::IntDigits,
        (NumState::DotFirst | NumState::Frac, b'0'..=b'9') => NumState::Frac,
        (NumState::ExpSign, b'+' | b'-') => NumState::ExpFirst,
        (NumState::ExpSign | NumState::ExpFirst | NumState::ExpDigits, b'0'..=b'9') => {
            NumState::ExpDigits
        }
        _ => return None,
    })
}

/// True if `literal` is exactly one RFC 8259 number.
pub(crate) fn is_valid_number(literal: &[u8]) -> bool {
    let mut it = literal.iter();
    let mut state = match it.next() {
        Some(b'-') => NumState::Sign,
        Some(b'0') => NumState::IntZero,
        Some(b'1'..=b'9') => NumState::IntDigits,
        _ => return false,
    };
    for &b in it {
        match num_transition(state, b) {
            Some(s) => state = s,
            None => return false,
        }
    }
    matches!(state, NumState::IntZero | NumState::IntDigits | NumState::Frac | NumState::ExpDigits)
}

/// Lead byte → (sequence length, allowed range of the second byte)
/// per RFC 3629 §4 (rejects overlongs, surrogates and > U+10FFFF).
const fn utf8_lead(b: u8) -> Option<(u8, u8, u8)> {
    Some(match b {
        0xc2..=0xdf => (2, 0x80, 0xbf),
        0xe0 => (3, 0xa0, 0xbf),
        0xe1..=0xec | 0xee..=0xef => (3, 0x80, 0xbf),
        0xed => (3, 0x80, 0x9f),
        0xf0 => (4, 0x90, 0xbf),
        0xf1..=0xf3 => (4, 0x80, 0xbf),
        0xf4 => (4, 0x80, 0x8f),
        _ => return None,
    })
}

const fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn encode_utf8(cp: u32, out: &mut [u8; 4]) -> usize {
    match char::from_u32(cp) {
        Some(c) => c.encode_utf8(out).len(),
        None => 0,
    }
}


/// Element-wise copy without `copy_from_slice`'s length-mismatch panic path
/// (callers pass equal lengths; littlecore_json has no dependencies, so this mirrors
/// `littlecore_wire::copy`).
#[inline]
pub(crate) fn copy(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d = *s;
    }
}

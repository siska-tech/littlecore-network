//! Fixed-path field selection over the decoder's event stream.

use crate::decoder::Event;

/// Longest supported path.
pub const MAX_PATH: usize = 16;

/// One step of a selection path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Segment<'p> {
    /// Object member with exactly this (decoded) name.
    Key(&'p str),
    /// Any object member.
    AnyKey,
    /// Array element at this index.
    Index(u32),
    /// Any array element.
    AnyIndex,
}

/// The path was longer than [`MAX_PATH`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PathError;

/// What an event means for the selection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Selection {
    /// Not part of a selected value.
    None,
    /// This event starts a selected value (for a scalar, it *is* the value).
    Start,
    /// This event lies inside a selected container or fragmented string
    /// (including the closing event).
    Inside,
}

/// How the caller can avoid decoding input that cannot contain a match.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Advice {
    /// Keep decoding.
    Continue,
    /// Call [`crate::Decoder::skip_value`]: the next value (member value or
    /// array element) cannot match.
    SkipValue,
    /// Call [`crate::Decoder::skip_rest`]: nothing else in the current
    /// container can match.
    SkipRest,
}

/// Matches one path against the event stream. Feed every event returned by
/// the decoder (including `Skipped`) together with `decoder.token()`.
#[derive(Clone, Debug)]
pub struct Selector<'p> {
    path: &'p [Segment<'p>],
    /// Open containers.
    depth: u8,
    /// Leading open containers whose own path matches the path prefix.
    chain: u8,
    /// Kind bits of open containers (1 = object), up to 64 levels.
    kinds: u64,
    /// The current member's key matched `path[chain - 1]`.
    key_ok: bool,
    /// Element index of each on-path array (by depth).
    index: [u32; MAX_PATH],
    /// Depth of the selected container being reported as `Inside`.
    selected_at: Option<u8>,
    in_parts: Option<bool>,
    after_key: bool,
    matches: u32,
}

impl<'p> Selector<'p> {
    /// Selector for `path` (empty path selects the root value).
    pub fn new(path: &'p [Segment<'p>]) -> Result<Self, PathError> {
        if path.len() > MAX_PATH {
            return Err(PathError);
        }
        Ok(Self {
            path,
            depth: 0,
            chain: 0,
            kinds: 0,
            key_ok: false,
            index: [0; MAX_PATH],
            selected_at: None,
            in_parts: None,
            after_key: false,
            matches: 0,
        })
    }

    /// Number of selected values started so far.
    pub const fn matches(&self) -> u32 {
        self.matches
    }

    fn parent_is_object(&self) -> bool {
        match self.depth.checked_sub(1) {
            Some(d) if d < 64 => (self.kinds >> d) & 1 == 1,
            _ => false,
        }
    }

    /// Does a value directly inside the innermost container match the path
    /// segment for its depth?
    fn segment_ok(&self) -> bool {
        let d = usize::from(self.depth);
        let Some(seg) = d.checked_sub(1).and_then(|i| self.path.get(i)) else {
            return false;
        };
        if self.parent_is_object() {
            self.key_ok
        } else {
            let idx = d.checked_sub(1).and_then(|i| self.index.get(i)).copied().unwrap_or(0);
            match seg {
                Segment::Index(n) => *n == idx,
                Segment::AnyIndex => true,
                _ => false,
            }
        }
    }

    fn value_done(&mut self) {
        self.key_ok = false;
        if self.depth >= 1
            && self.depth == self.chain
            && !self.parent_is_object()
            && let Some(i) = self.index.get_mut(usize::from(self.depth) - 1)
        {
            *i = i.saturating_add(1);
        }
    }

    fn push(&mut self, object: bool) {
        if self.depth < 64 {
            let bit = 1u64 << self.depth;
            if object {
                self.kinds |= bit;
            } else {
                self.kinds &= !bit;
            }
        }
        self.depth = self.depth.saturating_add(1);
    }

    fn start(&mut self, container: Option<bool>) -> Selection {
        if self.selected_at.is_some() {
            if let Some(object) = container {
                self.push(object);
            }
            return Selection::Inside;
        }
        let d = usize::from(self.depth);
        let on = self.depth == self.chain && (d == 0 || self.segment_ok());
        let selected = on && d == self.path.len();
        if selected {
            self.matches = self.matches.saturating_add(1);
        }
        match container {
            Some(object) => {
                self.push(object);
                if selected {
                    self.selected_at = Some(self.depth);
                    Selection::Start
                } else if on {
                    self.chain = self.depth;
                    self.key_ok = false;
                    if let Some(i) = self.index.get_mut(usize::from(self.depth) - 1) {
                        *i = 0;
                    }
                    Selection::None
                } else {
                    Selection::None
                }
            }
            None => {
                if selected { Selection::Start } else { Selection::None }
            }
        }
    }

    fn close(&mut self) -> Selection {
        let mut result = Selection::None;
        if self.selected_at == Some(self.depth) {
            self.selected_at = None;
            result = Selection::Inside;
        } else if self.selected_at.is_some() {
            self.depth = self.depth.saturating_sub(1);
            return Selection::Inside;
        }
        if self.chain == self.depth {
            self.chain = self.chain.saturating_sub(1);
        }
        self.depth = self.depth.saturating_sub(1);
        self.value_done();
        result
    }

    /// After feeding an event, how the caller may prune. Acting on the advice
    /// is optional; ignoring it only costs decoding work (and scratch).
    pub fn advice(&self) -> Advice {
        if self.selected_at.is_some() || self.in_parts.is_some() || self.depth == 0 {
            return Advice::Continue;
        }
        if self.depth > self.chain {
            // Inside a container that cannot match (advice was ignored).
            return if self.after_key { Advice::SkipValue } else { Advice::SkipRest };
        }
        let d = usize::from(self.depth) - 1;
        let seg = self.path.get(d);
        if self.parent_is_object() {
            match seg {
                Some(Segment::Index(_) | Segment::AnyIndex) if !self.after_key => Advice::SkipRest,
                _ if self.after_key && !self.key_ok => Advice::SkipValue,
                _ => Advice::Continue,
            }
        } else {
            let idx = self.index.get(d).copied().unwrap_or(0);
            match seg {
                Some(Segment::Index(n)) if idx < *n => Advice::SkipValue,
                Some(Segment::Index(n)) if idx > *n => Advice::SkipRest,
                Some(Segment::Key(_) | Segment::AnyKey) => Advice::SkipRest,
                _ => Advice::Continue,
            }
        }
    }

    /// Advance with one decoder event.
    pub fn feed(&mut self, event: Event, token: &[u8]) -> Selection {
        if matches!(event, Event::NeedMore | Event::EndDocument) {
            return Selection::None;
        }
        self.after_key = event == Event::Key;
        match event {
            Event::Key => {
                if self.selected_at.is_some() {
                    return Selection::Inside;
                }
                if self.depth >= 1 && self.depth == self.chain {
                    let d = usize::from(self.depth) - 1;
                    self.key_ok = match self.path.get(d) {
                        Some(Segment::Key(k)) => k.as_bytes() == token,
                        Some(Segment::AnyKey) => true,
                        _ => false,
                    };
                }
                Selection::None
            }
            Event::BeginObject => self.start(Some(true)),
            Event::BeginArray => self.start(Some(false)),
            // Also the result of `skip_rest`.
            Event::EndObject | Event::EndArray => self.close(),
            Event::StringPart => match self.in_parts {
                Some(sel) => {
                    if sel { Selection::Inside } else { Selection::None }
                }
                None => {
                    let s = self.start(None);
                    self.in_parts = Some(s == Selection::Start);
                    s
                }
            },
            Event::String if self.in_parts.is_some() => {
                let sel = self.in_parts.take().unwrap_or(false);
                if self.selected_at.is_none() {
                    self.value_done();
                }
                if sel || self.selected_at.is_some() { Selection::Inside } else { Selection::None }
            }
            Event::String | Event::Number | Event::Bool(_) | Event::Null => {
                let s = self.start(None);
                if self.selected_at.is_none() {
                    self.value_done();
                }
                s
            }
            // One whole value (member value or array element) was skipped.
            Event::Skipped => {
                if self.selected_at.is_none() {
                    self.value_done();
                }
                Selection::None
            }
            Event::NeedMore | Event::EndDocument => Selection::None,
        }
    }
}

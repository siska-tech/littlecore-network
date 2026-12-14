//! TinyJSON adapter: stream response body chunks into a
//! [`littlecore_json::Decoder`] without buffering the body.

use littlecore_json::{Decoder, Event};

use crate::response::Head;

/// True when the response declares a JSON media type (`application/json`
/// or `+json`; parameters ignored).
pub fn is_json(head: &Head<'_>) -> bool {
    let Some(ct) = head.header("content-type") else { return false };
    let essence = ct.split(|&b| b == b';').next().unwrap_or(&[]);
    let essence = essence.strip_suffix(b" ").unwrap_or(essence);
    essence.eq_ignore_ascii_case(b"application/json") || (essence.len() > 5 && essence.get(essence.len().saturating_sub(5)..).is_some_and(|s| s.eq_ignore_ascii_case(b"+json")))
}

/// Feed one body chunk, calling `on` for every event except `NeedMore`.
/// The decoder's token (see [`Decoder::token`]) is valid inside `on`.
pub fn feed<E>(dec: &mut Decoder<'_>, mut chunk: &[u8], mut on: impl FnMut(Event, &Decoder<'_>) -> Result<(), E>) -> Result<(), FeedError<E>> {
    loop {
        let (used, ev) = dec.next(chunk).map_err(FeedError::Json)?;
        chunk = chunk.get(used..).unwrap_or(&[]);
        if ev == Event::NeedMore {
            return Ok(());
        }
        on(ev, dec).map_err(FeedError::Sink)?;
    }
}

/// End of body: flush and require a complete document.
pub fn finish<E>(dec: &mut Decoder<'_>, mut on: impl FnMut(Event, &Decoder<'_>) -> Result<(), E>) -> Result<(), FeedError<E>> {
    loop {
        let ev = dec.finish().map_err(FeedError::Json)?;
        on(ev, dec).map_err(FeedError::Sink)?;
        if ev == Event::EndDocument {
            return Ok(());
        }
    }
}

/// Adapter error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FeedError<E> {
    /// The body is not valid JSON within the decoder's limits.
    Json(littlecore_json::Error),
    /// The callback refused an event.
    Sink(E),
}

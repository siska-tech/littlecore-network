//! Topic names and filters (MQTT 3.1.1 §4.7, MQTT 5.0 §4.7).

use crate::MqttError;

/// A topic name for PUBLISH: 1–65,535 bytes, no wildcards, no U+0000.
pub fn check_topic_name(t: &str) -> Result<(), MqttError> {
    if t.is_empty() || t.len() > 65_535 || t.bytes().any(|b| matches!(b, b'+' | b'#' | 0)) {
        return Err(MqttError::InvalidTopic);
    }
    Ok(())
}

pub(crate) fn check_topic_name_opt(t: Option<&str>) -> Result<(), MqttError> {
    t.map_or(Ok(()), check_topic_name)
}

/// A topic filter: `+` occupies a whole level, `#` a whole last level.
///
/// One pass over the bytes (LN5: no `split`/`contains`, which pulled
/// `memchr` into the minimal client); the level-based reference is kept in
/// the tests and compared exhaustively.
pub fn check_filter(f: &str) -> Result<(), MqttError> {
    let b = f.as_bytes();
    if b.is_empty() || b.len() > 65_535 {
        return Err(MqttError::InvalidTopic);
    }
    let mut prev = b'/';
    for (i, &c) in b.iter().enumerate() {
        let next = b.get(i.wrapping_add(1)).copied();
        let ok = match c {
            0 => false,
            // A wildcard is a whole level; `#` is also the last one.
            b'+' => prev == b'/' && next.is_none_or(|n| n == b'/'),
            b'#' => prev == b'/' && next.is_none(),
            _ => true,
        };
        if !ok {
            return Err(MqttError::InvalidTopic);
        }
        prev = c;
    }
    Ok(())
}

/// Does `topic` match `filter`? Wildcards at the first level do not match
/// topics starting with `$` (MQTT §4.7.2). `filter` must be valid.
pub fn matches(filter: &str, topic: &str) -> bool {
    if topic.starts_with('$') && (filter.starts_with('+') || filter.starts_with('#')) {
        return false;
    }
    let mut f = filter.split('/');
    let mut t = topic.split('/');
    loop {
        match (f.next(), t.next()) {
            (Some("#"), _) => return true,
            (Some("+"), Some(_)) => {}
            (Some(a), Some(b)) if a == b => {}
            (None, None) => return true,
            _ => return false,
        }
    }
}

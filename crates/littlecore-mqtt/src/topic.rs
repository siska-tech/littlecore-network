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
pub fn check_filter(f: &str) -> Result<(), MqttError> {
    if f.is_empty() || f.len() > 65_535 || f.contains('\0') {
        return Err(MqttError::InvalidTopic);
    }
    let mut levels = f.split('/').peekable();
    while let Some(level) = levels.next() {
        let last = levels.peek().is_none();
        let ok = match level {
            "+" => true,
            "#" => last,
            l => !l.contains(['+', '#']),
        };
        if !ok {
            return Err(MqttError::InvalidTopic);
        }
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

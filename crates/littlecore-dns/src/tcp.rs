//! DNS over TCP framing (RFC 1035 §4.2.2, RFC 7766): a 2-byte length prefix.

/// If `stream` (bytes received so far on the connection) holds a complete
/// length-prefixed message, return it.
pub fn complete_message(stream: &[u8]) -> Option<&[u8]> {
    let (len, rest) = stream.split_first_chunk::<2>()?;
    let len = usize::from(u16::from_be_bytes(*len));
    rest.get(..len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing() {
        assert_eq!(complete_message(&[0]), None);
        assert_eq!(complete_message(&[0, 3, 1, 2]), None);
        assert_eq!(
            complete_message(&[0, 3, 1, 2, 3, 9]),
            Some(&[1u8, 2, 3][..])
        );
        assert_eq!(complete_message(&[0, 0]), Some(&[][..]));
    }
}

//! The encoding of requests and responses: the length of a JSON head as four
//! little-endian bytes, the head, and then raw bytes, such as pages.

use bytes::Bytes;
use serde::Serialize;

/// Splits a frame into its head and its payload. `None` if it is too short.
pub fn split(frame: Bytes) -> Option<(Bytes, Bytes)> {
    let length = frame.get(..4)?.try_into().expect("four bytes");
    let length = u32::from_le_bytes(length) as usize;
    let mut head = frame.slice(4..);
    if head.len() < length {
        return None;
    }
    let payload = head.split_off(length);
    Some((head, payload))
}

pub fn join(head: &impl Serialize, payload: &[Bytes]) -> Vec<u8> {
    let mut frame = vec![0; 4];
    serde_json::to_writer(&mut frame, head).expect("a head has only string keys");
    let length = u32::try_from(frame.len() - 4).expect("a head is small");
    frame[..4].copy_from_slice(&length.to_le_bytes());
    for part in payload {
        frame.extend_from_slice(part);
    }
    frame
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let frame = join(&["a", "b"], &["pay".into(), "load".into()]);
        let (head, payload) = split(frame.into()).unwrap();
        assert_eq!(&head[..], br#"["a","b"]"#);
        assert_eq!(&payload[..], b"payload");
    }

    #[test]
    fn short_frames_are_refused() {
        for frame in [&b""[..], &[1, 0, 0], &[1, 0, 0, 0], &[255; 7]] {
            assert_eq!(split(Bytes::from_static(frame)), None);
        }
        assert_eq!(
            split(Bytes::from_static(&[0; 4])),
            Some((Bytes::new(), Bytes::new()))
        );
    }
}

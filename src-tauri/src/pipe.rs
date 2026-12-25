//! Length-prefixed messages over the private pipe.

use std::io::{self, Read, Write};

use crate::protocol::MAX_MESSAGE;

pub const PIPE_PREFIX: &str = r"\\.\pipe\beacon-";
const TOKEN_LENGTH: usize = 32;

pub fn is_pipe_name(name: &str) -> bool {
    name.strip_prefix(PIPE_PREFIX)
        .is_some_and(|token| token.len() == TOKEN_LENGTH && token.bytes().all(|b| b.is_ascii_hexdigit()))
}

pub fn write_message(to: &mut impl Write, body: &[u8]) -> io::Result<()> {
    if body.len() > MAX_MESSAGE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "message too large"));
    }
    to.write_all(&(body.len() as u32).to_le_bytes())?;
    to.write_all(body)?;
    to.flush()
}

pub fn read_message(from: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut header = [0u8; 4];
    from.read_exact(&mut header)?;
    let length = u32::from_le_bytes(header) as usize;
    if length > MAX_MESSAGE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "message too large"));
    }
    let mut body = vec![0u8; length];
    from.read_exact(&mut body)?;
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_round_trip_and_oversize_is_refused() {
        let mut wire = Vec::new();
        write_message(&mut wire, b"hello").unwrap();
        assert_eq!(read_message(&mut wire.as_slice()).unwrap(), b"hello");
        let huge = (MAX_MESSAGE as u32 + 1).to_le_bytes();
        assert!(read_message(&mut huge.as_slice()).is_err());
    }

    #[test]
    fn only_our_pipe_names_are_accepted() {
        assert!(is_pipe_name(&format!("{PIPE_PREFIX}{}", "a1".repeat(16))));
        for bad in [r"\\.\pipe\other", r"\\host\pipe\beacon-0000", r"\\.\pipe\beacon-zz", PIPE_PREFIX] {
            assert!(!is_pipe_name(bad), "{bad}");
        }
    }
}

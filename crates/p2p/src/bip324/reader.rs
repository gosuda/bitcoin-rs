#![cfg_attr(not(feature = "fuzzing"), allow(unreachable_pub))]

use std::io::Read;

use bytes::Bytes;

use super::TransportError;
use super::cipher::{LENGTH_FIELD_LEN, TAG_LEN};
use super::packet::{HEADER_LEN, RecvCipher};
use crate::recv;
use crate::wire::MAX_MESSAGE_PAYLOAD;

pub(crate) const MAX_RECV_CONTENTS_LEN: usize = 1 + 12 + MAX_MESSAGE_PAYLOAD;

#[derive(Debug)]
pub struct PacketReader {
    cipher: RecvCipher,
    pub(crate) aliases: Option<Box<crate::aliases::ReceiveAliases>>,
    aad: recv::Backing,
    memory: Option<std::sync::Arc<crate::inbound::block_memory::BlockMemory>>,
    field: [u8; LENGTH_FIELD_LEN],
    field_filled: usize,
    body: Option<PendingBody>,
    failed: bool,
}

#[derive(Debug)]
struct PendingBody {
    len: usize,
    bytes: recv::Backing,
}

impl PacketReader {
    pub(crate) fn receive_pending(&self) -> bool {
        self.body.is_some()
    }

    pub(crate) fn received_len(&self) -> usize {
        self.field_filled
            + self
                .body
                .as_ref()
                .map_or(0, |body| LENGTH_FIELD_LEN + body.bytes.len())
    }

    pub(crate) fn memory(
        &self,
    ) -> Option<&std::sync::Arc<crate::inbound::block_memory::BlockMemory>> {
        self.memory.as_ref()
    }

    pub const fn new(cipher: RecvCipher, aad: Vec<u8>) -> Self {
        Self {
            cipher,
            aliases: None,
            aad: recv::Backing::from_vec(aad),
            memory: None,
            field: [0; LENGTH_FIELD_LEN],
            field_filled: 0,
            body: None,
            failed: false,
        }
    }

    pub(crate) fn bind_memory(
        &mut self,
        memory: &std::sync::Arc<crate::inbound::block_memory::BlockMemory>,
    ) -> std::io::Result<()> {
        if self.memory.is_none()
            && (self.aad.capacity() != 0
                || self
                    .body
                    .as_ref()
                    .is_some_and(|body| body.bytes.capacity() != 0))
        {
            return Err(std::io::Error::other(
                "cannot bind a live uncharged receive",
            ));
        }
        recv::bind_memory(&mut self.memory, memory)
    }

    pub(crate) fn from_backing(
        cipher: RecvCipher,
        aad: recv::Backing,
        memory: Option<std::sync::Arc<crate::inbound::block_memory::BlockMemory>>,
    ) -> Self {
        Self {
            aad,
            memory,
            ..Self::new(cipher, Vec::new())
        }
    }

    pub fn read_contents<R: Read>(
        &mut self,
        reader: &mut R,
    ) -> Result<Option<Bytes>, TransportError> {
        self.read_contents_inner(reader, false)
    }

    /// Same packet read, but a completed `block` payload that cannot move to
    /// the image lane surfaces as [`TransportError::BudgetDrop`].
    pub(crate) fn read_contents_with_transfer<R: Read>(
        &mut self,
        reader: &mut R,
    ) -> Result<Option<Bytes>, TransportError> {
        self.read_contents_inner(reader, true)
    }

    fn read_contents_inner<R: Read>(
        &mut self,
        reader: &mut R,
        transfer_block: bool,
    ) -> Result<Option<Bytes>, TransportError> {
        if self.failed {
            return Err(TransportError::Packet(
                crate::bip324::packet::PacketError::AuthFailed(crate::bip324::cipher::AuthFailed),
            ));
        }
        let mut body = match self.body.take() {
            Some(body) => body,
            None => match self.read_length(reader) {
                Ok(body) => body,
                Err(error) => {
                    if !is_poll_timeout(&error) {
                        self.failed = true;
                        self.aad = recv::Backing::default();
                    }
                    return Err(error);
                }
            },
        };
        if let Err(error) =
            recv::fill_backing(reader, &mut body.bytes, body.len, self.memory.as_ref())
        {
            if recv::is_poll_timeout(&error) {
                self.body = Some(body);
            } else {
                self.failed = true;
                self.aad = recv::Backing::default();
            }
            return Err(error.into());
        }
        let aad = core::mem::take(&mut self.aad);
        let opened = match self.cipher.open(&aad, &mut body.bytes) {
            Ok(opened) => opened,
            Err(error) => {
                self.failed = true;
                return Err(error.into());
            }
        };
        if opened.ignore {
            return Ok(None);
        }
        let end = HEADER_LEN + opened.contents.len();
        if transfer_block
            && let Some((command, offset)) =
                super::msg_type::split(&body.bytes[HEADER_LEN..end], self.aliases.as_deref())
            && command == "block"
            && !body.bytes.transfer_to_image()
        {
            let wire_len = super::PACKET_OVERHEAD + (end - HEADER_LEN);
            let raw = body.bytes.into_bytes();
            let payload = raw.slice(HEADER_LEN + offset..end);
            return Err(TransportError::BudgetDrop {
                command: "block".to_owned(),
                payload,
                wire_len,
            });
        }
        Ok(Some(body.bytes.into_bytes().slice(HEADER_LEN..end)))
    }

    fn read_length<R: Read>(&mut self, reader: &mut R) -> Result<PendingBody, TransportError> {
        if let Err(error) = recv::fill(reader, &mut self.field, &mut self.field_filled) {
            if !recv::is_poll_timeout(&error) {
                self.field_filled = 0;
            }
            return Err(error.into());
        }
        self.field_filled = 0;
        let contents_len = self.cipher.decrypt_length(self.field);
        if contents_len > MAX_RECV_CONTENTS_LEN {
            return Err(TransportError::PacketTooLarge(contents_len));
        }
        Ok(PendingBody {
            len: HEADER_LEN + contents_len + TAG_LEN,
            bytes: recv::Backing::default(),
        })
    }
}

pub fn is_poll_timeout(error: &TransportError) -> bool {
    matches!(error, TransportError::Io(error) if recv::is_poll_timeout(error))
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::io::{self, Read};

    use super::{MAX_RECV_CONTENTS_LEN, PacketReader, is_poll_timeout};
    use crate::bip324::packet::{RecvCipher, SendCipher};

    #[derive(Debug, thiserror::Error)]
    enum TestError {
        #[error(transparent)]
        Packet(#[from] crate::bip324::packet::PacketError),
        #[error(transparent)]
        Transport(#[from] super::super::TransportError),
        #[error(transparent)]
        Io(#[from] std::io::Error),
    }

    type TestResult = Result<(), TestError>;

    const APPROVED_RECEIVE_READ_STEP: usize = 16 * 1024;

    struct Dribble(VecDeque<u8>);

    impl Read for Dribble {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if self.0.is_empty() {
                return Err(io::ErrorKind::TimedOut.into());
            }
            let read = buffer.len().min(self.0.len());
            for (slot, byte) in buffer.iter_mut().zip(self.0.drain(..read)) {
                *slot = byte;
            }
            Ok(read)
        }
    }

    fn pair() -> (SendCipher, PacketReader) {
        (
            SendCipher::new([1; 32], [2; 32]),
            PacketReader::new(RecvCipher::new([1; 32], [2; 32]), Vec::new()),
        )
    }

    #[test]
    fn a_length_field_split_by_a_timeout_decrypts_once() -> TestResult {
        let (mut sender, mut reader) = pair();
        let packet = sender.seal(b"contents", &[], false)?;
        let mut stream = Dribble(packet[..2].iter().copied().collect());
        let stalled = reader.read_contents(&mut stream);
        assert!(stalled.as_ref().is_err_and(is_poll_timeout), "{stalled:?}");
        stream.0.extend(&packet[2..]);
        assert_eq!(
            reader
                .read_contents(&mut stream)?
                .ok_or_else(|| io::Error::other("a real packet"))?
                .as_ref(),
            b"contents"
        );
        Ok(())
    }

    #[test]
    fn a_decoy_packet_yields_none_and_the_next_packet_still_arrives() -> TestResult {
        let (mut sender, mut reader) = pair();
        let decoy = sender.seal(&[0; 100], &[], true)?;
        let real = sender.seal(b"payload", &[], false)?;
        let mut stream = Dribble(decoy[..103].iter().copied().collect());
        let stalled = reader.read_contents(&mut stream);
        assert!(stalled.as_ref().is_err_and(is_poll_timeout), "{stalled:?}");
        stream.0.extend(&decoy[103..]);
        assert_eq!(reader.read_contents(&mut stream)?, None);
        stream.0.extend(real);
        assert_eq!(
            reader
                .read_contents(&mut stream)?
                .ok_or_else(|| io::Error::other("a real packet"))?
                .as_ref(),
            b"payload"
        );
        Ok(())
    }

    #[test]
    fn three_decoys_then_one_packet() -> TestResult {
        let (mut sender, mut reader) = pair();
        let mut stream = Vec::new();
        for size in [0_usize, 7, 100] {
            stream.extend(&sender.seal(&vec![0; size], &[], true)?);
        }
        stream.extend(sender.seal(b"payload", &[], false)?);
        let mut stream = Dribble(stream.into_iter().collect());
        assert_eq!(reader.read_contents(&mut stream)?, None);
        assert_eq!(reader.read_contents(&mut stream)?, None);
        assert_eq!(reader.read_contents(&mut stream)?, None);
        assert_eq!(
            reader
                .read_contents(&mut stream)?
                .ok_or_else(|| io::Error::other("a real packet"))?
                .as_ref(),
            b"payload"
        );
        Ok(())
    }

    #[test]
    fn a_stalled_packet_retains_only_what_arrived() -> TestResult {
        let (mut sender, mut reader) = pair();
        let packet = sender.seal(&vec![9; MAX_RECV_CONTENTS_LEN], &[], false)?;
        let mut stream = Dribble(packet[..3].iter().copied().collect());
        let empty = reader.read_contents(&mut stream);
        assert!(empty.as_ref().is_err_and(is_poll_timeout), "{empty:?}");
        assert_eq!(
            reader.body.as_ref().map_or(0, |body| body.bytes.capacity()),
            0
        );
        stream.0.extend(&packet[3..103]);
        let stalled = reader.read_contents(&mut stream);
        assert!(stalled.as_ref().is_err_and(is_poll_timeout), "{stalled:?}");
        let retained = reader.body.as_ref().map_or(0, |body| body.bytes.capacity());
        assert!(
            retained <= 2 * 103,
            "a stalled packet retained {retained} bytes"
        );

        stream.0.extend(&packet[103..]);
        assert_eq!(
            reader
                .read_contents(&mut stream)?
                .ok_or_else(|| io::Error::other("a real packet"))?
                .len(),
            MAX_RECV_CONTENTS_LEN
        );
        Ok(())
    }

    #[test]
    fn cancelled_packet_requests_at_most_a_16_kib_body_read_step() -> TestResult {
        use crate::test_support::{Inbound, ReadRequests, StallingStream};

        let (mut sender, mut reader) = pair();
        let packet = sender.seal(&vec![9; 1024 * 1024], &[], false)?;
        let mut stream = ReadRequests {
            reader: StallingStream::new([
                Inbound::Bytes(packet[..103].to_vec()),
                Inbound::Stall(io::ErrorKind::ConnectionAborted),
            ]),
            lengths: Vec::new(),
        };
        let cancelled = reader.read_contents(&mut stream);
        assert!(matches!(
            cancelled,
            Err(super::TransportError::Io(error))
                if error.kind() == io::ErrorKind::ConnectionAborted
        ));
        assert_eq!(stream.lengths.first(), Some(&super::LENGTH_FIELD_LEN));
        let largest_body_read = stream
            .lengths
            .iter()
            .skip(1)
            .copied()
            .max()
            .ok_or_else(|| io::Error::other("no encrypted body read was requested"))?;
        assert!(largest_body_read > 0);
        assert!(
            largest_body_read <= APPROVED_RECEIVE_READ_STEP,
            "encrypted body read requested {largest_body_read} bytes"
        );
        assert!(
            reader
                .body
                .as_ref()
                .is_none_or(|body| body.bytes.capacity() <= 2 * 103),
            "a cancelled packet must not retain an allocation sized by the declared contents"
        );
        Ok(())
    }

    #[test]
    fn tag_failure_poisons_reader_so_subsequent_packets_are_never_accepted() -> TestResult {
        let (mut sender, mut reader) = pair();
        let mut corrupted = sender.seal(b"first", &[], false)?;
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0x01;
        let valid = sender.seal(b"second", &[], false)?;

        let mut stream1 = std::io::Cursor::new(corrupted);
        assert!(reader.read_contents(&mut stream1).is_err());

        let mut stream2 = std::io::Cursor::new(valid);
        assert!(
            reader.read_contents(&mut stream2).is_err(),
            "no packet may be accepted after authentication tag failure"
        );
        Ok(())
    }

    // P2P-01
    #[test]
    fn received_len_counts_encrypted_length_field_across_body_reads() -> TestResult {
        let (mut sender, mut reader) = pair();
        let packet = sender.seal(&[0xab; 64], &[], false)?;
        let mut stream = Dribble(
            packet[..super::LENGTH_FIELD_LEN - 1]
                .iter()
                .copied()
                .collect(),
        );
        let stalled = reader.read_contents(&mut stream);
        assert!(stalled.as_ref().is_err_and(is_poll_timeout), "{stalled:?}");
        assert_eq!(reader.received_len(), super::LENGTH_FIELD_LEN - 1);

        stream
            .0
            .extend(&packet[super::LENGTH_FIELD_LEN - 1..super::LENGTH_FIELD_LEN + 4]);
        let stalled = reader.read_contents(&mut stream);
        assert!(stalled.as_ref().is_err_and(is_poll_timeout), "{stalled:?}");
        assert_eq!(reader.received_len(), super::LENGTH_FIELD_LEN + 4);
        Ok(())
    }
}

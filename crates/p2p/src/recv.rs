use std::io::{self, Read};
use std::sync::Arc;

use crate::inbound::block_memory::{BlockMemory, BlockMemoryCredit, IngressRefusal};

#[derive(Debug, Default)]
pub(crate) struct Backing {
    bytes: Vec<u8>,
    credit: Option<BlockMemoryCredit>,
}

impl AsRef<[u8]> for Backing {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl std::ops::Deref for Backing {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.bytes
    }
}

impl std::ops::DerefMut for Backing {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.bytes
    }
}

impl Backing {
    pub(crate) const fn from_vec(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            credit: None,
        }
    }

    pub(crate) fn capacity(&self) -> usize {
        self.bytes.capacity()
    }

    pub(crate) fn truncate(&mut self, len: usize) {
        self.bytes.truncate(len);
    }

    /// Move a completed frame's receive charge into the image lane.
    ///
    /// Call once, after the frame is fully read and before [`Backing::into_bytes`].
    /// The backing never grows afterwards, so the moved charge stays exact.
    /// `false` means the image lane refused: drop the frame (the untouched
    /// receive charge releases with `self`) and keep the connection.
    pub(crate) fn transfer_to_image(&mut self) -> bool {
        let admitted = self
            .credit
            .as_mut()
            .is_none_or(BlockMemoryCredit::transfer_to_image);
        if !admitted {
            metrics::counter!("p2p.ingress_dropped_frames", "reason" => "raw_transfer")
                .increment(1);
        }
        admitted
    }

    pub(crate) fn into_bytes(self) -> bytes::Bytes {
        bytes::Bytes::from_owner(self)
    }

    fn growth_capacity(&self, additional: usize) -> usize {
        self.bytes
            .len()
            .saturating_add(additional)
            .max(self.bytes.capacity().saturating_mul(2))
    }

    fn growth_credit(
        &self,
        memory: Option<&Arc<BlockMemory>>,
        additional: usize,
    ) -> io::Result<Option<BlockMemoryCredit>> {
        if self.bytes.len().saturating_add(additional) <= self.bytes.capacity() {
            return Ok(None);
        }
        let Some(memory) = memory else {
            return Ok(None);
        };
        let next = self.growth_capacity(additional);
        if next.saturating_add(self.bytes.capacity()) > memory.ledger().receive_capacity() {
            return Err(IngressRefusal::ReceiveTooLarge.into());
        }
        memory.reserve_receive(next).map(Some)
    }

    fn append(&mut self, bytes: &[u8], mut credit: Option<BlockMemoryCredit>) -> io::Result<()> {
        if self.bytes.len().saturating_add(bytes.len()) > self.bytes.capacity() {
            let capacity = self.growth_capacity(bytes.len());
            if let Some(credit) = credit.as_mut() {
                credit.retain(capacity).map_err(io::Error::other)?;
            }
            let mut replacement = Vec::with_capacity(capacity);
            if replacement.capacity() != capacity {
                return Err(io::Error::other(
                    "receive allocation exceeded reserved capacity",
                ));
            }
            replacement.extend_from_slice(&self.bytes);
            replacement.extend_from_slice(bytes);
            self.bytes = replacement;
            self.credit = credit;
        } else {
            self.bytes.extend_from_slice(bytes);
        }
        Ok(())
    }
}

pub(crate) fn bind_memory(
    current: &mut Option<Arc<BlockMemory>>,
    memory: &Arc<BlockMemory>,
) -> io::Result<()> {
    if let Some(current) = current {
        if !Arc::ptr_eq(current.ledger(), memory.ledger()) {
            return Err(io::Error::other("receive ledger cannot be rebound"));
        }
    } else {
        *current = Some(Arc::clone(memory));
    }
    Ok(())
}

pub(crate) fn fill_backing<R: Read>(
    reader: &mut R,
    buffer: &mut Backing,
    len: usize,
    memory: Option<&Arc<BlockMemory>>,
) -> io::Result<()> {
    let mut full_chunk = false;
    let mut scratch = [0_u8; RECEIVE_CHUNK];
    while buffer.len() < len {
        let step = (len - buffer.len()).min(RECEIVE_CHUNK);
        let credit = buffer.growth_credit(memory, step)?;
        if full_chunk && buffer.bytes.len().saturating_add(step) <= buffer.bytes.capacity() {
            match read_into_spare(reader, buffer, step) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(read) => full_chunk = read == step,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
            continue;
        }
        full_chunk = fill_backing_grow(reader, buffer, &mut scratch, step, credit)?;
    }
    Ok(())
}

fn read_into_spare<R: Read>(
    reader: &mut R,
    buffer: &mut Backing,
    step: usize,
) -> io::Result<usize> {
    let filled = buffer.bytes.len();
    buffer.bytes.resize(filled + step, 0);
    match reader.read(&mut buffer.bytes[filled..]) {
        Ok(read) => {
            let read = read.min(step);
            buffer.bytes.truncate(filled + read);
            Ok(read)
        }
        Err(error) => {
            buffer.bytes.truncate(filled);
            Err(error)
        }
    }
}

#[cold]
fn fill_backing_grow<R: Read>(
    reader: &mut R,
    buffer: &mut Backing,
    scratch: &mut [u8; RECEIVE_CHUNK],
    step: usize,
    credit: Option<BlockMemoryCredit>,
) -> io::Result<bool> {
    match reader.read(&mut scratch[..step]) {
        Ok(0) => Err(io::ErrorKind::UnexpectedEof.into()),
        Ok(read) => {
            buffer.append(&scratch[..read], credit)?;
            Ok(read == step)
        }
        Err(error) if error.kind() == io::ErrorKind::Interrupted => Ok(false),
        Err(error) => Err(error),
    }
}

pub(crate) fn read_backing_up_to<R: Read>(
    reader: &mut R,
    buffer: &mut Backing,
    limit: usize,
    memory: Option<&Arc<BlockMemory>>,
) -> io::Result<()> {
    let mut scratch = [0_u8; RECEIVE_CHUNK];
    let limit = limit.min(scratch.len());
    loop {
        let credit = buffer.growth_credit(memory, limit)?;
        match reader.read(&mut scratch[..limit]) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(read) => return buffer.append(&scratch[..read], credit),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

pub(crate) const RECEIVE_CHUNK: usize = 16 * 1024;

pub(crate) fn is_poll_timeout(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

pub(crate) fn fill<R: Read>(
    reader: &mut R,
    buffer: &mut [u8],
    filled: &mut usize,
) -> io::Result<()> {
    while *filled < buffer.len() {
        match reader.read(&mut buffer[*filled..]) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(read) => *filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn fill_growing<R: Read>(
    reader: &mut R,
    buffer: &mut Vec<u8>,
    len: usize,
) -> io::Result<()> {
    let mut backing = Backing::from_vec(core::mem::take(buffer));
    let result = fill_backing(reader, &mut backing, len, None);
    *buffer = backing.bytes;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    struct Capped<'a> {
        cursor: Cursor<&'a [u8]>,
        cap: usize,
    }

    impl Read for Capped<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let limit = buf.len().min(self.cap);
            self.cursor.read(&mut buf[..limit])
        }
    }

    struct StallOnce<'a> {
        cursor: Cursor<&'a [u8]>,
        cap: usize,
        stall_on_call: usize,
        calls: usize,
    }

    impl Read for StallOnce<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.calls == self.stall_on_call {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let limit = buf.len().min(self.cap);
            self.cursor.read(&mut buf[..limit])
        }
    }

    struct InterruptEvery<'a> {
        cursor: Cursor<&'a [u8]>,
        cap: usize,
        every: usize,
        calls: usize,
    }

    impl Read for InterruptEvery<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.calls.is_multiple_of(self.every) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let limit = buf.len().min(self.cap);
            self.cursor.read(&mut buf[..limit])
        }
    }

    struct ZeroChecked<'a> {
        cursor: Cursor<&'a [u8]>,
    }

    impl Read for ZeroChecked<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if buf.iter().any(|&byte| byte != 0) {
                return Err(io::Error::other(
                    "fill_backing handed uninitialized bytes to read",
                ));
            }
            self.cursor.read(buf)
        }
    }

    struct OverreportOnce<'a> {
        cursor: Cursor<&'a [u8]>,
        overreport_on_call: usize,
        calls: usize,
    }

    impl Read for OverreportOnce<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.calls += 1;
            let read = self.cursor.read(buf)?;
            if self.calls == self.overreport_on_call {
                Ok(read + 1)
            } else {
                Ok(read)
            }
        }
    }

    fn source(n: usize) -> Vec<u8> {
        (0..n)
            .map(|i| i.wrapping_mul(31).wrapping_add(7).to_le_bytes()[0])
            .collect()
    }

    #[test]
    fn fill_backing_matches_source_under_adversarial_chunking() -> io::Result<()> {
        for size in [0, 1, 7, 8, 100, 16383, 16384, 16385, 32768, 100000] {
            for cap in [1, 3, 17, 4096, 16384] {
                for ledger_on in [false, true] {
                    let memory: Option<Arc<BlockMemory>> =
                        ledger_on.then(|| Arc::new(BlockMemory::default()));
                    let data = source(size);
                    let mut backing = Backing::default();
                    let mut reader = Capped {
                        cursor: Cursor::new(&data),
                        cap,
                    };
                    fill_backing(&mut reader, &mut backing, size, memory.as_ref())?;
                    assert_eq!(&backing[..], &data[..]);
                    drop(backing);
                    if let Some(memory) = memory.as_ref() {
                        let _credit = memory.reserve_receive(memory.ledger().receive_capacity())?;
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn fill_backing_resumes_after_wouldblock_with_identical_bytes() -> io::Result<()> {
        let data = source(10000);
        let mut reader = StallOnce {
            cursor: Cursor::new(&data),
            cap: 64,
            stall_on_call: 7,
            calls: 0,
        };
        let mut backing = Backing::default();
        let result = fill_backing(&mut reader, &mut backing, data.len(), None);
        assert!(matches!(
            result,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock
        ));
        let partial = usize::try_from(reader.cursor.position()).map_err(io::Error::other)?;
        assert!(partial > 0);
        assert_eq!(backing.len(), partial);
        assert_eq!(&backing[..partial], &data[..partial]);
        fill_backing(&mut reader, &mut backing, data.len(), None)?;
        assert_eq!(&backing[..], &data[..]);
        Ok(())
    }

    #[test]
    fn fill_backing_retries_interrupted_reads() -> io::Result<()> {
        let data = source(10000);
        let mut reader = InterruptEvery {
            cursor: Cursor::new(&data),
            cap: 17,
            every: 3,
            calls: 0,
        };
        let mut backing = Backing::default();
        fill_backing(&mut reader, &mut backing, data.len(), None)?;
        assert_eq!(&backing[..], &data[..]);
        Ok(())
    }

    #[test]
    fn fill_backing_reports_truncated_input() -> io::Result<()> {
        let data = source(10);
        let mut reader = Capped {
            cursor: Cursor::new(&data),
            cap: 3,
        };
        let mut backing = Backing::default();
        let result = fill_backing(&mut reader, &mut backing, 100, None);
        assert!(matches!(
            result,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof
        ));
        Ok(())
    }

    #[test]
    fn fill_backing_hands_initialized_bytes_to_read() -> io::Result<()> {
        let data = source(2 * RECEIVE_CHUNK);
        let mut backing = Backing::from_vec(vec![0xAB; 2 * RECEIVE_CHUNK]);
        backing.truncate(0);
        let mut reader = ZeroChecked {
            cursor: Cursor::new(&data),
        };
        fill_backing(&mut reader, &mut backing, data.len(), None)?;
        assert_eq!(&backing[..], &data[..]);
        Ok(())
    }

    #[test]
    fn fill_backing_clamps_an_overreported_read() -> io::Result<()> {
        let data = source(2 * RECEIVE_CHUNK);
        let mut backing = Backing::from_vec(vec![0_u8; 2 * RECEIVE_CHUNK]);
        backing.truncate(0);
        let mut reader = OverreportOnce {
            cursor: Cursor::new(&data),
            overreport_on_call: 2,
            calls: 0,
        };
        fill_backing(&mut reader, &mut backing, data.len(), None)?;
        assert_eq!(backing.len(), data.len());
        assert_eq!(&backing[..], &data[..]);
        Ok(())
    }
}

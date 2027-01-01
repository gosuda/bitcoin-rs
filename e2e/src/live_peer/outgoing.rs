use std::io;
use std::time::{Duration, Instant};

use bitcoin::consensus::serialize;
use bitcoin::p2p::Magic;
use bitcoin::p2p::message::{NetworkMessage, RawNetworkMessage};

use crate::{Error, Result};

pub(super) fn write_message(
    peer: &str,
    message: NetworkMessage,
    deadline: Instant,
    mut write: impl FnMut(&[u8], Duration) -> io::Result<usize>,
) -> Result<()> {
    let command = message.cmd();
    let error = |source: io::Error| {
        Error::Io(io::Error::new(
            source.kind(),
            format!("{peer}: send {command}: {source}"),
        ))
    };
    let remaining = || {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|duration| !duration.is_zero())
            .ok_or_else(|| {
                error(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "write deadline expired",
                ))
            })
    };
    remaining()?;
    let frame = serialize(&RawNetworkMessage::new(Magic::REGTEST, message));
    let mut bytes = frame.as_slice();
    while !bytes.is_empty() {
        match write(bytes, remaining()?) {
            Ok(0) => return Err(error(io::ErrorKind::WriteZero.into())),
            Ok(n) => bytes = &bytes[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(error(e)),
        }
    }
    remaining()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::live_peer::{FrameBuffer, LivePeer};
    use bitcoin::hashes::Hash as _;
    use bitcoin::p2p::message_blockdata::{GetHeadersMessage, Inventory};
    use std::io::Write as _;
    use std::net::{Shutdown, TcpListener, TcpStream};

    #[test]
    fn expired_write_deadline_writes_nothing() {
        let result = write_message(
            "late",
            NetworkMessage::Headers(Vec::new()),
            Instant::now(),
            |_, _| panic!("expired frame reached transport"),
        );
        assert!(
            matches!(result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::TimedOut && e.to_string().contains("late: send headers"))
        );
    }

    #[test]
    fn first_scripted_write_failure_keeps_command_context() {
        let genesis = bitcoin::constants::genesis_block(bitcoin::Network::Regtest);
        for message in [
            NetworkMessage::Headers(Vec::new()),
            NetworkMessage::Block(genesis),
            NetworkMessage::Pong(7),
        ] {
            let command = message.cmd();
            let mut attempts = 0;
            let result = write_message(
                "fixture",
                message,
                Instant::now() + Duration::from_secs(5),
                |_, _| {
                    attempts += 1;
                    Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "scripted refusal",
                    ))
                },
            );
            assert_eq!(attempts, 1);
            let Err(Error::Io(e)) = result else {
                panic!("expected a failed {command} write")
            };
            assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
            assert_eq!(
                e.to_string(),
                format!("fixture: send {command}: scripted refusal")
            );
        }
    }

    #[test]
    fn partial_writes_share_one_deadline_and_produce_one_frame() -> Result<()> {
        let mut actual = Vec::new();
        let mut previous = Duration::from_secs(5);
        write_message(
            "short",
            NetworkMessage::Pong(8),
            Instant::now() + previous,
            |bytes, remaining| {
                assert!(!remaining.is_zero() && remaining <= previous);
                previous = remaining;
                let len = bytes.len().min(3);
                actual.extend_from_slice(&bytes[..len]);
                Ok(len)
            },
        )?;
        let expected = RawNetworkMessage::new(Magic::REGTEST, NetworkMessage::Pong(8));
        assert_eq!(actual, serialize(&expected));
        Ok(())
    }

    #[test]
    fn write_rechecks_the_deadline_after_the_final_write() {
        let mut attempts = 0;
        let result = write_message(
            "slow",
            NetworkMessage::Pong(9),
            Instant::now() + Duration::from_millis(500),
            |bytes, _| {
                attempts += 1;
                std::thread::sleep(Duration::from_millis(600));
                Ok(bytes.len())
            },
        );
        assert_eq!(attempts, 1);
        assert!(
            matches!(result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::TimedOut && e.to_string().contains("slow: send pong"))
        );
    }

    fn loopback() -> Result<(LivePeer, TcpStream)> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let remote = TcpStream::connect_timeout(&listener.local_addr()?, Duration::from_secs(2))?;
        remote.set_write_timeout(Some(Duration::from_secs(2)))?;
        let (stream, _) = listener.accept()?;
        let peer = LivePeer {
            stream,
            journal: tempfile::tempfile()?,
            journal_broken: false,
            name: "loopback".to_owned(),
            t0: Instant::now(),
            blocks: Default::default(),
            headers: Vec::new(),
            getdata_seen: Vec::new(),
            inventory_seen: Vec::new(),
            fee_filter_sat_per_kvb: Vec::new(),
            getheaders_at: Vec::new(),
            stripped_served: 0,
            dropped: false,
            pending: FrameBuffer::default(),
        };
        Ok((peer, remote))
    }

    #[test]
    fn only_stalled_pump_accepts_boundary_eof_and_keeps_requests() -> Result<()> {
        let hash = bitcoin::constants::genesis_block(bitcoin::Network::Regtest).block_hash();
        let request = NetworkMessage::GetData(vec![Inventory::WitnessBlock(hash)]);
        let frame = serialize(&RawNetworkMessage::new(Magic::REGTEST, request));
        for stalled in [false, true] {
            let (mut peer, mut remote) = loopback()?;
            remote.write_all(&frame)?;
            remote.shutdown(Shutdown::Write)?;
            let dur = Duration::from_secs(2);
            if stalled {
                peer.pump_while_stalled(dur, &mut |_, _| Ok(()))?;
            } else {
                let result = peer.pump(dur, &mut |_, _| Ok(()));
                assert!(
                    matches!(result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof)
                );
            }
            assert!(peer.dropped);
            assert_eq!(peer.requests_for(&hash), 1);
        }
        Ok(())
    }

    #[test]
    fn stalled_pump_rejects_partial_and_malformed_frames() -> Result<()> {
        let mut frame = serialize(&RawNetworkMessage::new(
            Magic::REGTEST,
            NetworkMessage::Ping(7),
        ));
        for len in [1, frame.len() - 1, frame.len()] {
            let (mut peer, mut remote) = loopback()?;
            if len == frame.len() {
                frame[20] ^= 1;
            }
            remote.write_all(&frame[..len])?;
            remote.shutdown(Shutdown::Write)?;
            let result = peer.pump_while_stalled(Duration::from_secs(2), &mut |_, _| Ok(()));
            assert!(
                matches!(result, Err(Error::Protocol(_))),
                "length {len}: {result:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn stalled_pump_propagates_a_reset_while_serving() -> Result<()> {
        let (mut peer, mut remote) = loopback()?;
        let request =
            NetworkMessage::GetData(vec![Inventory::Block(bitcoin::BlockHash::all_zeros())]);
        remote.write_all(&serialize(&RawNetworkMessage::new(Magic::REGTEST, request)))?;
        let result = peer.pump_while_stalled(Duration::from_secs(2), &mut |_, _| {
            Err(io::Error::from(io::ErrorKind::ConnectionReset).into())
        });
        assert!(matches!(result, Err(Error::Io(e)) if e.kind() == io::ErrorKind::ConnectionReset));
        Ok(())
    }

    #[test]
    fn pump_propagates_the_first_required_response_error() -> Result<()> {
        #[derive(Debug)]
        enum Pump {
            Normal,
            Stalled,
            Tip,
        }

        fn serve(peer: &mut LivePeer, items: &[Inventory]) -> Result<()> {
            for item in items {
                peer.serve_item(item, Instant::now() + Duration::from_secs(1))?;
            }
            Ok(())
        }

        let block = bitcoin::constants::genesis_block(bitcoin::Network::Regtest);
        let hash = block.block_hash();
        let headers = GetHeadersMessage::new(Vec::new(), bitcoin::BlockHash::all_zeros());
        for (request, response) in [
            (NetworkMessage::GetHeaders(headers), "headers"),
            (
                NetworkMessage::GetData(vec![Inventory::Block(hash)]),
                "block",
            ),
            (NetworkMessage::Ping(42), "pong"),
        ] {
            let frame = serialize(&RawNetworkMessage::new(Magic::REGTEST, request));
            for pump in [Pump::Normal, Pump::Stalled, Pump::Tip] {
                let (mut peer, mut remote) = loopback()?;
                peer.stream.shutdown(Shutdown::Write)?;
                peer.offer_bodies(std::slice::from_ref(&block));
                remote.write_all(&frame)?;
                let dur = Duration::from_secs(2);
                let result = match pump {
                    Pump::Normal => peer.pump(dur, &mut serve),
                    Pump::Stalled => peer.pump_while_stalled(dur, &mut serve),
                    Pump::Tip => peer.pump_tip_step(Instant::now() + dur),
                };
                let Err(Error::Io(e)) = result else {
                    panic!("{pump:?} pump lost {response} failure: {result:?}")
                };
                assert!(
                    e.to_string()
                        .contains(&format!("loopback: send {response}:")),
                    "{e}"
                );
                assert_ne!(e.kind(), io::ErrorKind::TimedOut);
            }
        }
        Ok(())
    }
}

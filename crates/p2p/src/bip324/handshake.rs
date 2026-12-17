#![cfg_attr(not(feature = "fuzzing"), allow(unreachable_pub))]

use std::io::Read;

use bitcoin::p2p::Magic;
use bitcoin::secp256k1::ellswift::ElligatorSwift;
use bitcoin::secp256k1::rand::Rng;
use bitcoin::secp256k1::{Secp256k1, SecretKey};

use super::TransportError;
use super::keys::{GARBAGE_TERMINATOR_LEN, KeyMaterial, Role, Session, shared_secret};
use super::packet::{RecvCipher, SendCipher};
use super::reader::{PacketReader, is_poll_timeout};
use crate::recv::{fill, read_backing_up_to};

const ELLSWIFT_LEN: usize = 64;

const MAX_GARBAGE_LEN: usize = 4095;

const V1_PREFIX_LEN: usize = 16;

const V1_VERSION_COMMAND: &[u8; 12] = b"version\0\0\0\0\0";

#[derive(Debug)]
pub enum Step {
    Send,
    V1([u8; V1_PREFIX_LEN]),
    Yield,
    Established(Box<Established>),
}

#[derive(Debug)]
pub struct Established {
    pub send: SendCipher,
    pub recv: PacketReader,
    pub session_id: [u8; 32],
}

#[derive(Debug)]
pub struct Handshake {
    role: Role,
    magic: Magic,
    secret_key: SecretKey,
    ellswift: ElligatorSwift,
    garbage: Vec<u8>,
    outbound: Vec<u8>,
    received_any: bool,
    state: State,
    memory: Option<std::sync::Arc<crate::inbound::block_memory::BlockMemory>>,
}

#[derive(Debug)]
enum State {
    DetectV1 {
        prefix: [u8; V1_PREFIX_LEN],
        filled: usize,
    },
    ReadKey {
        key: [u8; ELLSWIFT_LEN],
        filled: usize,
    },
    ScanTerminator {
        send: SendCipher,
        recv: RecvCipher,
        terminator: [u8; GARBAGE_TERMINATOR_LEN],
        session_id: [u8; 32],
        scanned: crate::recv::Backing,
    },
    ReadVersion {
        send: SendCipher,
        recv: PacketReader,
        session_id: [u8; 32],
    },
    Finished,
}

impl Handshake {
    pub fn initiator<G: Rng + ?Sized>(magic: Magic, rng: &mut G) -> Self {
        let mut handshake = Self::new(
            Role::Initiator,
            magic,
            rng,
            State::ReadKey {
                key: [0; ELLSWIFT_LEN],
                filled: 0,
            },
        );
        handshake.queue_key();
        handshake
    }

    pub fn responder<G: Rng + ?Sized>(magic: Magic, rng: &mut G) -> Self {
        Self::new(
            Role::Responder,
            magic,
            rng,
            State::DetectV1 {
                prefix: [0; V1_PREFIX_LEN],
                filled: 0,
            },
        )
    }

    fn new<G: Rng + ?Sized>(role: Role, magic: Magic, rng: &mut G, state: State) -> Self {
        let secret_key = SecretKey::new(rng);
        let mut aux = [0u8; 32];
        rng.fill_bytes(&mut aux);
        let mut garbage = vec![0u8; rng.gen_range(0..=MAX_GARBAGE_LEN)];
        rng.fill_bytes(&mut garbage);
        Self {
            role,
            magic,
            secret_key,
            ellswift: encode_key(secret_key, aux),
            garbage,
            outbound: Vec::new(),
            received_any: false,
            state,
            memory: None,
        }
    }

    pub fn take_outbound(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.outbound)
    }

    pub(crate) const fn received_any(&self) -> bool {
        self.received_any
    }

    pub(crate) fn bind_memory(
        &mut self,
        memory: &std::sync::Arc<crate::inbound::block_memory::BlockMemory>,
    ) -> std::io::Result<()> {
        if self.memory.is_none() && self.received_any {
            return Err(std::io::Error::other("cannot bind a live handshake"));
        }
        crate::recv::bind_memory(&mut self.memory, memory)
    }

    pub(crate) fn memory(
        &self,
    ) -> Option<&std::sync::Arc<crate::inbound::block_memory::BlockMemory>> {
        self.memory.as_ref()
    }

    pub(crate) fn cancel_receive(&mut self) {
        self.state = State::Finished;
    }

    pub fn advance<R: Read>(&mut self, reader: &mut R) -> Result<Step, TransportError> {
        loop {
            if !self.outbound.is_empty() {
                return Ok(Step::Send);
            }
            let mut received = false;
            let mut counting = CountingReader {
                inner: &mut *reader,
                received: &mut received,
            };
            let stepped = self.step(&mut counting);
            self.received_any |= received;
            match stepped {
                Ok(Some(Step::Yield)) => return Ok(Step::Yield),
                Ok(Some(step)) => {
                    self.state = State::Finished;
                    return Ok(step);
                }
                Ok(None) => {}
                Err(error) => {
                    if !is_poll_timeout(&error) {
                        self.state = State::Finished;
                    }
                    return Err(error);
                }
            }
        }
    }

    fn step<R: Read>(&mut self, reader: &mut R) -> Result<Option<Step>, TransportError> {
        match &mut self.state {
            State::DetectV1 { prefix, filled } => {
                fill(reader, prefix, filled)?;
                let prefix = *prefix;
                if prefix[4..] == *V1_VERSION_COMMAND {
                    if prefix[..4] == self.magic.to_bytes() {
                        return Ok(Some(Step::V1(prefix)));
                    }
                    return Err(TransportError::WrongNetworkV1);
                }
                self.queue_key();
                let mut key = [0u8; ELLSWIFT_LEN];
                key[..V1_PREFIX_LEN].copy_from_slice(&prefix);
                self.state = State::ReadKey {
                    key,
                    filled: V1_PREFIX_LEN,
                };
            }
            State::ReadKey { key, filled } => {
                fill(reader, key, filled)?;
                let key = *key;
                self.state = self.key_received(key)?;
            }
            State::ScanTerminator {
                terminator,
                scanned,
                ..
            } => {
                while !scanned.ends_with(terminator.as_slice()) {
                    let room = MAX_GARBAGE_LEN + GARBAGE_TERMINATOR_LEN - scanned.len();
                    if room == 0 {
                        return Err(TransportError::TerminatorNotFound);
                    }
                    let window =
                        (GARBAGE_TERMINATOR_LEN - partial_match(scanned, terminator)).min(room);
                    read_backing_up_to(reader, scanned, window, self.memory.as_ref())?;
                }
                let State::ScanTerminator {
                    send,
                    recv,
                    session_id,
                    mut scanned,
                    ..
                } = core::mem::replace(&mut self.state, State::Finished)
                else {
                    return Err(TransportError::Completed);
                };
                scanned.truncate(scanned.len() - GARBAGE_TERMINATOR_LEN);
                self.state = State::ReadVersion {
                    send,
                    recv: PacketReader::from_backing(recv, scanned, self.memory.clone()),
                    session_id,
                };
            }
            State::ReadVersion { recv, .. } => {
                if recv.read_contents(reader)?.is_none() {
                    return Ok(Some(Step::Yield));
                }
                let State::ReadVersion {
                    send,
                    recv,
                    session_id,
                } = core::mem::replace(&mut self.state, State::Finished)
                else {
                    return Err(TransportError::Completed);
                };
                return Ok(Some(Step::Established(Box::new(Established {
                    send,
                    recv,
                    session_id,
                }))));
            }
            State::Finished => return Err(TransportError::Completed),
        }
        Ok(None)
    }

    fn key_received(&mut self, key: [u8; ELLSWIFT_LEN]) -> Result<State, TransportError> {
        let theirs = ElligatorSwift::from_array(key);
        let secret = shared_secret(self.secret_key, self.ellswift, theirs, self.role);
        let material =
            KeyMaterial::derive(&secret, self.magic).map_err(TransportError::KeySchedule)?;
        let Session {
            mut send,
            recv,
            send_garbage_terminator,
            recv_garbage_terminator,
            session_id,
        } = Session::new(&material, self.role);
        let version = send.seal(&[], &self.garbage, false)?;
        self.outbound.extend_from_slice(&send_garbage_terminator);
        self.outbound.extend_from_slice(&version);
        Ok(State::ScanTerminator {
            send,
            recv,
            terminator: recv_garbage_terminator,
            session_id,
            scanned: crate::recv::Backing::default(),
        })
    }

    fn queue_key(&mut self) {
        self.outbound.extend_from_slice(&self.ellswift.to_array());
        self.outbound.extend_from_slice(&self.garbage);
    }
}

fn encode_key(secret_key: SecretKey, aux: [u8; 32]) -> ElligatorSwift {
    ElligatorSwift::from_seckey(&Secp256k1::verification_only(), secret_key, Some(aux))
}

fn partial_match(scanned: &[u8], terminator: &[u8; GARBAGE_TERMINATOR_LEN]) -> usize {
    (1..GARBAGE_TERMINATOR_LEN)
        .rev()
        .find(|len| scanned.ends_with(&terminator[..*len]))
        .unwrap_or(0)
}

struct CountingReader<'a, R> {
    inner: &'a mut R,
    received: &'a mut bool,
}

impl<R: Read> Read for CountingReader<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = self.inner.read(buffer)?;
        if read > 0 {
            *self.received = true;
        }
        Ok(read)
    }
}

#[cfg(all(test, unix, feature = "hybrid-research"))]
mod hybrid {
    use std::collections::VecDeque;
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use bitcoin::p2p::{Magic, ServiceFlags};
    use bitcoin::secp256k1::rand::thread_rng;
    use bytes::Bytes;
    use hkdf::HkdfExtract;
    use sha2::{Digest as _, Sha256};

    use super::{
        Established, Handshake, KeyMaterial, PacketReader, Role, Session, Step, shared_secret,
    };
    use crate::bip324::cipher::FsChaCha20Poly1305;
    use crate::bip324::{TransportError, msg_type, packet::PacketError};
    use crate::feature::{self, FEATURE_VERSION, FeatureAnnouncement, FeatureId};
    use crate::{Message, PeerError, PeerRole, handshake::version_message, wire};

    const ID: &[u8] = b"https://github.com/gosuda/bitcoin-rs/issues/2102";
    const SUITE: [u8; 2] = [1, 1];
    const SPKI: usize = 1206;
    const ENCAPSULATION: usize = 1088;

    #[derive(Debug, thiserror::Error)]
    enum Error {
        #[error(transparent)]
        Transport(#[from] TransportError),
        #[error(transparent)]
        Packet(#[from] PacketError),
        #[error(transparent)]
        Wire(#[from] PeerError),
        #[error(transparent)]
        Feature(#[from] feature::FeatureError),
        #[error(transparent)]
        Io(#[from] std::io::Error),
        #[error(transparent)]
        Expansion(#[from] hkdf::InvalidLength),
        #[error("OpenSSL failed during {0}")]
        Kem(&'static str),
        #[error("invalid {0} length")]
        Length(&'static str),
        #[error("incomplete or unexpected handshake message")]
        Handshake,
        #[error("required hybrid suite was not negotiated")]
        Selection,
        #[error("hybrid key confirmation failed")]
        Confirmation,
    }

    type Result<T, E = Error> = std::result::Result<T, E>;

    struct Peer {
        v2: Established,
        classical: [u8; 32],
    }

    fn advance(
        handshake: &mut Handshake,
        incoming: &mut VecDeque<u8>,
        outgoing: &mut VecDeque<u8>,
        bytes: &mut usize,
    ) -> Result<Option<Established>> {
        if incoming.is_empty() && handshake.outbound.is_empty() {
            return Ok(None);
        }
        match handshake.advance(incoming)? {
            Step::Send => {
                let sent = handshake.take_outbound();
                *bytes += sent.len();
                outgoing.extend(sent);
                Ok(None)
            }
            Step::Established(v2) => Ok(Some(*v2)),
            Step::Yield | Step::V1(_) => Err(Error::Handshake),
        }
    }

    fn connect() -> Result<(Peer, Peer, usize)> {
        let mut rng = thread_rng();
        let mut a = Handshake::initiator(Magic::REGTEST, &mut rng);
        let mut b = Handshake::responder(Magic::REGTEST, &mut rng);
        let (mut left, mut right) = (VecDeque::new(), VecDeque::new());
        let (mut initiator, mut responder) = (None, None);
        let mut bytes = 0;
        for _ in 0..8 {
            if initiator.is_none() {
                initiator = advance(&mut a, &mut left, &mut right, &mut bytes)?;
            }
            if responder.is_none() {
                responder = advance(&mut b, &mut right, &mut left, &mut bytes)?;
            }
            if initiator.is_some() && responder.is_some() {
                break;
            }
        }
        let peer =
            |ours: &Handshake, theirs: &Handshake, v2: Option<Established>| -> Result<Peer> {
                Ok(Peer {
                    v2: v2.ok_or(Error::Handshake)?,
                    classical: shared_secret(
                        ours.secret_key,
                        ours.ellswift,
                        theirs.ellswift,
                        ours.role,
                    ),
                })
            };
        Ok((peer(&a, &b, initiator)?, peer(&b, &a, responder)?, bytes))
    }

    fn transmit(from: &mut Peer, to: &mut Peer, body: &[u8], bytes: &mut usize) -> Result<Bytes> {
        let packet = from.v2.send.seal(body, &[], false)?;
        *bytes += packet.len();
        to.v2
            .recv
            .read_contents(&mut &packet[..])?
            .ok_or(Error::Handshake)
    }

    fn message(from: &mut Peer, to: &mut Peer, msg: Message, bytes: &mut usize) -> Result<Message> {
        let raw = msg_type::encode(&msg.command(), &wire::message_payload(&msg)?, None);
        let received = transmit(from, to, &raw, bytes)?;
        let (name, offset) = msg_type::split(&received, None).ok_or(Error::Handshake)?;
        Ok(wire::decode_payload(name, &received.slice(offset..))?)
    }

    fn offer() -> Result<FeatureAnnouncement> {
        Ok(FeatureAnnouncement::new(
            FeatureId::advertised(ID).ok_or(Error::Selection)?,
            SUITE.to_vec(),
        ))
    }

    fn select(version: u32, announcement: Option<&FeatureAnnouncement>) -> Result<()> {
        let Some(feature) = announcement else {
            return Err(Error::Selection);
        };
        if version < FEATURE_VERSION || feature.id.as_bytes() != ID || feature.data != SUITE {
            return Err(Error::Selection);
        }
        Ok(())
    }

    struct Negotiated {
        first: Vec<u8>,
        second: Vec<u8>,
    }

    fn versions(a: &mut Peer, b: &mut Peer, bytes: &mut usize) -> Result<(u32, u32)> {
        let version = |nonce| {
            Message::Version(version_message(
                nonce,
                0,
                PeerRole::FullRelay,
                ServiceFlags::NETWORK,
                "/local-research/",
            ))
        };
        let Message::Version(left) = message(a, b, version(1), bytes)? else {
            return Err(Error::Handshake);
        };
        let Message::Version(right) = message(b, a, version(2), bytes)? else {
            return Err(Error::Handshake);
        };
        Ok((left.version, right.version))
    }

    fn acknowledge(a: &mut Peer, b: &mut Peer, bytes: &mut usize) -> Result<()> {
        for ack in [
            message(a, b, Message::Verack, bytes)?,
            message(b, a, Message::Verack, bytes)?,
        ] {
            if ack != Message::Verack {
                return Err(Error::Handshake);
            }
        }
        Ok(())
    }

    fn negotiate(a: &mut Peer, b: &mut Peer, bytes: &mut usize) -> Result<Negotiated> {
        let (left, right) = versions(a, b, bytes)?;
        if left.min(right) < FEATURE_VERSION {
            return Err(Error::Selection);
        }
        let Message::Feature(first) = message(a, b, Message::Feature(offer()?), bytes)? else {
            return Err(Error::Handshake);
        };
        let Message::Feature(second) = message(b, a, Message::Feature(offer()?), bytes)? else {
            return Err(Error::Handshake);
        };
        select(left, Some(&first))?;
        select(right, Some(&second))?;
        acknowledge(a, b, bytes)?;
        Ok(Negotiated {
            first: feature::encode(&first)?,
            second: feature::encode(&second)?,
        })
    }

    fn openssl(dir: &Path, args: &'static [&'static str]) -> Result<()> {
        let mut child = Command::new("openssl")
            .current_dir(dir)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = child.try_wait()? {
                return if status.success() {
                    Ok(())
                } else {
                    Err(Error::Kem(args[0]))
                };
            }
            if Instant::now() >= deadline {
                child.kill()?;
                child.wait()?;
                return Err(Error::Kem(args[0]));
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn exact<'a, const N: usize>(field: &'static str, raw: &'a [u8]) -> Result<&'a [u8; N]> {
        raw.try_into().map_err(|_| Error::Length(field))
    }

    struct Pending {
        keys: KeyMaterial,
        send_confirmation: Option<[u8; 32]>,
        receive_confirmation: [u8; 32],
        role: Role,
    }

    impl Pending {
        fn derive(
            peer: &Peer,
            role: Role,
            offers: &Negotiated,
            key: &[u8; SPKI],
            ct: &[u8; ENCAPSULATION],
            kem: &[u8; 32],
        ) -> Result<Self> {
            let mut transcript = Sha256::new();
            transcript.update(b"bitcoin-rs/hybrid/regtest/v1");
            transcript.update(peer.v2.session_id);
            transcript.update(b"initiator");
            transcript.update(&offers.first);
            transcript.update(b"responder");
            transcript.update(&offers.second);
            transcript.update(key);
            transcript.update(ct);
            let mut extract = HkdfExtract::<Sha256>::new(Some(&transcript.finalize()));
            extract.input_ikm(&peer.classical);
            extract.input_ikm(kem);
            let (_, expand) = extract.finalize();
            let mut secret = [0; 32];
            expand.expand(b"hybrid packet keys", &mut secret)?;
            let mut initiator = [0; 32];
            let mut responder = [0; 32];
            expand.expand(b"initiator confirmation", &mut initiator)?;
            expand.expand(b"responder confirmation", &mut responder)?;
            let (send_confirmation, receive_confirmation) = match role {
                Role::Initiator => (initiator, responder),
                Role::Responder => (responder, initiator),
            };
            Ok(Self {
                keys: KeyMaterial::derive(&secret, Magic::REGTEST)?,
                send_confirmation: Some(send_confirmation),
                receive_confirmation,
                role,
            })
        }

        fn confirmation(&mut self) -> Result<[u8; 16]> {
            let mut cipher =
                FsChaCha20Poly1305::new(self.send_confirmation.take().ok_or(Error::Confirmation)?);
            cipher
                .encrypt(role_label(self.role), &mut [])
                .map_err(|_| Error::Confirmation)
        }

        fn verify(&self, tag: &[u8]) -> Result<()> {
            let remote = match self.role {
                Role::Initiator => Role::Responder,
                Role::Responder => Role::Initiator,
            };
            let mut cipher = FsChaCha20Poly1305::new(self.receive_confirmation);
            cipher
                .decrypt(role_label(remote), &mut [], exact("confirmation", tag)?)
                .map_err(|_| Error::Confirmation)
        }
    }

    fn role_label(role: Role) -> &'static [u8] {
        match role {
            Role::Initiator => b"initiator",
            Role::Responder => b"responder",
        }
    }

    fn confirm(
        a: &mut Peer,
        b: &mut Peer,
        mut left: Pending,
        mut right: Pending,
        bytes: &mut usize,
    ) -> Result<()> {
        right.verify(&transmit(a, b, &left.confirmation()?, bytes)?)?;
        left.verify(&transmit(b, a, &right.confirmation()?, bytes)?)?;
        for (peer, pending) in [(a, left), (b, right)] {
            let session = Session::new(&pending.keys, pending.role);
            peer.v2 = Established {
                send: session.send,
                recv: PacketReader::new(session.recv, Vec::new()),
                session_id: session.session_id,
            };
        }
        Ok(())
    }

    fn upgrade(
        a: &mut Peer,
        b: &mut Peer,
        offers: &Negotiated,
        bytes: &mut usize,
    ) -> Result<Duration> {
        let started = Instant::now();
        let tmp = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir()?;
        let dir = tmp.path();
        openssl(
            dir,
            &[
                "genpkey",
                "-algorithm",
                "ML-KEM-768",
                "-outform",
                "DER",
                "-out",
                "private.der",
                "-outpubkey",
                "public.der",
            ],
        )?;
        let public = fs::read(dir.join("public.der"))?;
        let seen = transmit(b, a, exact::<SPKI>("public key", &public)?, bytes)?;
        fs::write(dir.join("remote.der"), exact::<SPKI>("public key", &seen)?)?;
        openssl(
            dir,
            &[
                "pkeyutl",
                "-encap",
                "-pubin",
                "-keyform",
                "DER",
                "-inkey",
                "remote.der",
                "-out",
                "encapsulation",
                "-secret",
                "left",
            ],
        )?;
        let ciphertext = fs::read(dir.join("encapsulation"))?;
        let received = transmit(
            a,
            b,
            exact::<ENCAPSULATION>("encapsulation", &ciphertext)?,
            bytes,
        )?;
        fs::write(
            dir.join("received"),
            exact::<ENCAPSULATION>("encapsulation", &received)?,
        )?;
        openssl(
            dir,
            &[
                "pkeyutl",
                "-decap",
                "-keyform",
                "DER",
                "-inkey",
                "private.der",
                "-in",
                "received",
                "-out",
                "right",
            ],
        )?;
        let left = fs::read(dir.join("left"))?;
        let right = fs::read(dir.join("right"))?;
        tmp.close()?;
        let l = Pending::derive(
            a,
            Role::Initiator,
            offers,
            exact("public key", &seen)?,
            exact("encapsulation", &ciphertext)?,
            exact("ML-KEM secret", &left)?,
        )?;
        let r = Pending::derive(
            b,
            Role::Responder,
            offers,
            exact("public key", &public)?,
            exact("encapsulation", &received)?,
            exact("ML-KEM secret", &right)?,
        )?;
        confirm(a, b, l, r, bytes)?;
        Ok(started.elapsed())
    }

    fn ping(a: &mut Peer, b: &mut Peer, bytes: &mut usize) -> Result<()> {
        assert_eq!(message(a, b, Message::Ping(27), bytes)?, Message::Ping(27));
        assert_eq!(message(b, a, Message::Pong(27), bytes)?, Message::Pong(27));
        Ok(())
    }

    #[test]
    fn confirmed_hybrid_keys_carry_both_directions() -> Result<()> {
        let (mut a, mut b, handshake) = connect()?;
        assert_eq!(a.v2.session_id, b.v2.session_id);
        assert!((200..=8390).contains(&handshake));
        let original = a.v2.session_id;
        let mut bytes = 0;
        let offers = negotiate(&mut a, &mut b, &mut bytes)?;
        let start = bytes;
        upgrade(&mut a, &mut b, &offers, &mut bytes)?;
        assert_eq!(bytes - start, 1206 + 1088 + 2 * 16 + 4 * 20);
        assert_ne!(a.v2.session_id, original);
        assert_eq!(a.v2.session_id, b.v2.session_id);
        ping(&mut a, &mut b, &mut bytes)?;
        let mut packet = a.v2.send.seal(b"payload", &[], false)?;
        *packet.last_mut().ok_or(Error::Handshake)? ^= 1;
        assert!(matches!(
            b.v2.recv.read_contents(&mut &packet[..]),
            Err(TransportError::Packet(PacketError::AuthFailed(_)))
        ));
        Ok(())
    }

    #[test]
    fn ordinary_transport_does_not_require_an_offer() -> Result<()> {
        let (mut a, mut b, _) = connect()?;
        let original = a.v2.session_id;
        let mut bytes = 0;
        versions(&mut a, &mut b, &mut bytes)?;
        acknowledge(&mut a, &mut b, &mut bytes)?;
        let before = bytes;
        ping(&mut a, &mut b, &mut bytes)?;
        assert_eq!(bytes - before, 2 * (1 + 8 + 20));
        assert_eq!(original, b.v2.session_id);
        Ok(())
    }

    #[test]
    fn requires_a_compatible_offer_and_complete_kem_inputs() -> Result<()> {
        let mut announced = offer()?;
        assert!(matches!(
            select(FEATURE_VERSION, None),
            Err(Error::Selection)
        ));
        assert!(matches!(
            select(FEATURE_VERSION - 1, Some(&announced)),
            Err(Error::Selection)
        ));
        let other = FeatureAnnouncement::new(
            FeatureId::advertised(b"other-lab").ok_or(Error::Selection)?,
            SUITE.to_vec(),
        );
        assert!(matches!(
            select(FEATURE_VERSION, Some(&other)),
            Err(Error::Selection)
        ));
        announced.data[1] ^= 1;
        assert!(matches!(
            select(FEATURE_VERSION, Some(&announced)),
            Err(Error::Selection)
        ));
        announced.data = vec![0; 513];
        assert!(matches!(
            feature::encode(&announced),
            Err(feature::FeatureError::DataTooLong(513))
        ));
        for length in [SPKI - 1, SPKI + 1] {
            assert!(matches!(
                exact::<SPKI>("public key", &vec![0; length]),
                Err(Error::Length(_))
            ));
        }
        for length in [ENCAPSULATION - 1, ENCAPSULATION + 1] {
            assert!(matches!(
                exact::<ENCAPSULATION>("encapsulation", &vec![0; length]),
                Err(Error::Length(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn rejects_reflection_and_mismatched_transcripts_before_switching() -> Result<()> {
        let (mut a, mut b, _) = connect()?;
        let mut bytes = 0;
        let offers = negotiate(&mut a, &mut b, &mut bytes)?;
        let public = [1; SPKI];
        let mut ct = [2; ENCAPSULATION];
        let kem = [3; 32];
        let original = a.v2.session_id;
        let mut reflected = Pending::derive(&a, Role::Initiator, &offers, &public, &ct, &[5; 32])?;
        let tag = reflected.confirmation()?;
        assert!(matches!(reflected.verify(&tag), Err(Error::Confirmation)));
        assert!(matches!(
            reflected.verify(&tag[..15]),
            Err(Error::Length(_))
        ));
        assert!(matches!(reflected.confirmation(), Err(Error::Confirmation)));
        let left = Pending::derive(&a, Role::Initiator, &offers, &public, &ct, &kem)?;
        ct[0] ^= 1;
        let right = Pending::derive(&b, Role::Responder, &offers, &public, &ct, &kem)?;
        assert!(matches!(
            confirm(&mut a, &mut b, left, right, &mut bytes),
            Err(Error::Confirmation)
        ));
        assert_eq!(original, a.v2.session_id);
        assert_eq!(original, b.v2.session_id);
        Ok(())
    }

    #[test]
    fn rejects_corrupted_responder_confirmation_before_switching() -> Result<()> {
        let (mut a, mut b, _) = connect()?;
        let mut bytes = 0;
        let offers = negotiate(&mut a, &mut b, &mut bytes)?;
        let public = [1; SPKI];
        let ct = [2; ENCAPSULATION];
        let kem = [3; 32];
        let left = Pending::derive(&a, Role::Initiator, &offers, &public, &ct, &kem)?;
        let mut right = Pending::derive(&b, Role::Responder, &offers, &public, &ct, &kem)?;
        right
            .send_confirmation
            .as_mut()
            .ok_or(Error::Confirmation)?[0] ^= 1;
        let original_a = a.v2.session_id;
        let original_b = b.v2.session_id;
        assert!(matches!(
            confirm(&mut a, &mut b, left, right, &mut bytes),
            Err(Error::Confirmation)
        ));
        assert_eq!(original_a, a.v2.session_id);
        assert_eq!(original_b, b.v2.session_id);
        Ok(())
    }

    #[test]
    #[ignore = "local measurement including three OpenSSL subprocesses"]
    fn measure_handshake_and_ping() -> Result<()> {
        use std::io::Write as _;
        for sample in 0..5 {
            let start = Instant::now();
            let (mut a, mut b, mut ordinary) = connect()?;
            let start_bytes = ordinary;
            versions(&mut a, &mut b, &mut ordinary)?;
            acknowledge(&mut a, &mut b, &mut ordinary)?;
            ping(&mut a, &mut b, &mut ordinary)?;
            let plain = start.elapsed();
            let start = Instant::now();
            let (mut a, mut b, mut hybrid) = connect()?;
            let before = hybrid;
            let offers = negotiate(&mut a, &mut b, &mut hybrid)?;
            let upgrade_time = upgrade(&mut a, &mut b, &offers, &mut hybrid)?;
            ping(&mut a, &mut b, &mut hybrid)?;
            let total = start.elapsed();
            assert_eq!(
                (hybrid - before) - (ordinary - start_bytes),
                2 * (20 + 1 + 1 + 48 + 1 + 2) + 1206 + 1088 + 2 * 16 + 4 * 20
            );
            writeln!(
                std::io::stdout().lock(),
                "sample={sample} ordinary_us={} hybrid_us={} upgrade_us={} ordinary_total_bytes={ordinary} hybrid_total_bytes={hybrid} hybrid_after_handshake={} ordinary_after_handshake={}",
                plain.as_micros(),
                total.as_micros(),
                upgrade_time.as_micros(),
                hybrid - before,
                ordinary - start_bytes
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![expect(clippy::expect_used)]

    use std::collections::VecDeque;
    use std::io::{self, Read};
    use std::time::{Duration, Instant};

    use bitcoin::p2p::Magic;
    use bitcoin::secp256k1::SecretKey;
    use bitcoin::secp256k1::ellswift::ElligatorSwift;
    use bitcoin::secp256k1::rand::rngs::StdRng;
    use bitcoin::secp256k1::rand::{RngCore as _, SeedableRng as _};
    use hkdf::Hkdf;
    use proptest::prelude::*;
    use sha2::Sha256;

    use super::{
        ELLSWIFT_LEN, Established, Handshake, MAX_GARBAGE_LEN, State, Step, V1_PREFIX_LEN,
        encode_key,
    };
    use crate::bip324::TransportError;
    use crate::bip324::keys::{GARBAGE_TERMINATOR_LEN, KeyMaterial, Role, Session, shared_secret};
    use crate::bip324::packet::PacketError;
    use crate::bip324::reader::{MAX_RECV_CONTENTS_LEN, is_poll_timeout};
    use crate::transport::establish;
    use crate::{PeerError, PeerLease};

    #[derive(Debug, thiserror::Error)]
    enum TestError {
        #[error(transparent)]
        Packet(#[from] crate::bip324::packet::PacketError),
        #[error(transparent)]
        Transport(#[from] super::super::TransportError),
        #[error(transparent)]
        Io(#[from] std::io::Error),
        #[error(transparent)]
        Peer(#[from] crate::PeerError),
        #[error(transparent)]
        TryFromSlice(#[from] std::array::TryFromSliceError),
        #[error(transparent)]
        Hkdf(#[from] hkdf::InvalidLength),
        #[error("missing: {0}")]
        Missing(&'static str),
        #[error("unexpected step: {0}")]
        UnexpectedStep(String),
        #[error("unexpected v1 peer")]
        UnexpectedV1,
        #[error("handshake did not finish")]
        HandshakeIncomplete,
        #[error("decoys alone must not establish")]
        DecoysEstablished,
    }

    type TestResult = Result<(), TestError>;

    const MAGIC: Magic = Magic::REGTEST;

    #[derive(Default)]
    struct Inbox {
        bytes: VecDeque<u8>,
        closed: bool,
        max_read: usize,
        error: Option<io::ErrorKind>,
    }

    impl Read for Inbox {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if let Some(kind) = self.error.take() {
                return Err(kind.into());
            }
            if buffer.is_empty() {
                return Ok(0);
            }
            if self.bytes.is_empty() {
                return if self.closed {
                    Ok(0)
                } else {
                    Err(io::ErrorKind::WouldBlock.into())
                };
            }
            let limit = if self.max_read == 0 {
                buffer.len()
            } else {
                buffer.len().min(self.max_read)
            };
            let read = limit.min(self.bytes.len());
            for (slot, byte) in buffer.iter_mut().zip(self.bytes.drain(..read)) {
                *slot = byte;
            }
            Ok(read)
        }
    }

    #[test]
    fn pre_peer_scan_aad_and_version_backing_share_the_bound_receive_lane() -> TestResult {
        let memory = std::sync::Arc::new(crate::inbound::block_memory::BlockMemory::default());
        let mut rng = StdRng::seed_from_u64(142);
        let mut initiator = Handshake::initiator(MAGIC, &mut rng);
        initiator.garbage = vec![7; 200];
        initiator.outbound.clear();
        initiator.queue_key();
        let mut responder = Handshake::responder(MAGIC, &mut rng);
        responder.garbage = vec![9; 300];
        initiator.bind_memory(&memory)?;
        responder.bind_memory(&memory)?;
        let mut to_responder = Inbox {
            bytes: initiator.take_outbound().into(),
            ..Inbox::default()
        };
        let mut to_initiator = Inbox::default();

        assert!(matches!(responder.advance(&mut to_responder)?, Step::Send));
        to_initiator.bytes.extend(responder.take_outbound());
        assert!(matches!(responder.advance(&mut to_responder)?, Step::Send));
        let responder_version = responder.take_outbound();
        to_initiator
            .bytes
            .extend(&responder_version[..GARBAGE_TERMINATOR_LEN]);
        assert!(matches!(initiator.advance(&mut to_initiator)?, Step::Send));
        let initiator_version = initiator.take_outbound();
        to_responder
            .bytes
            .extend(&initiator_version[..GARBAGE_TERMINATOR_LEN]);

        assert!(
            initiator
                .advance(&mut to_initiator)
                .as_ref()
                .is_err_and(is_poll_timeout)
        );
        assert!(
            responder
                .advance(&mut to_responder)
                .as_ref()
                .is_err_and(is_poll_timeout)
        );
        assert!(matches!(initiator.state, State::ReadVersion { .. }));
        assert!(matches!(responder.state, State::ReadVersion { .. }));
        let aad_charge = *memory.used.lock();
        assert!(aad_charge >= initiator.garbage.len() + responder.garbage.len());
        assert!(
            memory
                .reserve_receive(memory.ledger().receive_capacity())
                .is_err()
        );
        drop(memory.try_reserve(memory.ledger().capacity())?);

        let version = &initiator_version[GARBAGE_TERMINATOR_LEN..];
        let split = version.len() / 2;
        to_responder.bytes.extend(&version[..split]);
        assert!(
            responder
                .advance(&mut to_responder)
                .as_ref()
                .is_err_and(is_poll_timeout)
        );
        assert!(*memory.used.lock() >= aad_charge + split.saturating_sub(3));
        to_responder.bytes.extend(&version[split..]);
        let Step::Established(mut responder_session) = responder.advance(&mut to_responder)? else {
            return Err(TestError::HandshakeIncomplete);
        };
        to_initiator
            .bytes
            .extend(&responder_version[GARBAGE_TERMINATOR_LEN..]);
        let Step::Established(mut initiator_session) = initiator.advance(&mut to_initiator)? else {
            return Err(TestError::HandshakeIncomplete);
        };
        assert_eq!(*memory.used.lock(), 0);
        let packet = initiator_session.send.seal(b"live contents", &[], false)?;
        to_responder.bytes.extend(&packet);
        let contents = responder_session
            .recv
            .read_contents(&mut to_responder)?
            .ok_or(TestError::Missing("post-handshake contents"))?;
        let retained = contents.slice(1..);
        drop(contents);
        drop(initiator_session);
        drop(responder_session);
        assert!(*memory.used.lock() >= packet.len() - 3);
        drop(retained);
        assert_eq!(*memory.used.lock(), 0);
        Ok(())
    }

    #[test]
    fn inbound_garbage_is_charged_before_peer_creation_and_released_on_termination() -> TestResult {
        for termination in [
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::Interrupted,
            io::ErrorKind::TimedOut,
        ] {
            let memory = std::sync::Arc::new(crate::inbound::block_memory::BlockMemory::default());
            let mut rng = StdRng::seed_from_u64(142);
            let mut initiator = Handshake::initiator(MAGIC, &mut rng);
            initiator.garbage = vec![7; 200];
            initiator.outbound.clear();
            initiator.queue_key();
            let mut responder = Handshake::responder(MAGIC, &mut rng);
            responder.bind_memory(&memory)?;
            let mut inbox = Inbox {
                bytes: initiator.take_outbound().into(),
                ..Inbox::default()
            };
            loop {
                match responder.advance(&mut inbox) {
                    Ok(Step::Send) => drop(responder.take_outbound()),
                    Err(error) if is_poll_timeout(&error) => break,
                    other => return Err(TestError::UnexpectedStep(format!("{other:?}"))),
                }
            }
            assert!(*memory.used.lock() >= 200);
            match termination {
                io::ErrorKind::UnexpectedEof => {
                    inbox.closed = true;
                    assert!(
                        matches!(responder.advance(&mut inbox), Err(TransportError::Io(error)) if error.kind() == termination)
                    );
                }
                io::ErrorKind::Interrupted => {
                    inbox.error = Some(io::ErrorKind::Interrupted);
                    inbox.closed = true;
                    assert!(
                        matches!(responder.advance(&mut inbox), Err(TransportError::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof)
                    );
                }
                _ => {
                    let lease = PeerLease::new(crossbeam_channel::unbounded().0);
                    let mut stream = io::Cursor::new(Vec::<u8>::new());
                    assert!(
                        matches!(establish(&mut stream, &mut responder, MAGIC, &lease, Instant::now()),
                    Err(PeerError::Io(error)) if error.kind() == io::ErrorKind::TimedOut)
                    );
                }
            }
            assert_eq!(*memory.used.lock(), 0);
        }
        Ok(())
    }

    struct Connected {
        initiator: Established,
        responder: Established,
        to_initiator: Inbox,
        to_responder: Inbox,
    }

    fn connect(
        seed: u64,
        max_read: usize,
        first_message: Option<&[u8]>,
    ) -> Result<Connected, TestError> {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut initiator = Handshake::initiator(MAGIC, &mut rng);
        let mut responder = Handshake::responder(MAGIC, &mut rng);
        let mut to_initiator = Inbox {
            max_read,
            ..Inbox::default()
        };
        let mut to_responder = Inbox {
            max_read,
            ..Inbox::default()
        };
        let (mut done_initiator, mut done_responder) = (None, None);
        for _ in 0..1_000_000 {
            if done_initiator.is_none() {
                match initiator.advance(&mut to_initiator) {
                    Ok(Step::Send) => to_responder.bytes.extend(initiator.take_outbound()),
                    Ok(Step::Yield) => {}
                    Ok(Step::Established(mut established)) => {
                        if let Some(message) = first_message {
                            to_responder.bytes.extend(established.send.seal(
                                message,
                                &[],
                                false,
                            )?);
                        }
                        done_initiator = Some(*established);
                    }
                    Ok(Step::V1(_)) => return Err(TestError::UnexpectedV1),
                    Err(error) if is_poll_timeout(&error) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            if done_responder.is_none() {
                match responder.advance(&mut to_responder) {
                    Ok(Step::Send) => to_initiator.bytes.extend(responder.take_outbound()),
                    Ok(Step::Yield) => {}
                    Ok(Step::Established(established)) => done_responder = Some(*established),
                    Ok(Step::V1(_)) => return Err(TestError::UnexpectedV1),
                    Err(error) if is_poll_timeout(&error) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            if done_initiator.is_some() && done_responder.is_some() {
                break;
            }
        }
        match (done_initiator, done_responder) {
            (Some(initiator), Some(responder)) => Ok(Connected {
                initiator,
                responder,
                to_initiator,
                to_responder,
            }),
            _ => Err(TestError::HandshakeIncomplete),
        }
    }

    #[test]
    fn handshakes_agree_on_a_session_and_carry_packets_both_ways() -> TestResult {
        let mut connected = connect(1, 0, Some(b"first"))?;
        assert_eq!(
            connected.initiator.session_id,
            connected.responder.session_id
        );

        let first = connected
            .responder
            .recv
            .read_contents(&mut connected.to_responder)?
            .ok_or_else(|| io::Error::other("the initiator's first packet"))?;
        assert_eq!(first.as_ref(), b"first");

        let reply = connected.responder.send.seal(b"reply", &[], false)?;
        connected.to_initiator.bytes.extend(reply);
        let received = connected
            .initiator
            .recv
            .read_contents(&mut connected.to_initiator)?
            .ok_or_else(|| io::Error::other("the responder's reply packet"))?;
        assert_eq!(received.as_ref(), b"reply");
        Ok(())
    }

    #[test]
    fn handshakes_resume_through_single_byte_reads() -> TestResult {
        let mut connected = connect(2, 1, Some(b"after"))?;
        assert_eq!(
            connected.initiator.session_id,
            connected.responder.session_id
        );
        let first = connected
            .responder
            .recv
            .read_contents(&mut connected.to_responder)?
            .ok_or_else(|| io::Error::other("the initiator's packet"))?;
        assert_eq!(first.as_ref(), b"after");
        Ok(())
    }

    #[test]
    fn established_reader_refuses_an_oversized_length_before_its_body() -> TestResult {
        let mut connected = connect(3, 0, None)?;
        let packet =
            connected
                .initiator
                .send
                .seal(&vec![0; MAX_RECV_CONTENTS_LEN + 1], &[], false)?;
        connected.to_responder.bytes.extend(&packet[..3]);
        let result = connected
            .responder
            .recv
            .read_contents(&mut connected.to_responder);
        assert!(
            matches!(result, Err(TransportError::PacketTooLarge(len)) if len == MAX_RECV_CONTENTS_LEN + 1),
            "{result:?}"
        );
        Ok(())
    }

    #[test]
    fn established_reader_rejects_a_tampered_packet() -> TestResult {
        let mut connected = connect(4, 0, None)?;
        let mut packet = connected.initiator.send.seal(b"payload", &[], false)?;
        let last = packet.len() - 1;
        packet[last] ^= 1;
        connected.to_responder.bytes.extend(packet);
        let result = connected
            .responder
            .recv
            .read_contents(&mut connected.to_responder);
        assert!(
            matches!(
                result,
                Err(TransportError::Packet(PacketError::AuthFailed(_)))
            ),
            "{result:?}"
        );
        Ok(())
    }

    #[test]
    fn responder_hands_a_v1_peer_back_after_sixteen_bytes() -> TestResult {
        let mut rng = StdRng::seed_from_u64(5);
        let mut responder = Handshake::responder(MAGIC, &mut rng);
        let mut header = MAGIC.to_bytes().to_vec();
        header.extend_from_slice(b"version\0\0\0\0\0");
        header.extend_from_slice(&[0x66, 0, 0, 0, 1, 2, 3, 4, 0xaa]);
        let mut inbox = Inbox {
            bytes: header.iter().copied().collect(),
            ..Inbox::default()
        };
        match responder.advance(&mut inbox)? {
            Step::V1(prefix) => assert_eq!(prefix[..], header[..V1_PREFIX_LEN]),
            other => return Err(TestError::UnexpectedStep(format!("{other:?}"))),
        }
        assert_eq!(
            responder.take_outbound(),
            Vec::<u8>::new(),
            "nothing was sent to a v1 peer"
        );
        assert_eq!(
            inbox.bytes.len(),
            header.len() - V1_PREFIX_LEN,
            "the rest is unread"
        );
        Ok(())
    }

    #[test]
    fn detected_v1_fallback_retains_the_pre_peer_receive_binding() -> TestResult {
        let memory = std::sync::Arc::new(crate::inbound::block_memory::BlockMemory::default());
        let other = std::sync::Arc::new(crate::inbound::block_memory::BlockMemory::default());
        let mut rng = StdRng::seed_from_u64(5);
        let mut responder = Handshake::responder(MAGIC, &mut rng);
        responder.bind_memory(&memory)?;
        let message = crate::Message::Unknown {
            command: "version".parse().map_err(io::Error::other)?,
            payload: vec![0; 100],
        };
        let mut frame = Vec::new();
        crate::wire::write_message(&mut frame, MAGIC, &message)?;
        let mut stream = io::Cursor::new(frame);
        let lease = PeerLease::new(crossbeam_channel::unbounded().0);
        let mut negotiated = establish(
            &mut stream,
            &mut responder,
            MAGIC,
            &lease,
            Instant::now() + Duration::from_secs(1),
        )?;
        assert!(matches!(
            negotiated.protocol,
            crate::transport::TransportProtocol::V1
        ));
        assert!(negotiated.recv.bind_memory(&other).is_err());
        let mut observed = false;
        let received = negotiated.recv.read_message(
            &mut stream,
            MAGIC,
            |command, payload, _| {
                assert_eq!(command, "version");
                assert!(*memory.used.lock() >= payload.len());
                assert!(
                    memory
                        .reserve_receive(memory.ledger().receive_capacity())
                        .is_err()
                );
                observed = true;
            },
            |_, _| Ok(()),
            |_, _| Ok(()),
        );
        assert!(observed);
        assert!(matches!(received, Ok(Some(_))), "{received:?}");
        drop(received);
        drop(negotiated);
        assert_eq!(*memory.used.lock(), 0);
        assert_eq!(*other.used.lock(), 0);
        Ok(())
    }

    #[test]
    fn responder_refuses_a_v1_version_from_another_network() {
        let mut rng = StdRng::seed_from_u64(6);
        let mut responder = Handshake::responder(MAGIC, &mut rng);
        let mut header = Magic::BITCOIN.to_bytes().to_vec();
        header.extend_from_slice(b"version\0\0\0\0\0");
        let mut inbox = Inbox {
            bytes: header.into_iter().collect(),
            ..Inbox::default()
        };
        assert!(matches!(
            responder.advance(&mut inbox),
            Err(TransportError::WrongNetworkV1)
        ));
        assert_eq!(responder.take_outbound(), Vec::<u8>::new());
    }

    #[test]
    fn an_initiator_knows_whether_its_peer_answered() -> TestResult {
        let mut rng = StdRng::seed_from_u64(16);
        let mut silent = Handshake::initiator(MAGIC, &mut rng);
        let mut inbox = Inbox::default();
        assert!(matches!(silent.advance(&mut inbox)?, Step::Send));
        drop(silent.take_outbound());
        let stalled = silent.advance(&mut inbox);
        assert!(stalled.as_ref().is_err_and(is_poll_timeout), "{stalled:?}");
        inbox.closed = true;
        let closed = silent.advance(&mut inbox);
        assert!(
            matches!(&closed, Err(TransportError::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof),
            "{closed:?}"
        );
        assert!(!silent.received_any());

        let mut answered = Handshake::initiator(MAGIC, &mut rng);
        drop(answered.take_outbound());
        let mut inbox = Inbox {
            bytes: VecDeque::from([0u8]),
            ..Inbox::default()
        };
        let stalled = answered.advance(&mut inbox);
        assert!(stalled.as_ref().is_err_and(is_poll_timeout), "{stalled:?}");
        assert!(answered.received_any());
        Ok(())
    }

    struct ScriptedInitiator {
        secret_key: SecretKey,
        ellswift: ElligatorSwift,
        garbage: Vec<u8>,
    }

    impl ScriptedInitiator {
        fn new(rng: &mut StdRng, garbage_len: usize) -> Self {
            let secret_key = SecretKey::new(rng);
            let mut aux = [0u8; 32];
            rng.fill_bytes(&mut aux);
            let mut garbage = vec![0u8; garbage_len];
            rng.fill_bytes(&mut garbage);
            Self {
                secret_key,
                ellswift: encode_key(secret_key, aux),
                garbage,
            }
        }

        fn open(&self, responder: &mut Handshake, inbox: &mut Inbox) -> Result<Session, TestError> {
            inbox.bytes.extend(self.ellswift.to_array());
            inbox.bytes.extend(&self.garbage);
            let mut sent = Vec::new();
            loop {
                match responder.advance(inbox) {
                    Ok(Step::Send) => sent.extend(responder.take_outbound()),
                    Err(error) if is_poll_timeout(&error) => break,
                    other => return Err(TestError::UnexpectedStep(format!("{other:?}"))),
                }
            }
            let theirs: [u8; ELLSWIFT_LEN] = sent
                .get(..ELLSWIFT_LEN)
                .ok_or(TestError::Missing("responder sent no key"))?
                .try_into()?;
            let secret = shared_secret(
                self.secret_key,
                self.ellswift,
                ElligatorSwift::from_array(theirs),
                Role::Initiator,
            );
            Ok(Session::new(
                &KeyMaterial::derive(&secret, MAGIC)?,
                Role::Initiator,
            ))
        }
    }

    fn finish(
        responder: &mut Handshake,
        inbox: &mut Inbox,
        bytes: &[u8],
    ) -> Result<Step, TransportError> {
        inbox.bytes.extend(bytes);
        inbox.closed = true;
        loop {
            match responder.advance(inbox) {
                Ok(Step::Send) => drop(responder.take_outbound()),
                Ok(Step::Yield) => {}
                other => return other,
            }
        }
    }

    fn scripted(
        seed: u64,
        garbage_len: usize,
    ) -> Result<(ScriptedInitiator, Handshake, Inbox, Session), TestError> {
        let mut rng = StdRng::seed_from_u64(seed);
        let initiator = ScriptedInitiator::new(&mut rng, garbage_len);
        let mut responder = Handshake::responder(MAGIC, &mut rng);
        let mut inbox = Inbox::default();
        let session = initiator.open(&mut responder, &mut inbox)?;
        Ok((initiator, responder, inbox, session))
    }

    #[test]
    fn the_largest_garbage_is_accepted() -> TestResult {
        let (initiator, mut responder, mut inbox, mut session) = scripted(7, MAX_GARBAGE_LEN)?;
        let mut tail = session.send_garbage_terminator.to_vec();
        tail.extend(session.send.seal(&[], &initiator.garbage, false)?);
        assert!(matches!(
            finish(&mut responder, &mut inbox, &tail)?,
            Step::Established(_)
        ));
        Ok(())
    }

    #[test]
    fn the_smallest_garbage_zero_bytes_is_accepted() -> TestResult {
        let (initiator, mut responder, mut inbox, mut session) = scripted(6, 0)?;
        let mut tail = session.send_garbage_terminator.to_vec();
        tail.extend(session.send.seal(&[], &initiator.garbage, false)?);
        assert!(matches!(
            finish(&mut responder, &mut inbox, &tail)?,
            Step::Established(_)
        ));
        Ok(())
    }

    #[test]
    fn garbage_beyond_the_limit_is_refused() -> TestResult {
        let (initiator, mut responder, mut inbox, mut session) = scripted(8, MAX_GARBAGE_LEN + 1)?;
        let mut tail = session.send_garbage_terminator.to_vec();
        tail.extend(session.send.seal(&[], &initiator.garbage, false)?);
        let result = finish(&mut responder, &mut inbox, &tail);
        assert!(
            matches!(result, Err(TransportError::TerminatorNotFound)),
            "{result:?}"
        );
        Ok(())
    }

    #[test]
    fn a_wrong_garbage_terminator_is_never_found() -> TestResult {
        let (initiator, mut responder, mut inbox, mut session) = scripted(9, 20)?;
        let mut tail = session.send_garbage_terminator.to_vec();
        tail[0] ^= 1;
        tail.extend(session.send.seal(&[], &initiator.garbage, false)?);
        tail.extend(vec![0u8; MAX_GARBAGE_LEN]);
        let result = finish(&mut responder, &mut inbox, &tail);
        assert!(
            matches!(result, Err(TransportError::TerminatorNotFound)),
            "{result:?}"
        );
        Ok(())
    }

    #[test]
    fn the_first_packet_must_authenticate_the_garbage_sent() -> TestResult {
        for aad in [Vec::new(), b"other garbage".to_vec()] {
            let (_, mut responder, mut inbox, mut session) = scripted(10, 30)?;
            let mut tail = session.send_garbage_terminator.to_vec();
            tail.extend(session.send.seal(&[], &aad, false)?);
            let result = finish(&mut responder, &mut inbox, &tail);
            assert!(
                matches!(
                    result,
                    Err(TransportError::Packet(PacketError::AuthFailed(_)))
                ),
                "aad {aad:?}: {result:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn version_contents_are_ignored() -> TestResult {
        let (initiator, mut responder, mut inbox, mut session) = scripted(11, 5)?;
        let mut tail = session.send_garbage_terminator.to_vec();
        tail.extend(
            session
                .send
                .seal(b"a future version", &initiator.garbage, false)?,
        );
        assert!(matches!(
            finish(&mut responder, &mut inbox, &tail)?,
            Step::Established(_)
        ));
        Ok(())
    }

    #[test]
    fn decoys_before_the_version_packet_are_skipped() -> TestResult {
        let (initiator, mut responder, mut inbox, mut session) = scripted(12, 5)?;
        let mut tail = session.send_garbage_terminator.to_vec();
        tail.extend(session.send.seal(&[0; 100], &initiator.garbage, true)?);
        tail.extend(session.send.seal(&[0; 7], &[], true)?);
        tail.extend(session.send.seal(&[], &[], false)?);
        assert!(matches!(
            finish(&mut responder, &mut inbox, &tail)?,
            Step::Established(_)
        ));
        Ok(())
    }

    #[test]
    fn each_decoy_before_the_version_yields_once() -> TestResult {
        let (initiator, mut responder, mut inbox, mut session) = scripted(17, 5)?;
        let mut wire = session.send_garbage_terminator.to_vec();
        wire.extend(session.send.seal(&[0; 100], &initiator.garbage, true)?);
        wire.extend(session.send.seal(&[0; 7], &[], true)?);
        let version = session.send.seal(&[], &[], false)?;
        inbox.bytes.extend(&wire);
        let mut yielded = 0;
        loop {
            match responder.advance(&mut inbox) {
                Ok(Step::Send) => drop(responder.take_outbound()),
                Ok(Step::Yield) => yielded += 1,
                Ok(Step::Established(_)) => return Err(TestError::DecoysEstablished),
                Ok(Step::V1(_)) => return Err(TestError::UnexpectedV1),
                Err(error) if is_poll_timeout(&error) => break,
                Err(error) => return Err(error.into()),
            }
        }
        assert_eq!(yielded, 2, "one yield per decoy packet");
        inbox.bytes.extend(version);
        inbox.closed = true;
        loop {
            match responder.advance(&mut inbox)? {
                Step::Send => drop(responder.take_outbound()),
                Step::Yield => yielded += 1,
                Step::Established(_) => break,
                Step::V1(_) => return Err(TestError::UnexpectedV1),
            }
        }
        assert_eq!(
            yielded, 2,
            "the version packet establishes without another yield"
        );
        Ok(())
    }

    struct DecoyDribble {
        blobs: Vec<Vec<u8>>,
        released: usize,
        consumed: usize,
        next_at: Instant,
        interval: Duration,
        pending: VecDeque<u8>,
        written: Vec<u8>,
    }

    impl DecoyDribble {
        fn new(blobs: Vec<Vec<u8>>, interval: Duration) -> Self {
            let mut dribble = Self {
                blobs,
                released: 0,
                consumed: 0,
                next_at: Instant::now() + interval,
                interval,
                pending: VecDeque::new(),
                written: Vec::new(),
            };
            dribble.release_one();
            dribble
        }

        fn release_one(&mut self) {
            let at = self.released;
            if at < self.blobs.len() {
                let blob = core::mem::take(&mut self.blobs[at]);
                self.pending.extend(blob);
                self.released = at + 1;
            }
        }
    }

    impl Read for DecoyDribble {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if buffer.is_empty() {
                return Ok(0);
            }
            let now = Instant::now();
            while self.released < self.blobs.len() && now >= self.next_at {
                self.next_at += self.interval;
                self.release_one();
            }
            if self.pending.is_empty() {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let read = buffer.len().min(self.pending.len());
            for (slot, byte) in buffer.iter_mut().zip(self.pending.drain(..read)) {
                *slot = byte;
            }
            self.consumed += read;
            Ok(read)
        }
    }

    impl std::io::Write for DecoyDribble {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.written.extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn decoys_never_hold_the_handshake_past_the_deadline() -> TestResult {
        let (initiator, mut responder, _, mut session) = scripted(18, 5)?;
        let mut blobs = vec![session.send_garbage_terminator.to_vec()];
        blobs.push(session.send.seal(&[0; 16], &initiator.garbage, true)?);
        for _ in 0..120 {
            blobs.push(session.send.seal(&[0; 16], &[], true)?);
        }
        let through_first_decoy = blobs[0].len() + blobs[1].len();
        let mut stream = DecoyDribble::new(blobs, Duration::from_millis(10));
        let lease = PeerLease::new(crossbeam_channel::unbounded().0);
        let started = Instant::now();
        let result = establish(
            &mut stream,
            &mut responder,
            MAGIC,
            &lease,
            started + Duration::from_millis(500),
        );
        assert!(
            matches!(&result, Err(PeerError::Io(error)) if error.kind() == std::io::ErrorKind::TimedOut),
            "{result:?}"
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(400),
            "the handshake must wait out its deadline, not fail fast: {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "decoys must not hold the handshake past its deadline"
        );
        assert!(responder.received_any(), "the decoys did arrive");
        assert!(
            stream.consumed > through_first_decoy,
            "the responder must have consumed a complete decoy past the terminator and yielded for the next: consumed {} of the first {through_first_decoy}",
            stream.consumed
        );
        Ok(())
    }

    #[test]
    fn only_the_first_packet_carries_the_garbage_as_aad() -> TestResult {
        let (initiator, mut responder, mut inbox, mut session) = scripted(13, 5)?;
        let mut tail = session.send_garbage_terminator.to_vec();
        tail.extend(session.send.seal(&[0; 4], &initiator.garbage, true)?);
        tail.extend(session.send.seal(&[], &initiator.garbage, false)?);
        let result = finish(&mut responder, &mut inbox, &tail);
        assert!(
            matches!(
                result,
                Err(TransportError::Packet(PacketError::AuthFailed(_)))
            ),
            "{result:?}"
        );
        Ok(())
    }

    #[test]
    fn a_stream_cut_anywhere_never_establishes() -> TestResult {
        let (initiator, _, _, mut session) = scripted(14, 9)?;
        let mut stream = initiator.ellswift.to_array().to_vec();
        stream.extend(&initiator.garbage);
        stream.extend(session.send_garbage_terminator);
        stream.extend(session.send.seal(&[], &initiator.garbage, false)?);
        for cut in 0..stream.len() {
            let mut rng = StdRng::seed_from_u64(14);
            let _initiator = ScriptedInitiator::new(&mut rng, 9);
            let mut responder = Handshake::responder(MAGIC, &mut rng);
            let mut inbox = Inbox::default();
            let result = finish(&mut responder, &mut inbox, &stream[..cut]);
            assert!(
                matches!(&result, Err(TransportError::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof),
                "cut at {cut}: {result:?}"
            );
        }
        let mut rng = StdRng::seed_from_u64(14);
        let _initiator = ScriptedInitiator::new(&mut rng, 9);
        let mut responder = Handshake::responder(MAGIC, &mut rng);
        assert!(matches!(
            finish(&mut responder, &mut Inbox::default(), &stream)?,
            Step::Established(_)
        ));
        Ok(())
    }

    fn bip324_proptest_cases() -> u32 {
        std::env::var("PROPTEST_CASES")
            .ok()
            .and_then(|c| c.parse().ok())
            .unwrap_or(1024)
    }

    struct CustomParty {
        sk: SecretKey,
        aux: [u8; 32],
        garbage: Vec<u8>,
    }

    fn connect_custom(
        initiator: CustomParty,
        responder: CustomParty,
        max_read: usize,
    ) -> Result<(Established, Established), TestError> {
        let initiator_ellswift = encode_key(initiator.sk, initiator.aux);
        let responder_ellswift = encode_key(responder.sk, responder.aux);
        let mut initiator = Handshake {
            role: Role::Initiator,
            magic: MAGIC,
            secret_key: initiator.sk,
            ellswift: initiator_ellswift,
            garbage: initiator.garbage,
            outbound: Vec::new(),
            received_any: false,
            memory: None,
            state: State::ReadKey {
                key: [0; ELLSWIFT_LEN],
                filled: 0,
            },
        };
        initiator.queue_key();
        let mut responder = Handshake {
            role: Role::Responder,
            magic: MAGIC,
            secret_key: responder.sk,
            ellswift: responder_ellswift,
            garbage: responder.garbage,
            outbound: Vec::new(),
            received_any: false,
            memory: None,
            state: State::DetectV1 {
                prefix: [0; V1_PREFIX_LEN],
                filled: 0,
            },
        };
        let mut to_initiator = Inbox {
            max_read,
            ..Inbox::default()
        };
        let mut to_responder = Inbox {
            max_read,
            ..Inbox::default()
        };
        let (mut done_initiator, mut done_responder) = (None, None);
        for _ in 0..1_000_000 {
            if done_initiator.is_none() {
                match initiator.advance(&mut to_initiator) {
                    Ok(Step::Send) => to_responder.bytes.extend(initiator.take_outbound()),
                    Ok(Step::Yield) => {}
                    Ok(Step::Established(established)) => done_initiator = Some(*established),
                    Ok(Step::V1(_)) => return Err(TestError::UnexpectedV1),
                    Err(error) if is_poll_timeout(&error) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            if done_responder.is_none() {
                match responder.advance(&mut to_responder) {
                    Ok(Step::Send) => to_initiator.bytes.extend(responder.take_outbound()),
                    Ok(Step::Yield) => {}
                    Ok(Step::Established(established)) => done_responder = Some(*established),
                    Ok(Step::V1(_)) => return Err(TestError::UnexpectedV1),
                    Err(error) if is_poll_timeout(&error) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            if done_initiator.is_some() && done_responder.is_some() {
                break;
            }
        }
        match (done_initiator, done_responder) {
            (Some(i), Some(r)) => Ok((i, r)),
            _ => Err(TestError::HandshakeIncomplete),
        }
    }

    /// Official BIP324 packet test vectors (mainnet magic), rows 1 and 999 of
    /// `packet_encoding_test_vectors.csv`, as embedded in Bitcoin Core
    /// `src/test/bip324_tests.cpp`. The expected values come from the vectors, so
    /// the oracle stays independent of the production derivation.
    #[test]
    fn bip324_session_id_matches_official_packet_test_vectors() {
        const MAINNET_MAGIC_BYTES: [u8; 4] = [0xf9, 0xbe, 0xb4, 0xd9];

        struct PacketVector {
            privkey: [u8; 32],
            ellswift_ours: [u8; 64],
            ellswift_theirs: [u8; 64],
            initiating: bool,
            session_id: [u8; 32],
            send_garbage_terminator: [u8; GARBAGE_TERMINATOR_LEN],
            recv_garbage_terminator: [u8; GARBAGE_TERMINATOR_LEN],
        }

        struct PacketVectorFixture {
            privkey: &'static str,
            ellswift_ours: &'static str,
            ellswift_theirs: &'static str,
            initiating: bool,
            session_id: &'static str,
            send_garbage_terminator: &'static str,
            recv_garbage_terminator: &'static str,
        }

        fn fixture_bytes(text: &str) -> Vec<u8> {
            (0..text.len() / 2)
                .map(|index| {
                    u8::from_str_radix(&text[2 * index..2 * index + 2], 16)
                        .expect("fixture hex decodes")
                })
                .collect()
        }

        fn fixture_array<const LEN: usize>(text: &str) -> [u8; LEN] {
            let bytes = fixture_bytes(text);
            <[u8; LEN]>::try_from(bytes.as_slice()).expect("fixture hex length")
        }

        fn decode_fixture(text: &str) -> String {
            text.chars().filter(|ch| *ch != '_').collect()
        }

        let fixtures = [
            PacketVectorFixture {
                privkey: "61062ea5071d800bbfd59e2e8b53d47d194b095ae5a4df04936b49772ef0d4d7",
                ellswift_ours: "ec0adff257bbfe500c188c80b4fdd640f6b45a482bbc15fc7cef5931deff0aa1_\
                            86f6eb9bba7b85dc4dcc28b28722de1e3d9108b985e2967045668f66098e475b",
                ellswift_theirs: "a4a94dfce69b4a2a0a099313d10f9f7e7d649d60501c9e1d274c300e0d89aafa_\
                              ffffffffffffffffffffffffffffffffffffffffffffffffffffffff8faf88d5",
                initiating: true,
                session_id: "ce72dffb015da62b0d0f5474cab8bc72605225b0cee3f62312ec680ec5f41ba5",
                send_garbage_terminator: "faef555dfcdb936425d84aba524758f3",
                recv_garbage_terminator: "02cb8ff24307a6e27de3b4e7ea3fa65b",
            },
            PacketVectorFixture {
                privkey: "6f312890ec83bbb26798abaadd574684a53e74ccef7953b790fcc29409080246",
                ellswift_ours: "a8785af31c029efc82fa9fc677d7118031358d7c6a25b5779a9b900e5ccd94aa_\
                            c97eb36a3c5dbcdb2ca5843cc4c2fe0aaa46d10eb3d233a81c3dde476da00eef",
                ellswift_theirs: "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f_\
                              0000000000000000000000000000000000000000000000000000000000000000",
                initiating: false,
                session_id: "b0490e26111cb2d55bbff2ace00f7f644f64006539abb4e7513f05107bb10608",
                send_garbage_terminator: "44737108aec5f8b6c1c277b31bbce9c1",
                recv_garbage_terminator: "ca29b3a35237f8212bd13ed187a1da2e",
            },
        ];

        for (index, fixture) in fixtures.iter().enumerate() {
            let expected = PacketVector {
                privkey: fixture_array(&decode_fixture(fixture.privkey)),
                ellswift_ours: fixture_array(&decode_fixture(fixture.ellswift_ours)),
                ellswift_theirs: fixture_array(&decode_fixture(fixture.ellswift_theirs)),
                initiating: fixture.initiating,
                session_id: fixture_array(&decode_fixture(fixture.session_id)),
                send_garbage_terminator: fixture_array(&decode_fixture(
                    fixture.send_garbage_terminator,
                )),
                recv_garbage_terminator: fixture_array(&decode_fixture(
                    fixture.recv_garbage_terminator,
                )),
            };
            let secret_key = SecretKey::from_slice(&expected.privkey).expect("vector key is valid");
            let role = if expected.initiating {
                Role::Initiator
            } else {
                Role::Responder
            };
            let shared = shared_secret(
                secret_key,
                ElligatorSwift::from_array(expected.ellswift_ours),
                ElligatorSwift::from_array(expected.ellswift_theirs),
                role,
            );

            let mut salt = Vec::with_capacity(28);
            salt.extend_from_slice(b"bitcoin_v2_shared_secret");
            salt.extend_from_slice(&MAINNET_MAGIC_BYTES);
            let hkdf = Hkdf::<Sha256>::new(Some(&salt), &shared);
            let mut session_id = [0u8; 32];
            hkdf.expand(b"session_id", &mut session_id)
                .expect("32-byte expand");
            let mut terminators = [0u8; 2 * GARBAGE_TERMINATOR_LEN];
            hkdf.expand(b"garbage_terminators", &mut terminators)
                .expect("32-byte expand");
            let (send, recv) = if expected.initiating {
                let (send, recv) = terminators.split_at(GARBAGE_TERMINATOR_LEN);
                (send, recv)
            } else {
                let (recv, send) = terminators.split_at(GARBAGE_TERMINATOR_LEN);
                (send, recv)
            };

            assert_eq!(
                session_id, expected.session_id,
                "independent BIP324 key schedule must reproduce the official session id (vector {index})"
            );
            assert_eq!(
                send, expected.send_garbage_terminator,
                "independent key schedule must reproduce the send garbage terminator (vector {index})"
            );
            assert_eq!(
                recv, expected.recv_garbage_terminator,
                "independent key schedule must reproduce the receive garbage terminator (vector {index})"
            );

            let material = KeyMaterial::derive(&shared, Magic::from_bytes(MAINNET_MAGIC_BYTES))
                .expect("production derivation succeeds");
            assert_eq!(
                material.session_id, expected.session_id,
                "production derivation must match the official session id (vector {index})"
            );
            let session = Session::new(&material, role);
            assert_eq!(
                session.session_id, expected.session_id,
                "established session id must match the official session id (vector {index})"
            );
        }
    }

    proptest! {
    #![proptest_config(proptest::test_runner::Config {
        failure_persistence: Some(std::boxed::Box::new(
            proptest::test_runner::FileFailurePersistence::Direct(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../testdata/wire/regressions/bip324/handshake.txt"
            )),
        )),
        ..(ProptestConfig {
            cases: bip324_proptest_cases(),
            ..ProptestConfig::default()
        })
    })]

        #[test]
        fn bip324_in_memory_handshake_establishes_and_agrees_with_spec_oracle(
            init_seed in any::<u64>(),
            resp_seed in any::<u64>(),
            init_garbage_len in prop_oneof![
                Just(0usize), Just(1), Just(15), Just(16), Just(64), Just(4094), Just(4095), 0..=4095usize
            ],
            resp_garbage_len in prop_oneof![
                Just(0usize), Just(1), Just(15), Just(16), Just(64), Just(4094), Just(4095), 0..=4095usize
            ],
            max_read in prop_oneof![
                Just(0usize), Just(1), Just(2), Just(7), Just(16), Just(64), Just(256)
            ],
            payload in prop::collection::vec(any::<u8>(), 0..256),
        ) {
            let mut init_rng = StdRng::seed_from_u64(init_seed);
            let init_sk = SecretKey::new(&mut init_rng);
            let mut init_aux = [0u8; 32];
            init_rng.fill_bytes(&mut init_aux);
            let mut init_garbage = vec![0u8; init_garbage_len];
            init_rng.fill_bytes(&mut init_garbage);

            let mut resp_rng = StdRng::seed_from_u64(resp_seed);
            let resp_sk = SecretKey::new(&mut resp_rng);
            let mut resp_aux = [0u8; 32];
            resp_rng.fill_bytes(&mut resp_aux);
            let mut resp_garbage = vec![0u8; resp_garbage_len];
            resp_rng.fill_bytes(&mut resp_garbage);

            let init_ellswift = encode_key(init_sk, init_aux);
            let resp_ellswift = encode_key(resp_sk, resp_aux);

            let secret = shared_secret(init_sk, init_ellswift, resp_ellswift, Role::Initiator);
            let material = KeyMaterial::derive(&secret, MAGIC).expect("valid key material derivation");
            let expected_session = Session::new(&material, Role::Initiator);
            let (mut init_est, mut resp_est) = connect_custom(
                CustomParty {
                    sk: init_sk,
                    aux: init_aux,
                    garbage: init_garbage,
                },
                CustomParty {
                    sk: resp_sk,
                    aux: resp_aux,
                    garbage: resp_garbage,
                },
                max_read,
            ).expect("handshake must establish");

            prop_assert_eq!(init_est.session_id, resp_est.session_id, "initiator and responder session IDs must match");
            prop_assert_eq!(init_est.session_id, expected_session.session_id, "session ID must match BIP324 specification oracle");

            let mut pipe = Inbox { max_read, ..Inbox::default() };
            let sealed = init_est.send.seal(&payload, &[], false).expect("initiator seals packet");
            pipe.bytes.extend(sealed);
            let decrypted = resp_est.recv.read_contents(&mut pipe).expect("responder reads packet");
            prop_assert_eq!(decrypted.as_deref(), Some(payload.as_slice()), "decrypted payload must match sent payload");

            let mut reverse_pipe = Inbox { max_read, ..Inbox::default() };
            let reply_sealed = resp_est.send.seal(&payload, &[], false).expect("responder seals packet");
            reverse_pipe.bytes.extend(reply_sealed);
            let reply_decrypted = init_est.recv.read_contents(&mut reverse_pipe).expect("initiator reads packet");
            prop_assert_eq!(reply_decrypted.as_deref(), Some(payload.as_slice()), "reverse decrypted payload must match sent payload");
        }

        #[test]
        fn bip324_handshake_rejects_corrupted_and_boundary_violating_inputs(
            seed in any::<u64>(),
            mode in 0..5u8,
            garbage_len in prop_oneof![Just(0usize), Just(1), Just(64), Just(4095)],
            mutate_byte_idx in 0..64usize,
            raw_bytes in prop::collection::vec(any::<u8>(), 0..6_000),
        ) {
            let mut rng = StdRng::seed_from_u64(seed);
            match mode {
                0 => {
                    let mut responder = Handshake::responder(MAGIC, &mut rng);
                    let result = finish(&mut responder, &mut Inbox::default(), &raw_bytes);
                    prop_assert!(!matches!(result, Ok(Step::Established(_))), "hostile bytes must never establish: {result:?}");
                }
                1 => {
                    let initiator = ScriptedInitiator::new(&mut rng, garbage_len);
                    let mut responder = Handshake::responder(MAGIC, &mut rng);
                    let mut inbox = Inbox::default();
                    let mut session = initiator.open(&mut responder, &mut inbox).expect("initiator opens");
                    let mut tail = session.send_garbage_terminator.to_vec();
                    tail.extend(session.send.seal(&[], &initiator.garbage, false).expect("seal version"));
                    let idx = mutate_byte_idx % GARBAGE_TERMINATOR_LEN;
                    tail[idx] ^= 0x55;
                    tail.extend(vec![0u8; MAX_GARBAGE_LEN]);
                    let result = finish(&mut responder, &mut inbox, &tail);
                    prop_assert!(
                        matches!(result, Err(TransportError::TerminatorNotFound)),
                        "mutated terminator must fail terminator scan: {result:?}"
                    );
                }
                2 => {
                    let initiator = ScriptedInitiator::new(&mut rng, garbage_len);
                    let mut responder = Handshake::responder(MAGIC, &mut rng);
                    let mut inbox = Inbox::default();
                    let mut session = initiator.open(&mut responder, &mut inbox).expect("initiator opens");
                    let mut tail = session.send_garbage_terminator.to_vec();
                    let mut version_packet = session.send.seal(&[], &initiator.garbage, false).expect("seal version");
                    let idx = mutate_byte_idx % version_packet.len();
                    version_packet[idx] ^= 0xaa;
                    tail.extend(version_packet);
                    let result = finish(&mut responder, &mut inbox, &tail);
                    prop_assert!(
                        !matches!(result, Ok(Step::Established(_))),
                        "mutated version packet must fail authentication and not establish: {result:?}"
                    );
                }
                3 => {
                    let mut prefix = [0u8; 16];
                    let magic_bytes = if mutate_byte_idx % 2 == 0 {
                        MAGIC.to_bytes()
                    } else {
                        [0xde, 0xad, 0xbe, 0xef]
                    };
                    prefix[..4].copy_from_slice(&magic_bytes);
                    prefix[4..].copy_from_slice(b"version\0\0\0\0\0");
                    let mut responder = Handshake::responder(MAGIC, &mut rng);
                    let result = finish(&mut responder, &mut Inbox::default(), &prefix);
                    if magic_bytes == MAGIC.to_bytes() {
                        prop_assert!(matches!(result, Ok(Step::V1(_))), "matching magic version prefix must detect V1 fallback");
                    } else {
                        prop_assert!(matches!(result, Err(TransportError::WrongNetworkV1)), "wrong magic version prefix must reject WrongNetworkV1");
                    }
                }
                _ => {
                    let extra = 1 + (mutate_byte_idx % 100);
                    let initiator = ScriptedInitiator::new(&mut rng, MAX_GARBAGE_LEN + extra);
                    let mut responder = Handshake::responder(MAGIC, &mut rng);
                    let mut inbox = Inbox::default();
                    match initiator.open(&mut responder, &mut inbox) {
                        Ok(mut session) => {
                            let mut tail = session.send_garbage_terminator.to_vec();
                            tail.extend(session.send.seal(&[], &initiator.garbage, false).expect("seal version"));
                            let result = finish(&mut responder, &mut inbox, &tail);
                            prop_assert!(
                                matches!(result, Err(TransportError::TerminatorNotFound)),
                                "garbage beyond limit in finish must fail with TerminatorNotFound: {result:?}"
                            );
                        }
                        Err(TestError::UnexpectedStep(err)) => {
                            prop_assert!(
                                err.contains("TerminatorNotFound"),
                                "garbage beyond limit in open must fail with TerminatorNotFound: {err}"
                            );
                        }
                        Err(other) => {
                            return Err(proptest::test_runner::TestCaseError::fail(format!(
                                "unexpected error for oversized garbage: {other:?}"
                            )));
                        }
                    }
                }
            }
        }
    }
}

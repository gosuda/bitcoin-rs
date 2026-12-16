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
    let peer = |ours: &Handshake, theirs: &Handshake, v2: Option<Established>| -> Result<Peer> {
        Ok(Peer {
            v2: v2.ok_or(Error::Handshake)?,
            classical: shared_secret(ours.secret_key, ours.ellswift, theirs.ellswift, ours.role),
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

fn upgrade(a: &mut Peer, b: &mut Peer, offers: &Negotiated, bytes: &mut usize) -> Result<Duration> {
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

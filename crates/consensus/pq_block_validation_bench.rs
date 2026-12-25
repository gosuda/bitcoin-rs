#[path = "../../testdata/consensus/falcon_signing.rs"]
mod falcon_signing;
mod pq_signing;

use std::fs::File;
use std::io::Read as _;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use bitcoin::VarInt;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
use bitcoin_rs_consensus::kernel::BlockParse;
use bitcoin_rs_consensus::primitives::{
    Amount, Block, ConsensusEncode, DecodeError, Hash256, Header, LockTime, Network, OutPoint,
    Script, Sequence, Tx, TxIn, TxOut, Txid, Witness, consensus_bytes, deserialize,
};
use bitcoin_rs_consensus::script::{
    Instruction, ScriptErrCode, ScriptError, VerifyFlags, instructions, opcode, push_data,
    witness_program,
};
use bitcoin_rs_consensus::verify_tx::{
    BlockScriptCache, verify_block_input_scripts_with_signature_cache,
};
use bitcoin_rs_consensus::{
    BlockView, ConsensusError, ScriptExecutionCache, ScriptStageTimings, ValidationEngine,
};
use falcon_signing::Falcon512;
use pq_signing::{LeafSignature, SigningError, p2mr_leaf_sighash};

const FLAGS: VerifyFlags = VerifyFlags::MANDATORY
    .union(VerifyFlags::P2MR)
    .union(VerifyFlags::P2MR_PQSIG);
const MAX_CHECKS_PER_INPUT: usize = 999;
const SPEND_WEIGHT_LIMIT: usize = 4_000_000 - 2_000;
const DEFAULT_ROUNDS: NonZeroUsize = match NonZeroUsize::new(7) {
    Some(rounds) => rounds,
    None => NonZeroUsize::MIN,
};

#[derive(Debug, thiserror::Error)]
enum BenchError {
    #[error(transparent)]
    Signing(#[from] SigningError),
    #[error("ML-DSA-44 or SLH-DSA signing failed")]
    Sign(#[source] ml_dsa::signature::Error),
    #[error("the Falcon-512 fixture key is invalid")]
    FalconKey,
    #[error("the Schnorr fixture key is invalid")]
    Secp(#[source] bitcoin::secp256k1::Error),
    #[error("cannot access {path}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("a measured block or its prevouts do not decode")]
    Decode(#[source] DecodeError),
    #[error("block script validation failed")]
    Consensus(#[source] ConsensusError),
    #[error("the {scheme:?} block must {expected}")]
    Unexpected {
        scheme: Scheme,
        expected: &'static str,
    },
    #[error("a benchmark count is out of range")]
    Count(#[source] std::num::TryFromIntError),
    #[cfg(target_os = "linux")]
    #[error("/proc/self/status has no readable {0} line")]
    ProcStatus(&'static str),
    #[cfg(target_os = "macos")]
    #[error("cannot read peak memory use with getrusage")]
    ResourceUsage(#[source] std::io::Error),
    #[error("the measurement process failed: {0}")]
    Child(std::process::ExitStatus),
    #[error("mixed needs at least four inputs, one per signature scheme")]
    MixedInputs,
    #[error("no complete workload fits the spending weight limit")]
    Overweight,
    #[error("cannot allocate timing samples")]
    Samples(#[from] std::collections::TryReserveError),
    #[error("the cache must consume only the verified spending transaction")]
    CacheMismatch,
    #[error(
        "unknown argument {0:?}; use rounds=N, max-inputs=N, max-checks=N (per input, at most 999), ml-dsa-44, slh-dsa-sha2-128s, falcon-512, schnorr, or mixed"
    )]
    Usage(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scheme {
    MlDsa44,
    SlhDsaSha2_128s,
    Falcon512,
    Schnorr,
}

impl Scheme {
    const ALL: [Self; 4] = [
        Self::MlDsa44,
        Self::SlhDsaSha2_128s,
        Self::Falcon512,
        Self::Schnorr,
    ];

    fn named(name: &str) -> Option<Self> {
        match name {
            "ml-dsa-44" => Some(Self::MlDsa44),
            "slh-dsa-sha2-128s" => Some(Self::SlhDsaSha2_128s),
            "falcon-512" => Some(Self::Falcon512),
            "schnorr" => Some(Self::Schnorr),
            _ => None,
        }
    }

    const fn verify_opcode(self) -> u8 {
        match self {
            Self::MlDsa44 => 0xd1,
            Self::SlhDsaSha2_128s => 0xd4,
            Self::Falcon512 => 0xd7,
            Self::Schnorr => 0xad,
        }
    }

    const fn key_version(self) -> u8 {
        match self {
            Self::MlDsa44 => 1,
            Self::SlhDsaSha2_128s => 2,
            Self::Falcon512 => 3,
            Self::Schnorr => 0,
        }
    }

    const fn forged_signature_code(self) -> ScriptErrCode {
        match self {
            Self::MlDsa44 | Self::SlhDsaSha2_128s | Self::Falcon512 => ScriptErrCode::PqSig,
            Self::Schnorr => ScriptErrCode::SchnorrSig,
        }
    }

    const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa44 => 2_420,
            Self::SlhDsaSha2_128s => 7_856,
            Self::Falcon512 => 666,
            Self::Schnorr => 64,
        }
    }

    fn accepts_operands(self, pubkey: &[u8], signature: &[u8]) -> bool {
        let key_len = match self {
            Self::MlDsa44 => 1_312,
            Self::Falcon512 => 897,
            Self::SlhDsaSha2_128s | Self::Schnorr => 32,
        };
        pubkey.len() == key_len && signature.len() == self.signature_len()
    }
}

#[derive(Clone, Copy)]
enum Workload {
    Single(Scheme),
    Mixed,
}

enum Key {
    MlDsa44(Box<ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa44>>),
    SlhDsaSha2_128s(Box<slh_dsa::SigningKey<slh_dsa::Sha2_128s>>),
    Falcon512(Box<Falcon512>),
    Schnorr(Keypair),
}

struct Signer {
    scheme: Scheme,
    check: Vec<u8>,
    key: Key,
}

impl Signer {
    fn new(scheme: Scheme) -> Result<Self, BenchError> {
        let (pubkey, key) = match scheme {
            Scheme::MlDsa44 => {
                let key = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa44>::from_seed(
                    &ml_dsa::Seed::from([0x24; 32]),
                );
                (
                    key.verifying_key().encode().to_vec(),
                    Key::MlDsa44(Box::new(key)),
                )
            }
            Scheme::SlhDsaSha2_128s => {
                let key = slh_dsa::SigningKey::<slh_dsa::Sha2_128s>::slh_keygen_internal(
                    &[1; 16], &[2; 16], &[3; 16],
                );
                let verifying: &slh_dsa::VerifyingKey<slh_dsa::Sha2_128s> = key.as_ref();
                (
                    verifying.to_bytes().to_vec(),
                    Key::SlhDsaSha2_128s(Box::new(key)),
                )
            }
            Scheme::Falcon512 => {
                let key = Falcon512::from_seed([0x35; 32]).ok_or(BenchError::FalconKey)?;
                (key.pubkey.clone(), Key::Falcon512(Box::new(key)))
            }
            Scheme::Schnorr => {
                let secret = SecretKey::from_slice(&[0x11; 32]).map_err(BenchError::Secp)?;
                let key = Keypair::from_secret_key(&Secp256k1::new(), &secret);
                (
                    key.x_only_public_key().0.serialize().to_vec(),
                    Key::Schnorr(key),
                )
            }
        };
        let mut check = push_data(&pubkey);
        check.push(scheme.verify_opcode());
        Ok(Self { scheme, check, key })
    }

    fn sign(&mut self, digest: &[u8; 32], nonce: u64) -> Result<Vec<u8>, BenchError> {
        Ok(match &mut self.key {
            Key::MlDsa44(key) => key
                .sign_deterministic(digest, &[])
                .map_err(BenchError::Sign)?
                .encode()
                .to_vec(),
            Key::SlhDsaSha2_128s(key) => key
                .try_sign_with_context(digest, &[], None)
                .map_err(BenchError::Sign)?
                .to_bytes()
                .to_vec(),
            Key::Falcon512(key) => key.sign(digest),
            Key::Schnorr(key) => {
                let mut aux = [0_u8; 32];
                aux[..8].copy_from_slice(&nonce.to_le_bytes());
                Secp256k1::new()
                    .sign_schnorr_with_aux_rand(&Message::from_digest(*digest), key, &aux)
                    .serialize()
                    .to_vec()
            }
        })
    }
}

fn leaf_for(signer: &Signer, checks: usize) -> Vec<u8> {
    let mut leaf = signer.check.repeat(checks);
    leaf.push(0x51);
    leaf
}

fn p2mr_output(leaf: &[u8]) -> (Vec<u8>, Vec<u8>) {
    use bitcoin::hashes::Hash as _;
    use bitcoin::taproot::{LeafVersion, TapLeafHash, TapNodeHash};

    let sibling = [0x5a; 32];
    let leaf_hash =
        TapLeafHash::from_script(bitcoin::Script::from_bytes(leaf), LeafVersion::TapScript);
    let root =
        TapNodeHash::from_node_hashes(leaf_hash.into(), TapNodeHash::from_byte_array(sibling));
    let mut script_pubkey = vec![0x52, 0x20];
    script_pubkey.extend_from_slice(&root.to_byte_array());
    let mut control = vec![0xc1];
    control.extend_from_slice(&sibling);
    (script_pubkey, control)
}

struct Built {
    tx: Tx,
    prevouts: Vec<TxOut>,
}

fn witness_bytes(signer: &Signer, checks: usize) -> usize {
    let item = |len: usize| VarInt::from(len).size() + len;
    let signature = item(signer.scheme.signature_len());
    let check = signer.check.len();
    VarInt::from(checks + 2).size() + signature * checks + item(check * checks + 1) + item(33)
}

fn spending_tx() -> Tx {
    Tx {
        version: 2,
        inputs: Vec::new(),
        outputs: vec![TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: Script::from_bytes(vec![0x51]),
        }],
        lock_time: LockTime::ZERO,
    }
}

fn shape(signers: &mut [Signer], layout: &[usize]) -> Result<Built, BenchError> {
    let mut tx = spending_tx();
    tx.inputs.reserve(layout.len());
    let mut prevouts = Vec::with_capacity(layout.len());
    let mut leaves = Vec::with_capacity(layout.len());
    for ((index, &checks), signer) in (1_u64..).zip(layout).zip(signers.iter().cycle()) {
        let leaf = leaf_for(signer, checks);
        let (script_pubkey, control) = p2mr_output(&leaf);
        let mut txid = [0_u8; 32];
        txid[..8].copy_from_slice(&index.to_le_bytes());
        tx.inputs.push(TxIn {
            previous_output: OutPoint::new(Txid(Hash256::from_le_bytes(&txid)), 0),
            script_sig: Script::new(),
            sequence: Sequence::from_consensus(0xffff_fffd),
            witness: Witness::new(),
        });
        prevouts.push(TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: Script::from_bytes(script_pubkey),
        });
        leaves.push((leaf, control));
    }
    let width = signers.len();
    let mut stacks = Vec::with_capacity(layout.len());
    for (input, (&checks, (leaf, _))) in layout.iter().zip(&leaves).enumerate() {
        let signer = &mut signers[input % width];
        let digest = p2mr_leaf_sighash(
            &tx,
            &prevouts,
            input,
            LeafSignature::new(leaf, signer.scheme.key_version()),
        )?;
        let stack = if signer.scheme == Scheme::Schnorr {
            (0_u64..)
                .take(checks)
                .map(|nonce| signer.sign(&digest, nonce))
                .collect::<Result<_, _>>()?
        } else {
            vec![signer.sign(&digest, 0)?; checks]
        };
        stacks.push(stack);
    }
    for ((txin, mut stack), (leaf, control)) in tx.inputs.iter_mut().zip(stacks).zip(leaves) {
        stack.push(leaf);
        stack.push(control);
        txin.witness = Witness::from_stack(stack);
    }
    if usize::try_from(tx.weight()).map_err(BenchError::Count)? > SPEND_WEIGHT_LIMIT {
        return Err(BenchError::Overweight);
    }
    Ok(Built { tx, prevouts })
}

fn fitting_checks(signers: &[Signer], max_checks: usize, available: usize) -> usize {
    let mut low = 0;
    let mut high = max_checks;
    while low < high {
        let middle = (low + high).div_ceil(2);
        let bytes: usize = signers.iter().map(|s| witness_bytes(s, middle)).sum();
        if bytes <= available {
            low = middle;
        } else {
            high = middle - 1;
        }
    }
    low
}

fn packed_layout(
    signers: &[Signer],
    max_inputs: usize,
    max_checks: usize,
) -> Result<Vec<usize>, BenchError> {
    let width = signers.len();
    let input_weight = 4 * TxIn::default().consensus_size();
    let mut remaining = SPEND_WEIGHT_LIMIT - 4 * spending_tx().base_size() - 2;
    let mut layout = Vec::new();
    if let [signer] = signers {
        let full = input_weight + witness_bytes(signer, max_checks);
        for n in 1..=max_inputs {
            let extra = 4 * (VarInt::from(n).size() - VarInt::from(n - 1).size());
            remaining = remaining.saturating_sub(extra);
            if remaining < full {
                break;
            }
            remaining -= full;
            layout.push(max_checks);
        }
        if layout.len() == max_inputs {
            return Ok(layout);
        }
    }
    let low = fitting_checks(
        signers,
        max_checks,
        remaining.saturating_sub(width * input_weight),
    );
    if low > 0 {
        layout.extend(core::iter::repeat_n(low, width));
    }
    if layout.is_empty() {
        return Err(BenchError::Overweight);
    }
    Ok(layout)
}

fn block_of(tx: Tx) -> Block {
    let mut block = Network::Regtest.genesis_block();
    block.txs = vec![tx];
    block
}

struct ScriptRun {
    result: Result<(), ConsensusError>,
    elapsed: Duration,
}

impl ScriptRun {
    fn valid_duration(self) -> Result<Duration, BenchError> {
        self.result.map_err(BenchError::Consensus)?;
        Ok(self.elapsed)
    }
}

fn verify_block(
    block: &Block,
    prevouts: &[TxOut],
    cache: BlockScriptCache<'_>,
) -> Result<ScriptRun, BenchError> {
    let parsed = BlockParse::parse(&consensus_bytes(block), ValidationEngine::Native)
        .map_err(BenchError::Consensus)?;
    let (source, facts) = parsed
        .into_parts(&block.txs)
        .map_err(BenchError::Consensus)?;
    let mut view = BlockView::from_facts(&block.txs, facts);
    view.set_resolved(vec![prevouts.iter().cloned().map(Some).collect()]);
    let mut timings = ScriptStageTimings::default();
    let started = Instant::now();
    let result = verify_block_input_scripts_with_signature_cache(
        &mut view,
        0,
        0,
        FLAGS,
        &mut timings,
        &source,
        cache,
        None,
    );
    let elapsed = started.elapsed();
    Ok(ScriptRun { result, elapsed })
}

fn timing_samples(rounds: NonZeroUsize) -> Result<Vec<Duration>, BenchError> {
    let mut samples = Vec::new();
    samples.try_reserve_exact(rounds.get())?;
    Ok(samples)
}

fn median(mut samples: Vec<Duration>) -> Duration {
    samples.sort_unstable();
    let middle = samples.len() / 2;
    let high = samples.get(middle).copied().unwrap_or_default();
    match middle.checked_sub(1).and_then(|index| samples.get(index)) {
        Some(&low) if samples.len().is_multiple_of(2) => low + high.saturating_sub(low) / 2,
        _ => high,
    }
}

fn count(value: usize) -> Result<u32, BenchError> {
    u32::try_from(value).map_err(BenchError::Count)
}

#[cfg(target_os = "linux")]
fn status_kib(field: &'static str) -> Result<u64, BenchError> {
    let path = Path::new("/proc/self/status");
    let status = std::fs::read_to_string(path).map_err(|source| BenchError::Io {
        path: path.to_owned(),
        source,
    })?;
    status
        .lines()
        .find_map(|line| line.strip_prefix(field)?.strip_prefix(':'))
        .and_then(|value| value.trim().strip_suffix("kB")?.trim().parse().ok())
        .ok_or(BenchError::ProcStatus(field))
}

#[cfg(target_os = "linux")]
fn reset_peak_rss() -> Result<(), BenchError> {
    let path = Path::new("/proc/self/clear_refs");
    std::fs::write(path, "5").map_err(|source| BenchError::Io {
        path: path.to_owned(),
        source,
    })
}

#[cfg(target_os = "macos")]
fn peak_rss_kib() -> Result<i64, BenchError> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: The pointer is writable and getrusage initializes the structure on success.
    let usage = unsafe {
        if libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) != 0 {
            return Err(BenchError::ResourceUsage(std::io::Error::last_os_error()));
        }
        usage.assume_init()
    };
    Ok(usage.ru_maxrss / 1024)
}

fn read(path: &Path) -> Result<Vec<u8>, BenchError> {
    let limit = SPEND_WEIGHT_LIMIT + Header::LEN + 1;
    let mut bytes = Vec::new();
    let read = File::open(path)
        .map_err(|source| BenchError::Io {
            path: path.to_owned(),
            source,
        })?
        .take(u64::try_from(limit + 1).map_err(BenchError::Count)?)
        .read_to_end(&mut bytes)
        .map_err(|source| BenchError::Io {
            path: path.to_owned(),
            source,
        })?;
    if read > limit {
        return Err(BenchError::Overweight);
    }
    Ok(bytes)
}

fn input_checks(input: &TxIn, prevout: &TxOut) -> Option<usize> {
    let (2, program) = witness_program(prevout.script_pubkey.as_bytes())? else {
        return None;
    };
    let mut stack = input.witness.iter();
    let control = stack.next_back()?;
    let leaf = stack.next_back()?;
    let siblings = control.len().checked_sub(1)?;
    if program.len() != 32
        || siblings > 32 * 128
        || !siblings.is_multiple_of(32)
        || control[0] != 0xc1
    {
        return None;
    }
    let count = stack.len();
    if !(1..=MAX_CHECKS_PER_INPUT).contains(&count) {
        return None;
    }
    let mut ops = instructions(leaf);
    for remaining in (0..count).rev() {
        let (Instruction::PushBytes(key), Instruction::Op(op)) =
            (ops.next()?.ok()?, ops.next()?.ok()?)
        else {
            return None;
        };
        let sig = stack.next_back()?;
        let scheme = Scheme::ALL.into_iter().find(|scheme| {
            let verify = scheme.verify_opcode();
            op == verify || (remaining == 0 && op == verify - 1)
        })?;
        if !scheme.accepts_operands(key, sig) {
            return None;
        }
        if op != scheme.verify_opcode() {
            return ops.next().is_none().then_some(count);
        }
    }
    (ops.next() == Some(Ok(Instruction::Op(opcode::OP_PUSHNUM_1))) && ops.next().is_none())
        .then_some(count)
}

fn measure(args: &[String]) -> Result<(), BenchError> {
    let [block_path, prevouts_path, rounds, checks] = args else {
        return Err(BenchError::Usage(args.join(" ")));
    };
    let rounds: NonZeroUsize = rounds
        .parse()
        .map_err(|_| BenchError::Usage(rounds.clone()))?;
    let checks: usize = checks
        .parse()
        .map_err(|_| BenchError::Usage(checks.clone()))?;
    let block: Block = deserialize(&read(Path::new(block_path))?).map_err(BenchError::Decode)?;
    let holder: Tx = deserialize(&read(Path::new(prevouts_path))?).map_err(BenchError::Decode)?;
    let [spend] = block.txs.as_slice() else {
        return Err(BenchError::Usage(
            "expected one spending transaction".into(),
        ));
    };
    if usize::try_from(spend.weight()).map_err(BenchError::Count)? > SPEND_WEIGHT_LIMIT {
        return Err(BenchError::Overweight);
    }
    let observed: Option<usize> = spend
        .inputs
        .iter()
        .zip(&holder.outputs)
        .map(|(input, output)| input_checks(input, output))
        .sum();
    if spend.is_coinbase()
        || spend.inputs.is_empty()
        || spend.inputs.len() != holder.outputs.len()
        || checks == 0
        || observed != Some(checks)
    {
        return Err(BenchError::Usage("inconsistent benchmark inputs".into()));
    }
    rayon::broadcast(|_| ());
    #[cfg(target_os = "linux")]
    let interval = if std::env::var_os("PQ_BENCH_PROCESS_RSS").is_some() {
        "since process start, including setup"
    } else {
        reset_peak_rss()?;
        "while parsing and validating"
    };
    #[cfg(target_os = "linux")]
    let start_rss = status_kib("VmRSS")?;
    let mut samples = timing_samples(rounds)?;
    for _ in 0..rounds.get() {
        let run = verify_block(&block, &holder.outputs, BlockScriptCache::Uncached)?;
        samples.push(run.valid_duration()?);
    }
    #[cfg(target_os = "linux")]
    {
        let peak_rss = status_kib("VmHWM")?;
        println!(
            "  memory: peak RSS {peak_rss} KiB {interval}, RSS {start_rss} KiB after loading the serialized block and prevouts"
        );
    }
    #[cfg(target_os = "macos")]
    println!(
        "  memory: peak RSS {} KiB since process start, including setup",
        peak_rss_kib()?
    );
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    println!("  memory: peak RSS unavailable on this platform");
    let fastest = samples.iter().min().copied().unwrap_or_default();
    let slowest = samples.iter().max().copied().unwrap_or_default();
    println!(
        "  valid samples (us): {:?}",
        samples.iter().map(Duration::as_micros).collect::<Vec<_>>()
    );
    let middle = median(samples);
    println!(
        "  validation: median {:.1} ms (min {:.1}, max {:.1}) over {rounds} runs, {:.1} us per check, {} rayon threads",
        middle.as_secs_f64() * 1e3,
        fastest.as_secs_f64() * 1e3,
        slowest.as_secs_f64() * 1e3,
        (middle / count(checks)?).as_secs_f64() * 1e6,
        rayon::current_num_threads(),
    );
    let cache = ScriptExecutionCache::new();
    let wtxid = spend.wtxid();
    let mut hits = timing_samples(rounds)?;
    for _ in 0..rounds.get() {
        cache.insert(wtxid, FLAGS);
        let run = verify_block(&block, &holder.outputs, BlockScriptCache::Consume(&cache))?;
        hits.push(run.valid_duration()?);
        if cache.take(wtxid, FLAGS) {
            return Err(BenchError::CacheMismatch);
        }
    }
    println!(
        "  verified script-cache hit: median {} ns over {rounds} runs",
        median(hits).as_nanos()
    );
    Ok(())
}

struct Rejection {
    scheme: Scheme,
    index: usize,
    signature: usize,
}

impl Rejection {
    fn measure(
        &self,
        block: &Block,
        prevouts: &[TxOut],
        rounds: NonZeroUsize,
    ) -> Result<(Duration, Duration), BenchError> {
        let mut forged = block.clone();
        let input = &mut forged.txs[0].inputs[self.index];
        let mut stack: Vec<Vec<u8>> = input.witness.iter().map(<[u8]>::to_vec).collect();
        stack[self.signature][10] ^= 1;
        input.witness = Witness::from_stack(stack);
        let expected = ScriptError::Invalid {
            code: self.scheme.forged_signature_code(),
        }
        .to_string();
        let reject = |cache| {
            let start = Instant::now();
            let run = verify_block(&forged, prevouts, cache)?;
            let total = start.elapsed();
            match run.result {
                Err(ConsensusError::Script {
                    input_index,
                    reason,
                    ..
                }) if input_index == self.index && reason == expected => Ok((total, run.elapsed)),
                _ => Err(BenchError::Unexpected {
                    scheme: self.scheme,
                    expected: "fail with a signature error at the input whose signature bit changed",
                }),
            }
        };
        let cache = ScriptExecutionCache::new();
        let wtxid = block.txs[0].wtxid();
        cache.insert(wtxid, FLAGS);
        reject(BlockScriptCache::Consume(&cache))?;
        if !cache.take(wtxid, FLAGS) {
            return Err(BenchError::CacheMismatch);
        }
        let mut totals = timing_samples(rounds)?;
        let mut scripts = timing_samples(rounds)?;
        for _ in 0..rounds.get() {
            let (total, script) = reject(BlockScriptCache::Uncached)?;
            totals.push(total);
            scripts.push(script);
        }
        Ok((median(totals), median(scripts)))
    }
}

fn run(
    workload: Workload,
    rounds: NonZeroUsize,
    max_inputs: NonZeroUsize,
    max_checks: usize,
) -> Result<(), BenchError> {
    let (label, schemes) = match &workload {
        Workload::Single(scheme) => (format!("{scheme:?}"), core::slice::from_ref(scheme)),
        Workload::Mixed => ("Mixed".to_owned(), Scheme::ALL.as_slice()),
    };
    if max_inputs.get() < schemes.len() {
        return Err(BenchError::MixedInputs);
    }
    let mut signers = schemes
        .iter()
        .copied()
        .map(Signer::new)
        .collect::<Result<Vec<_>, _>>()?;
    let layout = packed_layout(&signers, max_inputs.get(), max_checks)?;
    let built = shape(&mut signers, &layout)?;
    let checks: usize = layout.iter().sum();
    let shape = match layout.as_slice() {
        [first, ..] if matches!(workload, Workload::Mixed) => format!("4 x {first}"),
        [first, .., last] if layout.len() > 3 => {
            format!("{} x {first} + {last}", layout.len() - 1)
        }
        _ => format!("{layout:?}"),
    };
    println!(
        "{label}: {} inputs with {shape} checks, {checks} checks, spending transaction weight {} WU",
        layout.len(),
        built.tx.weight(),
    );
    let block = block_of(built.tx);
    verify_block(&block, &built.prevouts, BlockScriptCache::Uncached)?.valid_duration()?;
    let mut probes = vec![("first", 0, layout[0] - 1)];
    if matches!(workload, Workload::Mixed) {
        probes.extend([("SLH-DSA", 1, 0), ("Falcon-512", 2, 0)]);
    }
    probes.push(("last", layout.len() - 1, 0));
    for (position, index, signature) in probes {
        let check = Rejection {
            scheme: schemes[index % schemes.len()],
            index,
            signature,
        };
        let (elapsed, scripts) = check.measure(&block, &built.prevouts, rounds)?;
        println!(
            "  invalid {position} check, including parsing: median {} us over {rounds} runs",
            elapsed.as_micros()
        );
        println!(
            "  invalid {position} check, script validation only: median {} us over {rounds} runs",
            scripts.as_micros()
        );
    }

    let dir = tempfile::tempdir().map_err(|source| BenchError::Io {
        path: std::env::temp_dir(),
        source,
    })?;
    let block_path = dir.path().join("block");
    let prevouts_path = dir.path().join("prevouts");
    let holder = Tx {
        version: 2,
        inputs: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: Script::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        outputs: built.prevouts,
        lock_time: LockTime::ZERO,
    };
    for (path, bytes) in [
        (&block_path, consensus_bytes(&block)),
        (&prevouts_path, consensus_bytes(&holder)),
    ] {
        std::fs::write(path, bytes).map_err(|source| BenchError::Io {
            path: path.clone(),
            source,
        })?;
    }
    drop(block);
    let exe = std::env::current_exe().map_err(|source| BenchError::Io {
        path: PathBuf::from("current_exe"),
        source,
    })?;
    let status = Command::new(&exe)
        .arg("measure")
        .arg(&block_path)
        .arg(&prevouts_path)
        .arg(rounds.to_string())
        .arg(checks.to_string())
        .status()
        .map_err(|source| BenchError::Io { path: exe, source })?;
    drop(dir);
    if !status.success() {
        return Err(BenchError::Child(status));
    }
    Ok(())
}

fn main() -> Result<(), BenchError> {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|arg| arg != "--bench")
        .collect();
    if let Some(("measure", rest)) = args.split_first().map(|(mode, rest)| (mode.as_str(), rest)) {
        return measure(rest);
    }
    let mut rounds = DEFAULT_ROUNDS;
    let mut max_inputs = NonZeroUsize::MAX;
    let mut max_checks = MAX_CHECKS_PER_INPUT;
    let mut workloads = Vec::new();
    for arg in &args {
        let usage = || BenchError::Usage(arg.clone());
        if let Some(value) = arg.strip_prefix("rounds=") {
            rounds = value.parse().map_err(|_| usage())?;
        } else if let Some(value) = arg.strip_prefix("max-inputs=") {
            max_inputs = value.parse().map_err(|_| usage())?;
        } else if let Some(value) = arg.strip_prefix("max-checks=") {
            max_checks = value.parse::<NonZeroUsize>().map_err(|_| usage())?.get();
            if max_checks > MAX_CHECKS_PER_INPUT {
                return Err(usage());
            }
        } else if arg == "mixed" {
            workloads.push(Workload::Mixed);
        } else {
            workloads.push(Workload::Single(Scheme::named(arg).ok_or_else(usage)?));
        }
    }
    if workloads.is_empty() {
        workloads.extend(Scheme::ALL.map(Workload::Single));
    }
    for workload in workloads {
        run(workload, rounds, max_inputs, max_checks)?;
    }
    Ok(())
}

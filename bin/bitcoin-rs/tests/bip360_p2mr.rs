use std::path::Path;

use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{LeafVersion, TapLeafHash, TapNodeHash};
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxOut, Txid, Witness};
use bitcoin_rs_e2e::helpers::{
    coinbase_at, funding_address, funding_output, raw_spend_to, sign_p2pkh_inputs, submit_genesis,
    tx_hex,
};
use bitcoin_rs_e2e::{Kind, ProcessNode, SpawnOptions};
use sonic_rs::{JsonContainerTrait as _, JsonValueTrait as _, Value, json};

use crate::support::TestError;

#[path = "../../../testdata/consensus/falcon_signing.rs"]
mod falcon_signing;

type Result<T = ()> = std::result::Result<T, TestError>;

const PROFILE_FLAG: &str = "--bip360-p2mr-experiment";
const OP_2: u8 = 0x52;
const OP_TRUE: u8 = 0x51;
const OP_PUSHBYTES_32: u8 = 0x20;
const OP_PUSHDATA2: u8 = 0x4d;
const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKMLSIG: u8 = 0xd0;
const OP_CHECKSLHSIG: u8 = 0xd3;
const OP_CHECKFALCONSIG: u8 = 0xd6;
const P2MR_CONTROL_BYTE: u8 = 0xc1;
const ML_DSA_KEY_VERSION: u8 = 1;
const SLH_DSA_KEY_VERSION: u8 = 2;
const FALCON_KEY_VERSION: u8 = 3;
const P2MR_OUTPUT_SATS: u64 = 600_000_000;
const P2MR_OUTPUTS: usize = 8;
const SPEND_FEE_SATS: u64 = 10_000;
const MATURE_HEIGHT: u32 = 101;

type SlhDsa = slh_dsa::SigningKey<slh_dsa::Sha2_128s>;

struct Leaf {
    script: ScriptBuf,
    control: Vec<u8>,
}

struct Tree {
    ml_dsa: Leaf,
    slh_dsa: Leaf,
    falcon: Leaf,
    schnorr: Leaf,
    output: TxOut,
}

struct P2mrChain {
    ml_dsa: ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa44>,
    slh_dsa: SlhDsa,
    falcon: falcon_signing::Falcon512,
    tree: Tree,
    funded: Txid,
}

fn tap_leaf(script: &ScriptBuf) -> TapLeafHash {
    TapLeafHash::from_script(script, LeafVersion::TapScript)
}

fn control(path: &[[u8; 32]]) -> Vec<u8> {
    let mut control = vec![P2MR_CONTROL_BYTE];
    for node in path {
        control.extend_from_slice(node);
    }
    control
}

fn large_key_script(key: &[u8], opcode: u8) -> Result<ScriptBuf> {
    let mut script = Vec::with_capacity(key.len() + 4);
    script.push(OP_PUSHDATA2);
    script.extend_from_slice(&u16::try_from(key.len())?.to_le_bytes());
    script.extend_from_slice(key);
    script.push(opcode);
    Ok(ScriptBuf::from_bytes(script))
}

fn tree(
    ml_dsa_key: &[u8],
    slh_dsa_key: &[u8],
    falcon_key: &[u8],
    schnorr_key: &[u8; 32],
) -> Result<Tree> {
    let ml_dsa = large_key_script(ml_dsa_key, OP_CHECKMLSIG)?;
    let falcon = large_key_script(falcon_key, OP_CHECKFALCONSIG)?;
    let mut slh_dsa = vec![u8::try_from(slh_dsa_key.len())?];
    slh_dsa.extend_from_slice(slh_dsa_key);
    slh_dsa.push(OP_CHECKSLHSIG);
    let slh_dsa = ScriptBuf::from_bytes(slh_dsa);
    let mut schnorr = vec![OP_PUSHBYTES_32];
    schnorr.extend_from_slice(schnorr_key);
    schnorr.push(OP_CHECKSIG);
    let schnorr = ScriptBuf::from_bytes(schnorr);
    let ml_hash = tap_leaf(&ml_dsa);
    let schnorr_hash = tap_leaf(&schnorr);
    let slh_hash = tap_leaf(&slh_dsa);
    let falcon_hash = tap_leaf(&falcon);
    let left = TapNodeHash::from_node_hashes(ml_hash.into(), schnorr_hash.into());
    let right = TapNodeHash::from_node_hashes(slh_hash.into(), falcon_hash.into());
    let root = TapNodeHash::from_node_hashes(left, right);
    let mut script_pubkey = vec![OP_2, OP_PUSHBYTES_32];
    script_pubkey.extend_from_slice(&root.to_byte_array());
    Ok(Tree {
        ml_dsa: Leaf {
            script: ml_dsa,
            control: control(&[schnorr_hash.to_byte_array(), right.to_byte_array()]),
        },
        slh_dsa: Leaf {
            script: slh_dsa,
            control: control(&[falcon_hash.to_byte_array(), left.to_byte_array()]),
        },
        falcon: Leaf {
            script: falcon,
            control: control(&[slh_hash.to_byte_array(), left.to_byte_array()]),
        },
        schnorr: Leaf {
            script: schnorr,
            control: control(&[ml_hash.to_byte_array(), right.to_byte_array()]),
        },
        output: TxOut {
            value: Amount::from_sat(P2MR_OUTPUT_SATS),
            script_pubkey: ScriptBuf::from_bytes(script_pubkey),
        },
    })
}

fn bip342_message(tx: &Transaction, prevout: &TxOut, leaf: &ScriptBuf) -> Result<Vec<u8>> {
    let prevouts = Prevouts::All(std::slice::from_ref(prevout));
    let leaf_hash = tap_leaf(leaf);
    let mut message = Vec::new();
    SighashCache::new(tx).taproot_encode_signing_data_to(
        &mut message,
        0,
        &prevouts,
        None,
        Some((leaf_hash, u32::MAX)),
        TapSighashType::Default,
    )?;
    let schnorr = SighashCache::new(tx).taproot_script_spend_signature_hash(
        0,
        &prevouts,
        leaf_hash,
        TapSighashType::Default,
    )?;
    assert_eq!(bitcoin::TapSighash::hash(&message), schnorr);
    Ok(message)
}

fn signed_spend(
    output: &TxOut,
    leaf: &Leaf,
    outpoint: OutPoint,
    key_version: u8,
    dest: &ScriptBuf,
    sign: impl FnOnce(&[u8; 32]) -> Result<Vec<u8>>,
) -> Result<Transaction> {
    let mut tx = raw_spend_to(outpoint, output, SPEND_FEE_SATS, Sequence::MAX, dest);
    let mut message = bip342_message(&tx, output, &leaf.script)?;
    let key_version_at = message.len() - 5;
    message[key_version_at] = key_version;
    let signature = sign(&bitcoin::TapSighash::hash(&message).to_byte_array())?;
    tx.input[0].witness =
        Witness::from_slice(&[signature, leaf.script.to_bytes(), leaf.control.clone()]);
    Ok(tx)
}

fn op_true() -> ScriptBuf {
    ScriptBuf::from_bytes(vec![OP_TRUE])
}

impl P2mrChain {
    fn ml_dsa_spend(&self, vout: u32, dest: &ScriptBuf) -> Result<Transaction> {
        signed_spend(
            &self.tree.output,
            &self.tree.ml_dsa,
            OutPoint::new(self.funded, vout),
            ML_DSA_KEY_VERSION,
            dest,
            |digest| {
                Ok(self
                    .ml_dsa
                    .sign_deterministic(digest, &[])?
                    .encode()
                    .to_vec())
            },
        )
    }

    fn slh_dsa_spend(&self, vout: u32, dest: &ScriptBuf) -> Result<Transaction> {
        signed_spend(
            &self.tree.output,
            &self.tree.slh_dsa,
            OutPoint::new(self.funded, vout),
            SLH_DSA_KEY_VERSION,
            dest,
            |digest| {
                Ok(self
                    .slh_dsa
                    .try_sign_with_context(digest, &[], None)?
                    .to_bytes()
                    .to_vec())
            },
        )
    }

    fn falcon_spend(&mut self, vout: u32, dest: &ScriptBuf) -> Result<Transaction> {
        signed_spend(
            &self.tree.output,
            &self.tree.falcon,
            OutPoint::new(self.funded, vout),
            FALCON_KEY_VERSION,
            dest,
            |digest| {
                let signature = self.falcon.sign(digest);
                assert_eq!(signature.len(), 666);
                Ok(signature)
            },
        )
    }
}

fn node_options(profile: bool) -> SpawnOptions<'static> {
    SpawnOptions {
        binary: Some(Path::new(env!("CARGO_BIN_EXE_bitcoin-rs"))),
        extra_args: if profile { &[PROFILE_FLAG] } else { &[] },
        ..SpawnOptions::default()
    }
}

fn best_hash(process: &mut ProcessNode) -> Result<String> {
    Ok(process
        .rpc("getbestblockhash", &json!([]))?
        .as_str()
        .ok_or(TestError::Missing("best block hash"))?
        .to_owned())
}

fn mine_candidate(
    core: &mut ProcessNode,
    transactions: &[&Transaction],
) -> Result<(String, String)> {
    let hexes: Vec<String> = transactions.iter().map(|tx| tx_hex(tx)).collect();
    let candidate = core.rpc(
        "generateblock",
        &json!([funding_address()?.to_string(), hexes, false]),
    )?;
    let hash = candidate["hash"]
        .as_str()
        .ok_or(TestError::Missing("candidate hash"))?;
    let hex = candidate["hex"]
        .as_str()
        .ok_or(TestError::Missing("candidate hex"))?;
    Ok((hash.to_owned(), hex.to_owned()))
}

fn submit(process: &mut ProcessNode, hex: &str) -> Result<Value> {
    Ok(process.rpc("submitblock", &json!([hex]))?)
}

fn submit_everywhere(nodes: &mut [&mut ProcessNode], hash: &str, hex: &str) -> Result {
    for process in nodes.iter_mut() {
        let reply = submit(process, hex)?;
        assert!(reply.is_null(), "submitblock {hash}: {reply}");
        assert_eq!(best_hash(process)?, hash);
    }
    Ok(())
}

fn p2mr_chain(core: &mut ProcessNode, nodes: &mut [&mut ProcessNode]) -> Result<P2mrChain> {
    for process in nodes.iter_mut() {
        submit_genesis(process)?;
    }
    let mined = core.rpc(
        "generatetoaddress",
        &json!([MATURE_HEIGHT, funding_address()?.to_string()]),
    )?;
    let mined = mined
        .as_array()
        .ok_or(TestError::Missing("generated hashes"))?;
    for hash in mined {
        let hash = hash.as_str().ok_or(TestError::Missing("generated hash"))?;
        let hex = core.rpc("getblock", &json!([hash, 0]))?;
        let hex = hex.as_str().ok_or(TestError::Missing("block hex"))?;
        submit_everywhere(nodes, hash, hex)?;
    }

    let signer =
        ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa44>::from_seed(&ml_dsa::Seed::from([0x42; 32]));
    let slh_signer = SlhDsa::slh_keygen_internal(&[0x51; 16], &[0x52; 16], &[0x53; 16]);
    let falcon_signer = falcon_signing::Falcon512::from_seed([0x35; 32])
        .ok_or(TestError::Missing("generated Falcon-512 signing key"))?;
    assert_eq!(falcon_signer.pubkey.len(), 897);
    let keypair = Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[0x31; 32])?);
    let tree = tree(
        &signer.verifying_key().encode(),
        &AsRef::<slh_dsa::VerifyingKey<slh_dsa::Sha2_128s>>::as_ref(&slh_signer).to_bytes(),
        &falcon_signer.pubkey,
        &keypair.x_only_public_key().0.serialize(),
    )?;

    let (coin, coin_output) = funding_output(&coinbase_at(core, 1)?)?;
    let mut funding = raw_spend_to(
        coin,
        &coin_output,
        0,
        Sequence::MAX,
        &tree.output.script_pubkey,
    );
    funding.output = vec![tree.output.clone(); P2MR_OUTPUTS];
    sign_p2pkh_inputs(&mut funding, std::slice::from_ref(&coin_output))?;
    let funded = funding.compute_txid();
    let (hash, hex) = mine_candidate(core, &[&funding])?;
    submit_everywhere(&mut [&mut *core], &hash, &hex)?;
    submit_everywhere(nodes, &hash, &hex)?;

    let mut chain = P2mrChain {
        ml_dsa: signer,
        slh_dsa: slh_signer,
        falcon: falcon_signer,
        tree,
        funded,
    };
    let ml_dsa_signed = chain.ml_dsa_spend(0, &op_true())?;
    let schnorr_signed = signed_spend(
        &chain.tree.output,
        &chain.tree.schnorr,
        OutPoint::new(funded, 1),
        0,
        &op_true(),
        |digest| {
            Ok(Secp256k1::new()
                .sign_schnorr_no_aux_rand(&Message::from_digest(*digest), &keypair)
                .serialize()
                .to_vec())
        },
    )?;
    let slh_dsa_signed = chain.slh_dsa_spend(3, &op_true())?;
    let falcon_signed = chain.falcon_spend(6, &op_true())?;
    let (valid_hash, hex) = mine_candidate(
        core,
        &[
            &ml_dsa_signed,
            &schnorr_signed,
            &slh_dsa_signed,
            &falcon_signed,
        ],
    )?;
    submit_everywhere(&mut [&mut *core], &valid_hash, &hex)?;
    submit_everywhere(nodes, &valid_hash, &hex)?;
    Ok(chain)
}

fn coin(chain: &P2mrChain, vout: u32) -> Value {
    json!([chain.funded.to_string(), vout])
}

fn forged_block(
    core: &mut ProcessNode,
    signed: &Transaction,
    flip_at: usize,
) -> Result<(String, String)> {
    mine_candidate(core, &[&forge(signed, flip_at)])
}

fn forge(signed: &Transaction, flip_at: usize) -> Transaction {
    let mut forged = signed.clone();
    let mut witness = forged.input[0].witness.to_vec();
    witness[0][flip_at] ^= 0x01;
    forged.input[0].witness = Witness::from_slice(&witness);
    forged
}

// SCR-07, RCV-11
#[cfg(feature = "p2mr-pqsig")]
#[test]
fn core_and_both_profiles_accept_signed_p2mr_blocks_and_only_the_profile_refuses_a_forged_pq_signature()
-> Result {
    let mut core = ProcessNode::spawn(Kind::Core)?;
    let mut enforcing = ProcessNode::spawn_with(Kind::BitcoinRs, &node_options(true))?;
    let mut default = ProcessNode::spawn_with(Kind::BitcoinRs, &node_options(false))?;
    let mut chain = p2mr_chain(&mut core, &mut [&mut enforcing, &mut default])?;
    let valid_hash = best_hash(&mut core)?;
    let (ml_dsa, slh_dsa) = ((2, "ML-DSA-44"), (4, "SLH-DSA-SHA2-128s"));
    let falcon = (7, "Falcon-512");
    let falcon_signed = chain.falcon_spend(falcon.0, &op_true())?;
    use bitcoin_rs_consensus::script::{ScriptErrCode, ScriptError};
    use bitcoin_rs_e2e::differential::{BlockVerdict, block_verdict};

    let forged_signature = BlockVerdict::Rejected(format!(
        "block-script-verify-flag-failed ({})",
        ScriptError::Invalid {
            code: ScriptErrCode::PqSig
        }
    ));

    let refuse = |process: &mut ProcessNode, hex: &str, (vout, scheme): (u32, &str)| -> Result {
        let proposal = process.rpc(
            "getblocktemplate",
            &json!([{"mode": "proposal", "data": hex}]),
        )?;
        assert_eq!(
            block_verdict(&proposal)?,
            forged_signature,
            "the profile must reject a forged {scheme} proposal"
        );
        let reply = submit(process, hex)?;
        assert_eq!(
            block_verdict(&reply)?,
            forged_signature,
            "the profile did not refuse a forged {scheme} signature with PQ_SIG"
        );
        assert_eq!(best_hash(process)?, valid_hash);
        assert!(!process.rpc("gettxout", &coin(&chain, vout))?.is_null());
        Ok(())
    };

    let ml_dsa_signed = chain.ml_dsa_spend(ml_dsa.0, &op_true())?;
    let (forged_hash, forged_hex) = forged_block(&mut core, &ml_dsa_signed, 1_000)?;
    let (_, reforged_hex) = forged_block(&mut core, &ml_dsa_signed, 2_000)?;
    let slh_dsa_signed = chain.slh_dsa_spend(slh_dsa.0, &op_true())?;
    let (_, slh_dsa_forged_hex) = forged_block(&mut core, &slh_dsa_signed, 1_000)?;
    let (_, slh_dsa_reforged_hex) = forged_block(&mut core, &slh_dsa_signed, 2_000)?;
    let (_, falcon_forged_hex) = forged_block(&mut core, &falcon_signed, 111)?;
    let (_, falcon_reforged_hex) = forged_block(&mut core, &falcon_signed, 333)?;
    for (name, process) in [("Core", &mut core), ("default", &mut default)] {
        for hex in [
            &reforged_hex,
            &slh_dsa_forged_hex,
            &slh_dsa_reforged_hex,
            &falcon_forged_hex,
            &falcon_reforged_hex,
        ] {
            let proposal = process.rpc(
                "getblocktemplate",
                &json!([{"mode": "proposal", "data": hex}]),
            )?;
            assert!(proposal.is_null(), "{name} block proposal: {proposal}");
        }
    }
    submit_everywhere(&mut [&mut core, &mut default], &forged_hash, &forged_hex)?;
    assert!(default.rpc("gettxout", &coin(&chain, ml_dsa.0))?.is_null());
    refuse(&mut enforcing, &forged_hex, ml_dsa)?;
    refuse(&mut enforcing, &slh_dsa_forged_hex, slh_dsa)?;
    refuse(&mut enforcing, &falcon_forged_hex, falcon)?;

    let datadir = enforcing.stop_keep_datadir()?;
    let mut enforcing =
        ProcessNode::spawn_in_datadir(Kind::BitcoinRs, &node_options(true), datadir)?;
    assert_eq!(best_hash(&mut enforcing)?, valid_hash);
    refuse(&mut enforcing, &reforged_hex, ml_dsa)?;
    refuse(&mut enforcing, &slh_dsa_reforged_hex, slh_dsa)?;
    refuse(&mut enforcing, &falcon_reforged_hex, falcon)?;

    let mut datadir = enforcing.stop_keep_datadir()?;
    datadir.disable_cleanup(true);
    let kept = datadir.path().to_owned();
    let refused = ProcessNode::spawn_in_datadir(Kind::BitcoinRs, &node_options(false), datadir);
    let datadir = tempfile::tempdir()?;
    std::fs::remove_dir(datadir.path())?;
    std::fs::rename(&kept, datadir.path())?;
    match refused {
        Err(bitcoin_rs_e2e::Error::ChildExit { status, .. }) => assert!(!status.success()),
        Err(other) => return Err(other.into()),
        Ok(_) => panic!("a P2MR experiment datadir opened without the profile"),
    }
    let mut enforcing =
        ProcessNode::spawn_in_datadir(Kind::BitcoinRs, &node_options(true), datadir)?;
    assert_eq!(best_hash(&mut enforcing)?, valid_hash);
    for (vout, _) in [ml_dsa, slh_dsa, falcon] {
        assert!(!enforcing.rpc("gettxout", &coin(&chain, vout))?.is_null());
    }
    Ok(())
}

// POL-07, SCR-07
#[cfg(feature = "p2mr-pqsig")]
#[test]
fn the_profile_admits_and_mines_post_quantum_spends_into_a_block_core_accepts_and_keeps_it_after_restart()
-> Result {
    use bitcoin::consensus::encode::serialize_hex;
    use bitcoin_rs_e2e::helpers::{assemble_block_from_template, mempool_txids};

    const CORE_VERIFY_REJECTED: i64 = -26;

    fn send(process: &mut ProcessNode, tx: &Transaction) -> Result<Value> {
        Ok(process.rpc("sendrawtransaction", &json!([tx_hex(tx)]))?)
    }

    fn refusal(process: &mut ProcessNode, tx: &Transaction) -> Result<(i64, String)> {
        match send(process, tx) {
            Err(TestError::E2e(bitcoin_rs_e2e::Error::Rpc { code, message, .. })) => {
                Ok((code, message))
            }
            Err(other) => Err(other),
            Ok(txid) => panic!("sendrawtransaction admitted {txid}"),
        }
    }

    fn assert_mined(
        process: &mut ProcessNode,
        chain: &P2mrChain,
        spends: &[(u32, &Transaction)],
    ) -> Result {
        assert_eq!(mempool_txids(process)?, Vec::<String>::new());
        for (vout, spend) in spends {
            assert!(
                process
                    .rpc("gettxout", &json!([chain.funded.to_string(), vout]))?
                    .is_null()
            );
            assert!(
                !process
                    .rpc("gettxout", &json!([spend.compute_txid().to_string(), 0]))?
                    .is_null()
            );
        }
        Ok(())
    }

    let mut core = ProcessNode::spawn(Kind::Core)?;
    let mut enforcing = ProcessNode::spawn_with(Kind::BitcoinRs, &node_options(true))?;
    let mut default = ProcessNode::spawn_with(Kind::BitcoinRs, &node_options(false))?;
    let mut chain = p2mr_chain(&mut core, &mut [&mut enforcing, &mut default])?;
    let standard = funding_address()?.script_pubkey();
    let ml_dsa_signed = chain.ml_dsa_spend(4, &standard)?;
    let slh_dsa_signed = chain.slh_dsa_spend(5, &standard)?;
    let falcon_signed = chain.falcon_spend(7, &standard)?;

    let core_refusal = refusal(&mut core, &ml_dsa_signed)?;
    assert_eq!(
        core_refusal,
        (
            CORE_VERIFY_REJECTED,
            "bad-txns-nonstandard-inputs".to_owned()
        )
    );
    assert_eq!(refusal(&mut default, &ml_dsa_signed)?, core_refusal);
    assert_eq!(mempool_txids(&mut default)?, Vec::<String>::new());

    for (vout, spend, flip_at) in [
        (4, &ml_dsa_signed, 1_000),
        (5, &slh_dsa_signed, 1_000),
        (7, &falcon_signed, 111),
    ] {
        assert_eq!(
            refusal(&mut enforcing, &forge(spend, flip_at))?,
            (
                CORE_VERIFY_REJECTED,
                "consensus-verification-failed".to_owned()
            )
        );
        assert_eq!(mempool_txids(&mut enforcing)?, Vec::<String>::new());
        assert!(!enforcing.rpc("gettxout", &coin(&chain, vout))?.is_null());
    }
    let spends = [
        (4, &ml_dsa_signed),
        (5, &slh_dsa_signed),
        (7, &falcon_signed),
    ];
    let mut admitted = Vec::with_capacity(spends.len());
    for (_, spend) in spends {
        let txid = spend.compute_txid().to_string();
        assert_eq!(send(&mut enforcing, spend)?.as_str(), Some(txid.as_str()));
        admitted.push(txid);
    }
    admitted.sort();
    let mut pooled = mempool_txids(&mut enforcing)?;
    pooled.sort();
    assert_eq!(pooled, admitted);

    let template = enforcing.rpc("getblocktemplate", &json!([{"rules": ["segwit"]}]))?;
    let mut selected: Vec<String> = template["transactions"]
        .as_array()
        .ok_or(TestError::Missing("template transactions"))?
        .iter()
        .filter_map(|entry| entry["txid"].as_str().map(str::to_owned))
        .collect();
    selected.sort();
    assert_eq!(selected, admitted);
    let curtime = template["curtime"]
        .as_u64()
        .ok_or(TestError::Missing("template curtime"))?;
    let block = assemble_block_from_template(&template, &standard)?;
    let (hash, hex) = (block.block_hash().to_string(), serialize_hex(&block));
    core.rpc("setmocktime", &json!([curtime]))?;
    submit_everywhere(&mut [&mut enforcing, &mut core, &mut default], &hash, &hex)?;
    assert_mined(&mut core, &chain, &spends)?;
    assert_mined(&mut enforcing, &chain, &spends)?;

    let datadir = enforcing.stop_keep_datadir()?;
    let mut enforcing =
        ProcessNode::spawn_in_datadir(Kind::BitcoinRs, &node_options(true), datadir)?;
    assert_eq!(best_hash(&mut enforcing)?, hash);
    assert_mined(&mut enforcing, &chain, &spends)?;
    Ok(())
}

// MPL-04, POL-07, SCR-07
#[cfg(feature = "p2mr-pqsig")]
#[test]
fn peer_admission_keeps_the_valid_witness_after_a_changed_p2mr_signature() -> Result {
    use std::time::Duration;

    use bitcoin_rs_consensus::primitives::unix_time_secs;
    use bitcoin_rs_e2e::helpers::{mempool_txids, wait_for_mempool_tx};
    use bitcoin_rs_e2e::process_peer::ProcessPeer;

    let mut core = ProcessNode::spawn(Kind::Core)?;
    let mut node = ProcessNode::spawn_with(Kind::BitcoinRs, &node_options(true))?;
    core.rpc("setmocktime", &json!([unix_time_secs()]))?;
    let mut chain = p2mr_chain(&mut core, &mut [&mut node])?;
    assert_eq!(
        node.rpc("getblockchaininfo", &json!([]))?["initialblockdownload"],
        json!(false)
    );
    assert!(mempool_txids(&mut node)?.is_empty());

    let dest = funding_address()?.script_pubkey();
    let spends = [
        (chain.ml_dsa_spend(4, &dest)?, 1_000),
        (chain.slh_dsa_spend(5, &dest)?, 1_000),
        (chain.falcon_spend(7, &dest)?, 111),
    ];
    let mut peer = ProcessPeer::connect(&node)?;
    for (spend, offset) in &spends {
        let changed = forge(spend, *offset);
        assert_eq!(changed.compute_txid(), spend.compute_txid());
        assert_ne!(changed.compute_wtxid(), spend.compute_wtxid());
        peer.send_transaction(&changed)?;
    }

    let marker = chain.ml_dsa_spend(2, &dest)?;
    let marker_id = marker.compute_txid().to_string();
    peer.send_transaction(&marker)?;
    wait_for_mempool_tx(&mut node, &marker_id, Duration::from_secs(10))?;
    assert_eq!(mempool_txids(&mut node)?, [marker_id]);

    for (spend, _) in spends {
        let txid = spend.compute_txid().to_string();
        peer.send_transaction(&spend)?;
        wait_for_mempool_tx(&mut node, &txid, Duration::from_secs(10))?;
        let raw = node.rpc("getrawtransaction", &json!([txid, false]))?;
        let expected = tx_hex(&spend);
        assert!(raw.as_str() == Some(&expected), "wrong witness for {txid}");
    }
    Ok(())
}

// SCR-07
#[cfg(not(feature = "p2mr-pqsig"))]
#[test]
fn the_default_build_accepts_the_p2mr_blocks_core_accepts_including_a_forged_pq_signature() -> Result
{
    let mut core = ProcessNode::spawn(Kind::Core)?;
    let mut node = ProcessNode::spawn_with(Kind::BitcoinRs, &node_options(false))?;
    let mut chain = p2mr_chain(&mut core, &mut [&mut node])?;
    for (vout, signed, flip_at) in [
        (2, chain.ml_dsa_spend(2, &op_true())?, 1_000),
        (4, chain.slh_dsa_spend(4, &op_true())?, 1_000),
        (7, chain.falcon_spend(7, &op_true())?, 111),
    ] {
        let (forged_hash, forged_hex) = forged_block(&mut core, &signed, flip_at)?;
        submit_everywhere(&mut [&mut core, &mut node], &forged_hash, &forged_hex)?;
        assert!(node.rpc("gettxout", &coin(&chain, vout))?.is_null());
    }
    Ok(())
}

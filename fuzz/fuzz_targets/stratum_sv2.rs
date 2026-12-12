#![no_main]

use bitcoin_rs_wire::mining::CoinbaseBudget;
use bitcoin_rs_wire::mining::pool::stratum::sv2::{Frame, ProtocolSession, ServerConfig};
use bitcoin_rs_wire::mining::pool::{
    BIP320_VERSION_MASK, ExtranonceLayout, JobBook, JobBookConfig, ShareTarget,
};
use libfuzzer_sys::arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;

const FRAME_LIMIT: usize = 8 * 1024;
const MESSAGE_TYPE_SETUP_CONNECTION: u8 = 0;

fn valid_setup_connection() -> Frame {
    let mut payload = vec![0];
    payload.extend_from_slice(&2_u16.to_le_bytes());
    payload.extend_from_slice(&2_u16.to_le_bytes());
    payload.extend_from_slice(&0_u32.to_le_bytes());
    payload.push(0);
    payload.extend_from_slice(&0_u16.to_le_bytes());
    payload.extend_from_slice(&[0, 0, 0, 0]);
    Frame {
        extension_type: 0,
        msg_type: MESSAGE_TYPE_SETUP_CONNECTION,
        channel_msg: false,
        payload,
    }
}

fn book() -> Option<JobBook> {
    JobBook::new(JobBookConfig {
        budget: CoinbaseBudget {
            additional_size: 200,
            additional_sigops: 100,
        },
        extranonce: ExtranonceLayout::new(4, 4),
        coinbase_tag: b"/pool/".to_vec(),
        version_mask: BIP320_VERSION_MASK,
        ntime_forward_secs: 600,
        max_jobs: 8,
        max_sessions: 16,
        max_shares_per_job: 64,
    })
    .ok()
}

fuzz_target!(|data: &[u8]| {
    let Some(mut session_book) = book() else {
        return;
    };
    let Ok(target) = ShareTarget::from_pool_difficulty(1) else {
        return;
    };
    let Ok(mut session) = ProtocolSession::new(ServerConfig::new(target), &session_book) else {
        return;
    };
    assert!(
        session
            .handle(&mut session_book, valid_setup_connection())
            .is_ok(),
        "the fixed setup frame must be accepted"
    );
    assert!(
        session.is_open(),
        "the fixed setup frame must open the session"
    );
    let mut u = Unstructured::new(data);
    for _ in 0..8 {
        let Ok(extension_type) = u.arbitrary::<u16>() else {
            break;
        };
        let Ok(msg_type) = u.arbitrary::<u8>() else {
            break;
        };
        let Ok(channel_msg) = u.arbitrary::<bool>() else {
            break;
        };
        let Ok(len) = u.arbitrary::<u16>() else {
            break;
        };
        let len = usize::from(len) % FRAME_LIMIT;
        let Ok(payload) = u.bytes(len) else {
            break;
        };
        let _ = session.handle(
            &mut session_book,
            Frame {
                extension_type,
                msg_type,
                channel_msg,
                payload: payload.to_vec(),
            },
        );
        if session.is_closing() {
            break;
        }
    }
});

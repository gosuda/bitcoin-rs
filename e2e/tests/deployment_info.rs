use bitcoin_rs_e2e::differential::{compare_reply, mine_common_chain};
use bitcoin_rs_e2e::{Kind, ProcessNode, Result, SpawnOptions};
use sonic_rs::{JsonValueTrait as _, json};

// FLG-01, FLG-02
#[test]
fn deployment_info_historical_rpc_rest_and_native_deviations() -> Result<()> {
    let mut core = ProcessNode::spawn_with(
        Kind::Core,
        &SpawnOptions {
            extra_args: &["-rest=1"],
            ..SpawnOptions::default()
        },
    )?;
    let mut node = ProcessNode::spawn_with(
        Kind::BitcoinRs,
        &SpawnOptions {
            extra_args: &["--rest=true"],
            ..SpawnOptions::default()
        },
    )?;
    for _ in 0..5 {
        mine_common_chain(&mut core, &mut node, 100)?;
    }
    for height in [0, 1, 2, 430, 431, 432, 498, 499, 500] {
        let hash = core.rpc("getblockhash", &json!([height]))?;
        let reference = core.rpc("getdeploymentinfo", &json!([hash]))?;
        let native = node.rpc("getdeploymentinfo", &json!([hash]))?;
        assert_eq!(native["hash"], reference["hash"]);
        assert_eq!(native["height"], reference["height"]);
        for name in ["bip34", "bip66", "bip65", "csv", "segwit"] {
            for field in ["type", "height", "active"] {
                assert_eq!(
                    native["deployments"][name][field], reference["deployments"][name][field],
                    "{name}.{field} at height {height}"
                );
            }
        }
        for field in ["height", "active"] {
            assert_eq!(
                native["deployments"]["taproot"][field],
                reference["deployments"]["taproot"][field],
                "taproot.{field} at height {height}"
            );
        }
        assert_eq!(
            native["script_flags"], reference["script_flags"],
            "height {height}"
        );
        assert_eq!(native["deployments"]["taproot"]["type"], "buried");
        assert_eq!(reference["deployments"]["taproot"]["type"], "bip9");
        assert!(native["deployments"].get("testdummy").is_none());
        assert!(reference["deployments"].get("testdummy").is_some());
        for process in [&mut core, &mut node] {
            let rpc = process.rpc("getdeploymentinfo", &json!({"blockhash": hash}))?;
            let text = hash
                .as_str()
                .ok_or_else(|| bitcoin_rs_e2e::Error::Assertion("hash was not string".into()))?;
            compare_reply(
                "args prefix",
                &rpc,
                &process.rpc("getdeploymentinfo", &json!({"args": [hash]}))?,
            )?;
            let rest = process.http_get(&format!("/rest/deploymentinfo/{text}.json"))?;
            assert_eq!(rest.status, 200);
            compare_reply("explicit historical RPC/REST", &rpc, &rest.json()?)?;
            assert!(!sonic_rs::to_string(&rpc)?.contains("null"));
        }
    }
    for process in [&mut core, &mut node] {
        let rpc = process.rpc("getdeploymentinfo", &json!([]))?;
        compare_reply(
            "default RPC/REST",
            &rpc,
            &process.http_get("/rest/deploymentinfo.json")?.json()?,
        )?;
        compare_reply(
            "null default",
            &rpc,
            &process.rpc("getdeploymentinfo", &json!([null]))?,
        )?;
    }
    check_errors(&mut core, &mut node)?;
    node.stop()?;
    core.stop()
}

fn check_errors(core: &mut ProcessNode, node: &mut ProcessNode) -> Result<()> {
    for params in [
        json!(["bad"]),
        json!(["00".repeat(32)]),
        json!([4]),
        json!({"wrong": 1}),
        json!({"args": [null], "blockhash": null}),
    ] {
        let request =
            json!({"jsonrpc": "2.0", "id": 1, "method": "getdeploymentinfo", "params": params});
        let reference = core.rpc_raw(&request)?;
        let native = node.rpc_raw(&request)?;
        compare_reply(
            "deployment parameter error",
            &reference["error"],
            &native["error"],
        )?;
    }
    for path in [
        "/rest/deploymentinfo/bad.json".to_owned(),
        format!("/rest/deploymentinfo/{}.json", "00".repeat(32)),
        "/rest/deploymentinfo.bin".to_owned(),
    ] {
        let reference = core.http_get(&path)?;
        let native = node.http_get(&path)?;
        assert_eq!(reference.status, native.status);
    }
    Ok(())
}

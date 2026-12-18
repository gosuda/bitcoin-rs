use alloc::sync::Arc;

use sonic_rs::{JsonContainerTrait as _, JsonValueTrait as _, Value};

use crate::context::{Context, LoggingError};
use crate::convert::typed_to_sonic;
use crate::error::RpcError;

fn categories<'a>(params: &'a Value, index: usize, label: &str) -> Result<Vec<&'a str>, RpcError> {
    let Some(value) = params.get(index).filter(|value| !value.is_null()) else {
        return Ok(Vec::new());
    };
    let names = value
        .as_array()
        .ok_or_else(|| super::wrong_type(index + 1, label, value, "array"))?;
    let mut categories = Vec::with_capacity(names.len());
    for name in names {
        categories.push(
            name.as_str()
                .ok_or_else(|| super::wrong_type_plain(name, "string"))?,
        );
    }
    Ok(categories)
}

pub(crate) fn logging(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    super::ensure_at_most_params(params, 2)?;
    let include = categories(params, 0, "include")?;
    let exclude = categories(params, 1, "exclude")?;
    let flags = ctx
        .logging_control
        .as_ref()
        .ok_or(LoggingError::Unavailable)
        .and_then(|control| control.logging(&include, &exclude))
        .map_err(|error| match error {
            LoggingError::UnknownCategory(_) => RpcError::InvalidParameter(error.to_string()),
            LoggingError::Unavailable => RpcError::MethodDisabled("logging is unavailable"),
        })?;
    typed_to_sonic(&flags)
}

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;
    use std::collections::BTreeMap;

    use parking_lot::Mutex;
    use sonic_rs::json;

    use crate::context::{Context, LoggingControl, LoggingError};
    use crate::error::RpcError;
    use crate::handlers::Handler;

    #[derive(Default)]
    struct TestLogging(Mutex<[bool; 2]>);

    impl LoggingControl for TestLogging {
        fn logging(
            &self,
            include: &[&str],
            exclude: &[&str],
        ) -> Result<BTreeMap<&'static str, bool>, LoggingError> {
            let mut flags = self.0.lock();
            let [mut net, mut rpc] = *flags;
            for (names, enabled) in [(include, true), (exclude, false)] {
                for &name in names {
                    match name {
                        "net" => net = enabled,
                        "rpc" => rpc = enabled,
                        _ => return Err(LoggingError::UnknownCategory(name.to_owned())),
                    }
                }
            }
            *flags = [net, rpc];
            Ok(BTreeMap::from([("net", net), ("rpc", rpc)]))
        }
    }

    fn handler() -> Handler {
        let ctx = Context::new().with_logging_control(Arc::new(TestLogging::default()));
        Handler::new(Arc::new(ctx))
    }

    #[test]
    fn logging_queries_preserve_the_flags_after_exclusions() -> Result<(), RpcError> {
        let handler = handler();
        let rpc_only = json!({"net": false, "rpc": true});
        assert_eq!(
            handler.dispatch("logging", &json!([["net", "rpc"], ["net"]]))?,
            rpc_only
        );
        for params in [json!([]), json!({}), json!(null), json!([null, []])] {
            assert_eq!(handler.dispatch("logging", &params)?, rpc_only);
        }
        assert_eq!(
            handler.dispatch("logging", &json!({"include": ["net"]}))?,
            json!({"net": true, "rpc": true})
        );
        assert_eq!(
            handler.dispatch("logging", &json!({"exclude": ["rpc"]}))?,
            json!({"net": true, "rpc": false})
        );
        Ok(())
    }

    #[test]
    fn logging_rejects_malformed_lists_without_applying_a_valid_prefix() -> Result<(), RpcError> {
        let handler = handler();
        for params in [
            json!({"include": "net"}),
            json!([["net"], "rpc"]),
            json!([["net", null]]),
            json!([["net"], ["rpc", false]]),
        ] {
            assert!(matches!(
                handler.dispatch("logging", &params),
                Err(RpcError::InvalidType(_))
            ));
        }
        assert!(matches!(
            handler.dispatch("logging", &json!([["net"], [], []])),
            Err(RpcError::Misc(_))
        ));
        assert!(matches!(
            handler.dispatch("logging", &json!([["net"], ["unknown"]])),
            Err(RpcError::InvalidParameter(_))
        ));
        assert_eq!(
            handler.dispatch("logging", &json!([]))?,
            json!({"net": false, "rpc": false})
        );
        Ok(())
    }

    #[test]
    fn logging_without_a_controller_never_reports_synthetic_flags() {
        let handler = Handler::new(Arc::new(Context::new()));
        for params in [json!([]), json!([["net"]])] {
            assert!(matches!(
                handler.dispatch("logging", &params),
                Err(RpcError::MethodDisabled(_))
            ));
        }
    }
}

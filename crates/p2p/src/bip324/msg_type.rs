use bitcoin::p2p::message::CommandString;
#[cfg(test)]
use bytes::Bytes;

use crate::aliases::{ReceiveAliases, Set324Alias};
use crate::wire::read_command;

const SHORT_IDS: [&str; 38] = [
    "",
    "addr",
    "block",
    "blocktxn",
    "cmpctblock",
    "feefilter",
    "filteradd",
    "filterclear",
    "filterload",
    "getblocks",
    "getblocktxn",
    "getdata",
    "getheaders",
    "headers",
    "inv",
    "mempool",
    "merkleblock",
    "notfound",
    "ping",
    "pong",
    "sendcmpct",
    "tx",
    "getcfilters",
    "cfilter",
    "getcfheaders",
    "cfheaders",
    "getcfcheckpt",
    "cfcheckpt",
    "addrv2",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    "",
    crate::feature::FEATURE_COMMAND,
];

const LONG_FORM: u8 = 0;

const COMMAND_LEN: usize = 12;

pub(crate) fn encode(
    command: &CommandString,
    payload: &[u8],
    aliases: Option<&Set324Alias>,
) -> Vec<u8> {
    let name = command.as_ref();
    let fixed = SHORT_IDS
        .iter()
        .skip(1)
        .position(|known| !known.is_empty() && *known == name)
        .and_then(|index| u8::try_from(index + 1).ok());
    let short_id = match aliases {
        Some(aliases) => aliases.id_for(name, fixed),
        None => fixed,
    };
    let prefix = if short_id.is_some() {
        1
    } else {
        1 + COMMAND_LEN
    };
    let mut contents = Vec::with_capacity(prefix + payload.len());
    if let Some(id) = short_id {
        contents.push(id);
    } else {
        let mut field = [0u8; COMMAND_LEN];
        let len = name.len().min(COMMAND_LEN);
        field[..len].copy_from_slice(&name.as_bytes()[..len]);
        contents.push(LONG_FORM);
        contents.extend_from_slice(&field);
    }
    contents.extend_from_slice(payload);
    contents
}

pub(crate) fn split<'a>(
    contents: &'a [u8],
    aliases: Option<&ReceiveAliases>,
) -> Option<(&'a str, usize)> {
    let first = *contents.first()?;
    if first == LONG_FORM {
        let field = contents.get(1..=COMMAND_LEN)?;
        let command = read_command(field)
            .ok()
            .filter(|command| !command.is_empty())?;
        Some((command, 1 + COMMAND_LEN))
    } else if let Some(command) = aliases.and_then(|table| table.resolve(first)) {
        Some((command, 1))
    } else {
        let command = SHORT_IDS
            .get(usize::from(first))
            .copied()
            .filter(|command| !command.is_empty())?;
        Some((command, 1))
    }
}

#[cfg(test)]
fn decode(contents: &Bytes) -> Option<(String, Bytes)> {
    let (command, offset) = split(contents, None)?;
    Some((command.to_owned(), contents.slice(offset..)))
}

#[cfg(test)]
mod tests {
    use bitcoin::p2p::message::CommandString;
    use bytes::Bytes;

    use super::{COMMAND_LEN, LONG_FORM, SHORT_IDS, decode, encode, split};
    use crate::aliases::{AliasError, ReceiveAliases, Set324Alias};

    fn command(name: &str) -> CommandString {
        name.parse()
            .unwrap_or_else(|_| panic!("valid command {name}"))
    }

    // P2P-01, P2P-11
    #[test]
    fn bip333_send_ids_resolve_to_the_same_command_in_the_peer_table() -> Result<(), AliasError> {
        for update in [
            b"\x02\x12pong\0\0\0\0\0\0\0\0\x13ping\0\0\0\0\0\0\0\0".as_slice(),
            b"\x03\x26ancpkginfo\0\0\x26staletip\0\0\0\0\x02unknown\0\0\0\0\0",
        ] {
            let aliases = Set324Alias::decode(&Bytes::from_static(update))?;
            let mut table = ReceiveAliases::new();
            table.apply(&aliases);
            for &name in crate::compat::COMMANDS {
                let contents = encode(&command(name), b"x", Some(&aliases));
                assert_eq!(
                    split(&contents, Some(&table)).map(|(decoded, _)| decoded),
                    Some(name)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn every_assigned_command_uses_its_one_byte_id() {
        for (id, name) in SHORT_IDS.iter().enumerate().skip(1) {
            if name.is_empty() {
                continue;
            }
            let contents = encode(&command(name), b"payload", None);
            assert_eq!(usize::from(contents[0]), id, "{name}");
            assert_eq!(&contents[1..], b"payload");
            let decoded = decode(&Bytes::from(contents));
            assert_eq!(
                decoded,
                Some(((*name).to_owned(), Bytes::from_static(b"payload")))
            );
        }
    }

    #[test]
    fn undefined_sparse_ids_yield_none() {
        for id in 29..=36 {
            assert_eq!(decode(&Bytes::from(vec![id, 1, 2])), None, "sparse id {id}");
        }
    }

    #[test]
    fn feature_short_id_37_maps_correctly() {
        let contents = encode(&command("feature"), b"payload", None);
        assert_eq!(contents[0], 37);
        assert_eq!(&contents[1..], b"payload");
        let decoded = decode(&Bytes::from(contents));
        assert_eq!(
            decoded,
            Some(("feature".to_owned(), Bytes::from_static(b"payload")))
        );

        let mut long = vec![LONG_FORM];
        long.extend_from_slice(b"feature\0\0\0\0\0");
        long.extend_from_slice(b"payload");
        assert_eq!(
            decode(&Bytes::from(long)),
            Some(("feature".to_owned(), Bytes::from_static(b"payload")))
        );
    }

    #[test]
    fn unassigned_commands_use_the_long_form() {
        for name in [
            "version",
            "verack",
            "wtxidrelay",
            "sendaddrv2",
            "sendheaders",
        ] {
            let contents = encode(&command(name), b"x", None);
            assert_eq!(contents[0], LONG_FORM);
            assert_eq!(contents.len(), 1 + COMMAND_LEN + 1);
            assert_eq!(
                decode(&Bytes::from(contents)),
                Some((name.to_owned(), Bytes::from_static(b"x")))
            );
        }
    }

    #[test]
    fn assigned_commands_decode_from_either_encoding() {
        let mut long = vec![LONG_FORM];
        long.extend_from_slice(b"ping\0\0\0\0\0\0\0\0");
        long.extend_from_slice(&7u64.to_le_bytes());
        let short = encode(&command("ping"), &7u64.to_le_bytes(), None);
        assert_eq!(decode(&Bytes::from(long)), decode(&Bytes::from(short)));
    }

    #[test]
    fn empty_undefined_and_malformed_types_are_dropped() {
        assert_eq!(decode(&Bytes::new()), None);
        for id in 29..=36 {
            assert_eq!(decode(&Bytes::from(vec![id, 1, 2])), None, "sparse id {id}");
        }
        for id in u8::try_from(SHORT_IDS.len()).unwrap_or(u8::MAX)..=u8::MAX {
            assert_eq!(decode(&Bytes::from(vec![id, 1, 2])), None, "id {id}");
        }
        assert_eq!(decode(&Bytes::from_static(b"\0ping")), None);
        assert_eq!(decode(&Bytes::from_static(b"\0ping\0\0\0\0\0\0\0x")), None);
        assert_eq!(decode(&Bytes::from(vec![0u8; 1 + COMMAND_LEN + 4])), None);
    }
}

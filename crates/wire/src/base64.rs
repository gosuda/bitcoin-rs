const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub(crate) fn decode(input: &str) -> Result<Vec<u8>, ()> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err(());
    }

    let chunk_count = bytes.len() / 4;
    let mut out = Vec::with_capacity(chunk_count * 3);
    for (index, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let last = index + 1 == chunk_count;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        if chunk[0] == b'='
            || chunk[1] == b'='
            || pad2 && !pad3
            || pad3 && !last
            || (pad2 && value(chunk[1]).is_some_and(|b| b & 0b0000_1111 != 0))
            || (pad3 && !pad2 && value(chunk[2]).is_some_and(|c| c & 0b0000_0011 != 0))
        {
            return Err(());
        }

        let Some(a) = value(chunk[0]) else {
            return Err(());
        };
        let Some(b) = value(chunk[1]) else {
            return Err(());
        };
        let c = if pad2 {
            0
        } else {
            let Some(value) = value(chunk[2]) else {
                return Err(());
            };
            value
        };
        let d = if pad3 {
            0
        } else {
            let Some(value) = value(chunk[3]) else {
                return Err(());
            };
            value
        };

        out.push((a << 2) | (b >> 4));
        if !pad2 {
            out.push((b << 4) | (c >> 2));
        }
        if !pad3 {
            out.push((c << 6) | d);
        }
    }

    Ok(out)
}

const fn value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

pub(crate) fn encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);

        out.push(char::from(ALPHABET[usize::from(b0 >> 2)]));
        out.push(char::from(
            ALPHABET[usize::from(((b0 & 0b0000_0011) << 4) | (b1 >> 4))],
        ));
        if chunk.len() > 1 {
            out.push(char::from(
                ALPHABET[usize::from(((b1 & 0b0000_1111) << 2) | (b2 >> 6))],
            ));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(ALPHABET[usize::from(b2 & 0b0011_1111)]));
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{decode, encode};

    #[test]
    fn round_trip_preserves_bytes() {
        for input in [
            &b"f"[..],
            b"fo",
            b"foo",
            b"foob",
            b"fooba",
            b"foobar",
            &[0_u8, 255, 7, 128, 1][..],
        ] {
            assert_eq!(decode(&encode(input)), Ok(input.to_vec()));
        }
    }

    #[rustfmt::skip]
    #[test]
    fn verificable_generalized_round_trip_preserves_bytes() {
        const _: &::std::primitive::str = "verificable generalize v2 write round_trip_preserves_bytes";
        for __verificable_input in (u8::MIN..=u8::MAX).map(|n| (n,)) {
            ::std::panic::catch_unwind(|| {
                let __verificable_seeds: &[&[::std::primitive::u8]] = &[
                    &[102],
                    &[102, 111],
                    &[102, 111, 111],
                    &[102, 111, 111, 98],
                    &[102, 111, 111, 98, 97],
                    &[102, 111, 111, 98, 97, 114],
                    &[0, 255, 7, 128, 1],
                ];
                for &__verificable_seed in __verificable_seeds {
                    for __verificable_index in 0..__verificable_seed.len() {
                        let mut __verificable_bytes = __verificable_seed.to_vec();
                        __verificable_bytes[__verificable_index] = __verificable_input.0;
                        let __verificable_slice = __verificable_bytes.as_slice();
                        ::std::assert_eq!(
                            decode(&encode(__verificable_slice)),
                            ::std::result::Result::Ok(__verificable_slice.to_vec()),
                            "bytes={:?} index={}", __verificable_slice, __verificable_index,
                        );
                    }
                }
            }).unwrap_or_else(|_| ::std::panic!("generalize verificable_generalized_round_trip_preserves_bytes seed=0 input={:?}", __verificable_input));
        }
        ::std::println!("verificable generalize passed: verificable_generalized_round_trip_preserves_bytes");
    }

    #[test]
    fn rfc4648_vectors_decode() {
        assert_eq!(decode("Zm8="), Ok(b"fo".to_vec()));
        assert_eq!(decode("Zm9v"), Ok(b"foo".to_vec()));
        assert_eq!(decode("Zm9vYmE="), Ok(b"fooba".to_vec()));
    }

    #[test]
    fn rejects_noncanonical_pad_bits_and_incomplete_padding() {
        for encoded in ["Zg=A", "Zh==", "Zm9="] {
            assert_eq!(decode(encoded), Err(()), "{encoded}");
        }
    }

    #[test]
    fn rejects_empty_unpadded_and_misplaced_padding() {
        assert!(decode("").is_err());
        assert!(decode("Zg").is_err());
        assert!(decode("Z==g").is_err());
        assert!(decode("Zg==Zg==").is_err());
        assert_eq!(decode("Zg=="), Ok(b"f".to_vec()));
    }

    const RFC4648_ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    #[test]
    fn standard_alphabet_in_each_quartet_position() -> Result<(), std::str::Utf8Error> {
        for (value, &symbol) in (0_u32..).zip(RFC4648_ALPHABET) {
            for (position, shift) in [18, 12, 6, 0].into_iter().enumerate() {
                let [_, a, b, c] = (value << shift).to_be_bytes();
                let mut quartet = *b"AAAA";
                quartet[position] = symbol;
                let text = str::from_utf8(&quartet)?;
                assert_eq!(encode(&[a, b, c]), text);
                assert_eq!(decode(text), Ok(vec![a, b, c]), "{text}");
            }
        }
        Ok(())
    }

    #[test]
    fn rfc4648_prefixes_pad_only_the_final_group() {
        let tails = ["", "Zg==", "Zm8=", "Zm9v", "Zm9vYg==", "Zm9vYmE="];
        let bytes = b"foobar".repeat(64);
        assert_eq!(encode(&[]), "");
        for len in 1..=bytes.len() {
            let mut text = "Zm9vYmFy".repeat(len / 6);
            text.push_str(tails[len % 6]);
            assert_eq!(encode(&bytes[..len]), text, "length {len}");
            assert_eq!(decode(&text).as_deref(), Ok(&bytes[..len]), "length {len}");
        }
    }

    #[test]
    fn decoding_requires_nonempty_complete_quartets() {
        let text = "AAAA".repeat(64);
        for len in 0..=text.len() {
            let expected = if len > 0 && len.is_multiple_of(4) {
                Ok(vec![0; len / 4 * 3])
            } else {
                Err(())
            };
            assert_eq!(decode(&text[..len]), expected, "length {len}");
        }
    }

    #[test]
    fn only_zero_pad_bits_are_canonical() {
        for (value, &symbol) in (0_u8..).zip(RFC4648_ALPHABET) {
            let digit = char::from(symbol);
            let one = format!("Zm9vA{digit}==");
            let two = format!("Zm9vAA{digit}=");
            let one_byte = value
                .is_multiple_of(16)
                .then(|| vec![b'f', b'o', b'o', value / 16]);
            let two_bytes = value
                .is_multiple_of(4)
                .then(|| vec![b'f', b'o', b'o', 0, value / 4]);
            assert_eq!(decode(&one), one_byte.ok_or(()), "{one}");
            assert_eq!(decode(&two), two_bytes.ok_or(()), "{two}");
        }
    }

    #[test]
    fn padding_is_valid_only_as_a_final_suffix() {
        for mask in 0..16 {
            let quartet: String = (0..4)
                .map(|bit| if mask & (1 << bit) == 0 { 'A' } else { '=' })
                .collect();
            let expected = match quartet.as_str() {
                "AAAA" => Ok(vec![0; 3]),
                "AAA=" => Ok(vec![0; 2]),
                "AA==" => Ok(vec![0]),
                _ => Err(()),
            };
            assert_eq!(decode(&quartet), expected, "{quartet}");
            if mask != 0 {
                assert_eq!(decode(&format!("{quartet}Zm9v")), Err(()), "{quartet}");
            }
        }
    }

    #[test]
    fn invalid_characters_reject_the_whole_input() -> Result<(), std::str::Utf8Error> {
        for byte in 0..=127_u8 {
            if RFC4648_ALPHABET.contains(&byte) || byte == b'=' {
                continue;
            }
            for position in 4..8 {
                for mut input in [*b"Zm9vAAAA", *b"Zm9vAAA=", *b"Zm9vAA=="] {
                    input[position] = byte;
                    let text = str::from_utf8(&input)?;
                    assert_eq!(decode(text), Err(()), "{text:?}");
                }
            }
        }
        for text in ["éAA", "AéA", "AAé"] {
            assert_eq!(decode(text), Err(()), "{text}");
        }
        Ok(())
    }
}

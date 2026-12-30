pub(crate) fn parse_ascii_decimal<T: core::str::FromStr>(text: &str) -> Option<T> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::parse_ascii_decimal;

    #[test]
    fn parse_ascii_decimal_accepts_only_nonempty_ascii_digits() {
        assert_eq!(parse_ascii_decimal::<u32>("0"), Some(0));
        assert_eq!(parse_ascii_decimal::<u32>("007"), Some(7));
        assert_eq!(
            parse_ascii_decimal::<u64>("18446744073709551615"),
            Some(u64::MAX)
        );
        assert_eq!(parse_ascii_decimal::<u32>(""), None);
        assert_eq!(parse_ascii_decimal::<u32>("+1"), None);
        assert_eq!(parse_ascii_decimal::<u32>("-1"), None);
        assert_eq!(parse_ascii_decimal::<u32>(" 1"), None);
        assert_eq!(parse_ascii_decimal::<u32>("1 "), None);
        assert_eq!(parse_ascii_decimal::<u32>("1a"), None);
        assert_eq!(parse_ascii_decimal::<u32>("١"), None);
        assert_eq!(parse_ascii_decimal::<u32>("18446744073709551616"), None);
    }

    #[test]
    fn leading_zeros_preserve_integer_range_checks() {
        for limit in [u128::from(u32::MAX), u128::from(u64::MAX)] {
            for value in [limit - 1, limit, limit + 1] {
                for text in [value.to_string(), format!("{value:032}")] {
                    assert_eq!(
                        parse_ascii_decimal::<u32>(&text),
                        u32::try_from(value).ok(),
                        "{text}"
                    );
                    assert_eq!(
                        parse_ascii_decimal::<u64>(&text),
                        u64::try_from(value).ok(),
                        "{text}"
                    );
                    assert_eq!(
                        parse_ascii_decimal::<usize>(&text),
                        usize::try_from(value).ok(),
                        "{text}"
                    );
                }
            }
        }
    }

    #[test]
    fn every_decimal_position_requires_an_ascii_digit() -> Result<(), std::str::Utf8Error> {
        for byte in 0..=127_u8 {
            for (index, place) in [100, 10, 1].into_iter().enumerate() {
                let mut bytes = *b"000";
                bytes[index] = byte;
                let text = str::from_utf8(&bytes)?;
                let expected = char::from(byte).to_digit(10).map(|digit| digit * place);
                assert_eq!(parse_ascii_decimal::<u32>(text), expected, "{text:?}");
            }
        }
        Ok(())
    }
}

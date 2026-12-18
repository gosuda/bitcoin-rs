use std::fmt;

use zeroize::Zeroizing;

pub struct AuthorityKeypair {
    pub(super) public: [u8; 32],
    pub(super) secret: Zeroizing<[u8; 32]>,
}

impl AuthorityKeypair {
    #[must_use]
    pub fn from_bytes(public: [u8; 32], secret: Zeroizing<[u8; 32]>) -> Self {
        Self { public, secret }
    }

    #[must_use]
    pub fn public(&self) -> &[u8; 32] {
        &self.public
    }
}

impl fmt::Debug for AuthorityKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorityKeypair")
            .field("public", &self.public)
            .field("secret", &"<redacted>")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::{AuthorityKeypair, Zeroizing};

    // POOL-04
    #[test]
    fn debug_output_is_independent_of_the_secret() {
        let first = AuthorityKeypair::from_bytes([0x11; 32], Zeroizing::new([0x22; 32]));
        let second = AuthorityKeypair::from_bytes([0x11; 32], Zeroizing::new([0x99; 32]));
        assert!(first.secret != second.secret);
        let output = format!("{first:?}");
        assert!(output == format!("{second:?}"));
        assert!(output.contains("<redacted>"));
        assert!(!output.contains(&"22".repeat(32)));
    }
}

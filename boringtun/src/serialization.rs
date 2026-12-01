use crate::noise::publickey::PublicKey;

pub(crate) struct PrivateKeyBytes(pub [u8; 32]);

impl std::str::FromStr for PrivateKeyBytes {
    type Err = &'static str;

    /// Can parse a secret key from a hex or base64 encoded string.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut internal = [0u8; 32];

        match s.len() {
            64 => {
                // Try to parse as hex
                for i in 0..32 {
                    internal[i] = u8::from_str_radix(&s[i * 2..=i * 2 + 1], 16)
                        .map_err(|_| "Illegal character in key")?;
                }
            }
            43 | 44 => {
                // Try to parse as base64
                if let Ok(decoded_key) = base64::decode(s) {
                    if decoded_key.len() == internal.len() {
                        internal[..].copy_from_slice(&decoded_key);
                    } else {
                        return Err("Illegal character in key");
                    }
                }
            }
            _ => return Err("Illegal key size"),
        }

        Ok(PrivateKeyBytes(internal))
    }
}

/// A configured public key, of whatever length its suite uses.
///
/// This parsed exactly 65 bytes, 130 hex characters or 87 to 88 of base64, and
/// answered "Illegal key size" to anything else. That was right while every
/// suite a build could serve was on P-256, and it made a 32 byte X25519 peer
/// impossible to configure at all.
///
/// The length now comes from the string. That is not inferring a suite from a
/// length: nothing here selects an algorithm, an encoded key's length is
/// unambiguous, and what the key must AGREE with is checked where the suite is
/// known, by the key exchange itself.
pub(crate) struct PublicKeyBytes(pub PublicKey);

impl std::str::FromStr for PublicKeyBytes {
    type Err = &'static str;

    /// Parses a public key from a hex or base64 encoded string.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let raw = if s.len() % 2 == 0 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
            (0..s.len() / 2)
                .map(|i| u8::from_str_radix(&s[i * 2..=i * 2 + 1], 16))
                .collect::<Result<Vec<u8>, _>>()
                .map_err(|_| "Illegal character in key")?
        } else {
            base64::decode(s).map_err(|_| "Illegal character in key")?
        };

        PublicKey::from_slice(&raw)
            .map(PublicKeyBytes)
            .map_err(|_| "Illegal key size")
    }
}

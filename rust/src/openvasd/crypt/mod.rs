// SPDX-FileCopyrightText: 2026 Greenbone AG
//
// SPDX-License-Identifier: GPL-2.0-or-later WITH x11vnc-openssl-exception

//! Versioned data encryption
//!
//! There are currently three versions:
//!
//! Version 0:
//! * Migration of unencrypted container image scanner credentials
//! * Credentials are saved as plain json, no base64
//!
//! Version 1:
//! * ChaCha20 with static salt
//! * Credentials ciphertext is stored base64 encoded
//!
//! Version 2:
//! * ChaCha20Poly1305, Argon2Id, random salt
//! * Credentials ciphertext is stored base64 encoded

use async_trait::async_trait;
use std::fmt::Display;

use sqlx::Sqlite;

use v1::V1Crypter;
use v2::V2Crypter;

use crate::{config::SqliteConfiguration, database::sqlite::DataBase};

mod v1;
mod v2;

/// The latest encryption method version.
pub const VERSION: u8 = 2;

#[async_trait]
pub trait Crypt {
    async fn encrypt(&self, data: Vec<u8>) -> anyhow::Result<Encrypted>;
    async fn decrypt(&self, encrypted: Encrypted) -> anyhow::Result<Vec<u8>>;
}

/// Unified encryption access point.
///
/// Allows encryption with the latest version and backwards compatible decryption with all versions.
pub struct Crypter {
    v1: V1Crypter,
    v2: V2Crypter,
}

impl Crypter {
    pub fn new(keyphrase: &[u8], salt: &[u8]) -> anyhow::Result<Self> {
        Ok(Self {
            v1: V1Crypter::new(keyphrase)?,
            v2: V2Crypter::new(keyphrase, salt)?,
        })
    }

    pub async fn from_config(
        config: &SqliteConfiguration,
        pool: &DataBase,
    ) -> anyhow::Result<Crypter> {
        // fallback keyphrase and salt in case they are not set in the config
        //
        // WARNING: the fallback does not create any security and purely functions acts as a way to
        // be able to use a single logic for the storage. The security is the same as storing the data
        // unencrypted
        let keyphrase = config.credential_key.clone().unwrap_or_else(|| {
            // actually they are encrypted but with a static fallback passphrase which is essentially the
            // same but this wording carries more weight.
            tracing::warn!(
                "WARNING: no credential_key set. Credentials will be stored unencrypted."
            );
            "insecure_key".to_string()
        });

        let salt = get_salt(pool).await?;
        Crypter::new(keyphrase.as_bytes(), &salt)
    }
}

#[async_trait]
impl Crypt for Crypter {
    /// Encrypts data using the latest encryption method.
    async fn encrypt(&self, data: Vec<u8>) -> anyhow::Result<Encrypted> {
        let key = self.v2.key;
        tokio::task::spawn_blocking(move || v2::V2Crypter::encrypt_sync(&key, data)).await?
    }

    /// Decrypts data using the encryption method embedded in the metadata.
    async fn decrypt(&self, encrypted: Encrypted) -> anyhow::Result<Vec<u8>> {
        match encrypted.version {
            0 => Ok(encrypted.data.clone()),
            1 => {
                let key = self.v1.key;
                tokio::task::spawn_blocking(move || V1Crypter::decrypt_sync(&key, &encrypted))
                    .await?
            }
            2 => {
                let key = self.v2.key;
                tokio::task::spawn_blocking(move || V2Crypter::decrypt_sync(&key, &encrypted))
                    .await?
            }
            _ => Err(anyhow::anyhow!("unsupported encryption version")),
        }
    }
}

/// Encrypted data container.
#[derive(Clone, Debug)]
pub struct Encrypted {
    /// Used encryption method version.
    version: u8,
    nonce: [u8; 12],
    /// Data is either a base64 encoded ciphertext or plain json in case of version 0.
    data: Vec<u8>,
}

impl Display for Encrypted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use base64::{display::Base64Display, engine::general_purpose::STANDARD};

        let nonce = Base64Display::new(&self.nonce, &STANDARD);
        let data = Base64Display::new(&self.data, &STANDARD);
        write!(f, "{} {nonce} {data}", self.version)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParseError {
    MissingNonce,
    MissingData,
    InvalidVersion,
    InvalidNonce,
    InvalidData,
}

impl Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use ParseError::*;
        match self {
            MissingNonce => write!(f, "missing nonce"),
            MissingData => write!(f, "missing data"),
            InvalidVersion => write!(f, "invalid version"),
            InvalidNonce => write!(f, "invalid nonce"),
            InvalidData => write!(f, "invalid data"),
        }
    }
}

impl std::error::Error for ParseError {}

impl TryFrom<&str> for Encrypted {
    type Error = ParseError;

    fn try_from(s: &str) -> Result<Self, Self::Error> {
        use base64::{Engine as _, engine::general_purpose};
        let mut parts = s.splitn(3, ' ').peekable();
        let decode = |s: &str, e: ParseError| {
            general_purpose::STANDARD
                .decode(s.as_bytes())
                .map_err(|_| e)
        };

        let version = parts
            // if a version is present it can be 3 bytes at most anything else is either a nonce
            // or corrupted data
            .next_if(|x| x.len() <= 3)
            .map(|x| {
                x.parse::<u8>()
                    .map_err(|_| ParseError::InvalidVersion)
                    .and_then(|x| {
                        if (0..=VERSION).contains(&x) {
                            Ok(x)
                        } else {
                            Err(ParseError::InvalidVersion)
                        }
                    })
            })
            // assume a legacy format with just nonce and data, use version 1
            .unwrap_or(Ok(1))?;

        let nonce = parts
            .next()
            .map(|nonce| decode(nonce, ParseError::InvalidNonce))
            .ok_or(ParseError::MissingNonce)??;

        let data = if version == 0 {
            // version 0 is a plain json string
            parts.collect::<String>().as_bytes().to_vec()
        } else {
            parts
                .next()
                .map(|data| decode(data, ParseError::InvalidData))
                .ok_or(ParseError::MissingData)??
        };

        Ok(Encrypted {
            version,
            nonce: nonce.try_into().map_err(|_| ParseError::InvalidNonce)?,
            data,
        })
    }
}

impl TryFrom<String> for Encrypted {
    type Error = ParseError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        Encrypted::try_from(s.as_str())
    }
}

pub(crate) async fn get_salt<'a, E>(pool: E) -> Result<Vec<u8>, sqlx::error::Error>
where
    E: sqlx::Executor<'a, Database = Sqlite> + Clone,
{
    // generating a new salt, whether it is needed or not, is faster than using two
    // separate database queries instead
    let salt = argon2::password_hash::generate_salt();

    // inserts the salt if one doesn't exist already, otherwise return the value from the database
    sqlx::query_scalar(
        r#"
        INSERT INTO settings (name, value)
        VALUES ("salt", ?)
        ON CONFLICT(name)
        DO UPDATE SET value = settings.value
        RETURNING value"#,
    )
    .bind(&salt[..])
    .fetch_one(pool)
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn encrypt_decrypt() {
        let data = b"Hello, world!".to_vec();
        let encryptor = Crypter::new("keyphrase".as_bytes(), &[0u8; 8]).unwrap();
        let encrypted = encryptor.encrypt(data.clone()).await.unwrap();
        let decrypted = encryptor.decrypt(encrypted).await.unwrap();
        assert_eq!(data, decrypted.as_slice());
    }

    #[test]
    fn encrypted_string_handling() {
        let encrypted = Encrypted {
            version: 1,
            nonce: [0u8; 12],
            data: b"Hello, world!".to_vec(),
        };
        let encrypted = encrypted.to_string();
        assert_eq!(encrypted, "1 AAAAAAAAAAAAAAAA SGVsbG8sIHdvcmxkIQ==");
        let encrypted = Encrypted::try_from(encrypted).unwrap();
        assert_eq!(encrypted.nonce, [0u8; 12]);
        assert_eq!(encrypted.data, b"Hello, world!".to_vec());
    }

    #[test]
    fn encrypted_string_handling_missing_version() {
        let encrypted = "AAAAAAAAAAAAAAAA SGVsbG8sIHdvcmxkIQ==";
        let encrypted = Encrypted::try_from(encrypted).unwrap();
        assert_eq!(encrypted.version, 1);
    }

    #[test]
    fn encrypted_string_handling_invalid_version() {
        let encrypted = "ABC AAAAAAAAAAAAAAAA SGVsbG8sIHdvcmxkIQ==";
        let encrypted = Encrypted::try_from(encrypted);
        assert_eq!(encrypted.unwrap_err(), ParseError::InvalidVersion);
    }

    #[test]
    fn encrypted_string_handling_unsupported_version() {
        let encrypted = format!(
            "{} AAAAAAAAAAAAAAAA SGVsbG8sIHdvcmxkIQ==",
            super::VERSION + 1
        );
        let encrypted = Encrypted::try_from(encrypted);
        assert_eq!(encrypted.unwrap_err(), ParseError::InvalidVersion);
    }

    #[test]
    fn encrypted_string_handling_missing_data() {
        let encrypted = "AAAAAAAAAAAAAAAASGVsbG8sIHdvcmxkIQ==".to_string();
        let encrypted = Encrypted::try_from(encrypted);
        assert_eq!(encrypted.unwrap_err(), ParseError::MissingData);
    }

    #[test]
    fn encrypted_string_handling_empty() {
        let encrypted = "".to_string();
        let encrypted = Encrypted::try_from(encrypted);
        assert_eq!(encrypted.unwrap_err(), ParseError::InvalidVersion);
    }

    #[test]
    fn encrypted_string_handling_invalid_none() {
        let encrypted = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA SGVsbG8sIHdvcmxkIQ==".to_string();
        let encrypted = Encrypted::try_from(encrypted);
        assert_eq!(encrypted.unwrap_err(), ParseError::InvalidNonce);
        let encrypted = "AAA^AAAAAAAAAAAA SGVsbG8sIHdvcmxkIQ==".to_string();
        let encrypted = Encrypted::try_from(encrypted);
        assert_eq!(encrypted.unwrap_err(), ParseError::InvalidNonce);
    }

    #[test]
    fn encrypted_string_handling_invalid_data() {
        let encrypted = "AAAAAAAAAAAAAAAA SGVsbG8s%HdvcmxkIQ==".to_string();
        let encrypted = Encrypted::try_from(encrypted);
        assert_eq!(encrypted.unwrap_err(), ParseError::InvalidData);
    }

    #[test]
    fn encrypted_string_handle_whitespace() {
        let credentials = r#"[{"up":{"username":"u","password":"my pw"},"service":"generic"}]"#;
        let encrypted = format!("0 MDAwMDAwMDAwMDAw {credentials}");
        let decrypted = Encrypted::try_from(encrypted).unwrap();
        assert_eq!(decrypted.data, credentials.as_bytes());
    }

    // Fixed test vectors guaranteeing that credentials written by older releases stay readable.
    //
    // The vectors were generated independently of this code base: PBKDF2, ChaCha20 and
    // ChaCha20Poly1305 with Python `cryptography`, Argon2id with `openssl kdf`. They must never be
    // regenerated with the code under test, otherwise they stop proving backwards compatibility.
    mod vectors {
        use scannerlib::models;

        use crate::crypt::{Crypt, Crypter, Encrypted, ParseError};

        const KEYPHRASE: &[u8] = b"my secret key";
        // Salt used for the v2 vector: bytes 0x00..=0x0f
        const V2_SALT: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];

        // Contains whitespace, an escaped quote and a non-ASCII character on purpose.
        const PLAIN: &str =
            r#"[{"service":"generic","up":{"username":"admin","password":"p@ss w\"ord ü"}}]"#;

        // Legacy v1 format without a version prefix, as written by releases <= 23.50.25.
        // Nonce: bytes 0x01..=0x0c
        const V1_LEGACY: &str = "AQIDBAUGBwgJCgsM aFEfXKIp1sI0XMmVFpiiWP6Y52NjkCwzTZZHlPmzzTG38R6/9xkQlvJhhrl9JhxCgXZrxJKk5rmRySLY2ASyAIls47djL8ufft9xii0=";

        // Nonce: bytes 0x65..=0x70
        const V2: &str = "2 ZWZnaGlqa2xtbm9w VFCfDB9hLl+hW9NJYiVvYkEoY7OMtVwEtcUmh+GHGYubrOaAKwnFtFeAPTC+FxzYVD1j1/DDCSsvpIV2zRRV3Sut4Pwn76BZtyVjv7x2oAHPFp5hzOlXfNRLwwJA";

        fn expected_credentials() -> Vec<models::Credential> {
            vec![models::Credential {
                service: models::Service::Generic,
                port: None,
                hosts: None,
                credential_type: models::CredentialType::UP {
                    username: "admin".to_string(),
                    password: "p@ss w\"ord ü".to_string(),
                    privilege: None,
                },
            }]
        }

        fn crypter(keyphrase: &[u8]) -> Crypter {
            Crypter::new(keyphrase, &V2_SALT).unwrap()
        }

        async fn decrypt(crypter: &Crypter, stored: &str) -> anyhow::Result<Vec<u8>> {
            crypter.decrypt(Encrypted::try_from(stored)?).await
        }

        async fn assert_decrypts_to_credentials(crypter: &Crypter, stored: &str) {
            let plain = decrypt(crypter, stored).await.unwrap();
            assert_eq!(String::from_utf8(plain.clone()).unwrap(), PLAIN);
            let credentials: Vec<models::Credential> = serde_json::from_slice(&plain).unwrap();
            assert_eq!(credentials, expected_credentials());
        }

        #[tokio::test]
        async fn v0_plain_json() {
            assert_decrypts_to_credentials(
                &crypter(KEYPHRASE),
                &format!("0 MDAwMDAwMDAwMDAw {PLAIN}"),
            )
            .await;
            // the keyphrase is irrelevant for unencrypted data
            assert_decrypts_to_credentials(
                &crypter(b"other"),
                &format!("0 MDAwMDAwMDAwMDAw {PLAIN}"),
            )
            .await;
        }

        #[tokio::test]
        async fn v1_legacy_without_version_prefix() {
            assert_eq!(Encrypted::try_from(V1_LEGACY).unwrap().version, 1);
            assert_decrypts_to_credentials(&crypter(KEYPHRASE), V1_LEGACY).await;
        }

        #[tokio::test]
        async fn v1_with_version_prefix() {
            assert_decrypts_to_credentials(&crypter(KEYPHRASE), &format!("1 {V1_LEGACY}")).await;
        }

        #[tokio::test]
        async fn v1_wrong_keyphrase_is_not_valid_json() {
            // ChaCha20 is not authenticated, a wrong key results in garbage instead of an error
            let plain = decrypt(&crypter(b"wrong key"), V1_LEGACY).await.unwrap();
            assert_ne!(plain, PLAIN.as_bytes());
            assert!(serde_json::from_slice::<Vec<models::Credential>>(&plain).is_err());
        }

        #[tokio::test]
        async fn v2() {
            assert_decrypts_to_credentials(&crypter(KEYPHRASE), V2).await;
        }

        #[tokio::test]
        async fn v2_wrong_keyphrase_fails() {
            assert!(decrypt(&crypter(b"wrong key"), V2).await.is_err());
        }

        #[tokio::test]
        async fn v2_wrong_salt_fails() {
            let crypter = Crypter::new(KEYPHRASE, &[0u8; 16]).unwrap();
            assert!(decrypt(&crypter, V2).await.is_err());
        }

        #[tokio::test]
        async fn v2_tampered_ciphertext_fails() {
            let mut tampered = V2.to_string();
            // flip a character inside the base64 ciphertext (keeps the base64 valid)
            let pos = tampered.len() - 10;
            let replacement = if &tampered[pos..pos + 1] == "A" {
                "B"
            } else {
                "A"
            };
            tampered.replace_range(pos..pos + 1, replacement);
            assert!(decrypt(&crypter(KEYPHRASE), &tampered).await.is_err());
        }

        #[tokio::test]
        async fn v2_missing_version_prefix_is_treated_as_v1() {
            // documents the legacy format handling: a v2 ciphertext without prefix is parsed as v1
            // and therefore can not be decrypted correctly
            let without_prefix = V2.strip_prefix("2 ").unwrap();
            let plain = decrypt(&crypter(KEYPHRASE), without_prefix).await.unwrap();
            assert_ne!(plain, PLAIN.as_bytes());
        }

        #[tokio::test]
        async fn latest_version_round_trip_produces_versioned_output() {
            let crypter = crypter(KEYPHRASE);
            let encrypted = crypter.encrypt(PLAIN.as_bytes().to_vec()).await.unwrap();
            let stored = encrypted.to_string();
            assert!(stored.starts_with(&format!("{} ", super::super::VERSION)));
            assert_decrypts_to_credentials(&crypter, &stored).await;
        }

        #[test]
        fn unknown_version_is_rejected() {
            let stored = format!("{} {}", super::super::VERSION + 1, V1_LEGACY);
            assert_eq!(
                Encrypted::try_from(stored).unwrap_err(),
                ParseError::InvalidVersion
            );
        }
    }
}

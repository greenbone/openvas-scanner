// SPDX-FileCopyrightText: 2023 Greenbone AG
//
// SPDX-License-Identifier: GPL-2.0-or-later WITH x11vnc-openssl-exception

/// Represents a set of credentials to be used for scanning to access a host.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Credential {
    /// Service to use for accessing a host
    pub service: Service,
    /// Port used for getting access. If missing a standard port is used
    pub port: Option<u16>,
    #[serde(flatten)]
    /// Type of the credential to get access. Different services support different types.
    pub credential_type: CredentialType,
    /// Use this credential only for listed hosts
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hosts: Option<Vec<String>>,
}

impl Default for Credential {
    fn default() -> Self {
        Self {
            service: Service::SSH,
            port: Default::default(),
            hosts: None,
            credential_type: CredentialType::UP {
                username: "root".to_string(),
                password: "".to_string(),
                privilege: None,
            },
        }
    }
}

/// Custom deserialization for PrivilegeInformation to enforce that either none or both
/// fields are present.
fn deserialize_privilege<'de, D>(d: D) -> Result<Option<PrivilegeInformation>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(serde::Deserialize)]
    struct Raw {
        privilege_username: Option<String>,
        privilege_password: Option<String>,
    }
    let raw = <Raw as serde::Deserialize>::deserialize(d)?;
    match (raw.privilege_username, raw.privilege_password) {
        (None, None) => Ok(None),
        (Some(username), Some(password)) => Ok(Some(PrivilegeInformation { username, password })),
        (Some(_), None) => Err(serde::de::Error::missing_field("privilege_password")),
        (None, Some(_)) => Err(serde::de::Error::missing_field("privilege_username")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PrivilegeInformation {
    #[serde(rename = "privilege_username")]
    pub username: String,
    #[serde(rename = "privilege_password")]
    pub password: String,
}

/// Enum of available services
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Service {
    #[serde(rename = "ssh")]
    /// SSH, supports [UP](CredentialType::UP) and [USK](CredentialType::USK) as credential types
    SSH,
    #[serde(rename = "smb")]
    /// SMB, supports [UP](CredentialType::UP)
    SMB,
    #[serde(rename = "esxi")]
    /// ESXi, supports [UP](CredentialType::UP)
    ESXi,
    #[serde(rename = "snmp")]
    /// SNMP, supports [SNMP](CredentialType::SNMP)
    SNMP,
    #[serde(rename = "krb5")]
    /// KRB5, supports [KRB5](CredentialType::KRB5)
    KRB5,
    #[serde(rename = "generic")]
    Generic,
}

impl Service {
    pub fn to_str(&self) -> &str {
        match self {
            Service::SSH => "ssh",
            Service::SMB => "smb",
            Service::ESXi => "esxi",
            Service::SNMP => "snmp",
            Service::KRB5 => "krb5",
            Service::Generic => "generic",
        }
    }

    pub fn iter() -> std::slice::Iter<'static, Service> {
        static SERVICES: [Service; 6] = [
            Service::SSH,
            Service::SMB,
            Service::SNMP,
            Service::KRB5,
            Service::ESXi,
            Service::Generic,
        ];
        SERVICES.iter()
    }
}

impl std::fmt::Display for Service {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_str())
    }
}

impl TryFrom<&str> for Service {
    type Error = String;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Ok(match value {
            "ssh" => Service::SSH,
            "smb" => Service::SMB,
            "esxi" => Service::ESXi,
            "snmp" => Service::SNMP,
            "krb5" => Service::KRB5,
            "generic" => Service::Generic,
            value => return Err(value.to_string()),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
/// Enum representing the type of credentials.
pub enum CredentialType {
    #[serde(rename = "up")]
    /// User/password credentials.
    UP {
        /// The username for authentication.
        username: String,
        /// The password for authentication.
        password: String,
        /// privilege credential only use for SSH service
        #[serde(
            default,
            flatten,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "deserialize_privilege"
        )]
        privilege: Option<PrivilegeInformation>,
    },
    #[serde(rename = "usk")]
    /// User/ssh-key credentials.
    USK {
        /// The username for authentication.
        username: String,
        /// The password for authentication.
        // A key without passphrase can be expected
        #[serde(default, skip_serializing_if = "Option::is_none")]
        password: Option<String>,
        #[serde(rename = "private")]
        /// The private key for authentication.
        private_key: String,
        /// privilege credential only use for SSH service
        #[serde(
            default,
            flatten,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "deserialize_privilege"
        )]
        privilege: Option<PrivilegeInformation>,
    },
    #[serde(rename = "snmp")]
    /// SNMP credentials.
    SNMP {
        /// The SNMP username.
        username: String,
        /// The SNMP password.
        password: String,
        /// The SNMP community string.
        community: String,
        /// The SNMP authentication algorithm.
        auth_algorithm: String,
        /// The SNMP privacy password.
        privacy_password: String,
        /// The SNMP privacy algorithm.
        privacy_algorithm: String,
    },
    #[serde(rename = "krb5")]
    /// KRB5 credentials.
    KRB5 {
        username: String,
        password: String,
        realm: String,
        kdc: String,
    },
}

impl CredentialType {
    pub fn to_str(&self) -> &str {
        match self {
            CredentialType::UP { .. } => "up",
            CredentialType::USK { .. } => "usk",
            CredentialType::SNMP { .. } => "snmp",
            CredentialType::KRB5 { .. } => "krb5",
        }
    }

    pub fn hide_pass(&mut self) -> Self {
        match self {
            CredentialType::UP {
                username,
                privilege,
                ..
            } => {
                let pr = match privilege {
                    Some(x) => Some(PrivilegeInformation {
                        username: x.username.clone(),
                        password: "".to_string(),
                    }),
                    None => None,
                };

                Self::UP {
                    username: username.to_string(),
                    password: "".to_string(),
                    privilege: pr,
                }
            }
            CredentialType::USK {
                username,
                password,
                privilege,
                private_key,
            } => {
                let pr = match privilege {
                    Some(x) => Some(PrivilegeInformation {
                        username: x.username.clone(),
                        password: "".to_string(),
                    }),
                    None => None,
                };
                if let Some(p) = password.as_mut() {
                    p.clear();
                };

                CredentialType::USK {
                    username: username.to_string(),
                    password: password.clone(),
                    privilege: pr,
                    private_key: private_key.to_string(),
                }
            }
            CredentialType::SNMP {
                username,
                auth_algorithm,
                privacy_algorithm,
                community,
                ..
            } => CredentialType::SNMP {
                username: username.to_string(),
                password: "".to_string(),
                privacy_password: "".to_string(),
                privacy_algorithm: privacy_algorithm.to_string(),
                auth_algorithm: auth_algorithm.to_string(),
                community: community.to_string(),
            },

            CredentialType::KRB5 {
                username,
                realm,
                kdc,
                ..
            } => CredentialType::KRB5 {
                username: username.to_string(),
                password: String::new(),
                realm: realm.to_string(),
                kdc: kdc.to_string(),
            },
        }
    }
}

impl std::fmt::Display for CredentialType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.to_str())
    }
}

impl Credential {
    pub fn hide_pass(mut self) -> Self {
        Self {
            credential_type: self.credential_type.hide_pass(),
            ..self
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        match &self.service {
            s @ (Service::ESXi | Service::SMB | Service::Generic) => {
                if let CredentialType::UP { username, .. } = &self.credential_type {
                    if username.is_empty() {
                        return Err(format!("{s} credentials must contain a username"));
                    }
                } else {
                    return Err(format!("{s} credentials must contain an UP section"));
                }
            }
            Service::SSH => match &self.credential_type {
                CredentialType::UP { username, .. } => {
                    if username.is_empty() {
                        return Err("SSH credentials must contain a username".into());
                    }
                }
                CredentialType::USK {
                    username,
                    private_key,
                    password,
                    ..
                } => {
                    if username.is_empty() {
                        return Err("SSH credentials must contain a username".into());
                    }

                    if private_key.is_empty() {
                        return Err("SSH credentials must contain a private_key".into());
                    } else {
                        let passphrase = password.clone().filter(|x| !x.is_empty());
                        let result = libssh_rs::SshKey::from_privkey_base64(
                            private_key,
                            passphrase.as_deref(),
                        );
                        if result.is_err() {
                            return Err("SSH private key could not be parsed or decrypted with the given passphrase".into());
                        }
                    }
                }
                _ => {
                    return Err("SSH credentials must contain an UP or USK section".into());
                }
            },
            Service::KRB5 => {
                if let CredentialType::KRB5 {
                    username,
                    password,
                    realm,
                    kdc,
                } = &self.credential_type
                {
                    if username.is_empty() {
                        return Err("KRB5 credentials must contain a username".into());
                    }
                    if password.is_empty() {
                        return Err("KRB5 credentials must contain a password".into());
                    }
                    if realm.is_empty() {
                        return Err("KRB5 credentials must contain a realm".into());
                    }
                    if kdc.is_empty() {
                        return Err("KRB5 credentials must contain a kdc".into());
                    }
                    if kdc
                        .chars()
                        .chain(realm.chars())
                        .any(|c| c.is_whitespace() || "{}=".contains(c))
                    {
                        return Err(
                            "KRB5 kdc and realm must not contain a whitespace, '{', '}' or '='"
                                .into(),
                        );
                    }
                } else {
                    return Err("KRB5 credentials must contain a KRB5 section".into());
                }
            }
            Service::SNMP => {
                if let CredentialType::SNMP {
                    username,
                    password,
                    community,
                    auth_algorithm,
                    privacy_password,
                    privacy_algorithm,
                } = &self.credential_type
                {
                    // neither v1/v2c nor v3
                    if community.is_empty() && (username.is_empty() || password.is_empty()) {
                        return Err(
                            "SNMP credentials must contain at least a community for v1/v2c or a username and password for v3"
                                .into(),
                        );
                    }

                    match (username.as_str(), password.as_str()) {
                        // v1/v2c
                        ("", "") => (),
                        ("", _) => {
                            return Err("SNMPv3 password is set but no username".into());
                        }
                        (_, "") => {
                            return Err("SNMPv3 username is set but no password".into());
                        }
                        // v3
                        _ => {
                            if auth_algorithm != "md5" && auth_algorithm != "sha1" {
                                return Err(
                                    "SNMPv3 authentication algorithm must be 'md5' or 'sha1'"
                                        .into(),
                                );
                            }

                            match (privacy_algorithm.as_str(), privacy_password.as_str()) {
                                // v3 authNoPriv
                                ("", "") => (),
                                ("", _) => {
                                    return Err(
                                        "SNMPv3 privacy password is set but no privacy algorithm"
                                            .into(),
                                    );
                                }
                                (_, "") => {
                                    return Err(
                                        "SNMPv3 privacy algorithm is set but no privacy password"
                                            .into(),
                                    );
                                }
                                (a, _) if a != "aes" && a != "des" => {
                                    return Err(
                                        "SNMPv3 privacy algorithm must be 'aes' or 'des'".into()
                                    );
                                }
                                // v3 authPriv
                                _ => (),
                            }
                        }
                    }
                } else {
                    return Err("Missing SNMP authentication details".into());
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cred(service: Service, credential_type: CredentialType) -> Credential {
        Credential {
            service,
            hosts: None,
            port: None,
            credential_type,
        }
    }

    fn up(username: &str) -> CredentialType {
        CredentialType::UP {
            username: username.into(),
            password: "pw".into(),
            privilege: None,
        }
    }

    fn snmp(
        username: &str,
        password: &str,
        community: &str,
        auth_algorithm: &str,
        privacy_password: &str,
        privacy_algorithm: &str,
    ) -> CredentialType {
        CredentialType::SNMP {
            username: username.into(),
            password: password.into(),
            community: community.into(),
            auth_algorithm: auth_algorithm.into(),
            privacy_password: privacy_password.into(),
            privacy_algorithm: privacy_algorithm.into(),
        }
    }

    #[test]
    fn up_services_require_username() {
        for s in [Service::SSH, Service::SMB, Service::ESXi, Service::Generic] {
            assert!(cred(s.clone(), up("user")).validate().is_ok());
            assert!(cred(s, up("")).validate().is_err());
        }
    }

    #[test]
    fn wrong_credential_type_for_service() {
        let snmp_cred = snmp("", "", "public", "md5", "", "");
        assert!(cred(Service::SMB, snmp_cred.clone()).validate().is_err());
        assert!(cred(Service::SSH, snmp_cred).validate().is_err());
        assert!(cred(Service::SNMP, up("user")).validate().is_err());
        assert!(cred(Service::KRB5, up("user")).validate().is_err());
    }

    #[test]
    fn ssh_rejects_unparsable_private_key() {
        let usk = CredentialType::USK {
            username: "user".into(),
            password: None,
            private_key: "not a key".into(),
            privilege: None,
        };
        assert!(cred(Service::SSH, usk).validate().is_err());
    }

    #[test]
    fn krb5() {
        let krb5 = |realm: &str, kdc: &str| {
            cred(
                Service::KRB5,
                CredentialType::KRB5 {
                    username: "user".into(),
                    password: "pw".into(),
                    realm: realm.into(),
                    kdc: kdc.into(),
                },
            )
            .validate()
        };
        assert!(krb5("EXAMPLE.COM", "kdc.example.com").is_ok());
        assert!(krb5("", "kdc.example.com").is_err());
        assert!(krb5("EXAMPLE.COM", "").is_err());
        assert!(krb5("EXAMPLE.COM", "kdc example.com").is_err());
        assert!(krb5("EXAMPLE.COM", "kdc}").is_err());
    }

    #[test]
    fn snmp_scenarios() {
        let ok = |t: CredentialType| cred(Service::SNMP, t).validate().is_ok();
        // v1/v2c
        assert!(ok(snmp("", "", "public", "", "", "")));
        // v3 auth, v3 auth + privacy
        assert!(ok(snmp("user", "pw", "", "sha1", "", "")));
        assert!(ok(snmp("user", "pw", "", "md5", "priv", "aes")));
        // nothing to authenticate with
        assert!(!ok(snmp("", "", "", "md5", "", "")));
        // v3 secrets without username
        assert!(!ok(snmp("", "pw", "public", "md5", "", "")));
        assert!(ok(snmp("", "", "public", "md5", "priv", "aes")));
        // username without password
        assert!(!ok(snmp("user", "", "", "md5", "", "")));
        // privacy fields must come in pairs and use a known algorithm
        assert!(!ok(snmp("user", "pw", "", "md5", "priv", "")));
        assert!(!ok(snmp("user", "pw", "", "md5", "", "aes")));
        assert!(!ok(snmp("user", "pw", "", "md5", "priv", "3des")));
        // auth algorithm must be present and known
        assert!(!ok(snmp("user", "pw", "", "", "", "")));
        assert!(!ok(snmp("user", "pw", "", "sha256", "", "")));
    }

    #[test]
    fn privilege_requires_both_fields() {
        let parse = |json: &str| serde_json::from_str::<Credential>(json);

        let c = parse(r#"{"service":"ssh","up":{"username":"u","password":"p"}}"#).unwrap();
        assert!(matches!(
            c.credential_type,
            CredentialType::UP {
                privilege: None,
                ..
            }
        ));

        let c = parse(
            r#"{"service":"ssh","up":{"username":"u","password":"p",
                "privilege_username":"r","privilege_password":"rp"}}"#,
        )
        .unwrap();
        assert!(matches!(
            c.credential_type,
            CredentialType::UP {
                privilege: Some(_),
                ..
            }
        ));

        assert!(
            parse(
                r#"{"service":"ssh","up":{"username":"u","password":"p","privilege_username":"r"}}"#
            )
            .is_err()
        );
        assert!(
            parse(r#"{"service":"ssh","up":{"username":"u","password":"p","privilege_password":"rp"}}"#)
                .is_err()
        );
    }
}

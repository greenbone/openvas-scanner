// SPDX-FileCopyrightText: 2025 Greenbone AG
//
// SPDX-License-Identifier: GPL-2.0-or-later WITH x11vnc-openssl-exception

mod error;
mod handle;
use crate::nasl::prelude::*;
use std::process::Command;
use std::str::FromStr;
use std::{net::IpAddr, process::Stdio};

use dns_lookup::lookup_addr;

use tokio::sync::Mutex;

pub use error::{Result, SmbError};
pub use handle::SmbHandles as Smb;
use handle::{HandleId, SmbHandle};

const SMB_LIB_IMPLEMENTATION_VERSION: &str = "0.0.1";
const KERBEROS_AUTH_TYPE: &str = "Kerberos";
pub const MAX_IPV6_STR_LEN: usize = 45;

#[nasl_function]
fn smb_versioninfo() -> String {
    SMB_LIB_IMPLEMENTATION_VERSION.to_string()
}

impl Smb {
    #[nasl_function(named(username, password, share))]
    async fn smb_connect(
        &mut self,
        script_ctx: &ScriptCtx<'_>,
        username: String,
        password: String,
        share: String,
    ) -> Result<HandleId> {
        let server = script_ctx.target().ip_addr();
        let id = self.next_handle_id()?;

        let handle =
            Mutex::new(SmbHandle::new(server.to_string(), share, username, password).await?);
        self.insert(id, handle);
        Ok(id)
    }

    #[nasl_function(named(smb_handle))]
    async fn smb_close(&mut self, smb_handle: i32) -> Result<()> {
        {
            let mut handle = self.get_by_id(smb_handle).await?;
            handle.disconnect().await?;
        }
        Ok(self.remove(smb_handle)?)
    }

    #[nasl_function(named(smb_handle, filename))]
    async fn smb_file_sddl(&mut self, smb_handle: i32, filename: String) -> Option<String> {
        let handle = match self.get_by_id(smb_handle).await {
            Ok(h) => h,
            Err(e) => {
                tracing::warn!("smb_file_SDDL failed: {e}");
                return None;
            }
        };

        match handle.get_full_info(filename).await {
            Ok(sddl) => Some(sddl),
            Err(e) => {
                tracing::warn!("smb_file_SDDL failed: {e}");
                None
            }
        }
    }
}

#[nasl_function(named(host, username, password, realm, kdc, cmd))]
fn nasl_win_cmd_exec(
    script_ctx: &ScriptCtx<'_>,
    host: Option<String>,
    username: String,
    password: String,
    realm: Option<String>,
    kdc: Option<String>,
    cmd: String,
) -> Result<Option<String>> {
    let host = if let Some(host) = host {
        IpAddr::from_str(&host)?
    } else {
        script_ctx.target().ip_addr()
    };

    let host = if kdc.is_some() {
        lookup_addr(&host)?
    } else {
        host.to_string()
    };

    let username = username.replacen("\\", "/", 1);
    let realm = realm.unwrap_or_default();
    let target = if username.contains("/") {
        format!("{username}:{password}@{host}")
    } else {
        format!("{realm}/{username}:{password}@{host}")
    };

    // Construct the command
    let mut output = Command::new("impacket-wmiexec");
    if let Some(ref krb5) = kdc {
        let first_kdc = if let Some(i) = krb5.find(",") {
            &krb5[..i]
        } else {
            krb5
        };
        output.arg("-k").arg("-dc-ip").arg(first_kdc);
    }
    output.arg(target).arg(cmd);

    let child = output.spawn()?;

    let ret = child.wait_with_output()?;
    Ok(Some(String::from_utf8_lossy(&ret.stdout).to_string()))
}

#[nasl_function(named(
    host,
    username,
    password,
    realm,
    kdc,
    cmd,
    path,
    authentication,
    interpreter,
    ssl,
    port,
    additional_args
))]
fn nasl_psrp_cli(
    script_ctx: &ScriptCtx<'_>,
    host: Option<String>,
    username: Option<String>,
    password: Option<String>,
    realm: Option<String>,
    kdc: Option<String>,
    cmd: Option<String>,
    path: Option<String>,
    authentication: Option<String>,
    interpreter: Option<String>,
    ssl: Option<bool>,
    port: Option<u16>,
    additional_args: Option<Vec<NaslValue>>,
) -> Result<NaslValue> {
    {
        let mut missing_args = String::from("Following are missing arguments:\n");
        let mut missing_arg_flag = false;
        if port.is_none() {
            missing_arg_flag = true;
            missing_args.push_str("port\n");
        }
        if ssl.is_none() {
            missing_arg_flag = true;
            missing_args.push_str("ssl\n");
        }

        if interpreter.is_none() {
            missing_arg_flag = true;
            missing_args.push_str("interpreter\n");
        }
        if cmd.is_none() {
            missing_arg_flag = true;
            missing_args.push_str("cmd\n");
        }
        if path.is_none() {
            missing_arg_flag = true;
            missing_args.push_str("path\n");
        }
        if authentication.is_none() {
            missing_arg_flag = true;
            missing_args.push_str("authentication\n");
        }
        if username.is_none() {
            missing_arg_flag = true;
            missing_args.push_str("username\n");
        }
        if password.is_none() {
            missing_arg_flag = true;
            missing_args.push_str("password\n");
        }

        if missing_arg_flag {
            return Ok(NaslValue::Array(vec![
                NaslValue::Number(2),
                NaslValue::String(missing_args),
            ]));
        }
    }

    let port_str = format!("{}", port.unwrap());

    let krb5 = authentication.as_deref() == Some(KERBEROS_AUTH_TYPE);

    let host_str = match host {
        Some(h) => h,
        None => {
            if krb5 {
                match lookup_addr(&script_ctx.target().ip_addr()) {
                    Ok(h) => h,
                    Err(_) => {
                        return Ok(NaslValue::Array(vec![
                            NaslValue::Number(2),
                            NaslValue::String(
                                "Not possible to reverse lookup the target IP".to_string(),
                            ),
                        ]));
                    }
                }
            } else {
                script_ctx.target().ip_addr().to_string()
            }
        }
    };

    // Construct the command
    let mut output = Command::new("pypsrp-cli");
    output
        .arg("--interpreter")
        .arg(interpreter.unwrap())
        .arg("--command")
        .arg(cmd.unwrap())
        .arg("--target")
        .arg(host_str)
        .arg("--path")
        .arg(path.unwrap())
        .arg("--ssl")
        .arg(format!("{}", ssl.unwrap() as i32))
        .arg("--port")
        .arg(port_str)
        .arg("--username")
        .arg(username.unwrap())
        .arg("--password")
        .arg(password.unwrap())
        .arg("--authentication")
        .arg(authentication.unwrap());

    if krb5 && kdc.is_some() && realm.is_some() {
        if let Some(first_kdc) = kdc.unwrap().split(",").next() {
            if first_kdc.len() > MAX_IPV6_STR_LEN {
                return Ok(NaslValue::Array(vec![
                    NaslValue::Number(2),
                    NaslValue::String("kdc hostname value too long (max 45 chars)".to_string()),
                ]));
            }
            output
                .arg("--kdc")
                .arg(first_kdc)
                .arg("--realm")
                .arg(realm.unwrap());
        }
    }

    if let Some(other_args) = additional_args {
        if other_args.is_empty() {
            return Ok(NaslValue::Array(vec![
                NaslValue::Number(2),
                NaslValue::String("empty array for additional arguments".to_string()),
            ]));
        }

        if other_args.len() > 10 {
            return Ok(NaslValue::Array(vec![
                NaslValue::Number(2),
                NaslValue::String("too many additional arguments!".to_string()),
            ]));
        }
        for e in other_args.iter() {
            output.arg(format!("{}", e.to_string()));
        }
    }

    output.stdout(Stdio::piped()).stderr(Stdio::piped());

    let child = match output.spawn() {
        Ok(c) => c,
        Err(e) => {
            return Ok(NaslValue::Array(vec![
                NaslValue::Number(2),
                NaslValue::String(e.to_string()),
            ]));
        }
    };

    let ret = match child.wait_with_output() {
        Ok(out) => out,
        Err(e) => {
            return Ok(NaslValue::Array(vec![
                NaslValue::Number(2),
                NaslValue::String(e.to_string()),
            ]));
        }
    };

    if !ret.status.success() {
        return Ok(NaslValue::Array(vec![
            NaslValue::Number(1),
            NaslValue::Data(ret.stdout),
        ]));
    }
    Ok(NaslValue::Array(vec![
        NaslValue::Number(0),
        NaslValue::Data(ret.stdout),
    ]))
}

function_set! {
    Smb,
    (
        (Smb::smb_connect, "smb_connect"),
        (Smb::smb_close, "smb_close"),
        (Smb::smb_file_sddl, "smb_file_SDDL"),
        (nasl_win_cmd_exec, "win_cmd_exec"),
        (nasl_psrp_cli, "psrp_cli"),
        smb_versioninfo,
    )
}

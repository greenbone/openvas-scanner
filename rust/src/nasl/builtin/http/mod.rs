// SPDX-FileCopyrightText: 2023 Greenbone AG
//
// SPDX-License-Identifier: GPL-2.0-or-later

//! Defines NASL functions to perform HTTP/1 and HTTP/2 requests

mod error;

use crate::nasl::prelude::*;
use crate::storage::error::StorageError;
use crate::storage::items::kb::KbItem;
use crate::storage::items::kb::{GlobalSettings, KbKey};

pub use error::HttpError;
use h2::client;
use rustls::crypto::aws_lc_rs;

use core::convert::AsRef;
use http::{Method, Request, response::Parts};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use std::io::Cursor;
use std::sync::Arc;
use std::time::Duration;

use rustls::{ClientConfig, RootCertStore};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{Mutex, MutexGuard},
};
use tokio_rustls::TlsConnector;

const TIMEOUT_SEC: u64 = 20;
const PROBE_TIMEOUT_SEC: u64 = 5;

use super::{
    NaslSockets,
    network::{
        Port,
        socket::{close_shared, open_sock_tcp_shared},
    },
};

async fn test_http1<S>(mut stream: S, host: &str) -> Option<&'static str>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let req = format!("HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.ok()?;
    let mut buf = [0u8; 8];
    stream.read_exact(&mut buf).await.ok()?;
    match &buf {
        b"HTTP/1.1" => Some("HTTP/1.1"),
        b"HTTP/1.0" => Some("HTTP/1.0"),
        _ => None,
    }
}

async fn check_server_http_version(ip_str: &str, port: u16, tls: bool) -> &'static str {
    let probe = async {
        let tcp = TcpStream::connect(format!("{ip_str}:{port}")).await.ok()?;
        if !tls {
            return test_http1(tcp, ip_str).await;
        }
        // Insecure is in purpose, so we don't require certs for the version check.
        let provider = Arc::new(aws_lc_rs::default_provider());
        let mut config = match ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
        {
            Ok(c) => c,
            Err(_) => {
                return Some("unknown");
            }
        }
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let server_name = ip_str.to_owned().try_into().ok()?;
        let stream = TlsConnector::from(Arc::new(config))
            .connect(server_name, tcp)
            .await
            .ok()?;
        test_http1(stream, ip_str).await
    };
    // Returns "unknown" if the server does not answer with HTTP/1.x.
    tokio::time::timeout(Duration::from_secs(PROBE_TIMEOUT_SEC), probe)
        .await
        .ok()
        .flatten()
        .unwrap_or("unknown")
}

async fn get_user_agent(ctx: &ScanCtx, script_ctx: &ScriptCtx<'_>) -> Result<String, FnError> {
    match script_ctx
        .get_single_kb_item(&KbKey::GlobalSettings(GlobalSettings::HttpUserAgent))
        .await
    {
        Ok(ua) => Ok(ua),
        _ => {
            let ua = match ctx.scan_preferences.get_preference_string("vendor_version") {
                Some(vendor) => format!("Mozilla/5.0 [en] (X11, U; {vendor})"),
                _ => format!(
                    "Mozilla/5.0 [en] (X11, U; {}_{})",
                    env!("CARGO_PKG_NAME"),
                    env!("CARGO_PKG_VERSION")
                ),
            };
            script_ctx
                .set_single_kb_item(
                    KbKey::GlobalSettings(GlobalSettings::HttpUserAgent),
                    ua.clone(),
                )
                .await
                .map_err(|e| StorageError::NotFound(e.to_string()))?;
            Ok(ua)
        }
    }
}

struct Handle {
    pub handle_id: i32,
    pub header_items: Vec<(String, String)>,
    pub http_code: u16,
    pub ca_cert: Option<String>,
}

#[derive(Default)]
pub struct NaslHttp2 {
    handles: Arc<Mutex<Vec<Handle>>>,
}

async fn lock_handles(
    handles: &Arc<Mutex<Vec<Handle>>>,
) -> Result<MutexGuard<'_, Vec<Handle>>, FnError> {
    // we actually need to panic as a lock error is fatal
    // alternatively we need to add a poison error on FnError
    Ok(Arc::as_ref(handles).lock().await)
}

/// Return the next available handle ID
fn next_handle_id(handles: &MutexGuard<Vec<Handle>>) -> i32 {
    // Note that the first handle ID we will
    // hand out is an arbitrary high number, this is only to help
    // debugging.
    let mut new_val: i32 = 9000;
    if handles.is_empty() {
        return new_val;
    }

    let mut list = handles.iter().map(|x| x.handle_id).collect::<Vec<i32>>();
    list.sort();

    for (i, v) in list.iter().enumerate() {
        if i == list.len() - 1 {
            new_val = v + 1;
            break;
        }
        if new_val != list[i] {
            break;
        }

        new_val += 1;
    }
    new_val
}

/// NoVerifier is to allow insecure connections
#[derive(Debug)]
pub struct NoVerifier;

/// DANGER: This custom implementation of the SeverCertVerifier
/// is really dangerous and return success for all and everything.
impl ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA1,
            rustls::SignatureScheme::ECDSA_SHA1_Legacy,
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
            rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::ED448,
        ]
    }
}

impl NaslHttp2 {
    #[allow(clippy::too_many_arguments)]
    async fn request(
        &self,
        ctx: &ScanCtx,
        script_ctx: &ScriptCtx<'_>,
        ip_str: &str,
        port: u16,
        uri: String,
        data: Vec<u8>,
        method: Method,
        handle: &mut Handle,
        tls: bool,
    ) -> Result<(Parts, Vec<u8>), HttpError> {
        let tcp = TcpStream::connect(format!("{ip_str}:{port}"))
            .await
            .map_err(HttpError::from)?;
        if !tls {
            return self
                .send_h2(ctx, script_ctx, tcp, uri, data, method, handle)
                .await;
        }
        // Establish TCP connection to the server.
        let provider = Arc::new(aws_lc_rs::default_provider());
        let mut config = if let Some(pem) = handle.ca_cert.clone() {
            let mut root_store = RootCertStore::empty();
            let mut cert_reader = Cursor::new(pem);
            root_store.add_parsable_certificates(
                rustls::pki_types::pem::ReadIter::new(&mut cert_reader).map(|res| res.unwrap()),
            );

            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| HttpError::Custom(e.to_string()))?
                .with_root_certificates(root_store)
                .with_no_client_auth()
        } else {
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| HttpError::Custom(e.to_string()))?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoVerifier))
                .with_no_client_auth()
        };

        // For HTTP/2. For older HTTP versions should not be set,
        config.alpn_protocols = vec![b"h2".to_vec()];
        let server_name = ip_str.to_owned().try_into().unwrap();

        let connector = TlsConnector::from(Arc::new(config));
        let stream = connector
            .connect(server_name, tcp)
            .await
            .map_err(HttpError::from)?;

        self.send_h2(ctx, script_ctx, stream, uri, data, method, handle)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn send_h2<S>(
        &self,
        ctx: &ScanCtx,
        script_ctx: &ScriptCtx<'_>,
        stream: S,
        uri: String,
        data: Vec<u8>,
        method: Method,
        handle: &mut Handle,
    ) -> Result<(Parts, Vec<u8>), HttpError>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (h2, connection) = client::handshake(stream).await.map_err(HttpError::from)?;

        tokio::spawn(async move {
            if let Err(e) = connection.await {
                tracing::debug!(%e, "h2 connection closed");
            }
        });

        let mut h2 = h2.ready().await.map_err(HttpError::from)?;
        let ua = get_user_agent(ctx, script_ctx)
            .await
            .map_err(|e| HttpError::Custom(e.to_string()))?;
        // Prepare the HTTP request to send to the server.
        let mut request = Request::builder();

        request = request.header("User-Agent", &ua);
        // add custom headers
        for (k, v) in handle.header_items.iter() {
            // filter out
            match k.trim().to_ascii_lowercase().as_str() {
                "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding"
                | "upgrade" => continue,
                _ => {}
            }
            request = request.header(k, v);
        }

        let request = request.method(method).uri(uri).body(()).unwrap();

        // Send the request. The second tuple item allows the caller
        // to stream a request body.
        let (response, mut send_stream) = h2.send_request(request, false)?;
        send_stream.send_data(data.into(), true)?;
        let (head, mut body) = match response.await {
            Ok(r) => r.into_parts(),
            Err(_) => {
                return Err(HttpError::Custom("no_response".to_string()));
            }
        };

        // The `flow_control` handle allows the caller to manage
        // flow control.
        //
        // Whenever data is received, the caller is responsible for
        // releasing capacity back to the server once it has freed
        // the data from memory.
        let mut flow_control = body.flow_control().clone();

        let mut resp = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.map_err(HttpError::from)?;

            resp.extend_from_slice(&chunk);
            // Let the server send more data.
            let _ = flow_control.release_capacity(chunk.len());
        }

        Ok((head, resp))
    }

    /// Perform request with the given method.
    async fn http2_req(
        &self,
        register: &Register,
        ctx: &ScanCtx,
        script_ctx: &ScriptCtx<'_>,
        method: Method,
    ) -> Result<NaslValue, FnError> {
        let handle_id = match register.local_nasl_value("handle") {
            Ok(NaslValue::Number(x)) => *x as i32,
            _ => return Err(ArgumentError::WrongArgument("Invalid handle ID".to_string()).into()),
        };

        let mut handles = lock_handles(&self.handles).await?;
        let (_, handle) = handles
            .iter_mut()
            .enumerate()
            .find(|(_i, h)| h.handle_id == handle_id)
            .ok_or(HttpError::HandleIdNotFound(handle_id))?;

        let item: String = register
            .local_nasl_value("item")
            .ok()
            .map(|x| x.to_string())
            .ok_or(FnError::missing_argument("item"))?;

        let schema: String = match register.local_nasl_value("schema") {
            Ok(x) => {
                if x.to_string() == *"http" || x.to_string() == *"https" {
                    x.to_string()
                } else {
                    "https".to_string()
                }
            }
            _ => "https".to_string(),
        };

        let timeout = match register.local_nasl_value("timeout") {
            Ok(NaslValue::Number(t)) => Duration::from_secs(*t as u64),
            _ => Duration::from_secs(TIMEOUT_SEC),
        };

        let data: Vec<u8> = match register.local_nasl_value("data") {
            Ok(x) => Vec::from(x),
            _ => Vec::new(),
        };

        let port = match register.local_nasl_value("port") {
            Ok(NaslValue::Number(x)) => *x as u16,
            _ => 0u16,
        };

        let target_str = script_ctx.target().original_target_str();

        let mut uri: String;
        if port != 80 && port != 443 {
            uri = format!("{schema}://{target_str}:{port}");
        } else {
            uri = format!("{schema}://{target_str}")
        }

        uri = format!("{uri}{item}");
        let tls = schema == "https";
        let (head, body) = match tokio::time::timeout(
            timeout,
            self.request(
                ctx, script_ctx, target_str, port, uri, data, method, handle, tls,
            ),
        )
        .await
        {
            Ok(Ok(res)) => res,
            Ok(Err(e)) => {
                // Same format as C. The error is returned to the script.
                if matches!(&e, HttpError::H2(_))
                    || matches!(&e, HttpError::Custom(m) if m == "no_response")
                {
                    let version = check_server_http_version(target_str, port, tls).await;
                    let msg =
                        format!("Error sending request: {e} (server HTTP version: {version})");
                    tracing::warn!("http2_req: {msg}");
                    return Ok(NaslValue::String(msg));
                }
                tracing::warn!("http2_req: Error sending request: {e}");
                return Ok(NaslValue::Null);
            }
            Err(_) => {
                tracing::warn!("http2_req: Error sending request: timed out");
                return Ok(NaslValue::Null);
            }
        };

        handle.http_code = head.status.as_u16();
        // Mimic libcurl's raw header output as returned by the C implementation
        let version = match head.version {
            http::Version::HTTP_2 => "HTTP/2",
            http::Version::HTTP_3 => "HTTP/3",
            http::Version::HTTP_11 => "HTTP/1.1",
            http::Version::HTTP_10 => "HTTP/1.0",
            http::Version::HTTP_09 => "HTTP/0.9",
            _ => "HTTP/2",
        };
        let mut header_str = format!("{version} {} \r\n", head.status.as_u16());
        for (k, v) in head.headers.iter() {
            header_str.push_str(&format!(
                "{}: {}\r\n",
                k.as_str(),
                String::from_utf8_lossy(v.as_bytes())
            ))
        }
        match String::from_utf8(body.clone()) {
            Ok(s) => {
                header_str.push_str("\r\n");
                header_str.push_str(&s);
                Ok(NaslValue::String(header_str))
            }
            Err(_) => {
                let mut vec = header_str.into_bytes();
                let mut vec2 = "\r\n".to_string().into_bytes();
                vec.append(&mut vec2);
                vec.extend(&body);
                Ok(NaslValue::Data(vec))
            }
        }
    }

    /// Wrapper function for GET request. See http2_req
    #[nasl_function]
    async fn get(
        &self,
        register: &Register,
        ctx: &ScanCtx,
        script_ctx: &ScriptCtx<'_>,
    ) -> Result<NaslValue, FnError> {
        self.http2_req(register, ctx, script_ctx, Method::GET).await
    }

    /// Wrapper function for POST request. See http2_req
    #[nasl_function]
    async fn post(
        &self,
        register: &Register,
        ctx: &ScanCtx,
        script_ctx: &ScriptCtx<'_>,
    ) -> Result<NaslValue, FnError> {
        self.http2_req(register, ctx, script_ctx, Method::POST)
            .await
    }

    /// Wrapper function for PUT request. See http2_req
    #[nasl_function]
    async fn put(
        &self,
        register: &Register,
        ctx: &ScanCtx,
        script_ctx: &ScriptCtx<'_>,
    ) -> Result<NaslValue, FnError> {
        self.http2_req(register, ctx, script_ctx, Method::PUT).await
    }

    /// Wrapper function for HEAD request. See http2_req
    #[nasl_function]
    async fn head(
        &self,
        register: &Register,
        ctx: &ScanCtx,
        script_ctx: &ScriptCtx<'_>,
    ) -> Result<NaslValue, FnError> {
        self.http2_req(register, ctx, script_ctx, Method::HEAD)
            .await
    }

    /// Wrapper function for DELETE request. See http2_req
    #[nasl_function]
    async fn delete(
        &self,
        register: &Register,
        ctx: &ScanCtx,
        script_ctx: &ScriptCtx<'_>,
    ) -> Result<NaslValue, FnError> {
        self.http2_req(register, ctx, script_ctx, Method::DELETE)
            .await
    }

    /// Creates a handle for http requests
    /// nasl params
    ///   - Handle identifier. Null on error.
    ///
    /// On success the function returns a and integer with the handle
    /// identifier. Null on error.
    #[nasl_function(named(ca_cert))]
    async fn handle(&self, ca_cert: Option<String>) -> Result<NaslValue, FnError> {
        let mut handles = lock_handles(&self.handles).await?;
        let handle_id = next_handle_id(&handles);
        let h = Handle {
            handle_id,
            header_items: Vec::default(),
            http_code: 0,
            ca_cert,
        };
        handles.push(h);

        Ok(NaslValue::Number(handle_id as i64))
    }

    /// Close a handle for http requests previously initialized
    /// nasl positional param
    ///   - The handle identifier for the handle to be closed
    ///
    /// The function returns an integer.
    /// O on success, -1 on error.
    #[nasl_function]
    async fn close_handle(&self, handle: i32) -> Result<NaslValue, FnError> {
        let mut handles = lock_handles(&self.handles).await?;
        match handles
            .iter_mut()
            .enumerate()
            .find(|(_i, h)| h.handle_id == handle)
        {
            Some((i, _h)) => {
                handles.remove(i);
                Ok(NaslValue::Number(0))
            }
            _ => Err(HttpError::HandleIdNotFound(handle).with(ReturnValue(-1))),
        }
    }

    /// Get the http response code after performing a HTTP request.
    /// nasl named param
    ///   - handle The handle identifier
    ///
    /// On success the function returns an integer
    /// representing the http code response. Null on error.
    #[nasl_function]
    async fn get_response_code(&self, register: &Register) -> Result<NaslValue, FnError> {
        let handle_id = match register.local_nasl_value("handle") {
            Ok(NaslValue::Number(x)) => *x as i32,
            _ => {
                return Err(ArgumentError::WrongArgument(("Invalid handle ID").to_string()).into());
            }
        };

        let mut handles = lock_handles(&self.handles).await?;
        match handles
            .iter_mut()
            .enumerate()
            .find(|(_i, h)| h.handle_id == handle_id)
        {
            Some((_i, handle)) => Ok(NaslValue::Number(handle.http_code as i64)),
            _ => Err(HttpError::HandleIdNotFound(handle_id).into()),
        }
    }

    /// Set a custom header element in the header
    /// nasl named param
    ///   - handle The handle identifier
    ///   - header_item A string to add to the header
    ///
    /// On success the function returns an integer. 0 on success. Null on error.
    #[nasl_function]
    async fn set_custom_header(&self, register: &Register) -> Result<NaslValue, FnError> {
        let header_item = match register.local_nasl_value("header_item") {
            Ok(NaslValue::String(x)) => x,
            _ => return Err(FnError::missing_argument("No command passed")),
        };

        let (key, val) = match header_item.split_once(":") {
            Some(a) => a,
            None => return Err(FnError::wrong_unnamed_argument("key:value", header_item)),
        };

        let handle_id = match register.local_nasl_value("handle") {
            Ok(NaslValue::Number(x)) => *x as i32,
            _ => {
                return Err(ArgumentError::WrongArgument(("Invalid handle ID").to_string()).into());
            }
        };

        let mut handles = lock_handles(&self.handles).await?;
        match handles
            .iter_mut()
            .enumerate()
            .find(|(_i, h)| h.handle_id == handle_id)
        {
            Some((_i, h)) => {
                h.header_items.push((
                    key.trim_start().trim_end().to_string(),
                    val.trim_start().trim_end().to_string(),
                ));
                Ok(NaslValue::Number(0))
            }
            _ => Err(HttpError::HandleIdNotFound(handle_id).into()),
        }
    }
}

function_set! {
    NaslHttp2,
    (
        (NaslHttp2::handle, "http2_handle"),
        (NaslHttp2::close_handle, "http2_close_handle"),
        (NaslHttp2::get_response_code, "http2_get_response_code"),
        (NaslHttp2::set_custom_header, "http2_set_custom_header"),
        (NaslHttp2::get, "http2_get"),
        (NaslHttp2::head, "http2_head"),
        (NaslHttp2::post, "http2_post"),
        (NaslHttp2::delete, "http2_delete"),
        (NaslHttp2::put, "http2_put"),
    )
}

// ####### HTTP ##########

pub struct NaslHttp;

#[nasl_function]
async fn close_socket(sockets: &mut NaslSockets, socket_fd: usize) -> Result<(), FnError> {
    close_shared(sockets, socket_fd)
}

#[nasl_function(named(timeout, transport, bufsz))]
async fn open_socket(
    ctx: &ScanCtx,
    script_ctx: &ScriptCtx<'_>,
    sockets: &mut NaslSockets,
    port: Port,
    timeout: Option<i64>,
    transport: Option<i64>,
    bufsz: Option<i64>,
) -> Result<NaslValue, FnError> {
    open_sock_tcp_shared(
        ctx,
        script_ctx,
        sockets,
        port,
        timeout,
        transport,
        bufsz.or(Some(65535)),
    )
    .await
}

fn build_encode_url(keyword: Method, item: String, httpver: &str) -> String {
    format!("{keyword} {item} {httpver} ")
}

async fn http_req_shared(
    ctx: &ScanCtx,
    script_ctx: &ScriptCtx<'_>,
    keyword: Method,
    port: Port,
    item: String,
    data: Option<NaslValue>,
) -> Result<NaslValue, FnError> {
    let p: u16 = port.into();
    let tmp_key = format!("http/{p}");
    let mut request = match script_ctx
        .get_single_kb_item::<i32>(&KbKey::from(tmp_key))
        .await?
    {
        x if (x == 11 || x <= 0) => {
            //TODO: use plug_get_host_fqdn and do it for all vhosts.
            let hostname = script_ctx.target().ip_addr().to_string();

            let user_agent = get_user_agent(ctx, script_ctx).await?;
            let hostreader = match p {
                80 | 443 => hostname,
                _ => format!("{hostname}/{p}"),
            };

            let url = build_encode_url(keyword, item, "HTTP/1.1");
            format!(
                "{url}\r\n\
                     Connection: Close\r\n\
                     Host: {hostreader}\r\n\
                     Pragma: no-cache\r\n\
                     Cache-Control: no-cache\r\n\
                     User-Agent: {user_agent}\r\n\
                     Accept: image/gif, image/x-xbitmap, image/jpeg, image/pjpeg, image/png, */*\r\n\
                     Accept-Language: en\r\n\
                     Accept-Charset: iso-8859-1,*,utf-8\r\n"
            )
        }
        _ => build_encode_url(keyword, item, "HTTP/1.0"),
    };

    let tmp_key = format!("/tmp/http/auth/{p}");
    match script_ctx.get_kb_item(&KbKey::from(tmp_key)).await?.first() {
        Some(KbItem::String(a)) => request.push_str(a),
        _ => request.push_str("http/auth"),
    };

    match data {
        Some(data) => {
            let len = Vec::<u8>::from(&data).len();
            let content = format!("Content-Length: {len}\r\n\r\n");
            request.push_str(&content);
        }
        None => request.push_str("\r\n"),
    };

    Ok(NaslValue::Data(request.into()))
}

#[nasl_function(named(port, item))]
async fn get(
    ctx: &ScanCtx,
    script_ctx: &ScriptCtx<'_>,
    port: Port,
    item: String,
) -> Result<NaslValue, FnError> {
    http_req_shared(ctx, script_ctx, Method::GET, port, item, None).await
}

#[nasl_function]
async fn head(
    ctx: &ScanCtx,
    script_ctx: &ScriptCtx<'_>,
    port: Port,
    item: String,
    data: Option<NaslValue>,
) -> Result<NaslValue, FnError> {
    http_req_shared(ctx, script_ctx, Method::HEAD, port, item, data).await
}

#[nasl_function]
async fn post(
    ctx: &ScanCtx,
    script_ctx: &ScriptCtx<'_>,
    port: Port,
    item: String,
    data: Option<NaslValue>,
) -> Result<NaslValue, FnError> {
    http_req_shared(ctx, script_ctx, Method::POST, port, item, data).await
}

#[nasl_function]
async fn delete(
    ctx: &ScanCtx,
    script_ctx: &ScriptCtx<'_>,
    port: Port,
    item: String,
    data: Option<NaslValue>,
) -> Result<NaslValue, FnError> {
    http_req_shared(ctx, script_ctx, Method::DELETE, port, item, data).await
}

#[nasl_function]
async fn put(
    ctx: &ScanCtx,
    script_ctx: &ScriptCtx<'_>,
    port: Port,
    item: String,
    data: Option<NaslValue>,
) -> Result<NaslValue, FnError> {
    http_req_shared(ctx, script_ctx, Method::PUT, port, item, data).await
}

#[nasl_function]
fn cgi_bin(ctx: &ScanCtx) -> String {
    ctx.scan_params()
        .find(|x| x.id == "cgi-path")
        .map_or("/cgi-bin:/scripts".to_string(), |x| x.value.clone())
}

function_set! {
    NaslHttp,
    (
        (close_socket, "http_close_socket"),
        (open_socket, "http_open_socket"),
        (get, "http_get"),
        (head, "http_head"),
        (post, "http_post"),
        (delete, "http_delete"),
        (put, "http_put"),
        (cgi_bin, "cgibin"),
    )
}

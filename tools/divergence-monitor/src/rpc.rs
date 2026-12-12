use std::io::{Read as _, Write as _};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use base64::Engine as _;
use sonic_rs::{JsonValueTrait as _, Value, json};
use thiserror::Error;

const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
const MAX_REPLY_DEPTH: usize = 32;
const MAX_ERROR_BYTES: usize = 512;
const HEAD_END: &[u8] = b"\r\n\r\n";
const RPC_NOT_FOUND: i64 = -5;
pub(crate) const MAX_TEXT_BYTES: usize = 256;

#[derive(Debug, Error)]
pub(crate) enum ConfigError {
    #[error("cannot read the auth file {path}")]
    AuthFile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("the auth file {path} does not hold one user:password line")]
    AuthFormat { path: PathBuf },
    #[error("an RPC URL carries credentials; put them in an auth file")]
    UrlCredentials,
    #[error("the RPC URL {url} is not http://host:port[/path]")]
    Url { url: String },
    #[error(
        "the RPC URL {url} is remote plain HTTP; use a loopback tunnel, or pass --allow-insecure-remote-rpc"
    )]
    InsecureRemote { url: String },
    #[error("cannot resolve RPC host {host}")]
    Resolve {
        host: String,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot resolve RPC host {host} to an address")]
    ResolveEmpty { host: String },
}

#[derive(Debug, Error)]
pub(crate) enum RpcError {
    #[error("transport failure")]
    Io(#[from] std::io::Error),
    #[error("the node sent no reply to the request")]
    Unanswered(#[source] std::io::Error),
    #[error("the host name resolves to no address")]
    NoAddress,
    #[error("the poll time budget ended")]
    BudgetEnded,
    #[error(transparent)]
    Credentials(#[from] ConfigError),
    #[error("the node refused the credentials (HTTP {status})")]
    Unauthorized { status: u16 },
    #[error("HTTP {status} without a JSON-RPC body")]
    Http { status: u16 },
    #[error("the reply is larger than {MAX_RESPONSE_BYTES} bytes")]
    TooLarge,
    #[error("the reply is nested more than {MAX_REPLY_DEPTH} levels deep")]
    TooDeep,
    #[error("malformed HTTP reply: {0}")]
    Protocol(&'static str),
    #[error("the reply header is not UTF-8")]
    HeaderEncoding(#[from] std::str::Utf8Error),
    #[error("the content length is not a count")]
    ContentLength(#[from] std::num::ParseIntError),
    #[error("the reply body is not JSON")]
    Body(#[source] sonic_rs::Error),
    #[error("cannot encode the request")]
    Encode(#[from] sonic_rs::Error),
    #[error("RPC error {code}: {message}")]
    Rpc { code: i64, message: String },
}

impl RpcError {
    pub(crate) const fn is_not_found(&self) -> bool {
        matches!(self, Self::Rpc { code, .. } if *code == RPC_NOT_FOUND)
    }

    pub(crate) const fn is_unanswered(&self) -> bool {
        matches!(self, Self::Unanswered(_))
    }

    pub(crate) fn is_timeout(&self) -> bool {
        matches!(
            self,
            Self::Io(error) | Self::Unanswered(error) if matches!(
                error.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            )
        )
    }
}

pub(crate) fn clamp(value: &str, limit: usize) -> String {
    let mut out = String::new();
    for character in value.chars() {
        let character = if character.is_control() {
            '?'
        } else {
            character
        };
        if out.len() + character.len_utf8() > limit {
            break;
        }
        out.push(character);
    }
    out
}

pub(crate) fn describe(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(source) = cause {
        text.push_str(": ");
        text.push_str(&source.to_string());
        cause = source.source();
    }
    clamp(&text, MAX_ERROR_BYTES)
}

fn authorization(path: &Path) -> Result<String, ConfigError> {
    let text = std::fs::read_to_string(path).map_err(|source| ConfigError::AuthFile {
        path: path.to_owned(),
        source,
    })?;
    let line = text.trim_end_matches(['\r', '\n']);
    match line.split_once(':') {
        Some((user, _)) if !user.is_empty() && !line.contains(['\r', '\n']) => Ok(format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(line)
        )),
        _ => Err(ConfigError::AuthFormat {
            path: path.to_owned(),
        }),
    }
}

fn host_ip_text(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host)
}

fn is_loopback_address(address: &IpAddr) -> bool {
    address.is_loopback()
        || match address {
            IpAddr::V6(address) => address
                .to_ipv4_mapped()
                .is_some_and(|address| address.is_loopback()),
            IpAddr::V4(_) => false,
        }
}

fn resolve_loopback_host(host: &str, port: u16) -> Result<Vec<SocketAddr>, ConfigError> {
    let host_text = host_ip_text(host);
    let addresses = (host_text, port)
        .to_socket_addrs()
        .map_err(|source| ConfigError::Resolve {
            host: host.to_owned(),
            source,
        })?
        .collect::<Vec<_>>();
    if addresses.is_empty() {
        return Err(ConfigError::ResolveEmpty {
            host: host.to_owned(),
        });
    }
    Ok(addresses)
}

#[derive(Debug)]
pub(crate) struct Endpoint {
    name: String,
    path: String,
    auth_file: PathBuf,
    timeout: Duration,
    loopback_addresses: Option<Vec<SocketAddr>>,
}

impl Endpoint {
    pub(crate) fn new(url: &str, auth_file: &Path, timeout: Duration) -> Result<Self, ConfigError> {
        Self::with_insecure_remote(url, auth_file, timeout, false)
    }

    pub(crate) fn new_insecure_remote(
        url: &str,
        auth_file: &Path,
        timeout: Duration,
    ) -> Result<Self, ConfigError> {
        Self::with_insecure_remote(url, auth_file, timeout, true)
    }

    fn with_insecure_remote(
        url: &str,
        auth_file: &Path,
        timeout: Duration,
        allow_insecure_remote: bool,
    ) -> Result<Self, ConfigError> {
        if url.contains('@') {
            return Err(ConfigError::UrlCredentials);
        }
        let rest = url
            .strip_prefix("http://")
            .ok_or_else(|| ConfigError::Url {
                url: url.to_owned(),
            })?;
        let (authority, path) = rest.find('/').map_or((rest, "/"), |at| rest.split_at(at));
        let Some((host, port)) = authority.rsplit_once(':') else {
            return Err(ConfigError::Url {
                url: url.to_owned(),
            });
        };
        let Ok(port_number) = port.parse::<u16>() else {
            return Err(ConfigError::Url {
                url: url.to_owned(),
            });
        };
        if host.is_empty() || path.bytes().any(|byte| byte <= b' ' || byte == 127) {
            return Err(ConfigError::Url {
                url: url.to_owned(),
            });
        }
        let loopback_addresses = if allow_insecure_remote {
            None
        } else {
            let addresses = resolve_loopback_host(host, port_number)?;
            if addresses
                .iter()
                .any(|address| !is_loopback_address(&address.ip()))
            {
                return Err(ConfigError::InsecureRemote {
                    url: url.to_owned(),
                });
            }
            Some(addresses)
        };
        authorization(auth_file)?;
        Ok(Self {
            name: authority.to_owned(),
            path: path.to_owned(),
            auth_file: auth_file.to_owned(),
            timeout,
            loopback_addresses,
        })
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn call(&self, method: &str, params: &Value) -> Result<Value, RpcError> {
        self.exchange(Instant::now() + self.timeout, method, params)
    }

    pub(crate) fn until(&self, cutoff: Instant) -> Bounded<'_> {
        Bounded {
            endpoint: self,
            cutoff,
        }
    }

    fn exchange(&self, deadline: Instant, method: &str, params: &Value) -> Result<Value, RpcError> {
        remaining(deadline)?;
        let authorization = authorization(&self.auth_file)?;
        let body = sonic_rs::to_vec(&json!({
            "jsonrpc": "1.0",
            "id": "divergence-monitor",
            "method": method,
            "params": params,
        }))?;
        let mut stream = match &self.loopback_addresses {
            Some(addresses) => connect(addresses.iter().copied(), deadline)?,
            None => connect(self.name.to_socket_addrs()?, deadline)?,
        };
        let mut request = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nAuthorization: {authorization}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.path,
            self.name,
            body.len()
        )
        .into_bytes();
        request.extend_from_slice(&body);
        let mut sent = 0;
        while sent < request.len() {
            stream.set_write_timeout(Some(remaining(deadline)?))?;
            match stream.write(&request[sent..])? {
                0 => return Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into()),
                count => sent += count,
            }
        }
        parse_reply(&read_reply(&mut stream, deadline)?)
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Bounded<'a> {
    endpoint: &'a Endpoint,
    cutoff: Instant,
}

impl Bounded<'_> {
    pub(crate) fn name(&self) -> &str {
        self.endpoint.name()
    }

    pub(crate) fn call(&self, method: &str, params: &Value) -> Result<Value, RpcError> {
        let own = Instant::now() + self.endpoint.timeout;
        self.endpoint
            .exchange(own.min(self.cutoff), method, params)
            .map_err(|error| {
                if error.is_timeout() && Instant::now() >= self.cutoff {
                    RpcError::BudgetEnded
                } else {
                    error
                }
            })
    }
}

fn connect(
    addresses: impl IntoIterator<Item = SocketAddr>,
    deadline: Instant,
) -> Result<TcpStream, RpcError> {
    let mut failure = RpcError::NoAddress;
    for address in addresses {
        match TcpStream::connect_timeout(&address, remaining(deadline)?) {
            Ok(stream) => return Ok(stream),
            Err(error) => failure = error.into(),
        }
    }
    Err(failure)
}

fn remaining(deadline: Instant) -> Result<Duration, std::io::Error> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::TimedOut))
}

fn find_head_end(buffer: &[u8], from: usize) -> Option<usize> {
    buffer
        .get(from..)?
        .windows(HEAD_END.len())
        .position(|window| window == HEAD_END)
        .map(|at| from + at)
}

struct Head {
    status: u16,
    length: Option<usize>,
}

impl Head {
    fn parse(raw: &[u8]) -> Result<Self, RpcError> {
        let mut lines = std::str::from_utf8(raw)?.split("\r\n");
        let status = lines
            .next()
            .and_then(|line| line.split(' ').nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .ok_or(RpcError::Protocol("no status code"))?;
        let mut length = None;
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            if name.eq_ignore_ascii_case("transfer-encoding")
                && !value.eq_ignore_ascii_case("identity")
            {
                return Err(RpcError::Protocol("chunked transfer encoding"));
            }
            if name.eq_ignore_ascii_case("content-length")
                && length.replace(value.parse::<usize>()?).is_some()
            {
                return Err(RpcError::Protocol("repeated content length"));
            }
        }
        Ok(Self { status, length })
    }
}

enum Framing {
    Head { scanned: usize },
    Sized { total: usize },
    Close,
}

fn before_reply(error: std::io::Error, reply: &[u8]) -> RpcError {
    if reply.is_empty() {
        RpcError::Unanswered(error)
    } else {
        RpcError::Io(error)
    }
}

fn read_reply(stream: &mut TcpStream, deadline: Instant) -> Result<Vec<u8>, RpcError> {
    let mut reply = Vec::new();
    let mut chunk = [0_u8; 16 * 1024];
    let mut framing = Framing::Head { scanned: 0 };
    loop {
        if let Framing::Head { scanned } = framing {
            framing = match find_head_end(&reply, scanned.saturating_sub(HEAD_END.len() - 1)) {
                None => Framing::Head {
                    scanned: reply.len(),
                },
                Some(split) => match Head::parse(&reply[..split])?.length {
                    None => Framing::Close,
                    Some(length) => Framing::Sized {
                        total: (split + HEAD_END.len())
                            .checked_add(length)
                            .filter(|total| *total <= MAX_RESPONSE_BYTES)
                            .ok_or(RpcError::TooLarge)?,
                    },
                },
            };
        }
        if matches!(framing, Framing::Sized { total } if reply.len() >= total) {
            return Ok(reply);
        }
        let count = remaining(deadline)
            .and_then(|wait| stream.set_read_timeout(Some(wait)))
            .and_then(|()| stream.read(&mut chunk))
            .map_err(|error| before_reply(error, &reply))?;
        if count == 0 {
            if reply.is_empty() {
                return Err(RpcError::Unanswered(
                    std::io::ErrorKind::UnexpectedEof.into(),
                ));
            }
            return Ok(reply);
        }
        reply.extend_from_slice(&chunk[..count]);
        if reply.len() > MAX_RESPONSE_BYTES {
            return Err(RpcError::TooLarge);
        }
    }
}

fn refuse_deep_nesting(body: &[u8]) -> Result<(), RpcError> {
    let (mut depth, mut in_string, mut escaped) = (0_usize, false, false);
    for &byte in body {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'[' | b'{' => {
                depth += 1;
                if depth > MAX_REPLY_DEPTH {
                    return Err(RpcError::TooDeep);
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

fn parse_reply(reply: &[u8]) -> Result<Value, RpcError> {
    let split = find_head_end(reply, 0).ok_or(RpcError::Protocol("no header terminator"))?;
    let head = Head::parse(&reply[..split])?;
    let mut body = &reply[split + HEAD_END.len()..];
    if let Some(length) = head.length {
        body = body
            .get(..length)
            .ok_or(RpcError::Protocol("body shorter than its content length"))?;
    }
    let status = head.status;
    if status == 401 || status == 403 {
        return Err(RpcError::Unauthorized { status });
    }
    refuse_deep_nesting(body)?;
    let envelope = match sonic_rs::from_slice::<Value>(body) {
        Ok(envelope) => envelope,
        Err(source) if status == 200 => return Err(RpcError::Body(source)),
        Err(_) => return Err(RpcError::Http { status }),
    };
    if let Some(error) = envelope.get("error").filter(|error| !error.is_null()) {
        return Err(RpcError::Rpc {
            code: error
                .get("code")
                .and_then(|code| code.as_i64())
                .ok_or(RpcError::Protocol("RPC error without a numeric code"))?,
            message: clamp(
                error
                    .get("message")
                    .and_then(|message| message.as_str())
                    .unwrap_or_default(),
                MAX_TEXT_BYTES,
            ),
        });
    }
    if status != 200 {
        return Err(RpcError::Http { status });
    }
    envelope
        .get("result")
        .cloned()
        .ok_or(RpcError::Protocol("reply without a result"))
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};
    use std::path::PathBuf;
    use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
    use std::thread::JoinHandle;
    use std::time::Duration;

    use sonic_rs::JsonValueTrait as _;
    use thiserror::Error;

    use super::{ConfigError, Endpoint, MAX_TEXT_BYTES, RpcError, clamp, describe, parse_reply};

    #[derive(Debug, Error)]
    enum TestError {
        #[error(transparent)]
        Io(#[from] std::io::Error),
        #[error(transparent)]
        Config(#[from] ConfigError),
    }

    fn auth_file(contents: &str) -> Result<(tempfile::TempDir, PathBuf), TestError> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("auth");
        std::fs::write(&path, contents)?;
        Ok((dir, path))
    }

    fn connect(url: &str, timeout: Duration) -> Result<(Endpoint, tempfile::TempDir), TestError> {
        let (dir, path) = auth_file("u:p")?;
        Ok((Endpoint::new(url, &path, timeout)?, dir))
    }

    const DEADLINE: Duration = Duration::from_secs(1);

    // CORE-08
    #[test]
    fn a_refused_address_falls_through_to_the_next_address_of_the_host() -> Result<(), TestError> {
        let refused_listener = TcpListener::bind("127.0.0.1:0")?;
        let refused = refused_listener.local_addr()?;
        let open = TcpListener::bind("127.0.0.1:0")?;
        drop(refused_listener);
        let stream = super::connect(
            [refused, open.local_addr()?],
            std::time::Instant::now() + DEADLINE,
        );
        assert_eq!(
            stream.ok().and_then(|stream| stream.peer_addr().ok()),
            Some(open.local_addr()?)
        );
        Ok(())
    }

    // CORE-08
    #[test]
    fn credentials_never_come_from_the_url_and_never_reach_debug_output() -> Result<(), TestError> {
        let (_dir, auth) = auth_file("u:p")?;
        for url in [
            "http://alice:s3cretpw@127.0.0.1:8332",
            "https://alice:s3cretpw@127.0.0.1:8332",
            "HTTP://alice:s3cretpw@127.0.0.1:8332",
            "alice:s3cretpw@127.0.0.1:8332",
            "https://alice:s3cr/etpw@127.0.0.1:8332",
        ] {
            let refused = Endpoint::new(url, &auth, Duration::from_secs(1));
            assert!(matches!(refused, Err(ConfigError::UrlCredentials)), "{url}");
            let shown = refused
                .err()
                .map(|error| describe(&error))
                .unwrap_or_default();
            assert!(
                !shown.contains("s3cr") && !shown.contains("alice"),
                "{shown}"
            );
        }
        assert!(matches!(
            Endpoint::new("https://127.0.0.1:8332", &auth, Duration::from_secs(1)),
            Err(ConfigError::Url { .. })
        ));
        let (_bad_dir, bad) = auth_file("no-separator")?;
        assert!(matches!(
            Endpoint::new("http://127.0.0.1:8332", &bad, Duration::from_secs(1)),
            Err(ConfigError::AuthFormat { .. })
        ));
        let (_cookie_dir, cookie) = auth_file("__cookie__:hunter2\n")?;
        let node = Endpoint::new("http://127.0.0.1:8332", &cookie, Duration::from_secs(1))?;
        assert_eq!(node.name(), "127.0.0.1:8332");
        let debug = format!("{node:?}");
        assert!(!debug.contains("hunter2"));
        assert!(!debug.contains("X19jb29raWVfXzpodW50ZXIy"));
        Ok(())
    }

    // CORE-08
    #[test]
    fn remote_plain_http_needs_an_explicit_operator_opt_in() -> Result<(), TestError> {
        let (_dir, auth) = auth_file("u:p")?;
        for url in ["http://10.0.0.5:8332", "http://192.0.2.10:8332"] {
            assert!(matches!(
                Endpoint::new(url, &auth, Duration::from_secs(1)),
                Err(ConfigError::InsecureRemote { .. })
            ));
            assert!(
                Endpoint::new_insecure_remote(url, &auth, Duration::from_secs(1)).is_ok(),
                "{url}"
            );
        }
        assert!(
            Endpoint::new_insecure_remote("http://example.com:8332", &auth, Duration::from_secs(1))
                .is_ok()
        );
        for url in [
            "http://127.0.0.1:8332",
            "http://[::1]:8332",
            "http://[::ffff:127.0.0.1]:8332",
            "http://localhost:8332",
        ] {
            assert!(
                Endpoint::new(url, &auth, Duration::from_secs(1)).is_ok(),
                "{url}"
            );
        }
        Ok(())
    }

    fn serve_until_released(
        send: impl FnOnce(&mut TcpStream, &Receiver<()>) -> std::io::Result<()> + Send + 'static,
    ) -> Result<(String, Sender<()>, JoinHandle<()>), TestError> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let url = format!("http://{}", listener.local_addr()?);
        let (release, released) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let _ignored = send(&mut stream, &released);
            }
        });
        Ok((url, release, worker))
    }

    const HOLD: Duration = Duration::from_secs(30);

    fn call_after_sending(
        bytes: Vec<u8>,
        timeout: Duration,
    ) -> Result<Result<sonic_rs::Value, RpcError>, TestError> {
        let (url, release, worker) = serve_until_released(move |stream, released| {
            stream.write_all(&bytes)?;
            let _held = released.recv_timeout(HOLD);
            Ok(())
        })?;
        let (node, _dir) = connect(&url, timeout)?;
        let reply = node.call("getblockcount", &sonic_rs::json!([]));
        let _released = release.send(());
        let _joined = worker.join();
        Ok(reply)
    }

    fn call_that_gets_no_reply(
        close: bool,
        timeout: Duration,
    ) -> Result<(Result<sonic_rs::Value, RpcError>, String), TestError> {
        let (seen, request) = mpsc::channel();
        let (url, release, worker) = serve_until_released(move |stream, released| {
            let mut bytes = [0_u8; 4096];
            let count = stream.read(&mut bytes)?;
            let _sent = seen.send(String::from_utf8_lossy(&bytes[..count]).into_owned());
            if !close {
                let _held = released.recv_timeout(HOLD);
            }
            Ok(())
        })?;
        let (node, _dir) = connect(&url, timeout)?;
        let reply = node.call(
            "setconsensusquarantine",
            &sonic_rs::json!(["divergence-monitor", "test"]),
        );
        let _released = release.send(());
        let _joined = worker.join();
        Ok((reply, request.try_recv().unwrap_or_default()))
    }

    // CORE-09
    #[test]
    fn a_request_that_was_sent_and_got_no_reply_byte_has_no_answer() -> Result<(), TestError> {
        for close in [true, false] {
            let (reply, request) = call_that_gets_no_reply(close, DEADLINE)?;
            assert!(
                request.contains("\"method\":\"setconsensusquarantine\""),
                "close {close}: {request}"
            );
            assert!(
                matches!(&reply, Err(error) if error.is_unanswered()),
                "close {close}"
            );
        }
        Ok(())
    }

    // CORE-09
    #[test]
    fn a_reply_that_began_is_an_answer_even_when_it_is_cut_short_or_refused()
    -> Result<(), TestError> {
        let cut = call_after_sending(b"HTTP/1.1 200 OK\r\nContent-Le".to_vec(), DEADLINE)?;
        let refused = call_after_sending(
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n".to_vec(),
            DEADLINE,
        )?;
        for reply in [cut, refused] {
            assert!(matches!(&reply, Err(error) if !error.is_unanswered()));
        }
        Ok(())
    }

    // CORE-09
    #[test]
    fn a_deadline_that_ends_before_the_request_is_sent_is_not_a_missing_answer()
    -> Result<(), TestError> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let (node, _dir) = connect(
            &format!("http://{}", listener.local_addr()?),
            Duration::ZERO,
        )?;
        let reply = node.call("setconsensusquarantine", &sonic_rs::json!([]));
        assert!(matches!(&reply, Err(error) if error.is_timeout() && !error.is_unanswered()));
        assert!(matches!(
            listener.accept(),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
        ));
        Ok(())
    }

    // CORE-08
    #[test]
    fn a_reply_ends_at_its_content_length_and_a_trickle_ends_at_one_deadline()
    -> Result<(), TestError> {
        let reply = call_after_sending(
            b"HTTP/1.1 200 OK\r\nContent-Length: 32\r\n\r\n{\"result\":7,\"error\":null,\"id\":1}"
                .to_vec(),
            DEADLINE,
        )?;
        assert!(matches!(reply, Ok(value) if value.as_u64() == Some(7)));

        let (url, release, worker) = serve_until_released(|stream, released| {
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")?;
            for _ in 0..300 {
                match released.recv_timeout(Duration::from_millis(100)) {
                    Err(RecvTimeoutError::Timeout) => stream.write_all(b" ")?,
                    Ok(()) | Err(RecvTimeoutError::Disconnected) => break,
                }
            }
            Ok(())
        })?;
        let (node, _dir) = connect(&url, DEADLINE)?;
        let reply = node.call("getblockcount", &sonic_rs::json!([]));
        let _released = release.send(());
        let _joined = worker.join();
        assert!(matches!(
            reply,
            Err(RpcError::Io(error)) if matches!(error.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock)
        ));
        Ok(())
    }

    // CORE-08
    #[test]
    fn replies_separate_rpc_verdicts_from_operational_failures() {
        let not_found = parse_reply(
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 70\r\n\r\n{\"result\":null,\"error\":{\"code\":-5,\"message\":\"Block not found\"},\"id\":1}",
        );
        assert!(matches!(&not_found, Err(error) if error.is_not_found()));
        assert!(matches!(
            parse_reply(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n"),
            Err(RpcError::Unauthorized { status: 401 })
        ));
        assert!(matches!(
            parse_reply(b"HTTP/1.1 503 Service Unavailable\r\n\r\nbusy"),
            Err(RpcError::Http { status: 503 })
        ));
        assert!(matches!(
            parse_reply(b"HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n{\"result\":7,\"error\":null,\"id\":1}"),
            Err(RpcError::Protocol(_))
        ));
        assert!(matches!(
            parse_reply(b"HTTP/1.1 200 OK\r\nContent-Length: 32\r\n\r\n{\"result\":7,\"error\":null,\"id\":1}"),
            Ok(value) if value.as_u64() == Some(7)
        ));
        assert!(matches!(
            parse_reply(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\n{} "),
            Err(RpcError::Protocol(_))
        ));
        assert!(matches!(
            parse_reply(b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n{}"),
            Err(RpcError::ContentLength(_))
        ));
    }

    fn framed(body: &[u8]) -> Vec<u8> {
        let mut reply =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        reply.extend_from_slice(body);
        reply
    }

    fn nested_reply(levels: usize, object: bool) -> Vec<u8> {
        let (open, close) = if object { ("{\"a\":", "}") } else { ("[", "]") };
        let (open, close) = (open.repeat(levels - 1), close.repeat(levels - 1));
        framed(format!("{{\"result\":{open}null{close},\"error\":null,\"id\":1}}").as_bytes())
    }

    // CORE-08
    #[test]
    fn a_reply_nested_more_than_32_levels_is_refused_before_it_is_parsed() {
        for object in [false, true] {
            assert!(
                parse_reply(&nested_reply(32, object)).is_ok(),
                "32 levels, objects: {object}"
            );
            for levels in [33, 300] {
                assert!(
                    matches!(
                        parse_reply(&nested_reply(levels, object)),
                        Err(RpcError::TooDeep)
                    ),
                    "{levels} levels, objects: {object}"
                );
            }
        }
    }

    // CORE-08
    #[test]
    fn nesting_is_counted_outside_strings_only() {
        let quote_then_brackets = format!(
            "{{\"result\":\"\\\"{}\",\"error\":null,\"id\":1}}",
            "[".repeat(100)
        );
        assert!(matches!(
            parse_reply(&framed(quote_then_brackets.as_bytes())),
            Ok(value) if value.as_str().is_some_and(|text| text.len() == 101)
        ));
        let string_ends_after_a_backslash = format!(
            "{{\"note\":\"\\\\\",\"result\":{}{},\"error\":null,\"id\":1}}",
            "[".repeat(32),
            "]".repeat(32)
        );
        assert!(matches!(
            parse_reply(&framed(string_ends_after_a_backslash.as_bytes())),
            Err(RpcError::TooDeep)
        ));
    }

    fn reply_of_total(total: usize) -> Vec<u8> {
        let head = |body: usize| format!("HTTP/1.1 200 OK\r\nContent-Length: {body}\r\n\r\n");
        let guess = total - head(total).len();
        let body = total - head(guess).len();
        let (prefix, suffix) = ("{\"result\":\"", "\",\"error\":null,\"id\":1}");
        let mut reply = head(body).into_bytes();
        reply.extend_from_slice(prefix.as_bytes());
        reply.resize(reply.len() + body - prefix.len() - suffix.len(), b'a');
        reply.extend_from_slice(suffix.as_bytes());
        assert_eq!(reply.len(), total);
        reply
    }

    // CORE-08
    #[test]
    fn a_reply_of_8_mib_is_read_and_a_reply_of_one_byte_more_is_refused() -> Result<(), TestError> {
        let cap = 8 * 1024 * 1024;
        let read = call_after_sending(reply_of_total(cap), Duration::from_secs(10))?;
        assert!(
            matches!(read, Ok(value) if value.as_str().is_some_and(|text| text.len() > cap - 200))
        );
        let refused = call_after_sending(reply_of_total(cap + 1), Duration::from_secs(10))?;
        assert!(matches!(refused, Err(RpcError::TooLarge)));
        Ok(())
    }

    // CORE-08
    #[test]
    fn a_reply_that_never_declares_its_length_stops_at_the_cap() -> Result<(), TestError> {
        let (url, release, worker) = serve_until_released(|stream, released| {
            stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n")?;
            let block = vec![b'a'; 64 * 1024];
            for _ in 0..(9 * 1024 * 1024 / block.len()) {
                stream.write_all(&block)?;
            }
            let _held = released.recv_timeout(HOLD);
            Ok(())
        })?;
        let (node, _dir) = connect(&url, DEADLINE)?;
        let reply = node.call("getblockcount", &sonic_rs::json!([]));
        let _released = release.send(());
        let _joined = worker.join();
        assert!(matches!(reply, Err(RpcError::TooLarge)));
        Ok(())
    }

    // CORE-08
    #[test]
    fn a_reply_without_a_header_end_stops_at_the_cap() -> Result<(), TestError> {
        let (url, release, worker) = serve_until_released(|stream, released| {
            let block = vec![b'a'; 64 * 1024];
            for _ in 0..(9 * 1024 * 1024 / block.len()) {
                stream.write_all(&block)?;
            }
            let _held = released.recv_timeout(HOLD);
            Ok(())
        })?;
        let (node, _dir) = connect(&url, DEADLINE)?;
        let reply = node.call("getblockcount", &sonic_rs::json!([]));
        let _released = release.send(());
        let _joined = worker.join();
        assert!(matches!(reply, Err(RpcError::TooLarge)));
        Ok(())
    }

    // CORE-08
    #[test]
    fn a_declared_length_past_the_cap_is_refused_before_its_body_is_read() -> Result<(), TestError>
    {
        for length in ["8388609", "99999999999", "18446744073709551615"] {
            let reply = call_after_sending(
                format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n").into_bytes(),
                DEADLINE,
            )?;
            assert!(matches!(reply, Err(RpcError::TooLarge)), "{length}");
        }
        Ok(())
    }

    // CORE-08
    #[test]
    fn a_chunked_reply_is_refused_when_its_header_ends() -> Result<(), TestError> {
        let reply = call_after_sending(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec(),
            DEADLINE,
        )?;
        assert!(matches!(reply, Err(RpcError::Protocol(_))));
        Ok(())
    }

    // CORE-08
    #[test]
    fn text_from_a_node_is_cut_at_a_character_boundary_and_loses_control_characters() {
        assert_eq!(clamp("a\0b\nc", 10), "a?b?c");
        assert_eq!(clamp("€€", 5), "€");
        assert_eq!(clamp("abc", 0), "");
        let hostile = "x\\n\\t".repeat(1_000_000);
        let reply = format!(
            "{{\"result\":null,\"error\":{{\"code\":-8,\"message\":\"{hostile}\"}},\"id\":1}}"
        );
        let framed = format!(
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\n\r\n{reply}",
            reply.len()
        );
        assert!(matches!(
            parse_reply(framed.as_bytes()),
            Err(RpcError::Rpc { code: -8, message })
                if message.len() <= MAX_TEXT_BYTES && !message.chars().any(char::is_control)
        ));
    }

    // CORE-08
    #[test]
    fn an_error_report_holds_no_control_character_from_a_malformed_body() {
        let body = b"{\"result\":\n\t\x01broken,\n\"error\":null}";
        let mut reply =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        reply.extend_from_slice(body);
        let report = parse_reply(&reply)
            .err()
            .map(|error| describe(&error))
            .unwrap_or_default();
        assert!(!report.is_empty(), "the body must be refused");
        assert!(report.len() <= 512, "{} bytes", report.len());
        assert!(!report.chars().any(char::is_control), "{report:?}");
    }

    // CORE-08
    #[test]
    fn an_error_report_names_the_cause_of_a_transport_failure() {
        let error = RpcError::from(std::io::Error::from(std::io::ErrorKind::ConnectionRefused));
        let cause = std::error::Error::source(&error)
            .map(ToString::to_string)
            .unwrap_or_default();
        assert!(!cause.is_empty());
        assert!(describe(&error).contains(&cause));
    }
}

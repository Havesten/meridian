use crate::config::ProxyNode;
use crate::hy2::Hy2Stream;
use crate::vless::{dial_tcp_prefer_v4, shared_tls_config, TargetAddr, VlessStream};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine;
use rustls::pki_types::ServerName;
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

/// Stream wrapper that yields any leftover bytes read during HTTP CONNECT handshake first.
pub struct PrefixedStream<S> {
    inner: S,
    prefix: Vec<u8>,
    pos: usize,
}

impl<S> PrefixedStream<S> {
    fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            inner,
            prefix,
            pos: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.pos < this.prefix.len() {
            let avail = this.prefix.len() - this.pos;
            let n = avail.min(buf.remaining());
            buf.put_slice(&this.prefix[this.pos..this.pos + n]);
            this.pos += n;
            if this.pos == this.prefix.len() {
                this.prefix.clear();
                this.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub enum ProxyStream {
    Vless(Box<VlessStream>),
    HttpPlain(PrefixedStream<TcpStream>),
    HttpTls(Box<PrefixedStream<TlsStream<TcpStream>>>),
    Socks(TcpStream),
    Hysteria2(Hy2Stream),
}

impl AsyncRead for ProxyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            ProxyStream::Vless(s) => Pin::new(&mut **s).poll_read(cx, buf),
            ProxyStream::HttpPlain(s) => Pin::new(s).poll_read(cx, buf),
            ProxyStream::HttpTls(s) => Pin::new(&mut **s).poll_read(cx, buf),
            ProxyStream::Socks(s) => Pin::new(s).poll_read(cx, buf),
            ProxyStream::Hysteria2(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ProxyStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            ProxyStream::Vless(s) => Pin::new(&mut **s).poll_write(cx, buf),
            ProxyStream::HttpPlain(s) => Pin::new(s).poll_write(cx, buf),
            ProxyStream::HttpTls(s) => Pin::new(&mut **s).poll_write(cx, buf),
            ProxyStream::Socks(s) => Pin::new(s).poll_write(cx, buf),
            ProxyStream::Hysteria2(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            ProxyStream::Vless(s) => Pin::new(&mut **s).poll_flush(cx),
            ProxyStream::HttpPlain(s) => Pin::new(s).poll_flush(cx),
            ProxyStream::HttpTls(s) => Pin::new(&mut **s).poll_flush(cx),
            ProxyStream::Socks(s) => Pin::new(s).poll_flush(cx),
            ProxyStream::Hysteria2(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            ProxyStream::Vless(s) => Pin::new(&mut **s).poll_shutdown(cx),
            ProxyStream::HttpPlain(s) => Pin::new(s).poll_shutdown(cx),
            ProxyStream::HttpTls(s) => Pin::new(&mut **s).poll_shutdown(cx),
            ProxyStream::Socks(s) => Pin::new(s).poll_shutdown(cx),
            ProxyStream::Hysteria2(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

async fn http_connect_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    node: &ProxyNode,
    target: &TargetAddr,
) -> io::Result<PrefixedStream<S>> {
    let authority = match target {
        TargetAddr::Domain(h, p) => format!("{}:{}", h, p),
        TargetAddr::Ip(IpAddr::V4(ip), p) => format!("{}:{}", ip, p),
        TargetAddr::Ip(IpAddr::V6(ip), p) => format!("[{}]:{}", ip, p),
    };
    let mut req = format!(
        "CONNECT {} HTTP/1.1\r\nHost: {}\r\nProxy-Connection: keep-alive\r\n",
        authority, authority
    );
    if !node.username.is_empty() || !node.password.is_empty() {
        let cred = format!("{}:{}", node.username, node.password);
        req.push_str("Proxy-Authorization: Basic ");
        req.push_str(&B64_STD.encode(cred.as_bytes()));
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let mut resp = Vec::with_capacity(512);
    let mut tmp = [0u8; 512];
    let header_end = tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF during HTTP CONNECT",
                ));
            }
            resp.extend_from_slice(&tmp[..n]);
            if let Some(pos) = resp.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok(pos + 4);
            }
            if resp.len() > 8192 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP CONNECT response too large",
                ));
            }
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP CONNECT timeout"))??;

    let status_line = std::str::from_utf8(&resp[..header_end])
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("");
    let code = status_line.split_whitespace().nth(1).unwrap_or("");
    if !code.starts_with('2') {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("HTTP CONNECT rejected: {}", status_line),
        ));
    }

    let leftover = resp[header_end..].to_vec();
    Ok(PrefixedStream::new(stream, leftover))
}

async fn connect_http(node: &ProxyNode, target: &TargetAddr) -> io::Result<ProxyStream> {
    let tcp = dial_tcp_prefer_v4(&node.server, node.server_port).await?;
    let _ = tcp.set_nodelay(true);
    if node.tls_enabled {
        let sni_str = if node.sni.is_empty() {
            node.server.clone()
        } else {
            node.sni.clone()
        };
        let sni = ServerName::try_from(sni_str)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid SNI"))?;
        let connector = TlsConnector::from(shared_tls_config(node.tls_insecure));
        let tls = tokio::time::timeout(Duration::from_secs(6), connector.connect(sni, tcp))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP TLS timeout"))??;
        let ps = http_connect_handshake(tls, node, target).await?;
        Ok(ProxyStream::HttpTls(Box::new(ps)))
    } else {
        let ps = http_connect_handshake(tcp, node, target).await?;
        Ok(ProxyStream::HttpPlain(ps))
    }
}

async fn connect_socks5(node: &ProxyNode, target: &TargetAddr) -> io::Result<ProxyStream> {
    let mut tcp = dial_tcp_prefer_v4(&node.server, node.server_port).await?;
    let _ = tcp.set_nodelay(true);

    let has_auth = !node.username.is_empty() || !node.password.is_empty();
    if has_auth {
        tcp.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        tcp.write_all(&[0x05, 0x01, 0x00]).await?;
    }

    let mut method_resp = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut method_resp))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 greeting timeout"))??;
    if method_resp[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid SOCKS version {}", method_resp[0]),
        ));
    }

    match method_resp[1] {
        0x00 => {}
        0x02 => {
            let ub = node.username.as_bytes();
            let pb = node.password.as_bytes();
            if ub.len() > 255 || pb.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SOCKS5 credentials too long",
                ));
            }
            let mut auth_req = Vec::with_capacity(3 + ub.len() + pb.len());
            auth_req.push(0x01);
            auth_req.push(ub.len() as u8);
            auth_req.extend_from_slice(ub);
            auth_req.push(pb.len() as u8);
            auth_req.extend_from_slice(pb);
            tcp.write_all(&auth_req).await?;

            let mut auth_resp = [0u8; 2];
            tokio::time::timeout(Duration::from_secs(5), tcp.read_exact(&mut auth_resp))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 auth timeout"))??;
            if auth_resp[1] != 0x00 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "SOCKS5 auth failed",
                ));
            }
        }
        m => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("SOCKS5 unsupported auth method {}", m),
            ));
        }
    }

    let mut req = Vec::with_capacity(64);
    req.extend_from_slice(&[0x05, 0x01, 0x00]);
    match target {
        TargetAddr::Ip(IpAddr::V4(ip), port) => {
            req.push(0x01);
            req.extend_from_slice(&ip.octets());
            req.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Domain(host, port) => {
            let hb = host.as_bytes();
            let len = hb.len().min(255);
            req.push(0x03);
            req.push(len as u8);
            req.extend_from_slice(&hb[..len]);
            req.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Ip(IpAddr::V6(ip), port) => {
            req.push(0x04);
            req.extend_from_slice(&ip.octets());
            req.extend_from_slice(&port.to_be_bytes());
        }
    }
    tcp.write_all(&req).await?;

    let mut rep = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(6), tcp.read_exact(&mut rep))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "SOCKS5 connect timeout"))??;
    if rep[0] != 0x05 || rep[1] != 0x00 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("SOCKS5 connect failed: rep={}", rep[1]),
        ));
    }
    match rep[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            tcp.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut l = [0u8; 1];
            tcp.read_exact(&mut l).await?;
            let mut skip = vec![0u8; l[0] as usize + 2];
            tcp.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            tcp.read_exact(&mut skip).await?;
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "SOCKS5 invalid atyp in reply",
            ));
        }
    }

    Ok(ProxyStream::Socks(tcp))
}

impl ProxyStream {
    pub async fn connect(node: &ProxyNode, target: &TargetAddr) -> io::Result<Self> {
        match node.protocol.as_str() {
            "http" => connect_http(node, target).await,
            "socks" => connect_socks5(node, target).await,
            "hysteria2" => Hy2Stream::connect(node, target)
                .await
                .map(ProxyStream::Hysteria2),
            _ => VlessStream::connect(node, target)
                .await
                .map(|s| ProxyStream::Vless(Box::new(s))),
        }
    }
}

/// End-to-end latency test through any supported proxy node to `cp.cloudflare.com/generate_204`.
pub async fn test_node_latency(node: &ProxyNode) -> Result<u64, String> {
    if !node.supported {
        return Err("unsupported".to_string());
    }
    let start = Instant::now();
    let target = TargetAddr::Domain("cp.cloudflare.com".to_string(), 80);
    let mut stream =
        tokio::time::timeout(Duration::from_secs(7), ProxyStream::connect(node, &target))
            .await
            .map_err(|_| "connect timeout".to_string())?
            .map_err(|e| e.to_string())?;

    let req = b"GET /generate_204 HTTP/1.1\r\nHost: cp.cloudflare.com\r\nConnection: close\r\n\r\n";
    stream.write_all(req).await.map_err(|e| e.to_string())?;
    stream.flush().await.map_err(|e| e.to_string())?;

    let mut resp = [0u8; 256];
    let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut resp))
        .await
        .map_err(|_| "read timeout".to_string())?
        .map_err(|e| e.to_string())?;
    let text = std::str::from_utf8(&resp[..n]).unwrap_or("");
    if text.contains("204") || text.contains("200") {
        Ok(start.elapsed().as_millis() as u64)
    } else {
        Err(format!(
            "unexpected resp: {}",
            text.lines().next().unwrap_or("<empty>")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::parse_nodes_import;

    #[tokio::test]
    #[ignore]
    async fn test_live_import_json_all_protocols() {
        let raw = std::fs::read_to_string("../import.json").expect("read ../import.json");
        let nodes = parse_nodes_import(&raw).expect("parse ../import.json");
        let mut tested_protos = std::collections::HashSet::new();
        for n in &nodes {
            if tested_protos.contains(&n.protocol) {
                continue;
            }
            let res = test_node_latency(n).await;
            println!("[{}] ({}) => {:?}", n.protocol, n.tag, res);
            if res.is_ok() {
                tested_protos.insert(n.protocol.clone());
            }
        }
        assert!(tested_protos.contains("vless"), "vless failed");
        assert!(tested_protos.contains("http"), "http failed");
        assert!(tested_protos.contains("socks"), "socks failed");
        assert!(tested_protos.contains("hysteria2"), "hysteria2 failed");
    }

    #[tokio::test]
    #[ignore]
    async fn test_live_https_over_reality_vision() {
        let raw = std::fs::read_to_string("../import.json").expect("read ../import.json");
        let nodes = parse_nodes_import(&raw).expect("parse ../import.json");
        let us_self = nodes
            .iter()
            .find(|n| n.tag == "us_self")
            .expect("us_self node");
        let host = "daily-cloudcode-pa.googleapis.com";
        let target = TargetAddr::Domain(host.to_string(), 443);
        let stream = ProxyStream::connect(us_self, &target)
            .await
            .expect("connect us_self");
        let sni = ServerName::try_from(host.to_string()).unwrap();
        let connector = TlsConnector::from(shared_tls_config(false));
        let mut tls = connector
            .connect(sni, stream)
            .await
            .expect("inner TLS 1.3 handshake over REALITY+Vision");
        let req = format!(
            "GET / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
            host
        );
        tls.write_all(req.as_bytes()).await.expect("write https");
        tls.flush().await.expect("flush https");
        let mut resp = vec![0u8; 512];
        let n = tls.read(&mut resp).await.expect("read https resp");
        let text = String::from_utf8_lossy(&resp[..n]);
        println!(
            "HTTPS over us_self ({} bytes): {}",
            n,
            text.lines().next().unwrap_or("")
        );
        assert!(
            n > 0 && text.starts_with("HTTP/1.1 "),
            "expected HTTP response, got: {}",
            text
        );
    }
}

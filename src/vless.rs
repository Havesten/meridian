use crate::config::ProxyNode;
use crate::reality::RealityStream;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::ring::cipher_suite;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme,
};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

#[derive(Debug)]
struct NoCertVerify;

impl ServerCertVerifier for NoCertVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
        ]
    }
}

#[derive(Debug, Clone)]
pub enum TargetAddr {
    Domain(String, u16),
    Ip(IpAddr, u16),
}

impl TargetAddr {
    pub fn display(&self) -> String {
        match self {
            TargetAddr::Domain(h, p) => format!("{}:{}", h, p),
            TargetAddr::Ip(ip, p) => format!("{}:{}", ip, p),
        }
    }
}

fn build_tls_config(insecure: bool, alpn: Vec<Vec<u8>>) -> ClientConfig {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites = vec![
        cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        cipher_suite::TLS13_AES_128_GCM_SHA256,
        cipher_suite::TLS13_AES_256_GCM_SHA384,
        cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    ];

    let mut cfg = if insecure {
        ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .expect("valid TLS protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerify))
            .with_no_client_auth()
    } else {
        let mut root_store = RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .expect("valid TLS protocol versions")
            .with_root_certificates(root_store)
            .with_no_client_auth()
    };
    cfg.alpn_protocols = alpn;
    cfg
}

/// Build a shared rustls ClientConfig with ChaCha20-Poly1305 prioritized FIRST
/// for optimal NEON performance on Dual Cortex-A53 (no ARMv8 AES instructions).
pub fn shared_tls_config(insecure: bool) -> Arc<ClientConfig> {
    if insecure {
        static CFG_INSECURE: OnceLock<Arc<ClientConfig>> = OnceLock::new();
        Arc::clone(
            CFG_INSECURE
                .get_or_init(|| Arc::new(build_tls_config(true, vec![b"http/1.1".to_vec()]))),
        )
    } else {
        static CFG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
        Arc::clone(
            CFG.get_or_init(|| Arc::new(build_tls_config(false, vec![b"http/1.1".to_vec()]))),
        )
    }
}

pub fn shared_tls_config_with_alpn(insecure: bool, alpn: Vec<Vec<u8>>) -> ClientConfig {
    build_tls_config(insecure, alpn)
}

/// Encode a VLESS v0 TCP request header (with optional protobuf `Flow` addon for Vision).
pub fn encode_vless_header(uuid: &[u8; 16], flow: &str, target: &TargetAddr) -> Vec<u8> {
    let mut buf = Vec::with_capacity(96);
    buf.push(0x00); // Version 0
    buf.extend_from_slice(uuid);
    if !flow.is_empty() {
        let fb = flow.as_bytes();
        // Protobuf Addons { string Flow = 1; } -> tag 0x0a, varint len, bytes
        let addons_len = 2 + fb.len();
        buf.push(addons_len as u8);
        buf.push(0x0a);
        buf.push(fb.len() as u8);
        buf.extend_from_slice(fb);
    } else {
        buf.push(0x00); // Addons length = 0
    }
    buf.push(0x01); // Command = TCP
    match target {
        TargetAddr::Ip(IpAddr::V4(ip), port) => {
            buf.extend_from_slice(&port.to_be_bytes());
            buf.push(0x01);
            buf.extend_from_slice(&ip.octets());
        }
        TargetAddr::Domain(host, port) => {
            buf.extend_from_slice(&port.to_be_bytes());
            buf.push(0x02);
            let bytes = host.as_bytes();
            buf.push(bytes.len().min(255) as u8);
            buf.extend_from_slice(&bytes[..bytes.len().min(255)]);
        }
        TargetAddr::Ip(IpAddr::V6(ip), port) => {
            buf.extend_from_slice(&port.to_be_bytes());
            buf.push(0x03);
            buf.extend_from_slice(&ip.octets());
        }
    }
    buf
}

/// Minimal RFC 6455 binary WebSocket client stream implementing AsyncRead + AsyncWrite.
pub struct WsStream<S> {
    inner: S,
    raw_read: Vec<u8>,
    raw_pos: usize,
    decoded: Vec<u8>,
    decoded_pos: usize,
    frame_remaining: usize,
    eof: bool,
    write_buf: Vec<u8>,
    write_pos: usize,
    mask_seed: u32,
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsStream<S> {
    pub async fn handshake(
        mut inner: S,
        host: &str,
        path: &str,
        early_data: Option<&[u8]>,
    ) -> io::Result<Self> {
        let mut key_bytes = [0u8; 16];
        getrandom::getrandom(&mut key_bytes)
            .map_err(|e| io::Error::other(format!("rng: {}", e)))?;
        let ws_key = B64_STD.encode(key_bytes);

        let mut req = format!(
            "GET {} HTTP/1.1\r\n\
             Host: {}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {}\r\n\
             Sec-WebSocket-Version: 13\r\n\
             User-Agent: Mozilla/5.0\r\n",
            path, host, ws_key
        );
        if let Some(ed) = early_data {
            if !ed.is_empty() {
                req.push_str("Sec-WebSocket-Protocol: ");
                req.push_str(&B64_URL.encode(ed));
                req.push_str("\r\n");
            }
        }
        req.push_str("\r\n");

        inner.write_all(req.as_bytes()).await?;
        inner.flush().await?;

        let mut resp = Vec::with_capacity(512);
        let mut tmp = [0u8; 512];
        let header_end = loop {
            let n = inner.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF during WS handshake",
                ));
            }
            resp.extend_from_slice(&tmp[..n]);
            if let Some(pos) = find_subseq(&resp, b"\r\n\r\n") {
                break pos + 4;
            }
            if resp.len() > 8192 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "WS handshake response too large",
                ));
            }
        };

        let status_line = std::str::from_utf8(&resp[..header_end])
            .unwrap_or("")
            .lines()
            .next()
            .unwrap_or("");
        if !status_line.contains("101") {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("WS upgrade rejected: {}", status_line),
            ));
        }

        let leftover = resp[header_end..].to_vec();
        let seed = u32::from_le_bytes([key_bytes[0], key_bytes[1], key_bytes[2], key_bytes[3]])
            ^ 0x9e37_79b9;

        Ok(Self {
            inner,
            raw_read: leftover,
            raw_pos: 0,
            decoded: Vec::with_capacity(4096),
            decoded_pos: 0,
            frame_remaining: 0,
            eof: false,
            write_buf: Vec::with_capacity(4096),
            write_pos: 0,
            mask_seed: seed,
        })
    }

    fn next_mask(&mut self) -> [u8; 4] {
        let mut x = self.mask_seed;
        if x == 0 {
            x = 0x1234_5678;
        }
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        self.mask_seed = x;
        x.to_le_bytes()
    }

    fn process_raw(&mut self) -> io::Result<()> {
        loop {
            let avail = self.raw_read.len() - self.raw_pos;
            if avail == 0 {
                self.raw_read.clear();
                self.raw_pos = 0;
                return Ok(());
            }

            if self.frame_remaining > 0 {
                let take = avail.min(self.frame_remaining);
                self.decoded
                    .extend_from_slice(&self.raw_read[self.raw_pos..self.raw_pos + take]);
                self.raw_pos += take;
                self.frame_remaining -= take;
                continue;
            }

            if avail < 2 {
                break;
            }
            let b0 = self.raw_read[self.raw_pos];
            let b1 = self.raw_read[self.raw_pos + 1];
            let opcode = b0 & 0x0f;
            let masked = (b1 & 0x80) != 0;
            let len7 = (b1 & 0x7f) as usize;

            let mut hdr_len = 2usize;
            let payload_len: usize = if len7 < 126 {
                len7
            } else if len7 == 126 {
                if avail < 4 {
                    break;
                }
                hdr_len = 4;
                u16::from_be_bytes([
                    self.raw_read[self.raw_pos + 2],
                    self.raw_read[self.raw_pos + 3],
                ]) as usize
            } else {
                if avail < 10 {
                    break;
                }
                hdr_len = 10;
                u64::from_be_bytes([
                    self.raw_read[self.raw_pos + 2],
                    self.raw_read[self.raw_pos + 3],
                    self.raw_read[self.raw_pos + 4],
                    self.raw_read[self.raw_pos + 5],
                    self.raw_read[self.raw_pos + 6],
                    self.raw_read[self.raw_pos + 7],
                    self.raw_read[self.raw_pos + 8],
                    self.raw_read[self.raw_pos + 9],
                ]) as usize
            };

            if masked {
                hdr_len += 4;
                if avail < hdr_len {
                    break;
                }
            }

            if opcode == 8 {
                self.raw_pos = self.raw_read.len();
                self.eof = true;
                return Ok(());
            }
            if opcode == 9 || opcode == 10 {
                if avail < hdr_len + payload_len {
                    break;
                }
                self.raw_pos += hdr_len + payload_len;
                continue;
            }

            self.raw_pos += hdr_len;
            self.frame_remaining = payload_len;
        }

        if self.raw_pos > 0 && self.raw_pos == self.raw_read.len() {
            self.raw_read.clear();
            self.raw_pos = 0;
        } else if self.raw_pos > 4096 {
            self.raw_read.drain(..self.raw_pos);
            self.raw_pos = 0;
        }
        Ok(())
    }
}

fn find_subseq(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.decoded_pos < this.decoded.len() {
                let avail = this.decoded.len() - this.decoded_pos;
                let n = avail.min(buf.remaining());
                buf.put_slice(&this.decoded[this.decoded_pos..this.decoded_pos + n]);
                this.decoded_pos += n;
                if this.decoded_pos == this.decoded.len() {
                    this.decoded.clear();
                    this.decoded_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            this.process_raw()?;
            if this.decoded_pos < this.decoded.len() {
                continue;
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            let mut tmp = [0u8; 8192];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    this.raw_read.extend_from_slice(filled);
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ws write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        this.write_buf.clear();
        this.write_pos = 0;

        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let chunk = &data[..data.len().min(32768)];
        let mask = this.next_mask();
        this.write_buf.reserve(chunk.len() + 14);
        this.write_buf.push(0x82);
        if chunk.len() < 126 {
            this.write_buf.push(0x80 | (chunk.len() as u8));
        } else {
            this.write_buf.push(0x80 | 126);
            this.write_buf
                .extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        }
        this.write_buf.extend_from_slice(&mask);
        for (i, &b) in chunk.iter().enumerate() {
            this.write_buf.push(b ^ mask[i & 3]);
        }

        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ws write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        if this.write_pos == this.write_buf.len() {
            this.write_buf.clear();
            this.write_pos = 0;
        }
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ws flush zero",
                    )))
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
            }
        }
        this.write_buf.clear();
        this.write_pos = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Underlying transport for VLESS (TLS+WS, TLS, REALITY, REALITY+WS, or plain TCP).
pub enum TransportStream {
    TlsWs(WsStream<TlsStream<TcpStream>>),
    Tls(TlsStream<TcpStream>),
    Reality(RealityStream<TcpStream>),
    RealityWs(WsStream<RealityStream<TcpStream>>),
    PlainWs(WsStream<TcpStream>),
    Plain(TcpStream),
}

impl TransportStream {
    pub fn enable_read_direct(&mut self) {
        if let TransportStream::Reality(r) = self {
            r.enable_read_direct();
        }
    }
}

impl AsyncRead for TransportStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            TransportStream::TlsWs(s) => Pin::new(s).poll_read(cx, buf),
            TransportStream::Tls(s) => Pin::new(s).poll_read(cx, buf),
            TransportStream::Reality(s) => Pin::new(s).poll_read(cx, buf),
            TransportStream::RealityWs(s) => Pin::new(s).poll_read(cx, buf),
            TransportStream::PlainWs(s) => Pin::new(s).poll_read(cx, buf),
            TransportStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TransportStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            TransportStream::TlsWs(s) => Pin::new(s).poll_write(cx, buf),
            TransportStream::Tls(s) => Pin::new(s).poll_write(cx, buf),
            TransportStream::Reality(s) => Pin::new(s).poll_write(cx, buf),
            TransportStream::RealityWs(s) => Pin::new(s).poll_write(cx, buf),
            TransportStream::PlainWs(s) => Pin::new(s).poll_write(cx, buf),
            TransportStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            TransportStream::TlsWs(s) => Pin::new(s).poll_flush(cx),
            TransportStream::Tls(s) => Pin::new(s).poll_flush(cx),
            TransportStream::Reality(s) => Pin::new(s).poll_flush(cx),
            TransportStream::RealityWs(s) => Pin::new(s).poll_flush(cx),
            TransportStream::PlainWs(s) => Pin::new(s).poll_flush(cx),
            TransportStream::Plain(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            TransportStream::TlsWs(s) => Pin::new(s).poll_shutdown(cx),
            TransportStream::Tls(s) => Pin::new(s).poll_shutdown(cx),
            TransportStream::Reality(s) => Pin::new(s).poll_shutdown(cx),
            TransportStream::RealityWs(s) => Pin::new(s).poll_shutdown(cx),
            TransportStream::PlainWs(s) => Pin::new(s).poll_shutdown(cx),
            TransportStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Dial TCP preferring IPv4 (avoids IPv6 stalls on IPv4-only WANs).
pub async fn dial_tcp_prefer_v4(host: &str, port: u16) -> io::Result<TcpStream> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        let addr = SocketAddr::new(ip, port);
        return tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(addr))
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, format!("connect {} timeout", addr))
            })?;
    }
    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        Duration::from_secs(4),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("dns {} timeout", host)))??
    .collect();
    let chosen = addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .copied()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("no ip for {}", host)))?;
    tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(chosen))
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("connect {} timeout", chosen),
            )
        })?
}

/// VLESS v0 stream wrapper supporting standard VLESS + optional `xtls-rprx-vision` padding.
pub struct VlessStream {
    inner: TransportStream,
    uuid: [u8; 16],
    // Response header state
    resp_hdr_parsed: bool,
    hdr_buf: Vec<u8>,
    hdr_addons_needed: Option<usize>,
    // Vision read unpadding state
    vision_read_active: bool,
    vision_read_first: bool,
    vision_in_raw: Vec<u8>,
    vision_in_pos: usize,
    vision_content_rem: usize,
    vision_pad_rem: usize,
    vision_end_after_frame: bool,
    vision_direct_after_frame: bool,
    vision_out_plain: Vec<u8>,
    vision_out_pos: usize,
    // Vision write padding state
    vision_write_pending: bool,
    vision_write_buf: Vec<u8>,
    vision_write_pos: usize,
}

impl VlessStream {
    pub async fn connect(node: &ProxyNode, target: &TargetAddr) -> io::Result<Self> {
        let tcp = dial_tcp_prefer_v4(&node.server, node.server_port).await?;
        let _ = tcp.set_nodelay(true);

        let is_vision = node.flow == "xtls-rprx-vision";
        let vless_hdr = encode_vless_header(&node.uuid, &node.flow, target);

        let mut transport = if node.is_reality {
            let reality = tokio::time::timeout(
                Duration::from_secs(6),
                RealityStream::connect(
                    tcp,
                    &node.sni,
                    &node.reality_public_key,
                    &node.reality_short_id,
                ),
            )
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "REALITY handshake timeout"))??;

            if node.ws_enabled {
                let use_ed = node.early_data_len >= vless_hdr.len();
                let ed = if use_ed {
                    Some(vless_hdr.as_slice())
                } else {
                    None
                };
                let mut ws = WsStream::handshake(reality, &node.ws_host, &node.ws_path, ed).await?;
                if !use_ed {
                    ws.write_all(&vless_hdr).await?;
                }
                TransportStream::RealityWs(ws)
            } else {
                let mut reality = reality;
                reality.write_all(&vless_hdr).await?;
                TransportStream::Reality(reality)
            }
        } else if node.tls_enabled {
            let sni = ServerName::try_from(node.sni.clone())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid SNI"))?;
            let connector = TlsConnector::from(shared_tls_config(node.tls_insecure));
            let tls = tokio::time::timeout(Duration::from_secs(6), connector.connect(sni, tcp))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TLS handshake timeout"))??;

            if node.ws_enabled {
                let use_ed = node.early_data_len >= vless_hdr.len();
                let ed = if use_ed {
                    Some(vless_hdr.as_slice())
                } else {
                    None
                };
                let mut ws = WsStream::handshake(tls, &node.ws_host, &node.ws_path, ed).await?;
                if !use_ed {
                    ws.write_all(&vless_hdr).await?;
                }
                TransportStream::TlsWs(ws)
            } else {
                let mut tls = tls;
                tls.write_all(&vless_hdr).await?;
                TransportStream::Tls(tls)
            }
        } else if node.ws_enabled {
            let use_ed = node.early_data_len >= vless_hdr.len();
            let ed = if use_ed {
                Some(vless_hdr.as_slice())
            } else {
                None
            };
            let mut ws = WsStream::handshake(tcp, &node.ws_host, &node.ws_path, ed).await?;
            if !use_ed {
                ws.write_all(&vless_hdr).await?;
            }
            TransportStream::PlainWs(ws)
        } else {
            let mut tcp = tcp;
            tcp.write_all(&vless_hdr).await?;
            TransportStream::Plain(tcp)
        };

        transport.flush().await?;

        Ok(Self {
            inner: transport,
            uuid: node.uuid,
            resp_hdr_parsed: false,
            hdr_buf: Vec::with_capacity(8),
            hdr_addons_needed: None,
            vision_read_active: is_vision,
            vision_read_first: is_vision,
            vision_in_raw: Vec::new(),
            vision_in_pos: 0,
            vision_content_rem: 0,
            vision_pad_rem: 0,
            vision_end_after_frame: false,
            vision_direct_after_frame: false,
            vision_out_plain: Vec::new(),
            vision_out_pos: 0,
            vision_write_pending: is_vision,
            vision_write_buf: Vec::new(),
            vision_write_pos: 0,
        })
    }

    /// Process buffered bytes in `vision_in_raw` to unwrap Vision padding frames.
    fn process_vision_in(&mut self) {
        loop {
            let avail = self.vision_in_raw.len() - self.vision_in_pos;
            if avail == 0 {
                self.vision_in_raw.clear();
                self.vision_in_pos = 0;
                return;
            }
            if !self.vision_read_active {
                self.vision_out_plain
                    .extend_from_slice(&self.vision_in_raw[self.vision_in_pos..]);
                self.vision_in_raw.clear();
                self.vision_in_pos = 0;
                return;
            }
            if self.vision_content_rem > 0 {
                let take = avail.min(self.vision_content_rem);
                self.vision_out_plain.extend_from_slice(
                    &self.vision_in_raw[self.vision_in_pos..self.vision_in_pos + take],
                );
                self.vision_in_pos += take;
                self.vision_content_rem -= take;
                if self.vision_content_rem == 0
                    && self.vision_pad_rem == 0
                    && self.vision_end_after_frame
                {
                    self.vision_read_active = false;
                    if self.vision_direct_after_frame {
                        self.vision_direct_after_frame = false;
                        self.inner.enable_read_direct();
                    }
                }
                continue;
            }
            if self.vision_pad_rem > 0 {
                let skip = avail.min(self.vision_pad_rem);
                self.vision_in_pos += skip;
                self.vision_pad_rem -= skip;
                if self.vision_pad_rem == 0 && self.vision_end_after_frame {
                    self.vision_read_active = false;
                    if self.vision_direct_after_frame {
                        self.vision_direct_after_frame = false;
                        self.inner.enable_read_direct();
                    }
                }
                continue;
            }
            if self.vision_read_first {
                if avail < 16 {
                    return;
                }
                if self.vision_in_raw[self.vision_in_pos..self.vision_in_pos + 16] == self.uuid {
                    self.vision_in_pos += 16;
                    self.vision_read_first = false;
                    continue;
                } else {
                    // Server did not wrap with Vision padding; switch to raw
                    self.vision_read_first = false;
                    self.vision_read_active = false;
                    continue;
                }
            }
            // Frame header: cmd(1) + content_len(2) + padding_len(2)
            if avail < 5 {
                return;
            }
            let cmd = self.vision_in_raw[self.vision_in_pos];
            let clen = u16::from_be_bytes([
                self.vision_in_raw[self.vision_in_pos + 1],
                self.vision_in_raw[self.vision_in_pos + 2],
            ]) as usize;
            let plen = u16::from_be_bytes([
                self.vision_in_raw[self.vision_in_pos + 3],
                self.vision_in_raw[self.vision_in_pos + 4],
            ]) as usize;
            self.vision_in_pos += 5;
            self.vision_content_rem = clen;
            self.vision_pad_rem = plen;
            self.vision_end_after_frame = cmd != 0x00;
            self.vision_direct_after_frame = cmd == 0x02;
            if clen == 0 && plen == 0 && self.vision_end_after_frame {
                self.vision_read_active = false;
                if self.vision_direct_after_frame {
                    self.vision_direct_after_frame = false;
                    self.inner.enable_read_direct();
                }
            }
        }
    }
}

impl AsyncRead for VlessStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.vision_out_pos < this.vision_out_plain.len() {
                let avail = this.vision_out_plain.len() - this.vision_out_pos;
                let n = avail.min(buf.remaining());
                buf.put_slice(&this.vision_out_plain[this.vision_out_pos..this.vision_out_pos + n]);
                this.vision_out_pos += n;
                if this.vision_out_pos == this.vision_out_plain.len() {
                    this.vision_out_plain.clear();
                    this.vision_out_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            if this.resp_hdr_parsed && !this.vision_read_active {
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }

            let mut tmp = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    if !this.resp_hdr_parsed {
                        this.hdr_buf.extend_from_slice(filled);
                        if this.hdr_addons_needed.is_none() && this.hdr_buf.len() >= 2 {
                            if this.hdr_buf[0] != 0x00 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!("unexpected VLESS resp version {}", this.hdr_buf[0]),
                                )));
                            }
                            this.hdr_addons_needed = Some(this.hdr_buf[1] as usize);
                        }
                        if let Some(addons) = this.hdr_addons_needed {
                            let total_hdr = 2 + addons;
                            if this.hdr_buf.len() >= total_hdr {
                                this.resp_hdr_parsed = true;
                                let extra = this.hdr_buf[total_hdr..].to_vec();
                                this.hdr_buf.clear();
                                if !extra.is_empty() {
                                    if this.vision_read_active {
                                        this.vision_in_raw.extend_from_slice(&extra);
                                        this.process_vision_in();
                                    } else {
                                        this.vision_out_plain.extend_from_slice(&extra);
                                    }
                                }
                            }
                        }
                    } else {
                        this.vision_in_raw.extend_from_slice(filled);
                        this.process_vision_in();
                    }
                }
            }
        }
    }
}

impl AsyncWrite for VlessStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        while this.vision_write_pos < this.vision_write_buf.len() {
            match Pin::new(&mut this.inner)
                .poll_write(cx, &this.vision_write_buf[this.vision_write_pos..])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vision write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => this.vision_write_pos += n,
            }
        }
        this.vision_write_buf.clear();
        this.vision_write_pos = 0;

        if !this.vision_write_pending {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // First write in Vision mode: wrap with [uuid(16), cmd=0x01(End), clen(2), plen=0(2), content]
        let chunk = &buf[..buf.len().min(8192)];
        this.vision_write_buf.reserve(16 + 5 + chunk.len());
        this.vision_write_buf.extend_from_slice(&this.uuid);
        this.vision_write_buf.push(0x01); // CommandPaddingEnd -> raw stream afterwards
        this.vision_write_buf
            .extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        this.vision_write_buf.extend_from_slice(&0u16.to_be_bytes());
        this.vision_write_buf.extend_from_slice(chunk);
        this.vision_write_pending = false;

        while this.vision_write_pos < this.vision_write_buf.len() {
            match Pin::new(&mut this.inner)
                .poll_write(cx, &this.vision_write_buf[this.vision_write_pos..])
            {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vision write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => this.vision_write_pos += n,
            }
        }
        if this.vision_write_pos == this.vision_write_buf.len() {
            this.vision_write_buf.clear();
            this.vision_write_pos = 0;
        }
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while this.vision_write_pos < this.vision_write_buf.len() {
            match Pin::new(&mut this.inner)
                .poll_write(cx, &this.vision_write_buf[this.vision_write_pos..])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vision flush zero",
                    )))
                }
                Poll::Ready(Ok(n)) => this.vision_write_pos += n,
            }
        }
        this.vision_write_buf.clear();
        this.vision_write_pos = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[allow(dead_code)]
fn _check_ip_types(_: Ipv4Addr, _: Ipv6Addr) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encode_vless_header() {
        let uuid = [1u8; 16];
        let hdr = encode_vless_header(&uuid, "", &TargetAddr::Domain("example.com".into(), 443));
        assert_eq!(hdr[0], 0x00);
        assert_eq!(&hdr[1..17], &uuid);
        assert_eq!(hdr[17], 0x00);
        assert_eq!(hdr[18], 0x01);
        assert_eq!(&hdr[19..21], &443u16.to_be_bytes());
        assert_eq!(hdr[21], 0x02);
        assert_eq!(hdr[22], 11);
        assert_eq!(&hdr[23..], b"example.com");

        let hdr_v = encode_vless_header(
            &uuid,
            "xtls-rprx-vision",
            &TargetAddr::Domain("example.com".into(), 443),
        );
        assert_eq!(hdr_v[17], 18); // 2 + 16
        assert_eq!(hdr_v[18], 0x0a);
        assert_eq!(hdr_v[19], 16);
        assert_eq!(&hdr_v[20..36], b"xtls-rprx-vision");
    }
}

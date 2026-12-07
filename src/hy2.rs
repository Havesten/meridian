use crate::config::ProxyNode;
use crate::vless::{shared_tls_config_with_alpn, TargetAddr};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Connection, Endpoint, RecvStream, SendStream, TransportConfig};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::Mutex;

const HY2_TCP_REQ_ID: u64 = 0x401;

type PoolKey = (String, u16, String, String, bool);

struct Hy2ConnEntry {
    _endpoint: Endpoint,
    conn: Connection,
}

fn conn_pool() -> &'static Mutex<HashMap<PoolKey, Hy2ConnEntry>> {
    static POOL: OnceLock<Mutex<HashMap<PoolKey, Hy2ConnEntry>>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

fn encode_quic_varint(v: u64, out: &mut Vec<u8>) {
    if v < (1 << 6) {
        out.push(v as u8);
    } else if v < (1 << 14) {
        let x = (v as u16) | 0x4000;
        out.extend_from_slice(&x.to_be_bytes());
    } else if v < (1 << 30) {
        let x = (v as u32) | 0x8000_0000;
        out.extend_from_slice(&x.to_be_bytes());
    } else {
        let x = v | 0xC000_0000_0000_0000;
        out.extend_from_slice(&x.to_be_bytes());
    }
}

async fn read_quic_varint<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<u64> {
    let mut b0 = [0u8; 1];
    r.read_exact(&mut b0).await?;
    let tag = b0[0] >> 6;
    let first = (b0[0] & 0x3f) as u64;
    match tag {
        0 => Ok(first),
        1 => {
            let mut rest = [0u8; 1];
            r.read_exact(&mut rest).await?;
            Ok((first << 8) | (rest[0] as u64))
        }
        2 => {
            let mut rest = [0u8; 3];
            r.read_exact(&mut rest).await?;
            Ok((first << 24)
                | ((rest[0] as u64) << 16)
                | ((rest[1] as u64) << 8)
                | (rest[2] as u64))
        }
        _ => {
            let mut rest = [0u8; 7];
            r.read_exact(&mut rest).await?;
            let mut v = first;
            for b in rest {
                v = (v << 8) | (b as u64);
            }
            Ok(v)
        }
    }
}

fn encode_qpack_prefixed_int(
    prefix_bits: u8,
    first_byte_mask: u8,
    mut val: usize,
    out: &mut Vec<u8>,
) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(first_byte_mask | (val as u8));
    } else {
        out.push(first_byte_mask | (max_prefix as u8));
        val -= max_prefix;
        while val >= 128 {
            out.push(((val & 0x7f) as u8) | 0x80);
            val >>= 7;
        }
        out.push(val as u8);
    }
}

/// Encode a QPACK literal field line with literal name (no Huffman, N=0, H=0).
fn encode_qpack_literal(name: &str, value: &str, out: &mut Vec<u8>) {
    // 0010_0xxx: literal field line with literal name, N=0, H=0, 3-bit name length prefix
    encode_qpack_prefixed_int(3, 0x20, name.len(), out);
    out.extend_from_slice(name.as_bytes());
    // 0xxx_xxxx: H=0, 7-bit value length prefix
    encode_qpack_prefixed_int(7, 0x00, value.len(), out);
    out.extend_from_slice(value.as_bytes());
}

/// Build an HTTP/3 HEADERS frame for Hysteria2 `POST https://hysteria/auth`.
fn build_h3_auth_frame(password: &str) -> Vec<u8> {
    let mut qpack = Vec::with_capacity(128);
    // Required Insert Count = 0, Delta Base = 0
    qpack.push(0x00);
    qpack.push(0x00);

    // Static table indexed lines (11xxxxxx, 6-bit index):
    // 20 = :method: POST
    qpack.push(0xc0 | 20);
    // 23 = :scheme: https
    qpack.push(0xc0 | 23);
    // Literal :authority = hysteria
    encode_qpack_literal(":authority", "hysteria", &mut qpack);
    // Literal :path = /auth
    encode_qpack_literal(":path", "/auth", &mut qpack);
    // Hysteria2 auth headers
    encode_qpack_literal("hysteria-auth", password, &mut qpack);
    encode_qpack_literal("hysteria-cc-rx", "0", &mut qpack);
    encode_qpack_literal("hysteria-padding", "zxproxy0123456789", &mut qpack);

    let mut frame = Vec::with_capacity(qpack.len() + 8);
    encode_quic_varint(0x01, &mut frame); // HEADERS frame type
    encode_quic_varint(qpack.len() as u64, &mut frame);
    frame.extend_from_slice(&qpack);
    frame
}

fn decode_qpack_prefixed_int(buf: &[u8], pos: &mut usize, prefix_bits: u8) -> Option<usize> {
    if *pos >= buf.len() {
        return None;
    }
    let max_prefix = (1usize << prefix_bits) - 1;
    let mut val = (buf[*pos] as usize) & max_prefix;
    *pos += 1;
    if val < max_prefix {
        return Some(val);
    }
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() || shift > 28 {
            return None;
        }
        let b = buf[*pos];
        *pos += 1;
        val += ((b & 0x7f) as usize) << shift;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
}

/// Check whether a QPACK response header block contains `:status: 233`.
fn qpack_response_is_233(block: &[u8]) -> bool {
    if block.len() < 2 {
        return false;
    }
    let mut pos = 0usize;
    // Skip Required Insert Count (8-bit prefix) and Delta Base (7-bit prefix)
    if decode_qpack_prefixed_int(block, &mut pos, 8).is_none() {
        return false;
    }
    if decode_qpack_prefixed_int(block, &mut pos, 7).is_none() {
        return false;
    }
    while pos < block.len() {
        let b = block[pos];
        if (b & 0x80) != 0 {
            // Indexed Field Line (1Txxxxxx)
            let is_static = (b & 0x40) != 0;
            let idx = match decode_qpack_prefixed_int(block, &mut pos, 6) {
                Some(i) => i,
                None => break,
            };
            // Static table has no 233; 24=103, 25=200, 26=304, 27=404, 28=503, 63-71 other codes
            if is_static && matches!(idx, 25..=28 | 63..=71) {
                return false;
            }
        } else if (b & 0xc0) == 0x40 {
            // Literal Field Line With Name Reference (01NTxxxx)
            let is_static = (b & 0x10) != 0;
            let name_idx = match decode_qpack_prefixed_int(block, &mut pos, 4) {
                Some(i) => i,
                None => break,
            };
            if pos >= block.len() {
                break;
            }
            let huffman = (block[pos] & 0x80) != 0;
            let vlen = match decode_qpack_prefixed_int(block, &mut pos, 7) {
                Some(l) => l,
                None => break,
            };
            if pos + vlen > block.len() {
                break;
            }
            let val = &block[pos..pos + vlen];
            pos += vlen;
            // Static table indices for `:status` are 24..=28 and 63..=71
            if is_static && matches!(name_idx, 24..=28 | 63..=71) {
                if !huffman && val == b"233" {
                    return true;
                }
                // RFC 7541 Huffman encoding of ASCII "233":
                // '2' = 00010 (5 bits), '3' = 011001 (6 bits), '3' = 011001 (6 bits), EOS pad = 1111111 (7 bits)
                // => 00010011 00101100 11111111 = [0x13, 0x2c, 0xff]
                if huffman && val == [0x13, 0x2c, 0xff] {
                    return true;
                }
            }
        } else if (b & 0xe0) == 0x20 {
            // Literal Field Line With Literal Name (001NHxxx)
            let name_huff = (b & 0x08) != 0;
            let nlen = match decode_qpack_prefixed_int(block, &mut pos, 3) {
                Some(l) => l,
                None => break,
            };
            if pos + nlen > block.len() {
                break;
            }
            let name = &block[pos..pos + nlen];
            pos += nlen;
            if pos >= block.len() {
                break;
            }
            let val_huff = (block[pos] & 0x80) != 0;
            let vlen = match decode_qpack_prefixed_int(block, &mut pos, 7) {
                Some(l) => l,
                None => break,
            };
            if pos + vlen > block.len() {
                break;
            }
            let val = &block[pos..pos + vlen];
            pos += vlen;
            if !name_huff
                && name == b":status"
                && ((!val_huff && val == b"233") || (val_huff && val == [0x13, 0x2c, 0xff]))
            {
                return true;
            }
        } else {
            break;
        }
    }
    false
}

async fn resolve_udp_prefer_v4(host: &str, port: u16) -> io::Result<SocketAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    let addrs: Vec<SocketAddr> = tokio::time::timeout(
        Duration::from_secs(4),
        tokio::net::lookup_host((host, port)),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("dns {} timeout", host)))??
    .collect();
    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .copied()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("no ip for {}", host)))
}

async fn establish_hy2_connection(node: &ProxyNode) -> io::Result<Hy2ConnEntry> {
    let remote = resolve_udp_prefer_v4(&node.server, node.server_port).await?;
    let bind_addr = if remote.is_ipv4() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    };

    let tls_cfg = shared_tls_config_with_alpn(node.tls_insecure, vec![b"h3".to_vec()]);
    let quic_tls = QuicClientConfig::try_from(tls_cfg)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("quic tls: {}", e)))?;
    let mut client_cfg = ClientConfig::new(Arc::new(quic_tls));
    let mut transport = TransportConfig::default();
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    transport.max_idle_timeout(Some(
        Duration::from_secs(45)
            .try_into()
            .expect("valid idle timeout"),
    ));
    client_cfg.transport_config(Arc::new(transport));

    let mut endpoint = Endpoint::client(bind_addr)?;
    endpoint.set_default_client_config(client_cfg);

    let sni = if node.sni.is_empty() {
        node.server.as_str()
    } else {
        node.sni.as_str()
    };
    let connecting = endpoint
        .connect(remote, sni)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("hy2 connect: {}", e)))?;
    let conn = tokio::time::timeout(Duration::from_secs(6), connecting)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "hy2 QUIC handshake timeout"))?
        .map_err(|e| {
            io::Error::new(io::ErrorKind::ConnectionRefused, format!("hy2 QUIC: {}", e))
        })?;

    // Open HTTP/3 client control stream (type 0x00 + empty SETTINGS frame 0x04 0x00)
    if let Ok(mut ctrl) = conn.open_uni().await {
        let _ = ctrl.write_all(&[0x00, 0x04, 0x00]).await;
        // Keep control stream open as required by HTTP/3 (do not finish it); drop handle safely?
        // Actually in quinn dropping SendStream without finish sends STOP/FIN; keep alive via spawn or forget?
        // Wait: in quinn, dropping SendStream finishes the stream cleanly; H3 control stream closure would cause H3_CLOSED_CRITICAL_STREAM on strict servers!
        // So hold the control stream in a tiny task until the connection closes.
        let conn_watch = conn.clone();
        tokio::spawn(async move {
            let _keep = ctrl;
            conn_watch.closed().await;
        });
    }

    // Perform Hysteria2 HTTP/3 POST /auth
    let (mut auth_send, mut auth_recv) = conn
        .open_bi()
        .await
        .map_err(|e| io::Error::other(format!("hy2 open auth bi: {}", e)))?;
    let frame = build_h3_auth_frame(&node.password);
    auth_send
        .write_all(&frame)
        .await
        .map_err(|e| io::Error::other(format!("hy2 auth write: {}", e)))?;
    let _ = auth_send.finish();

    // Read HTTP/3 response frames until HEADERS (type 0x01)
    let auth_payload = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let ftype = read_quic_varint(&mut auth_recv).await?;
            let flen = read_quic_varint(&mut auth_recv).await? as usize;
            if flen > 65536 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "hy2 auth frame too large",
                ));
            }
            let mut payload = vec![0u8; flen];
            auth_recv
                .read_exact(&mut payload)
                .await
                .map_err(io::Error::other)?;
            if ftype == 0x01 {
                return Ok(payload);
            }
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "hy2 auth timeout"))??;

    if !qpack_response_is_233(&auth_payload) {
        conn.close(0u32.into(), b"auth_failed");
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "hy2 auth rejected (expected HTTP/3 233)",
        ));
    }

    Ok(Hy2ConnEntry {
        _endpoint: endpoint,
        conn,
    })
}

async fn get_or_connect_hy2(node: &ProxyNode) -> io::Result<Connection> {
    let key: PoolKey = (
        node.server.clone(),
        node.server_port,
        node.password.clone(),
        node.sni.clone(),
        node.tls_insecure,
    );
    {
        let pool = conn_pool().lock().await;
        if let Some(entry) = pool.get(&key) {
            if entry.conn.close_reason().is_none() {
                return Ok(entry.conn.clone());
            }
        }
    }
    let entry = establish_hy2_connection(node).await?;
    let conn = entry.conn.clone();
    let mut pool = conn_pool().lock().await;
    pool.insert(key, entry);
    Ok(conn)
}

async fn open_hy2_tcp_stream(conn: &Connection, target: &TargetAddr) -> io::Result<Hy2Stream> {
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| io::Error::other(format!("hy2 open_bi: {}", e)))?;

    let addr_str = match target {
        TargetAddr::Domain(h, p) => format!("{}:{}", h, p),
        TargetAddr::Ip(IpAddr::V4(ip), p) => format!("{}:{}", ip, p),
        TargetAddr::Ip(IpAddr::V6(ip), p) => format!("[{}]:{}", ip, p),
    };
    let mut req = Vec::with_capacity(addr_str.len() + 24);
    encode_quic_varint(HY2_TCP_REQ_ID, &mut req);
    encode_quic_varint(addr_str.len() as u64, &mut req);
    req.extend_from_slice(addr_str.as_bytes());
    let pad = b"zxproxy-pad";
    encode_quic_varint(pad.len() as u64, &mut req);
    req.extend_from_slice(pad);

    send.write_all(&req)
        .await
        .map_err(|e| io::Error::other(format!("hy2 req write: {}", e)))?;

    // Read TCPResponse: status(1) + varint(msg_len) + msg + varint(pad_len) + pad
    tokio::time::timeout(Duration::from_secs(6), async {
        let mut status = [0u8; 1];
        recv.read_exact(&mut status)
            .await
            .map_err(io::Error::other)?;
        let msg_len = read_quic_varint(&mut recv).await? as usize;
        if msg_len > 4096 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "hy2 resp msg too large",
            ));
        }
        let mut msg = vec![0u8; msg_len];
        if msg_len > 0 {
            recv.read_exact(&mut msg).await.map_err(io::Error::other)?;
        }
        let pad_len = read_quic_varint(&mut recv).await? as usize;
        if pad_len > 4096 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "hy2 resp pad too large",
            ));
        }
        let mut pad_buf = vec![0u8; pad_len];
        if pad_len > 0 {
            recv.read_exact(&mut pad_buf)
                .await
                .map_err(io::Error::other)?;
        }
        if status[0] != 0x00 {
            let err_msg = String::from_utf8_lossy(&msg);
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("hy2 tcp error {}: {}", status[0], err_msg),
            ));
        }
        Ok(())
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "hy2 tcp resp timeout"))??;

    Ok(Hy2Stream { send, recv })
}

pub struct Hy2Stream {
    send: SendStream,
    recv: RecvStream,
}

impl Hy2Stream {
    pub async fn connect(node: &ProxyNode, target: &TargetAddr) -> io::Result<Self> {
        let conn = get_or_connect_hy2(node).await?;
        match open_hy2_tcp_stream(&conn, target).await {
            Ok(s) => Ok(s),
            Err(_) => {
                // Retry once with a fresh QUIC connection if cached one died
                let key: PoolKey = (
                    node.server.clone(),
                    node.server_port,
                    node.password.clone(),
                    node.sni.clone(),
                    node.tls_insecure,
                );
                conn_pool().lock().await.remove(&key);
                let fresh = get_or_connect_hy2(node).await?;
                open_hy2_tcp_stream(&fresh, target).await
            }
        }
    }
}

impl AsyncRead for Hy2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for Hy2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(io::Error::other)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_flush(cx)
            .map_err(io::Error::other)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_shutdown(cx)
            .map_err(io::Error::other)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_qpack_233_detection() {
        // Plain literal :status (static name ref idx=25) = "233"
        let block_plain = [0x00, 0x00, 0x5f, 0x0a, 0x03, b'2', b'3', b'3'];
        assert!(qpack_response_is_233(&block_plain));

        // Huffman literal :status (static name ref idx=24) = "233" ([0x13, 0x2c, 0xff])
        let block_huff = [0x00, 0x00, 0x5f, 0x09, 0x83, 0x13, 0x2c, 0xff];
        assert!(qpack_response_is_233(&block_huff));

        // Indexed static 200 (idx=25 => 0xc0 | 25 = 0xd9) should NOT match 233
        let block_200 = [0x00, 0x00, 0xd9];
        assert!(!qpack_response_is_233(&block_200));
    }
}

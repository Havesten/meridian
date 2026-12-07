use crate::fakeip::{DomainRules, FakeIpPool};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;

const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;
const QCLASS_IN: u16 = 1;

#[derive(Debug, PartialEq, Eq)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
    pub end_offset: usize,
}

/// Parse the first question from a standard RFC 1035 DNS packet.
pub fn parse_question(pkt: &[u8]) -> Option<DnsQuestion> {
    if pkt.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels: Vec<String> = Vec::new();
    let mut jumped = false;
    let mut end_offset = 0usize;
    let mut guard = 0usize;

    loop {
        if pos >= pkt.len() || guard > 64 {
            return None;
        }
        guard += 1;
        let len = pkt[pos];
        if len == 0 {
            if !jumped {
                end_offset = pos + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            if !jumped {
                end_offset = pos + 2;
                jumped = true;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (pkt[pos + 1] as usize);
            pos = ptr;
            continue;
        }
        let l = len as usize;
        if pos + 1 + l > pkt.len() {
            return None;
        }
        let label = std::str::from_utf8(&pkt[pos + 1..pos + 1 + l]).ok()?;
        labels.push(label.to_string());
        pos += 1 + l;
    }

    if end_offset + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[end_offset], pkt[end_offset + 1]]);
    let qclass = u16::from_be_bytes([pkt[end_offset + 2], pkt[end_offset + 3]]);
    Some(DnsQuestion {
        name: labels.join("."),
        qtype,
        qclass,
        end_offset: end_offset + 4,
    })
}

/// Build a minimal DNS A-record response with short TTL (5s) for a Fake-IP.
pub fn build_fake_a_response(req: &[u8], q: &DnsQuestion, ip: Ipv4Addr) -> Vec<u8> {
    let mut resp = Vec::with_capacity(q.end_offset + 16);
    // Header (12 bytes)
    resp.extend_from_slice(&req[0..2]); // ID
    let rd = req[2] & 0x01;
    resp.push(0x81 | rd); // QR=1, Opcode=0, RD copied
    resp.push(0x80); // RA=1, RCODE=0 (NOERROR)
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
                                                 // Copy original question section
    resp.extend_from_slice(&req[12..q.end_offset]);
    // Answer: pointer to name at offset 12 (0xC00C)
    resp.extend_from_slice(&[0xC0, 0x0C]);
    resp.extend_from_slice(&QTYPE_A.to_be_bytes());
    resp.extend_from_slice(&QCLASS_IN.to_be_bytes());
    resp.extend_from_slice(&5u32.to_be_bytes()); // TTL = 5s
    resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH = 4
    resp.extend_from_slice(&ip.octets());
    resp
}

/// Build a NODATA (NOERROR, ANCOUNT=0) response (used for AAAA on proxy domains).
pub fn build_nodata_response(req: &[u8], q: &DnsQuestion) -> Vec<u8> {
    let mut resp = Vec::with_capacity(q.end_offset);
    resp.extend_from_slice(&req[0..2]);
    let rd = req[2] & 0x01;
    resp.push(0x81 | rd);
    resp.push(0x80);
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&req[12..q.end_offset]);
    resp
}

pub async fn run_dns_server(
    listen_addr: SocketAddr,
    upstream_addr: SocketAddr,
    pool: Arc<FakeIpPool>,
    rules: Arc<DomainRules>,
) -> std::io::Result<()> {
    let sock = Arc::new(UdpSocket::bind(listen_addr).await?);
    eprintln!(
        "[dns] listening on {} (upstream: {})",
        listen_addr, upstream_addr
    );

    let mut buf = vec![0u8; 4096];
    loop {
        let (n, peer) = sock.recv_from(&mut buf).await?;
        let req = buf[..n].to_vec();
        let sock_clone = Arc::clone(&sock);
        let pool_clone = Arc::clone(&pool);
        let rules_clone = Arc::clone(&rules);

        tokio::spawn(async move {
            if let Some(q) = parse_question(&req) {
                if q.qclass == QCLASS_IN && rules_clone.is_proxy(&q.name) {
                    if q.qtype == QTYPE_A {
                        let fake_ip = pool_clone.get_or_alloc(&q.name);
                        let resp = build_fake_a_response(&req, &q, fake_ip);
                        let _ = sock_clone.send_to(&resp, peer).await;
                        eprintln!(
                            "[dns] PROXY  {} -> {} (from {})",
                            q.name,
                            fake_ip,
                            peer.ip()
                        );
                        return;
                    } else if q.qtype == QTYPE_AAAA {
                        let resp = build_nodata_response(&req, &q);
                        let _ = sock_clone.send_to(&resp, peer).await;
                        return;
                    }
                }
            }

            // DIRECT: forward transparently to upstream DNS (stock dnsmasq)
            if let Ok(up) = UdpSocket::bind("0.0.0.0:0").await {
                if up.send_to(&req, upstream_addr).await.is_ok() {
                    let mut rbuf = [0u8; 4096];
                    if let Ok(Ok((rn, _))) =
                        tokio::time::timeout(Duration::from_secs(3), up.recv_from(&mut rbuf)).await
                    {
                        let _ = sock_clone.send_to(&rbuf[..rn], peer).await;
                    }
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_and_build_dns() {
        // Minimal DNS query for "example.com" A IN
        let query: Vec<u8> = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 7, b'e', b'x',
            b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0, 0x00, 0x01, 0x00, 0x01,
        ];
        let q = parse_question(&query).expect("valid query");
        assert_eq!(q.name, "example.com");
        assert_eq!(q.qtype, QTYPE_A);
        assert_eq!(q.qclass, QCLASS_IN);

        let resp = build_fake_a_response(&query, &q, Ipv4Addr::new(198, 19, 240, 1));
        assert_eq!(&resp[0..2], &[0x12, 0x34]);
        assert_eq!(&resp[resp.len() - 4..], &[198, 19, 240, 1]);
    }
}

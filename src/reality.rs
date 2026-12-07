//! Minimal, zero-bloat TLS 1.3 + XTLS REALITY client using `ring` (NEON) + `x25519-dalek`.
//! Prioritizes `TLS_CHACHA20_POLY1305_SHA256` for optimal Cortex-A53 NEON throughput.

use ring::aead::{
    Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305,
};
use ring::digest::{Context as DigestContext, SHA256, SHA384};
use ring::hkdf::{Algorithm as HkdfAlg, Prk, Salt, HKDF_SHA256, HKDF_SHA384};
use ring::hmac::{self, Key as HmacKey, HMAC_SHA256, HMAC_SHA384, HMAC_SHA512};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Clone, Copy)]
enum CipherKind {
    ChaCha20Poly1305, // 0x1303 (SHA-256)
    Aes128Gcm,        // 0x1301 (SHA-256)
    Aes256Gcm,        // 0x1302 (SHA-384)
}

impl CipherKind {
    fn from_u16(v: u16) -> io::Result<Self> {
        match v {
            0x1303 => Ok(Self::ChaCha20Poly1305),
            0x1301 => Ok(Self::Aes128Gcm),
            0x1302 => Ok(Self::Aes256Gcm),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported TLS 1.3 cipher 0x{:04x}", v),
            )),
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::ChaCha20Poly1305 | Self::Aes256Gcm => 32,
        }
    }

    fn hash_len(self) -> usize {
        match self {
            Self::Aes256Gcm => 48,
            _ => 32,
        }
    }

    fn aead_alg(self) -> &'static ring::aead::Algorithm {
        match self {
            Self::ChaCha20Poly1305 => &CHACHA20_POLY1305,
            Self::Aes128Gcm => &AES_128_GCM,
            Self::Aes256Gcm => &AES_256_GCM,
        }
    }

    fn hkdf_alg(self) -> HkdfAlg {
        match self {
            Self::Aes256Gcm => HKDF_SHA384,
            _ => HKDF_SHA256,
        }
    }

    fn hmac_alg(self) -> hmac::Algorithm {
        match self {
            Self::Aes256Gcm => HMAC_SHA384,
            _ => HMAC_SHA256,
        }
    }

    fn digest_alg(self) -> &'static ring::digest::Algorithm {
        match self {
            Self::Aes256Gcm => &SHA384,
            _ => &SHA256,
        }
    }
}

struct LenKey(usize);
impl ring::hkdf::KeyType for LenKey {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_expand_label(prk: &Prk, label: &[u8], context: &[u8], out_len: usize) -> Vec<u8> {
    let mut info = Vec::with_capacity(2 + 1 + 6 + label.len() + 1 + context.len());
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);

    let mut out = vec![0u8; out_len];
    let info_slices = [info.as_slice()];
    prk.expand(&info_slices, LenKey(out_len))
        .expect("hkdf expand")
        .fill(&mut out)
        .expect("hkdf fill");
    out
}

fn hash_bytes(kind: CipherKind, data: &[u8]) -> Vec<u8> {
    let mut ctx = DigestContext::new(kind.digest_alg());
    ctx.update(data);
    ctx.finish().as_ref().to_vec()
}

fn make_nonce(iv: &[u8; 12], seq: u64) -> Nonce {
    let mut n = *iv;
    let seq_b = seq.to_be_bytes();
    for i in 0..8 {
        n[4 + i] ^= seq_b[i];
    }
    Nonce::assume_unique_for_key(n)
}

fn derive_traffic_key_iv(kind: CipherKind, secret: &[u8]) -> (LessSafeKey, [u8; 12]) {
    let prk = Prk::new_less_safe(kind.hkdf_alg(), secret);
    let key_bytes = hkdf_expand_label(&prk, b"key", &[], kind.key_len());
    let iv_bytes = hkdf_expand_label(&prk, b"iv", &[], 12);
    let key = LessSafeKey::new(UnboundKey::new(kind.aead_alg(), &key_bytes).expect("aead key"));
    let mut iv = [0u8; 12];
    iv.copy_from_slice(&iv_bytes);
    (key, iv)
}

fn build_client_hello(
    sni: &str,
    client_random: &[u8; 32],
    eph_pub: &[u8; 32],
    server_pub: &[u8; 32],
    eph_secret: &StaticSecret,
    short_id: &[u8; 8],
) -> io::Result<(Vec<u8>, [u8; 32])> {
    let mut body = Vec::with_capacity(256);
    // legacy_version = TLS 1.2 (0x0303)
    body.extend_from_slice(&[0x03, 0x03]);
    // random (32 bytes)
    body.extend_from_slice(client_random);
    // legacy_session_id (32 bytes, initially zeroed for AAD)
    body.push(32);
    let sid_offset_in_body = body.len();
    body.extend_from_slice(&[0u8; 32]);
    // cipher_suites (ChaCha20 first for Cortex-A53 NEON!)
    let suites: [u16; 3] = [0x1303, 0x1301, 0x1302];
    body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
    for s in suites {
        body.extend_from_slice(&s.to_be_bytes());
    }
    // legacy_compression_methods = [0]
    body.extend_from_slice(&[0x01, 0x00]);

    // Extensions
    let mut exts = Vec::with_capacity(160);
    // 1. server_name (0x0000)
    if !sni.is_empty() {
        let sni_b = sni.as_bytes();
        let entry_len = 1 + 2 + sni_b.len();
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&((entry_len + 2) as u16).to_be_bytes());
        exts.extend_from_slice(&(entry_len as u16).to_be_bytes());
        exts.push(0x00); // host_name
        exts.extend_from_slice(&(sni_b.len() as u16).to_be_bytes());
        exts.extend_from_slice(sni_b);
    }
    // 2. supported_groups (0x000a): x25519 (0x001d)
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x1d]);
    // 3. signature_algorithms (0x000d)
    let sigalgs: [u16; 7] = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0807];
    exts.extend_from_slice(&0x000du16.to_be_bytes());
    exts.extend_from_slice(&((sigalgs.len() * 2 + 2) as u16).to_be_bytes());
    exts.extend_from_slice(&((sigalgs.len() * 2) as u16).to_be_bytes());
    for a in sigalgs {
        exts.extend_from_slice(&a.to_be_bytes());
    }
    // 4. supported_versions (0x002b): TLS 1.3 (0x0304)
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04]);
    // 5. psk_key_exchange_modes (0x002d): psk_dhe_ke (0x01)
    exts.extend_from_slice(&[0x00, 0x2d, 0x00, 0x02, 0x01, 0x01]);
    // 6. key_share (0x0033): x25519 (0x001d) + 32B eph_pub
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&38u16.to_be_bytes()); // ext len
    exts.extend_from_slice(&36u16.to_be_bytes()); // client_shares len
    exts.extend_from_slice(&0x001du16.to_be_bytes());
    exts.extend_from_slice(&32u16.to_be_bytes());
    exts.extend_from_slice(eph_pub);

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    // Handshake message: 0x01 || uint24(len) || body
    let mut ch = Vec::with_capacity(4 + body.len());
    ch.push(0x01);
    let blen = body.len();
    ch.push(((blen >> 16) & 0xff) as u8);
    ch.push(((blen >> 8) & 0xff) as u8);
    ch.push((blen & 0xff) as u8);
    ch.extend_from_slice(&body);

    // REALITY auth_key = HKDF-SHA256(salt=client_random[0..20], ikm=X25519(eph, server_pub), info="REALITY", 32)
    let shared = eph_secret.diffie_hellman(&PublicKey::from(*server_pub));
    let salt = Salt::new(HKDF_SHA256, &client_random[0..20]);
    let prk = salt.extract(shared.as_bytes());
    let mut auth_key = [0u8; 32];
    prk.expand(&[b"REALITY"], LenKey(32))
        .expect("reality hkdf")
        .fill(&mut auth_key)
        .expect("reality hkdf fill");

    // REALITY 16-byte plaintext: [ver_x, ver_y, ver_z, 0, timestamp_be32, short_id[0..8]]
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;
    let mut pt = Vec::with_capacity(32);
    pt.extend_from_slice(&[1, 8, 24, 0]);
    pt.extend_from_slice(&now.to_be_bytes());
    pt.extend_from_slice(short_id);

    let aead_key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &auth_key).expect("aes256"));
    let mut nonce_b = [0u8; 12];
    nonce_b.copy_from_slice(&client_random[20..32]);
    // AAD is the full ClientHello handshake message with legacy_session_id zeroed
    aead_key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_b),
            Aad::from(&ch[..]),
            &mut pt,
        )
        .map_err(|_| io::Error::other("reality seal failed"))?;

    // Write 32-byte encrypted SessionID into ClientHello
    let sid_pos = 4 + sid_offset_in_body;
    ch[sid_pos..sid_pos + 32].copy_from_slice(&pt[..32]);

    Ok((ch, auth_key))
}

fn parse_server_hello(msg: &[u8]) -> io::Result<(u16, [u8; 32])> {
    // msg starts with 0x02, uint24 len
    if msg.len() < 4 + 2 + 32 + 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short ServerHello",
        ));
    }
    let mut p = 4 + 2 + 32;
    let sid_len = msg[p] as usize;
    p += 1 + sid_len;
    if p + 3 > msg.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated ServerHello",
        ));
    }
    let cipher = u16::from_be_bytes([msg[p], msg[p + 1]]);
    p += 3; // cipher(2) + compression(1)
    if p + 2 > msg.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no ServerHello exts",
        ));
    }
    let exts_len = u16::from_be_bytes([msg[p], msg[p + 1]]) as usize;
    p += 2;
    let end = (p + exts_len).min(msg.len());
    let mut server_pub = None;
    while p + 4 <= end {
        let etype = u16::from_be_bytes([msg[p], msg[p + 1]]);
        let elen = u16::from_be_bytes([msg[p + 2], msg[p + 3]]) as usize;
        p += 4;
        if p + elen > end {
            break;
        }
        if etype == 0x0033 && elen >= 36 {
            let group = u16::from_be_bytes([msg[p], msg[p + 1]]);
            let klen = u16::from_be_bytes([msg[p + 2], msg[p + 3]]) as usize;
            if group == 0x001d && klen == 32 && elen >= 4 + 32 {
                let mut k = [0u8; 32];
                k.copy_from_slice(&msg[p + 4..p + 36]);
                server_pub = Some(k);
            }
        }
        p += elen;
    }
    let spub = server_pub.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "ServerHello missing X25519 key_share",
        )
    })?;
    Ok((cipher, spub))
}

/// Verify REALITY temporary Ed25519 certificate signature = HMAC-SHA512(auth_key, ed25519_pubkey).
fn verify_reality_cert(cert_msg: &[u8], auth_key: &[u8; 32]) -> bool {
    // Certificate handshake msg: 0x0b, len(3), ctx_len(1), list_len(3), cert_len(3), der...
    if cert_msg.len() < 12 {
        return false;
    }
    let ctx_len = cert_msg[4] as usize;
    let p = 5 + ctx_len + 3;
    if p + 3 > cert_msg.len() {
        return false;
    }
    let der_len = ((cert_msg[p] as usize) << 16)
        | ((cert_msg[p + 1] as usize) << 8)
        | (cert_msg[p + 2] as usize);
    if p + 3 + der_len > cert_msg.len() || der_len < 100 {
        return false;
    }
    let der = &cert_msg[p + 3..p + 3 + der_len];
    // Ed25519 SPKI prefix in DER: 30 2a 30 05 06 03 2b 65 70 03 21 00 <32B pubkey>
    const ED25519_SPKI_PREFIX: &[u8] = &[
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    let pk_pos = match der
        .windows(ED25519_SPKI_PREFIX.len())
        .position(|w| w == ED25519_SPKI_PREFIX)
    {
        Some(pos) => pos + ED25519_SPKI_PREFIX.len(),
        None => {
            #[cfg(test)]
            eprintln!(
                "[reality-dbg] no Ed25519 SPKI in cert (der_len={})",
                der_len
            );
            return false;
        }
    };
    if pk_pos + 32 > der.len() {
        return false;
    }
    let ed_pubkey = &der[pk_pos..pk_pos + 32];
    let sig = &der[der.len() - 64..];
    let key = HmacKey::new(HMAC_SHA512, auth_key);
    let ok = hmac::verify(&key, ed_pubkey, sig).is_ok();
    #[cfg(test)]
    eprintln!(
        "[reality-dbg] Ed25519 cert found! der_len={} hmac_ok={}",
        der_len, ok
    );
    ok
}

async fn read_tls_record<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> io::Result<(u8, [u8; 5], Vec<u8>)> {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).await?;
    let rtype = hdr[0];
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > 18432 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS record too large",
        ));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    Ok((rtype, hdr, payload))
}

fn decrypt_tls13_record(
    key: &LessSafeKey,
    iv: &[u8; 12],
    seq: &mut u64,
    hdr: &[u8; 5],
    mut payload: Vec<u8>,
) -> io::Result<(u8, Vec<u8>)> {
    let nonce = make_nonce(iv, *seq);
    *seq += 1;
    let plain = key
        .open_in_place(nonce, Aad::from(&hdr[..]), &mut payload)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "TLS 1.3 decrypt failed"))?;
    // Strip trailing zero padding to find inner content type
    let mut end = plain.len();
    while end > 0 && plain[end - 1] == 0 {
        end -= 1;
    }
    if end == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty TLS 1.3 inner plaintext",
        ));
    }
    let inner_type = plain[end - 1];
    let data = plain[..end - 1].to_vec();
    Ok((inner_type, data))
}

fn encrypt_tls13_record(
    key: &LessSafeKey,
    iv: &[u8; 12],
    seq: &mut u64,
    inner_type: u8,
    data: &[u8],
) -> io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(5 + data.len() + 1 + 16);
    let cipher_len = (data.len() + 1 + 16) as u16;
    let hdr = [
        0x17,
        0x03,
        0x03,
        (cipher_len >> 8) as u8,
        (cipher_len & 0xff) as u8,
    ];
    buf.extend_from_slice(&hdr);
    let mut body = Vec::with_capacity(data.len() + 1 + 16);
    body.extend_from_slice(data);
    body.push(inner_type);
    let nonce = make_nonce(iv, *seq);
    *seq += 1;
    key.seal_in_place_append_tag(nonce, Aad::from(&hdr[..]), &mut body)
        .map_err(|_| io::Error::other("TLS 1.3 encrypt failed"))?;
    buf.extend_from_slice(&body);
    Ok(buf)
}

/// Async TLS 1.3 stream established via XTLS REALITY handshake.
pub struct RealityStream<S> {
    inner: S,
    read_key: LessSafeKey,
    read_iv: [u8; 12],
    read_seq: u64,
    write_key: LessSafeKey,
    write_iv: [u8; 12],
    write_seq: u64,
    // Read buffers
    raw_in: Vec<u8>,
    raw_in_pos: usize,
    plain_in: Vec<u8>,
    plain_in_pos: usize,
    read_direct: bool,
    eof: bool,
    // Write buffer
    raw_out: Vec<u8>,
    raw_out_pos: usize,
}

impl<S: AsyncRead + AsyncWrite + Unpin> RealityStream<S> {
    pub async fn connect(
        mut inner: S,
        sni: &str,
        server_pub: &[u8; 32],
        short_id: &[u8; 8],
    ) -> io::Result<Self> {
        let mut client_random = [0u8; 32];
        let mut eph_bytes = [0u8; 32];
        getrandom::getrandom(&mut client_random)
            .map_err(|e| io::Error::other(format!("rng: {}", e)))?;
        getrandom::getrandom(&mut eph_bytes)
            .map_err(|e| io::Error::other(format!("rng: {}", e)))?;

        let eph_secret = StaticSecret::from(eph_bytes);
        let eph_pub = PublicKey::from(&eph_secret);

        let (ch_msg, auth_key) = build_client_hello(
            sni,
            &client_random,
            eph_pub.as_bytes(),
            server_pub,
            &eph_secret,
            short_id,
        )?;

        // Send ClientHello record
        let mut ch_rec = Vec::with_capacity(5 + ch_msg.len());
        ch_rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        ch_rec.extend_from_slice(&(ch_msg.len() as u16).to_be_bytes());
        ch_rec.extend_from_slice(&ch_msg);
        inner.write_all(&ch_rec).await?;
        inner.flush().await?;

        // Read ServerHello
        let sh_msg = loop {
            let (rtype, _, payload) = read_tls_record(&mut inner).await?;
            if rtype == 0x14 {
                continue; // ChangeCipherSpec
            }
            if rtype == 0x15 {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "TLS alert during ServerHello",
                ));
            }
            if rtype == 0x16 && !payload.is_empty() && payload[0] == 0x02 {
                break payload;
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected record 0x{:02x} before ServerHello", rtype),
            ));
        };

        let (cipher_u16, server_ks) = parse_server_hello(&sh_msg)?;
        let kind = CipherKind::from_u16(cipher_u16)?;
        let tls_shared = eph_secret.diffie_hellman(&PublicKey::from(server_ks));

        // TLS 1.3 Key Schedule
        let zeros = vec![0u8; kind.hash_len()];
        let empty_hash = hash_bytes(kind, &[]);
        let early_secret = Salt::new(kind.hkdf_alg(), &zeros).extract(&zeros);
        let derived1 = hkdf_expand_label(&early_secret, b"derived", &empty_hash, kind.hash_len());
        let hs_secret = Salt::new(kind.hkdf_alg(), &derived1).extract(tls_shared.as_bytes());

        let mut transcript = Vec::with_capacity(2048);
        transcript.extend_from_slice(&ch_msg);
        transcript.extend_from_slice(&sh_msg);
        let th_sh = hash_bytes(kind, &transcript);

        let c_hs_traffic = hkdf_expand_label(&hs_secret, b"c hs traffic", &th_sh, kind.hash_len());
        let s_hs_traffic = hkdf_expand_label(&hs_secret, b"s hs traffic", &th_sh, kind.hash_len());
        let (c_hs_key, c_hs_iv) = derive_traffic_key_iv(kind, &c_hs_traffic);
        let (s_hs_key, s_hs_iv) = derive_traffic_key_iv(kind, &s_hs_traffic);
        let mut s_hs_seq = 0u64;
        let mut c_hs_seq = 0u64;

        // Read encrypted server handshake messages until Finished (0x14)
        let mut hs_buf = Vec::with_capacity(2048);
        let mut reality_verified = false;
        let mut got_finished = false;
        while !got_finished {
            let (rtype, hdr, payload) = read_tls_record(&mut inner).await?;
            if rtype == 0x14 {
                continue;
            }
            if rtype == 0x15 {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "TLS alert during handshake",
                ));
            }
            if rtype != 0x17 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected record 0x{:02x} in handshake", rtype),
                ));
            }
            let (inner_type, plain) =
                decrypt_tls13_record(&s_hs_key, &s_hs_iv, &mut s_hs_seq, &hdr, payload)?;
            if inner_type == 0x15 {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "encrypted TLS alert in handshake",
                ));
            }
            if inner_type != 0x16 {
                continue;
            }
            hs_buf.extend_from_slice(&plain);

            while hs_buf.len() >= 4 {
                let mtype = hs_buf[0];
                let mlen = ((hs_buf[1] as usize) << 16)
                    | ((hs_buf[2] as usize) << 8)
                    | (hs_buf[3] as usize);
                if hs_buf.len() < 4 + mlen {
                    break;
                }
                let msg: Vec<u8> = hs_buf.drain(..4 + mlen).collect();
                if mtype == 0x0b {
                    // Certificate: verify REALITY HMAC-SHA512 temporary cert
                    reality_verified = verify_reality_cert(&msg, &auth_key);
                } else if mtype == 0x14 {
                    // Server Finished: verify MAC
                    let th_before_sf = hash_bytes(kind, &transcript);
                    let sf_prk = Prk::new_less_safe(kind.hkdf_alg(), &s_hs_traffic);
                    let sf_key_bytes =
                        hkdf_expand_label(&sf_prk, b"finished", &[], kind.hash_len());
                    let sf_hmac_key = HmacKey::new(kind.hmac_alg(), &sf_key_bytes);
                    hmac::verify(&sf_hmac_key, &th_before_sf, &msg[4..]).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "Server Finished MAC mismatch")
                    })?;
                    transcript.extend_from_slice(&msg);
                    got_finished = true;
                    break;
                }
                transcript.extend_from_slice(&msg);
            }
        }

        if !reality_verified {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "REALITY auth failed (server fell back to decoy website)",
            ));
        }

        // Compute application traffic secrets
        let th_sf = hash_bytes(kind, &transcript);
        let derived2 = hkdf_expand_label(&hs_secret, b"derived", &empty_hash, kind.hash_len());
        let master_secret = Salt::new(kind.hkdf_alg(), &derived2).extract(&zeros);
        let c_ap_traffic =
            hkdf_expand_label(&master_secret, b"c ap traffic", &th_sf, kind.hash_len());
        let s_ap_traffic =
            hkdf_expand_label(&master_secret, b"s ap traffic", &th_sf, kind.hash_len());
        let (write_key, write_iv) = derive_traffic_key_iv(kind, &c_ap_traffic);
        let (read_key, read_iv) = derive_traffic_key_iv(kind, &s_ap_traffic);

        // Build and send Client ChangeCipherSpec + Client Finished
        let cf_prk = Prk::new_less_safe(kind.hkdf_alg(), &c_hs_traffic);
        let cf_key_bytes = hkdf_expand_label(&cf_prk, b"finished", &[], kind.hash_len());
        let cf_hmac_key = HmacKey::new(kind.hmac_alg(), &cf_key_bytes);
        let verify_data = hmac::sign(&cf_hmac_key, &th_sf);
        let vd = verify_data.as_ref();
        let mut cf_msg = Vec::with_capacity(4 + vd.len());
        cf_msg.push(0x14);
        cf_msg.push(0);
        cf_msg.push(0);
        cf_msg.push(vd.len() as u8);
        cf_msg.extend_from_slice(vd);

        let cf_rec = encrypt_tls13_record(&c_hs_key, &c_hs_iv, &mut c_hs_seq, 0x16, &cf_msg)?;
        let mut out = Vec::with_capacity(6 + cf_rec.len());
        out.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        out.extend_from_slice(&cf_rec);
        inner.write_all(&out).await?;
        inner.flush().await?;

        Ok(Self {
            inner,
            read_key,
            read_iv,
            read_seq: 0,
            write_key,
            write_iv,
            write_seq: 0,
            raw_in: Vec::with_capacity(16384),
            raw_in_pos: 0,
            plain_in: Vec::with_capacity(16384),
            plain_in_pos: 0,
            read_direct: false,
            eof: false,
            raw_out: Vec::with_capacity(16384),
            raw_out_pos: 0,
        })
    }

    /// Switch the read half to raw passthrough (XTLS Vision `CommandPaddingDirect` 0x02).
    /// Any remaining unread bytes in `raw_in` are forwarded directly as raw inner TLS data.
    pub fn enable_read_direct(&mut self) {
        if self.read_direct {
            return;
        }
        self.read_direct = true;
        if self.raw_in_pos < self.raw_in.len() {
            self.plain_in
                .extend_from_slice(&self.raw_in[self.raw_in_pos..]);
            self.raw_in.clear();
            self.raw_in_pos = 0;
        }
    }

    fn process_in_records(&mut self) -> io::Result<()> {
        while self.plain_in_pos >= self.plain_in.len() {
            let avail = self.raw_in.len() - self.raw_in_pos;
            if avail < 5 {
                break;
            }
            let rtype = self.raw_in[self.raw_in_pos];
            let rlen = u16::from_be_bytes([
                self.raw_in[self.raw_in_pos + 3],
                self.raw_in[self.raw_in_pos + 4],
            ]) as usize;
            if rlen > 18432 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "record too big"));
            }
            if avail < 5 + rlen {
                break;
            }
            let mut hdr = [0u8; 5];
            hdr.copy_from_slice(&self.raw_in[self.raw_in_pos..self.raw_in_pos + 5]);
            let payload = self.raw_in[self.raw_in_pos + 5..self.raw_in_pos + 5 + rlen].to_vec();
            self.raw_in_pos += 5 + rlen;

            if rtype == 0x14 {
                continue;
            }
            if rtype == 0x15 {
                self.eof = true;
                return Ok(());
            }
            if rtype != 0x17 {
                continue;
            }
            let (inner_type, plain) = decrypt_tls13_record(
                &self.read_key,
                &self.read_iv,
                &mut self.read_seq,
                &hdr,
                payload,
            )?;
            if inner_type == 0x17 {
                self.plain_in.extend_from_slice(&plain);
                // Yield one decrypted record at a time so Vision can switch to read_direct
                // before the next (already raw) TCP record in `raw_in` is touched.
                break;
            } else if inner_type == 0x15 {
                // close_notify or alert
                self.eof = true;
                return Ok(());
            }
            // Ignore post-handshake NewSessionTicket (0x16)
        }
        if self.raw_in_pos == self.raw_in.len() {
            self.raw_in.clear();
            self.raw_in_pos = 0;
        } else if self.raw_in_pos > 8192 {
            self.raw_in.drain(..self.raw_in_pos);
            self.raw_in_pos = 0;
        }
        Ok(())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for RealityStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.plain_in_pos < this.plain_in.len() {
                let avail = this.plain_in.len() - this.plain_in_pos;
                let n = avail.min(buf.remaining());
                buf.put_slice(&this.plain_in[this.plain_in_pos..this.plain_in_pos + n]);
                this.plain_in_pos += n;
                if this.plain_in_pos == this.plain_in.len() {
                    this.plain_in.clear();
                    this.plain_in_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            if this.read_direct {
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            this.process_in_records()?;
            if this.plain_in_pos < this.plain_in.len() {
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
                    this.raw_in.extend_from_slice(filled);
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for RealityStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        while this.raw_out_pos < this.raw_out.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.raw_out[this.raw_out_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "reality write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => this.raw_out_pos += n,
            }
        }
        this.raw_out.clear();
        this.raw_out_pos = 0;

        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // Max TLS 1.3 record plaintext <= 16384 bytes
        let chunk = &data[..data.len().min(16384)];
        this.raw_out = encrypt_tls13_record(
            &this.write_key,
            &this.write_iv,
            &mut this.write_seq,
            0x17,
            chunk,
        )?;

        while this.raw_out_pos < this.raw_out.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.raw_out[this.raw_out_pos..]) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "reality write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => this.raw_out_pos += n,
            }
        }
        if this.raw_out_pos == this.raw_out.len() {
            this.raw_out.clear();
            this.raw_out_pos = 0;
        }
        Poll::Ready(Ok(chunk.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while this.raw_out_pos < this.raw_out.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.raw_out[this.raw_out_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "reality flush zero",
                    )))
                }
                Poll::Ready(Ok(n)) => this.raw_out_pos += n,
            }
        }
        this.raw_out.clear();
        this.raw_out_pos = 0;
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

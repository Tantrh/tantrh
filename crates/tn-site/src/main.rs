//! Zero-dependency pure-Rust verifier for `tantrh.com` (`site/`).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const PILLAR_NAME: &str = "tantrh";
const BUILD_MANIFEST_SCHEMA_VERSION: u64 = 2;
const SITE_CSS_GZIP_CAP_BYTES: u64 = 32_768;
const NX_CSS_GZIP_CAP_BYTES: u64 = 12_288;
const MAX_HERO_SVG_BYTES: usize = 3_072;
const MAX_LLMS_TXT_BYTES: usize = 4_096;
const MAX_PREFS_JS_BYTES: usize = 1_024;
// Accommodates 23 zero-dependency stored (uncompressed) WOFF 1.0 Sharbh font slices (~1.58 MiB).
const MAX_WEBFONT_TOTAL_BYTES: u64 = 1_835_008;
const WOFF_SIGNATURE: u32 = 0x774F_4646;
const WOFF_HEADER_LEN: usize = 44;
const WOFF_DIR_ENTRY_LEN: usize = 20;
const PREFS_OPEN_PREFIX: &str = "<script src=\"/assets/prefs.js?v=";
const ICO_PNG_HEADER: [u8; 8] = [0, 0, 1, 0, 1, 0, 32, 32];
const PNG_MAGIC: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];
const LD_OPEN: &str = "<script type=\"application/ld+json\">";
const LD_CLOSE: &str = "</script>";
const ZONE2_BANNED: &[&str] = &["sharbh vyuha", "trika", "dakshinacara", "vamacara"];
const RUST_BRAND_BANNED: &[&str] = &[
    "pure-rust",
    "pure rust",
    "rust tools",
    "rust ade",
    "rust agentic",
    "built in rust",
];
const LEGACY_URLS: &[&str] = &["github.com/sharbhdev", "sharbhdev.github.io"];

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let bits = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bits.to_be_bytes());
    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (slot, b) in w.iter_mut().zip(chunk.as_chunks::<4>().0) {
            *slot = u32::from_be_bytes(*b);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for (i, &k) in SHA256_K.iter().enumerate() {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k)
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn base64_encode(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            T[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Validates and strips inert `<script type="application/ld+json">` and SRI-pinned `prefs.js?v=<hash>`.
fn strip_allowed_scripts(
    html: &str,
    prefs_hash: &str,
    prefs_sri: &str,
    rel: &str,
) -> Result<String, String> {
    let prefs_tag = format!(
        "{PREFS_OPEN_PREFIX}{prefs_hash}\" integrity=\"{prefs_sri}\" crossorigin=\"anonymous\"></script>"
    );
    let mut rest = html.replace(&prefs_tag, "");
    let mut out = String::with_capacity(rest.len());
    while let Some(idx) = rest.find(LD_OPEN) {
        out.push_str(&rest[..idx]);
        let after = &rest[idx + LD_OPEN.len()..];
        let Some(end) = after.find(LD_CLOSE) else {
            return Err(format!("{rel}: unclosed application/ld+json tag."));
        };
        let payload = after[..end].trim();
        validate_json_ld_payload(payload, rel)?;
        rest = after[end + LD_CLOSE.len()..].to_owned();
    }
    out.push_str(&rest);
    if out.to_ascii_lowercase().contains("<script") {
        return Err(format!("{rel}: forbidden or mismatched <script> tag."));
    }
    Ok(out)
}

fn validate_json_ld_payload(payload: &str, rel: &str) -> Result<(), String> {
    if !payload.starts_with("{\"@context\":\"https://schema.org\"") {
        return Err(format!(
            "{rel}: JSON-LD must start with schema.org @context."
        ));
    }
    let lower = payload.to_ascii_lowercase();
    for bad in [
        "<",
        "\u{2028}",
        "\u{2029}",
        "javascript:",
        "vbscript:",
        "data:text/html",
    ] {
        if lower.contains(bad) {
            return Err(format!("{rel}: unsafe token '{bad}' in JSON-LD payload."));
        }
    }
    // Strict brace/bracket/string balance check with zero trailing tokens.
    let mut chars = payload.chars().peekable();
    parse_json_value(&mut chars).map_err(|e| format!("{rel}: invalid JSON-LD: {e}"))?;
    while let Some(&ch) = chars.peek() {
        if ch.is_ascii_whitespace() {
            let _ = chars.next();
        } else {
            return Err(format!("{rel}: trailing tokens after JSON-LD object."));
        }
    }
    Ok(())
}

fn parse_json_value<I: Iterator<Item = char>>(
    it: &mut std::iter::Peekable<I>,
) -> Result<(), String> {
    while matches!(it.peek(), Some(c) if c.is_ascii_whitespace()) {
        let _ = it.next();
    }
    match it.peek().copied() {
        Some('{') => {
            let _ = it.next();
            loop {
                while matches!(it.peek(), Some(c) if c.is_ascii_whitespace()) {
                    let _ = it.next();
                }
                if it.peek() == Some(&'}') {
                    let _ = it.next();
                    return Ok(());
                }
                parse_json_string(it)?;
                while matches!(it.peek(), Some(c) if c.is_ascii_whitespace()) {
                    let _ = it.next();
                }
                if it.next() != Some(':') {
                    return Err("expected ':'".to_owned());
                }
                parse_json_value(it)?;
                while matches!(it.peek(), Some(c) if c.is_ascii_whitespace()) {
                    let _ = it.next();
                }
                match it.next() {
                    Some(',') => continue,
                    Some('}') => return Ok(()),
                    _ => return Err("expected ',' or '}'".to_owned()),
                }
            }
        }
        Some('[') => {
            let _ = it.next();
            loop {
                while matches!(it.peek(), Some(c) if c.is_ascii_whitespace()) {
                    let _ = it.next();
                }
                if it.peek() == Some(&']') {
                    let _ = it.next();
                    return Ok(());
                }
                parse_json_value(it)?;
                while matches!(it.peek(), Some(c) if c.is_ascii_whitespace()) {
                    let _ = it.next();
                }
                match it.next() {
                    Some(',') => continue,
                    Some(']') => return Ok(()),
                    _ => return Err("expected ',' or ']'".to_owned()),
                }
            }
        }
        Some('"') => parse_json_string(it),
        Some(c) if c.is_ascii_digit() || c == '-' => {
            while matches!(it.peek(), Some(d) if d.is_ascii_digit() || matches!(d, '-' | '+' | '.' | 'e' | 'E'))
            {
                let _ = it.next();
            }
            Ok(())
        }
        Some('t') => expect_lit(it, "true"),
        Some('f') => expect_lit(it, "false"),
        Some('n') => expect_lit(it, "null"),
        other => Err(format!("unexpected JSON token {other:?}")),
    }
}

fn expect_lit<I: Iterator<Item = char>>(
    it: &mut std::iter::Peekable<I>,
    lit: &str,
) -> Result<(), String> {
    for want in lit.chars() {
        if it.next() != Some(want) {
            return Err(format!("expected {lit}"));
        }
    }
    Ok(())
}

fn parse_json_string<I: Iterator<Item = char>>(
    it: &mut std::iter::Peekable<I>,
) -> Result<(), String> {
    if it.next() != Some('"') {
        return Err("expected '\"'".to_owned());
    }
    while let Some(c) = it.next() {
        if c == '"' {
            return Ok(());
        }
        if c == '\\' {
            let _ = it.next().ok_or_else(|| "unterminated escape".to_owned())?;
        } else if (c as u32) < 0x20 {
            return Err("unescaped control char".to_owned());
        }
    }
    Err("unterminated string".to_owned())
}

fn walk_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|e| format!("dir entry error: {e}"))?.path();
        if path.is_dir() {
            walk_files(&path, out)?;
        } else if path.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320u32 & mask);
        }
    }
    !crc
}

fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + u32::from(byte)) % MOD;
        b = (b + a) % MOD;
    }
    (b << 16) | a
}

// RFC 1951 Section 3.2.5 length and distance base tables.
const DEFLATE_LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const DEFLATE_LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DEFLATE_DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DEFLATE_DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

struct BitWriter {
    buf: Vec<u8>,
    acc: u64,
    bits: u8,
}

impl BitWriter {
    fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
            acc: 0,
            bits: 0,
        }
    }

    fn write_bits(&mut self, value: u32, nbits: u8) {
        self.acc |= u64::from(value) << self.bits;
        self.bits += nbits;
        while self.bits >= 8 {
            self.buf.push((self.acc & 0xff) as u8);
            self.acc >>= 8;
            self.bits -= 8;
        }
    }

    fn write_huffman(&mut self, code: u16, nbits: u8) {
        let mut rev = 0u32;
        let mut c = u32::from(code);
        for _ in 0..nbits {
            rev = (rev << 1) | (c & 1);
            c >>= 1;
        }
        self.write_bits(rev, nbits);
    }

    fn write_litlen(&mut self, sym: u16) {
        if sym <= 143 {
            self.write_huffman(48 + sym, 8);
        } else if sym <= 255 {
            self.write_huffman(400 + (sym - 144), 9);
        } else if sym <= 279 {
            self.write_huffman(sym - 256, 7);
        } else {
            self.write_huffman(192 + (sym - 280), 8);
        }
    }

    fn write_match(&mut self, len: usize, dist: usize) {
        let len_u16 = len as u16;
        let mut len_idx = 0usize;
        for (i, &base) in DEFLATE_LEN_BASE.iter().enumerate() {
            let max_len = if i + 1 < DEFLATE_LEN_BASE.len() {
                DEFLATE_LEN_BASE[i + 1] - 1
            } else {
                258
            };
            if len_u16 >= base && len_u16 <= max_len {
                len_idx = i;
                break;
            }
        }
        self.write_litlen(257 + len_idx as u16);
        let lextra = DEFLATE_LEN_EXTRA[len_idx];
        if lextra > 0 {
            self.write_bits(u32::from(len_u16 - DEFLATE_LEN_BASE[len_idx]), lextra);
        }

        let dist_u16 = dist as u16;
        let mut dist_idx = 0usize;
        for (i, &base) in DEFLATE_DIST_BASE.iter().enumerate() {
            let max_dist = if i + 1 < DEFLATE_DIST_BASE.len() {
                DEFLATE_DIST_BASE[i + 1] - 1
            } else {
                32_768
            };
            if dist_u16 >= base && dist_u16 <= max_dist {
                dist_idx = i;
                break;
            }
        }
        self.write_huffman(dist_idx as u16, 5);
        let dextra = DEFLATE_DIST_EXTRA[dist_idx];
        if dextra > 0 {
            self.write_bits(u32::from(dist_u16 - DEFLATE_DIST_BASE[dist_idx]), dextra);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bits > 0 {
            self.buf.push((self.acc & 0xff) as u8);
        }
        self.buf
    }
}

fn lz77_hash3(data: &[u8], pos: usize) -> usize {
    let h =
        (u32::from(data[pos]) << 10) ^ (u32::from(data[pos + 1]) << 5) ^ u32::from(data[pos + 2]);
    ((h.wrapping_mul(0x9e37_79b1)) >> 17) as usize & 0x7fff
}

fn find_best_match(data: &[u8], pos: usize, head: &[i32], prev: &[i32]) -> (usize, usize) {
    const WINDOW: usize = 32_768;
    const MIN_MATCH: usize = 3;
    const MAX_MATCH: usize = 258;
    const MAX_CHAIN: usize = 128;

    let rem = data.len() - pos;
    if rem < MIN_MATCH {
        return (0, 0);
    }
    let max_len = rem.min(MAX_MATCH);
    let min_pos = pos.saturating_sub(WINDOW);
    let mut candidate = head[lz77_hash3(data, pos)];
    let mut best_len = 0usize;
    let mut best_dist = 0usize;
    let mut chain = 0usize;

    while candidate >= 0 && chain < MAX_CHAIN {
        let cpos = candidate as usize;
        if cpos < min_pos || cpos >= pos {
            break;
        }
        let dist = pos - cpos;
        if dist <= WINDOW
            && (best_len < MIN_MATCH || data[cpos + best_len] == data[pos + best_len])
            && data[cpos] == data[pos]
        {
            let mut l = 1usize;
            while l < max_len && data[cpos + l] == data[pos + l] {
                l += 1;
            }
            if l >= MIN_MATCH && l > best_len {
                best_len = l;
                best_dist = dist;
                if best_len == max_len {
                    break;
                }
            }
        }
        candidate = prev[cpos & (WINDOW - 1)];
        chain += 1;
    }
    (best_len, best_dist)
}

fn insert_hash(data: &[u8], pos: usize, head: &mut [i32], prev: &mut [i32]) {
    if pos + 2 < data.len() {
        let h = lz77_hash3(data, pos);
        prev[pos & 0x7fff] = head[h];
        head[h] = pos as i32;
    }
}

/// Deterministic RFC 1952 gzip encoder (`mtime=0`, `os=0`, `XFL=2`) using LZ77 + fixed Huffman
/// DEFLATE (RFC 1951 Section 3.2.6). Zero external dependencies.
fn gzip_deterministic(data: &[u8]) -> Vec<u8> {
    const WINDOW: usize = 32_768;
    const MIN_MATCH: usize = 3;

    let mut bw = BitWriter::with_capacity(data.len() / 2 + 32);
    // BFINAL = 1, BTYPE = 01 (fixed Huffman codes)
    bw.write_bits(1, 1);
    bw.write_bits(1, 2);

    let mut head = vec![-1i32; WINDOW];
    let mut prev = vec![-1i32; WINDOW];
    let mut pos = 0usize;

    while pos < data.len() {
        let (len, dist) = find_best_match(data, pos, &head, &prev);
        insert_hash(data, pos, &mut head, &mut prev);

        if len >= MIN_MATCH {
            // Simple lazy matching: check pos + 1 for a strictly longer match.
            let mut use_lazy = false;
            if len < 128 && pos + 1 < data.len() {
                let (next_len, _) = find_best_match(data, pos + 1, &head, &prev);
                if next_len > len {
                    use_lazy = true;
                }
            }
            if use_lazy {
                bw.write_litlen(u16::from(data[pos]));
                pos += 1;
            } else {
                bw.write_match(len, dist);
                for i in 1..len {
                    insert_hash(data, pos + i, &mut head, &mut prev);
                }
                pos += len;
            }
        } else {
            bw.write_litlen(u16::from(data[pos]));
            pos += 1;
        }
    }
    bw.write_litlen(256); // End of block
    let deflate = bw.finish();

    let mut out = Vec::with_capacity(10 + deflate.len() + 8);
    // RFC 1952 header: ID1, ID2, CM=deflate, FLG=0, MTIME=0, XFL=2 (best), OS=0
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00]);
    out.extend_from_slice(&deflate);
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

fn push_png_chunk(out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(data);
    let mut crc_buf = Vec::with_capacity(4 + data.len());
    crc_buf.extend_from_slice(tag);
    crc_buf.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_buf).to_be_bytes());
}

fn encode_png_rgba(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    let stride = (width as usize) * 4;
    let mut raw = Vec::with_capacity((stride + 1) * height as usize);
    for y in 0..height as usize {
        raw.push(0);
        raw.extend_from_slice(&rgba[y * stride..(y + 1) * stride]);
    }
    let mut zlib = Vec::with_capacity(raw.len() + 6 + (raw.len() / 65_535 + 1) * 5);
    zlib.extend_from_slice(&[0x78, 0x01]);
    let mut offset = 0usize;
    while offset < raw.len() {
        let end = (offset + 65_535).min(raw.len());
        let block = &raw[offset..end];
        let is_last = if end == raw.len() { 1u8 } else { 0u8 };
        let len = block.len() as u16;
        zlib.push(is_last);
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&(!len).to_le_bytes());
        zlib.extend_from_slice(block);
        offset = end;
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut out = Vec::with_capacity(zlib.len() + 64);
    out.extend_from_slice(&PNG_MAGIC);
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    push_png_chunk(&mut out, b"IHDR", &ihdr);
    push_png_chunk(&mut out, b"IDAT", &zlib);
    push_png_chunk(&mut out, b"IEND", &[]);
    out
}

fn encode_ico_png(png_32: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(22 + png_32.len());
    out.extend_from_slice(&[0, 0, 1, 0, 1, 0]);
    out.extend_from_slice(&[32, 32, 0, 0]);
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(&(png_32.len() as u32).to_le_bytes());
    out.extend_from_slice(&22u32.to_le_bytes());
    out.extend_from_slice(png_32);
    out
}

fn dist_to_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let abx = bx - ax;
    let aby = by - ay;
    let denom = abx * abx + aby * aby;
    let t = if denom <= f32::EPSILON {
        0.0
    } else {
        (((px - ax) * abx + (py - ay) * aby) / denom).clamp(0.0, 1.0)
    };
    let dx = px - (ax + t * abx);
    let dy = py - (ay + t * aby);
    (dx * dx + dy * dy).sqrt()
}

fn rounded_rect_sdf(px: f32, py: f32, half: f32, radius: f32) -> f32 {
    let qx = (px - 128.0).abs() - (half - radius);
    let qy = (py - 128.0).abs() - (half - radius);
    let ox = qx.max(0.0);
    let oy = qy.max(0.0);
    (ox * ox + oy * oy).sqrt() + qx.max(qy).min(0.0) - radius
}

fn lerp_u8(a: u8, b: u8, t: f32) -> u8 {
    let t = t.clamp(0.0, 1.0);
    (a as f32 + (b as f32 - a as f32) * t)
        .round()
        .clamp(0.0, 255.0) as u8
}

fn lerp_rgb(a: [u8; 3], b: [u8; 3], t: f32) -> [u8; 3] {
    [
        lerp_u8(a[0], b[0], t),
        lerp_u8(a[1], b[1], t),
        lerp_u8(a[2], b[2], t),
    ]
}

fn lerp_rgb3(a: [u8; 3], b: [u8; 3], c: [u8; 3], mid: f32, t: f32) -> [u8; 3] {
    let t = t.clamp(0.0, 1.0);
    if t <= mid {
        lerp_rgb(a, b, t / mid)
    } else {
        lerp_rgb(b, c, (t - mid) / (1.0 - mid))
    }
}

fn point_in_poly(px: f32, py: f32, pts: &[(f32, f32)]) -> bool {
    let mut inside = false;
    let mut j = pts.len() - 1;
    for i in 0..pts.len() {
        let (xi, yi) = pts[i];
        let (xj, yj) = pts[j];
        let intersects =
            ((yi > py) != (yj > py)) && (px < (xj - xi) * (py - yi) / ((yj - yi) + 1e-6) + xi);
        if intersects {
            inside = !inside;
        }
        j = i;
    }
    inside
}

fn blend_rgba(dst: &mut [u8; 4], src: [u8; 3], alpha: f32) {
    let a = alpha.clamp(0.0, 1.0);
    if a <= 0.0 {
        return;
    }
    let out_a = a + (dst[3] as f32 / 255.0) * (1.0 - a);
    if out_a <= 0.0 {
        return;
    }
    for c in 0..3 {
        let sc = src[c] as f32 / 255.0;
        let dc = dst[c] as f32 / 255.0;
        let v = (sc * a + dc * (dst[3] as f32 / 255.0) * (1.0 - a)) / out_a;
        dst[c] = (v * 255.0).round().clamp(0.0, 255.0) as u8;
    }
    dst[3] = (out_a * 255.0).round().clamp(0.0, 255.0) as u8;
}

/// Renders `site/assets/mark.svg` geometry on a 256x256 viewBox at `size` x `size`.
fn render_mark_rgba(size: u32) -> Vec<u8> {
    const T_POLY: [(f32, f32); 9] = [
        (62.0, 62.0),
        (194.0, 62.0),
        (182.0, 86.0),
        (142.0, 86.0),
        (142.0, 140.0),
        (128.0, 156.0),
        (114.0, 140.0),
        (114.0, 86.0),
        (74.0, 86.0),
    ];
    const CHEV_L: [(f32, f32); 4] = [(70.0, 140.0), (82.0, 128.0), (128.0, 174.0), (128.0, 198.0)];
    const CHEV_R: [(f32, f32); 4] = [
        (186.0, 140.0),
        (174.0, 128.0),
        (128.0, 174.0),
        (128.0, 198.0),
    ];
    let mut buf = vec![0u8; (size as usize) * (size as usize) * 4];
    let scale = 256.0 / size as f32;
    let aa = scale * 0.65;
    for y in 0..size {
        for x in 0..size {
            let mut px = [0u8; 4];
            let mut cov_bg = 0.0f32;
            let mut cov_rim = 0.0f32;
            let mut cov_spec = 0.0f32;
            let mut cov_t = 0.0f32;
            let mut cov_cl = 0.0f32;
            let mut cov_cr = 0.0f32;
            for sy in 0..2 {
                for sx in 0..2 {
                    let fx = (x as f32 + 0.25 + 0.5 * sx as f32) * scale;
                    let fy = (y as f32 + 0.25 + 0.5 * sy as f32) * scale;
                    let sdf = rounded_rect_sdf(fx, fy, 116.0, 54.0);
                    cov_bg += (0.5 - sdf / aa).clamp(0.0, 1.0) * 0.25;
                    let rim = sdf.abs() - 1.5;
                    cov_rim += (0.5 - rim / aa).clamp(0.0, 1.0) * 0.25;
                    let d_spec = dist_to_segment(fx, fy, 66.0, 15.0, 190.0, 15.0) - 0.9;
                    cov_spec += (0.5 - d_spec / aa).clamp(0.0, 1.0) * 0.25;
                    if point_in_poly(fx, fy, &T_POLY) {
                        cov_t += 0.25;
                    }
                    if point_in_poly(fx, fy, &CHEV_L) {
                        cov_cl += 0.25;
                    }
                    if point_in_poly(fx, fy, &CHEV_R) {
                        cov_cr += 0.25;
                    }
                }
            }
            let cx = (x as f32 + 0.5) * scale;
            let cy = (y as f32 + 0.5) * scale;
            let ty = ((cy - 12.0) / 232.0).clamp(0.0, 1.0);
            let bg = lerp_rgb([0x18, 0x1a, 0x22], [0x0b, 0x0c, 0x10], ty);
            blend_rgba(&mut px, bg, cov_bg);

            // Radial gold core glow
            let dx = cx - 128.0;
            let dy = cy - 118.0;
            let r = (dx * dx + dy * dy).sqrt() / 112.0;
            if r < 1.0 && cov_bg > 0.0 {
                let glow_a = (1.0 - r).powi(2) * 0.24 * cov_bg;
                blend_rgba(&mut px, [0xd4, 0xaf, 0x37], glow_a);
            }

            let rim_rgb = lerp_rgb3(
                [0xe5, 0xe7, 0xeb],
                [0xd4, 0xaf, 0x37],
                [0x1e, 0x24, 0x30],
                0.46,
                ty,
            );
            blend_rgba(&mut px, rim_rgb, cov_rim * 0.72);
            blend_rgba(&mut px, [0xe5, 0xe7, 0xeb], cov_spec * 0.38);

            let t_grad = ((cy - 62.0) / 94.0).clamp(0.0, 1.0);
            let silver = lerp_rgb3(
                [0xff, 0xff, 0xff],
                [0xe5, 0xe7, 0xeb],
                [0x94, 0xa3, 0xb8],
                0.52,
                t_grad,
            );
            blend_rgba(&mut px, silver, cov_t);

            let gl_t = (((cx - 70.0) / 58.0) + ((cy - 128.0) / 70.0)) * 0.5;
            let gold_l = lerp_rgb3(
                [0xf6, 0xe2, 0x7a],
                [0xd4, 0xaf, 0x37],
                [0xa6, 0x7c, 0x1b],
                0.55,
                gl_t,
            );
            blend_rgba(&mut px, gold_l, cov_cl);

            let gr_t = (((186.0 - cx) / 58.0) + ((cy - 128.0) / 70.0)) * 0.5;
            let gold_r = lerp_rgb3(
                [0xe7, 0xc9, 0x68],
                [0xb8, 0x90, 0x1e],
                [0x7d, 0x5e, 0x10],
                0.55,
                gr_t,
            );
            blend_rgba(&mut px, gold_r, cov_cr);

            let idx = ((y * size + x) as usize) * 4;
            buf[idx..idx + 4].copy_from_slice(&px);
        }
    }
    buf
}

fn write_favicons(root: &Path) -> Result<(), String> {
    let assets = root.join("assets");
    fs::create_dir_all(&assets).map_err(|e| format!("create assets dir: {e}"))?;
    if let Some(repo_root) = root.parent() {
        let brand = repo_root.join("brand/assets");
        let ico_src = brand.join("favicon.ico");
        let png32_src = brand.join("favicon-32x32.png");
        let touch_src = brand.join("apple-touch-icon.png");
        if ico_src.is_file() && png32_src.is_file() && touch_src.is_file() {
            let ico = fs::read(&ico_src).map_err(|e| format!("read brand favicon.ico: {e}"))?;
            let png32 =
                fs::read(&png32_src).map_err(|e| format!("read brand favicon-32x32.png: {e}"))?;
            let touch = fs::read(&touch_src)
                .map_err(|e| format!("read brand apple-touch-icon.png: {e}"))?;
            if ico.len() >= 30
                && ico[..8] == ICO_PNG_HEADER
                && ico[22..30] == PNG_MAGIC
                && png32.starts_with(&PNG_MAGIC)
                && touch.starts_with(&PNG_MAGIC)
            {
                fs::write(root.join("favicon.ico"), ico)
                    .map_err(|e| format!("write favicon.ico: {e}"))?;
                fs::write(assets.join("favicon-32x32.png"), png32)
                    .map_err(|e| format!("write favicon-32x32.png: {e}"))?;
                fs::write(assets.join("apple-touch-icon.png"), touch)
                    .map_err(|e| format!("write apple-touch-icon.png: {e}"))?;
                return Ok(());
            }
        }
    }
    let png_32 = encode_png_rgba(32, 32, &render_mark_rgba(32));
    let png_180 = encode_png_rgba(180, 180, &render_mark_rgba(180));
    let ico = encode_ico_png(&png_32);
    fs::write(root.join("favicon.ico"), ico).map_err(|e| format!("write favicon.ico: {e}"))?;
    fs::write(assets.join("favicon-32x32.png"), png_32)
        .map_err(|e| format!("write favicon-32x32.png: {e}"))?;
    fs::write(assets.join("apple-touch-icon.png"), png_180)
        .map_err(|e| format!("write apple-touch-icon.png: {e}"))?;
    Ok(())
}

fn verify_favicons(root: &Path) -> Result<(), String> {
    let ico =
        fs::read(root.join("favicon.ico")).map_err(|e| format!("missing favicon.ico: {e}"))?;
    if ico.len() < 30 || ico[..8] != ICO_PNG_HEADER || ico[22..30] != PNG_MAGIC {
        return Err("favicon.ico must have 32x32 ICO header and embedded PNG magic.".to_owned());
    }
    for rel in ["assets/favicon-32x32.png", "assets/apple-touch-icon.png"] {
        let bytes = fs::read(root.join(rel)).map_err(|e| format!("missing {rel}: {e}"))?;
        if bytes.len() < 24 || bytes[..8] != PNG_MAGIC {
            return Err(format!("{rel}: invalid PNG magic."));
        }
    }
    Ok(())
}

fn read_u16_be(data: &[u8], off: usize) -> Result<u16, String> {
    let s = data
        .get(off..off + 2)
        .ok_or_else(|| "SFNT data truncated reading u16.".to_owned())?;
    Ok(u16::from_be_bytes([s[0], s[1]]))
}

fn read_u32_be(data: &[u8], off: usize) -> Result<u32, String> {
    let s = data
        .get(off..off + 4)
        .ok_or_else(|| "SFNT data truncated reading u32.".to_owned())?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// Encodes a TrueType/OpenType SFNT binary into a valid W3C WOFF 1.0 binary using
/// uncompressed table storage (`compLength == origLength`), zero external dependencies.
fn encode_ttf_to_woff1_stored(ttf: &[u8]) -> Result<Vec<u8>, String> {
    if ttf.len() < 12 {
        return Err("SFNT input shorter than 12 bytes.".to_owned());
    }
    let flavor = read_u32_be(ttf, 0)?;
    if flavor != 0x0001_0000 && flavor != 0x4F54_544F && flavor != 0x7472_7565 {
        return Err(format!("Unsupported SFNT flavor 0x{flavor:08X}."));
    }
    let num_tables = usize::from(read_u16_be(ttf, 4)?);
    if num_tables == 0 || num_tables > 64 {
        return Err(format!("Invalid SFNT numTables {num_tables}."));
    }
    let dir_end = 12usize
        .checked_add(num_tables * 16)
        .ok_or_else(|| "SFNT table directory overflow.".to_owned())?;
    if dir_end > ttf.len() {
        return Err("SFNT table directory extends past EOF.".to_owned());
    }
    let mut entries: Vec<([u8; 4], u32, &[u8])> = Vec::with_capacity(num_tables);
    let mut seen_tags = std::collections::BTreeSet::new();
    for i in 0..num_tables {
        let off = 12 + i * 16;
        let tag = [ttf[off], ttf[off + 1], ttf[off + 2], ttf[off + 3]];
        if !seen_tags.insert(tag) {
            return Err("Duplicate SFNT table tag.".to_owned());
        }
        let checksum = read_u32_be(ttf, off + 4)?;
        let tbl_off = read_u32_be(ttf, off + 8)? as usize;
        let tbl_len = read_u32_be(ttf, off + 12)? as usize;
        let end = tbl_off
            .checked_add(tbl_len)
            .ok_or_else(|| "SFNT table offset overflow.".to_owned())?;
        let raw = ttf
            .get(tbl_off..end)
            .ok_or_else(|| "SFNT table extends past EOF.".to_owned())?;
        entries.push((tag, checksum, raw));
    }
    entries.sort_by_key(|(tag, _, _)| *tag);

    let sfnt_dir_len = align4(12 + num_tables * 16);
    let total_sfnt_size = entries
        .iter()
        .try_fold(sfnt_dir_len, |acc, (_, _, raw)| {
            acc.checked_add(align4(raw.len()))
        })
        .ok_or_else(|| "SFNT total size overflow.".to_owned())?;
    let woff_data_start = WOFF_HEADER_LEN + num_tables * WOFF_DIR_ENTRY_LEN;
    let total_woff_size = entries
        .iter()
        .try_fold(woff_data_start, |acc, (_, _, raw)| {
            acc.checked_add(align4(raw.len()))
        })
        .ok_or_else(|| "WOFF total size overflow.".to_owned())?;

    let mut out = Vec::with_capacity(total_woff_size);
    out.resize(woff_data_start, 0);
    out[0..4].copy_from_slice(&WOFF_SIGNATURE.to_be_bytes());
    out[4..8].copy_from_slice(&flavor.to_be_bytes());
    out[8..12].copy_from_slice(&(total_woff_size as u32).to_be_bytes());
    out[12..14].copy_from_slice(&(num_tables as u16).to_be_bytes());
    out[16..20].copy_from_slice(&(total_sfnt_size as u32).to_be_bytes());
    out[20..22].copy_from_slice(&1u16.to_be_bytes());

    for (idx, (tag, checksum, raw)) in entries.into_iter().enumerate() {
        let off = out.len() as u32;
        let orig_len = raw.len() as u32;
        out.extend_from_slice(raw);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        let rec = WOFF_HEADER_LEN + idx * WOFF_DIR_ENTRY_LEN;
        out[rec..rec + 4].copy_from_slice(&tag);
        out[rec + 4..rec + 8].copy_from_slice(&off.to_be_bytes());
        out[rec + 8..rec + 12].copy_from_slice(&orig_len.to_be_bytes());
        out[rec + 12..rec + 16].copy_from_slice(&orig_len.to_be_bytes());
        out[rec + 16..rec + 20].copy_from_slice(&checksum.to_be_bytes());
    }
    Ok(out)
}

#[derive(Debug, Clone)]
struct SubsetEntry {
    filename: String,
    family: String,
    weight: u16,
    style: String,
    unicode_range: String,
    sha256: String,
}

fn safe_css_token(val: &str) -> bool {
    !val.is_empty()
        && !val.chars().any(|c| {
            matches!(
                c,
                '"' | '\'' | ';' | '{' | '}' | '\\' | '<' | '>' | '\n' | '\r'
            )
        })
}

fn parse_web_manifest(text: &str) -> Result<Vec<SubsetEntry>, String> {
    let mut entries = Vec::new();
    let mut cur_filename: Option<String> = None;
    let mut cur_family: Option<String> = None;
    let mut cur_weight: Option<u16> = None;
    let mut cur_style: Option<String> = None;
    let mut cur_range: Option<String> = None;
    let mut cur_sha: Option<String> = None;

    let flush = |filename: &mut Option<String>,
                 family: &mut Option<String>,
                 weight: &mut Option<u16>,
                 style: &mut Option<String>,
                 range: &mut Option<String>,
                 sha: &mut Option<String>,
                 out: &mut Vec<SubsetEntry>|
     -> Result<(), String> {
        let Some(fname) = filename.take() else {
            return Ok(());
        };
        let fam = family.take().ok_or("web-manifest subset missing family.")?;
        let wt = weight.take().ok_or("web-manifest subset missing weight.")?;
        let st = style.take().ok_or("web-manifest subset missing style.")?;
        let ur = range
            .take()
            .ok_or("web-manifest subset missing unicode_range.")?;
        let sh = sha.take().ok_or("web-manifest subset missing sha256.")?;
        if fname.contains('/')
            || fname.contains('\\')
            || fname.contains("..")
            || !fname.ends_with(".ttf")
        {
            return Err(format!("Unsafe web-manifest filename '{fname}'."));
        }
        if !safe_css_token(&fam) || !safe_css_token(&st) || !safe_css_token(&ur) {
            return Err(format!("Unsafe CSS token in web-manifest entry '{fname}'."));
        }
        if sh.len() != 64 || !sh.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!("Invalid sha256 for web-manifest entry '{fname}'."));
        }
        out.push(SubsetEntry {
            filename: fname,
            family: fam,
            weight: wt,
            style: st,
            unicode_range: ur,
            sha256: sh.to_ascii_lowercase(),
        });
        Ok(())
    };

    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line == "[[subset]]" {
            flush(
                &mut cur_filename,
                &mut cur_family,
                &mut cur_weight,
                &mut cur_style,
                &mut cur_range,
                &mut cur_sha,
                &mut entries,
            )?;
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"');
            match key {
                "filename" => cur_filename = Some(val.to_owned()),
                "family" => cur_family = Some(val.to_owned()),
                "weight" => {
                    cur_weight = Some(
                        val.parse::<u16>()
                            .map_err(|_| format!("Invalid font weight '{val}'."))?,
                    );
                }
                "style" => cur_style = Some(val.to_owned()),
                "unicode_range" => cur_range = Some(val.to_owned()),
                "sha256" => cur_sha = Some(val.to_owned()),
                _ => {}
            }
        }
    }
    flush(
        &mut cur_filename,
        &mut cur_family,
        &mut cur_weight,
        &mut cur_style,
        &mut cur_range,
        &mut cur_sha,
        &mut entries,
    )?;
    if entries.is_empty() {
        return Err("web-manifest.toml contains zero [[subset]] entries.".to_owned());
    }
    Ok(entries)
}

fn copy_dir_no_symlinks(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| format!("create_dir_all {}: {e}", dst.display()))?;
    let entries = fs::read_dir(src).map_err(|e| format!("read_dir {}: {e}", src.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error: {e}"))?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("symlink_metadata {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!("Refusing symlink in site tree: {}", path.display()));
        }
        let target = dst.join(entry.file_name());
        if meta.is_dir() {
            copy_dir_no_symlinks(&path, &target)?;
        } else if meta.is_file() {
            fs::copy(&path, &target)
                .map_err(|e| format!("copy {} -> {}: {e}", path.display(), target.display()))?;
        }
    }
    Ok(())
}

fn is_lower_hex(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn hashed_css_hash<'a>(filename: &'a str, stem: &str) -> Option<&'a str> {
    let prefix = format!("{stem}.");
    let rest = filename.strip_prefix(&prefix)?;
    let hash = rest.strip_suffix(".css")?;
    if hash.len() == 12 && is_lower_hex(hash) {
        Some(hash)
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CssAsset {
    path: String,
    raw_bytes: u64,
    gzip_bytes: u64,
    sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BuildManifest {
    schema_version: u64,
    pillar: String,
    nx_css_sha256: String,
    tier1_js_bytes: u64,
    css_assets: Vec<CssAsset>,
}

fn render_build_manifest(m: &BuildManifest) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "{{");
    let _ = writeln!(out, "  \"schema_version\": {},", m.schema_version);
    let _ = writeln!(out, "  \"pillar\": \"{}\",", m.pillar);
    let _ = writeln!(out, "  \"nx_css_sha256\": \"{}\",", m.nx_css_sha256);
    let _ = writeln!(out, "  \"tier1_js_bytes\": {},", m.tier1_js_bytes);
    let _ = writeln!(out, "  \"css_assets\": [");
    for (i, a) in m.css_assets.iter().enumerate() {
        let comma = if i + 1 < m.css_assets.len() { "," } else { "" };
        let _ = writeln!(out, "    {{");
        let _ = writeln!(out, "      \"path\": \"{}\",", a.path);
        let _ = writeln!(out, "      \"raw_bytes\": {},", a.raw_bytes);
        let _ = writeln!(out, "      \"gzip_bytes\": {},", a.gzip_bytes);
        let _ = writeln!(out, "      \"sha256\": \"{}\"", a.sha256);
        let _ = writeln!(out, "    }}{comma}");
    }
    let _ = writeln!(out, "  ]");
    let _ = writeln!(out, "}}");
    out
}

fn skip_ws<I: Iterator<Item = char>>(it: &mut std::iter::Peekable<I>) {
    while matches!(it.peek(), Some(c) if c.is_ascii_whitespace()) {
        let _ = it.next();
    }
}

fn read_json_string_val<I: Iterator<Item = char>>(
    it: &mut std::iter::Peekable<I>,
) -> Result<String, String> {
    skip_ws(it);
    if it.next() != Some('"') {
        return Err("expected '\"'".to_owned());
    }
    let mut s = String::new();
    while let Some(c) = it.next() {
        if c == '"' {
            return Ok(s);
        }
        if c == '\\' {
            let esc = it.next().ok_or_else(|| "unterminated escape".to_owned())?;
            match esc {
                '"' => s.push('"'),
                '\\' => s.push('\\'),
                '/' => s.push('/'),
                'b' => s.push('\x08'),
                'f' => s.push('\x0c'),
                'n' => s.push('\n'),
                'r' => s.push('\r'),
                't' => s.push('\t'),
                other => return Err(format!("unsupported escape \\{other}")),
            }
        } else if (c as u32) < 0x20 {
            return Err("unescaped control char".to_owned());
        } else {
            s.push(c);
        }
    }
    Err("unterminated string".to_owned())
}

fn read_json_u64<I: Iterator<Item = char>>(it: &mut std::iter::Peekable<I>) -> Result<u64, String> {
    skip_ws(it);
    let mut digits = String::new();
    while let Some(&c) = it.peek() {
        if c.is_ascii_digit() {
            digits.push(c);
            let _ = it.next();
        } else {
            break;
        }
    }
    if digits.is_empty() {
        return Err("expected unsigned integer".to_owned());
    }
    digits
        .parse::<u64>()
        .map_err(|_| format!("invalid u64 '{digits}'"))
}

fn expect_char<I: Iterator<Item = char>>(
    it: &mut std::iter::Peekable<I>,
    want: char,
) -> Result<(), String> {
    skip_ws(it);
    match it.next() {
        Some(c) if c == want => Ok(()),
        other => Err(format!("expected '{want}', got {other:?}")),
    }
}

fn parse_css_asset_obj<I: Iterator<Item = char>>(
    it: &mut std::iter::Peekable<I>,
) -> Result<CssAsset, String> {
    expect_char(it, '{')?;
    let mut path: Option<String> = None;
    let mut raw_bytes: Option<u64> = None;
    let mut gzip_bytes: Option<u64> = None;
    let mut sha256_val: Option<String> = None;
    loop {
        skip_ws(it);
        if it.peek() == Some(&'}') {
            let _ = it.next();
            break;
        }
        let key = read_json_string_val(it)?;
        expect_char(it, ':')?;
        match key.as_str() {
            "path" => path = Some(read_json_string_val(it)?),
            "raw_bytes" => raw_bytes = Some(read_json_u64(it)?),
            "gzip_bytes" => gzip_bytes = Some(read_json_u64(it)?),
            "sha256" => sha256_val = Some(read_json_string_val(it)?),
            other => return Err(format!("unexpected css_assets field '{other}'")),
        }
        skip_ws(it);
        match it.peek().copied() {
            Some(',') => {
                let _ = it.next();
            }
            Some('}') => {
                let _ = it.next();
                break;
            }
            other => return Err(format!("expected ',' or '}}', got {other:?}")),
        }
    }
    Ok(CssAsset {
        path: path.ok_or("css_assets entry missing 'path'")?,
        raw_bytes: raw_bytes.ok_or("css_assets entry missing 'raw_bytes'")?,
        gzip_bytes: gzip_bytes.ok_or("css_assets entry missing 'gzip_bytes'")?,
        sha256: sha256_val.ok_or("css_assets entry missing 'sha256'")?,
    })
}

fn parse_build_manifest(text: &str) -> Result<BuildManifest, String> {
    let mut it = text.chars().peekable();
    expect_char(&mut it, '{')?;
    let mut schema_version: Option<u64> = None;
    let mut pillar: Option<String> = None;
    let mut nx_css_sha256: Option<String> = None;
    let mut tier1_js_bytes: Option<u64> = None;
    let mut css_assets: Option<Vec<CssAsset>> = None;

    loop {
        skip_ws(&mut it);
        if it.peek() == Some(&'}') {
            let _ = it.next();
            break;
        }
        let key = read_json_string_val(&mut it)?;
        expect_char(&mut it, ':')?;
        match key.as_str() {
            "schema_version" => schema_version = Some(read_json_u64(&mut it)?),
            "pillar" => pillar = Some(read_json_string_val(&mut it)?),
            "nx_css_sha256" => nx_css_sha256 = Some(read_json_string_val(&mut it)?),
            "tier1_js_bytes" => tier1_js_bytes = Some(read_json_u64(&mut it)?),
            "css_assets" => {
                expect_char(&mut it, '[')?;
                let mut list = Vec::new();
                loop {
                    skip_ws(&mut it);
                    if it.peek() == Some(&']') {
                        let _ = it.next();
                        break;
                    }
                    list.push(parse_css_asset_obj(&mut it)?);
                    skip_ws(&mut it);
                    match it.peek().copied() {
                        Some(',') => {
                            let _ = it.next();
                        }
                        Some(']') => {
                            let _ = it.next();
                            break;
                        }
                        other => return Err(format!("expected ',' or ']', got {other:?}")),
                    }
                }
                css_assets = Some(list);
            }
            other => return Err(format!("unexpected build-manifest field '{other}'")),
        }
        skip_ws(&mut it);
        match it.peek().copied() {
            Some(',') => {
                let _ = it.next();
            }
            Some('}') => {
                let _ = it.next();
                break;
            }
            other => return Err(format!("expected ',' or '}}', got {other:?}")),
        }
    }
    skip_ws(&mut it);
    if it.peek().is_some() {
        return Err("trailing tokens after build-manifest.json object".to_owned());
    }
    Ok(BuildManifest {
        schema_version: schema_version.ok_or("build-manifest missing 'schema_version'")?,
        pillar: pillar.ok_or("build-manifest missing 'pillar'")?,
        nx_css_sha256: nx_css_sha256.ok_or("build-manifest missing 'nx_css_sha256'")?,
        tier1_js_bytes: tier1_js_bytes.ok_or("build-manifest missing 'tier1_js_bytes'")?,
        css_assets: css_assets.ok_or("build-manifest missing 'css_assets'")?,
    })
}

fn strip_css_comments(css: &str) -> String {
    let mut out = String::with_capacity(css.len());
    let mut rest = css;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        if let Some(end) = after.find("*/") {
            rest = &after[end + 2..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

fn verify_keyframes_unique(stylesheets: &[(&str, &str)]) -> Result<(), String> {
    let mut seen: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    for &(label, css) in stylesheets {
        let stripped = strip_css_comments(css);
        let mut rest = stripped.as_str();
        while let Some(pos) = rest.find("@keyframes") {
            let after = &rest[pos + "@keyframes".len()..];
            let trimmed = after.trim_start();
            let name_len = trimmed
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
                .unwrap_or(trimmed.len());
            if name_len > 0 && trimmed.len() < after.len() {
                let name = &trimmed[..name_len];
                if let Some(prev) = seen.insert(name.to_owned(), label.to_owned()) {
                    return Err(format!(
                        "Duplicate @keyframes '{name}' in '{prev}' and '{label}'."
                    ));
                }
            }
            rest = &trimmed[name_len..];
        }
    }
    Ok(())
}

fn compute_tier1_js_bytes(root: &Path) -> Result<u64, String> {
    let assets_dir = root.join("assets");
    if !assets_dir.is_dir() {
        return Ok(0);
    }
    let mut files = Vec::new();
    walk_files(&assets_dir, &mut files)?;
    let mut total = 0u64;
    for path in files {
        if path.extension().and_then(|s| s.to_str()) == Some("js") {
            let len = fs::metadata(&path)
                .map_err(|e| format!("stat {}: {e}", path.display()))?
                .len();
            total = total.saturating_add(len);
        }
    }
    Ok(total)
}

fn stage_fonts(site_dir: &Path, fonts_dir: &Path, out_dir: &Path) -> Result<usize, String> {
    if out_dir.exists() {
        fs::remove_dir_all(out_dir)
            .map_err(|e| format!("remove existing {}: {e}", out_dir.display()))?;
    }
    copy_dir_no_symlinks(site_dir, out_dir)?;
    let manifest_path = fonts_dir.join("web-manifest.toml");
    let manifest_text = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("read {}: {e}", manifest_path.display()))?;
    let entries = parse_web_manifest(&manifest_text)?;
    let out_fonts = out_dir.join("assets/fonts");
    fs::create_dir_all(&out_fonts)
        .map_err(|e| format!("create_dir_all {}: {e}", out_fonts.display()))?;

    let mut font_css = String::new();
    let mut total_bytes = 0u64;
    let count = entries.len();
    for e in entries {
        let src_path = fonts_dir.join(&e.filename);
        let meta = fs::symlink_metadata(&src_path)
            .map_err(|err| format!("stat {}: {err}", src_path.display()))?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(format!("Refusing non-regular font input: {}", e.filename));
        }
        let ttf = fs::read(&src_path).map_err(|err| format!("read {}: {err}", e.filename))?;
        let actual_sha = hex_lower(&sha256(&ttf));
        if actual_sha != e.sha256 {
            return Err(format!(
                "Font '{}' SHA-256 mismatch (want {}, got {actual_sha}).",
                e.filename, e.sha256
            ));
        }
        let woff = encode_ttf_to_woff1_stored(&ttf)?;
        let hash8 = hex_lower(&sha256(&woff))[..8].to_owned();
        let stem = e.filename.trim_end_matches(".ttf");
        let out_name = format!("{stem}-{hash8}.woff");
        fs::write(out_fonts.join(&out_name), &woff)
            .map_err(|err| format!("write {out_name}: {err}"))?;
        total_bytes = total_bytes.saturating_add(woff.len() as u64);
        if total_bytes > MAX_WEBFONT_TOTAL_BYTES {
            return Err(format!(
                "Emitted assets/fonts/ size {total_bytes} B exceeds {MAX_WEBFONT_TOTAL_BYTES} B cap."
            ));
        }
        use std::fmt::Write as _;
        let _ = writeln!(
            font_css,
            "@font-face{{font-family:\"{}\";font-weight:{};font-style:{};font-display:swap;src:url('./fonts/{out_name}') format('woff');unicode-range:{};}}",
            e.family, e.weight, e.style, e.unicode_range
        );
    }

    let site_css_path = out_dir.join("assets/site.css");
    let old_css = fs::read_to_string(&site_css_path)
        .map_err(|e| format!("read {}: {e}", site_css_path.display()))?;
    let old_site_hash = hex_lower(&sha256(old_css.as_bytes()))[..12].to_owned();
    let mut new_site_css = String::with_capacity(font_css.len() + old_css.len() + 1);
    new_site_css.push_str(&font_css);
    new_site_css.push('\n');
    new_site_css.push_str(&old_css);
    let new_site_sha = hex_lower(&sha256(new_site_css.as_bytes()));
    let new_site_hash = new_site_sha[..12].to_owned();
    let new_site_name = format!("site.{new_site_hash}.css");
    let new_site_path = out_dir.join("assets").join(&new_site_name);
    fs::write(&new_site_path, &new_site_css)
        .map_err(|e| format!("write {}: {e}", new_site_path.display()))?;
    fs::remove_file(&site_css_path)
        .map_err(|e| format!("remove unhashed {}: {e}", site_css_path.display()))?;

    let nx_css_path = out_dir.join("assets/nx.css");
    let nx_bytes =
        fs::read(&nx_css_path).map_err(|e| format!("read {}: {e}", nx_css_path.display()))?;
    let nx_sha = hex_lower(&sha256(&nx_bytes));
    let expected_nx_bytes = pn_web::NX_COMPONENTS_CSS.as_bytes();
    let expected_nx_sha = hex_lower(&sha256(expected_nx_bytes));
    if nx_bytes != expected_nx_bytes {
        return Err(format!(
            "nx.css mismatch against pn_web::NX_COMPONENTS_CSS: got {nx_sha}, want {expected_nx_sha}"
        ));
    }
    let nx_hash = nx_sha[..12].to_owned();
    let new_nx_name = format!("nx.{nx_hash}.css");
    let new_nx_path = out_dir.join("assets").join(&new_nx_name);
    fs::write(&new_nx_path, &nx_bytes)
        .map_err(|e| format!("write {}: {e}", new_nx_path.display()))?;
    fs::remove_file(&nx_css_path)
        .map_err(|e| format!("remove unhashed {}: {e}", nx_css_path.display()))?;

    let old_site_ref = format!("href=\"/assets/site.css?v={old_site_hash}\"");
    let new_site_ref = format!("href=\"/assets/{new_site_name}\"");
    let old_nx_ref = format!("href=\"/assets/nx.css?v={nx_hash}\"");
    let new_nx_ref = format!("href=\"/assets/{new_nx_name}\"");
    let mut files = Vec::new();
    walk_files(out_dir, &mut files)?;
    for path in files {
        if path.extension().and_then(|s| s.to_str()) == Some("html") {
            let html =
                fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
            let updated = html
                .replace(&old_site_ref, &new_site_ref)
                .replace(&old_nx_ref, &new_nx_ref);
            if updated != html {
                fs::write(&path, updated).map_err(|e| format!("write {}: {e}", path.display()))?;
            }
        }
    }

    let mut css_assets = vec![
        CssAsset {
            path: format!("assets/{new_nx_name}"),
            raw_bytes: nx_bytes.len() as u64,
            gzip_bytes: gzip_deterministic(&nx_bytes).len() as u64,
            sha256: nx_sha.clone(),
        },
        CssAsset {
            path: format!("assets/{new_site_name}"),
            raw_bytes: new_site_css.len() as u64,
            gzip_bytes: gzip_deterministic(new_site_css.as_bytes()).len() as u64,
            sha256: new_site_sha,
        },
    ];
    css_assets.sort_by(|a, b| a.path.cmp(&b.path));

    let manifest = BuildManifest {
        schema_version: BUILD_MANIFEST_SCHEMA_VERSION,
        pillar: PILLAR_NAME.to_owned(),
        nx_css_sha256: nx_sha,
        tier1_js_bytes: compute_tier1_js_bytes(out_dir)?,
        css_assets,
    };
    let manifest_json = render_build_manifest(&manifest);
    fs::write(out_dir.join("build-manifest.json"), manifest_json)
        .map_err(|e| format!("write build-manifest.json: {e}"))?;

    let _ = verify_site(out_dir)?;
    Ok(count)
}

fn verify_webfonts_if_present(root: &Path, site_css: &str) -> Result<(), String> {
    let fonts_dir = root.join("assets/fonts");
    if !fonts_dir.is_dir() {
        return Ok(());
    }
    let mut total = 0u64;
    let entries = fs::read_dir(&fonts_dir).map_err(|e| format!("read_dir assets/fonts: {e}"))?;
    for entry in entries {
        let path = entry.map_err(|e| format!("dir entry error: {e}"))?.path();
        if path.extension().and_then(|s| s.to_str()) != Some("woff") {
            continue;
        }
        let bytes = fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        if bytes.len() < WOFF_HEADER_LEN || read_u32_be(&bytes, 0)? != WOFF_SIGNATURE {
            return Err(format!("{}: invalid WOFF 1.0 magic.", path.display()));
        }
        total = total.saturating_add(bytes.len() as u64);
    }
    if total > MAX_WEBFONT_TOTAL_BYTES {
        return Err(format!(
            "assets/fonts/ size {total} B exceeds {MAX_WEBFONT_TOTAL_BYTES} B cap."
        ));
    }
    let mut rest = site_css;
    while let Some(pos) = rest.find("url('./fonts/") {
        let after = &rest[pos + 13..];
        let Some(end) = after.find('\'') else {
            return Err("Unterminated ./fonts/ URL in site.css.".to_owned());
        };
        let fname = &after[..end];
        if fname.contains('/') || fname.contains("..") || !fonts_dir.join(fname).is_file() {
            return Err(format!("Missing referenced webfont assets/fonts/{fname}."));
        }
        rest = &after[end..];
    }
    Ok(())
}

#[derive(Debug)]
struct VerifyReport {
    pages: usize,
    site_gz: u64,
    nx_gz: u64,
    staged: bool,
}

fn verify_site(root: &Path) -> Result<VerifyReport, String> {
    verify_favicons(root)?;

    let assets_dir = root.join("assets");
    let mut hashed_site: Vec<(String, String)> = Vec::new();
    let mut hashed_nx: Vec<(String, String)> = Vec::new();
    let mut all_css_paths: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(&assets_dir).map_err(|e| format!("read_dir assets: {e}"))? {
        let path = entry.map_err(|e| format!("dir entry error: {e}"))?.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if name.ends_with(".css") {
            all_css_paths.push(path.clone());
            if let Some(h) = hashed_css_hash(name, "site") {
                hashed_site.push((name.to_owned(), h.to_owned()));
            } else if let Some(h) = hashed_css_hash(name, "nx") {
                hashed_nx.push((name.to_owned(), h.to_owned()));
            }
        }
    }
    all_css_paths.sort();

    let manifest_path = root.join("build-manifest.json");
    let staged_mode = manifest_path.exists() || !hashed_site.is_empty() || !hashed_nx.is_empty();

    let expected_nx_bytes = pn_web::NX_COMPONENTS_CSS.as_bytes();
    let expected_nx_hex = hex_lower(&sha256(expected_nx_bytes));
    let nx_css_hash = &expected_nx_hex[..12];

    let (site_css_rel, site_css_link, nx_css_rel, nx_css_link) = if staged_mode {
        if assets_dir.join("site.css").exists() {
            return Err("staged output must not contain unhashed assets/site.css.".to_owned());
        }
        if assets_dir.join("nx.css").exists() {
            return Err("staged output must not contain unhashed assets/nx.css.".to_owned());
        }
        if hashed_site.len() != 1 {
            return Err(format!(
                "staged output must contain exactly one assets/site.<sha12>.css (found {}).",
                hashed_site.len()
            ));
        }
        if hashed_nx.len() != 1 {
            return Err(format!(
                "staged output must contain exactly one assets/nx.<sha12>.css (found {}).",
                hashed_nx.len()
            ));
        }
        if !manifest_path.is_file() {
            return Err("staged output missing build-manifest.json.".to_owned());
        }
        let (site_name, _) = &hashed_site[0];
        let (nx_name, _) = &hashed_nx[0];
        (
            format!("assets/{site_name}"),
            format!("href=\"/assets/{site_name}\""),
            format!("assets/{nx_name}"),
            format!("href=\"/assets/{nx_name}\""),
        )
    } else {
        let site_b =
            fs::read(root.join("assets/site.css")).map_err(|e| format!("missing site.css: {e}"))?;
        let sh = hex_lower(&sha256(&site_b))[..12].to_owned();
        (
            "assets/site.css".to_owned(),
            format!("href=\"/assets/site.css?v={sh}\""),
            "assets/nx.css".to_owned(),
            format!("href=\"/assets/nx.css?v={nx_css_hash}\""),
        )
    };

    let nx_bytes =
        fs::read(root.join(&nx_css_rel)).map_err(|e| format!("missing {nx_css_rel}: {e}"))?;
    let nx_hex = hex_lower(&sha256(&nx_bytes));
    if nx_bytes != expected_nx_bytes {
        return Err(format!(
            "{nx_css_rel} mismatch against pn_web::NX_COMPONENTS_CSS: got {nx_hex}, want {expected_nx_hex}"
        ));
    }
    if staged_mode && hashed_nx[0].1 != nx_css_hash {
        return Err(format!(
            "{nx_css_rel} filename hash does not match SHA-256 prefix {nx_css_hash}."
        ));
    }
    let nx_gz_len = gzip_deterministic(&nx_bytes).len() as u64;
    if nx_gz_len > NX_CSS_GZIP_CAP_BYTES {
        return Err(format!(
            "{nx_css_rel} deterministic gzip {nx_gz_len} B exceeds {NX_CSS_GZIP_CAP_BYTES} B cap."
        ));
    }

    let prefs_bytes =
        fs::read(root.join("assets/prefs.js")).map_err(|e| format!("missing prefs.js: {e}"))?;
    if prefs_bytes.len() > MAX_PREFS_JS_BYTES {
        return Err(format!(
            "prefs.js size {} B exceeds {MAX_PREFS_JS_BYTES} B",
            prefs_bytes.len()
        ));
    }
    let prefs_digest = sha256(&prefs_bytes);
    let prefs_hash = hex_lower(&prefs_digest)[..12].to_owned();
    let prefs_sri = format!("sha256-{}", base64_encode(&prefs_digest));

    let site_css_bytes =
        fs::read(root.join(&site_css_rel)).map_err(|e| format!("missing {site_css_rel}: {e}"))?;
    let site_css_sha = hex_lower(&sha256(&site_css_bytes));
    if staged_mode && hashed_site[0].1 != site_css_sha[..12] {
        return Err(format!(
            "{site_css_rel} filename hash does not match SHA-256 prefix {}.",
            &site_css_sha[..12]
        ));
    }
    let site_gz_len = gzip_deterministic(&site_css_bytes).len() as u64;
    if site_gz_len > SITE_CSS_GZIP_CAP_BYTES {
        return Err(format!(
            "{site_css_rel} deterministic gzip {site_gz_len} B exceeds {SITE_CSS_GZIP_CAP_BYTES} B cap."
        ));
    }
    let site_css_text = String::from_utf8(site_css_bytes)
        .map_err(|_| format!("{site_css_rel} is not valid UTF-8."))?;
    verify_webfonts_if_present(root, &site_css_text)?;

    // Check combined @keyframes uniqueness across all assets/*.css.
    let mut css_texts: Vec<(String, String)> = Vec::with_capacity(all_css_paths.len());
    let mut expected_css_assets: Vec<CssAsset> = Vec::with_capacity(all_css_paths.len());
    for p in &all_css_paths {
        let rel = p
            .strip_prefix(root)
            .unwrap_or(p)
            .to_string_lossy()
            .replace('\\', "/");
        let bytes = fs::read(p).map_err(|e| format!("read {rel}: {e}"))?;
        let text =
            String::from_utf8(bytes.clone()).map_err(|_| format!("{rel} is not valid UTF-8."))?;
        css_texts.push((rel.clone(), text));
        expected_css_assets.push(CssAsset {
            path: rel,
            raw_bytes: bytes.len() as u64,
            gzip_bytes: gzip_deterministic(&bytes).len() as u64,
            sha256: hex_lower(&sha256(&bytes)),
        });
    }
    expected_css_assets.sort_by(|a, b| a.path.cmp(&b.path));
    let css_refs: Vec<(&str, &str)> = css_texts
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    verify_keyframes_unique(&css_refs)?;

    if staged_mode {
        let manifest_text = fs::read_to_string(&manifest_path)
            .map_err(|e| format!("read build-manifest.json: {e}"))?;
        let manifest = parse_build_manifest(&manifest_text)?;
        if manifest.schema_version != BUILD_MANIFEST_SCHEMA_VERSION {
            return Err(format!(
                "build-manifest.json schema_version {} != {BUILD_MANIFEST_SCHEMA_VERSION}.",
                manifest.schema_version
            ));
        }
        if manifest.pillar != PILLAR_NAME {
            return Err(format!(
                "build-manifest.json pillar '{}' != '{PILLAR_NAME}'.",
                manifest.pillar
            ));
        }
        if manifest.nx_css_sha256 != expected_nx_hex {
            return Err(format!(
                "build-manifest.json nx_css_sha256 '{}' != '{expected_nx_hex}'.",
                manifest.nx_css_sha256
            ));
        }
        let actual_js_bytes = compute_tier1_js_bytes(root)?;
        if manifest.tier1_js_bytes != actual_js_bytes {
            return Err(format!(
                "build-manifest.json tier1_js_bytes {} != actual {actual_js_bytes}.",
                manifest.tier1_js_bytes
            ));
        }
        if !manifest
            .css_assets
            .windows(2)
            .all(|w| w[0].path < w[1].path)
        {
            return Err(
                "build-manifest.json css_assets must be sorted lexicographically by path."
                    .to_owned(),
            );
        }
        if manifest.css_assets != expected_css_assets {
            return Err(
                "build-manifest.json css_assets does not match emitted CSS files.".to_owned(),
            );
        }
    }

    let llms =
        fs::read_to_string(root.join("llms.txt")).map_err(|e| format!("missing llms.txt: {e}"))?;
    if llms.len() > MAX_LLMS_TXT_BYTES {
        return Err(format!(
            "llms.txt size {} B exceeds {MAX_LLMS_TXT_BYTES} B",
            llms.len()
        ));
    }

    let headers =
        fs::read_to_string(root.join("_headers")).map_err(|e| format!("missing _headers: {e}"))?;
    for req in [
        "default-src 'none'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self'",
        "X-Frame-Options: DENY",
    ] {
        if !headers.contains(req) {
            return Err(format!("_headers missing required directive '{req}'."));
        }
    }

    let redirects = fs::read_to_string(root.join("_redirects"))
        .map_err(|e| format!("missing _redirects: {e}"))?;
    let redirect_sources: Vec<String> = redirects
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_whitespace().next().map(str::to_owned))
        .collect();

    let mut files = Vec::new();
    walk_files(root, &mut files)?;
    files.sort();
    let mut html_count = 0usize;
    for path in files {
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        if rel.starts_with("assets/hero-") && rel.ends_with(".svg") {
            let len = fs::metadata(&path)
                .map_err(|e| format!("stat {rel}: {e}"))?
                .len() as usize;
            if len > MAX_HERO_SVG_BYTES {
                return Err(format!(
                    "{rel}: hero SVG {len} B exceeds {MAX_HERO_SVG_BYTES} B cap."
                ));
            }
        }
        if rel.ends_with(".html")
            || rel.ends_with(".xml")
            || rel.ends_with(".txt")
            || rel.ends_with(".svg")
        {
            let text = fs::read_to_string(&path).map_err(|e| format!("read {rel}: {e}"))?;
            let lower = text.to_ascii_lowercase();
            for bad in LEGACY_URLS {
                if lower.contains(bad) {
                    return Err(format!("{rel}: legacy URL '{bad}' leaked."));
                }
            }
            for bad in ZONE2_BANNED {
                if lower.contains(bad) {
                    return Err(format!("{rel}: Zone-2 term '{bad}' leaked in Zone-1."));
                }
            }
            if rel.ends_with(".html") || rel.ends_with(".txt") {
                for bad in RUST_BRAND_BANNED {
                    if lower.contains(bad) {
                        return Err(format!("{rel}: Rust brand phrase '{bad}' leaked."));
                    }
                }
            }
            if rel.ends_with(".html") {
                html_count += 1;
                for fav in [
                    "href=\"/favicon.ico\"",
                    "href=\"/assets/favicon-32x32.png\"",
                    "href=\"/assets/apple-touch-icon.png\"",
                ] {
                    if !text.contains(fav) {
                        return Err(format!("{rel}: missing favicon link {fav}."));
                    }
                }
                for css_link in [&site_css_link, &nx_css_link] {
                    if !text.contains(css_link.as_str()) {
                        return Err(format!(
                            "{rel}: missing cache-busted stylesheet {css_link}."
                        ));
                    }
                }
                let stripped = strip_allowed_scripts(&text, &prefs_hash, &prefs_sri, &rel)?;
                if stripped.to_ascii_lowercase().contains(" style=") {
                    return Err(format!("{rel}: inline style= attribute is forbidden."));
                }
                if stripped.contains("CVD") {
                    return Err(format!("{rel}: bare CVD label leaked; use Vision."));
                }
                let route = if rel == "index.html" {
                    "/".to_owned()
                } else {
                    format!("/{}", rel.trim_end_matches("index.html"))
                };
                for src in &redirect_sources {
                    let prefix = src.trim_end_matches('*');
                    if route == *src
                        || (!prefix.is_empty() && src.ends_with('*') && route.starts_with(prefix))
                    {
                        return Err(format!(
                            "{rel}: static HTML shadows _redirects source '{src}'."
                        ));
                    }
                }
            }
        }
    }
    if html_count < 4 {
        return Err(format!("expected >= 4 HTML routes, found {html_count}."));
    }
    Ok(VerifyReport {
        pages: html_count,
        site_gz: site_gz_len,
        nx_gz: nx_gz_len,
        staged: staged_mode,
    })
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let dir = args
        .get(2)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("site"));
    match args.get(1).map(String::as_str) {
        Some("favicons") => match write_favicons(&dir) {
            Ok(()) => {
                println!(
                    "tn-site favicons: OK (wrote favicon.ico, favicon-32x32.png, apple-touch-icon.png)"
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("tn-site favicons: FAILED — {err}");
                ExitCode::FAILURE
            }
        },
        Some("check") => match verify_site(&dir) {
            Ok(r) => {
                let mode = if r.staged { "immutable" } else { "source" };
                println!(
                    "tn-site check: OK ({} HTML pages, mode={mode}, favicons valid, nx.css locked, site.css gz={} B, nx.css gz={} B, prefs.js?v=<hash> SRI verified)",
                    r.pages, r.site_gz, r.nx_gz
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("tn-site check: FAILED — {err}");
                ExitCode::FAILURE
            }
        },
        Some("stage-fonts") => {
            let mut site = PathBuf::from("site");
            let mut fonts_dir: Option<PathBuf> = None;
            let mut out: Option<PathBuf> = None;
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--site" => {
                        i += 1;
                        site = PathBuf::from(args.get(i).cloned().unwrap_or_default());
                    }
                    "--fonts-dir" => {
                        i += 1;
                        fonts_dir = args.get(i).map(PathBuf::from);
                    }
                    "--out" => {
                        i += 1;
                        out = args.get(i).map(PathBuf::from);
                    }
                    other => {
                        eprintln!("tn-site stage-fonts: unknown flag '{other}'");
                        return ExitCode::FAILURE;
                    }
                }
                i += 1;
            }
            let (Some(fd), Some(od)) = (fonts_dir, out) else {
                eprintln!("Usage: tn-site stage-fonts --site <dir> --fonts-dir <dir> --out <dir>");
                return ExitCode::FAILURE;
            };
            match stage_fonts(&site, &fd, &od) {
                Ok(n) => {
                    println!(
                        "tn-site stage-fonts: OK ({n} WOFF 1.0 slices staged into {})",
                        od.display()
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("tn-site stage-fonts: FAILED — {err}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            eprintln!("Usage: tn-site <check|favicons|stage-fonts> [args]");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_ld_rejects_injection_and_trailing_tokens() {
        let good = r#"{"@context":"https://schema.org","@type":"Organization","name":"Tantrh"}"#;
        assert!(validate_json_ld_payload(good, "test").is_ok());
        assert!(
            validate_json_ld_payload(
                r#"{"@context":"https://schema.org","x":"</script>"}"#,
                "test"
            )
            .is_err()
        );
        assert!(
            validate_json_ld_payload(r#"{"@context":"https://schema.org"}; alert(1)"#, "test")
                .is_err()
        );
    }

    #[test]
    fn verifies_repo_site_tree() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../site");
        let res = verify_site(&root);
        assert!(res.is_ok(), "site verification failed: {res:?}");
    }

    #[test]
    fn favicons_are_deterministic_valid_ico_and_png() {
        let p32_a = encode_png_rgba(32, 32, &render_mark_rgba(32));
        let p32_b = encode_png_rgba(32, 32, &render_mark_rgba(32));
        assert_eq!(p32_a, p32_b);
        assert_eq!(&p32_a[..8], &PNG_MAGIC);
        let p180 = encode_png_rgba(180, 180, &render_mark_rgba(180));
        assert_eq!(&p180[..8], &PNG_MAGIC);
        let ico = encode_ico_png(&p32_a);
        assert_eq!(&ico[..8], &ICO_PNG_HEADER);
        assert_eq!(&ico[22..30], &PNG_MAGIC);
    }

    #[test]
    fn woff1_stored_roundtrip_and_rejects_bad_sfnt() {
        assert!(encode_ttf_to_woff1_stored(b"bad").is_err());
        let mut ttf = vec![0u8; 32];
        ttf[0..4].copy_from_slice(&0x0001_0000u32.to_be_bytes());
        ttf[4..6].copy_from_slice(&1u16.to_be_bytes());
        ttf[12..16].copy_from_slice(b"test");
        ttf[16..20].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        ttf[20..24].copy_from_slice(&28u32.to_be_bytes());
        ttf[24..28].copy_from_slice(&4u32.to_be_bytes());
        ttf[28..32].copy_from_slice(b"abcd");
        let woff = encode_ttf_to_woff1_stored(&ttf).unwrap_or_else(|e| panic!("woff: {e}"));
        assert_eq!(read_u32_be(&woff, 0).unwrap_or(0), WOFF_SIGNATURE);
        assert_eq!(read_u16_be(&woff, 12).unwrap_or(0), 1);
        assert_eq!(&woff[WOFF_HEADER_LEN..WOFF_HEADER_LEN + 4], b"test");
        assert_eq!(&woff[64..68], b"abcd");
        assert!(parse_web_manifest("[[subset]]\nfilename=\"../bad.ttf\"\nfamily=\"x\"\nweight=400\nstyle=\"normal\"\nunicode_range=\"U+0020\"\nsha256=\"0000000000000000000000000000000000000000000000000000000000000000\"").is_err());
    }

    struct BitReader<'a> {
        data: &'a [u8],
        pos: usize,
        acc: u64,
        bits: u8,
    }

    impl<'a> BitReader<'a> {
        fn new(data: &'a [u8]) -> Self {
            Self {
                data,
                pos: 0,
                acc: 0,
                bits: 0,
            }
        }

        fn ensure(&mut self, n: u8) -> Result<(), String> {
            while self.bits < n {
                let Some(&b) = self.data.get(self.pos) else {
                    return Err("unexpected EOF in deflate stream".to_owned());
                };
                self.pos += 1;
                self.acc |= u64::from(b) << self.bits;
                self.bits += 8;
            }
            Ok(())
        }

        fn read_bits(&mut self, n: u8) -> Result<u32, String> {
            if n == 0 {
                return Ok(0);
            }
            self.ensure(n)?;
            let val = (self.acc & ((1u64 << n) - 1)) as u32;
            self.acc >>= n;
            self.bits -= n;
            Ok(val)
        }

        fn read_bit_msb(&mut self) -> Result<u32, String> {
            self.read_bits(1)
        }

        fn read_fixed_litlen(&mut self) -> Result<u16, String> {
            let mut code = 0u16;
            for len in 1..=9u8 {
                code = (code << 1) | self.read_bit_msb()? as u16;
                if len == 7 && code <= 0b001_0111 {
                    return Ok(256 + code);
                }
                if len == 8 {
                    if (0b0011_0000..=0b1011_1111).contains(&code) {
                        return Ok(code - 0b0011_0000);
                    }
                    if (0b1100_0000..=0b1100_0111).contains(&code) {
                        return Ok(280 + (code - 0b1100_0000));
                    }
                }
                if len == 9 && (0b1_1001_0000..=0b1_1111_1111).contains(&code) {
                    return Ok(144 + (code - 0b1_1001_0000));
                }
            }
            Err(format!("invalid fixed huffman litlen code {code:#b}"))
        }

        fn read_fixed_dist(&mut self) -> Result<usize, String> {
            let mut code = 0usize;
            for _ in 0..5 {
                code = (code << 1) | self.read_bit_msb()? as usize;
            }
            Ok(code)
        }
    }

    fn gunzip_fixed_test(gz: &[u8]) -> Result<Vec<u8>, String> {
        if gz.len() < 18 {
            return Err("gzip stream too short".to_owned());
        }
        assert_eq!(
            &gz[..10],
            &[0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00]
        );
        let body = &gz[10..gz.len() - 8];
        let want_crc = u32::from_le_bytes([
            gz[gz.len() - 8],
            gz[gz.len() - 7],
            gz[gz.len() - 6],
            gz[gz.len() - 5],
        ]);
        let want_len = u32::from_le_bytes([
            gz[gz.len() - 4],
            gz[gz.len() - 3],
            gz[gz.len() - 2],
            gz[gz.len() - 1],
        ]);

        let mut br = BitReader::new(body);
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        assert_eq!(bfinal, 1);
        assert_eq!(btype, 1);

        let mut out = Vec::new();
        loop {
            let sym = br.read_fixed_litlen()?;
            if sym < 256 {
                out.push(sym as u8);
            } else if sym == 256 {
                break;
            } else {
                let idx = (sym - 257) as usize;
                let base_len = usize::from(DEFLATE_LEN_BASE[idx]);
                let extra = br.read_bits(DEFLATE_LEN_EXTRA[idx])? as usize;
                let len = base_len + extra;
                let dsym = br.read_fixed_dist()?;
                let base_dist = usize::from(DEFLATE_DIST_BASE[dsym]);
                let dextra = br.read_bits(DEFLATE_DIST_EXTRA[dsym])? as usize;
                let dist = base_dist + dextra;
                if dist == 0 || dist > out.len() {
                    return Err(format!(
                        "invalid back-reference dist {dist} at len {}",
                        out.len()
                    ));
                }
                for _ in 0..len {
                    let b = out[out.len() - dist];
                    out.push(b);
                }
            }
        }
        assert_eq!(crc32(&out), want_crc);
        assert_eq!(out.len() as u32, want_len);
        Ok(out)
    }

    #[test]
    fn gzip_deterministic_header_trailer_and_roundtrip() {
        let repeated = "body{color:#fff;margin:0;padding:0}\n".repeat(400);
        let cases: &[&[u8]] = &[
            b"",
            b"a",
            b"hello world",
            b"abcabcabcabcabcabcabcabcabcabc",
            repeated.as_bytes(),
        ];
        for &input in cases {
            let a = gzip_deterministic(input);
            let b = gzip_deterministic(input);
            assert_eq!(a, b);
            let decoded = gunzip_fixed_test(&a).unwrap_or_else(|e| panic!("gunzip: {e}"));
            assert_eq!(decoded, input);
        }
    }

    #[test]
    fn gzip_repo_css_fits_caps_and_roundtrips() {
        let assets = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../site/assets");
        let site_css =
            fs::read(assets.join("site.css")).unwrap_or_else(|e| panic!("site.css: {e}"));
        let nx_css = fs::read(assets.join("nx.css")).unwrap_or_else(|e| panic!("nx.css: {e}"));
        let site_gz = gzip_deterministic(&site_css);
        let nx_gz = gzip_deterministic(&nx_css);
        assert_eq!(gunzip_fixed_test(&site_gz).unwrap_or_default(), site_css);
        assert_eq!(gunzip_fixed_test(&nx_gz).unwrap_or_default(), nx_css);
        assert!(
            (site_gz.len() as u64) <= SITE_CSS_GZIP_CAP_BYTES,
            "site.css gz {} > {SITE_CSS_GZIP_CAP_BYTES}",
            site_gz.len()
        );
        assert!(
            (nx_gz.len() as u64) <= NX_CSS_GZIP_CAP_BYTES,
            "nx.css gz {} > {NX_CSS_GZIP_CAP_BYTES}",
            nx_gz.len()
        );
    }

    #[test]
    fn keyframes_uniqueness_checker() {
        assert!(
            verify_keyframes_unique(&[
                (
                    "a.css",
                    "/* @keyframes dup {} */ @keyframes alpha { from{} to{} }"
                ),
                (
                    "b.css",
                    "@keyframes beta { from{} to{} } @keyframes dup { from{} to{} }"
                ),
            ])
            .is_ok()
        );
        assert!(
            verify_keyframes_unique(&[
                ("a.css", "@keyframes fade { from{} to{} }"),
                ("b.css", "@keyframes fade { from{} to{} }"),
            ])
            .is_err()
        );
        assert!(verify_keyframes_unique(&[("a.css", "@keyframes x {} @keyframes x {}")]).is_err());
    }

    #[test]
    fn build_manifest_roundtrip_and_fields() {
        let nx_sha = hex_lower(&sha256(pn_web::NX_COMPONENTS_CSS.as_bytes()));
        let nx_short = &nx_sha[..12];
        let m = BuildManifest {
            schema_version: 2,
            pillar: "tantrh".to_owned(),
            nx_css_sha256: nx_sha.clone(),
            tier1_js_bytes: 555,
            css_assets: vec![
                CssAsset {
                    path: format!("assets/nx.{nx_short}.css"),
                    raw_bytes: pn_web::NX_COMPONENTS_CSS.len() as u64,
                    gzip_bytes: 6_000,
                    sha256: nx_sha,
                },
                CssAsset {
                    path: "assets/site.5f792b9e5d02.css".to_owned(),
                    raw_bytes: 60_240,
                    gzip_bytes: 13_000,
                    sha256: "5f792b9e5d02f09dd2cab14e7b9e95af83ef71c042697451abf7928b2695dbef"
                        .to_owned(),
                },
            ],
        };
        let json = render_build_manifest(&m);
        for key in [
            "\"schema_version\": 2",
            "\"pillar\": \"tantrh\"",
            "\"nx_css_sha256\":",
            "\"tier1_js_bytes\": 555",
            "\"css_assets\":",
            "\"path\":",
            "\"raw_bytes\":",
            "\"gzip_bytes\":",
            "\"sha256\":",
        ] {
            assert!(json.contains(key), "missing key {key} in {json}");
        }
        let parsed = parse_build_manifest(&json).unwrap_or_else(|e| panic!("parse: {e}"));
        assert_eq!(parsed, m);
    }

    #[test]
    fn stage_fonts_emits_immutable_css_and_manifest() {
        let tmp = env::temp_dir().join(format!("tn-site-m1-test-{}", std::process::id()));
        let fonts_dir = tmp.join("fonts");
        let out_dir = tmp.join("out");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&fonts_dir).unwrap_or_else(|e| panic!("mkdir: {e}"));

        let mut ttf = vec![0u8; 32];
        ttf[0..4].copy_from_slice(&0x0001_0000u32.to_be_bytes());
        ttf[4..6].copy_from_slice(&1u16.to_be_bytes());
        ttf[12..16].copy_from_slice(b"test");
        ttf[16..20].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        ttf[20..24].copy_from_slice(&28u32.to_be_bytes());
        ttf[24..28].copy_from_slice(&4u32.to_be_bytes());
        ttf[28..32].copy_from_slice(b"abcd");
        let ttf_sha = hex_lower(&sha256(&ttf));
        fs::write(fonts_dir.join("sample.ttf"), &ttf).unwrap_or_else(|e| panic!("write ttf: {e}"));
        let manifest_toml = format!(
            "[[subset]]\nfilename = \"sample.ttf\"\nfamily = \"TestFont\"\nweight = 400\nstyle = \"normal\"\nunicode_range = \"U+0020\"\nsha256 = \"{ttf_sha}\"\n"
        );
        fs::write(fonts_dir.join("web-manifest.toml"), manifest_toml)
            .unwrap_or_else(|e| panic!("write toml: {e}"));

        let site_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../site");
        let count = stage_fonts(&site_dir, &fonts_dir, &out_dir)
            .unwrap_or_else(|e| panic!("stage_fonts: {e}"));
        assert_eq!(count, 1);

        assert!(!out_dir.join("assets/site.css").exists());
        assert!(!out_dir.join("assets/nx.css").exists());
        let nx_sha = hex_lower(&sha256(pn_web::NX_COMPONENTS_CSS.as_bytes()));
        let nx_short = &nx_sha[..12];
        assert!(out_dir.join(format!("assets/nx.{nx_short}.css")).is_file());

        let m_text = fs::read_to_string(out_dir.join("build-manifest.json"))
            .unwrap_or_else(|e| panic!("read manifest: {e}"));
        let m = parse_build_manifest(&m_text).unwrap_or_else(|e| panic!("parse manifest: {e}"));
        assert_eq!(m.schema_version, 2);
        assert_eq!(m.pillar, "tantrh");
        assert_eq!(m.nx_css_sha256, nx_sha);
        let prefs_len = fs::metadata(site_dir.join("assets/prefs.js"))
            .unwrap_or_else(|e| panic!("stat prefs.js: {e}"))
            .len();
        assert_eq!(m.tier1_js_bytes, prefs_len);
        assert_eq!(m.css_assets.len(), 2);
        assert!(m.css_assets[0].path < m.css_assets[1].path);
        assert_eq!(m.css_assets[0].path, format!("assets/nx.{nx_short}.css"));
        assert!(m.css_assets[1].path.starts_with("assets/site."));
        assert!(m.css_assets[0].gzip_bytes <= NX_CSS_GZIP_CAP_BYTES);
        assert!(m.css_assets[1].gzip_bytes <= SITE_CSS_GZIP_CAP_BYTES);

        let index_html = fs::read_to_string(out_dir.join("index.html"))
            .unwrap_or_else(|e| panic!("read index.html: {e}"));
        assert!(index_html.contains(&format!("href=\"/{}\"", m.css_assets[0].path)));
        assert!(index_html.contains(&format!("href=\"/{}\"", m.css_assets[1].path)));
        assert!(!index_html.contains("/assets/site.css?v="));
        assert!(!index_html.contains("/assets/nx.css?v="));

        // Mutating build-manifest.json must fail verify_site.
        let bad_manifest = m_text.replace(
            &format!("\"tier1_js_bytes\": {prefs_len}"),
            "\"tier1_js_bytes\": 0",
        );
        fs::write(out_dir.join("build-manifest.json"), &bad_manifest)
            .unwrap_or_else(|e| panic!("write bad manifest: {e}"));
        assert!(verify_site(&out_dir).is_err());

        // Restoring manifest and adding unhashed site.css must fail verify_site.
        fs::write(out_dir.join("build-manifest.json"), &m_text)
            .unwrap_or_else(|e| panic!("restore manifest: {e}"));
        fs::write(out_dir.join("assets/site.css"), "/* unhashed */")
            .unwrap_or_else(|e| panic!("write unhashed: {e}"));
        assert!(verify_site(&out_dir).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn site_parity_yaml_matches_pn_web_nx_css_sha256() {
        let parity_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../site-parity.yaml");
        let parity = fs::read_to_string(&parity_path)
            .unwrap_or_else(|e| panic!("read site-parity.yaml: {e}"));
        let nx_sha = hex_lower(&sha256(pn_web::NX_COMPONENTS_CSS.as_bytes()));
        assert_eq!(
            nx_sha,
            "1104b91ba98b2af55f69ebdbb8181480f865d9683bcb1638866111870ca37b1f"
        );
        assert!(
            parity.contains(&format!("nx_css_sha256: \"{nx_sha}\"")),
            "site-parity.yaml nx_css_sha256 mismatch; expected {nx_sha}"
        );
    }
}

//! Zero-dependency pure-Rust verifier for `tantrh.com` (`site/`).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const NX_CSS_SHA256: &str = "2c81960d82fc14570a9366a1c097c73f2d50f389b4747112780ca5e4c9abb047";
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
    let old_hash = hex_lower(&sha256(old_css.as_bytes()))[..12].to_owned();
    let mut new_css = String::with_capacity(font_css.len() + old_css.len() + 1);
    new_css.push_str(&font_css);
    new_css.push('\n');
    new_css.push_str(&old_css);
    let new_hash = hex_lower(&sha256(new_css.as_bytes()))[..12].to_owned();
    fs::write(&site_css_path, &new_css)
        .map_err(|e| format!("write {}: {e}", site_css_path.display()))?;

    let old_ref = format!("href=\"/assets/site.css?v={old_hash}\"");
    let new_ref = format!("href=\"/assets/site.css?v={new_hash}\"");
    let mut files = Vec::new();
    walk_files(out_dir, &mut files)?;
    for path in files {
        if path.extension().and_then(|s| s.to_str()) == Some("html") {
            let html =
                fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
            if html.contains(&old_ref) {
                fs::write(&path, html.replace(&old_ref, &new_ref))
                    .map_err(|e| format!("write {}: {e}", path.display()))?;
            }
        }
    }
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

fn verify_site(root: &Path) -> Result<usize, String> {
    verify_favicons(root)?;
    let nx_bytes =
        fs::read(root.join("assets/nx.css")).map_err(|e| format!("missing nx.css: {e}"))?;
    let nx_hex = hex_lower(&sha256(&nx_bytes));
    if nx_hex != NX_CSS_SHA256 {
        return Err(format!(
            "nx.css SHA-256 mismatch: got {nx_hex}, want {NX_CSS_SHA256}"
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
    let site_css_bytes = fs::read(root.join("assets/site.css"))
        .map_err(|e| format!("missing assets/site.css: {e}"))?;
    let site_css_hash = hex_lower(&sha256(&site_css_bytes))[..12].to_owned();
    let site_css_text = String::from_utf8(site_css_bytes)
        .map_err(|_| "assets/site.css is not valid UTF-8.".to_owned())?;
    verify_webfonts_if_present(root, &site_css_text)?;
    let nx_css_hash = &NX_CSS_SHA256[..12];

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
                for css_link in [
                    format!("href=\"/assets/site.css?v={site_css_hash}\""),
                    format!("href=\"/assets/nx.css?v={nx_css_hash}\""),
                ] {
                    if !text.contains(&css_link) {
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
    Ok(html_count)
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
            Ok(pages) => {
                println!(
                    "tn-site check: OK ({pages} HTML pages, favicons valid, nx.css locked, prefs.js?v=<hash> SRI verified)"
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
}

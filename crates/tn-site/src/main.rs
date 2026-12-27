//! Zero-dependency pure-Rust verifier for `tantrh.com` (`site/`).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const NX_CSS_SHA256: &str = "2c81960d82fc14570a9366a1c097c73f2d50f389b4747112780ca5e4c9abb047";
const MAX_HERO_SVG_BYTES: usize = 3_072;
const MAX_LLMS_TXT_BYTES: usize = 4_096;
const MAX_PREFS_JS_BYTES: usize = 1_024;
const PREFS_OPEN_PREFIX: &str = "<script src=\"/assets/prefs.js\" integrity=\"";
const LD_OPEN: &str = "<script type=\"application/ld+json\">";
const LD_CLOSE: &str = "</script>";
const ZONE2_BANNED: &[&str] = &["sharbh vyuha", "trika", "dakshinacara", "vamacara"];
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

/// Validates and strips inert `<script type="application/ld+json">` and SRI-pinned `prefs.js`.
fn strip_allowed_scripts(html: &str, prefs_sri: &str, rel: &str) -> Result<String, String> {
    let prefs_tag = format!("{PREFS_OPEN_PREFIX}{prefs_sri}\" crossorigin=\"anonymous\"></script>");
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

fn verify_site(root: &Path) -> Result<usize, String> {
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
    let prefs_sri = format!("sha256-{}", base64_encode(&sha256(&prefs_bytes)));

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
            if rel.ends_with(".html") {
                html_count += 1;
                let stripped = strip_allowed_scripts(&text, &prefs_sri, &rel)?;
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
    if args.get(1).map(String::as_str) != Some("check") {
        eprintln!("Usage: tn-site check [site-dir]");
        return ExitCode::FAILURE;
    }
    let dir = args
        .get(2)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("site"));
    match verify_site(&dir) {
        Ok(pages) => {
            println!(
                "tn-site check: OK ({pages} HTML pages, nx.css locked, prefs.js SRI verified)"
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("tn-site check: FAILED — {err}");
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
}

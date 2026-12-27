# Tantrh (`tantrh.com`)

* **Author:** Sarvex ☠ Jatasra (@sarvex)
* **Version:** `0.0.1`
* **Status:** Active (`M0` Pre-GA, Pre-Incorporation)
* **Standard:** ASD-STE100 Issue 9

This repository hosts the canonical company hub for **Tantrh** (`https://tantrh.com`), with single-hop `301` redirects configured at the Cloudflare edge from `tantrh.dev`, `www.tantrh.dev`, and `www.tantrh.com`.

## Repository Layout

* `site/`: Lean static HTML5, Obsidian + Silver/Gold CSS, shared SHA-256-locked `nx.css`, SRI-pinned `prefs.js`, and Cloudflare Pages `_headers` / `_redirects`.
* `crates/tn-site/`: Zero-dependency (`std` only, zero external crates, `#![forbid(unsafe_code)]`) static verifier checking `nx.css` integrity, inert JSON-LD safety, CSP headers, `SharbhDev` leak bans, Zone-1 terminology purity, and `_redirects` shadowing.
* `facts.yaml`: Versioned factual snapshot for `/investors/`.
* `.github/workflows/deploy.yml`: CI verification and Cloudflare Pages Direct Upload (`tantrh-web`).

## Five-Second Hierarchy

* **Flagship Product:** [Sharbh](https://sharbh.dev) (`Tantrh/sharbh`) — Local-first Agentic Development Environment. Zero dependency on the three research tracks.
* **Independent R&D Tracks:** [Shulni](https://shulni.dev) (language), [Prangri](https://prangri.dev) (UI toolkit), and [Mandrh](https://mandrh.dev) (agentic OS substrate).
* **Organization Manifest:** [Tantrh/.github `repos.yaml`](https://github.com/Tantrh/.github/blob/main/repos.yaml).

## Verify Locally

```sh
cargo test --manifest-path crates/tn-site/Cargo.toml
cargo run --manifest-path crates/tn-site/Cargo.toml -- check
```

## License and Contributions

Core files use `Apache-2.0` (`LICENSE`) with `DCO` 1.1 (`Signed-off-by:`). See [SECURITY.md](./SECURITY.md) and [TRADEMARKS.md](./TRADEMARKS.md).

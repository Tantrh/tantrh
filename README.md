<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./brand/assets/lockup-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="./brand/assets/lockup-light.svg" />
    <img src="./brand/assets/lockup-dark.svg" width="460" alt="Tantrh horizontal wordmark lockup: metallic T-V crest with TANTRH Local-First Systems Lab wordmark" />
  </picture>
</p>

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-B8901E?style=flat-square" alt="License: Apache-2.0" /></a>
  <a href="https://tantrh.com"><img src="https://img.shields.io/badge/Hub-tantrh.com-181A22?style=flat-square" alt="Hub: tantrh.com" /></a>
  <a href="./facts.yaml"><img src="https://img.shields.io/badge/Status-v0.0.1_%C2%B7_Pre--GA-8A6A10?style=flat-square" alt="Status: v0.0.1 Pre-GA" /></a>
  <a href="https://github.com/Tantrh/tantrh/actions/workflows/deploy.yml"><img src="https://github.com/Tantrh/tantrh/actions/workflows/deploy.yml/badge.svg" alt="Deploy status" /></a>
  <a href="https://github.com/Tantrh/tantrh/actions/workflows/parity.yml"><img src="https://github.com/Tantrh/tantrh/actions/workflows/parity.yml/badge.svg" alt="Parity status" /></a>
</p>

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

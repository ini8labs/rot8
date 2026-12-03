<p align="center">
  <img src="assets/logo/rot8-lockup.svg" width="300" alt="Rot8 by INI8 Labs"/>
</p>

<p align="center"><b>Website:</b> rot8.io (coming soon) &nbsp;&middot;&nbsp; <b>Built by:</b> <a href="https://ini8labs.tech">INI8 Labs</a></p>

<p align="center">
  <a href="https://github.com/ini8labs/rot8/actions/workflows/ci.yml"><img src="https://github.com/ini8labs/rot8/actions/workflows/ci.yml/badge.svg" alt="CI"/></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-blue" alt="License: Apache-2.0"/></a>
  <img src="https://img.shields.io/badge/Rust-2024-000000?logo=rust&logoColor=white" alt="Rust 2024"/>
  <img src="https://img.shields.io/badge/CBOM-CycloneDX%201.6-2563eb" alt="CycloneDX 1.6 CBOM"/>
  <img src="https://img.shields.io/badge/Checks-X25519MLKEM768-0a1033" alt="Checks X25519MLKEM768"/>
</p>

<p align="center">
  <b>Find every lock a quantum computer will break.</b>
  <br/>
  Rot8 finds the RSA and elliptic-curve cryptography in your public endpoints and your code,
  ranks every lock with a decision model you can read, and tells you exactly how to rotate it.
</p>

Run `rot8 check yourcompany.com` and in about a minute you see every public endpoint of the domain,
whether it already uses hybrid post-quantum key exchange, and the one change to make if it does not.
Point `rot8 scan` at your repositories for the inside view.

- **Real handshakes, not guesses.** Each endpoint gets two TLS handshakes: one that offers only the
  hybrid post-quantum group `X25519MLKEM768` (if the server accepts, it is ready) and one that offers
  only classical groups, to read what the server falls back to.
- **Every ranking is explained.** Locks are ranked by fixed rules, not a model. The same scan always
  gives the same answer, and each lock lists the rules that fired and why.
- **Runs on your machine.** One Rust binary. Repository scans never leave your laptop, and there is no
  telemetry.

> [!NOTE]
> **Want help rotating?** Rot8 is built and maintained by [INI8 Labs](https://ini8labs.tech). Our
> engineers can walk through the report with your team and plan the migration with you.

<p align="center">
  <img src="docs/images/report.png" alt="A Rot8 report for the example repository: a readiness score, then every lock ranked from Rotate now to Later, with the algorithm, where it was found and the fix" width="900">
</p>
<p align="center">
  <em>The report for <code>examples/demo-repo</code>: an internal CA committed twice merges into one lock, and the nginx edge config is a one-line fix.</em>
</p>

**Get started** (needs [Rust](https://rustup.rs)):

```bash
git clone https://github.com/ini8labs/rot8 && cd rot8
cargo build --release

./target/release/rot8 check example.com                    # outside view of a domain
./target/release/rot8 scan --repos examples/demo-repo      # inside view of a repository
./target/release/rot8 serve                                # website + dashboard, on http://localhost:8088
```

Every run writes `rot8-report.html`, `rot8-report.json` and `rot8-cbom.json` to `rot8-out/`.

**Optional engine:** install [cbomkit-theia](https://github.com/cbomkit/cbomkit-theia) (`go install github.com/cbomkit/cbomkit-theia@latest`)
and Rot8 runs it on every repository and image you scan, merging its findings into the same locks.

---

## See it in action

<p align="center">
  <img src="docs/images/terminal.png" alt="Terminal output of rot8 scan: findings merged into locks, a readiness score, counts by priority and the top locks with their fix" width="820">
</p>

---

## What it does

| | What Rot8 looks at | What you get |
|---|---|---|
| **Outside view** | The domain's public hosts on port 443 (and SSH servers you name) | Whether each one already offers hybrid post-quantum key exchange, its TLS version, its fallback key exchange, its certificate, who serves it |
| **Repositories** | Certificates and keys, nginx TLS configs, `sshd_config`, RSA and ECC use in Python, Go, Java, JS/TS, C#, Ruby, Rust, PHP | Every lock with the file and line, merged across copies |
| **Container images** | Certificates, keys and crypto configs inside images, through [cbomkit-theia](https://github.com/cbomkit/cbomkit-theia) | Image locks in the same report; the OS trust store's public root CAs are counted and left out |
| **Decision model** | Each lock, how long its data must stay secret, and the size of the fix | A priority (Rotate now, Next, Later, Vendor, Safe), the rules that fired, and the exact change |
| **Outputs** | | An HTML report, JSON, and a CycloneDX 1.6 CBOM for your audit tools |

## When to reach for Rot8

- Your board, auditor or customer asked "where do we use RSA and elliptic curves?" and nobody knows.
- You want the quick wins first: endpoints that are one config line away from post-quantum key exchange.
- You need an inventory (CBOM) you can hand to an auditor and re-run to show progress.
- You want to know which systems you cannot fix yourself and have to ask a vendor about.

## Why now

NIST IR 8547 (draft) deprecates RSA and elliptic-curve cryptography after 2030 and disallows it after
2035. Data recorded today can be decrypted once a large quantum computer exists, so anything that must
stay secret past 2030 is already exposed ("harvest now, decrypt later"). Hybrid `X25519MLKEM768` is
already supported by current browsers and large CDNs, which is why, for many endpoints, the fix is a
configuration change.

---

## How it finds your endpoints

`rot8 check` builds the host list itself, in parallel, and only checks names that resolve in DNS:

- **Certificate logs** (crt.sh, Cert Spotter) and **public passive-DNS data**: no contact with the target.
- **About 300 common names** (`api`, `images`, `console`, `vpn`, ...) looked up in DNS, with wildcard-DNS
  detection so guesses on a catch-all record are dropped. This finds hosts that sit behind a wildcard
  certificate and never appear in certificate logs.
- **The site's own links**: the homepage, its scripts and its Content-Security-Policy header.
- **Names inside each server's certificate**, as a second round.
- **Mail (MX) and hosting providers**: Cloudflare, AWS CloudFront, Vercel, Microsoft 365, Google Workspace
  and others are named. Hosts run by a platform you cannot configure become **Vendor: ask them**.

Identical results collapse into one row, so 30 hosts behind the same CDN read as one line.

## What's in the report

- A readiness score from 0 to 100 and one sentence on where you stand.
- **Public endpoints**: protocol, key exchange, certificate, who serves it, what to do, priority.
- **Locks**: every finding merged into locks, ranked, with the rules that fired behind **Why**.
- **How this was checked**: which engines ran, how hostnames were found, and every assumption made.

## Common commands

| Command | What it does |
|---|---|
| `rot8 check <domain>` | Outside view: discovers and checks the domain's public endpoints |
| `rot8 check <domain> --ssh sftp.<domain>` | Also reads an SSH server's key-exchange list (no login) |
| `rot8 check <domain> --host extra.<domain>` | Adds hosts you know about |
| `rot8 scan --domain <domain> --repos ./code` | Outside view plus repositories |
| `rot8 scan --images nginx:1.27-alpine` | Container images, through cbomkit-theia (pulls from the registry) |
| `rot8 serve --port 8088` | The website and the dashboard (`/app`), locally |
| `rot8 connect --url <dashboard> --key <key>` | Connects this machine to a workspace: every scan then uploads automatically |
| `rot8 disconnect` | Stops uploading |
| `rot8 scan ... --upload <url> --key <key>` | One-off upload to a workspace, after asking |
| `rot8 serve --bind 0.0.0.0 --data rot8.db` | Runs the website and dashboard for your team |

Options: `--data-years N` (how long the protected data must stay secret; unanswered means 10, the worst
case), `--limit N` (most hosts to check, default 100), `--no-ct` (skip public sources), `--out DIR`.

## Decision model

The core rule is Mosca's inequality: rotate now when the years the data must stay secret outlast the
years left before 2030. Around it sit ten rules for TLS versions, certificate authorities, stored data,
tokens, signatures and vendor-run systems. Every lock records which rules fired.
Read the full table in **[docs/decision-model.md](docs/decision-model.md)**.

## The website

`rot8 serve` runs the Rot8 website from the same binary: type a domain, get the result page. It binds
to `127.0.0.1`, runs at most two checks at a time and caches results for ten minutes.

<p align="center">
  <img src="docs/images/website.png" alt="The Rot8 website: Find every lock a quantum computer will break, with a domain box and a Check readiness button" width="900">
</p>

## The dashboard

`rot8 serve` also runs the dashboard at `/app`. Create a workspace, copy its upload key, and connect
this machine once:

```bash
rot8 connect --url http://localhost:8088 --key r8k_...
rot8 scan --domain yourcompany.com --repos ./code      # uploads automatically from now on
```

From then on every scan streams to the dashboard while it runs (the scanner prints a **Watch live** link:
hosts, handshakes, repositories and images appear as they finish) and uploads the final report at the end. Skip one run with
`--no-upload`; stop with `rot8 disconnect`. Until a machine is connected, nothing is uploaded. Code
snippets are removed before upload and keys are never part of a report. The dashboard keeps every scan in one SQLite file and shows:

- **Live scan:** stages, running counts, each endpoint as its handshake finishes, and an activity feed
- **Overview:** readiness and its trend between scans, locks by priority, the locks to rotate now
- **Locks:** every lock, filterable by priority, with where it was found and the fix
- **One lock:** the rules that fired, every place it was seen, and the inputs to the decision
- **Decision model:** the rules, with how many locks each one hit in the latest scan
- **Scans:** the history, and a CycloneDX CBOM download

<p align="center">
  <img src="docs/images/dashboard.png" alt="The Rot8 dashboard overview: readiness score 62 with a trend from 54, nine locks by priority, and the one lock to rotate now" width="900">
</p>

---

## Privacy

- `rot8 check` makes the same connections a browser makes: TLS handshakes on port 443. No data is sent
  and certificates are inspected, not trusted.
- `rot8 scan` reads files on your machine. Nothing leaves it.
- No telemetry. Nothing is uploaded until you connect a machine to a workspace (`rot8 connect`); after
  that, each scan uploads only the inventory (algorithms, key sizes, hostnames, file paths, rules),
  never keys or code, and says so.

See [SECURITY.md](SECURITY.md) for responsible use and how to report a vulnerability.

## Roadmap

- More engines in the same report: testssl.sh (every TLS version and group offered) and sonar-cryptography (deeper source-code analysis)
- Mail servers (SMTP STARTTLS) and VPN gateways
- Owner verification (a DNS TXT record) for deeper checks: more ports and more names
- Hosted dashboard at rot8.io with sign-in, team members, and data-lifetime questions per system

## Contributing

Issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first: tests must pass,
new rules need an ID and a test, and examples must never contain real keys or real customer hostnames.

## License

[Apache-2.0](LICENSE). Rot8 is an open-source project by [INI8 Labs](https://ini8labs.tech).

# Contributing

Thanks for helping. The short version:

1. `cargo build --release && cargo test --release` must pass.
2. New detection rules go in `src/files.rs` (repositories) or `src/tls.rs` / `src/ssh.rs` (endpoints),
   with a test. New ranking rules go in `src/rules.rs` and get an ID, a one-line title and a test.
3. Keep the decision model deterministic: the same input must always give the same ranking.
4. Never commit real keys, real customer hostnames or scan results of domains you do not own.
   Use `examples/demo-repo` and reserved names (`example.com`, `.internal`, `.example`).

Open an issue first for anything large (a new engine, a new output format).

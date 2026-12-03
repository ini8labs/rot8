# Decision model

Rot8 ranks every lock with fixed rules. The same findings always give the same ranking, and every
lock lists the rules that fired, so you can see why something is at the top.

## The core rule

Rotate now when the years the protected data must stay secret, plus the time the change takes,
outlast the years left before the planning year (Mosca's inequality). The planning year is 2030:
NIST IR 8547 (draft) deprecates RSA and elliptic-curve cryptography after 2030 and disallows it
after 2035. If you have not said how long the data must stay secret, Rot8 assumes 10 years, the
worst case, and marks the result as assumed.

## Rules

| Rule | When | Then |
|---|---|---|
| R1 | Internet-facing key exchange without hybrid post-quantum, data secret past 2030 | Rotate now |
| R2 | Internet-facing key exchange without hybrid post-quantum, data secret until 2030 or less | Next |
| R4 | Root or intermediate CA on RSA or ECC, valid past 2030 | Rotate now · project |
| R5 | RSA or ECC protecting stored data, or key agreement in code | Next (Later if data expires first) |
| R6 | RSA or ECC signatures in code | Later |
| R7 | Short-lived tokens or certificate signatures on RSA or ECC | Later |
| R8 | Run by a platform or vendor (SaaS, managed hosting, hosted email) | Vendor · ask them |
| R9 | Hybrid post-quantum key exchange already on, or a post-quantum certificate | Safe |
| R10 | TLS 1.2 or older, or RSA key transport | One level up · upgrade |
| D1 | A database accepts connections without TLS | Rotate now · config change |
| D2 | A database offers TLS but not hybrid post-quantum key exchange | Next · upgrade |
| D3 | A connection string does not require TLS (`sslmode=disable`, `redis://`) | Next · config change |
| R11 | A container image's TLS library cannot offer hybrid post-quantum key exchange (OpenSSL older than 3.5, or Node 17-20's bundled OpenSSL 3.0) | Next · upgrade the base image |
| M1 | Records the data lifetime used for the core rule | Raises or keeps |
| F2 | The fix is a config change Rot8 found in your repository | Quick win |
| S1 | A private key is committed to a repository | Next |

R3 (long-lived signing keys such as firmware) needs to know what a key signs; it arrives with the
questions in the dashboard.

## Score

0 to 100, the average over locks: Safe 100, Later 70, Vendor 50, Next 40. Rotate now scores by the
size of the fix: config change 30, upgrade 15, code change 10, project or retire 0.

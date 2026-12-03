# Security and responsible use

## What Rot8 sends

- **`rot8 check` and the website check** connect to a domain's public endpoints the way a browser
  does: a TLS handshake on port 443, twice per host. No data is sent, nothing is logged in, and
  certificates are inspected, not trusted. Hostnames come from public certificate logs, public
  passive-DNS data, the site's own links and a DNS lookup of common names.
- **`--ssh`** reads an SSH server's public key-exchange list. It does not log in.
- **`rot8 scan --repos`** reads files on your machine. Nothing leaves it.
- There is no telemetry. Dashboard upload (`--upload`) is opt-in, asks before sending, and sends only
  the inventory (algorithms, key sizes, hostnames, file paths, rules). Code snippets are removed
  first, and keys are never part of a report.
- The dashboard's view links and upload keys are secrets: anyone with a view link can read that
  workspace. Run it on a private network or behind your own sign-in until hosted accounts arrive.

## Use it on what you are allowed to check

Checking public endpoints is what any browser or TLS checker does. Deeper modes that will probe
more ports or guess more names will only run against domains whose owner has verified them.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting (the **Security** tab, then **Report a
vulnerability**) rather than opening a public issue.

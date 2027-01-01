# Security

## Reporting a vulnerability

Mail c.schlueter@acidnetworks.net, or open a private advisory through GitHub's
[Report a vulnerability](https://github.com/AcidDemon/scrip/security/advisories/new)
form. Please do not open a public issue for anything exploitable.

Include what you need to reproduce it: version or commit, the config that was
running, and the request or paste that triggers it. Expect a first reply within
a week.

## Scope

scrip is alpha and self-hosted. Reports should cover the code and its behavior
on an operator's server. In scope:

- reading, deleting, or overwriting a paste without its URL, delete token, or
  shell access to the server
- getting past the rate limits, connection caps, paste quota, or ban list
- turning a paste into code execution in a reader's browser, or into anything
  the server executes
- recovering plaintext that a takedown, a burn-after-read, or an expiry was
  supposed to have removed from disk
- anything that makes `encrypt_at_rest` weaker than its stated bound: at rest
  only, keyed by the URL, with size, timestamps, and author IP left in the
  clear

These documented behaviors are out of scope:

- the server holding plaintext in flight, and deriving the key from the URL on
  every read, under `encrypt_at_rest`
- a reverse proxy's access log recording the URL, which under encryption is
  the key
- anything reachable only with shell access to the host or read access to the
  database file
- `X-Forwarded-For` being believed from the networks in `trusted_proxies`
  (loopback by default): scrip reads it from the right, passes over entries
  inside those networks and takes the first one that is loopback or outside
  them, so a host in a listed network can name any client address. A loopback
  entry always ends the walk, since a relay on the host cannot be told from a
  proxy. That is the documented contract with the operator's own proxies, and
  each listed hop must write the address it received the connection from. A
  /0 is refused at startup. A report that a trusted network chosen by the
  operator can spoof addresses is out of scope; a way to make scrip believe
  an address written by a host outside those networks is in scope.
- a PROXY protocol header being believed on the TCP port from the networks in
  `trusted_proxies` when the operator turns on `tcp_proxy_protocol` (off by
  default). Every listed address is then believed about who the client is,
  so the list should hold only the proxy. scrip cannot tell the proxy from a
  relay on a listed address that writes no header, such as sslh, stunnel, a
  Tor onion service or an SSH tunnel; a client behind one can write its own
  header and choose its address. With the default list, that is anything on
  the host, and the documented rule is to turn the option on only when
  everything that can reach the TCP port from a listed address writes the
  header. A way to make scrip parse a header with the option off, or from a
  peer outside the list, is in scope, and so is a header that makes the
  parser read past its bounds (107 bytes for version 1, 16 plus at most 512
  for version 2) or lose paste bytes that follow it.

## Deployment

`deploy/` carries a hardened systemd unit, an nftables ruleset, and the
operational notes. Running scrip without a reverse proxy in front, or with one
whose address is not in `trusted_proxies`, breaks the assumption every
per-source control rests on.

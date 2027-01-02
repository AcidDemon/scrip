# Security

## Reporting a vulnerability

Mail c.schlueter@acidnetworks.net, or open a private advisory through GitHub's
[Report a vulnerability](https://github.com/AcidDemon/scrip/security/advisories/new)
form. Please do not open a public issue for anything exploitable.

Include what you need to reproduce it: version or commit, the config that was
running, and the request or paste that triggers it. Expect a first reply within
a week.

## Scope

scrip is beta and self-hosted. Reports should cover the code and its behavior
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

### After a break-in

Someone who could change files on the server can leave two things behind in
the browsers that visited while they were in. One is a changed vendored file:
those are served under `/assets/<tag>/` with a one-year `immutable` cache, and
a cleaned server computes the same tag, so those browsers never ask for the
file again. The other is a service worker, which answers this origin's pages
from the browser itself and never asks the server. scrip registers no service
worker, so any you find is not ours.

1. Clean the server.
2. Set `asset_epoch` to a new random number and restart, for example the
   output of `od -An -N4 -tu4 /dev/urandom`. The tag is a hash of the epoch
   and the vendored files, so every vendored address moves at once and no
   browser reuses a copy it got before. Do not raise it by one. The vendored
   files are public and the old epoch was in the config the intruder could
   read, so they could work out the tag of the next epoch while they were in
   and plant changed files under it, cached for a year. A random number is
   one they could not guess.
3. Turn on `clear_site_data` for 30 days, so that readers who come back within
   a month get it. Every response scrip sends then carries
   `Clear-Site-Data: "cache", "storage"`: pages, `/raw`, `/assets/`, every
   404, and the busy and timeout answers. The one exception is a vendored file
   under the new tag, which nobody could know while they were in. An intruder
   can put a worker's script at any address, and the worker goes only when its
   update check meets the header. It costs something while it
   is on: browsers fetch the vendored files again on every page, and a theme a
   reader picks is forgotten at the next page load. Turn it off after the 30
   days and restart.
4. Tell readers that anyone who opened an encrypted link, or typed a
   passphrase, while the server was not clean should treat that paste as read.
5. Know what step 3 does about a service worker. We checked on 127.0.0.1 in
   headless Chromium 152 and Firefox 155 on Linux, with a worker whose script
   sat at `/sw.js`, `/assets/sw.js` or `/raw/sw.js`, none of which scrip
   serves:
   - Chromium drops the worker within seconds of the first page load. The
     browser fetches either `/favicon.ico` or the worker's own script to check
     for an update, both get scrip's 404 with the header, and the next page
     comes from scrip. A page load that was under way when the worker went
     can hang: it happened with a worker that passed pages through from scrip,
     and once with a worker that answered from its own cache. The reader's
     next load worked.
   - Firefox deletes the worker's registration within seconds of the first
     page load, when its update check gets the 404 with the header. A worker
     that answers pages from its own cache keeps answering, in new tabs too,
     until Firefox is restarted; after that it is gone. A worker that passed
     pages through from scrip was dropped at once.
   - Without the header, the 404 alone removed nothing in either browser. The
     worker kept answering, in Firefox across a restart too.
   - We could not check Safari, any mobile browser, or a browser with a
     window.

   A reader whose pages still look wrong after that can clear the site's data
   in the browser settings, or restart Firefox.

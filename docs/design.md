# Design

scrip is a public, anonymous pastebin in the termbin style. Pipe bytes to a TCP
port, get a URL back, open the URL and read the paste with syntax highlighting.

scrip was written in Rust to replace fiche, whose slug scheme was predictable,
concurrency was unbounded, and documented banlist was never implemented.

What it does:

- `cat file | nc scrip.example.com 9999` returns a URL
- that URL serves a viewer page with client side highlighting
- `/raw/<slug>` serves the exact bytes as `text/plain`
- `curl --data-binary @file https://scrip.example.com` is the TLS write path
- both listeners enforce rate limits, connection caps, size caps, a quota,
  a banlist, and expiry
- IPv4 and IPv6 on both listeners
- one static binary, one SQLite file, one config file

There is no built-in TLS, account system, paste editing, URL shortening,
metrics, search, or server-side highlighting.

Encryption at rest is opt-in through
`encrypt_at_rest`: XChaCha20-Poly1305 under a key derived from the paste's own
URL, with the row keyed by a hash of that URL. The server still receives
plaintext and derives the key on every read.

## Structure

One binary with subcommands: `scrip run`, `scrip ban`, `scrip rm`, `scrip gc` and
`scrip stats` (counts and sizes from indexes, never a paste body).

```
        :9999 raw TCP ──► intake ──┐
   (nc, /dev/tcp, bash)            │
                                   ├──► policy ──► store (SQLite)
   :8080 HTTP ────────► http ──────┘                  │
   (loopback, behind proxy)                       reaper (tokio interval)
```

| module | job |
| --- | --- |
| `intake` | raw TCP listener, read loop, reply writer |
| `http` | axum router: viewer, raw, POST, assets, healthz |
| `policy` | ban check, rate limit, connection caps |
| `store` | SQLite access and schema |
| `config` | TOML file plus flags, flags win |

Both upload paths go through `intake::store_paste`, which runs the quota check
and the insert. There is no code path that stores a paste without passing the
ban check, the rate limiter, the size cap, and the quota, in that order. The TCP
path also runs the probe check, between the size cap and the quota.

## Wire protocol

fiche uses `MSG_WAITALL` and `SO_RCVTIMEO` to end a read after an idle period,
which lets `cat f | nc host 9999` finish without an explicit EOF. scrip's read
loop has these rules:

- Idle timeout, 5s. Silence ends the read, and what arrived is the paste.
  The row records `ended = 1`.
- Total deadline, 30s from accept, whatever the drip rate. Both timeouts
  are needed. An idle timeout on its own lets one connection send a byte every
  4.9 seconds forever, which is the hole fiche has. What arrived is the paste,
  and the row records `ended = 2`. When both timers fall on the same instant,
  the deadline wins.
- Size cap, 512 KiB by default. Going over stores nothing and replies with
  an error line.
- Upload budget, `max_inflight_bytes`, 256 MiB by default, shared by every
  upload on both doors. Each read is checked against the size cap first and
  then charged to the budget before its bytes are kept. A read that does not
  fit stores nothing and replies `scrip: busy, try again`. It is no strike
  toward an auto-ban, since the server is full and the source did nothing
  wrong. The bytes go back when the upload is stored or refused, before the
  reply is written.
- EOF, the client shutting down its write side, ends the read normally, with
  `ended = 0`.

A timeout does not prove the paste was cut: a netcat that never closes its
write side also ends on the idle timeout, with the whole paste. So the row
records which of the three ended the read and says no more than "may be
incomplete". The viewer shows a notice, `/raw` sends `X-Scrip-Incomplete: idle`
or `deadline`, and the stored log line appends `ended by the idle timeout: may
be incomplete` or `ended by the total deadline: may be incomplete`. The reply
is the same in all three cases. The HTTP path always records EOF: a slow
request ends in a 504 and stores nothing.

On success the server writes `<base_url>/<slug>\n` with no trailing NUL (fiche
sends one), shuts down its write side, drains whatever the client is still
sending, and closes. Draining matters: closing with unread bytes in the socket
makes the kernel send RST instead of FIN, and an RST discards the reply that is
still in flight. A read of zero bytes, or of whitespace alone, stores nothing
and gets no reply.

With `tcp_delete_hint = true`, a success reply adds a second line:
`delete: curl -X DELETE -H 'X-Delete-Token: <token>' '<base_url>/<slug>'`. The
first line is unchanged, and `reply_and_close` still writes both lines in one
write within the reply deadline. Error replies stay one line. `validate`
refuses the setting unless `base_url` matches
`^https?://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~/-]*)?$`, so the URL in the
single-quoted command cannot be read by the shell as another word. The token
goes into the reply and no log line. A burn paste and a paste ended by a
timeout use the same success reply. The TCP port is not encrypted, so whoever
can read the reply on the wire can delete the paste.

Scanners connect, send a probe and wait for an answer. Stored as is, every
probe would become a paste, so the TCP path refuses a body that is one of:

- a first line holding NUL or a C0 control that text never uses (anything
  but BEL, BS, TAB, VT, FF, CR, SO, SI and ESC), which covers TLS and SSLv2
  ClientHellos and nearly every binary service probe, nmap's included
- a request line ending in CRLF, `METHOD target HTTP/x.y` or the same with
  `RTSP/` or `SIP/`, which covers browsers, the HTTP/2 preface, and nmap's
  HTTP, RTSP and SIP probes
- an SSH version line with nothing after it
- nmap's `HELP\r\n`

The reply is `scrip: refused <kind> probe; prepend a line to paste it anyway`,
and the log line names the kind and the source, never the bytes. Every rule
reads only the first line, so any line in front of the body, even an empty
one, gets it through. The binary rule allows the controls that ANSI color,
terminfo resets, terminal titles, overstrike and progress bars use, and it
does not check UTF-8, so Latin-1 text passes. It does refuse most binary
files, such as gzip or ELF, along with UTF-16 text, NUL-separated output
like `git status -z`, and IRC logs that keep mIRC color codes in the first
line. Raw reads serve `text/plain; charset=utf-8` anyway, and the HTTP path
takes all of these. The request-line rule wants CRLF because a terminal sends LF. A refusal adds no auto-ban strike, and there is no setting
for the check. The HTTP path has none of this: a POST body that looks like a
request is ordinary content there.

A TCP proxy in front of the port hides every client behind its own address.
With `tcp_proxy_protocol` on (it is off by default), a connection from a peer
in `trusted_proxies` has to start with a PROXY protocol header, and the
address in it is the source for everything after: ban, connection cap, rate
limit, paste cap and log line. `src/proxy_protocol.rs` parses it without I/O.
It takes the bytes read so far and answers with the header's length and
source, "need more", or invalid:

- Version 1 is one line of at most 107 bytes with CRLF. `TCP4` and `TCP6`
  need two addresses of that family and two decimal ports. After `UNKNOWN`
  the rest of the line is ignored.
- Version 2 is the 12-byte signature, the version and command byte, the
  family byte and a two-byte length, then that many bytes. A length over 512
  is refused from the length field alone. Extension fields inside the length
  are skipped. Version nibbles other than 2, commands other than `LOCAL` and
  `PROXY`, and family or protocol values the specification does not define
  are refused, as it requires.
- `LOCAL` (a health check of the proxy), `UNKNOWN`, and every family but TCP
  over IPv4 or IPv6 leave the peer as the source. The address is taken in
  canonical form, so a mapped address is IPv4, and a loopback address is
  loopback, with the exemptions loopback has.

The header is read at the start of the connection task, before the ban
check, while the global connection permit is already held. It has its own
limit: 5 seconds or `idle_timeout_secs`, whichever is shorter. A header that
does not arrive in time, stops half way or does not parse closes the
connection without a reply and logs a warning at most once in ten seconds; a
connection that closes before sending a byte is dropped quietly, as a plain
TCP health check does that. Bytes that arrive in the same read as the end of
the header are the start of the paste and go into the read loop ahead of the
socket. The size cap counts the paste without the header, and the total
deadline still counts from the accept. A peer outside `trusted_proxies` is
never parsed: a header it sends is the first line of its paste. With the
option off, no byte is read as a header.

Every address in `trusted_proxies` is believed about who the client is, so
the list should hold only the proxy. scrip cannot tell the proxy from a relay
on a listed address that writes no header, such as sslh, stunnel, a Tor onion
service or an SSH tunnel; a client behind one writes a header of its own and
chooses its address, and whose network gets banned. The option is for hosts
where everything that can reach the TCP port from a listed address writes the
header. With the default list, that is everything on the host.

## Storage

SQLite in WAL mode, `synchronous=FULL`, `auto_vacuum=INCREMENTAL`,
`secure_delete=ON`, through rusqlite with the bundled feature so there is no
system SQLite dependency.

FULL fsyncs each paste before the server returns its URL. Under NORMAL, a
commit is not fsynced until the next checkpoint, so a power cut could lose
pastes whose URLs have already been returned. The TCP protocol has no way to
notify those clients afterwards. Each paste costs one fsync, with a default
limit of six pastes per minute per source.

```sql
CREATE TABLE paste (
  slug       TEXT    PRIMARY KEY,
  body       BLOB    NOT NULL,
  size       INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  source_ip  TEXT,
  source_key TEXT,             -- the /32 or /64 source_ip keys as
  burn       INTEGER NOT NULL DEFAULT 0,
  delete_token_hash BLOB,      -- SHA-256 of the token handed to the uploader
  ended      INTEGER NOT NULL DEFAULT 0, -- 0 EOF, 1 idle timeout, 2 total deadline
  lang       TEXT              -- a name from src/lang.rs, NULL without a hint
) STRICT;

CREATE TABLE ban (
  cidr   TEXT PRIMARY KEY,
  reason TEXT,
  until  INTEGER          -- NULL = permanent
) STRICT;
```

The PRIMARY KEY prevents duplicate slugs. An INSERT conflict regenerates the
slug once; a second conflict fails the upload. This avoids fiche's
generate-retry-mkdir loop, which contained a use-after-free bug. The slug
space has 36^8 possible values.

When the quota is full, expired rows are evicted first regardless of age,
followed by live pastes older than half their retention period. Newer live
pastes are protected from eviction, so filling the quota cannot delete them.
An upload is refused if it could not fit in an empty store or if eligible
evictions cannot free enough space.

The same protection lets a few sources fill the store on purpose. The
per-source cap counts pastes, not bytes, so
`quota_bytes / (max_pastes_per_source × max_paste_bytes)` sources can fill it
between them. With the defaults that is 21 IPv4 addresses, which may share a
/24, or 3 IPv6 /48s, since a /48 may hold 8× the per-/64 cap. Each gets there
in about 16 minutes inside the rate limit, so no auto-ban fires, and uploads
are refused until those pastes pass half their retention (15 days by default)
or an operator removes them with `scrip ban add --purge`.

Every paste gets `expires_at = created_at + retention`, 30 days by default. The
reaper deletes expired rows on an interval and runs `PRAGMA incremental_vacuum`
after a large delete. The read path filters on `expires_at` too, so nothing is
served in the window between expiry and the next sweep.

## Slugs

Eight characters from `a-z0-9`, drawn from the OS CSPRNG through `getrandom`,
rejection sampled so the modulo does not bias the distribution. That is 36^8,
about 2.8e12 keys.

Production uses the OS RNG without a seed or process-global RNG state. Tests
that need deterministic slugs inject a generator to force collisions.

## Limits

- A global connection semaphore across both listeners, 1024 permits by default.
- A per source token bucket for paste creation, held in memory, idle buckets
  evicted on a timer.
- A separate token bucket for reads allows a higher rate than uploads. It
  limits slug probing without making browsing consume upload tokens.
- A per source concurrent connection cap, 12 by default, drawn from one
  counter shared by TCP and HTTP. The allowance covers a viewer page and its
  subresources, including browsers that open up to six connections per host.

The source key is the address for IPv4 and the /64 for IPv6, never the /128. A
residential IPv6 customer holds 2^64 addresses, so per-address limiting on IPv6
is ineffective. IPv6 sources also share a budget per /48 at
`AGGREGATE_FACTOR` (8) times the per-/64 allowance, for rate, burst, live paste
count, and auto-ban threshold. A routed /48 contains 65,536 /64s, which would
each receive a separate allowance without the aggregate limit.

For TCP, the source is the peer, or with `tcp_proxy_protocol` the address in
the PROXY protocol header from a trusted peer (see "Wire protocol"). For
HTTP, the source is `client_ip`. It reads `X-Forwarded-For` only when the
peer lies in a network listed in `trusted_proxies` (by default `127.0.0.0/8`
and `::1/128`), and then walks the entries from the right: the last header line
first, and the last entry of a line first. Every entry inside a trusted network
that is not loopback is a proxy hop and is passed over; the first entry that
is loopback or outside them is the client, and nothing to its left is read. A
loopback entry ends the walk whatever the list says: it only shows that
something on the host reached the proxy, and a relay such as sslh or stunnel
writes no entry of its own, so walking past it would believe its client. Such
clients share one loopback source, as they did before the list existed. An
entry that does not parse, a walk past 32 entries, a header of nothing but
trusted hops that are not loopback, or no header gives the peer. Peer,
entries and networks are compared in canonical form, so an IPv4-mapped address
matches IPv4 networks. The config refuses a /0 in either family, since it
would let every client name its own address.

A source that still resolves to loopback is the proxy itself (or
a local client) and is exempt from the connection cap, and is never a ban
target: a missing forwarded header would otherwise cap the whole site at one
source's budget, or ban the proxy on its own behalf. Its strikes are still
recorded, so a misconfigured proxy is visible in the journal and in the
`offense` table. No automatic ban covers a trusted proxy on any other address
either: no ban row is written for a network, /32, /64 or /48, that shares an
address with `trusted_proxies`, and a /64 is not promoted to a /48 that holds
one. The strike is still recorded. The connection cap still applies to such a
proxy: if it sends no forwarded header, its own address is the source.

## Banlist

Rows live in the `ban` table and are matched by CIDR containment, checked at
accept time before a single byte is read from the client. The one exception
is a PROXY protocol header from a trusted peer, which is read first because
the ban applies to the address in it. A linear scan is fine
to about 10k rows; a prefix trie is the upgrade past that. The daemon re-reads
the table every `ban_reload_secs`, so bans apply without a restart.

`scrip ban export` emits the list as nftables set elements, which pushes
enforcement into the kernel and off the accept path.

## Listeners

`listen_tcp` and `listen_http` are lists of socket addresses. IPv4 and IPv6 use
separate sockets, with `IPV6_V6ONLY` set on each IPv6 socket for portability.
HTTP binds loopback by default, since the reverse proxy handles TLS and the
public interface.

## HTTP surface

```
GET  /              landing page
GET  /<slug>        viewer shell, text/html; for a burn paste a copy that
                    waits for a click and fetches nothing
GET  /raw/<slug>    text/plain; charset=utf-8, plus X-Scrip-Expires with the
                    expiry in Unix seconds, X-Scrip-Burn: 1 on the read that
                    deletes a burn paste, X-Scrip-Incomplete: idle or
                    deadline when a timeout ended the TCP upload, and
                    X-Scrip-Lang with the language the uploader named; HEAD
                    sends none of them
POST /raw/<slug>    the same as GET; the button of a burn paste sends it
POST /              body is the paste, or the file of a multipart/form-data
                    upload. ?lang=, else X-Filename, else the filename of
                    the part names the language; a ?lang= that is not a
                    listed name is a 400. Returns the URL and
                    X-Delete-Token. When Accept names application/json, it
                    returns status 200, Content-Type: application/json,
                    Cache-Control: no-store and one line:
                    {"url":...,"raw_url":...,"delete_token":...,"expires_at":...}
                    with expires_at in Unix seconds; errors stay plain text
POST /form          the paste form of the landing page, with web_form on: a
                    303 to the new paste. With web_form off, a 404 like any
                    path the router does not know
DELETE /<slug>      X-Delete-Token authorizes; a wrong token is a 404
GET  /assets/*      embedded static files, ban-checked but not rate-limited
GET  /assets/scrip  the command line client, text/plain; charset=utf-8, with
                    base_url as its default server when base_url allows it
GET  /healthz       200, no body
```

Slug path parameters are checked against `^[a-z0-9]{1,16}$`, or exactly the
26-character encryption token, before anything touches the store. Everything
else is a 404. The stored id of an encrypted row is 64 hex characters, longer
than either, so ciphertext can never be addressed by its id from a URL.

A `POST /` whose `Content-Type` is `multipart/form-data`, in any letter case,
is what `curl -F file=@x` sends, and scrip stores the data of its one part. The
parser in `src/multipart.rs` is strict about the envelope: the body starts
with the boundary, every envelope line ends in CRLF, the boundary is 1 to 70 of
the characters RFC 2046 allows, and the part carries `Content-Disposition:
form-data`. After the closing boundary only a CRLF may follow. It refuses a
second part, part headers over 1 KiB, and a `Content-Transfer-Encoding` other
than `binary`, `8bit` or `7bit`. Other part headers are ignored. A refusal is a
400 with one line naming the fault, and nothing is stored. The request body may
run 4096 bytes past `max_paste_bytes` to leave room for the envelope, but the
paste itself, raw body or file, is held to `max_paste_bytes` and is a 413 above
it. A declared `Content-Length` past the request limit is a 413 before any of
the body is read. The body is read frame by frame into one buffer, and each
frame is checked against the request limit and then charged to the same
`max_inflight_bytes` budget as the TCP door. A frame that does not fit is a 503
with `busy, try again` and stores nothing. The declared length is never
charged, only the bytes that arrive, and the file part of a form is cut out of
that buffer without a copy. Every other content type is stored as received, including
`application/x-www-form-urlencoded`, because `curl --data-binary @file` sends
that type too.

`POST /form` takes the paste form that the landing page shows with
`web_form` on. With it off, the landing page has no form, and the handler
answers 404 before it looks at the request, with the same empty body as a
path the router does not know. With it on, the checks run in this order: the
ban list, the rate limit with its auto-ban strikes, the `Origin` header, the
body, the size cap, and then the store with its per-source cap and quota.
Bans and rate limits come first, as on `POST /`, so a refused client never
gets as far as the body. The body goes through the same charged reader as on
`POST /`, with a limit of 3 × `max_paste_bytes` + 4096, since a browser may
send every byte of the text as `%XX`. `Config::validate` refuses a
`max_inflight_bytes` below that limit while the form is on, so one form post
at the size cap always fits the budget. The body is parsed as
`application/x-www-form-urlencoded` with the fields `text`, `ttl` and
`burn`, and other fields are ignored. Browsers send the line ends of a
textarea as CRLF, so CRLF in `text` becomes LF, and `max_paste_bytes`
applies to the result. `ttl` and `burn` take the values of the query string
of `POST /`. A stored paste gets a `303 See Other` to its viewer URL. It has a
delete token like every paste, but a redirect has no place to hand the token
over, so such a paste goes when it expires or when the admin runs `scrip rm`.
`GET`, `HEAD` and `DELETE /form` still reach the viewer and the delete
handler with `form` as the slug, as before the route existed.

The `Origin` check is what keeps other sites from using the form. A form post
carries nothing that another site could not send as well, so without the check
any page could have its visitors' browsers paste into the instance, each post
from the visitor's address and charged to the visitor's rate limit and ban
record. A browser puts `Origin` on every POST, and a page cannot change it.
The check wants exactly one `Origin` header whose scheme, host and port are
those of `base_url`. Scheme and host are compared in lower case, and a missing
port counts as the default of the scheme. A missing header and `Origin: null`
are refused with a 403 and a line that names the origin to post from. A client
outside a browser can send any `Origin` it likes, but it could post to
`POST /` just as well, so the check costs it nothing and gives it nothing.

A browser posts a form with `Origin: null` when the page that holds the form
has `Referrer-Policy: no-referrer`, the policy of every other response. So
while `web_form` is on, the landing page's own response carries
`Referrer-Policy: same-origin`, as a header and not as a `<meta>` tag, and the
form post carries the real origin. The browser also sends
`Referer: <base_url>/` with every request the page makes to scrip, the form
post, the stylesheet and the script among them, and a proxy in front of scrip
may log it. It sends nothing to other hosts. The landing page's address holds
no key. The answer of `POST /form`, the paste pages, `/raw` and every other
response keep `no-referrer`, and so do the 503 and 504 that the middleware
sends for `GET /`. With `web_form` off, the landing page keeps `no-referrer`
too.

An upload names the language of its paste in one of three ways, and the first
that gives a name wins: `?lang=`, the `X-Filename` header, then the filename of
the multipart part. `src/lang.rs` holds the names, the picker's list plus
`plain`. A `?lang=` outside the list is a 400 with a fixed line that does not
repeat the value. A filename gives a name only by its extension, the part
after the last dot in lower case, when that is 1 to 12 characters of `a-z0-9`
and in a table of the download extensions and a few second spellings, or when
the whole name is `Makefile`. A filename over 255 bytes, not UTF-8, or with a
control character, U+2028 or U+2029 anywhere gives nothing. No filename is an
error, and none is stored, logged or sent back. The row keeps only the name,
and both read paths look it up in the list again, so `X-Scrip-Lang` carries a
listed name or nothing. The TCP door reads no hint. The viewer sends the
worker the reader's `?lang=`, else the stored name, else nothing, and then the
worker guesses. The picker shows the last `language-` class on the paste that
it offers, so `?lang=js` shows javascript.

`client/scrip`, the command line client, is a POSIX `sh` script that needs
curl, and age for encrypted pastes. It is compiled in and served at
`/assets/scrip`. The server writes its `base_url` between the quotes of
the script's `default_url=''` line only when `base_url` matches
`^https?://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~/-]*)?$`,
the check behind `tcp_delete_hint`, because nothing that could end a
single-quoted shell word gets through it. Otherwise the line stays empty and
the user sets `SCRIP_URL`, which the script checks against the same pattern.
A paste asks for the JSON reply, and one `sed` expression takes it apart: the
keys in the order the server writes them, each value held to the characters
it can contain, a token of 32 hex digits and an expiry of at most 12 digits.
A reply of any other shape is an error, and the token file stays as it was.
Values from the server are printed or written to that file, never run and
never used to build a path. The file is rewritten through a temporary file in
the same folder and a rename, under `umask 077` and a `mkdir` lock, so two
runs that finish together keep both lines. Tokens, links and replies reach
other programs only through here-documents, and the delete is a curl config
read from standard input (`-K -`). Every local user can read the arguments of
a running program, and some shells run `printf` as a program of its own.

A burn paste is deleted by its first read. GET and POST of `/raw/<slug>`
both claim it in one SQL statement, so of two readers at the same moment one
gets the paste with `X-Scrip-Burn: 1` and the other a 404. HEAD only says
whether it exists. `GET /<slug>` of a burn paste reads nothing: it serves a
second copy of the shell, built once, with `data-burn` on the body and, in
place of `loading…`, the warning, a button that view.js shows and a
`<noscript>` form that posts to `/raw/<slug>`. The slug, checked like every
slug, is the only value written into that page per request. Opening the
page, a link preview of it and any HEAD request consume nothing. Only a read
of `/raw/<slug>` deletes the paste: the button's POST, or any GET or POST
such as one from curl.

`scrip -e`, `-r` and `-p` encrypt end to end, and `scrip get` decrypts. age
does all of the cryptography: the script has none of its own and no
fallback. Each of the three options, which exclude each other, encrypts in
ASCII armour and pastes the armour like any other paste. `-e` makes a new key
with `age-keygen`, gets its recipient from `age-keygen -y` and encrypts to
it. The link it prints carries the secret key after `#`, which browsers and
curl keep to themselves, so the server stores ciphertext and never sees the
key. `-r` takes a value that starts with `age1` or `ssh-` as a key and
anything else as a file in the format of `age -R`, and stops before it picks
a server if a file cannot be read. It writes the keys, and the files as they
are, into one recipients file in the work folder and passes that to `age -R`:
the shell has no arrays, and an ssh key holds blanks. age skips the key types
it cannot use, and what it says about the keys goes to stderr unchanged.
`-p` leaves the passphrase to `age -p`, which asks on `/dev/tty`. No option,
argument or variable takes a passphrase, and scrip never reads one. Before
it starts age, it checks that `/dev/tty` opens, and if it does not, stops
with a message that names the missing terminal. The links of `-r` and `-p`
hold no key.

`scrip get` cuts the fragment off first and checks the rest of the link
against the `SCRIP_URL` pattern and the slug pattern above. A fragment that
starts with `AGE-SECRET-KEY-` in any letter case claims a key. If it is not a
key in the exact shape that `age-keygen` writes, scrip stops before the
request, so a burn paste whose link was cut short in a chat stays on the
server. A file of `-i` that cannot be read stops it there too. Otherwise it
fetches `/raw/<slug>` with a curl config on standard input. The config caps
the body at 64 MiB. Before 8.4.0, curl applies that cap only when the server
sends the size first, as scrip does. A body whose first line is not exactly
`-----BEGIN AGE ENCRYPTED FILE-----` byte for byte is printed as it is,
without age, if the link holds no key and there is no `-i`. Otherwise scrip
prints nothing and stops. A server that never saw the key cannot make armour
that decrypts with it, but it can send plaintext, which the reader would take
for the encrypted paste. For `-i`, this only stops plaintext: age does not
sign, and anyone who has the public key, the server too, can make armour
for the key of `-i`. Armour goes to `age -d`, with the key of the link on
standard input as `-i -` and each file of `-i` as an argument, since a path
is no secret. A path that starts with `-` goes as `./` and the path, since
age reads `-i -` from standard input. With neither a key nor `-i`, the second
line of the armour tells the kind of paste. The format allows a passphrase
only as the first and only stanza, so the second line of a passphrase paste
starts with `YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IHNjcnlwdC`, the base64 of
`age-encryption.org/v1`, a line break and `-> scrypt`. scrip compares that
prefix and decodes nothing. Trying `age -d` with and without identities
would leave only age's error text to tell the cases apart, and that text
changes between versions. A passphrase paste goes to `age -d` after the same
`/dev/tty` check, and age asks. Any other paste gets `~/.ssh/id_ed25519` and
`~/.ssh/id_rsa`, those that exist, as `-i`. If neither exists, scrip stops
with a message that names `-i`, and if age fails with them, the message names
the files it tried. age writes the plaintext straight to stdout. When age
fails, scrip passes on the first line of its stderr that starts with
`age: error:`: age 1.4 can warn before that line, and ends every error with
one that asks for a report. If a signal stops age, most often SIGPIPE when
the reader stops early, scrip exits with age's status and no error line, the
same way a plain paste ends.

The key is never an argument or in the environment, and scrip writes it to
no file of its own. A variable that comes in from the environment keeps its
export flag when the script assigns to it, so the script starts by unsetting
every variable it uses for a key, a delete token, a slug, a link or a reply.
Each run works in its own folder, `run.<host>.<pid>` in the state folder,
made with a `mkdir` that fails if the name exists and removed on every exit.
TMPDIR points into it, so that a shell that keeps here-documents in files
(mksh, ksh, bash before 5.1) keeps them there. A run killed with SIGKILL
leaves its folder behind, and the next `-e`, `-r`, `-p` or `get` on the same
host removes the folders of that host's runs whose process is gone. The host
is in the name because several hosts can share a home, and a process ID means
nothing on another host. The server deletes a burn paste when it is read, so
unless age decrypts it in full, scrip copies its armour to `kept/<slug>.age`
in the state folder, mode 600, before the folder goes.

This origin serves anonymous hostile content, so the viewer is built defensively:

- `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'`
  on every HTML response
- `Content-Security-Policy: default-src 'none'; script-src 'self'` on the
  highlight worker, `/assets/<tag>/hlworker.js`, and on no other file. A
  browser holds a worker to the policy sent with the worker's own file, not
  to the page's. This one lets the worker load highlight.js and its grammars
  from this origin and nothing else: no `eval`, no `data:` scripts, no
  `fetch`
- `Permissions-Policy: camera=(), microphone=(), geolocation=()` on every HTML
  response, since the viewer uses none of them
- `Referrer-Policy: no-referrer` on every response: under `encrypt_at_rest` the
  URL path is the decryption key, and a default policy would hand it to every
  host a paste links out to. The one exception is the landing page while
  `web_form` is on, which sends `same-origin` so that the browser posts the
  form with its real `Origin` (see the `POST /form` paragraph above)
- `X-Content-Type-Options: nosniff` on every response, no exceptions
- raw responses are always `text/plain; charset=utf-8`
- the page sends paste text to the highlight worker as a string. It writes
  the markup the worker sends back with `innerHTML`, its only use of
  `innerHTML`, and only after `safeMarkup` has found nothing in it but
  `span` tags with a class, closing `span` tags, the five character
  references highlight.js writes, and text without `<` or `&`. Markup that
  fails the check is never written; the paste shows as plain rows instead.
  Plain rows, ANSI colours and all other paste text go in through
  `textContent`. The page terminates a worker whose pass takes longer than
  2 seconds.
- the rows built from that markup have a budget. A span that runs over
  several lines is opened again at the start of each row and closed at its
  end, and some grammars nest spans as deep as the paste goes, such as
  nested comments in Rust and template strings in JavaScript. The tags the
  rows add this way may come to the length of the markup plus 64 KiB. Past
  that, `lineMarkup` gives up before the page writes any row, and the paste
  shows as plain rows with `highlighting off, nested too deeply` in the
  status bar. A refusal, or a throw while the rows are built, ends the job,
  so a change of selection does not start the build again.

highlight.js and its themes are embedded in the binary with `include_str!`, so
the viewer pulls nothing from a CDN and the CSP can stay this tight.

A paste with ANSI escape sequences is shown in colour. `assets/ansi.js` reads
the paste in one pass and knows nothing of the page. SGR sequences set
foreground, background, bold, dim, italic, underline and inverse. Every other
escape sequence is removed and changes nothing: the rest of CSI, OSC and the
other strings (DCS, SOS, PM, APC) up to BEL or ST, and ESC with one character
after any intermediate characters, such as the `(` of `ESC ( B`. A sequence
that never ends is cut at 256 characters or at the line break. The parser
returns the text without its sequences, and the same text as runs of one style
each, never more runs than sequences plus lines.

view.js builds one `.line` per line and one span per run with `createElement`
and `textContent`. A row leaves out every carriage return, and a row that is
then empty or holds only form feeds ends in a newline, so it keeps the height
of a line. The 16 base colours are classes in `view.css`, one palette for the
light themes and one for the dark, and the backgrounds have colours of their
own. A background also sets the colour of the text on it, white or black,
whichever reads better, and black or white text on a background is drawn in
pure black or white. Grey text on black keeps its grey, which reads there.
`tests/js/palette.test.js` checks the contrast in every theme. The rest of
the 256-colour table and true colour are set through
`element.style` from three integers the parser computed; the CSP allows that,
while it forbids a `style` attribute in markup.
No text from a paste becomes part of a class name or a colour. Colours are
drawn only under the highlighting limits and up to 50,000 runs; past either,
the text shows without its sequences, the way any large paste does. Rendering
on the server is still not done: the server neither highlights nor colours,
and `/raw` keeps the exact bytes, sequences included.

The colours come from the paste, so a paste can draw text in the colour of its
background, such as black on black or the exact background of a theme, and
the reader does not see it. Copy therefore switches to plain text before it
writes to the clipboard. Plain text takes its colours from the theme and the
highlighter and none from the paste, so everything copy puts on the clipboard
is on the page to read, also when the write fails.

On the page of a burn paste, view.js fetches nothing until the button is
clicked, and the bar and the keyboard shortcuts stay off until the paste is
shown. The raw link and `r` never work there: before the read they would use
the paste up, and after it `/raw` has nothing left to give. The click sends
`POST /raw/<slug>` with `fetch`, and the same code as for any paste shows
the answer, ANSI colours included. When the response carries
`X-Scrip-Burn: 1`, the notice above the paste says that it is gone from the
server and that a reload shows nothing, and the status bar leaves out the
expiry. On a 404 from that POST, the error text adds that the paste may have
been read already.

One constraint for the future: if this origin ever gains cookies or auth,
pastes have to move to a separate origin first.

## Operations

- SIGTERM stops the accept loops, drains in-flight connections against a 10
  second deadline, and exits 0.
- Any startup failure, whether bind, config, or DB open, exits nonzero so
  `Restart=on-failure` fires.
- No privilege dropping in process. `User=` in the systemd unit does it, the
  kernel drops before exec, and a failure there is a hard unit failure.
- `tracing` writes one line per event to stdout for journald.

`deploy/` ships the hardened unit and an nftables sample where the per source
connection cap is ordered before the accept rule.

## Dependencies

axum, tokio, rusqlite (bundled), ipnet, serde and toml, tracing, clap,
getrandom. Anything beyond that needs a reason recorded in the commit that adds
it.

## Tests

| layer | what it covers |
| --- | --- |
| unit | slug charset and length, token bucket arithmetic, CIDR matching, config precedence, ban expiry, scanner probe classification |
| property (proptest) | any chunking reassembles byte-identical, a file without CRLF and its boundary in it leaves a multipart upload byte-identical, slug distribution passes chi-square, the bucket never exceeds burst or goes negative, CIDR containment agrees with a reference implementation, a leading line always disarms the probe check |
| integration | store against a temp DB: concurrent inserts on the PRIMARY KEY, quota refusal at the boundary, the reaper deleting exactly the expired rows |
| API contract | the router on an ephemeral port: status codes, content types, CSP and nosniff on every response, the slug gate, 413 on oversize bodies |
| client | `client/scrip` run with `sh` against the router and a fake server: pastes, `ttl` and burn, token file modes and expiry, deletes, error replies, replies with shell syntax in every value, no token or key in the arguments of any program, no delete token or link in the environment of any program, the 64 MiB cap of `get`, plaintext for a link with a key or for `-i`, damaged keys in links, usage errors such as two of `-e`, `-r` and `-p`, files of `-r` and `-i` that cannot be read, refused before any request; with `age` on the PATH, else skipped with a message: encrypted round trips, `-r` to age keys and to files of them, `get -i`, wrong keys and key files that do not fit, kept burn pastes, a reader that stops early, a hostile server on `get`, no key in any request or in the environment of any program, no secret key or passphrase on any command line, and nothing left behind, also after SIGKILL; with `ssh-keygen` as well: `-r` to ssh keys and to files of them, `get` with `-i` and with the keys in `~/.ssh`; with the `script` and `setsid` of util-linux as well: `-p` and passphrase pastes on a pseudo-terminal, a wrong passphrase, and without a terminal, the error before any request and a kept burn paste |
| end-to-end | the release binary as a child process, driven over real sockets, including misbehaving clients, SIGTERM mid-connection, and every startup failure mode |
| security | traversal and injection slugs, ban enforcement timing, rate limits per /32 and per /64, slowloris, an assertion that paste bytes never reach a `text/html` body, and that opening a burn paste's page never reads it |
| fuzz | cargo-fuzz over the read loop, slug routing, the TOML loader, duration parsing, X-Forwarded-For, the PROXY protocol parser, and the multipart parser |
| load | the release binary under 500 concurrent pastes and 1000 HTTP reads, asserting p99 and RSS |
| soak | ten minutes of mixed load, asserting no fd or RSS growth and a clean SIGTERM |

Load and soak thresholds live in `thresholds.toml`. Review threshold changes
alongside performance results. Commit a regression test for each fuzz crash
before merging the fix.

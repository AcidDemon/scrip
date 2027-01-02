<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/img/logo-dark.png">
    <img alt="scrip" src="docs/img/logo-light.png" width="520">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/AcidDemon/scrip/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/AcidDemon/scrip/ci.yml?branch=main&style=flat-square&label=ci&color=1f9e8f"></a>
  <a href="LICENSE"><img alt="MIT licensed" src="https://img.shields.io/badge/license-MIT-1f9e8f?style=flat-square"></a>
  <img alt="Rust 1.89+" src="https://img.shields.io/badge/rust-1.89%2B-1f9e8f?style=flat-square">
  <img alt="SQLite storage" src="https://img.shields.io/badge/storage-SQLite-1f9e8f?style=flat-square">
  <img alt="beta" src="https://img.shields.io/badge/status-beta-1f9e8f?style=flat-square">
</p>

<p align="center">
  <img alt="pasting to scrip from a terminal" src="docs/img/demo.gif" width="820">
</p>

Pipe anything into a TCP port, get a link back, open the link in a browser and
read it with syntax highlighting. scrip is a self-hosted pastebin you drive
from the shell. One static binary, one SQLite file, one config file.

It replaces [fiche](https://github.com/solusipse/fiche), which generated
guessable slugs from a time-seeded PRNG and put no bound on concurrent
connections. scrip draws slugs from the OS CSPRNG and caps connections, paste
size, and total storage.

## Try it

```sh
cargo build --release
./target/release/scrip run
```

With no config file, scrip takes pastes on `:9999`, serves HTTP on
`127.0.0.1:8080`, and hands out `http://localhost:8080/<slug>` links.

```sh
echo hello | nc -N localhost 9999
```

## Paste

```sh
cat main.rs        | nc -N paste.example.com 9999
git log --oneline  | nc -N paste.example.com 9999
journalctl -n 200  | nc -N paste.example.com 9999
```

Netcat has to close its write side when stdin runs out. OpenBSD netcat wants
`-N`, GNU netcat wants `-q1`, busybox already does it. If it does not, scrip
waits for 5 seconds of silence, its idle timeout, and stores what arrived by
then. A build that goes quiet for 5 seconds ends the same way, and an upload
still going after 30 seconds is cut off there. The reply is the same URL in
each case, but the viewer shows a notice above such a paste, `/raw` sends
`X-Scrip-Incomplete: idle` or `deadline`, and the log line names the timeout.
scrip cannot tell a paused sender from a netcat without `-N`, so the notice
only says the paste may be incomplete. Worth an alias:

```sh
scrip() { nc -N paste.example.com 9999; }
```

There is no netcat on the box, or the network only lets HTTPS out:

```sh
curl --data-binary @main.rs https://paste.example.com/
```

`curl -F file=@main.rs https://paste.example.com/` works as well. scrip stores
the file, not the form curl wraps around it. One file per upload.

To get the URL, the delete token and the expiry together, ask for JSON:

```sh
curl -H 'Accept: application/json' --data-binary @main.rs https://paste.example.com/
```

```json
{"url":"https://paste.example.com/abcd1234","raw_url":"https://paste.example.com/raw/abcd1234","delete_token":"0123456789abcdef0123456789abcdef","expires_at":1798761600}
```

The reply is one line ending in a newline, and `expires_at` is in Unix seconds.
`X-Delete-Token` is still sent, and errors are still plain text. Any other
`Accept` value, including curl's default `*/*`, gets the plain URL.

By default, both write paths return the same thing, a URL on stdout.

The TCP port refuses what port scanners send to identify a service: a first
line with control bytes text does not use (TLS and binary protocol probes, but
also most binary files and UTF-16 text), an HTTP, RTSP or SIP request line
ending in CRLF, a lone SSH version line, and nmap's `HELP` probe. Those get a
`scrip: refused ... probe` line back and nothing is stored. A body of nothing
but whitespace is dropped without a reply. To paste one of these on purpose,
put any line in front of it, or upload it with curl as above.

## Read

`https://paste.example.com/<slug>` is the viewer. It highlights the paste in
the language that `?lang=rust` in the link names, else in the one the
uploader named (see [Per-paste options](#per-paste-options)), else in the one
it detects from the first 4 KiB of the paste. The picker in the status bar
changes it.
Logs are the exception: `?lang=log` covers journalctl, syslog and the usual
bracketed-level formats, but it never wins detection on its own, because a log
grammar matches a little of almost any text.
Highlighting runs in a worker, so a slow grammar cannot freeze the tab. A
paste that takes longer than 2 seconds to highlight shows as plain text, and
the status bar says so.
`https://paste.example.com/raw/<slug>` serves the exact bytes as `text/plain`,
which is what you want for `curl` and `wget`. The `X-Scrip-Expires` header
holds the paste's expiry in Unix seconds, and the read that deletes a burn
paste also sends `X-Scrip-Burn: 1`. `X-Scrip-Lang` names the language the
uploader gave, if any.

Click a line number to link to that line, shift-click a second to select a
range: the URL becomes `#L7-L9` and opens scrolled there. The bar also carries
soft wrap, line numbers, raw, download, copy, and seven themes. Keys: `y` copy,
`r` raw, `d` download, `w` wrap, `l` line numbers.

Line numbers count line feeds, as `sed -n` and `grep -n` do on the raw paste.
The page leaves carriage returns out, while copy, raw and download keep them.

A paste with ANSI escape sequences, such as the colour codes that `cargo`,
`ls --color=always` and many test runners print, opens in colour with
highlighting off. The colours button in the bar, or `c`, switches to plain
text, highlighted like any other paste. The sequences never show: copy gives
the text without them, while raw and download keep the exact bytes. Copy
switches to plain text before it copies, so a paste cannot hide part of what
you copy by drawing it in the colour of its background. Cursor
movement, window titles and other sequences that set no colour are removed and
do nothing, so a progress bar that redraws its line shows every step side by
side. Colours stop where highlighting does, past 128 Ki characters or 20,000
lines, and when a paste would need more than 50,000 spans, one per stretch of
one style on a line. The status bar then says colours are off, and the text
shows without its escape sequences.

<p align="center">
  <img alt="the viewer page showing highlighted Rust" src="docs/img/viewer.png" width="820">
</p>

Pastes expire after 30 days by default. The viewer's status bar shows how long
a paste has left, rounded down, as in `expires in 29 d`. When the store is
full, scrip may delete pastes older than half the retention before they expire.

## Per-paste options

HTTP uploads accept options in the query string, and the language also from a
header or the name of the uploaded file. TCP uploads use the defaults: the
protocol has no options, so text that looks like one is paste content like the
rest.

```sh
curl --data-binary @debug.log 'https://paste.example.com/?ttl=2h'
curl --data-binary @secret.txt 'https://paste.example.com/?burn=1'
```

`ttl` shortens a paste's life below the configured retention. It takes plain
seconds or an `s`, `m`, `h`, `d` suffix, clamped between one minute and
`retention_days`.

`burn=1` makes the paste self-destruct on its first raw read. Opening the
viewer link reads nothing, so a chat client's link preview or a mail scanner
cannot use up that read. The page shows a warning and a button labelled
"Show it once". The button reads the paste with a POST, which crawlers and
mail scanners that follow links never send, and the viewer shows it like any
other paste, with highlighting, line numbers, copy and download. A notice
above it says that the paste is now gone from the server, so copy or
download what you need before you leave: a reload shows nothing. The bar
leaves out raw on a burn paste, and `r` does nothing there. Without
JavaScript the button posts a form and the browser shows the bare text.
Share the viewer link, not the raw one: any GET of `/raw/<slug>` eats the
paste, mail scanners included.

```sh
curl --data-binary @main.rs 'https://paste.example.com/?lang=rust'
curl --data-binary @main.rs -H 'X-Filename: main.rs' https://paste.example.com/
curl -F file=@main.rs https://paste.example.com/
```

`lang` names the language of the paste: one of the names in the viewer's
picker, or `plain` for none. Those are bash, c, cpp, csharp, css, diff, go,
graphql, java, javascript, json, kotlin, less, log, lua, makefile, markdown,
nix, objectivec, perl, php, python, r, ruby, rust, scss, shell, sql, swift,
toml, typescript, vbnet, wasm, xml and yaml, in lower case. Anything else is a
400. Without `lang`, the server takes the language from the extension in the
`X-Filename` header, or else from the extension of the file that `curl -F`
sends. Each language's usual extension works, such as `.rs`, `.py`, `.sh`,
`.yml` or `.h`, and so does a file named `Makefile`; the table is in
`src/lang.rs`. A name it does not know, such as `notes.txt`, gives no language
and is not an error. The server keeps only the language, never the filename.
The viewer highlights the paste in that language unless its link has a `?lang=`
of its own, and the picker can still change it.

Every curl paste answers with an `X-Delete-Token` header, and presenting that
token deletes the paste:

```sh
curl -X DELETE -H "X-Delete-Token: <token>" https://paste.example.com/<slug>
```

The server stores only a hash of the token, which cannot authorize a delete.
TCP replies contain only the URL by default, so nc pastes cannot be deleted
this way; the admin command `scrip rm` still works.

With `tcp_delete_hint = true`, a TCP reply adds the delete command as a second
line:

```
https://paste.example.com/abcd1234
delete: curl -X DELETE -H 'X-Delete-Token: <token>' 'https://paste.example.com/abcd1234'
```

The first line is the bare URL as before. The instance has to switch this
setting on. Scripts that read the TCP reply as one line break when it is on,
and the TCP port is not encrypted, so anyone who can read the reply on the
wire can delete the paste. While the setting is on, `base_url` must be safe to
put in a single-quoted shell word: the host takes letters, digits, `.` and `-`,
the optional port takes digits, and the path takes letters, digits, `.`, `-`,
`_`, `~` and `/`. Startup refuses anything else.

## Web form

An instance can put a paste form on its landing page, for people without a
terminal at hand. It is off by default, and `web_form = true` turns it on. The
form has a text box, a choice of expiry, a burn box and a button. It posts to
`POST /form`, and scrip answers with a redirect to the new paste. Line ends
come back as LF, since browsers send the text with CRLF.

A form post passes the same checks as `POST /`: the ban list, the rate limit
and its auto-ban, the size cap, the per-source cap and the quota. The size cap
counts the text after CRLF has become LF. On top of that, the post must carry
an `Origin` header with the scheme, host and port of `base_url`, or it gets a
403. A missing `Origin` and `Origin: null` get the 403 too. The check stops
another site from having a visitor's browser post to your instance.

scrip sends `Referrer-Policy: no-referrer` on its responses, and under that
policy a browser posts a form with `Origin: null`. So while the form is on,
the landing page sends `Referrer-Policy: same-origin` instead, and it is the
only response that does. The browser then sends `Referer: <base_url>/` with
the requests it makes from that page, to scrip and to no other host, and a
proxy in front of scrip may write that header to its access log. The landing
page's address holds no key, and paste pages keep `no-referrer`.

A paste from the form has a delete token like any other, but nobody gets it,
because the reply is a redirect and the browser would have nowhere to keep
it. Such a paste stays until it expires, or until the admin removes it with
`scrip rm`.

With the form off, the landing page has no form and `POST /form` answers 404,
as for any path scrip does not serve.

## Command line client

scrip also serves a client: a POSIX shell script that needs curl, and age for
[encrypted pastes](#end-to-end-encrypted-pastes). It pastes, keeps the delete
token of each paste, and deletes the paste with it later. Each instance
serves a copy with its own address filled in:

```sh
curl -fsS --create-dirs -o ~/.local/bin/scrip https://paste.example.com/assets/scrip && chmod +x ~/.local/bin/scrip
```

With `-f`, curl saves no error page as the script, and `--create-dirs` makes
`~/.local/bin` if it is missing. On an instance whose `base_url` starts with
`http://`, anyone on the way can change the script, so read it before you run
it. The landing page says so next to the line.

```sh
scrip main.rs                                # paste a file, print the URL
journalctl -n 200 | scrip                    # paste standard input
scrip -t 2h -b secret.txt                    # ttl=2h and burn=1
scrip rm https://paste.example.com/abcd1234  # delete, by URL or slug
scrip -h                                     # usage
```

A paste prints the URL on stdout and nothing else. `-t` and `-b` are the
`ttl` and `burn=1` options above. The script asks for the JSON reply and
takes it only in the exact shape shown under [Paste](#paste). Any other reply
is an error: the script exits non-zero and saves nothing.

The tokens are kept in `$XDG_STATE_HOME/scrip/tokens`, or in
`~/.local/state/scrip/tokens` when `XDG_STATE_HOME` is unset, one line per
paste with the slug, the token and the expiry in Unix seconds. The folder is
mode 700 and the file 600. Each paste and each delete also drops the lines of
pastes that have expired. `scrip rm` looks the token up, sends the delete and
removes the line, also when the server answers that the paste is already
gone. The token reaches curl on standard input, never as an argument, so `ps`
does not show it.

`SCRIP_URL` overrides the server:

```sh
SCRIP_URL=https://paste.example.com scrip main.rs
```

It has to have the shape that `tcp_delete_hint` asks of `base_url`. An
instance whose `base_url` has another shape, or is left at the built-in
`http://localhost:8080`, serves the script without an address, and then
`SCRIP_URL` has to be set. The landing page shows the install line only for
a `base_url` of that shape.

`scrip rm` sends the token only to the server in use: the one in
`SCRIP_URL`, or else the address the instance filled in. Anyone can put your
slug behind a host of their own, so for a link to another server, `scrip rm`
prints one line that names both servers and sends nothing. If you made the
paste there, set `SCRIP_URL` to that server and run `scrip rm` again. For a
server with two addresses, give the bare slug: it always goes to the server
in use.

The client and the server binary are both called `scrip`, and whichever comes
first on the `PATH` runs. On the server host, install the client under
another name or run the admin commands by their full path. A shell function
named `scrip`, like the netcat alias under [Paste](#paste), hides the client
too.

## End-to-end encrypted pastes

`scrip -e`, `scrip -r` and `scrip -p` encrypt a paste with
[age](https://age-encryption.org) before it leaves the machine, and
`scrip get` prints a paste, decrypted:

```sh
scrip -e notes.txt                        # encrypt, paste, print the link with the key
scrip -r ~/.ssh/id_ed25519.pub notes.txt  # encrypt to the ssh key in that file
scrip -r age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p notes.txt
scrip -p notes.txt                        # encrypt with a passphrase, which age asks for
scrip -e -b -t 10m notes.txt              # -b and -t work with all three
scrip get < link.txt                      # read the link on standard input, print the paste
scrip get -i key.txt < link.txt           # decrypt with the private key in key.txt
```

The three options exclude each other. They differ in who can read the paste
and in what the link holds:

| command | who can read the paste | what the link holds |
| --- | --- | --- |
| `scrip -e` | anyone who has the whole link | the address of the paste, and the key after `#` |
| `scrip -r` | only whoever holds the private half of one of the keys, also when the link leaks. You cannot read it either, unless one of the keys is yours | the address of the paste, and no key |
| `scrip -p` | anyone who knows the passphrase. Whoever has the link has the ciphertext and can try passphrases against it without asking the server, so a weak passphrase can be guessed | the address of the paste, and no key |

For each paste, `-e` makes a new key with `age-keygen`, encrypts the paste to
it in the ASCII armour of age and pastes the armour. The link it prints ends
in `#` and the key, as in `https://paste.example.com/abcd1234#AGE-SECRET-KEY-1…`.
Browsers and curl do not send the part after `#` to the server, so the server
stores the armour and never sees the key. Links end up in chat logs, tickets,
browser history and its sync, and link previews, and whoever finds one there
can read the paste.

`-r` encrypts to the public keys of the readers. A `RECIPIENT` that starts
with `age1` or `ssh-` is a key: an age key, or an ssh key as a `.pub` file
holds it, quoted into one argument. Anything else is the name of a file with
one key a line, in the format of `age -R`, where a line that starts with `#`
is a comment. A `.pub` file is one, and so is a saved copy of
`https://github.com/<user>.keys`. Put `./` in front of a file whose name
starts with `age1` or `ssh-`. `-r` can come more than once. If scrip cannot
read a file, it stops before anything is pasted. age skips key types it
cannot use, such as ecdsa, and refuses to mix post-quantum age keys with
classic ones or with ssh keys. What age says about the keys goes to stderr
as it is. Every key in a file can read the paste. In a copy of
`github.com/<user>.keys`, that is each of the reader's devices with a key on
GitHub, old ones too. GitHub, and whoever holds that account name today,
decides what is in that file, and a name that was given up can belong to
someone else now. Fetch it over https yourself and look at it before you use
it. For a paste that matters, compare `ssh-keygen -lf FILE` with the reader
over another channel. Keep the checked copy and use it again, rather than
fetching it for each paste. A keys file can also name age plugins, and age
runs `age-plugin-NAME` from the PATH for them. age does not sign, so anyone
who has one of the keys, the server too, can make a paste that decrypts with
it, and a paste made with `-r` does not show who made it.

`-p` encrypts with a passphrase. age asks for it twice on the terminal, and
if you leave it empty, makes one up and shows it. scrip never sees the
passphrase, and no option, argument or environment variable takes one. A
paste from standard input works too, as in `journalctl -n 200 | scrip -p`:
the text comes through the pipe, and age asks on the terminal.

`scrip get` takes a link to the viewer or to `/raw/`, with or without a key,
or a bare slug on the server of `SCRIP_URL`. A full link names its own
server, and `SCRIP_URL` plays no part. A paste that is not in armour is
printed as it is, so `scrip get` reads plain pastes too. An encrypted paste
needs what it was made with:

- `-e`: the whole link, with the key.
- `-r`: the private half of one of the keys, in the file that `-i` names.
  That is an age key file as `age-keygen` writes it, or an ssh key such as
  `~/.ssh/id_ed25519`. Without `-i`, scrip tries `~/.ssh/id_ed25519` and
  `~/.ssh/id_rsa`, those of the two that exist. If neither exists, or the
  keys do not fit, the error says to name your key file with `-i`.
- `-p`: the passphrase. With no key in the link and no `-i`, scrip tells a
  passphrase paste by the start of its armour, and age asks for the
  passphrase on the terminal.

`-i` can come more than once. age gets all of the files, and the key in the
link if there is one.

`-p`, and `scrip get` of a passphrase paste, need a terminal, because age
asks for the passphrase there and nowhere else. In a cron job, a CI job or
anywhere else without one, scrip says so and stops. `-p` stops before
anything is pasted. `scrip get` can tell the kind of paste only once it has
fetched it, so a burn paste is used up by then, and scrip keeps its armour as
described below.

With a wrong key, a key file that does not fit or a wrong passphrase,
`scrip get` prints nothing on stdout, says what went wrong in one line on
stderr and exits non-zero. A link with a key, or `-i`, prints only an
encrypted paste. If the server sends anything else, or the key is cut short
or damaged, `scrip get` prints nothing and says so. It checks the key, and
that it can read the files of `-i`, before it asks the server, so a burn
paste is still there when you try again with the whole link or the right
file name. `scrip get` refuses a paste larger than 64 MiB, which is 128 times
the default `max_paste_bytes`.

The operator of the server cannot read these pastes, and cannot tell what one
holds apart from its size. A paste encrypted to an ssh key carries a short
tag of that key, so whoever has the paste can check it against published
keys and tell who it is for. Use an age key when that matters. A takedown
works only from a link that someone reports. For a paste made with `-e`, the
report has to carry the whole link with its key. For a paste made with `-r`
or `-p`, the operator can delete it with [`scrip rm`](#admin), but cannot
look at it.

The install line under [Command line client](#command-line-client) fetches
the client from the same server, and a copy from an operator you distrust
could send them the key, the passphrase or the paste. Your pastes stay
unreadable to the operator as long as your copy of the client did not come
from such an operator, or you checked it against this repository.

If someone tampered with the armour, `scrip get` can print the first part of
the paste before it fails. That part is genuine, but the rest is missing, so
check the exit status, and do not pipe a paste straight into a shell.

The three options, and `scrip get` of an encrypted paste, need `age`, and
`-e` also needs `age-keygen`. Both come in the `age` package of apt, brew,
pacman and nix. The rest of the client works without them. age 1.4 and newer
make post-quantum keys, and a paste made with one needs age 1.3 or newer to
read. With an older age, `scrip get` of a link with such a key says so and
shows what `age --version` prints. age 1.4 also warns on stderr that a paste
encrypted to a classic age key or to an ssh key could be decrypted by a
future quantum computer.

The armour makes a paste a little more than a third larger, so with the
default `max_paste_bytes` of 512 KiB the largest encrypted paste is about
376 KiB.

A link given as an argument ends up in the shell history, and while the
command runs, every user of the machine can see it in the process list.
Without an argument, `scrip get` reads the link from standard input, which
keeps it out of both. scrip itself hands the key to age on standard input
only, and keeps it out of the environment of the programs it starts. It
never sees a passphrase. The names of key files are no secret and go to age
as arguments. A shell trace still prints the key to stderr: `sh -x scrip …`
does, and so does an exported `SHELLOPTS=xtrace` under bash. `sh -a scrip …`,
or an exported `SHELLOPTS=allexport` under bash, passes the key, the delete
tokens and the links to every program scrip starts.

`scrip get` of a burn paste consumes it, like any other read. If the paste
then cannot be decrypted, with a wrong key or passphrase, without a terminal
or without age for example, scrip keeps the armour next to the token file, in
`kept/<slug>.age` (`~/.local/state/scrip/kept/` by default) with mode 600,
and says so on stderr. `age -d` with the right key or passphrase reads it
from there. scrip also keeps the armour when `head` or a pager closes the
pipe while age is still writing. With a paste that fits in the pipe, usually
64 KiB on Linux, age has written all of it by then, so the paste is gone even
if `head` or the pager showed only part of it.

## Encryption at rest

```toml
encrypt_at_rest = true
```

With this enabled, every new paste is encrypted with XChaCha20-Poly1305 under
a key derived from its URL. The URL grows to 26 characters. The database
stores a hash of the URL token as the row id and ciphertext as the body.
Decrypting those bodies from the SQLite file or a backup requires the links.
Existing plaintext pastes stay readable, and encrypted pastes stay readable
if you later disable encryption.

This protects stored paste bodies, not data on a compromised running server.
It is not end-to-end encryption: the server sees plaintext when a paste
arrives and derives the key from the URL on every read. Pastes stored before
encryption was enabled remain in plaintext. Size, timestamps, and author IP
also remain unencrypted on every row.

When encryption is enabled, scrip logs only paste sizes by default. An
explicit `log_pastes` setting overrides this; log entries can include the
stored id, but never the URL token. Disable request-path logging in your
reverse proxy: those paths contain the tokens needed to decrypt the pastes.
Anyone with both the database and those logs can recover their contents.

Takedowns keep working: `scrip rm` accepts either the URL token or the
stored id from the log line.

## Deploy

```toml
base_url    = "https://paste.example.com"
db_path     = "/var/lib/scrip/scrip.db"
listen_tcp  = ["[::]:9999", "0.0.0.0:9999"]
listen_http = ["127.0.0.1:8080"]
```

Put a reverse proxy in front for TLS and point `base_url` at it. scrip reads
`X-Forwarded-For` only when the connection comes from a network listed in
`trusted_proxies`, which is loopback unless you change it. It reads the header
from the right and passes over every entry inside those networks that is not
loopback. The first entry that is loopback or outside them is the client. A
loopback entry always ends the walk, whatever the list says, because a relay
on the host such as sslh or stunnel looks just like a second proxy. A proxy on
another address, such as a container bridge, has to be listed there; each
listed proxy must write the address its own connection came from and never
pass a client's header on unchanged; a connection from anywhere else is keyed
on its own address and its header is ignored. List only proxies you run:
anyone inside a listed network can name any client address.
[`deploy/`](deploy/) has a hardened systemd unit and an nftables ruleset.

For Podman or Docker, the root `Containerfile` builds a shell-free `scratch`
image. See [container deployment](deploy/README.md#running-in-a-container)
for build commands, persistent storage, and the required proxy setup.

## Configuration

Every key has a default, and command line flags win over the file. The file
lives at `/etc/scrip/scrip.toml` unless `--config` says otherwise.

| key | default | what it does |
| --- | --- | --- |
| `base_url` | `http://localhost:8080` | prefix for returned links |
| `listen_tcp` | `["[::]:9999", "0.0.0.0:9999"]` | raw paste listeners |
| `listen_http` | `["127.0.0.1:8080"]` | HTTP listeners, empty disables HTTP |
| `public_tcp_port` | unset | TCP port the landing page shows when a NAT or load balancer maps another port to `listen_tcp` |
| `db_path` | `scrip.db` | SQLite file |
| `trusted_proxies` | `["127.0.0.0/8", "::1/128"]` | networks, in CIDR form, whose `X-Forwarded-For` is believed; empty believes nobody, and a /0 is refused |
| `tcp_proxy_protocol` | `false` | a TCP connection from a peer in `trusted_proxies` must start with a PROXY protocol header, version 1 or 2, and the address in it is the source. Every address in `trusted_proxies` is then believed about who the client is, so list only the proxy. Turn it on only when everything that can reach the TCP port from a listed address writes the header: behind sslh, stunnel, a Tor onion service or an SSH tunnel that does not, a client can pick its own address, and with the default list that is anything on the host. See [the PROXY protocol](deploy/README.md#proxy-protocol-on-the-tcp-port) |
| `max_paste_bytes` | `524288` | size cap per paste |
| `max_inflight_bytes` | `268435456` | upload bytes that all connections on both listeners may hold in memory at once. An upload that would go past it gets `scrip: busy, try again` on TCP and a 503 on HTTP, and nothing is stored. Must be at least `max_paste_bytes` + 4096, and 3 × `max_paste_bytes` + 4096 with `web_form` on |
| `quota_bytes` | `1073741824` | total store cap, evicts expired and half-aged pastes before refusing |
| `retention_days` | `30` | age at which a paste is deleted |
| `rate_per_minute` | `6.0` | pastes per minute per source |
| `rate_burst` | `5.0` | how many can arrive at once |
| `read_rate_per_min` | `120.0` | paste reads (view and raw) per minute per source |
| `read_burst` | `60.0` | how many reads can arrive at once |
| `max_conns` | `1024` | connection cap across both listeners |
| `max_conns_per_source` | `12` | concurrent connections from one source, across TCP and HTTP |
| `idle_timeout_secs` | `5` | silence that ends a read |
| `total_deadline_secs` | `30` | hard ceiling on one paste |
| `tcp_delete_hint` | `false` | add a delete command as a second line of the TCP reply; off keeps the bare URL |
| `gc_interval_secs` | `3600` | how often expired pastes are swept |
| `ban_reload_secs` | `10` | how often the ban table is re-read |
| `autoban_threshold` | `20` | rate refusals inside the window that trigger an auto-ban |
| `autoban_window_secs` | `60` | window for counting those refusals |
| `autoban_minutes` | `30` | first-offense ban length, `0` disables auto-bans |
| `autoban_factor` | `2.0` | ban length multiplier per repeat offense |
| `autoban_max_minutes` | `1440` | ceiling the escalation stops at |
| `autoban_forget_days` | `7` | quiet days after which strikes reset, `0` keeps them forever |
| `max_pastes_per_source` | `100` | live pastes one /32 or /64 may hold, `0` removes the cap |
| `log_pastes` | `"url"`, `"off"` under encryption | success log detail: `"url"` stored id + size, `"full"` id + size + author IP, `"off"` size only |
| `encrypt_at_rest` | `false` | seal new pastes with a key derived from their URL |
| `contact_email` | unset | shown on the landing page for takedowns; unset hides the line |
| `web_form` | `false` | a paste form on the landing page, which posts to `POST /form`; off, the page has no form and the route answers 404. On, the landing page sends `Referrer-Policy: same-origin`, so browsers send `Referer: <base_url>/` to scrip with the requests from that page, and a proxy log may record it. See [Web form](#web-form) |

Rate limits and connection caps key on the address for IPv4 and on the /64 for
IPv6, because a residential IPv6 customer holds 2^64 addresses. IPv6 sources
also share an aggregate budget per /48 at 8x the per-/64 limits, so a
routed /48 cannot multiply every cap 65,536-fold by rotating /64s.

A config value scrip cannot parse or validate is a startup error with a
nonzero exit, never a silent fallback to a default.

## Admin

```sh
scrip rm <slug or URL>                   # takedown
scrip gc                                 # sweep expired pastes now
scrip stats                              # what the instance holds
scrip ban add 203.0.113.0/24 --purge     # ban, and delete their pastes
scrip ban add 2001:db8::/32 --for 30d
scrip ban add 198.51.100.7               # a bare address is its /32
scrip ban list                           # time left and strikes per ban
scrip ban rm 198.51.100.7                # lift it and reset its strikes
scrip ban export | nft -f -              # push the list into the kernel
```

Bans apply within `ban_reload_secs` without a restart. `--purge` deletes the
ban target's pastes in the same transaction as the ban. Both operations
succeed or roll back together.

`scrip stats` prints one `name: value` pair per line, so `grep '^pastes:'`
works in a script:

```
pastes: 412
bytes: 38.2 MiB of 1 GiB (3.7 %)
largest: 511 KiB
oldest: 29d 4h
newest: 12m 5s
expire within 24h: 17
expired: 3
burn pastes: 2
bans: 5 (4 automatic)
database: 41.6 MiB, WAL 4 KiB
```

`bytes` counts every paste's body plus 128 bytes of row overhead, the same
figure the quota is checked against. `expired` counts pastes past their
expiry that the next sweep removes; they still count toward `pastes` and
`bytes`. `burn pastes` counts the ones nobody has read yet, and `bans` counts
the bans in force. On an empty instance `largest`, `oldest` and `newest` are
left out. The output holds no slug, address or token, and ages are relative,
so it can go into a bug report as it is. It is safe to run while the server
is up.

A bare IPv6 address means its /64, the range auto-bans use. When `ban rm`
finds no exact match, it names any wider ban that covers the address and
leaves it alone.

Run these as root or as the database owner. Run as root, `ban add` and
`ban rm` also reload `scrip-firewall` so nftables follows. The NixOS module
puts `scrip` on the PATH and links the config to `/etc/scrip/scrip.toml`, so
no flags are needed there.

## Development

```sh
scripts/check.sh                                        # what CI runs: fmt, clippy, tests
scripts/check.sh --full                                 # plus cargo-deny and a fuzz smoke
cargo test --release --test load -- --ignored load_smoke
cd fuzz && cargo +nightly fuzz run fuzz-protocol
```

`scripts/check.sh` runs the CI checks locally. It fetches missing tools through
`nix-shell` and reports checks it cannot run as skipped. To run it before each
push:

```sh
git config core.hooksPath .githooks
```

This enables `.githooks/pre-push`; `git push --no-verify` skips it once.

The load harness reads its thresholds from
[`thresholds.toml`](thresholds.toml). Review changes to those thresholds
alongside performance results. [`docs/design.md`](docs/design.md) covers the
wire protocol and the reasoning behind the limits.

## License

MIT.

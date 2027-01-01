use std::process::Command;

mod support;
use support::far;

fn scrip(args: &[&str], db: &std::path::Path) -> (bool, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_scrip"))
        .args(args)
        .arg("--db")
        .arg(db)
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn seed(db: &std::path::Path) -> scrip::store::Store {
    scrip::store::Store::open(db).unwrap()
}

const FLUSH: &str = "flush set inet scrip scrip_bans4\nflush set inet scrip scrip_bans6\n";

#[test]
fn ban_add_list_rm_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("c.db");
    seed(&db);
    let (ok, out, _) = scrip(&["ban", "add", "203.0.113.0/24", "--reason", "spam"], &db);
    assert!(ok, "{out}");
    let (ok, out, _) = scrip(&["ban", "list"], &db);
    assert!(ok);
    assert!(out.contains("203.0.113.0/24"));
    assert!(out.contains("spam"));
    let (ok, _, _) = scrip(&["ban", "rm", "203.0.113.0/24"], &db);
    assert!(ok);
    let (ok, _, err) = scrip(&["ban", "rm", "203.0.113.0/24"], &db);
    assert!(!ok, "removing a missing ban must exit nonzero");
    assert!(err.contains("no such ban"));
}

#[test]
fn ban_add_for_duration_sets_until() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("c.db");
    let s = seed(&db);
    let before = far() - 86_400; // now
    let (ok, _, _) = scrip(&["ban", "add", "198.51.100.0/24", "--for", "30d"], &db);
    assert!(ok);
    let rows = s.ban_rows().unwrap();
    let until = rows[0].2.expect("until must be set");
    let expect = before + 30 * 86_400;
    assert!(
        (until - expect).abs() < 120,
        "until {until} vs expected {expect}"
    );
}

#[test]
fn ban_add_purge_removes_matching_pastes() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("c.db");
    let s = seed(&db);
    s.insert_paste("victim01", b"a", "203.0.113.9", 1, far())
        .unwrap();
    s.insert_paste("keeper01", b"b", "198.51.100.9", 1, far())
        .unwrap();
    let (ok, out, _) = scrip(&["ban", "add", "203.0.113.0/24", "--purge"], &db);
    assert!(ok);
    assert!(out.contains("purged 1"), "{out}");
    assert!(!s.exists("victim01").unwrap());
    assert!(s.exists("keeper01").unwrap());
}

#[test]
fn ban_export_nft_emits_both_families_and_skips_expired() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("c.db");
    let s = seed(&db);
    s.add_ban("203.0.113.0/24", None, None).unwrap();
    s.add_ban("2001:db8::/32", None, None).unwrap();
    s.add_ban("192.0.2.0/24", None, Some(10)).unwrap(); // expired long ago
    let (ok, out, _) = scrip(&["ban", "export"], &db);
    assert!(ok);
    assert!(out.starts_with(FLUSH), "{out}");
    assert!(out.contains("add element inet scrip scrip_bans4 { 203.0.113.0/24 }"));
    assert!(out.contains("add element inet scrip scrip_bans6 { 2001:db8::/32 }"));
    assert!(
        !out.contains("192.0.2.0/24"),
        "expired ban exported:\n{out}"
    );
}

#[test]
fn rm_deletes_one_paste() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("c.db");
    let s = seed(&db);
    s.insert_paste("takedown", b"bad", "::1", 1, far()).unwrap();
    let (ok, _, _) = scrip(&["rm", "takedown"], &db);
    assert!(ok);
    assert!(!s.exists("takedown").unwrap());
    let (ok, _, err) = scrip(&["rm", "takedown"], &db);
    assert!(!ok);
    assert!(err.contains("no such paste"));
}

#[test]
fn gc_sweeps_expired_rows() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("c.db");
    let s = seed(&db);
    s.insert_paste("dead0001", b"x", "::1", 1, 2).unwrap();
    s.insert_paste("live0001", b"y", "::1", 1, far()).unwrap();
    let (ok, out, _) = scrip(&["gc"], &db);
    assert!(ok);
    assert!(out.contains("removed 1 expired pastes"), "{out}");
    assert!(s.exists("live0001").unwrap());
    assert!(!s.exists("dead0001").unwrap());
}

#[test]
fn gc_on_nonexistent_db_is_a_clean_error() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("missing.db"); // deliberately never seeded
    let (ok, _, err) = scrip(&["gc"], &db);
    assert!(!ok);
    assert!(err.contains("no database"), "{err}");
}

#[test]
fn bad_cidr_is_a_clean_error() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("c.db");
    seed(&db);
    let (ok, _, err) = scrip(&["ban", "add", "not-a-cidr"], &db);
    assert!(!ok);
    assert!(!err.is_empty());
}

#[test]
fn bad_duration_unit_is_a_clean_error_not_a_panic() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("c.db");
    seed(&db);
    let (ok, _, err) = scrip(&["ban", "add", "1.2.3.0/24", "--for", "30д"], &db);
    assert!(!ok);
    assert!(!err.is_empty());
    assert!(!err.contains("panicked"), "{err}");
}

#[test]
fn duration_overflow_is_a_clean_error_not_a_panic() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("c.db");
    seed(&db);
    let (ok, _, err) = scrip(
        &["ban", "add", "1.2.3.0/24", "--for", "9999999999999999d"],
        &db,
    );
    assert!(!ok);
    assert!(!err.is_empty());
    assert!(!err.contains("panicked"), "{err}");
}

#[test]
fn ban_rm_strips_host_bits_to_match_add() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("c.db");
    seed(&db);
    let (ok, out, _) = scrip(&["ban", "add", "203.0.113.9/24"], &db);
    assert!(ok, "{out}");
    let (ok, _, err) = scrip(&["ban", "rm", "203.0.113.0/24"], &db);
    assert!(ok, "{err}");
    let (ok, out, _) = scrip(&["ban", "list"], &db);
    assert!(ok);
    assert!(out.is_empty(), "{out}");
}

#[test]
fn ban_rm_matches_equivalent_cidr_spelling() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("c.db");
    let s = seed(&db);
    // Stored in canonical form, exactly as `ban add` (which parses through
    // ipnet::IpNet before storing) would have written it.
    s.add_ban("2001:db8::/32", None, None).unwrap();
    let (ok, _, err) = scrip(&["ban", "rm", "2001:db8:0::/32"], &db);
    assert!(ok, "{err}");
}

#[test]
fn rm_takes_an_encryption_token_or_the_stored_id() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("c.db");
    let s = seed(&db);

    // a takedown request arrives as the URL, which carries the token
    let token = scrip::crypto::token();
    let id = scrip::crypto::token_id(&token);
    s.insert_paste(&id, &scrip::crypto::seal(&token, b"bad"), "::1", 1, far())
        .unwrap();
    let (ok, out, _) = scrip(&["rm", &token], &db);
    assert!(ok, "{out}");
    assert!(!s.exists(&id).unwrap());

    // the id from a log line works just as well
    let token = scrip::crypto::token();
    let id = scrip::crypto::token_id(&token);
    s.insert_paste(&id, &scrip::crypto::seal(&token, b"bad"), "::1", 1, far())
        .unwrap();
    let (ok, out, _) = scrip(&["rm", &id], &db);
    assert!(ok, "{out}");
    assert!(!s.exists(&id).unwrap());

    // a token for no paste still exits nonzero
    let (ok, _, err) = scrip(&["rm", &scrip::crypto::token()], &db);
    assert!(!ok);
    assert!(err.contains("no such paste"));
}

#[test]
fn ban_export_carries_a_timeout_so_the_kernel_expires_it() {
    // Between exports nothing removes an element, so an untimed one outlives
    // its row.
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("c.db");
    seed(&db);
    let (ok, _, err) = scrip(&["ban", "add", "203.0.113.0/24", "--for", "30m"], &db);
    assert!(ok, "{err}");
    let (ok, _, err) = scrip(&["ban", "add", "2001:db8::/32"], &db);
    assert!(ok, "{err}");

    let (ok, out, err) = scrip(&["ban", "export"], &db);
    assert!(ok, "{err}");

    let timed = out
        .lines()
        .find(|l| l.contains("203.0.113.0/24"))
        .unwrap_or_else(|| panic!("no v4 element in: {out}"));
    assert!(timed.contains("scrip_bans4"), "{timed}");
    let secs: i64 = timed
        .rsplit("timeout ")
        .next()
        .unwrap()
        .trim_end_matches(|c: char| c == '}' || c.is_whitespace())
        .trim_end_matches('s')
        .parse()
        .unwrap_or_else(|_| panic!("no parseable timeout in: {timed}"));
    assert!((1..=1800).contains(&secs), "{timed}");

    // A permanent ban has nothing to expire and must not get one.
    let perm = out
        .lines()
        .find(|l| l.contains("2001:db8::/32"))
        .unwrap_or_else(|| panic!("no v6 element in: {out}"));
    assert!(perm.contains("scrip_bans6"), "{perm}");
    assert!(!perm.contains("timeout"), "{perm}");
}

#[test]
fn ban_export_without_a_database_is_an_empty_success() {
    // scrip-firewall.service runs this at boot, before scrip has ever
    // started and created the database. No bans is the right answer there.
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("not-yet.db");
    let (ok, out, err) = scrip(&["ban", "export"], &db);
    assert!(ok, "{err}");
    assert_eq!(out, FLUSH);
    assert!(!db.exists(), "export must not create the database");

    // Every other verb still refuses a path that does not exist, which is
    // what catches a typo.
    let (ok, _, err) = scrip(&["ban", "list"], &db);
    assert!(!ok);
    assert!(err.contains("no database at"), "{err}");
}

#[test]
fn ban_export_clamps_a_timeout_nft_would_reject() {
    // nft's per-element ceiling is 99,999,999s, and `nft -f` is atomic: one
    // oversized element fails the whole file and leaves the ban sets empty,
    // taking every valid ban with it. `ban add --for 3650d` reaches that
    // ceiling, and so does a boot before the clock is synced.
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("c.db");
    seed(&db);
    let (ok, _, err) = scrip(&["ban", "add", "198.51.100.0/24", "--for", "3650d"], &db);
    assert!(ok, "{err}");
    let (ok, out, err) = scrip(&["ban", "export"], &db);
    assert!(ok, "{err}");
    assert!(
        out.contains("timeout 99999999s"),
        "an over-ceiling ban must clamp, got: {out}"
    );
}

#[test]
fn ban_rm_takes_a_bare_address_and_resets_its_strikes() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("c.db");
    let s = seed(&db);
    s.add_ban("203.0.113.9/32", Some("auto: rate abuse"), Some(far()))
        .unwrap();
    s.record_offense("203.0.113.9/32", 1).unwrap();
    s.add_ban("2001:db8:1:2::/64", Some("auto: rate abuse"), Some(far()))
        .unwrap();

    let (ok, out, err) = scrip(&["ban", "rm", "203.0.113.9"], &db);
    assert!(ok, "{err}");
    assert!(out.contains("removed 203.0.113.9/32"), "{out}");
    assert!(out.contains("strikes reset"), "{out}");
    assert!(s.offense_strikes().unwrap().is_empty());

    let (ok, _, err) = scrip(&["ban", "rm", "2001:db8:1:2::77"], &db);
    assert!(ok, "{err}");
    assert!(s.ban_rows().unwrap().is_empty());
}

#[test]
fn ban_rm_points_at_a_wider_ban_instead_of_lifting_it() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("c.db");
    let s = seed(&db);
    s.add_ban("10.0.102.0/24", Some("spam"), None).unwrap();
    let (ok, _, err) = scrip(&["ban", "rm", "10.0.102.1"], &db);
    assert!(!ok, "a /32 lookup must not lift the /24");
    assert!(err.contains("10.0.102.0/24"), "{err}");
    assert_eq!(s.ban_rows().unwrap().len(), 1);
}

#[test]
fn ban_add_takes_a_bare_address() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("c.db");
    let s = seed(&db);
    let (ok, _, err) = scrip(&["ban", "add", "198.51.100.7"], &db);
    assert!(ok, "{err}");
    let (ok, _, err) = scrip(&["ban", "add", "2001:db8:5:6::1"], &db);
    assert!(ok, "{err}");
    let cidrs: Vec<String> = s.ban_rows().unwrap().into_iter().map(|r| r.0).collect();
    assert_eq!(cidrs, ["198.51.100.7/32", "2001:db8:5:6::/64"]);
}

#[test]
fn ban_list_shows_time_left_and_strikes() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("c.db");
    let s = seed(&db);
    let now = scrip::intake::now_epoch();
    s.add_ban("203.0.113.9/32", Some("auto: rate abuse"), Some(now + 1800))
        .unwrap();
    s.record_offense("203.0.113.9/32", now).unwrap();
    s.add_ban("198.51.100.0/24", Some("spam"), None).unwrap();
    s.add_ban("192.0.2.0/24", None, Some(10)).unwrap();

    let (ok, out, err) = scrip(&["ban", "list"], &db);
    assert!(ok, "{err}");
    let line = |cidr: &str| {
        out.lines()
            .find(|l| l.starts_with(cidr))
            .unwrap_or_else(|| panic!("no {cidr} in: {out}"))
            .to_string()
    };
    let auto = line("203.0.113.9/32");
    assert!(auto.contains("in 29m") || auto.contains("in 30m"), "{auto}");
    assert!(auto.ends_with("strikes=1"), "{auto}");
    assert!(line("198.51.100.0/24").contains("permanent"), "{out}");
    assert!(line("198.51.100.0/24").ends_with("strikes=0"), "{out}");
    assert!(line("192.0.2.0/24").contains("expired"), "{out}");
}

#[test]
fn rm_takes_the_url_as_reported() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("c.db");
    let s = seed(&db);
    s.insert_paste("takedown", b"bad", "::1", 1, far()).unwrap();
    s.insert_paste("takedow2", b"bad", "::1", 1, far()).unwrap();
    let (ok, _, err) = scrip(
        &["rm", "https://paste.example.com/raw/takedown?lang=rust#L3"],
        &db,
    );
    assert!(ok, "{err}");
    assert!(!s.exists("takedown").unwrap());
    let (ok, _, err) = scrip(&["rm", "https://paste.example.com/takedow2"], &db);
    assert!(ok, "{err}");
    assert!(!s.exists("takedow2").unwrap());
}

#[test]
fn a_failed_export_prints_nothing_for_nft_to_apply() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("c.db");
    seed(&db);
    let bad = dir.path().join("bad.toml");
    std::fs::write(&bad, "bogus_key = 1\n").unwrap();
    let (ok, out, _) = scrip(&["ban", "export", "--config", bad.to_str().unwrap()], &db);
    assert!(!ok);
    assert_eq!(out, "", "a piped `nft -f -` would apply this");
}

#[test]
fn an_empty_ban_list_says_so_on_stderr() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("c.db");
    seed(&db);
    let (ok, out, err) = scrip(&["ban", "list"], &db);
    assert!(ok, "{err}");
    assert_eq!(out, "", "scripts read stdout");
    assert_eq!(err, "no bans\n");
}

/// A config that pins the quota, so the share of it is known. The test
/// machine's /etc/scrip/scrip.toml, if any, stays out of it.
fn quota_config(dir: &std::path::Path) -> String {
    let path = dir.join("scrip.toml");
    std::fs::write(&path, "quota_bytes = 16777216\n").unwrap();
    path.to_str().unwrap().to_owned()
}

/// The last line depends on SQLite's page layout, so it is checked against
/// the files themselves.
fn database_line(db: &std::path::Path) -> String {
    let wal = std::fs::metadata(format!("{}-wal", db.display())).unwrap();
    format!(
        "database: {}, WAL {}",
        scrip::cli_util::human_bytes(std::fs::metadata(db).unwrap().len()),
        scrip::cli_util::human_bytes(wal.len())
    )
}

#[test]
fn stats_on_an_empty_database() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("c.db");
    let _s = seed(&db);
    let (ok, out, err) = scrip(&["stats", "--config", &quota_config(dir.path())], &db);
    assert!(ok, "{err}");
    assert_eq!(err, "");
    let expect = [
        "pastes: 0",
        "bytes: 0 KiB of 16 MiB (0.0 %)",
        "expire within 24h: 0",
        "expired: 0",
        "burn pastes: 0",
        "bans: 0",
        &database_line(&db),
    ];
    assert_eq!(out.lines().collect::<Vec<_>>(), expect, "{out}");
}

#[test]
fn stats_counts_what_the_database_holds_and_names_none_of_it() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("c.db");
    let s = seed(&db);
    let now = scrip::intake::now_epoch();
    let day = 86_400;
    let paste = |slug: &str, size: usize, ip, age: i64, left: i64, burn, token: Option<&[u8]>| {
        s.insert_paste_opts(scrip::store::NewPaste {
            slug,
            body: &vec![b'x'; size],
            source_ip: ip,
            created_at: now - age,
            expires_at: now + left,
            burn,
            delete_token_hash: token,
            ..Default::default()
        })
        .unwrap();
    };
    // Ages sit mid-unit, so the seconds the binary takes to start cannot
    // tip one over into the next.
    let token = scrip::crypto::token();
    let id = scrip::crypto::token_id(&token);
    let del = scrip::crypto::token();
    let del_hash = scrip::crypto::token_id(&del);
    let oldest = 29 * day + 4 * 3_600 + 30 * 60;
    paste(&id, 1_572_864, "203.0.113.9", oldest, 30 * day, false, None);
    paste(
        "newest01",
        2_048,
        "2001:db8:7:8::1",
        5 * 3_600 + 30 * 60,
        10 * day,
        false,
        Some(del_hash.as_bytes()),
    );
    paste(
        "burnpst1",
        100,
        "198.51.100.23",
        2 * day,
        20 * day,
        true,
        None,
    );
    paste("soonpst1", 100, "192.0.2.77", 10 * day, 3_600, false, None);
    paste("deadpst1", 100, "192.0.2.78", 20 * day, -60, false, None);
    s.add_ban("198.51.100.0/24", Some("spam"), None).unwrap();
    s.add_ban(
        "2001:db8:1:2::/64",
        Some("auto: rate abuse"),
        Some(now + 1_800),
    )
    .unwrap();
    s.add_ban("192.0.2.0/24", Some("auto: rate abuse"), Some(10))
        .unwrap(); // lapsed
    s.record_offense("2001:db8:1:2::/64", now).unwrap();

    let (ok, out, err) = scrip(&["stats", "--config", &quota_config(dir.path())], &db);
    assert!(ok, "{err}");
    assert_eq!(err, "");
    // 1_572_864 + 2_048 + 3 * 100 body bytes, plus 5 * 128 row overhead, is
    // 1_575_852 bytes: 1.50 MiB, 9.39 % of 16 MiB.
    let expect = [
        "pastes: 5",
        "bytes: 1.5 MiB of 16 MiB (9.4 %)",
        "largest: 1.5 MiB",
        "oldest: 29d 4h",
        "newest: 5h 30m",
        "expire within 24h: 1",
        "expired: 1",
        "burn pastes: 1",
        "bans: 2 (1 automatic)",
        &database_line(&db),
    ];
    assert_eq!(out.lines().collect::<Vec<_>>(), expect, "{out}");
    for secret in [
        id.as_str(),
        &token,
        &del,
        &del_hash,
        "newest01",
        "burnpst1",
        "soonpst1",
        "deadpst1",
        "203.0.113",
        "198.51.100",
        "192.0.2",
        "2001:db8",
        "spam",
        "auto:",
    ] {
        assert!(!out.contains(secret), "{secret} in:\n{out}");
    }
}

#[test]
fn stats_opens_a_database_from_before_the_migrations() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("old.db");
    {
        // The first schema: no source_key, no burn, no token, no ended.
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE paste (
              slug       TEXT    PRIMARY KEY,
              body       BLOB    NOT NULL,
              size       INTEGER NOT NULL,
              created_at INTEGER NOT NULL,
              expires_at INTEGER NOT NULL,
              source_ip  TEXT,
              hits       INTEGER NOT NULL DEFAULT 0
            ) STRICT;
            CREATE TABLE ban (cidr TEXT PRIMARY KEY, reason TEXT, until INTEGER) STRICT;",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO paste (slug, body, size, created_at, expires_at, source_ip)
             VALUES ('oldslug1', x'61', 1, ?1, ?2, '203.0.113.5')",
            [scrip::intake::now_epoch() - 90_000, far()],
        )
        .unwrap();
    }
    let (ok, out, err) = scrip(&["stats", "--config", &quota_config(dir.path())], &db);
    assert!(ok, "{err}");
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[0], "pastes: 1", "{out}");
    assert!(lines.contains(&"oldest: 1d 1h"), "{out}");
    assert!(lines.contains(&"burn pastes: 0"), "{out}");
}

#[test]
fn stats_on_an_unreadable_database_fails_on_stderr() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.db");
    let (ok, out, err) = scrip(&["stats"], &missing);
    assert!(!ok);
    assert_eq!(out, "");
    assert!(err.starts_with("scrip: no database at"), "{err}");
    assert!(!missing.exists(), "stats must not create the database");

    let garbage = dir.path().join("garbage.db");
    std::fs::write(&garbage, vec![0x5a; 8192]).unwrap();
    let (ok, out, err) = scrip(&["stats"], &garbage);
    assert!(!ok);
    assert_eq!(out, "");
    assert!(err.starts_with("scrip: open db"), "{err}");
}

/// The server holds the database open the whole time. `scrip stats` run in
/// a loop while uploads commit must neither fail nor hold an upload up.
#[tokio::test(flavor = "multi_thread")]
async fn stats_runs_beside_a_running_server() {
    const UPLOADS: usize = 40;
    let sv = support::serve(|c| {
        c.rate_per_minute = 6000.0;
        c.rate_burst = 1000.0;
    })
    .await;
    let db = sv.ctx.config.db_path.clone();
    let (st, _, _) = support::post(sv.port, b"first", "");
    assert_eq!(st, 200);

    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stats = {
        let (db, done) = (db.clone(), done.clone());
        std::thread::spawn(move || {
            let mut runs = Vec::new();
            while !done.load(std::sync::atomic::Ordering::Relaxed) || runs.is_empty() {
                runs.push(scrip(&["stats"], &db));
            }
            runs
        })
    };
    let mut slowest = std::time::Duration::ZERO;
    for i in 1..UPLOADS {
        let started = std::time::Instant::now();
        let (st, _, body) = support::post(sv.port, format!("paste {i}").as_bytes(), "");
        assert_eq!(st, 200, "{}", String::from_utf8_lossy(&body));
        slowest = slowest.max(started.elapsed());
    }
    done.store(true, std::sync::atomic::Ordering::Relaxed);
    // Well under the 5 s busy timeout an upload would spend waiting on a lock.
    assert!(
        slowest < std::time::Duration::from_millis(2500),
        "an upload waited {slowest:?}"
    );
    for (ok, out, err) in stats.join().unwrap() {
        assert!(ok, "{err}");
        assert!(out.starts_with("pastes: "), "{out}");
    }
    let (ok, out, err) = scrip(&["stats"], &db);
    assert!(ok, "{err}");
    assert!(out.starts_with(&format!("pastes: {UPLOADS}\n")), "{out}");
}

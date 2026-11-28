//! "Would you survive a bad day?": a read-only audit of what holds data on a
//! server and what, if anything, copies it somewhere.
//!
//! [`BACKUPS`] uses no sudo and changes nothing. As root it can list the
//! databases themselves; as anyone else it finds them from running services,
//! backup jobs and dump files.

/// Read-only. Prints `svc=`, `db=`, `vol=`, `cron=`, `timer=`, `job=` and
/// `file=` lines for [`parse_backups`].
pub const BACKUPS: &str = r#"
for s in mysqld mariadbd postgres redis-server mongod; do pgrep -x "$s" >/dev/null 2>&1 && echo "svc=$s"; done
if [ "$(id -u)" = 0 ]; then
  if pgrep -x postgres >/dev/null 2>&1 && command -v runuser >/dev/null 2>&1; then
    timeout 10 runuser -u postgres -- psql -At -c "select datname, pg_database_size(datname) from pg_database where not datistemplate and datname <> 'postgres'" 2>/dev/null | sed 's/^/db=postgres /'
  fi
  if pgrep -x mysqld >/dev/null 2>&1 || pgrep -x mariadbd >/dev/null 2>&1; then
    timeout 10 mysql -N -B -e "SELECT table_schema, IFNULL(SUM(data_length+index_length),0) FROM information_schema.tables WHERE table_schema NOT IN ('mysql','information_schema','performance_schema','sys') GROUP BY table_schema" 2>/dev/null | awk '{print "db=mysql "$1"|"$2}'
  fi
fi
for d in /var/www /srv /var/uploads /var/lib/docker/volumes; do
  [ -d "$d" ] && [ -n "$(ls -A "$d" 2>/dev/null)" ] && echo "vol=$d|$(timeout 10 du -sb "$d" 2>/dev/null | cut -f1)"
done
PAT='pg_dump|pg_dumpall|mysqldump|mariadb-dump|mongodump|restic|borg|rclone|duplicity|rsync|aws s3|b2 |backup'
{ crontab -l 2>/dev/null; cat /etc/crontab /etc/cron.d/* 2>/dev/null; } | grep -v '^[[:space:]]*#' | grep -E "$PAT" | sed 's/^/cron=/'
ls /etc/cron.hourly /etc/cron.daily /etc/cron.weekly 2>/dev/null | grep -iE 'backup|dump|restic|borg' | sed 's/^/cron=@daily /'
systemctl list-timers --all --no-legend 2>/dev/null | grep -iE 'backup|dump|restic|borg|rclone' | sed 's/^/timer=/'
{ crontab -l 2>/dev/null; cat /etc/crontab /etc/cron.d/* 2>/dev/null; } | grep -v '^[[:space:]]*#' | grep -oE '/[A-Za-z0-9_./-]+\.(sh|bash)' | sort -u | while read -r f; do
  [ -f "$f" ] && [ -r "$f" ] && grep -hE "$PAT" "$f" 2>/dev/null | grep -v '^[[:space:]]*#' | head -20 | sed "s|^|job=$f |"
done
find /var/backups /backup /backups /root/backup /root/backups /home/*/backups /var/lib/automysqlbackup -maxdepth 3 -type f -mtime -15 2>/dev/null \
  | grep -vE '/var/backups/rackline/|dpkg|apt\.|alternatives|passwd|group|shadow|\.rackline-' \
  | head -500 | while read -r f; do echo "file=$(stat -c '%Y|%s' "$f" 2>/dev/null)|$f"; done
true
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    Postgres,
    Mysql,
    Redis,
    Mongo,
    /// A folder of files, such as `/var/www`.
    Files,
}

impl Engine {
    pub fn label(self) -> &'static str {
        match self {
            Engine::Postgres => "PostgreSQL",
            Engine::Mysql => "MySQL",
            Engine::Redis => "Redis",
            Engine::Mongo => "MongoDB",
            Engine::Files => "files",
        }
    }
}

/// Something worth keeping: a database or a folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dataset {
    pub engine: Engine,
    pub name: String,
    pub bytes: Option<u64>,
}

/// A scheduled job that looks like a backup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    /// `cron`, `timer` or the script path it was read from.
    pub source: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DumpFile {
    pub when: i64,
    pub bytes: u64,
    pub path: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackupReport {
    pub services: Vec<String>,
    pub datasets: Vec<Dataset>,
    pub jobs: Vec<Job>,
    pub files: Vec<DumpFile>,
}

/// Where a job's copy ends up, worst first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Dest {
    /// On the same disk as the data.
    SameBox,
    /// On another machine in the same provider account (a Storage Box).
    SameAccount,
    /// Another host, provider unknown.
    Remote,
    /// Object storage at another provider (B2, S3, …).
    OffSite(&'static str),
}

impl Dest {
    pub fn label(self) -> String {
        match self {
            Dest::SameBox => "same disk".into(),
            Dest::SameAccount => "same account".into(),
            Dest::Remote => "remote host".into(),
            Dest::OffSite(w) => format!("{w} · off-site"),
        }
    }
}

const TOOLS: [&str; 10] = [
    "pg_dumpall",
    "pg_dump",
    "mysqldump",
    "mariadb-dump",
    "mongodump",
    "restic",
    "borg",
    "rclone",
    "duplicity",
    "rsync",
];

pub fn tool_of(text: &str) -> Option<&'static str> {
    TOOLS.iter().copied().find(|t| text.contains(t))
}

/// Where a job writes, from its command line.
pub fn dest_of(text: &str) -> Dest {
    let t = text.to_lowercase();
    if t.contains("b2:") || t.contains(" b2 ") || t.contains("backblaze") {
        Dest::OffSite("B2")
    } else if t.contains("s3:") || t.contains("aws s3") || t.contains("s3://") {
        Dest::OffSite("S3")
    } else if t.contains("gs://") || t.contains("gcs:") {
        Dest::OffSite("GCS")
    } else if t.contains("your-storagebox.de") || t.contains("storagebox") {
        Dest::SameAccount
    } else if t.contains("rclone") || t.contains("sftp:") || t.contains("@") && t.contains(':') {
        Dest::Remote
    } else {
        Dest::SameBox
    }
}

/// Parse the output of [`BACKUPS`].
pub fn parse_backups(out: &str) -> BackupReport {
    let mut r = BackupReport::default();
    let push = |r: &mut BackupReport, d: Dataset| {
        if !r
            .datasets
            .iter()
            .any(|o| o.engine == d.engine && o.name == d.name)
        {
            r.datasets.push(d);
        }
    };
    for line in out.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k {
            "svc" => r.services.push(v.to_string()),
            "db" => {
                let Some((engine, rest)) = v.split_once(' ') else {
                    continue;
                };
                let (name, bytes) = rest.split_once('|').unwrap_or((rest, ""));
                let engine = match engine {
                    "postgres" => Engine::Postgres,
                    "mysql" => Engine::Mysql,
                    _ => continue,
                };
                if !name.is_empty() {
                    push(
                        &mut r,
                        Dataset {
                            engine,
                            name: name.to_string(),
                            bytes: bytes.trim().parse().ok(),
                        },
                    );
                }
            }
            "vol" => {
                let (path, bytes) = v.split_once('|').unwrap_or((v, ""));
                push(
                    &mut r,
                    Dataset {
                        engine: Engine::Files,
                        name: path.to_string(),
                        bytes: bytes.trim().parse().ok(),
                    },
                );
            }
            "cron" | "timer" => r.jobs.push(Job {
                source: k.to_string(),
                text: v.trim().to_string(),
            }),
            "job" => {
                let (path, text) = v.split_once(' ').unwrap_or((v, ""));
                r.jobs.push(Job {
                    source: path.to_string(),
                    text: text.trim().to_string(),
                });
            }
            "file" => {
                let mut it = v.splitn(3, '|');
                if let (Some(w), Some(b), Some(p)) = (it.next(), it.next(), it.next()) {
                    if let (Ok(when), Ok(bytes)) = (w.parse(), b.parse()) {
                        r.files.push(DumpFile {
                            when,
                            bytes,
                            path: p.to_string(),
                        });
                    }
                }
            }
            _ => {}
        }
    }
    // Databases we could not list (not root) still show up through the
    // jobs that dump them.
    let named: Vec<(Engine, String)> = r.jobs.iter().filter_map(|j| dumped_db(&j.text)).collect();
    for (engine, name) in named {
        push(
            &mut r,
            Dataset {
                engine,
                name,
                bytes: None,
            },
        );
    }
    for (svc, engine, name) in [
        ("redis-server", Engine::Redis, "redis"),
        ("mongod", Engine::Mongo, "mongodb"),
    ] {
        if r.services.iter().any(|s| s == svc) {
            push(
                &mut r,
                Dataset {
                    engine,
                    name: name.into(),
                    bytes: None,
                },
            );
        }
    }
    r.files.sort_by_key(|f| f.when);
    r
}

/// `pg_dump -Fc app_prod > …` → (Postgres, "app_prod").
fn dumped_db(text: &str) -> Option<(Engine, String)> {
    let (engine, tool) = if text.contains("pg_dumpall") {
        return None;
    } else if text.contains("pg_dump") {
        (Engine::Postgres, "pg_dump")
    } else if text.contains("mysqldump") {
        (Engine::Mysql, "mysqldump")
    } else if text.contains("mariadb-dump") {
        (Engine::Mysql, "mariadb-dump")
    } else {
        return None;
    };
    let after = &text[text.find(tool)? + tool.len()..];
    let mut words = after.split_whitespace().peekable();
    while let Some(w) = words.next() {
        if matches!(w, ">" | "|" | ">>" | "&&" | ";") {
            break;
        }
        if w.starts_with('-') {
            // Options that take a separate value.
            if matches!(
                w,
                "-U" | "-h" | "-p" | "-f" | "-u" | "-F" | "--host" | "--user"
            ) {
                words.next();
            }
            continue;
        }
        let name = w.trim_matches(|c| c == '\'' || c == '"');
        if !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Some((engine, name.to_string()));
        }
    }
    None
}

impl BackupReport {
    /// Jobs that cover this dataset.
    pub fn jobs_for(&self, d: &Dataset) -> Vec<&Job> {
        self.jobs
            .iter()
            .filter(|j| {
                let t = &j.text;
                match d.engine {
                    Engine::Postgres => {
                        t.contains("pg_dumpall")
                            || (t.contains("pg_dump") && mentions(t, &d.name))
                            || (is_snapshot(t) && t.contains("/var/lib/postgresql"))
                    }
                    Engine::Mysql => {
                        t.contains("--all-databases")
                            || ((t.contains("mysqldump") || t.contains("mariadb-dump"))
                                && mentions(t, &d.name))
                            || (is_snapshot(t) && t.contains("/var/lib/mysql"))
                    }
                    Engine::Files => is_snapshot(t) && covers(t, &d.name),
                    Engine::Redis | Engine::Mongo => mentions(t, &d.name),
                }
            })
            .collect()
    }

    /// Dump files that hold this dataset, oldest first.
    pub fn files_for(&self, d: &Dataset) -> Vec<&DumpFile> {
        let base = d.name.rsplit('/').next().unwrap_or(&d.name);
        self.files
            .iter()
            .filter(|f| {
                let file = f.path.rsplit('/').next().unwrap_or("");
                mentions(file, base)
            })
            .collect()
    }
}

fn is_snapshot(t: &str) -> bool {
    ["restic", "borg", "rsync", "duplicity", "rclone", "tar "]
        .iter()
        .any(|x| t.contains(x))
}

/// The job names this path, or a parent of it.
fn covers(t: &str, path: &str) -> bool {
    t.split_whitespace().any(|w| {
        let w = w.trim_matches(|c| c == '\'' || c == '"');
        w.starts_with('/') && (path.starts_with(w.trim_end_matches('/')) && w.len() > 1)
    })
}

/// `name` appears as a whole word (letters, digits and `_` count as word).
fn mentions(t: &str, name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    let b = t.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let mut from = 0;
    while let Some(i) = t[from..].find(name) {
        let s = from + i;
        let e = s + name.len();
        let before = s == 0 || !word(b[s - 1]);
        let after = e >= b.len() || !word(b[e]);
        if before && after {
            return true;
        }
        from = s + 1;
    }
    false
}

/// A cron schedule's time of day, `12 3 * * *` → `03:12`.
pub fn cron_time(text: &str) -> Option<String> {
    let mut it = text.split_whitespace();
    let m: u32 = it.next()?.parse().ok()?;
    let h: u32 = it.next()?.parse().ok()?;
    (m < 60 && h < 24).then(|| format!("{h:02}:{m:02}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const OUT: &str = "svc=postgres
svc=redis-server
db=postgres app_prod|7805975
db=postgres analytics|7520783
vol=/var/www|1048576
cron=12 3 * * * root pg_dump -Fc app_prod > /var/backups/db/app_prod-$(date +\\%F).dump
cron=0 1 * * * root restic -r b2:bucket:/uploads backup /var/www
job=/root/backup.sh mysqldump --single-transaction -u root shop | gzip > /var/backups/shop.sql.gz
file=1764300720|52345|/var/backups/db/app_prod-2026-11-27.dump
file=1764214320|52345|/var/backups/db/app_prod-2026-11-26.dump
";

    #[test]
    fn finds_data_jobs_and_files() {
        let r = parse_backups(OUT);
        let names: Vec<&str> = r.datasets.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(
            names,
            ["app_prod", "analytics", "/var/www", "shop", "redis"]
        );
        let app = &r.datasets[0];
        assert_eq!(r.jobs_for(app).len(), 1);
        assert_eq!(r.files_for(app).len(), 2);
        assert!(r.files[0].when < r.files[1].when, "oldest first");
        assert!(
            r.jobs_for(&r.datasets[1]).is_empty(),
            "analytics has no job"
        );
        let www = &r.datasets[2];
        assert_eq!(dest_of(&r.jobs_for(www)[0].text), Dest::OffSite("B2"));
        assert_eq!(dest_of(&r.jobs_for(app)[0].text), Dest::SameBox);
        assert_eq!(
            cron_time(&r.jobs_for(app)[0].text).as_deref(),
            Some("03:12")
        );
    }

    #[test]
    fn word_matching_is_strict() {
        assert!(mentions("pg_dump app_prod >", "app_prod"));
        assert!(!mentions("pg_dump app_prod_old >", "app_prod"));
        assert!(mentions("app_prod-2026-11-27.dump", "app_prod"));
        assert_eq!(
            dumped_db("pg_dump -U postgres -Fc 'shop' > x"),
            Some((Engine::Postgres, "shop".into()))
        );
    }

    #[test]
    fn destinations() {
        assert_eq!(
            dest_of("rsync -a /x u123@u123.your-storagebox.de:"),
            Dest::SameAccount
        );
        assert_eq!(dest_of("aws s3 cp x s3://b"), Dest::OffSite("S3"));
        assert_eq!(dest_of("rsync -a /x backup@10.0.0.2:/srv"), Dest::Remote);
    }

    #[test]
    fn audit_is_read_only() {
        for bad in [
            "sudo", " rm ", "tee ", "chmod", "sed -i", "mkdir", "> /", ">> /",
        ] {
            assert!(!BACKUPS.contains(bad), "BACKUPS must not contain {bad:?}");
        }
    }
}

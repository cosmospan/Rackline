//! End-to-end check of a live session: stats, files, and an interactive shell.
//!
//! cargo run -p rackline-ssh --example session -- HOST USER [PORT] [IDENTITY_FILE]

use std::time::{Duration, Instant};

use rackline_core::Server;
use rackline_ssh::{connect, stats, ShellEvent, ShellInput};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (host, user) = match (args.first(), args.get(1)) {
        (Some(h), Some(u)) => (h.clone(), u.clone()),
        _ => anyhow::bail!("usage: session HOST USER [PORT] [IDENTITY_FILE]"),
    };
    let mut server = Server::new(&host, &host);
    server.user = user;
    if let Some(p) = args.get(2) {
        server.port = p.parse()?;
    }
    server.identity_file = args.get(3).cloned();
    let home = std::env::var("HOME")?;
    let known = std::fs::read_to_string(format!("{home}/.ssh/known_hosts")).unwrap_or_default();

    let conn = match connect(&server, rackline_import::parse_known_hosts(&known)).await {
        Ok(c) => c,
        Err(e) => {
            println!("refused: {e}");
            return Ok(());
        }
    };

    // Stats: two samples a second apart give CPU and network rates.
    let t0 = Instant::now();
    let a = conn.sample().await?;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let b = conn.sample().await?;
    let s = stats::stats(&b, Some(&a), t0.elapsed().as_secs_f64());
    println!(
        "stats: cpu {:?}% mem {:?}% disk {:?}% up {} cores {:?}",
        s.cpu_pct.map(|v| v.round()),
        s.mem_pct().map(|v| v.round()),
        s.disk_pct().map(|v| v.round()),
        s.uptime_secs.map(stats::human_uptime).unwrap_or_default(),
        s.cores
    );

    // Files: list home, upload this binary's source name as a test file, download it back.
    let files = conn.files().await?;
    let home_dir = files.home().await?;
    let listing = files.list(&home_dir).await?;
    println!(
        "files: {home_dir} has {} entries: {}",
        listing.len(),
        listing
            .iter()
            .map(|e| format!(
                "{}{} {}",
                e.name,
                if e.is_dir { "/" } else { "" },
                e.mode_string()
            ))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let tmp = std::env::temp_dir().join("rackline-sftp-test.txt");
    std::fs::write(&tmp, b"hello from rackline\n")?;
    let remote = files.upload(&tmp, &home_dir, true).await?;
    let again = files.upload(&tmp, &home_dir, false).await;
    println!(
        "upload: {remote}; second upload without replace -> {}",
        match again {
            Ok(_) => "overwrote (BAD)".to_string(),
            Err(e) => format!("refused ({e})"),
        }
    );
    let back_dir = std::env::temp_dir().join("rackline-dl");
    std::fs::create_dir_all(&back_dir)?;
    let got = files.download(&remote, &back_dir, "copy.txt").await?;
    println!(
        "download: {} = {:?}",
        got.display(),
        std::fs::read_to_string(&got)?
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        println!(
            "download mode: {:o}",
            std::fs::metadata(&got)?.permissions().mode() & 0o777
        );
    }

    // Shell: run two commands on a PTY, resize, exit.
    let mut sh = conn.open_shell(100, 30).await?;
    sh.input.send(ShellInput::Resize {
        cols: 120,
        rows: 40,
    })?;
    sh.input.send(ShellInput::Bytes(
        b"stty size; echo rackline-$((6*7)); exit 3\n".to_vec(),
    ))?;
    let mut out = Vec::new();
    let status = loop {
        match tokio::time::timeout(Duration::from_secs(10), sh.output.recv()).await {
            Ok(Some(ShellEvent::Data(d))) => out.extend(d),
            Ok(Some(ShellEvent::Exit(s))) => break s,
            Ok(None) | Err(_) => break None,
        }
    };
    let text = String::from_utf8_lossy(&out);
    println!(
        "shell: saw size 40x120: {}, saw rackline-42: {}, exit {:?}",
        text.contains("40 120"),
        text.contains("rackline-42"),
        status
    );
    conn.close().await;
    Ok(())
}

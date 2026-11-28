//! Probe one server from the command line:
//! `cargo run -p rackline-ssh --example probe -- HOST USER [PORT] [IDENTITY_FILE]`
use rackline_core::{assess, Server};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let host = args.next().expect("HOST");
    let mut s = Server::new(host.clone(), host);
    s.user = args.next().unwrap_or_else(|| "root".into());
    s.port = args.next().and_then(|p| p.parse().ok()).unwrap_or(22);
    s.identity_file = args.next();
    let home = std::env::var("HOME")?;
    let kh = std::fs::read_to_string(format!("{home}/.ssh/known_hosts")).unwrap_or_default();
    let facts = match rackline_ssh::probe_server(&s, rackline_import::parse_known_hosts(&kh)).await
    {
        Ok(f) => f,
        Err(e) => {
            eprintln!("refused: {e}");
            std::process::exit(2);
        }
    };
    let a = assess(&facts);
    println!("{facts:#?}\nscore {}", a.score);
    for f in a.findings {
        println!("  {:?} {}  ({})", f.severity, f.lcd, f.detail);
    }
    Ok(())
}

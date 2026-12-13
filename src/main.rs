//! `backupator serve` runs the NAS app (default). The other commands work anywhere, without the app, with only the
//! key file and access to the destination: that is how a backup is restored on any machine.

use anyhow::{Context, Result, anyhow, bail};
use backupator::app::{runner::Runner, schedule, server, store::Store};
use backupator::backend::gdrive::{self, GDrive};
use backupator::backend::local::LocalBackend;
use backupator::backend::pcloud::{self, Credentials, PCloud, TokenKind};
use backupator::backend::{Backend, Retry};
use backupator::backup::{BackupOptions, backup};
use backupator::check::check;
use backupator::crypto::MasterKey;
use backupator::progress::Monitor;
use backupator::repo::Repo;
use backupator::restore::{RestoreOptions, restore};
use backupator::{keyfile, log};
use clap::{Args, Parser, Subcommand};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

#[derive(Parser)]
#[command(name = "backupator", version, about = "Encrypted (post-quantum), incremental backups to pCloud or Google Drive")]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the web app and the scheduler (what the container does).
    Serve,
    /// Create a new key file.
    Keygen {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "")]
        name: String,
        /// Protect the key file with the passphrase in BACKUPATOR_KEY_PASSPHRASE.
        #[arg(long)]
        protect: bool,
    },
    /// List the snapshots at a destination.
    Snapshots(Target),
    /// Restore a snapshot into a folder (resumes an interrupted restore of the same snapshot).
    Restore {
        #[command(flatten)]
        target: Target,
        /// `latest`, or a snapshot name (or the beginning of one).
        #[arg(long, default_value = "latest")]
        snapshot: String,
        /// Folder to restore into.
        #[arg(long = "to")]
        to: PathBuf,
        /// Only this path of the backup (repeatable).
        #[arg(long)]
        include: Vec<String>,
        /// Allow a non-empty target folder.
        #[arg(long)]
        overwrite: bool,
    },
    /// Back up a folder.
    Backup {
        #[command(flatten)]
        target: Target,
        #[arg(long)]
        source: PathBuf,
        #[arg(long, default_value = "cli")]
        job: String,
        #[arg(long, default_value_t = 6)]
        compression: i32,
        #[arg(long)]
        exclude: Vec<String>,
    },
    /// Verify a destination (`--deep` downloads and decrypts everything).
    Check {
        #[command(flatten)]
        target: Target,
        #[arg(long)]
        deep: bool,
    },
}

#[derive(Args)]
struct Target {
    /// Key file (if protected, the passphrase is read from BACKUPATOR_KEY_PASSPHRASE).
    #[arg(long)]
    key: PathBuf,
    /// pCloud folder of the backup, e.g. /Backupator/Photos. Credentials: PCLOUD_TOKEN (+ PCLOUD_REGION eu|us),
    /// or PCLOUD_USERNAME and PCLOUD_PASSWORD (+ optional PCLOUD_REGION).
    #[arg(long, conflicts_with_all = ["local", "gdrive"])]
    pcloud: Option<String>,
    /// Google Drive folder of the backup, e.g. /Backupator/Photos. Needs GDRIVE_CLIENT_ID and GDRIVE_CLIENT_SECRET
    /// (your Google OAuth client); a code to enter on google.com/device is shown, unless GDRIVE_REFRESH_TOKEN is set.
    #[arg(long, conflicts_with = "local")]
    gdrive: Option<String>,
    /// Local folder of the backup instead of pCloud.
    #[arg(long)]
    local: Option<PathBuf>,
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

impl Target {
    fn key(&self) -> Result<MasterKey> {
        let text = std::fs::read_to_string(&self.key).with_context(|| format!("cannot read key file {}", self.key.display()))?;
        let pass = env("BACKUPATOR_KEY_PASSPHRASE");
        if keyfile::is_encrypted(&text) && pass.is_none() {
            bail!("this key file is protected: set BACKUPATOR_KEY_PASSPHRASE");
        }
        keyfile::import(&text, pass.as_deref())
    }

    fn backend(&self) -> Result<Arc<dyn Backend>> {
        if let Some(dir) = &self.local {
            return Ok(Arc::new(LocalBackend::new(dir)));
        }
        if let Some(folder) = &self.gdrive {
            return Ok(Arc::new(Retry::new(GDrive::new(gdrive_login()?, folder)?)));
        }
        let folder = self.pcloud.as_ref().ok_or_else(|| anyhow!("give --pcloud <folder>, --gdrive <folder> or --local <folder>"))?;
        let api = match env("PCLOUD_REGION").as_deref().map(str::to_lowercase).as_deref() {
            Some("eu") => Some(pcloud::API_EU.to_string()),
            Some("us") => Some(pcloud::API_US.to_string()),
            Some(other) if other.starts_with("http") => Some(other.to_string()),
            _ => None,
        };
        let creds = if let Some(token) = env("PCLOUD_TOKEN") {
            Credentials { api: api.ok_or_else(|| anyhow!("set PCLOUD_REGION=eu or us with PCLOUD_TOKEN"))?, token, kind: TokenKind::Oauth }
        } else {
            let user = env("PCLOUD_USERNAME").ok_or_else(|| anyhow!("set PCLOUD_TOKEN, or PCLOUD_USERNAME and PCLOUD_PASSWORD"))?;
            let pass = env("PCLOUD_PASSWORD").ok_or_else(|| anyhow!("set PCLOUD_PASSWORD"))?;
            pcloud::login(api.as_deref(), &user, &pass)?
        };
        Ok(Arc::new(Retry::new(PCloud::new(creds, folder)?)))
    }

    fn repo(&self, create: bool) -> Result<Repo> {
        let (b, k) = (self.backend()?, self.key()?);
        if create { Repo::open_or_init(b, k, None) } else { Repo::open(b, k, None) }
    }
}

/// Google Drive credentials from the environment, or from a login approved on Google's page.
fn gdrive_login() -> Result<gdrive::Credentials> {
    let id = env("GDRIVE_CLIENT_ID").ok_or_else(|| anyhow!("set GDRIVE_CLIENT_ID and GDRIVE_CLIENT_SECRET (your Google OAuth client)"))?;
    let secret = env("GDRIVE_CLIENT_SECRET").ok_or_else(|| anyhow!("set GDRIVE_CLIENT_SECRET"))?;
    let api = env("GDRIVE_API").unwrap_or_else(|| gdrive::API.to_string());
    if let Some(refresh_token) = env("GDRIVE_REFRESH_TOKEN") {
        return Ok(gdrive::Credentials { api, client_id: id, client_secret: secret, refresh_token });
    }
    let d = gdrive::device_start(&api, &id, &secret)?;
    eprintln!("Open {} and enter the code {} (waiting for your approval…)", d.verification_url, d.user_code);
    loop {
        std::thread::sleep(std::time::Duration::from_secs(d.interval.max(1)));
        if let gdrive::DevicePoll::Done(c) = gdrive::device_poll(&d)? {
            return Ok(c);
        }
    }
}

/// Print progress on the terminal while a long operation runs.
fn with_progress<T>(f: impl FnOnce(&Monitor) -> Result<T>) -> Result<T> {
    let mon = Arc::new(Monitor::new());
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (m2, d2) = (mon.clone(), done.clone());
    let t = std::thread::spawn(move || {
        while !d2.load(std::sync::atomic::Ordering::SeqCst) {
            std::thread::sleep(Duration::from_secs(5));
            let p = m2.snapshot();
            if !d2.load(std::sync::atomic::Ordering::SeqCst) {
                eprintln!(
                    "  {} {}/{} files, {}/{} MB, transferred {} MB",
                    p.phase,
                    p.files_done,
                    p.files_total,
                    p.bytes_done >> 20,
                    p.bytes_total >> 20,
                    p.transferred >> 20
                );
            }
        }
    });
    let r = f(&mon);
    done.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = t.join();
    r
}

/// Optionally drop root (PUID/PGID). By default the app stays root inside the container: a backup must be able to
/// read every file, and a restore to give files back their owner.
fn drop_privileges() -> Result<()> {
    let (Some(uid), gid) = (env("PUID"), env("PGID")) else { return Ok(()) };
    let uid: u32 = uid.parse().context("PUID must be a number")?;
    let gid: u32 = gid.map(|g| g.parse()).transpose().context("PGID must be a number")?.unwrap_or(uid);
    if unsafe { libc::geteuid() } != 0 {
        return Ok(());
    }
    unsafe {
        if libc::setgroups(0, std::ptr::null()) != 0 || libc::setgid(gid) != 0 || libc::setuid(uid) != 0 {
            bail!("cannot switch to uid {uid} gid {gid}: {}", std::io::Error::last_os_error());
        }
    }
    log::info(&format!("running as uid {uid} gid {gid}"));
    Ok(())
}

fn serve() -> Result<()> {
    let version = env("APP_VERSION").unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
    let data = PathBuf::from(env("DATA_DIR").unwrap_or_else(|| "/data".into()));
    let port: u16 = env("PORT").unwrap_or_else(|| "8080".into()).parse().context("PORT")?;
    drop_privileges()?;
    let store = match Store::open(&data) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            log::error(&format!("{e:#}"));
            std::process::exit(2);
        }
    };
    let auth = match (env("AUTH_USER"), env("AUTH_PASSWORD")) {
        (Some(u), Some(p)) => Some((u, p)),
        (None, None) => None,
        _ => bail!("set both AUTH_USER and AUTH_PASSWORD, or neither"),
    };
    log::info(&format!(
        "Backupator version {version}, data in {}, uid {}, timezone {}, password {}",
        data.display(),
        unsafe { libc::geteuid() },
        env("TZ").unwrap_or_else(|| "UTC".into()),
        if auth.is_some() { "on" } else { "off" }
    ));
    let runner = Runner::new(store.clone());
    runner.start();
    schedule::spawn(store.clone(), runner.clone());
    let state = server::AppState::new(store, runner, version, auth);
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind(("0.0.0.0", port)).await.with_context(|| format!("cannot listen on port {port}"))?;
        // PORT=0 lets the system choose (the browser tests read the port from this line).
        let port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
        log::info(&format!("listening on http://0.0.0.0:{port}"));
        axum::serve(listener, server::router(state))
            .with_graceful_shutdown(async {
                let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("signal");
                tokio::select! { _ = term.recv() => {}, _ = tokio::signal::ctrl_c() => {} }
                log::info("stopping");
            })
            .await?;
        anyhow::Ok(())
    })
}

fn main() {
    let cli = Cli::parse();
    let res = match cli.cmd.unwrap_or(Cmd::Serve) {
        Cmd::Serve => serve(),
        Cmd::Keygen { out, name, protect } => (|| {
            if out.exists() {
                bail!("{} already exists", out.display());
            }
            let k = MasterKey::generate();
            let text = if protect {
                let pass = env("BACKUPATOR_KEY_PASSPHRASE").ok_or_else(|| anyhow!("set BACKUPATOR_KEY_PASSPHRASE"))?;
                keyfile::export_encrypted(&k, Some(&name), &pass, keyfile::DEFAULT_KDF)?
            } else {
                keyfile::export_plain(&k, Some(&name))
            };
            std::fs::write(&out, text)?;
            std::fs::set_permissions(&out, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
            println!("key {} written to {} — keep a copy somewhere safe", k.key_id(), out.display());
            Ok(())
        })(),
        Cmd::Snapshots(t) => (|| {
            let repo = t.repo(false)?;
            println!("{:<26} {:<20} {:>9} {:>12}  source", "snapshot", "job", "files", "size");
            for s in repo.list_snapshots()? {
                println!("{:<26} {:<20} {:>9} {:>10}MB  {}", s.name, s.job, s.stats.files, s.stats.bytes >> 20, s.source);
            }
            Ok(())
        })(),
        Cmd::Restore { target, snapshot, to, include, overwrite } => (|| {
            let repo = target.repo(false)?;
            let snap = repo.find_snapshot(&snapshot)?;
            println!("restoring {} ({} files) into {}", snap.name, snap.stats.files, to.display());
            let r = with_progress(|m| restore(&repo, &snap, &to, &RestoreOptions { include, overwrite, ..Default::default() }, m))?;
            for w in &r.warnings {
                eprintln!("warning: {w}");
            }
            println!("done: {} files ({} MB), {} already there, {} MB downloaded", r.files, r.bytes >> 20, r.already_there, r.downloaded_bytes >> 20);
            Ok(())
        })(),
        Cmd::Backup { target, source, job, compression, exclude } => (|| {
            let repo = target.repo(true)?;
            let opts = BackupOptions { job, compression, excludes: exclude, ..Default::default() };
            let s = with_progress(|m| backup(&repo, &source, &opts, m))?;
            for w in &s.warnings {
                eprintln!("warning: {w}");
            }
            println!("snapshot {}: {} files, {} MB new, {} MB uploaded", s.name, s.stats.files, s.stats.new_bytes >> 20, s.stats.uploaded_bytes >> 20);
            Ok(())
        })(),
        Cmd::Check { target, deep } => (|| {
            let repo = target.repo(false)?;
            let r = with_progress(|m| check(&repo, deep, m))?;
            for e in &r.errors {
                eprintln!("error: {e}");
            }
            println!("{} snapshots, {} files, {} chunks in {} packs, {} packs read", r.snapshots, r.files, r.chunks, r.packs, r.packs_read);
            if !r.ok() {
                bail!("{} problem(s) found", r.errors.len());
            }
            println!("OK");
            Ok(())
        })(),
    };
    if let Err(e) = res {
        log::error(&format!("{e:#}"));
        std::process::exit(1);
    }
}

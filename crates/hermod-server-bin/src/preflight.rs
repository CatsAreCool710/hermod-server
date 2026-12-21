//! Share file and address checks. Only startup and setup claim sockets.
//! No database is created or migrated and no mail is sent.

use std::path::Path;

use anyhow::{Context, ensure};
use hermod_server::{WebPages, config::FileConfig, db::Db, email::Mailer};
use tokio::net::TcpListener;

pub struct Prepared {
    pub listener: TcpListener,
    pub web: Option<WebPages>,
}

fn writable(dir: &Path) -> anyhow::Result<()> {
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    tempfile::tempfile_in(dir)
        .with_context(|| format!("checking write access to {}", dir.display()))?;
    Ok(())
}

fn logs(path: &Path) -> anyhow::Result<()> {
    // Logging creates missing folders. Test their closest existing
    // ancestor without leaving the directories behind.
    let mut dir = path;
    while !dir.as_os_str().is_empty() && !dir.try_exists()? {
        dir = dir.parent().context("no accessible parent")?;
    }
    writable(dir)
}

async fn database(c: &FileConfig) -> anyhow::Result<()> {
    let path = &c.database.path;
    let parent = path.parent().context("missing database folder")?;
    writable(parent)?;
    if !path.try_exists()? {
        return Ok(());
    }
    ensure!(path.is_file(), "database path must name a regular file");
    // No create, truncate, migration or write to the database.
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)?;
    let db = Db::open_read_only(path).await?;
    let result = async {
        if db.check_migrations().await?
            && c.database.backup_before_migrate
            && let Some((version, _)) = db.pending_migrations().await?.first()
        {
            let copy = hermod_server::db::backup_path(path, *version);
            ensure!(
                !copy.try_exists()? || copy.is_file(),
                "the backup path is not a regular file"
            );
            let folder = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            ensure!(
                fs2::available_space(folder)? >= path.metadata()?.len(),
                "not enough space for the database backup"
            );
        }
        Ok(())
    }
    .await;
    db.close().await;
    result
}

async fn resources(c: &FileConfig) -> Vec<String> {
    let mut errors = Vec::new();
    if let Err(e) = Mailer::check(&c.email) {
        errors.push(format!("email: {e:#}"));
    }
    if c.federation.enabled
        && let Some(path) = &c.federation.block_file
        && let Err(e) = hermod_server::federation::read_block_file(path)
    {
        errors.push(format!(
            "reading the federation block file {}: {e}",
            path.display()
        ));
    }
    if let Some(dir) = &c.logging.directory
        && let Err(e) = logs(dir)
    {
        errors.push(format!("log folder {}: {e:#}", dir.display()));
    }
    if let Err(e) = database(c).await {
        errors.push(format!("database {}: {e:#}", c.database.path.display()));
    }
    errors
}

/// The service may already own its ports. The config parser checks the
/// socket addresses and rejects identical listeners. Catch overlapping
/// wildcard binds here without attempting to open any sockets.
pub async fn check(c: &FileConfig) -> anyhow::Result<()> {
    let mut errors = resources(c).await;
    let api = c.server.bind;
    if cfg!(feature = "web")
        && c.web.enabled()
        && let Some(web) = c.web.bind
        && web.port() != 0
        && web.port() == api.port()
        && web.is_ipv4() == api.is_ipv4()
        && (web.ip().is_unspecified() || api.ip().is_unspecified())
    {
        errors.push(format!("web.bind {web} overlaps server.bind {api}"));
    }
    ensure!(errors.is_empty(), "{}", errors.join("\n"));
    Ok(())
}

pub async fn prepare(c: &FileConfig) -> anyhow::Result<Prepared> {
    let mut errors = resources(c).await;
    // Hold both listeners until all binds are checked. In particular a
    // wildcard address and a specific address can claim the same port.
    let listener = TcpListener::bind(c.server.bind).await;
    if let Err(e) = &listener {
        errors.push(format!("listening on {}: {e}", c.server.bind));
    }
    let web = super::web_pages(&c.web).await;
    if let Err(e) = &web {
        errors.push(format!("{e:#}"));
    }
    ensure!(errors.is_empty(), "{}", errors.join("\n"));
    Ok(Prepared {
        listener: listener?,
        web: web?,
    })
}

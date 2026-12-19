use super::*;
use std::io::{IsTerminal, Write};
fn parse_id(text: &str) -> io::Result<(u64, u64)> {
    let bad = || io::Error::other("expected the complete ID from oxssh --forwards");
    let (a, b) = text.split_once('-').ok_or_else(bad)?;
    if a.len() != 16 || b.len() != 16 {
        return Err(bad());
    }
    Ok((
        u64::from_str_radix(a, 16).map_err(|_| bad())?,
        u64::from_str_radix(b, 16).map_err(|_| bad())?,
    ))
}

async fn rpc(path: PathBuf, owner: u32, op: u8, id: u64) -> io::Result<String> {
    let mut stream = UnixStream::connect(&path).await?;
    if peer_uid(&stream).ok() != Some(owner) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    stream.write_all(MAGIC).await?;
    stream.write_u8(op).await?;
    stream.write_u64(id).await?;
    let mut magic = [0; 8];
    stream.read_exact(&mut magic).await?;
    if &magic != MAGIC {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut result = String::new();
    stream
        .take(MAX as u64 + 1)
        .read_to_string(&mut result)
        .await?;
    if result.len() > MAX {
        return Err(io::ErrorKind::InvalidData.into());
    }
    result.retain(|c| c == '\n' || !c.is_control());
    Ok(result)
}

const HEADER: &str = "ID                                PID STATE DIRECTION KIND ENDPOINT";

struct Row {
    text: String,
    path: PathBuf,
    owner: u32,
    id: u64,
}

async fn scan(op: u8, target: Option<u64>, id: u64) -> io::Result<(Vec<Row>, usize)> {
    let uid = current_euid();
    let mut rows = Vec::new();
    let mut failures = 0;
    for entry in std::fs::read_dir("/tmp")?.flatten() {
        let name = entry.file_name();
        let Some(key) = name.to_str().and_then(|s| s.strip_prefix(PREFIX)) else {
            continue;
        };
        let mut fields = key.split('-');
        let (Some(owner), Some(pid), Some(instance), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let (Ok(owner), Ok(_), Ok(instance)) = (
            owner.parse::<u32>(),
            pid.parse::<u32>(),
            u64::from_str_radix(instance, 16),
        ) else {
            continue;
        };
        if (owner != 0 && owner != uid) || target.is_some_and(|t| t != instance) {
            continue;
        }
        let Ok(m) = entry.path().symlink_metadata() else {
            continue;
        };
        if !m.file_type().is_socket() || m.uid() != owner {
            continue;
        }
        match tokio::time::timeout(WAIT, rpc(entry.path(), owner, op, id)).await {
            Ok(Ok(reply)) => {
                for line in reply.lines() {
                    let (origin, record) =
                        parse_id(line.split_whitespace().next().unwrap_or_default())?;
                    if origin != instance {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    rows.push(Row {
                        text: line.to_owned(),
                        path: entry.path(),
                        owner,
                        id: record,
                    });
                }
            }
            Ok(Err(e))
                if matches!(
                    e.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                ) => {}
            _ => failures += 1,
        }
    }
    rows.sort_by(|a, b| a.text.cmp(&b.text));
    Ok((rows, failures))
}

fn show(rows: &[Row]) {
    println!("{HEADER}");
    for row in rows {
        println!("{}", row.text);
    }
}

fn check(failures: usize) -> io::Result<()> {
    if failures > 0 {
        return Err(io::Error::other(format!(
            "{failures} forwarding registry requests failed. Some entries may be unavailable."
        )));
    }
    Ok(())
}

fn confirm(confirmed: bool) -> io::Result<bool> {
    io::stdout().flush()?;
    if confirmed {
        return Ok(true);
    }
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        println!("Dry run. No changes made. Use --confirmed to prune without a prompt.");
        return Ok(false);
    }
    print!("Prune these disconnected entries? [y/N] ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    if matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        return Ok(true);
    }
    println!("Cancelled. No changes made.");
    Ok(false)
}

async fn prune(args: &[String]) -> io::Result<()> {
    let mut categories = Vec::new();
    let mut confirmed = false;
    for arg in args {
        if arg == "--confirmed" {
            if confirmed {
                return Err(io::Error::other("duplicate --confirmed"));
            }
            confirmed = true;
        } else {
            categories.push(arg.clone());
        }
    }
    let mask = category::parse(&categories)?;
    let (preview, failures) = scan(PREVIEW, None, mask).await?;
    check(failures)?;
    if preview.is_empty() {
        println!("No disconnected forwards matching the selected categories.");
        return Ok(());
    }
    println!("Would prune {} disconnected entries:", preview.len());
    show(&preview);
    if !confirm(confirmed)? {
        return Ok(());
    }
    let mut failures = 0;
    let mut stopping = 0;
    // Do not rerun the filter after confirmation. Contact only the original
    // process for each previewed ID. Its registry checks DETACHED atomically.
    for row in &preview {
        match tokio::time::timeout(WAIT, rpc(row.path.clone(), row.owner, PRUNE_ID, row.id)).await {
            Ok(Ok(reply)) if !reply.is_empty() => {
                print!("{reply}");
                stopping += 1;
            }
            Ok(Ok(_)) => {}
            _ => failures += 1,
        }
    }
    println!(
        "Shutdown requested for {stopping} of {} previewed entries.",
        preview.len()
    );
    let (remaining, unavailable) = scan(0, None, 0).await?;
    if !remaining.is_empty() {
        let selected: std::collections::HashSet<_> =
            preview.iter().map(|row| (&row.path, row.id)).collect();
        println!("Kept open ({}):", remaining.len());
        println!("{HEADER}");
        for row in remaining {
            let active = row.text.split_whitespace().nth(2) == Some("active");
            let reason = match (selected.contains(&(&row.path, row.id)), active) {
                (true, true) => "reconnected",
                (true, false) => "not stopped",
                (false, true) => "active",
                (false, false) => "outside preview",
            };
            println!("{} ({reason})", row.text);
        }
    } else if unavailable == 0 && failures == 0 {
        println!("No forwards left open.");
    }
    check(failures + unavailable)
}

pub async fn query(args: &[String]) -> io::Result<()> {
    let (op, target, id) = match args {
        [] => (0, None, 0),
        [s] if s == "list" => (0, None, 0),
        [s, rest @ ..] if s == "prune" => return prune(rest).await,
        [s, key] if s == "stop" => {
            let (owner, id) = parse_id(key)?;
            (1, Some(owner), id)
        }
        _ => {
            return Err(io::Error::other(
                "usage: oxssh --forwards [list | stop ID | prune [--confirmed] CATEGORY...]",
            ));
        }
    };
    let (rows, failures) = scan(op, target, id).await?;
    if !rows.is_empty() {
        show(&rows);
    } else if op == 1 {
        return Err(io::Error::other("forward not found for this user"));
    } else if failures == 0 {
        println!("No forwards.");
    }
    check(failures)
}

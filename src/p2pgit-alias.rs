//! Alias `p2pgit` for the canonical `git_torrent` binary.
use std::process::{Command, ExitCode};

fn main() -> ExitCode {
    let sibling = std::env::current_exe().ok().map(|mut path| {
        path.set_file_name(format!("git_torrent{}", std::env::consts::EXE_SUFFIX));
        path
    });
    let mut command = match sibling {
        Some(path) if path.exists() => Command::new(path),
        _ => Command::new(format!("git_torrent{}", std::env::consts::EXE_SUFFIX)),
    };
    command.args(std::env::args_os().skip(1));
    match command.status() {
        Ok(status) => u8::try_from(status.code().unwrap_or(1)).unwrap_or(1).into(),
        Err(error) => {
            eprintln!("failed to execute git_torrent: {error}");
            ExitCode::from(1)
        }
    }
}

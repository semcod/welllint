//! Keep the engine, exit codes and JSON contract identical across language adapters.
use std::{env, process::Command, process::ExitCode};

fn main() -> ExitCode {
    let binary = env::var_os("WELLLINT_PYTHON").unwrap_or_else(|| {
        if cfg!(windows) {
            "python".into()
        } else {
            "python3".into()
        }
    });
    let result = Command::new(binary)
        .args(["-I", "-m", "welllint"])
        .args(env::args_os().skip(1))
        .status();
    match result {
        Ok(status) => ExitCode::from(status.code().unwrap_or(2) as u8),
        Err(_) => {
            eprintln!("Could not launch Python. Set WELLLINT_PYTHON to the Welllint environment.");
            ExitCode::from(2)
        }
    }
}

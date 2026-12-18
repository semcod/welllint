//! Keep the engine, exit codes and JSON contract identical across language adapters.
use std::{env, process::Command, process::ExitCode};

const RUNNER: &str = include_str!("welllint/_adapter.py");
const VERSION: &str = include_str!("../VERSION");

fn main() -> ExitCode {
    let binary = env::var_os("WELLLINT_PYTHON").unwrap_or_else(|| {
        if cfg!(windows) {
            "python".into()
        } else {
            "python3".into()
        }
    });
    let result = Command::new(binary)
        .args(["-IB", "-c", RUNNER, VERSION.trim()])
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

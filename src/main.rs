#![forbid(unsafe_code)]

use std::process::ExitCode as StdExitCode;

#[tokio::main]
async fn main() -> StdExitCode {
    let code = zecli::run_from_args(std::env::args_os()).await;
    StdExitCode::from(code as u8)
}

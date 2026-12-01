use std::process::ExitCode;

fn main() -> ExitCode {
    match password_cracking::cli::run() {
        Ok(password_cracking::cli::CliOutcome::Success) => ExitCode::SUCCESS,
        Ok(password_cracking::cli::CliOutcome::NotFound) => ExitCode::from(1),
        Ok(password_cracking::cli::CliOutcome::Interrupted(code)) => ExitCode::from(code),
        Err(err) => {
            eprintln!("Error: {err:?}");
            ExitCode::from(2)
        }
    }
}

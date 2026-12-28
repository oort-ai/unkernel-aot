use std::io::{BufReader, stdin, stdout};
use std::process::ExitCode;

use unkernel_mcp::config::{Config, ParseOutcome};
use unkernel_mcp::run_stdio;

fn main() -> ExitCode {
    match Config::parse(std::env::args().skip(1)) {
        Ok(ParseOutcome::Help(text)) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Ok(ParseOutcome::Version(text)) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Ok(ParseOutcome::Run(config)) => {
            let reader = BufReader::new(stdin().lock());
            let writer = stdout().lock();
            if let Err(err) = run_stdio(config, reader, writer) {
                eprintln!("unkernel-mcp: {err}");
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(err) => {
            eprintln!("unkernel-mcp: {err}");
            ExitCode::from(2)
        }
    }
}

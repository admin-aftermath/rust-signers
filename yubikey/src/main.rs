mod error;
mod jsonrpc;
mod yubikey_handler;
mod yubikey_signer;
use crate::error::{AppError, SignerError};
use crate::jsonrpc::process_call_command;
use crate::yubikey_handler::device::RealSmartCard;
use crate::yubikey_handler::YubiKeyHandler;
use crate::yubikey_signer::{Cli, Commands};
use clap::Parser;
use std::io::{stdin, stdout, BufReader};

fn main() {
    let cli = Cli::parse();
    let is_jsonrpc_call = matches!(&cli.command, Commands::Call);

    if let Err(error) = run(cli) {
        if !is_jsonrpc_call {
            eprintln!("{error:#}");
            std::process::exit(exit_code(error.exit_kind()));
        }
    }
}

fn run(cli: Cli) -> Result<(), AppError> {
    let verbose = yubikey_signer::is_verbose(&cli);
    if matches!(&cli.command, Commands::Call) {
        // The devices are opened only once the request is read, so that failing to open any is
        // reported under the request's id.
        return process_call_command(
            || build_handlers(verbose),
            BufReader::new(stdin()),
            &mut stdout(),
        );
    }
    yubikey_signer::execute_with_devices(cli, build_handlers(verbose)?)
}

/// A handler for every connected YubiKey; none connected is an error.
fn build_handlers(verbose: bool) -> Result<Vec<YubiKeyHandler>, AppError> {
    let devices = RealSmartCard::connected()?;
    if devices.is_empty() {
        return Err(SignerError::NoDevices.into());
    }
    Ok(devices
        .into_iter()
        .map(|(serial, device)| {
            YubiKeyHandler::new_with_device(Box::new(device), verbose).with_serial(serial)
        })
        .collect())
}

fn exit_code(kind: ExitKind) -> i32 {
    match kind {
        ExitKind::Generic => 1,
        ExitKind::Usage => 64,
        ExitKind::Unavailable => 69,
        ExitKind::Permission => 77,
        ExitKind::Software => 70,
    }
}

impl AppError {
    fn exit_kind(&self) -> ExitKind {
        match self {
            AppError::Signer(SignerError::InvalidSlotNumber) => ExitKind::Usage,
            AppError::Signer(SignerError::KeyAlreadyExists) => ExitKind::Usage,
            AppError::Signer(SignerError::AuthenticationFailed) => ExitKind::Permission,
            AppError::Signer(SignerError::NoDevices | SignerError::YubiKey(_)) => {
                ExitKind::Unavailable
            }
            AppError::Signer(_) => ExitKind::Software,
            _ => ExitKind::Generic,
        }
    }
}

enum ExitKind {
    Generic,
    Usage,
    Unavailable,
    Permission,
    Software,
}

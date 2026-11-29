//! A read-only secretspec.provider/1 endpoint for an explicitly selected pool.

mod broker;
mod handler;

use handler::{Backend, PrivilegedEndpoint};
use secretspec_ipc::provider::serve_provider;
use secretspec_ipc::server::ServerConfig;
use std::path::PathBuf;

#[cfg(feature = "conformance")]
const USAGE: &str =
    "usage: sudo-secretspec-endpoint [--conformance | --client ABSOLUTE_PATH --pool NAME]";

#[cfg(not(feature = "conformance"))]
const USAGE: &str = "usage: sudo-secretspec-endpoint --client ABSOLUTE_PATH --pool NAME";

// The pool selector has the same shape as a pool name in the installed registry.
fn valid_pool(pool: &str) -> bool {
    !pool.is_empty()
        && pool.len() <= 64
        && pool.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' | b'A'..=b'Z' => true,
            b'0'..=b'9' | b'_' | b'-' => index > 0,
            _ => false,
        })
}

fn backend() -> Result<Backend, ()> {
    let mut arguments = std::env::args_os().skip(1);
    let backend = match arguments.next() {
        #[cfg(feature = "conformance")]
        None => Backend::Conformance,
        #[cfg(feature = "conformance")]
        Some(argument) if argument == "--conformance" => Backend::Conformance,
        Some(argument) if argument == "--client" => {
            let path = PathBuf::from(arguments.next().ok_or(())?);
            if !path.is_absolute() || arguments.next().as_deref() != Some("--pool".as_ref()) {
                return Err(());
            }
            let pool = arguments.next().ok_or(())?.into_string().map_err(|_| ())?;
            if !valid_pool(&pool) {
                return Err(());
            }
            Backend::Client { path, pool }
        }
        _ => return Err(()),
    };
    if arguments.next().is_some() {
        return Err(());
    }
    Ok(backend)
}

#[tokio::main]
async fn main() {
    let Ok(backend) = backend() else {
        eprintln!("{USAGE}");
        std::process::exit(2);
    };
    if serve_provider(
        tokio::io::stdin(),
        tokio::io::stdout(),
        PrivilegedEndpoint::new(backend),
        ServerConfig::default(),
    )
    .await
    .is_err()
    {
        std::process::exit(1);
    }
}

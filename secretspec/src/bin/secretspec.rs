use std::process::{ExitCode, Termination};

fn main() -> ExitCode {
    // Packages install the Git and Docker credential helpers as links to this
    // binary, so the name it was started by selects the program. Cargo installs
    // and Windows releases ship the standalone helper binaries instead.
    #[cfg(unix)]
    {
        let invoked = std::env::args_os().next().unwrap_or_default();
        match std::path::Path::new(&invoked)
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
        {
            // Like its standalone binary, this keeps Rust's SIGPIPE handling.
            Some("docker-credential-secretspec") => {
                return secretspec::integration::docker::main();
            }
            Some("git-credential-secretspec") => {
                restore_sigpipe();
                return secretspec::integration::git::main().report();
            }
            _ => {}
        }

        restore_sigpipe();
    }

    secretspec::cli::main().report()
}

// Rust's runtime ignores SIGPIPE by default, turning a closed pipe (e.g.
// `secretspec check | head`) into an EPIPE error instead of a quiet exit.
// Restore the default disposition so a broken pipe just terminates us,
// matching standard Unix CLI behavior.
#[cfg(unix)]
fn restore_sigpipe() {
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

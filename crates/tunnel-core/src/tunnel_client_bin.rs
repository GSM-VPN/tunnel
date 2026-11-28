//! Tunnel client process controlled by a parent application.
//!
//! Configuration is read from standard input as `key=value` lines ended by an
//! empty line, so the private key never appears in the argument list. Closing
//! standard input, or writing `stop`, disconnects. Because a dead parent closes
//! the pipe, the tunnel cannot outlive the application that started it.
//!
//! Status lines on standard output:
//! `state connecting`, `state connected`, `state reconnecting`,
//! `error <code> <detail>`, and `state stopped`.

mod client;

fn main() {
    let code = match client::run() {
        Ok(()) => 0,
        Err(error) => {
            client::report(&format!("error {} {}", error.code, error.detail));
            1
        }
    };
    client::report("state stopped");
    std::process::exit(code);
}

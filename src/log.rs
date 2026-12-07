//! Minimal timestamped logging to stderr (what `docker logs` shows).

fn line(level: &str, msg: &str) {
    eprintln!("{} {level} {msg}", chrono::Local::now().format("%Y-%m-%d %H:%M:%S"));
}

pub fn info(msg: &str) {
    line("INFO ", msg);
}

pub fn warn(msg: &str) {
    line("WARN ", msg);
}

pub fn error(msg: &str) {
    line("ERROR", msg);
}

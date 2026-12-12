//! Zero-dependency compile-time pre-compression for embedded Web UI assets.
//! Stores gzipped asset payloads in OUT_DIR so the static ARM64 binary avoids
//! embedding ~760 KiB of uncompressed JS/CSS/HTML in `.rodata`.

#[path = "src/gzip.rs"]
mod gzip;

use std::env;
use std::fs;
use std::path::Path;

const ASSETS: &[(&str, &str)] = &[
    ("src/ui.html", "ui.html.gz"),
    ("src/login.html", "login.html.gz"),
    ("src/terminal.html", "terminal.html.gz"),
    ("src/brand-icon.svg", "brand-icon.svg.gz"),
    ("src/dashboard.css", "dashboard.css.gz"),
    ("src/terminal.css", "terminal.css.gz"),
    ("src/login.css", "login.css.gz"),
    ("src/dashboard.js", "dashboard.js.gz"),
    ("src/mihomo-ui.js", "mihomo-ui.js.gz"),
    ("src/security-ui.js", "security-ui.js.gz"),
    ("src/components-ui.js", "components-ui.js.gz"),
    ("src/terminal-ui.js", "terminal-ui.js.gz"),
    ("src/login-ui.js", "login-ui.js.gz"),
    ("src/vendor/xterm.js", "xterm.js.gz"),
    ("src/vendor/xterm.css", "xterm.css.gz"),
];

fn main() {
    let out_dir = env::var("OUT_DIR").expect("OUT_DIR is set by Cargo");
    let out_path = Path::new(&out_dir);
    println!("cargo:rerun-if-changed=src/gzip.rs");
    for &(src, dst) in ASSETS {
        println!("cargo:rerun-if-changed={src}");
        let raw = fs::read(src).unwrap_or_else(|e| panic!("failed to read {src}: {e}"));
        let compressed = gzip::compress(&raw);
        let roundtrip = gzip::decompress(&compressed)
            .unwrap_or_else(|e| panic!("gzip roundtrip verify failed for {src}: {e}"));
        assert_eq!(roundtrip, raw, "gzip roundtrip mismatch for {src}");
        fs::write(out_path.join(dst), &compressed)
            .unwrap_or_else(|e| panic!("failed to write {dst}: {e}"));
    }
}

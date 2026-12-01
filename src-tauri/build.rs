fn main() {
    // The --simulate demo (made-up malware for screenshots and UI work) is built into debug
    // builds and into release builds made with `--features demo`, never into the published exe:
    // its fake scenarios (a hidden updater, port 4444, uploads to a Telegram bot, DNS tunnelling)
    // read like malware to antivirus heuristics and machine-learning scanners.
    println!("cargo::rustc-check-cfg=cfg(demo)");
    if std::env::var("PROFILE").as_deref() == Ok("debug") || std::env::var_os("CARGO_FEATURE_DEMO").is_some() {
        println!("cargo::rustc-cfg=demo");
    }
    tauri_build::build()
}

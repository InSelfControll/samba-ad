//! Step output: numbered steps, ok/skip/changed lines, final summary.

use std::sync::atomic::{AtomicUsize, Ordering};

static STEP: AtomicUsize = AtomicUsize::new(0);

pub fn step(title: &str) {
    let n = STEP.fetch_add(1, Ordering::SeqCst) + 1;
    println!("\n[{n}] {title}");
}

pub fn ok(msg: &str) {
    println!("    ok      {msg}");
}

pub fn changed(msg: &str) {
    println!("    changed {msg}");
}

pub fn skip(msg: &str) {
    println!("    skip    {msg}");
}

pub fn warn(msg: &str) {
    println!("    WARN    {msg}");
}

pub fn info(msg: &str) {
    println!("            {msg}");
}

pub fn check(ok: bool, name: &str, detail: &str) {
    println!("    {} {name}: {detail}", if ok { "ok  " } else { "FAIL" });
}

pub fn changed_or_ok(changed_: bool, msg: &str) {
    if changed_ {
        changed(msg)
    } else {
        ok(msg)
    }
}

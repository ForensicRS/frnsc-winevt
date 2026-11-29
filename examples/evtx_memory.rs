//! Peak resident memory of reading an `.evtx` as the log grows (forensic-rs ADR-0008).
//!
//! ```text
//! cargo run --release --example evtx_memory -- generate <out.evtx> <chunks>
//! cargo run --release --example evtx_memory -- read <log.evtx>
//! ```
//!
//! `generate` writes a synthetic log: the file header of the crate's own checked-in sample
//! followed by its first chunk repeated `<chunks>` times (64 KiB each, so 16384 chunks is
//! 1 GiB). The header is left as it is; extra chunk slots are a routine sight on a live log.
//! `read` streams every record and prints the count and the peak resident set (`VmHWM` from
//! `/proc/self/status`, Linux only). Run each in its own process, so the peak is the read's.

use std::fs::File;
use std::io::{BufWriter, Write};

use forensic_rs::prelude::*;
use frnsc_winevt::evtx::reader::EvtxEventLogReader;

const SAMPLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/artifacts/C/Windows/System32/winevt/Logs/Microsoft-Windows-Dhcp-Client%4Admin.evtx"
);
const HEADER: usize = 4096;
const CHUNK: usize = 65536;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, out, chunks] if cmd == "generate" => generate(out, chunks.parse()?),
        [cmd, log] if cmd == "read" => read(log),
        _ => {
            eprintln!("usage: evtx_memory generate <out.evtx> <chunks> | read <log.evtx>");
            std::process::exit(2);
        }
    }
}

fn generate(out: &str, chunks: usize) -> Result<(), Box<dyn std::error::Error>> {
    let sample = std::fs::read(SAMPLE)?;
    let (header, chunk) = (&sample[..HEADER], &sample[HEADER..HEADER + CHUNK]);
    let mut w = BufWriter::new(File::create(out)?);
    w.write_all(header)?;
    for _ in 0..chunks {
        w.write_all(chunk)?;
    }
    w.flush()?;
    println!("wrote {out}: {} bytes", HEADER + chunks * CHUNK);
    Ok(())
}

fn read(log: &str) -> Result<(), Box<dyn std::error::Error>> {
    let file = StdVirtualFS::new().open(FPath::new(log))?;
    let reader = EvtxEventLogReader::open(into_read_at(file)?)?;
    let mut records = reader.query(&EventLogQuery::new())?;
    let mut count = 0u64;
    while records.next()?.is_some() {
        count += 1;
    }
    println!("records: {count}  peak RSS: {} KiB", peak_rss_kib());
    Ok(())
}

/// `VmHWM` (peak resident set) in KiB, or `n/a` where `/proc` has no such field.
fn peak_rss_kib() -> String {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1).map(str::to_string))
        })
        .unwrap_or_else(|| "n/a".to_string())
}

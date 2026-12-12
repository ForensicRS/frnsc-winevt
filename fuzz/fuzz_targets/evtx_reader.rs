//! `cargo +nightly fuzz run evtx_reader`: a hostile `.evtx` file opened and streamed to the end
//! through the public reader. No input may panic, hang or allocate without bound: a timeout or an
//! out-of-memory report from libFuzzer is a finding, like a crash.
//!
//! Seed: the real fixture under `artifacts/` (copy it into `fuzz/corpus/evtx_reader/`).
#![no_main]

use forensic_rs::prelude::*;
use frnsc_winevt::evtx::reader::EvtxEventLogReader;
use libfuzzer_sys::fuzz_target;

/// More `next()` calls than any fuzz-sized log holds records: a stream still going past this
/// never ends.
const MAX_CALLS: usize = 1_000_000;

fuzz_target!(|data: &[u8]| {
    let Ok(reader) = EvtxEventLogReader::from_bytes(data.to_vec()) else {
        return;
    };
    let _ = reader.truncation();
    if let Ok(channels) = reader.channels() {
        for channel in channels.iter().take(16) {
            let _ = reader.event_count(channel);
        }
    }
    let Ok(mut records) = reader.query(&EventLogQuery::new()) else {
        return;
    };
    for _ in 0..MAX_CALLS {
        match records.next() {
            Ok(Some(_)) => {}
            Ok(None) => return,
            Err(_) => {}
        }
    }
    panic!("the record stream did not end after {MAX_CALLS} calls");
});

//! `cargo +nightly fuzz run evt_reader`: a hostile legacy `.evt` file parsed and iterated through
//! the public reader. No input may panic, hang or allocate without bound.
#![no_main]

use forensic_rs::prelude::*;
use frnsc_winevt::evt::reader::EvtEventLogReader;
use libfuzzer_sys::fuzz_target;

const MAX_CALLS: usize = 1_000_000;

fuzz_target!(|data: &[u8]| {
    let Ok(reader) = EvtEventLogReader::from_bytes(data, "Application") else {
        return;
    };
    let _ = reader.channels();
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

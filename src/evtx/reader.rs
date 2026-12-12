//! [`EventLogReader`] over a `.evtx` file, streamed one chunk at a time.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, OnceLock};

use forensic_rs::prelude::*;

use crate::evtx::binxml::{ChunkContext, decode_record_fragment};
use crate::evtx::chunk::{EVTX_CHUNK_HEADER_SIZE, EVTX_CHUNK_SIZE, EvtxChunkHeader};
use crate::evtx::file_header::{EVTX_FILE_HEADER_BLOCK_SIZE, EvtxFileHeader};
use crate::evtx::mapping::map_event;
use crate::evtx::record::{EVTX_RECORD_MAGIC, EvtxRecordHeader};
use crate::evtx::xml::XmlNode;

/// Set on a record's `data` map when the *chunk* it came from failed its
/// CRC-32 self-check (see `evtx::chunk`) — only ever inserted when `false`,
/// since an always-present `true` on every ordinary record would just be
/// noise; its absence means the chunk's checksum was valid.
const CHUNK_CHECKSUM_VALID_FIELD: &str = "evtx.chunk.checksum_valid";
/// Same, for the file-level header checksum (see `evtx::file_header`).
const FILE_CHECKSUM_VALID_FIELD: &str = "evtx.file.checksum_valid";
/// Set when a record's physical header parsed but its BinXML content did
/// not decode into a recognizable `Event` element — the record still
/// appears (with only `record_id`/`timestamp` from its header reliable),
/// rather than vanishing with no trace, per the "never silently lose
/// evidence a record existed" rule.
const DECODE_ERROR_FIELD: &str = "evtx.record.decode_error";

/// Reads a `.evtx` file one 64 KiB chunk at a time (forensic-rs ADR-0008:
/// resident memory does not grow with the log).
///
/// Opening reads only the 4096-byte file header. Each [`query`] streams the
/// chunks through the [`ReadAt`] source: one chunk buffer plus that chunk's
/// decoded records are resident at a time, whatever the size of the log. The
/// string and template tables BinXML refers to are per chunk, so no state is
/// carried from one chunk to the next.
///
/// Chunks are located by dividing the file into fixed `EVTX_CHUNK_SIZE`
/// slices after the file header, not by trusting the header's `chunk_count`
/// — a chunk slot that was pre-allocated but never written (no valid
/// `ElfChnk\0` magic) is silently skipped rather than treated as a hard
/// error, since that's routine for a live or recently-created event log
/// file. A structurally corrupt record (bad signature, size or trailing size
/// copy) can't say where the next one starts, so the scan looks for the next
/// offset that frames a whole record (signature, size and matching trailing
/// copy) and goes on from there. Each such skip is one `Err` from the stream,
/// after that chunk's records, naming the chunk, the offset and the bytes
/// skipped; the stream then goes on with the next chunk, so the `Err` is not
/// the end of the log. A record whose BinXML fails to decode is not skipped:
/// it surfaces carrying `evtx.record.decode_error`. A read error on the source
/// ends the stream with an `Err` after every record already yielded.
///
/// File- and chunk-level CRC-32 mismatches (see `evtx::file_header`,
/// `evtx::chunk`) don't fail the read either — a dirty/partially-flushed log
/// is real evidence, not corruption to reject — but they *are* propagated
/// onto every affected record (`evtx.file.checksum_valid`/
/// `evtx.chunk.checksum_valid`, set to `false`) so the anomaly reaches the caller instead
/// of being silently discarded after the check runs.
///
/// [`query`]: EventLogReader::query
pub struct EvtxEventLogReader {
    source: Arc<dyn ReadAt>,
    header: EvtxFileHeader,
    /// Whole chunk slots after the file header, from the file length.
    chunk_slots: u64,
    /// Bytes of a final, partial chunk slot (the file was cut mid-chunk).
    partial_chunk: usize,
    /// Records per channel, computed by the first `channels()`/`event_count()`
    /// call. Bounded by the number of distinct channels, not of records.
    channel_counts: OnceLock<BTreeMap<String, u64>>,
}

impl EvtxEventLogReader {
    /// Opens a log over a positional source, reading only its file header.
    /// Build the source from an opened file with
    /// [`into_read_at`].
    pub fn open(source: Arc<dyn ReadAt>) -> ForensicResult<Self> {
        let size = source.size();
        let mut buf = vec![0u8; size.min(EVTX_FILE_HEADER_BLOCK_SIZE as u64) as usize];
        source.read_exact_at(0, &mut buf)?;
        // A file shorter than the header block fails here, in the header's own
        // size check, exactly as an in-memory buffer of that length would.
        let header = EvtxFileHeader::parse(&buf)?;
        let body = size.saturating_sub(EVTX_FILE_HEADER_BLOCK_SIZE as u64);
        let chunk_slots = body / EVTX_CHUNK_SIZE as u64;
        let partial_chunk = (body % EVTX_CHUNK_SIZE as u64) as usize;
        Ok(Self {
            source,
            header,
            chunk_slots,
            partial_chunk,
            channel_counts: OnceLock::new(),
        })
    }

    /// Opens a log held in memory. For tests and small inputs; evidence-sized
    /// logs should go through [`open`](Self::open) so they are not copied
    /// into memory first.
    pub fn from_bytes(bytes: Vec<u8>) -> ForensicResult<Self> {
        Self::open(Arc::new(BytesReadAt(bytes)))
    }

    /// The parsed file header.
    pub fn header(&self) -> &EvtxFileHeader {
        &self.header
    }

    /// Why the file is shorter than it should be, if it is: it ends in a partial
    /// chunk, or holds fewer whole chunks than its header declares. A header that
    /// declares *fewer* chunks than the file holds is not flagged: a dirty, live
    /// log routinely under-reports.
    pub fn truncation(&self) -> Option<String> {
        let declared = u64::from(self.header.chunk_count);
        if self.partial_chunk == 0 && self.chunk_slots >= declared {
            return None;
        }
        Some(format!(
            "log truncated: the header declares {declared} chunk(s), the file holds {} whole \
             chunk(s) and {} trailing byte(s)",
            self.chunk_slots, self.partial_chunk
        ))
    }

    /// `report_problems`: whether truncation and skipped corrupt records come out as `Err`s
    /// (a record query) or are left out (a summary, like the channel counts).
    fn stream(&self, query: EventLogQuery, report_problems: bool) -> ChunkStream<'_> {
        ChunkStream {
            reader: self,
            query,
            next_chunk: 0,
            buf: Vec::new(),
            pending: VecDeque::new(),
            problems: VecDeque::new(),
            report_problems,
            done: false,
        }
    }

    fn channel_counts(&self) -> ForensicResult<&BTreeMap<String, u64>> {
        if let Some(counts) = self.channel_counts.get() {
            return Ok(counts);
        }
        let mut counts = BTreeMap::new();
        // A summary, not the record stream: truncation is reported by `query()`.
        let mut records = self.stream(EventLogQuery::new(), false);
        while let Some(record) = records.next()? {
            if let Some(channel) = record.channel {
                *counts.entry(channel).or_insert(0) += 1;
            }
        }
        Ok(self.channel_counts.get_or_init(|| counts))
    }
}

/// The first offset in `from..limit` where a whole record frames: its signature, a size that fits
/// and a trailing size copy that matches. Where a scan resumes after a corrupt record.
fn next_record_at(chunk_bytes: &[u8], from: usize, limit: usize) -> Option<usize> {
    let window = chunk_bytes.get(..limit)?;
    (from..limit.saturating_sub(3)).find(|&at| {
        window.get(at..at + 4) == Some(&EVTX_RECORD_MAGIC[..])
            && EvtxRecordHeader::parse_at(window, at).is_ok()
    })
}

/// Records of one chunk, in physical order, and a line for each corrupt record the scan skipped.
/// See [`EvtxEventLogReader`] for what is skipped, kept and flagged.
fn decode_chunk(chunk_bytes: &[u8], file_checksum_valid: bool) -> (Vec<EventRecord>, Vec<String>) {
    let mut records = Vec::new();
    let mut problems = Vec::new();
    let Ok(chunk_header) = EvtxChunkHeader::parse(chunk_bytes) else {
        return (records, problems); // never-written / unallocated chunk slot
    };
    let chunk_checksum_valid =
        chunk_header.events_checksum_valid && chunk_header.header_checksum_valid;

    let ctx = ChunkContext::new(chunk_bytes);
    let scan_limit = (chunk_header.free_space_offset as usize).min(chunk_bytes.len());
    let mut offset = EVTX_CHUNK_HEADER_SIZE;
    while offset + 4 <= scan_limit {
        let (record_header, _binxml, next_offset) =
            match EvtxRecordHeader::parse_at(chunk_bytes, offset) {
                Ok(parsed) => parsed,
                Err(e) => match next_record_at(chunk_bytes, offset + 1, scan_limit) {
                    Some(next) => {
                        problems.push(format!(
                            "corrupt record at chunk offset {offset} ({e}): skipped {} byte(s) \
                             to the next record, at offset {next}",
                            next - offset
                        ));
                        offset = next;
                        continue;
                    }
                    None => {
                        problems.push(format!(
                            "corrupt record at chunk offset {offset} ({e}): no whole record \
                             after it, {} byte(s) up to the chunk's free-space offset not read",
                            scan_limit - offset
                        ));
                        break;
                    }
                },
            };
        let binxml_start = offset + 24;
        let binxml_end = offset + record_header.size as usize - 4;

        let mut record = match decode_record_fragment(&ctx, binxml_start, binxml_end) {
            Ok(nodes) => match nodes.into_iter().find_map(|node| match node {
                XmlNode::Element(e) if e.name == "Event" => Some(e),
                _ => None,
            }) {
                Some(event) => {
                    map_event(&event, record_header.record_id, record_header.timestamp())
                }
                None => empty_record_with_decode_error(
                    &record_header,
                    "BinXML fragment decoded but contained no Event root element",
                ),
            },
            Err(e) => empty_record_with_decode_error(&record_header, &e.to_string()),
        };

        if !file_checksum_valid {
            record.data.insert(
                text_owned(FILE_CHECKSUM_VALID_FIELD.to_string()),
                Field::from(false),
            );
        }
        if !chunk_checksum_valid {
            record.data.insert(
                text_owned(CHUNK_CHECKSUM_VALID_FIELD.to_string()),
                Field::from(false),
            );
        }
        records.push(record);

        offset = next_offset;
    }
    (records, problems)
}

/// The [`EventLogIterator`] behind [`EvtxEventLogReader::query`]: reads one
/// chunk into a reused buffer, decodes it, and hands its matching records out
/// before reading the next. A final partial chunk is zero-filled and decoded
/// too: the records it frames are real evidence (when the cut falls inside the
/// chunk's records, its CRC fails and they carry `evtx.chunk.checksum_valid:
/// false`). A chunk's skipped corrupt records are one `Err` each, after its
/// records; the stream goes on after them. Then, if the log is truncated, one
/// `Err` says so, after every record.
struct ChunkStream<'a> {
    reader: &'a EvtxEventLogReader,
    query: EventLogQuery,
    next_chunk: u64,
    buf: Vec<u8>,
    pending: VecDeque<EventRecord>,
    /// The current chunk's skipped corrupt records, handed out after its records.
    problems: VecDeque<String>,
    report_problems: bool,
    done: bool,
}

impl EventLogIterator for ChunkStream<'_> {
    fn next(&mut self) -> ForensicResult<Option<EventRecord>> {
        loop {
            while let Some(record) = self.pending.pop_front() {
                if self.query.matches(&record) {
                    return Ok(Some(record));
                }
            }
            if let Some(problem) = self.problems.pop_front() {
                return Err(ForensicError::invalid_format("evtx", problem));
            }
            if self.done {
                return Ok(None);
            }
            let partial = self.next_chunk == self.reader.chunk_slots;
            if self.next_chunk > self.reader.chunk_slots
                || (partial && self.reader.partial_chunk == 0)
            {
                self.done = true;
                return match self.reader.truncation() {
                    Some(why) if self.report_problems => {
                        Err(ForensicError::invalid_format("evtx", why))
                    }
                    _ => Ok(None),
                };
            }
            let offset =
                EVTX_FILE_HEADER_BLOCK_SIZE as u64 + self.next_chunk * EVTX_CHUNK_SIZE as u64;
            self.next_chunk += 1;
            let len = if partial {
                self.reader.partial_chunk
            } else {
                EVTX_CHUNK_SIZE
            };
            self.buf.clear();
            self.buf.resize(EVTX_CHUNK_SIZE, 0);
            if let Err(e) = self
                .reader
                .source
                .read_exact_at(offset, &mut self.buf[..len])
            {
                self.done = true;
                return Err(ForensicError::io_error_with_source(
                    e,
                    format!("evtx: reading chunk at offset {offset}"),
                ));
            }
            let chunk = self.next_chunk - 1;
            let (records, problems) = decode_chunk(&self.buf, self.reader.header.checksum_valid);
            self.pending.extend(records);
            if self.report_problems {
                self.problems.extend(
                    problems
                        .into_iter()
                        .map(|p| format!("chunk {chunk} (file offset {offset}): {p}")),
                );
            }
        }
    }
}

/// An in-memory [`ReadAt`], behind [`EvtxEventLogReader::from_bytes`].
struct BytesReadAt(Vec<u8>);

impl ReadAt for BytesReadAt {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let Ok(start) = usize::try_from(offset) else {
            return Ok(0);
        };
        let Some(rest) = self.0.get(start..) else {
            return Ok(0);
        };
        let n = rest.len().min(buf.len());
        buf[..n].copy_from_slice(&rest[..n]);
        Ok(n)
    }

    fn size(&self) -> u64 {
        self.0.len() as u64
    }
}

fn empty_record_with_decode_error(header: &EvtxRecordHeader, error: &str) -> EventRecord {
    let mut data = std::collections::BTreeMap::new();
    data.insert(
        text_owned(DECODE_ERROR_FIELD.to_string()),
        Field::from(error.to_string()),
    );
    EventRecord {
        record_id: header.record_id,
        event_id: None,
        timestamp: header.timestamp(),
        provider: None,
        channel: None,
        severity: None,
        computer: None,
        user_sid: None,
        data,
    }
}

impl EventLogReader for EvtxEventLogReader {
    /// Every channel the log's records name, sorted. Streams the whole log
    /// once; the counts are kept for later calls.
    fn channels(&self) -> ForensicResult<Vec<String>> {
        Ok(self.channel_counts()?.keys().cloned().collect())
    }

    fn query(&self, query: &EventLogQuery) -> ForensicResult<Box<dyn EventLogIterator + '_>> {
        Ok(Box::new(self.stream(query.clone(), true)))
    }

    fn event_count(&self, channel: &str) -> ForensicResult<u64> {
        Ok(self.channel_counts()?.get(channel).copied().unwrap_or(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evtx::testdata::{
        build_evtx_file, build_evtx_file_with_records, build_evtx_file_with_undecodable_record,
    };

    /// Every item of a query: the records' ids, and the errors' text, in order.
    fn items(reader: &EvtxEventLogReader) -> Vec<Result<u64, String>> {
        let mut records = reader.query(&EventLogQuery::new()).unwrap();
        let mut out = Vec::new();
        for _ in 0..100 {
            match records.next() {
                Ok(Some(record)) => out.push(Ok(record.record_id)),
                Ok(None) => return out,
                Err(e) => out.push(Err(e.to_string())),
            }
        }
        panic!("the stream did not end: {out:?}");
    }

    /// The review's case: one bad record header used to drop the rest of its chunk, with no
    /// error. The scan now goes on at the next whole record and says what it skipped.
    #[test]
    fn a_corrupt_record_is_skipped_to_the_next_one_and_reported() {
        let (mut file, offsets) = build_evtx_file_with_records("System", 4);
        let at = EVTX_FILE_HEADER_BLOCK_SIZE + offsets[1];
        file[at] = b'X'; // record 2's signature
        let items = items(&EvtxEventLogReader::from_bytes(file).unwrap());
        assert_eq!(items.len(), 4, "{items:?}");
        assert_eq!(items[..3], [Ok(1), Ok(3), Ok(4)]);
        let error = items[3].as_ref().unwrap_err();
        assert!(error.contains("chunk 0"), "{error}");
        assert!(
            error.contains(&format!("chunk offset {}", offsets[1])),
            "{error}"
        );
        assert!(
            error.contains(&format!("at offset {}", offsets[2])),
            "{error}"
        );
    }

    #[test]
    fn a_corrupt_last_record_says_nothing_after_it_was_read() {
        let (mut file, offsets) = build_evtx_file_with_records("System", 3);
        let at = EVTX_FILE_HEADER_BLOCK_SIZE + offsets[2] + 4;
        file[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes()); // record 3's size
        let items = items(&EvtxEventLogReader::from_bytes(file).unwrap());
        assert_eq!(items[..2], [Ok(1), Ok(2)]);
        assert_eq!(items.len(), 3, "{items:?}");
        assert!(
            items[2]
                .as_ref()
                .unwrap_err()
                .contains("no whole record after it")
        );
    }

    #[test]
    fn a_skip_is_reported_and_the_next_chunk_is_still_read() {
        let (one, offsets) = build_evtx_file_with_records("System", 2);
        let (header, chunk) = one.split_at(EVTX_FILE_HEADER_BLOCK_SIZE);
        let mut file = header.to_vec();
        let mut bad = chunk.to_vec();
        bad[offsets[0]] = 0;
        file.extend_from_slice(&bad);
        file.extend_from_slice(chunk);
        let items = items(&EvtxEventLogReader::from_bytes(file).unwrap());
        assert_eq!(items.len(), 4, "{items:?}");
        assert_eq!(items[0], Ok(2));
        assert!(items[1].is_err());
        assert_eq!(items[2..], [Ok(1), Ok(2)]);
    }

    #[test]
    fn a_summary_counts_without_failing_on_a_skipped_record() {
        let (mut file, offsets) = build_evtx_file_with_records("System", 3);
        file[EVTX_FILE_HEADER_BLOCK_SIZE + offsets[1]] = 0;
        let reader = EvtxEventLogReader::from_bytes(file).unwrap();
        assert_eq!(reader.event_count("System").unwrap(), 2);
    }

    /// `build_evtx_file`'s one chunk, repeated `chunks` times.
    fn multi_chunk_file(channel: &str, chunks: usize) -> Vec<u8> {
        let one = build_evtx_file(channel);
        let (header, chunk) = one.split_at(EVTX_FILE_HEADER_BLOCK_SIZE);
        let mut out = header.to_vec();
        for _ in 0..chunks {
            out.extend_from_slice(chunk);
        }
        out
    }

    /// Serves `bytes`, but fails every read at or past `fail_from`.
    struct FailingReadAt {
        bytes: Vec<u8>,
        fail_from: u64,
    }

    impl ReadAt for FailingReadAt {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<usize> {
            if offset >= self.fail_from {
                return Err(std::io::Error::other("device went away"));
            }
            BytesReadAt(self.bytes.clone()).read_at(offset, buf)
        }

        fn size(&self) -> u64 {
            self.bytes.len() as u64
        }
    }

    #[test]
    fn streams_every_chunk_of_a_multi_chunk_log() {
        let reader = EvtxEventLogReader::from_bytes(multi_chunk_file("System", 5)).unwrap();
        let mut iter = reader.query(&EventLogQuery::new()).unwrap();
        let mut count = 0;
        while iter.next().unwrap().is_some() {
            count += 1;
        }
        assert_eq!(count, 5, "one record per chunk");
        assert_eq!(reader.event_count("System").unwrap(), 5);
        assert_eq!(reader.channels().unwrap(), vec!["System".to_string()]);
        assert_eq!(reader.event_count("Security").unwrap(), 0);
    }

    #[test]
    fn a_read_error_mid_log_keeps_earlier_records_then_is_one_err() {
        let bytes = multi_chunk_file("System", 2);
        let second_chunk = (EVTX_FILE_HEADER_BLOCK_SIZE + EVTX_CHUNK_SIZE) as u64;
        let reader = EvtxEventLogReader::open(Arc::new(FailingReadAt {
            bytes,
            fail_from: second_chunk,
        }))
        .unwrap();
        let mut iter = reader.query(&EventLogQuery::new()).unwrap();
        assert!(iter.next().unwrap().is_some(), "the first chunk's record");
        assert!(iter.next().is_err(), "the unreadable second chunk");
        assert!(
            iter.next().unwrap().is_none(),
            "the stream ends after the error"
        );
    }

    fn drain(reader: &EvtxEventLogReader) -> (usize, Vec<String>) {
        let mut iter = reader.query(&EventLogQuery::new()).unwrap();
        let (mut records, mut errors) = (0, Vec::new());
        loop {
            match iter.next() {
                Ok(Some(_)) => records += 1,
                Ok(None) => return (records, errors),
                Err(e) => errors.push(e.to_string()),
            }
        }
    }

    #[test]
    fn fewer_chunks_than_the_header_declares_is_reported_after_the_records() {
        let mut bytes = multi_chunk_file("System", 2);
        bytes[42..44].copy_from_slice(&3u16.to_le_bytes()); // header claims three chunks
        let reader = EvtxEventLogReader::from_bytes(bytes).unwrap();
        let (records, errors) = drain(&reader);
        assert_eq!(records, 2);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("declares 3 chunk(s)"), "{errors:?}");
        // The counts are a summary: they do not fail on truncation.
        assert_eq!(reader.event_count("System").unwrap(), 2);
    }

    #[test]
    fn more_chunks_than_the_header_declares_is_not_truncation() {
        // build_evtx_file writes chunk_count 1; a live log routinely under-reports.
        let reader = EvtxEventLogReader::from_bytes(multi_chunk_file("System", 3)).unwrap();
        assert_eq!(reader.truncation(), None);
        assert_eq!(drain(&reader), (3, Vec::new()));
    }

    #[test]
    fn a_partial_final_chunk_is_decoded_then_reported() {
        let mut bytes = multi_chunk_file("System", 2);
        bytes.truncate(EVTX_FILE_HEADER_BLOCK_SIZE + EVTX_CHUNK_SIZE + 30000);
        let reader = EvtxEventLogReader::from_bytes(bytes).unwrap();
        let (records, errors) = drain(&reader);
        assert_eq!(records, 2, "the partial chunk's record still frames");
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("30000 trailing byte(s)"), "{errors:?}");
    }

    #[test]
    fn a_file_shorter_than_its_header_fails_to_open() {
        let mut bytes = build_evtx_file("System");
        bytes.truncate(16);
        assert!(EvtxEventLogReader::from_bytes(bytes).is_err());
    }

    #[test]
    fn reads_and_queries_synthetic_evtx() {
        let bytes = build_evtx_file("Application");
        let reader = EvtxEventLogReader::from_bytes(bytes).unwrap();

        assert_eq!(reader.channels().unwrap(), vec!["Application".to_string()]);
        assert_eq!(reader.event_count("Application").unwrap(), 1);

        let mut iter = reader
            .query(&EventLogQuery::new().with_event_ids(&[7]))
            .unwrap();
        let record = iter.next().unwrap().unwrap();
        assert_eq!(record.event_id, Some(7));
        assert_eq!(record.record_id, 1);
        assert_eq!(record.channel.as_deref(), Some("Application"));
        assert_eq!(record.computer.as_deref(), Some("HOST"));
        assert_eq!(record.level(), Some(EventLevel::Information));
        assert_eq!(record.provider.as_deref(), Some("P"));
        assert!(iter.next().unwrap().is_none());

        assert!(
            reader
                .query(&EventLogQuery::new().with_event_ids(&[999]))
                .unwrap()
                .next()
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn a_bad_chunk_checksum_is_flagged_on_every_record_from_it_not_dropped() {
        let mut bytes = build_evtx_file("Application");
        // Corrupt one byte of record data covered by the chunk's events
        // checksum, without touching any structural field (magic, offsets,
        // trailing size copy) — the record must still parse and appear.
        let corrupt_at = EVTX_FILE_HEADER_BLOCK_SIZE + EVTX_CHUNK_HEADER_SIZE + 40;
        bytes[corrupt_at] ^= 0xFF;

        let reader = EvtxEventLogReader::from_bytes(bytes).unwrap();
        let mut iter = reader.query(&EventLogQuery::new()).unwrap();
        let record = iter
            .next()
            .unwrap()
            .expect("record still present despite bad checksum");
        assert_eq!(
            record
                .data
                .get(&text_owned(CHUNK_CHECKSUM_VALID_FIELD.to_string())),
            Some(&Field::from(false))
        );
    }

    #[test]
    fn a_record_with_undecodable_binxml_surfaces_instead_of_vanishing() {
        // A record whose BinXML immediately violates the token grammar (a bare EndElement with
        // no matching open element) still frames correctly at the header level and must still
        // appear, carrying the decode failure rather than disappearing.
        let file = build_evtx_file_with_undecodable_record(42);

        let reader = EvtxEventLogReader::from_bytes(file).unwrap();
        let mut iter = reader.query(&EventLogQuery::new()).unwrap();
        let record = iter
            .next()
            .unwrap()
            .expect("record still present despite undecodable BinXML");
        assert_eq!(record.record_id, 42);
        assert!(
            record
                .data
                .contains_key(&text_owned(DECODE_ERROR_FIELD.to_string()))
        );
        assert!(iter.next().unwrap().is_none());
    }
}

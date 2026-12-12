# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `EvtxParserFactory` reads every event log, not only the six named ones: after the
  `WindowsXMLEventLog*` definitions it declares the catch-all `WindowsEventLogs` (`CATCH_ALL`),
  so Defender, TaskScheduler, the RDP channels (RemoteConnectionManager 1149), WMI-Activity,
  WinRM, BITS and every other channel's `.evtx` is parsed. A log a named definition covers keeps
  that definition in `artifact.definition`; the others carry `WindowsEventLogs` and are
  `WindowsEvents::Other(<channel>)`. A legacy `.evt` the catch-all names is one `Unsupported`
  item. Before, those logs were never opened and nothing said so (8 of 160 logs read on a
  Windows 10 triage).
- cargo-fuzz targets `evtx_reader` and `evt_reader` (`fuzz/`): a hostile log opened and streamed
  to the end. See `AGENTS.md` for how to run them.
- `EvtFormatFactory` and `EvtxFormatFactory` report their `version()` (the crate version), so a run
  manifest names the exact event-log factories that mounted its evidence (forensic-rs ADR-0004).
- `parser::EvtxParserFactory` (re-exported as `frnsc_winevt::EvtxParserFactory`) — an
  `ArtifactParserFactory` that locates every Windows XML Event Log in the evidence through the
  run's `ArtifactCatalog` (the `WindowsXMLEventLogApplication`/`PowerShell`/`Security`/`Sysmon`/
  `System`/`TerminalServices` definitions) and emits one `ForensicData` per event, built on
  `EvtxEventLogReader`. `FormatFactory` answers "these bytes are an event log"; this answers
  "find every event log this evidence has" — a pipeline registers both.
  - One registered provenance source per real `.evtx` file, never one wildcard covering several;
    emission order is keyed by path so a run is reproducible.
  - Requires an `ArtifactCatalog`: `can_parse` returns `false` without one rather than falling
    back to a local glob list that would drift from the knowledge base.
  - `forensic_rs::dictionary::ARTIFACT_DEFINITION` (`artifact.definition`) carries the
    *path-derived* attribution beside the log's own `event.channel`, so a renamed or planted log
    is visible in the record rather than silently reconciled.
  - Channel classification recognizes the PowerShell, Sysmon and TerminalServices channels that
    `EventRecord::into_forensic_data`'s own mapping leaves as `WindowsEvents::Other`; the raw
    channel string is always kept verbatim in `event.channel`.
  - Failure granularity: one unreadable log is one `Err` item and the other logs are still read;
    a record whose BinXML does not decode still arrives as a record carrying
    `evtx.record.decode_error`.
  - **Known limitation:** that granularity covers whole logs, not truncation *within* one.
    `EvtxEventLogReader` derives its chunk count from the file length and returns `Ok` once the
    4096-byte header parses, so a `.evtx` truncated to any length in `4096..=69631` yields zero
    records and zero errors — indistinguishable from a chunk slot that was allocated but never
    written. The header's own `chunk_count` field is parsed and then ignored (`last_chunk_number`
    is not the field this bites on: it is `0` for a single-chunk log either way). The parser's
    record-cursor `Err` arm is unreachable for the same reason (`query()` walks an eagerly-built
    `Vec`) and is kept as defensive structure. Pinned by
    `parser::tests::a_log_truncated_mid_chunk_is_silently_empty`; the fix belongs in the reader,
    which this change deliberately does not touch.
- Initial implementation of `FormatFactory` and `EventLogReader` for legacy `.evt` and modern `.evtx` Windows Event Log files, including a from-scratch BinXML decoder (templates, substitutions, value-type arrays) for `.evtx`.
- Nested BinXml value decoding (`VALUE_BINXML`), so `EventData`'s content is recursively decoded and populated instead of dropped.
- `tests/real_evtx_sample.rs`: a real `.evtx` sample checked in as a regression fixture.

### Changed

- `.evtx` logs are streamed one 64 KiB chunk at a time instead of being read and decoded whole
  (forensic-rs ADR-0008). `EvtxEventLogReader::open(Arc<dyn ReadAt>)` reads only the file
  header; each `query()` reads and decodes one chunk at a time, so resident memory is one chunk
  plus its records whatever the size of the log. `EvtxFormatFactory::mount` and
  `EvtxParserFactory` open logs this way (through `into_read_at`); `from_bytes` stays for
  in-memory input. Measured with `examples/evtx_memory.rs` (peak RSS reading every record):
  16 MiB 19 MB -> 2.4 MB, 256 MiB 277 MB -> 2.4 MB, 1 GiB 1.1 GB -> 2.4 MB. Record output is
  unchanged: a frnsc-pipeline run over a 160-log triage gives byte-identical outputs.
- A read error partway through a `.evtx` is now an `Err` from the record iterator, after every
  record already read; `EvtxParserFactory` emits it as one `Err` item naming the log and goes on
  to the next log.
- `EventLogReader::channels()` on a `.evtx` returns its channels sorted (it was first-seen
  order). `channels()`/`event_count()` stream the log once and keep the per-channel counts.
- `EvtxEventLogReader::header()` exposes the parsed file header.

### Fixed

- A structurally corrupt EVTX record (bad signature, size or trailing size copy) no longer drops
  the rest of its chunk without a word: the scan resumes at the next offset that frames a whole
  record, and each skip is one `Err` naming the chunk, the offset and the bytes skipped. The
  stream goes on after it, and `EvtxParserFactory` keeps reading the log (at most
  `MAX_ERRORS_PER_LOG` errors per log). Before, one bad header silently lost every record after
  it in the chunk (66 records with no error, in the review's test).
- Hostile `.evtx` files no longer crash or exhaust the reader (found by the 0.14 review and the
  new `evtx_reader` fuzz target):
  - a template whose body instantiates itself, or a nested BinXML value that contains itself,
    recursed until the stack overflowed and aborted the process. Elements, template bodies and
    nested values now nest at most 64 levels (`MAX_NESTING`);
  - a template instantiating another twice per level expanded exponentially; each record now
    decodes at most 100,000 tokens (`MAX_RECORD_TOKENS`) and 16 MiB of text
    (`MAX_RECORD_TEXT_BYTES`). Past a limit, the record is an error and the next records still
    decode;
  - an array of null-typed elements pushed elements forever without consuming bytes;
  - a declared substitution count reserved up to 16 GiB before reading it.

- A `.evtx` cut short no longer reads as a silently empty or shorter log. When the file ends in a
  partial chunk, or holds fewer whole chunks than its header's `chunk_count`, the record stream
  yields every record that still frames (the partial chunk is decoded too), then one `Err`
  ("log truncated: the header declares N chunk(s), the file holds M whole chunk(s) and K trailing
  byte(s)"); `EvtxParserFactory` emits it as one `Err` item naming the log. A header that declares
  fewer chunks than the file holds is not flagged (live logs under-report).
  `EvtxEventLogReader::truncation()` reports the same without reading the records.

- Builds against forensic-rs 0.14's `EventRecord`, where `event_id`, `provider`, `channel` and
  `computer` are `Option`s and `level` is `severity: Option<u8>`. A record that does not state a
  header field (its `System` element lacks it or it is blank, or its BinXML did not decode) now
  leaves it out: no `event.code` 0, no empty `event.channel`/`event.provider`/`host.name`, and
  Level 0 (LogAlways) stays 0 instead of becoming Information. Such a record without a channel is
  `WindowsEvents::Unknown` (was `Other("")`). Legacy `.evt` records state every header field;
  their severity is the level their `EVENTLOG_*_TYPE` maps to.
- `read_template_instance` now consumes an extra byte real EVTX always writes immediately after the `TOK_TEMPLATE_INSTANCE` token, before `template_id` — previously misaligned every read for the rest of the record.
- Null-typed template substitutions (`VALUE_NULL`) now consume their declared byte span (reserved padding) instead of zero bytes — previously misaligned every substitution after them in the same record.

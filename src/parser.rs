//! [`ArtifactParserFactory`] over the `WindowsXMLEventLog*` artifact-catalog definitions.
//!
//! Where [`crate::EvtxFormatFactory`] answers "these bytes are an event log, mount them",
//! this answers "find every Windows XML Event Log this evidence has, and emit its records".
//! The two are complementary, not alternatives: a pipeline registers both.

use forensic_rs::prelude::*;

use crate::evtx::reader::EvtxEventLogReader;

/// Registration id of [`EvtxParserFactory`], in the `ParserRegistry`/`AccessRequirements`
/// namespace.
pub const PARSER_ID: &str = "windows.evtx";

/// The ForensicArtifacts definitions this parser reads: the named logs, sorted, then
/// [`CATCH_ALL`].
///
/// The catalog is the source of truth for *where* these logs live; there is deliberately no
/// local glob list here to drift from it. A file two definitions name is attributed to the first
/// (`artifact.definition`), so a named log keeps its own definition and the catch-all gets only
/// the rest.
pub const DEFINITIONS: &[&str] = &[
    "WindowsXMLEventLogApplication",
    "WindowsXMLEventLogPowerShell",
    "WindowsXMLEventLogSecurity",
    "WindowsXMLEventLogSysmon",
    "WindowsXMLEventLogSystem",
    "WindowsXMLEventLogTerminalServices",
    CATCH_ALL,
];

/// The most `Err` items one log gives before the rest of it is left unread. A log has at most a
/// few skipped records per chunk; this only bounds a stream that would never end.
const MAX_ERRORS_PER_LOG: usize = 4096;

/// Every event log in `System32\winevt\Logs` (and the legacy `config\*.evt`): Defender,
/// TaskScheduler, the RDP channels, WMI-Activity, WinRM, BITS and the other channels no named
/// definition covers. Without it those logs were never read, and nothing said so.
pub const CATCH_ALL: &str = "WindowsEventLogs";

/// Channel carried by the log `WindowsXMLEventLogSysmon` names.
const SYSMON_CHANNEL: &str = "Microsoft-Windows-Sysmon/Operational";
/// Channels carried by the logs `WindowsXMLEventLogPowerShell` names.
const POWERSHELL_CHANNELS: &[&str] = &[
    "Microsoft-Windows-PowerShell/Admin",
    "Microsoft-Windows-PowerShell/Operational",
    "PowerShellCore/Operational",
    "Windows PowerShell",
];
/// Channel carried by the log `WindowsXMLEventLogTerminalServices` names. `WindowsEvents` has
/// no variant for it, so its records are `WindowsEvents::Other(_)`.
const TERMINAL_SERVICES_CHANNEL: &str =
    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational";

/// The [`Artifact`] for a record read from `channel`.
///
/// Classification only: the channel string itself is kept verbatim in the record's
/// `event.channel` field, so nothing here can lose what was read. Recognizes the channels the
/// [`DEFINITIONS`] name, which is more than
/// [`EventRecord::into_forensic_data`]'s own mapping does (it knows only the four classic
/// channels and leaves PowerShell, Sysmon and TerminalServices as `Other`). A record that
/// states no channel (an undecodable one, or a `System` element without it) is
/// `WindowsEvents::Unknown`, as in that mapping.
fn artifact_for_channel(channel: Option<&str>) -> Artifact {
    let event = match channel {
        None => WindowsEvents::Unknown,
        Some("Application") => WindowsEvents::Application,
        Some("Security") => WindowsEvents::Security,
        Some("Setup") => WindowsEvents::Setup,
        Some("System") => WindowsEvents::System,
        Some(SYSMON_CHANNEL) => WindowsEvents::Sysmon,
        Some(other) if POWERSHELL_CHANNELS.contains(&other) => WindowsEvents::PowerShell,
        Some(other) => WindowsEvents::Other(other.to_string()),
    };
    Artifact::from(event)
}

/// Emits one [`ForensicData`] per event record of every Windows XML Event Log the run's
/// [`ArtifactCatalog`] locates, built on [`EvtxEventLogReader`].
///
/// Stateless (`&self`): the open readers, the byte buffers and the registered sources all live
/// inside [`Self::open`] and the [`ParserRun::Push`] closure it returns, never in `self`, so one
/// instance behind an `Arc` serves the serial pipeline and every parallel worker.
///
/// # Requires an artifact catalog
///
/// Files are located exclusively through [`ParseContext::locate_artifact_files`] over
/// [`DEFINITIONS`]: at the locations the definitions name, or, on a collection with its own
/// layout (Triage-IR keeps logs under `CopiedFiles/eventlogs/Logs`), by the file names they end
/// in. Every record says which in `artifact.located_by`. A run with no catalog configured on its
/// `TriageSources` cannot be served, and [`Self::can_parse`] returns `false` rather than falling
/// back to a hand-maintained glob list that would silently diverge from the knowledge base.
///
/// # Failure granularity
///
/// One unreadable log is one `Err` item and the other logs are still read: this is the granularity
/// the parser itself controls, and it holds. Within a log, a record whose BinXML does not decode
/// still appears (carrying `evtx.record.decode_error` — see [`EvtxEventLogReader`]) rather than
/// vanishing.
///
/// ## Errors within a log
///
/// [`EvtxEventLogReader`] streams the log one chunk at a time. A structurally corrupt record is
/// skipped to the next offset where a whole record frames, and that skip is one `Err` item
/// naming the log, the chunk and the bytes skipped; the records after it are still read. A read
/// error partway through is one `Err` item, every record already pulled is kept, and the scan
/// moves to the next log.
///
/// A log cut short — it ends in a partial chunk, or holds fewer whole chunks than its header
/// declares — keeps every record that still frames (when the cut falls inside a chunk's
/// records, its checksum fails and they carry `evtx.chunk.checksum_valid: false`) and then gives
/// one `Err` naming the log
/// (`a_log_truncated_mid_chunk_keeps_its_records_and_says_so`). One thing stays silent by
/// design: a chunk slot with no valid chunk magic (routine for a pre-allocated, never-written
/// slot).
pub struct EvtxParserFactory {
    descriptor: ParserDescriptor,
}

impl Default for EvtxParserFactory {
    fn default() -> Self {
        let artifacts: Vec<Artifact> = vec![
            Artifact::from(WindowsEvents::Application),
            Artifact::from(WindowsEvents::PowerShell),
            Artifact::from(WindowsEvents::Security),
            Artifact::from(WindowsEvents::Sysmon),
            Artifact::from(WindowsEvents::System),
            // Declared explicitly because `WindowsEvents` has no TerminalServices variant:
            // without it, every record of the log `WindowsXMLEventLogTerminalServices` names
            // would fail `ParserDescriptor::handles` and go unmatched by every auto-matched
            // `AnalysisModule`. Never left empty — empty means "every artifact".
            Artifact::from(WindowsEvents::Other(TERMINAL_SERVICES_CHANNEL.to_string())),
        ];
        let requirements: Vec<Requirement> = DEFINITIONS
            .iter()
            .copied()
            .map(|name| Requirement::Artifact(ArtifactRef::from_static(name)))
            .collect();
        Self {
            descriptor: ParserDescriptor::new(
                PARSER_ID,
                "Windows XML Event Log",
                "Emits one record per event of every Windows XML Event Log (.evtx) the artifact \
                 catalog locates: Application, Security, System, PowerShell, Sysmon, \
                 TerminalServices and every other channel's log",
                env!("CARGO_PKG_VERSION"),
            )
            .with_artifacts(artifacts)
            .with_requirements(requirements),
        }
    }
}

impl EvtxParserFactory {
    pub fn new() -> Self {
        Self::default()
    }
}

impl ArtifactParserFactory for EvtxParserFactory {
    fn descriptor(&self) -> &ParserDescriptor {
        &self.descriptor
    }

    /// Both a filesystem to read and a catalog to locate the logs with. Deliberately does not
    /// resolve the definitions here: that walks the evidence, and [`Self::open`] would only
    /// have to walk it again.
    fn can_parse(&self, ctx: &ParseContext<'_>) -> bool {
        ctx.vfs().is_some() && ctx.sources().catalog().is_some()
    }

    fn open(&self, ctx: &ParseContext<'_>) -> ForensicResult<ParserRun> {
        let fs = ctx.vfs().cloned().ok_or_else(|| {
            ForensicError::missing_data(
                "FileSystem source required",
                CompactString::const_new(PARSER_ID),
            )
        })?;
        if ctx.sources().catalog().is_none() {
            return Err(ForensicError::missing_data(
                "ArtifactCatalog required: this parser locates event logs by artifact \
                 definition name, never by a local glob list",
                CompactString::const_new(PARSER_ID),
            ));
        }
        let host = ctx.host().to_string();
        let acquisition = ctx.acquisition();
        let cancellation = ctx.cancellation().clone();

        // Problems first, so they are not buried after thousands of records.
        let mut head: Vec<ForensicResult<ForensicData>> = Vec::new();
        // At the definitions' locations, or, on a collection with its own layout (Triage-IR's
        // `CopiedFiles/eventlogs`, a folder of exported logs), by the file names they end in.
        let located = ctx.locate_artifact_files(DEFINITIONS)?;
        // A directory that could not be listed is not the same as "the log is absent": it is
        // a hole in the evidence and stays visible as its own item.
        head.extend(located.errors.into_iter().map(Err));
        // Likewise a source of a definition that never became a search pattern at all: that
        // part of the definition was not examined, which is not the same as "not found".
        // `notes` are only how the patterns were built (which fallback was used, ...) — the
        // path and `artifact.located_by` each record carries already tell the analyst where it
        // really came from, so those are for the engineer.
        head.extend(located.unresolved.into_iter().map(|u| {
            Err(ForensicError::other(
                "catalog",
                format!(
                    "{}: source {:?} was not searched: {}",
                    u.artifact, u.source, u.reason
                ),
            ))
        }));
        for note in &located.notes {
            debug!("{PARSER_ID}: {note}");
        }
        // Sorted by path, each path once (attributed to the first definition naming it), so
        // emission order does not depend on the filesystem's walk order.
        let targets: Vec<(FPathBuf, &'static str, FoundBy)> = located
            .files
            .into_iter()
            .filter_map(|file| {
                let definition = DEFINITIONS
                    .iter()
                    .copied()
                    .find(|d| *d == &*file.definition)?;
                Some((file.path, definition, file.found_by))
            })
            .collect();

        // One registered source per real file — never one wildcard standing in for several.
        let targets: Vec<(FPathBuf, &'static str, FoundBy, SourceHandle)> = targets
            .into_iter()
            .map(|(path, definition, found_by)| {
                let source = ctx.register_source(SourceKey::Path(path.as_str().to_string()));
                (path, definition, found_by, source)
            })
            .collect();

        Ok(ParserRun::push(move |out| {
            for item in head {
                if out.emit(item).is_stop() {
                    return Ok(());
                }
            }
            for (path, definition, found_by, source) in targets {
                if cancellation.is_cancelled() {
                    return Ok(());
                }
                // The catch-all names the legacy `.evt` logs too, which this parser does not
                // read: say so per file instead of failing on its header.
                if definition == CATCH_ALL && is_legacy_evt(path.as_path()) {
                    let e = ForensicError::unsupported(
                        "legacy .evt event log",
                        "a Windows XP/2003 event log; windows.evtx reads only .evtx",
                    )
                    .with_path(path.clone());
                    if out.emit(Err(e)).is_stop() {
                        return Ok(());
                    }
                    continue;
                }
                // A plain local: the reader, and the borrowed record cursor below, live and
                // die inside this frame. This is exactly why the run is `Push`.
                let reader = match read_log(fs.as_ref(), path.as_path()) {
                    Ok(reader) => reader,
                    Err(e) => {
                        if out.emit(Err(e)).is_stop() {
                            return Ok(());
                        }
                        continue;
                    }
                };
                let mut records = match reader.query(&EventLogQuery::new()) {
                    Ok(records) => records,
                    Err(e) => {
                        if out.emit(Err(e.with_path(path.clone()))).is_stop() {
                            return Ok(());
                        }
                        continue;
                    }
                };
                let mut errors_in_log = 0usize;
                loop {
                    if cancellation.is_cancelled() {
                        return Ok(());
                    }
                    match records.next() {
                        Ok(Some(record)) => {
                            let data = to_forensic_data(
                                &host,
                                definition,
                                found_by,
                                path.as_path(),
                                &source,
                                acquisition,
                                record,
                            );
                            if out.emit(Ok(data)).is_stop() {
                                return Ok(());
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            // A skipped corrupt record, a chunk that could not be read or a
                            // truncated tail (see this type's docs): the records already emitted
                            // stay, the error names the log. The stream goes on after a skipped
                            // record and ends itself after the others, so keep pulling; the cap
                            // only guards against a stream that never ends.
                            if out.emit(Err(e.with_path(path.clone()))).is_stop() {
                                return Ok(());
                            }
                            errors_in_log += 1;
                            if errors_in_log >= MAX_ERRORS_PER_LOG {
                                let e = ForensicError::other(
                                    "evtx",
                                    format!(
                                        "{MAX_ERRORS_PER_LOG} errors in this log: the rest of \
                                         it was not read"
                                    ),
                                )
                                .with_path(path.clone());
                                if out.emit(Err(e)).is_stop() {
                                    return Ok(());
                                }
                                break;
                            }
                        }
                    }
                }
            }
            Ok(())
        }))
    }
}

/// A `.evt` file name, any case.
fn is_legacy_evt(path: &FPath) -> bool {
    path.as_str()
        .rsplit(['/', '\\'])
        .next()
        .is_some_and(|name| name.to_ascii_lowercase().ends_with(".evt"))
}

/// Opens the log at `path`, reading only its file header; its chunks are streamed as the
/// records are pulled. Every failure carries the path, so an `Err` item names the log it came
/// from.
fn read_log(fs: &dyn FileSystem, path: &FPath) -> ForensicResult<EvtxEventLogReader> {
    let with_path = |e: ForensicError| e.with_path(FPathBuf::from(path.as_str()));
    let file = fs.open(path).map_err(with_path)?;
    EvtxEventLogReader::open(into_read_at(file).map_err(with_path)?).map_err(with_path)
}

fn to_forensic_data(
    host: &str,
    definition: &'static str,
    found_by: FoundBy,
    path: &FPath,
    source: &SourceHandle,
    acquisition: Acquisition,
    record: EventRecord,
) -> ForensicData {
    let provenance = source.mint(acquisition, Recovery::Allocated);
    let artifact = artifact_for_channel(record.channel.as_deref());
    let mut data = ForensicData::new(host, artifact.clone(), provenance);
    // `EventRecord::into_forensic_data` owns the record -> ECS field mapping; reuse it rather
    // than restating it here, then put back the one field it cannot get right:
    // `artifact.name` (its channel mapping does not know the PowerShell, Sysmon and
    // TerminalServices channels — see `artifact_for_channel`). `data.artifact()` itself is
    // already the classification above; this keeps the serialized field agreeing with it.
    data.extend_from(record.into_forensic_data(host, provenance));
    data.insert(
        Text::Borrowed(ARTIFACT_NAME),
        Field::Text(Text::Owned(artifact.to_string())),
    );
    data.set(ARTIFACT_PATH, path.as_str().to_string());
    data.set(ARTIFACT_DEFINITION, definition);
    data.set(ARTIFACT_LOCATED_BY, found_by.as_str());
    data
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::sync::Arc;

    use forensic_rs::prelude::testing::{InMemoryVirtualFileSystem, TestingRegistry, collect_run};
    use forensic_rs::traits::registry::RegValue;

    use super::*;
    use crate::evtx::testdata::{build_evtx_file, build_evtx_file_with_undecodable_record};

    const NT: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    const LOGS: &str = r"Windows/System32/winevt/Logs";

    /// The real `WindowsXMLEventLog*` sources, restated as an in-test catalog: the crate
    /// cannot depend on `frnsc-artifacts` (that would invert the dependency — the catalog crate
    /// is downstream), and a pinned copy here also fails loudly if a definition's paths change.
    fn definition(name: &'static str, paths: &'static [Text]) -> ArtifactDefinition {
        ArtifactDefinition {
            name: Cow::Borrowed(name),
            aliases: Cow::Borrowed(&[]),
            doc: Cow::Borrowed(""),
            sources: Cow::Owned(vec![SourceEntry {
                source: ArtifactSource::File {
                    paths: Cow::Borrowed(paths),
                    separator: Separator::Backslash,
                },
                supported_os: Cow::Borrowed(&[]),
            }]),
            supported_os: Cow::Borrowed(&[Os::Windows]),
            urls: Cow::Borrowed(&[]),
        }
    }

    fn catalog() -> Arc<dyn ArtifactCatalog> {
        let defs = vec![
            definition(
                "WindowsXMLEventLogApplication",
                &[Cow::Borrowed(
                    r"%%environ_systemroot%%\System32\winevt\Logs\Application.evtx",
                )],
            ),
            definition(
                "WindowsXMLEventLogPowerShell",
                &[
                    Cow::Borrowed(
                        r"%%environ_systemroot%%\System32\winevt\Logs\Microsoft-Windows-PowerShell%4Operational.evtx",
                    ),
                    Cow::Borrowed(
                        r"%%environ_systemroot%%\System32\winevt\Logs\Windows PowerShell.evtx",
                    ),
                ],
            ),
            definition(
                "WindowsXMLEventLogSecurity",
                &[Cow::Borrowed(
                    r"%%environ_systemroot%%\System32\winevt\Logs\Security.evtx",
                )],
            ),
            definition(
                "WindowsXMLEventLogSysmon",
                &[Cow::Borrowed(
                    r"%%environ_systemroot%%\System32\winevt\Logs\Microsoft-Windows-Sysmon%4Operational.evtx",
                )],
            ),
            definition(
                "WindowsXMLEventLogSystem",
                &[Cow::Borrowed(
                    r"%%environ_systemroot%%\System32\winevt\Logs\System.evtx",
                )],
            ),
            definition(
                "WindowsXMLEventLogTerminalServices",
                &[Cow::Borrowed(
                    r"%%environ_systemroot%%\System32\winevt\Logs\Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx",
                )],
            ),
            // As ForensicArtifacts writes it.
            definition(
                CATCH_ALL,
                &[
                    Cow::Borrowed(r"%%environ_systemroot%%\System32\config\*.evt"),
                    Cow::Borrowed(r"%%environ_systemroot%%\System32\winevt\Logs\*.evtx"),
                ],
            ),
        ];
        Arc::new(SliceCatalog::new(defs).unwrap())
    }

    /// `%%environ_systemroot%%` resolves through the host profile, so the registry has to
    /// carry a `SystemRoot`; without one every glob degrades to a `\*` search.
    fn registry() -> Arc<dyn Registry> {
        let mut reg = TestingRegistry::empty();
        reg.add_value(NT, "SystemRoot", RegValue::new_sz(r"C:\Windows"));
        Arc::new(reg)
    }

    fn sources(vfs: InMemoryVirtualFileSystem, with_catalog: bool) -> TriageSources {
        let mut builder = TriageSources::builder()
            .vfs(Arc::new(vfs))
            .registry(registry())
            .acquisition(Acquisition::ImageRead);
        if with_catalog {
            builder = builder.catalog(catalog());
        }
        builder.build()
    }

    fn run(sources: &TriageSources) -> Vec<ForensicResult<ForensicData>> {
        let triage = TriageContext::new("TEST-HOST", "default");
        let cancellation = CancellationToken::new();
        let ctx = ParseContext::new(sources, &triage, &cancellation);
        let parser = EvtxParserFactory::new();
        assert!(parser.can_parse(&ctx));
        collect_run(parser.open(&ctx).unwrap()).unwrap()
    }

    fn field<'a>(data: &'a ForensicData, key: &str) -> Option<&'a str> {
        data.field_as_str(key)
    }

    #[test]
    fn declares_every_definition_as_a_requirement() {
        let parser = EvtxParserFactory::new();
        let declared: Vec<&str> = parser
            .descriptor()
            .requirements
            .iter()
            .filter_map(|r| match r {
                Requirement::Artifact(a) => Some(a.name.as_ref()),
                _ => None,
            })
            .collect();
        assert_eq!(declared, DEFINITIONS.to_vec());
        assert!(
            !parser.descriptor().artifacts.is_empty(),
            "an empty artifact list would mean 'every artifact'"
        );
    }

    #[test]
    fn emits_one_record_per_event_with_per_file_provenance() {
        let vfs = InMemoryVirtualFileSystem::new()
            .with_file(format!("{LOGS}/Security.evtx"), build_evtx_file("Security"))
            .with_file(
                format!("{LOGS}/Microsoft-Windows-Sysmon%4Operational.evtx"),
                build_evtx_file(SYSMON_CHANNEL),
            );
        let sources = sources(vfs, true);
        let items = run(&sources);

        let records: Vec<&ForensicData> = items.iter().filter_map(|i| i.as_ref().ok()).collect();
        assert!(
            items.iter().all(|i| i.is_ok()),
            "unexpected error items: {:?}",
            items
                .iter()
                .filter_map(|i| i.as_ref().err())
                .collect::<Vec<_>>()
        );
        assert_eq!(records.len(), 2);

        // Deterministic order: by path, so Microsoft-... sorts before Security.evtx.
        let paths: Vec<Option<&str>> = records.iter().map(|d| field(d, ARTIFACT_PATH)).collect();
        assert_eq!(
            paths,
            vec![
                Some(format!("{LOGS}/Microsoft-Windows-Sysmon%4Operational.evtx").as_str()),
                Some(format!("{LOGS}/Security.evtx").as_str()),
            ]
        );

        let sysmon = records[0];
        assert_eq!(field(sysmon, "event.channel"), Some(SYSMON_CHANNEL));
        assert_eq!(
            field(sysmon, ARTIFACT_DEFINITION),
            Some("WindowsXMLEventLogSysmon")
        );
        assert_eq!(field(sysmon, ARTIFACT_LOCATED_BY), Some("location"));
        // The channel is classified, not invented: `event.channel` above still holds it
        // verbatim, and `WindowsEvents::Other` would be the un-classified answer.
        assert_eq!(
            sysmon.artifact(),
            &Artifact::from(WindowsEvents::Sysmon),
            "the Sysmon channel must classify as WindowsEvents::Sysmon"
        );
        assert_eq!(
            field(sysmon, ARTIFACT_NAME),
            Some("Windows::WinEvt::Sysmon")
        );
        assert_eq!(field(sysmon, ARTIFACT_HOST), Some("TEST-HOST"));
        // The record's own Computer stays separate from the run's host.
        assert_eq!(field(sysmon, "host.name"), Some("HOST"));
        assert_eq!(sysmon.field_as_u64("event.code"), Some(7));
        assert!(
            sysmon.field_as_date(TIMESTAMP).is_some(),
            "@timestamp must carry the record's own TimeCreated"
        );

        let security = records[1];
        assert_eq!(
            security.artifact(),
            &Artifact::from(WindowsEvents::Security)
        );
        assert_eq!(
            field(security, ARTIFACT_DEFINITION),
            Some("WindowsXMLEventLogSecurity")
        );

        // One registered source per real file, so the two records do not share provenance.
        assert_ne!(
            sysmon.provenance(),
            security.provenance(),
            "each log must mint against its own registered source"
        );
    }

    #[test]
    fn a_collection_with_its_own_layout_is_read_by_the_definitions_file_names() {
        // The Triage-IR layout of the RabanoSRV case: every log copied flat into one folder,
        // next to logs no definition names.
        const COPIED: &str = "LiveResponseData/CopiedFiles/eventlogs/Logs";
        let vfs = InMemoryVirtualFileSystem::new()
            .with_file(
                format!("{COPIED}/Security.evtx"),
                build_evtx_file("Security"),
            )
            .with_file(format!("{COPIED}/System.evtx"), build_evtx_file("System"))
            .with_file(
                format!("{COPIED}/Microsoft-Windows-DhcpNap%4Admin.evtx"),
                build_evtx_file("Microsoft-Windows-DhcpNap/Admin"),
            )
            // Not an event log at all: the catch-all's `*.evtx` must not pick it up.
            .with_file(format!("{COPIED}/notes.txt"), b"not a log".to_vec());
        let items = run(&sources(vfs, true));

        assert!(
            items.iter().all(|i| i.is_ok()),
            "unexpected error items: {:?}",
            items
                .iter()
                .filter_map(|i| i.as_ref().err())
                .collect::<Vec<_>>()
        );
        let records: Vec<&ForensicData> = items.iter().filter_map(|i| i.as_ref().ok()).collect();
        let got: Vec<(Option<&str>, Option<&str>, Option<&str>)> = records
            .iter()
            .map(|d| {
                (
                    field(d, ARTIFACT_PATH),
                    field(d, ARTIFACT_DEFINITION),
                    field(d, ARTIFACT_LOCATED_BY),
                )
            })
            .collect();
        assert_eq!(
            got,
            vec![
                (
                    Some(format!("{COPIED}/Microsoft-Windows-DhcpNap%4Admin.evtx").as_str()),
                    Some(CATCH_ALL),
                    Some("file_name")
                ),
                (
                    Some(format!("{COPIED}/Security.evtx").as_str()),
                    Some("WindowsXMLEventLogSecurity"),
                    Some("file_name")
                ),
                (
                    Some(format!("{COPIED}/System.evtx").as_str()),
                    Some("WindowsXMLEventLogSystem"),
                    Some("file_name")
                ),
            ],
            "every log, a named one under its own definition, each flagged as found by name"
        );
    }

    /// Defender, TaskScheduler, the RDP channels and the rest have no named definition: the
    /// catch-all reads them, and a named log stays under its own definition.
    #[test]
    fn a_log_no_named_definition_covers_is_read_through_the_catch_all() {
        const DEFENDER: &str = "Microsoft-Windows-Windows Defender/Operational";
        let vfs = InMemoryVirtualFileSystem::new()
            .with_file(format!("{LOGS}/Security.evtx"), build_evtx_file("Security"))
            .with_file(
                format!("{LOGS}/Microsoft-Windows-Windows Defender%4Operational.evtx"),
                build_evtx_file(DEFENDER),
            );
        let items = run(&sources(vfs, true));
        assert!(
            items.iter().all(|i| i.is_ok()),
            "unexpected error items: {:?}",
            items
                .iter()
                .filter_map(|i| i.as_ref().err())
                .collect::<Vec<_>>()
        );
        let records: Vec<&ForensicData> = items.iter().filter_map(|i| i.as_ref().ok()).collect();
        assert_eq!(records.len(), 2);
        let defender = records[0];
        assert_eq!(field(defender, "event.channel"), Some(DEFENDER));
        assert_eq!(field(defender, ARTIFACT_DEFINITION), Some(CATCH_ALL));
        assert_eq!(field(defender, ARTIFACT_LOCATED_BY), Some("location"));
        assert_eq!(
            defender.artifact(),
            &Artifact::from(WindowsEvents::Other(DEFENDER.to_string()))
        );
        assert_eq!(
            field(records[1], ARTIFACT_DEFINITION),
            Some("WindowsXMLEventLogSecurity")
        );
    }

    #[test]
    fn a_legacy_evt_log_is_one_unsupported_item_not_a_failed_parse() {
        let vfs = InMemoryVirtualFileSystem::new()
            .with_file(format!("{LOGS}/Security.evtx"), build_evtx_file("Security"))
            .with_file(
                "Windows/System32/config/SecEvent.Evt",
                b"\x30\0\0\0LfLe".to_vec(),
            );
        let items = run(&sources(vfs, true));
        let errors: Vec<&ForensicError> = items.iter().filter_map(|i| i.as_ref().err()).collect();
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].is_unsupported(), "{}", errors[0]);
        assert!(
            errors[0].to_string().contains("SecEvent.Evt"),
            "{}",
            errors[0]
        );
        assert_eq!(items.iter().filter(|i| i.is_ok()).count(), 1);
    }

    #[test]
    fn a_corrupt_record_is_one_err_item_and_the_records_after_it_are_still_read() {
        let (mut log, offsets) = crate::evtx::testdata::build_evtx_file_with_records("System", 3);
        log[crate::evtx::file_header::EVTX_FILE_HEADER_BLOCK_SIZE + offsets[0]] = 0;
        let vfs = InMemoryVirtualFileSystem::new()
            .with_file(format!("{LOGS}/System.evtx"), log)
            .with_file(format!("{LOGS}/Security.evtx"), build_evtx_file("Security"));
        let items = run(&sources(vfs, true));
        let errors: Vec<&ForensicError> = items.iter().filter_map(|i| i.as_ref().err()).collect();
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(
            errors[0].to_string().contains("System.evtx"),
            "{}",
            errors[0]
        );
        // Records 2 and 3 of System, and Security's one.
        assert_eq!(items.iter().filter(|i| i.is_ok()).count(), 3);
    }

    #[test]
    fn a_truncated_log_is_one_err_item_and_the_other_logs_still_parse() {
        let mut truncated = build_evtx_file("System");
        truncated.truncate(16); // below the EVTX file header: cannot be framed at all
        let vfs = InMemoryVirtualFileSystem::new()
            .with_file(format!("{LOGS}/System.evtx"), truncated)
            .with_file(format!("{LOGS}/Security.evtx"), build_evtx_file("Security"));
        let items = run(&sources(vfs, true));

        let errors: Vec<&ForensicError> = items.iter().filter_map(|i| i.as_ref().err()).collect();
        let records: Vec<&ForensicData> = items.iter().filter_map(|i| i.as_ref().ok()).collect();
        assert_eq!(errors.len(), 1, "the truncated log is exactly one Err item");
        assert!(
            errors[0].to_string().contains("System.evtx"),
            "the error must name the log it came from: {}",
            errors[0]
        );
        assert_eq!(
            records.len(),
            1,
            "the stream must continue past the truncated log"
        );
        assert_eq!(
            field(records[0], ARTIFACT_PATH),
            Some(format!("{LOGS}/Security.evtx").as_str())
        );
    }

    #[test]
    fn a_log_truncated_mid_chunk_keeps_its_records_and_says_so() {
        // Cut inside the first chunk: the header parses, the file holds no whole chunk, and the
        // header's own chunk_count (file[42..44], written as 1 by build_evtx_file) says one was
        // written. The record framed before the cut is real evidence and must still arrive,
        // followed by one Err naming the log. A never-written chunk slot, by contrast, is genuinely empty and silent.
        let full = build_evtx_file("System");
        assert_eq!(full.len(), 69632, "one header block plus one 64 KiB chunk");
        let mut truncated = full.clone();
        truncated.truncate(40000); // header intact, chunk cut in half, after the record
        let vfs = InMemoryVirtualFileSystem::new()
            .with_file(format!("{LOGS}/System.evtx"), truncated)
            .with_file(format!("{LOGS}/Security.evtx"), build_evtx_file("Security"));
        let items = run(&sources(vfs, true));

        let errors: Vec<&ForensicError> = items.iter().filter_map(|i| i.as_ref().err()).collect();
        let records: Vec<&ForensicData> = items.iter().filter_map(|i| i.as_ref().ok()).collect();
        assert_eq!(errors.len(), 1, "one Err for the truncated log: {errors:?}");
        let message = errors[0].to_string();
        assert!(message.contains("truncated"), "{message}");
        assert!(
            message.contains("System.evtx"),
            "the Err names the log: {message}"
        );

        let system: Vec<&&ForensicData> = records
            .iter()
            .filter(|d| field(d, ARTIFACT_PATH) == Some(format!("{LOGS}/System.evtx").as_str()))
            .collect();
        assert_eq!(system.len(), 1, "the record before the cut survives");
        assert_eq!(records.len(), 2, "plus the intact Security.evtx record");

        // A file cut right after its header: no record to recover, still one Err.
        let mut header_only = full.clone();
        header_only.truncate(4096);
        let vfs =
            InMemoryVirtualFileSystem::new().with_file(format!("{LOGS}/System.evtx"), header_only);
        let items = run(&sources(vfs, true));
        assert_eq!(items.len(), 1);
        assert!(
            items[0].is_err(),
            "header-only log with chunk_count 1: {items:?}"
        );

        // A never-written chunk slot: full length, zeroed chunk area. Empty, and no error.
        let mut never_written = full;
        never_written[4096..].fill(0);
        let vfs = InMemoryVirtualFileSystem::new()
            .with_file(format!("{LOGS}/System.evtx"), never_written);
        let items = run(&sources(vfs, true));
        assert!(
            items.is_empty(),
            "a never-written slot is not truncation: {items:?}"
        );
    }

    #[test]
    fn a_record_with_undecodable_binxml_still_reaches_the_pipeline() {
        // The complement of the truncated-file case: the *file* is readable, one *record* is
        // not. It must arrive as a record carrying the decode failure — not be dropped, and not
        // turn into an error that hides the fact that a record existed there at all.
        let vfs = InMemoryVirtualFileSystem::new()
            .with_file(
                format!("{LOGS}/System.evtx"),
                build_evtx_file_with_undecodable_record(42),
            )
            .with_file(format!("{LOGS}/Security.evtx"), build_evtx_file("Security"));
        let items = run(&sources(vfs, true));

        assert!(
            items.iter().all(|i| i.is_ok()),
            "an undecodable record is a record, not an error: {:?}",
            items
                .iter()
                .filter_map(|i| i.as_ref().err())
                .collect::<Vec<_>>()
        );
        let records: Vec<&ForensicData> = items.iter().filter_map(|i| i.as_ref().ok()).collect();
        assert_eq!(records.len(), 2, "both logs contribute their record");

        let broken = records
            .iter()
            .find(|d| field(d, ARTIFACT_PATH) == Some(format!("{LOGS}/System.evtx").as_str()))
            .expect("the log with the undecodable record still produced one");
        assert_eq!(broken.field_as_u64("event.record_id"), Some(42));
        assert!(
            field(broken, "evtx.record.decode_error").is_some(),
            "the decode failure must travel with the record"
        );
        // Nothing was invented to fill the gap: no channel was decoded, so the record falls to
        // the unknown artifact rather than being attributed to a channel it never named, and
        // no `event.code` or `event.channel` is made up for it.
        assert_eq!(broken.artifact(), &Artifact::from(WindowsEvents::Unknown));
        assert_eq!(field(broken, "event.channel"), None);
        assert_eq!(broken.field_as_u64("event.code"), None);
        assert!(
            broken.field_as_date(TIMESTAMP).is_some(),
            "the record header's own TimeCreated survived even though its BinXML did not"
        );
    }

    #[test]
    fn a_log_that_is_not_an_evtx_file_at_all_is_one_err_item() {
        let vfs = InMemoryVirtualFileSystem::new()
            .with_file(format!("{LOGS}/Application.evtx"), vec![0xAAu8; 4096]);
        let items = run(&sources(vfs, true));
        assert_eq!(items.len(), 1);
        assert!(items[0].is_err());
    }

    #[test]
    fn a_missing_log_is_not_an_error() {
        let items = run(&sources(InMemoryVirtualFileSystem::new(), true));
        assert!(
            items.is_empty(),
            "logs that are simply absent produce neither records nor errors: {items:?}"
        );
    }

    #[test]
    fn without_a_catalog_the_parser_declines_instead_of_guessing_paths() {
        let vfs = InMemoryVirtualFileSystem::new()
            .with_file(format!("{LOGS}/Security.evtx"), build_evtx_file("Security"));
        let sources = sources(vfs, false);
        let triage = TriageContext::new("TEST-HOST", "default");
        let cancellation = CancellationToken::new();
        let ctx = ParseContext::new(&sources, &triage, &cancellation);
        let parser = EvtxParserFactory::new();
        assert!(!parser.can_parse(&ctx));
        assert!(parser.open(&ctx).is_err());
    }

    #[test]
    fn cancellation_stops_before_any_log_is_read() {
        let vfs = InMemoryVirtualFileSystem::new()
            .with_file(format!("{LOGS}/Security.evtx"), build_evtx_file("Security"));
        let sources = sources(vfs, true);
        let triage = TriageContext::new("TEST-HOST", "default");
        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let ctx = ParseContext::new(&sources, &triage, &cancellation);
        let items = collect_run(EvtxParserFactory::new().open(&ctx).unwrap()).unwrap();
        assert!(items.is_empty());
    }

    #[test]
    fn classifies_every_channel_the_definitions_name() {
        assert_eq!(
            artifact_for_channel(Some("Application")),
            Artifact::from(WindowsEvents::Application)
        );
        assert_eq!(
            artifact_for_channel(Some("Security")),
            Artifact::from(WindowsEvents::Security)
        );
        assert_eq!(
            artifact_for_channel(Some("System")),
            Artifact::from(WindowsEvents::System)
        );
        assert_eq!(
            artifact_for_channel(Some("Setup")),
            Artifact::from(WindowsEvents::Setup)
        );
        assert_eq!(
            artifact_for_channel(Some(SYSMON_CHANNEL)),
            Artifact::from(WindowsEvents::Sysmon)
        );
        for channel in POWERSHELL_CHANNELS {
            assert_eq!(
                artifact_for_channel(Some(channel)),
                Artifact::from(WindowsEvents::PowerShell),
                "{channel}"
            );
        }
        // An unknown channel keeps its own name rather than being forced into a variant.
        assert_eq!(
            artifact_for_channel(Some("Some-Vendor/Operational")),
            Artifact::from(WindowsEvents::Other("Some-Vendor/Operational".to_string()))
        );
        // A record that states no channel is not given one.
        assert_eq!(
            artifact_for_channel(None),
            Artifact::from(WindowsEvents::Unknown)
        );
        // The declared artifact list must actually cover the TerminalServices records.
        assert!(
            EvtxParserFactory::new()
                .descriptor()
                .handles(&artifact_for_channel(Some(TERMINAL_SERVICES_CHANNEL)))
        );
    }
}

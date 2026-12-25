// Copyright (C) 2026 tyk-swe
// SPDX-License-Identifier: AGPL-3.0-only

use super::record::serialize_line;
use super::*;
use crate::output::envelope::Published;
use std::{
    sync::{
        Condvar,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::Instant,
};

#[derive(Serialize)]
struct Data {
    value: usize,
}
impl StreamRecord for Data {
    fn event_name(&self) -> &'static str {
        "message"
    }
}

#[derive(Clone)]
struct RecordingWriter(Arc<Mutex<Vec<u8>>>);

impl Write for RecordingWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Serialize)]
struct NamedData(&'static str);

impl StreamRecord for NamedData {
    fn event_name(&self) -> &'static str {
        self.0
    }
}

#[test]
fn unattributed_encoder_refuses_records_but_reports_errors() {
    let writer = RecordingWriter(Arc::default());
    let stream = StreamEncoder::unattributed(writer.clone());
    let refused = stream.emit_published(Published::new(NamedData("sample"), Vec::new()));
    assert!(matches!(refused, Err(EncodeError::Unattributed)));
    assert!(writer.0.lock().unwrap().is_empty());
    assert!(stream.is_open());
    stream
        .emit_error(Error::new(
            Classification::new(crate::code::IoStdout, Kind::Io, None),
            "startup failed",
            Vec::new(),
        ))
        .unwrap();
    let written = writer.0.lock().unwrap().clone();
    let record: serde_json::Value = serde_json::from_slice(&written).unwrap();
    assert_eq!(record["event"], "error");
    assert!(
        record.get("command").is_none_or(serde_json::Value::is_null),
        "unattributed error must not borrow a command identity: {record}"
    );
}

#[test]
fn reserved_events_preserve_budget_and_sequence() {
    for counted in [false, true] {
        let writer = RecordingWriter(Arc::default());
        let stream = StreamEncoder::new(Command::Http, writer.clone());
        let budget = 1024;
        let mut remaining = budget;
        for event in ["", "complete", "error"] {
            let result = if counted {
                stream.emit_data_counted(NamedData(event), Vec::new(), &mut remaining)
            } else {
                stream
                    .emit_published(Published::new(NamedData(event), Vec::new()))
                    .map_err(MeteredError::Encode)
            };
            assert!(matches!(
                result,
                Err(MeteredError::Encode(EncodeError::ReservedEvent))
            ));
            assert_eq!(remaining, budget);
            assert!(writer.0.lock().unwrap().is_empty());
            assert!(stream.is_open());
        }
        if counted {
            stream
                .emit_data_counted(NamedData("message"), Vec::new(), &mut remaining)
                .unwrap();
            assert_eq!(
                budget - remaining,
                serde_json::to_vec(&NamedData("message")).unwrap().len()
            );
        } else {
            stream
                .emit_published(Published::new(NamedData("message"), Vec::new()))
                .unwrap();
        }
        stream
            .complete_published(Published::new((), Vec::new()))
            .unwrap();
        assert!(stream.is_complete());
        let bytes = writer.0.lock().unwrap().clone();
        let records: Vec<serde_json::Value> = serde_json::Deserializer::from_slice(&bytes)
            .into_iter()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0]["seq"], 0);
        assert_eq!(records[0]["event"], "message");
        assert_eq!(records[1]["seq"], 1);
        assert_eq!(records[1]["event"], "complete");
        assert!(matches!(
            stream.emit_published(Published::new(NamedData("complete"), Vec::new())),
            Err(EncodeError::ReservedEvent)
        ));
        assert!(matches!(
            stream.emit_data_counted(NamedData("error"), Vec::new(), &mut remaining),
            Err(MeteredError::Encode(EncodeError::ReservedEvent))
        ));
        assert_eq!(*writer.0.lock().unwrap(), bytes);
    }
}

#[test]
fn record_limit_includes_newline() {
    let value = serde_json::json!({"value": "abc"});
    let bytes = serde_json::to_vec(&value).unwrap();
    let exact = serialize_line(&value, 0, bytes.len() + 1, None).unwrap();
    assert_eq!(&exact[..bytes.len()], bytes);
    assert_eq!(exact.last(), Some(&b'\n'));
    assert!(matches!(
        serialize_line(&value, 0, bytes.len(), None),
        Err(EncodeError::RecordLimit { sequence: 0, .. })
    ));
    assert!(matches!(
        serialize_line(&value, 0, 0, None),
        Err(EncodeError::RecordLimit { .. })
    ));
}

struct PartialWriter {
    calls: Arc<AtomicUsize>,
    flushes: Arc<AtomicUsize>,
    prefix: Arc<Mutex<Vec<u8>>>,
}
impl Write for PartialWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.calls.fetch_add(1, Ordering::Relaxed) != 0 {
            return Err(io::Error::other("injected partial failure"));
        }
        let count = bytes.len().min(3);
        self.prefix
            .lock()
            .unwrap()
            .extend_from_slice(&bytes[..count]);
        Ok(count)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.flushes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

#[test]
fn partial_write_failure_is_terminal() {
    let runtime = Runtime::new(1).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let flushes = Arc::new(AtomicUsize::new(0));
    let prefix = Arc::new(Mutex::new(Vec::new()));
    let stream = StreamEncoder::new_bounded(
        Command::Http,
        PartialWriter {
            calls: Arc::clone(&calls),
            flushes: Arc::clone(&flushes),
            prefix: Arc::clone(&prefix),
        },
        &runtime,
        Duration::from_secs(5),
    )
    .unwrap();
    assert!(
        stream
            .emit_published(Published::new(Data { value: 1 }, Vec::new()))
            .is_err()
    );
    assert_eq!(prefix.lock().unwrap().len(), 3);
    assert_eq!(calls.load(Ordering::Relaxed), 2);
    assert_eq!(flushes.load(Ordering::Relaxed), 0);
    assert!(!stream.is_open());
    assert!(!stream.is_complete());
    assert!(matches!(
        stream.complete_published(Published::new((), Vec::new())),
        Err(EncodeError::Failed)
    ));
    assert_eq!(calls.load(Ordering::Relaxed), 2);
}

struct BlockedWriter {
    entered: mpsc::Sender<()>,
    release: Arc<(Mutex<bool>, Condvar)>,
    writes: Arc<AtomicUsize>,
    flushes: Arc<AtomicUsize>,
    published: Arc<Mutex<Vec<u8>>>,
}
impl Write for BlockedWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.writes.fetch_add(1, Ordering::Relaxed);
        self.entered.send(()).unwrap();
        let (released, changed) = self.release.as_ref();
        let mut released = released.lock().unwrap();
        while !*released {
            released = changed.wait(released).unwrap();
        }
        self.published.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.flushes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

#[test]
fn cancelled_writer_charges_work_without_completion() {
    let runtime = Runtime::new(1).unwrap();
    let (entered, writing) = mpsc::channel();
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let writes = Arc::new(AtomicUsize::new(0));
    let flushes = Arc::new(AtomicUsize::new(0));
    let cancellation = packetcraftr_core::budget::Cancellation::default();
    let parent =
        Deadline::new(Duration::from_secs(30)).with_cancellation(Some(cancellation.clone()));
    let control = Deadline::new(Duration::from_secs(30)).with_parent(Some(Arc::new(parent)));
    let stream = StreamEncoder::new_bounded(
        Command::Http,
        BlockedWriter {
            entered,
            release: Arc::clone(&release),
            writes: Arc::clone(&writes),
            flushes: Arc::clone(&flushes),
            published: Arc::default(),
        },
        &runtime,
        Duration::from_secs(30),
    )
    .unwrap()
    .with_deadline(Arc::new(control));
    let publishing = stream.clone();
    let (returned, result) = mpsc::channel();
    let caller = std::thread::spawn(move || {
        returned
            .send(
                publishing
                    .emit_published(Published::new(Data { value: 1 }, Vec::new()))
                    .is_err(),
            )
            .unwrap();
    });
    writing.recv_timeout(Duration::from_secs(5)).unwrap();
    cancellation.cancel();
    assert!(result.recv_timeout(Duration::from_secs(5)).unwrap());
    caller.join().unwrap();
    assert!(!stream.is_complete());
    assert!(!stream.is_open());
    assert!(
        stream
            .complete_published(Published::new((), Vec::new()))
            .is_err()
    );
    drop(stream);
    assert_eq!(runtime.snapshot().active, 1);
    assert_eq!(runtime.snapshot().timed_out_retaining_capacity, 1);
    *release.0.lock().unwrap() = true;
    release.1.notify_all();
    let guard = Instant::now() + Duration::from_secs(5);
    while runtime.snapshot().active != 0 {
        assert!(Instant::now() < guard);
        std::thread::yield_now();
    }
    assert_eq!(writes.load(Ordering::Relaxed), 1);
    assert_eq!(flushes.load(Ordering::Relaxed), 1);
}

#[test]
fn cancelled_write_cannot_acknowledge_success() {
    let runtime = Runtime::new(1).unwrap();
    let (entered, writing) = mpsc::channel();
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let writes = Arc::new(AtomicUsize::new(0));
    let flushes = Arc::new(AtomicUsize::new(0));
    let published = Arc::new(Mutex::new(Vec::new()));
    let cancellation = packetcraftr_core::budget::Cancellation::default();
    let stream = StreamEncoder::new_bounded(
        Command::Http,
        BlockedWriter {
            entered,
            release: Arc::clone(&release),
            writes: Arc::clone(&writes),
            flushes: Arc::clone(&flushes),
            published: Arc::clone(&published),
        },
        &runtime,
        Duration::from_secs(30),
    )
    .unwrap()
    .with_deadline(Arc::new(
        Deadline::new(Duration::from_secs(30)).with_cancellation(Some(cancellation.clone())),
    ));
    let publishing = stream.clone();
    let (returned, result) = mpsc::channel();
    let caller = std::thread::spawn(move || {
        returned
            .send(publishing.complete_published(Published::new((), Vec::new())))
            .unwrap();
    });
    writing.recv_timeout(Duration::from_secs(5)).unwrap();
    cancellation.cancel();
    assert!(
        result
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
            .is_err()
    );
    caller.join().unwrap();
    assert!(!stream.is_complete());
    assert!(!stream.is_open());
    assert!(published.lock().unwrap().is_empty());
    drop(stream);
    assert_eq!(runtime.snapshot().active, 1);
    assert_eq!(runtime.snapshot().timed_out_retaining_capacity, 1);
    *release.0.lock().unwrap() = true;
    release.1.notify_all();
    let guard = Instant::now() + Duration::from_secs(5);
    while runtime.snapshot().active != 0 {
        assert!(Instant::now() < guard);
        std::thread::yield_now();
    }
    let bytes = published.lock().unwrap();
    let record: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(record["event"], "complete");
    assert_eq!(writes.load(Ordering::Relaxed), 1);
    assert_eq!(flushes.load(Ordering::Relaxed), 1);
}

#[derive(Clone, Default)]
struct CountingWriter {
    published: Arc<Mutex<Vec<u8>>>,
    writes: Arc<AtomicUsize>,
}

impl Write for CountingWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.writes.fetch_add(1, Ordering::Relaxed);
        self.published.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn bounded_stream(runtime: &Runtime, writer: CountingWriter) -> StreamEncoder {
    StreamEncoder::new_bounded(Command::Http, writer, runtime, Duration::from_secs(5)).unwrap()
}

fn emit_records(stream: &StreamEncoder, count: usize) {
    for value in 0..count {
        stream
            .emit_published(Published::new(Data { value }, Vec::new()))
            .unwrap();
    }
}

#[test]
fn regular_file_records_match_the_unbatched_stream_through_either_terminal() {
    let terminals: [fn(&StreamEncoder); 2] = [
        |stream| {
            stream
                .complete_published(Published::new((), Vec::new()))
                .unwrap();
        },
        |stream| {
            stream
                .emit_error(Error::new(
                    Classification::new(crate::code::IoStdout, Kind::Io, None),
                    "stopped",
                    Vec::new(),
                ))
                .unwrap();
        },
    ];
    for terminal in terminals {
        for count in [0, 3, 2000] {
            let runtime = Runtime::new(2).unwrap();
            let unbatched = CountingWriter::default();
            let stream = bounded_stream(&runtime, unbatched.clone());
            emit_records(&stream, count);
            terminal(&stream);
            drop(stream);

            let batched = CountingWriter::default();
            let stream = bounded_stream(&runtime, batched.clone());
            stream.observe_input(OutputBatch::RegularFile);
            emit_records(&stream, count);
            terminal(&stream);
            drop(stream);

            assert_eq!(
                *batched.published.lock().unwrap(),
                *unbatched.published.lock().unwrap()
            );
        }
    }
}

#[test]
fn expired_batch_admission_preserves_accepted_records_for_terminal_error() {
    for complete in [false, true] {
        let runtime = Runtime::new(1).unwrap();
        let writer = CountingWriter::default();
        let stream = bounded_stream(&runtime, writer.clone());
        stream.observe_input(OutputBatch::RegularFile);
        emit_records(&stream, 3);
        assert!(writer.published.lock().unwrap().is_empty());

        let now = Instant::now();
        let stream = stream.with_deadline(Arc::new(Deadline::with_time_source(
            Duration::ZERO,
            move || now,
        )));
        let result = if complete {
            stream.complete_published(Published::new((), Vec::new()))
        } else {
            stream.observe_input(OutputBatch::None);
            stream.emit_published(Published::new(Data { value: 3 }, Vec::new()))
        };
        assert!(matches!(
            result,
            Err(EncodeError::Deadline {
                phase: "publication",
                ..
            })
        ));
        assert!(stream.is_open());
        stream
            .terminal()
            .emit_error(Error::new(
                Classification::new(crate::code::IoOutputDeadline, Kind::Io, None),
                "stopped",
                Vec::new(),
            ))
            .unwrap();

        let bytes = writer.published.lock().unwrap();
        let records: Vec<serde_json::Value> = serde_json::Deserializer::from_slice(&bytes)
            .into_iter()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(records.len(), 4);
        for (sequence, record) in records.iter().enumerate() {
            assert_eq!(record["seq"], sequence);
            if sequence < 3 {
                assert_eq!(record["event"], "message");
                assert_eq!(record["result"]["value"], sequence);
            } else {
                assert_eq!(record["event"], "error");
            }
        }
    }
}

#[test]
fn regular_file_records_coalesce_their_writes() {
    let runtime = Runtime::new(1).unwrap();
    let writer = CountingWriter::default();
    let stream = bounded_stream(&runtime, writer.clone());
    stream.observe_input(OutputBatch::RegularFile);
    emit_records(&stream, 2000);
    stream
        .complete_published(Published::new((), Vec::new()))
        .unwrap();
    assert!(writer.writes.load(Ordering::Relaxed) < 100);
}

#[test]
fn piped_stream_flushes_at_standard_batch_threshold() {
    let payload = "p".repeat(BATCH_BYTES + 1024);

    let runtime = Runtime::new(1).unwrap();
    let file_writer = CountingWriter::default();
    let file_stream = bounded_stream(&runtime, file_writer.clone());
    file_stream.observe_input(OutputBatch::RegularFile);
    file_stream
        .emit_published(Published::new(
            SizedData {
                payload: payload.clone(),
            },
            Vec::new(),
        ))
        .unwrap();
    assert_eq!(file_writer.writes.load(Ordering::Relaxed), 0);
    file_stream
        .complete_published(Published::new((), Vec::new()))
        .unwrap();
    drop(file_stream);

    for modes in [
        &[OutputBatch::Stream][..],
        &[OutputBatch::RegularFile, OutputBatch::Stream],
    ] {
        let runtime = Runtime::new(1).unwrap();
        let pipe_writer = CountingWriter::default();
        let pipe_stream = bounded_stream(&runtime, pipe_writer.clone());
        for mode in modes {
            pipe_stream.observe_input(*mode);
        }
        pipe_stream
            .emit_published(Published::new(
                SizedData {
                    payload: payload.clone(),
                },
                Vec::new(),
            ))
            .unwrap();
        assert_eq!(pipe_writer.writes.load(Ordering::Relaxed), 1);
        pipe_stream
            .complete_published(Published::new((), Vec::new()))
            .unwrap();
        drop(pipe_stream);
    }
}

#[test]
fn any_stalling_input_publishes_each_record_at_once() {
    for inputs in [
        &[OutputBatch::None][..],
        &[OutputBatch::RegularFile, OutputBatch::None],
        &[OutputBatch::None, OutputBatch::RegularFile],
        &[OutputBatch::Stream, OutputBatch::None],
    ] {
        let runtime = Runtime::new(1).unwrap();
        let writer = CountingWriter::default();
        let stream = bounded_stream(&runtime, writer.clone());
        for mode in inputs {
            stream.observe_input(*mode);
        }
        emit_records(&stream, 1);
        assert!(!writer.published.lock().unwrap().is_empty());
        drop(stream);
    }
}

#[test]
fn stalled_consumer_still_fails_within_the_write_timeout_when_batching() {
    let runtime = Runtime::new(1).unwrap();
    let (entered, _writing) = mpsc::channel();
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let stream = StreamEncoder::new_bounded(
        Command::Http,
        BlockedWriter {
            entered,
            release: Arc::clone(&release),
            writes: Arc::default(),
            flushes: Arc::default(),
            published: Arc::default(),
        },
        &runtime,
        Duration::from_millis(50),
    )
    .unwrap();
    stream.observe_input(OutputBatch::Stream);
    let failed = (0..BATCH_BYTES).any(|value| {
        stream
            .emit_published(Published::new(Data { value }, Vec::new()))
            .is_err()
    });
    assert!(failed);
    assert!(!stream.is_open());
    *release.0.lock().unwrap() = true;
    release.1.notify_all();
}

#[derive(Serialize)]
struct SizedData {
    payload: String,
}

impl StreamRecord for SizedData {
    fn event_name(&self) -> &'static str {
        "message"
    }
}

#[test]
fn batched_flushes_keep_pending_buffer_warm_and_cap_oversized_buffers() {
    let runtime = Runtime::new(1).unwrap();
    let writer = CountingWriter::default();
    let stream = bounded_stream(&runtime, writer.clone());
    stream.observe_input(OutputBatch::RegularFile);

    let chunk = "a".repeat(32 * 1024);
    for _ in 0..8 {
        stream
            .emit_published(Published::new(
                SizedData {
                    payload: chunk.clone(),
                },
                Vec::new(),
            ))
            .unwrap();
    }
    let flushes_after_warmup = writer.writes.load(Ordering::Relaxed);
    assert!(flushes_after_warmup >= 2);
    let warm_capacity = stream.output.lock().unwrap().pending.capacity();
    assert!(warm_capacity >= FILE_BATCH_BYTES);
    assert!(warm_capacity <= MAX_RECYCLED_BUFFER_BYTES);

    for _ in 0..8 {
        stream
            .emit_published(Published::new(
                SizedData {
                    payload: chunk.clone(),
                },
                Vec::new(),
            ))
            .unwrap();
    }
    assert!(writer.writes.load(Ordering::Relaxed) > flushes_after_warmup);
    let retained_capacity = stream.output.lock().unwrap().pending.capacity();
    assert!(retained_capacity >= FILE_BATCH_BYTES);
    assert!(retained_capacity <= MAX_RECYCLED_BUFFER_BYTES);

    stream
        .emit_published(Published::new(
            SizedData {
                payload: "b".repeat(MAX_RECYCLED_BUFFER_BYTES + 64 * 1024),
            },
            Vec::new(),
        ))
        .unwrap();
    assert!(stream.output.lock().unwrap().pending.capacity() <= MAX_RECYCLED_BUFFER_BYTES);

    stream
        .complete_published(Published::new((), Vec::new()))
        .unwrap();
}

#[test]
fn serialize_line_into_reuses_buffer_and_rolls_back_on_error() {
    let mut buffer = Vec::with_capacity(1024);
    let initial_ptr = buffer.as_ptr();
    let initial_capacity = buffer.capacity();

    for value in 0..5 {
        serialize_line_into(&mut buffer, &Data { value }, value as u64, 1024, None).unwrap();
    }
    assert_eq!(buffer.as_ptr(), initial_ptr);
    assert_eq!(buffer.capacity(), initial_capacity);

    let accepted_len = buffer.len();
    let accepted_snapshot = buffer.clone();
    assert!(matches!(
        serialize_line_into(
            &mut buffer,
            &SizedData {
                payload: "x".repeat(128),
            },
            5,
            32,
            None,
        ),
        Err(EncodeError::RecordLimit {
            sequence: 5,
            limit: 32
        })
    ));
    assert_eq!(buffer.len(), accepted_len);
    assert_eq!(buffer, accepted_snapshot);
}

#[derive(Serialize)]
struct ChunkedData<'a> {
    chunks: Vec<&'a str>,
}

impl StreamRecord for ChunkedData<'_> {
    fn event_name(&self) -> &'static str {
        "message"
    }
}

#[test]
fn rejected_oversized_records_release_expanded_pending_capacity() {
    let runtime = Runtime::new(1).unwrap();
    let chunk = "x".repeat(64 * 1024);
    let over_record_limit = vec![chunk.as_str(); (MAX_RECORD_BYTES / chunk.len()) + 1];

    let unbatched = StreamEncoder::new(Command::Http, RecordingWriter(Arc::default()));
    assert!(matches!(
        unbatched.emit_published(Published::new(
            ChunkedData {
                chunks: over_record_limit.clone(),
            },
            Vec::new(),
        )),
        Err(EncodeError::RecordLimit {
            sequence: 0,
            limit: MAX_RECORD_BYTES,
        })
    ));
    {
        let output = unbatched.output.lock().unwrap();
        assert!(output.pending.is_empty());
        assert_eq!(output.pending.capacity(), 0);
    }

    let writer = CountingWriter::default();
    let stream = bounded_stream(&runtime, writer.clone());
    stream.observe_input(OutputBatch::RegularFile);

    stream
        .emit_published(Published::new(Data { value: 1 }, Vec::new()))
        .unwrap();
    let accepted_len = stream.output.lock().unwrap().pending.len();
    assert!(accepted_len > 0);

    assert!(matches!(
        stream.emit_published(Published::new(
            ChunkedData {
                chunks: over_record_limit,
            },
            Vec::new(),
        )),
        Err(EncodeError::RecordLimit {
            sequence: 1,
            limit: MAX_RECORD_BYTES,
        })
    ));
    {
        let output = stream.output.lock().unwrap();
        assert_eq!(output.pending.len(), accepted_len);
        assert!(output.pending.capacity() <= MAX_RECYCLED_BUFFER_BYTES);
    }

    let mut remaining = MAX_RECYCLED_BUFFER_BYTES + chunk.len();
    let over_meter_limit = vec![chunk.as_str(); (remaining / chunk.len()) + 1];
    assert!(matches!(
        stream.emit_data_counted(
            ChunkedData {
                chunks: over_meter_limit,
            },
            Vec::new(),
            &mut remaining,
        ),
        Err(MeteredError::Limit)
    ));
    {
        let output = stream.output.lock().unwrap();
        assert_eq!(output.pending.len(), accepted_len);
        assert!(output.pending.capacity() <= MAX_RECYCLED_BUFFER_BYTES);
    }

    let now = Instant::now();
    let expired = stream
        .clone()
        .with_deadline(Arc::new(Deadline::with_time_source(
            Duration::ZERO,
            move || now,
        )));
    let over_recycle_cap = vec![chunk.as_str(); (MAX_RECYCLED_BUFFER_BYTES / chunk.len()) + 2];
    assert!(matches!(
        expired.emit_published(Published::new(
            ChunkedData {
                chunks: over_recycle_cap,
            },
            Vec::new(),
        )),
        Err(EncodeError::Deadline {
            phase: "publication",
            ..
        })
    ));
    {
        let output = stream.output.lock().unwrap();
        assert_eq!(output.pending.len(), accepted_len);
        assert!(output.pending.capacity() <= MAX_RECYCLED_BUFFER_BYTES);
    }

    stream
        .complete_published(Published::new((), Vec::new()))
        .unwrap();
    let bytes = writer.published.lock().unwrap();
    let records: Vec<serde_json::Value> = serde_json::Deserializer::from_slice(&bytes)
        .into_iter()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(records.len(), 2);
    assert_eq!(records[0]["seq"], 0);
    assert_eq!(records[0]["result"]["value"], 1);
    assert_eq!(records[1]["seq"], 1);
    assert_eq!(records[1]["event"], "complete");
}

#[test]
fn command_payload_schema_matches_contract_format() {
    for &command in Command::ALL {
        assert_eq!(
            command.payload_schema(),
            crate::output::contract::payload_schema(command.as_str())
        );
    }
}

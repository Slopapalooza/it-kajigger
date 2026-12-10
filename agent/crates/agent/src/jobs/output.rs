//! Job output: decoding, the 1 MiB cap, 64 KiB frames, and at most one
//! `running` frame per second.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use kajigger_common::protocol::{
    JobStatus, JobUpdate, OUTPUT_FRAME_BYTES, OUTPUT_TOTAL_BYTES, OUTPUT_TRUNCATED_MARKER,
};
use serde_json::Value;
use tokio::time::Instant;

/// Minimum spacing between `running` frames.
pub const FRAME_INTERVAL: Duration = Duration::from_secs(1);
/// The error of a job stopped at its time limit (whether its process was stopped or the whole handler was).
pub const TIMED_OUT: &str =
    "the job timed out and its processes were stopped; anything it had done by then may have taken effect, so check \
     the device";

/// Accumulates output text and hands it out in bounded frames.
#[derive(Debug)]
pub struct OutputBuffer {
    pending: String,
    accepted: usize,
    truncated: bool,
    total_limit: usize,
    frame_limit: usize,
}

impl Default for OutputBuffer {
    fn default() -> Self {
        OutputBuffer::new(OUTPUT_TOTAL_BYTES, OUTPUT_FRAME_BYTES)
    }
}

/// The largest index not above `max` that is a character boundary of `s`.
fn floor_boundary(s: &str, max: usize) -> usize {
    if max >= s.len() {
        return s.len();
    }
    let mut i = max;
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

impl OutputBuffer {
    pub fn new(total_limit: usize, frame_limit: usize) -> OutputBuffer {
        OutputBuffer {
            pending: String::new(),
            accepted: 0,
            truncated: false,
            total_limit,
            frame_limit,
        }
    }

    /// Adds text. Once the total cap is reached the marker is appended once
    /// and everything after it is discarded.
    pub fn push(&mut self, text: &str) {
        if self.truncated || text.is_empty() {
            return;
        }
        let room = self.total_limit - self.accepted;
        if text.len() <= room {
            self.pending.push_str(text);
            self.accepted += text.len();
            return;
        }
        let cut = floor_boundary(text, room);
        self.pending.push_str(&text[..cut]);
        self.accepted += cut;
        self.pending.push_str(OUTPUT_TRUNCATED_MARKER);
        self.truncated = true;
    }

    pub fn pending_bytes(&self) -> usize {
        self.pending.len()
    }

    #[cfg(test)]
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// Removes and returns the next frame's worth of text (possibly empty).
    pub fn take_frame(&mut self) -> String {
        let cut = floor_boundary(&self.pending, self.frame_limit);
        let rest = self.pending.split_off(cut);
        std::mem::replace(&mut self.pending, rest)
    }
}

/// Turns a byte stream into text across chunk boundaries: UTF-8 when the
/// bytes are valid UTF-8, otherwise the console code page.
#[derive(Debug, Default)]
pub struct StreamDecoder {
    carry: Vec<u8>,
}

impl StreamDecoder {
    pub fn push(&mut self, bytes: &[u8]) -> String {
        let mut data = std::mem::take(&mut self.carry);
        data.extend_from_slice(bytes);
        match std::str::from_utf8(&data) {
            Ok(s) => s.to_string(),
            Err(e) if e.error_len().is_none() => {
                // The chunk ends in the middle of a character; keep the tail.
                let valid = e.valid_up_to();
                self.carry = data[valid..].to_vec();
                String::from_utf8_lossy(&data[..valid]).into_owned()
            }
            Err(_) => crate::platform::decode_console(&data),
        }
    }

    pub fn finish(&mut self) -> String {
        let data = std::mem::take(&mut self.carry);
        if data.is_empty() {
            String::new()
        } else {
            crate::platform::decode_console(&data)
        }
    }
}

/// Where job frames go. The agent core sends `running` frames over the
/// connection when there is one and stores final frames durably.
pub trait JobSink: Send + Sync {
    fn send(&self, update: JobUpdate);
}

/// How a job ended.
#[derive(Debug, Clone, PartialEq)]
pub struct Outcome {
    pub status: JobStatus,
    pub exit_code: Option<i32>,
    pub error: Option<String>,
    pub result: Option<Value>,
}

impl Outcome {
    pub fn success() -> Outcome {
        Outcome {
            status: JobStatus::Success,
            exit_code: None,
            error: None,
            result: None,
        }
    }
    pub fn failed(error: impl Into<String>) -> Outcome {
        Outcome {
            status: JobStatus::Failed,
            exit_code: None,
            error: Some(error.into()),
            result: None,
        }
    }
    pub fn with_result(mut self, result: Value) -> Outcome {
        self.result = Some(result);
        self
    }
    /// The outcome of a finished process: exit code 0 is success.
    pub fn from_ended(ended: crate::proc::Ended) -> Outcome {
        use crate::proc::Ended;
        match ended {
            Ended::Exited(0) => Outcome {
                exit_code: Some(0),
                ..Outcome::success()
            },
            Ended::Exited(code) => Outcome {
                status: JobStatus::Failed,
                exit_code: Some(code),
                error: Some(format!("exit code {code}")),
                result: None,
            },
            // Stopping a job midway undoes nothing: a Defender preference already set, an update already
            // installing, a script's first steps stay done. True of every job, so it is said for every job.
            Ended::TimedOut => Outcome {
                status: JobStatus::Timeout,
                exit_code: None,
                error: Some(TIMED_OUT.to_string()),
                result: None,
            },
            Ended::Canceled => Outcome {
                status: JobStatus::Canceled,
                exit_code: None,
                error: Some("canceled".to_string()),
                result: None,
            },
        }
    }
}

struct ReporterState {
    buffer: OutputBuffer,
    stdout: StreamDecoder,
    stderr: StreamDecoder,
    last_running: Option<Instant>,
}

/// Collects one job's output and emits its `job_update` frames.
pub struct Reporter {
    job_id: u64,
    sink: Arc<dyn JobSink>,
    state: Mutex<ReporterState>,
}

impl Reporter {
    pub fn new(job_id: u64, sink: Arc<dyn JobSink>) -> Reporter {
        Reporter {
            job_id,
            sink,
            state: Mutex::new(ReporterState {
                buffer: OutputBuffer::default(),
                stdout: StreamDecoder::default(),
                stderr: StreamDecoder::default(),
                last_running: None,
            }),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, ReporterState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The first frame: the job has started.
    pub fn started(&self) {
        self.state().last_running = Some(Instant::now());
        self.sink.send(JobUpdate::running(self.job_id, String::new()));
    }

    /// Adds raw process output.
    pub fn push_bytes(&self, stream: crate::proc::Stream, bytes: &[u8]) {
        let mut state = self.state();
        let text = match stream {
            crate::proc::Stream::Stdout => state.stdout.push(bytes),
            crate::proc::Stream::Stderr => state.stderr.push(bytes),
        };
        state.buffer.push(&text);
    }

    /// Adds a line written by the agent itself.
    pub fn line(&self, text: &str) {
        let mut state = self.state();
        state.buffer.push(text);
        state.buffer.push("\n");
    }

    /// Sends one `running` frame if there is output and the last one is at
    /// least a second old. Called from the job's one-second ticker.
    pub fn flush_running(&self) {
        let frame = {
            let mut state = self.state();
            let due = state.last_running.is_none_or(|t| t.elapsed() >= FRAME_INTERVAL);
            if !due || state.buffer.pending_bytes() == 0 {
                return;
            }
            state.last_running = Some(Instant::now());
            state.buffer.take_frame()
        };
        self.sink.send(JobUpdate::running(self.job_id, frame));
    }

    /// Sends what is left (still one `running` frame per second when it does
    /// not fit in a single frame) and then the final frame.
    pub async fn finish(&self, outcome: Outcome) {
        {
            let mut state = self.state();
            let tail = format!("{}{}", state.stdout.finish(), state.stderr.finish());
            state.buffer.push(&tail);
        }
        loop {
            let wait_until = {
                let state = self.state();
                if state.buffer.pending_bytes() <= OUTPUT_FRAME_BYTES {
                    break;
                }
                state.last_running.map(|t| t + FRAME_INTERVAL)
            };
            if let Some(deadline) = wait_until {
                tokio::time::sleep_until(deadline).await;
            }
            let frame = {
                let mut state = self.state();
                state.last_running = Some(Instant::now());
                state.buffer.take_frame()
            };
            self.sink.send(JobUpdate::running(self.job_id, frame));
        }
        let output = self.state().buffer.take_frame();
        self.sink.send(JobUpdate {
            job_id: self.job_id,
            status: outcome.status,
            output,
            exit_code: outcome.exit_code,
            error: outcome.error,
            result: outcome.result,
            is_final: true,
        });
    }
}

/// A sink that records frames (tests).
#[cfg(test)]
#[derive(Default)]
pub struct RecordingSink(pub Mutex<Vec<(Instant, JobUpdate)>>);

#[cfg(test)]
impl JobSink for RecordingSink {
    fn send(&self, update: JobUpdate) {
        self.0.lock().expect("sink lock").push((Instant::now(), update));
    }
}

#[cfg(test)]
impl RecordingSink {
    pub fn frames(&self) -> Vec<JobUpdate> {
        self.0
            .lock()
            .expect("sink lock")
            .iter()
            .map(|(_, u)| u.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proc::Stream;

    #[test]
    fn frames_are_at_most_64_kib() {
        let mut b = OutputBuffer::default();
        b.push(&"a".repeat(200_000));
        let mut sizes = Vec::new();
        while b.pending_bytes() > 0 {
            sizes.push(b.take_frame().len());
        }
        assert_eq!(sizes, vec![65_536, 65_536, 65_536, 3_392]);
        assert_eq!(b.take_frame(), "");
    }

    #[test]
    fn frames_split_on_character_boundaries() {
        let mut b = OutputBuffer::new(1000, 10);
        b.push("ééééééé"); // 14 bytes, two bytes per character
        let first = b.take_frame();
        assert_eq!(first, "ééééé");
        assert_eq!(b.take_frame(), "éé");

        let mut b = OutputBuffer::new(1000, 5);
        b.push("ab€€"); // '€' is three bytes: a cut at 5 would split the second one
        assert_eq!(b.take_frame(), "ab€");
        assert_eq!(b.take_frame(), "€");
    }

    #[test]
    fn total_output_is_capped_at_1_mib_with_one_marker() {
        let mut b = OutputBuffer::default();
        for _ in 0..30 {
            b.push(&"x".repeat(50_000));
        }
        assert!(b.is_truncated());
        b.push("more that must be ignored");
        let mut all = String::new();
        while b.pending_bytes() > 0 {
            let frame = b.take_frame();
            assert!(frame.len() <= OUTPUT_FRAME_BYTES);
            all.push_str(&frame);
        }
        assert_eq!(all.len(), OUTPUT_TOTAL_BYTES + OUTPUT_TRUNCATED_MARKER.len());
        assert!(all.ends_with("\n[output truncated]"));
        assert_eq!(all.matches("[output truncated]").count(), 1);
        assert!(!all.contains("ignored"));
    }

    #[test]
    fn exactly_at_the_cap_is_not_truncated() {
        let mut b = OutputBuffer::new(10, 100);
        b.push("0123456789");
        assert!(!b.is_truncated());
        b.push("x");
        assert!(b.is_truncated());
        assert_eq!(b.take_frame(), "0123456789\n[output truncated]");
    }

    #[test]
    fn truncation_respects_character_boundaries() {
        let mut b = OutputBuffer::new(5, 100);
        b.push("ab€€");
        assert_eq!(b.take_frame(), "ab€\n[output truncated]");
    }

    #[test]
    fn decoder_joins_split_characters() {
        let mut d = StreamDecoder::default();
        let bytes = "héllo €".as_bytes();
        let mut out = String::new();
        for chunk in bytes.chunks(1) {
            out.push_str(&d.push(chunk));
        }
        out.push_str(&d.finish());
        assert_eq!(out, "héllo €");
    }

    #[test]
    fn decoder_falls_back_for_non_utf8_bytes() {
        let mut d = StreamDecoder::default();
        // 0x82 alone is not UTF-8; in common OEM code pages it is a letter.
        let text = d.push(&[b'a', 0x82, b'b']);
        assert!(text.starts_with('a') && text.ends_with('b'));
        assert_eq!(text.chars().count(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn running_frames_are_at_least_a_second_apart() {
        let sink = Arc::new(RecordingSink::default());
        let reporter = Reporter::new(7, sink.clone());
        reporter.started();
        reporter.push_bytes(Stream::Stdout, b"one\n");
        reporter.flush_running();
        assert_eq!(sink.frames().len(), 1, "too soon after the start frame");

        tokio::time::advance(Duration::from_millis(1000)).await;
        reporter.flush_running();
        reporter.push_bytes(Stream::Stdout, b"two\n");
        reporter.flush_running();
        assert_eq!(
            sink.frames().len(),
            2,
            "the second flush in the same second is held back"
        );

        tokio::time::advance(Duration::from_millis(1000)).await;
        reporter.flush_running();
        reporter.flush_running();
        let frames = sink.frames();
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0].output, "");
        assert_eq!(frames[1].output, "one\n");
        assert_eq!(frames[2].output, "two\n");
        assert!(frames.iter().all(|f| f.status == JobStatus::Running && !f.is_final));
    }

    #[tokio::test(start_paused = true)]
    async fn finish_streams_the_backlog_then_sends_one_final_frame() {
        let sink = Arc::new(RecordingSink::default());
        let reporter = Reporter::new(9, sink.clone());
        reporter.started();
        reporter.push_bytes(Stream::Stdout, "z".repeat(150_000).as_bytes());
        reporter
            .finish(
                Outcome {
                    exit_code: Some(0),
                    ..Outcome::success()
                }
                .with_result(serde_json::json!({"k": 1})),
            )
            .await;

        let recorded = sink.0.lock().expect("lock").clone();
        let frames: Vec<&JobUpdate> = recorded.iter().map(|(_, u)| u).collect();
        assert_eq!(frames.len(), 4, "start, two full running frames, final");
        assert_eq!(frames[1].output.len(), 65_536);
        assert_eq!(frames[2].output.len(), 65_536);
        assert_eq!(frames[3].output.len(), 150_000 - 2 * 65_536);
        assert!(frames[3].is_final);
        assert_eq!(frames[3].status, JobStatus::Success);
        assert_eq!(frames[3].exit_code, Some(0));
        assert_eq!(frames[3].result, Some(serde_json::json!({"k": 1})));
        assert_eq!(frames.iter().filter(|f| f.is_final).count(), 1);
        // Running frames keep their one-second spacing even while draining.
        assert!(recorded[1].0 - recorded[0].0 >= FRAME_INTERVAL);
        assert!(recorded[2].0 - recorded[1].0 >= FRAME_INTERVAL);
        let total: usize = frames.iter().map(|f| f.output.len()).sum();
        assert_eq!(total, 150_000);
    }

    #[tokio::test(start_paused = true)]
    async fn a_huge_job_never_exceeds_the_caps() {
        let sink = Arc::new(RecordingSink::default());
        let reporter = Reporter::new(1, sink.clone());
        reporter.started();
        for _ in 0..300 {
            reporter.push_bytes(Stream::Stdout, &[b'q'; 10_000]);
        }
        reporter.finish(Outcome::failed("boom")).await;
        let frames = sink.frames();
        assert!(frames.iter().all(|f| f.output.len() <= OUTPUT_FRAME_BYTES));
        let total: usize = frames.iter().map(|f| f.output.len()).sum();
        assert_eq!(total, OUTPUT_TOTAL_BYTES + OUTPUT_TRUNCATED_MARKER.len());
        let last = frames.last().expect("final");
        assert!(last.is_final && last.output.ends_with("[output truncated]"));
        assert_eq!(last.error.as_deref(), Some("boom"));
    }

    #[test]
    fn outcomes_from_process_endings() {
        use crate::proc::Ended;
        assert_eq!(Outcome::from_ended(Ended::Exited(0)).status, JobStatus::Success);
        let failed = Outcome::from_ended(Ended::Exited(3));
        assert_eq!((failed.status, failed.exit_code), (JobStatus::Failed, Some(3)));
        assert_eq!(Outcome::from_ended(Ended::TimedOut).status, JobStatus::Timeout);
        assert_eq!(Outcome::from_ended(Ended::Canceled).status, JobStatus::Canceled);
    }

    /// A technician reads this text; a line break in the source must not leave a run of spaces in it.
    #[test]
    fn the_timed_out_text_reads_as_one_sentence() {
        assert_eq!(
            Outcome::from_ended(crate::proc::Ended::TimedOut).error.as_deref(),
            Some(
                "the job timed out and its processes were stopped; anything it had done by then may have taken \
                 effect, so check the device"
            )
        );
        assert!(!TIMED_OUT.contains("  "));
    }
}

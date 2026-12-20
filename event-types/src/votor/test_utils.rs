//! Cross-process checks for Linux certificate subscribers. Control files carry
//! only synchronization signals. The child writes its own decoded evidence.
use {
    super::{CERTIFICATE_OBSERVED_STREAM, CertificateObserved},
    agave_event_system::{
        EventSystem, PublisherFactory, StreamConfig,
        event_metadata::cached_thread_and_process_id,
        subscriber::{StreamExplorer, TryRecvError},
        wincode,
    },
    std::{
        env, fs,
        os::unix::fs::PermissionsExt,
        path::PathBuf,
        process::{self, Child, Command},
        thread,
        time::{Duration, Instant},
    },
    tempfile::TempDir,
};

const TIMEOUT: Duration = Duration::from_secs(30);

pub struct TestStream {
    pub system: EventSystem,
    pub factory: PublisherFactory<CertificateObserved>,
    dir: TempDir,
}

impl TestStream {
    pub fn new(capacity: usize) -> Self {
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let system = EventSystem::new(dir.path().join("events")).unwrap();
        let factory = system
            .create_stream(
                CERTIFICATE_OBSERVED_STREAM,
                StreamConfig {
                    capacity,
                    publisher_slots: 1,
                    subscriber_slots: 8,
                },
            )
            .unwrap();
        let stream = Self {
            system,
            factory,
            dir,
        };
        stream.assert_off();
        stream
    }

    pub fn assert_off(&self) {
        let explorer = StreamExplorer::new(self.dir.path().join("events"));
        assert!(
            !explorer
                .available_streams()
                .any(|s| s.stream_name() == &CERTIFICATE_OBSERVED_STREAM)
        );
    }

    pub fn enable(&self) {
        self.system
            .set_stream_policy("off,votor.certificate_observed=on".parse().unwrap());
    }

    pub fn attach(&self, child_test: &str) -> Reader {
        let queue = fs::read_dir(
            self.dir
                .path()
                .join("events/event-streams")
                .join(CERTIFICATE_OBSERVED_STREAM.as_str()),
        )
        .unwrap()
        .map(Result::unwrap)
        .find(|f| f.file_name().as_encoded_bytes().starts_with(b"queue-"))
        .unwrap();
        println!(
            "queue file bytes={}",
            fs::metadata(queue.path()).unwrap().len()
        );
        let control = TempDir::new_in(self.dir.path()).unwrap();
        let child = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                child_test,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("CERTIFICATE_READER_DIR", control.path())
            .spawn()
            .unwrap();
        let mut reader = Reader {
            child,
            control,
            start: Instant::now(),
        };
        assert_ne!(reader.child.id(), process::id());
        reader.wait("ready");
        reader
    }
}

pub struct Reader {
    child: Child,
    control: TempDir,
    start: Instant,
}

impl Reader {
    fn wait(&mut self, marker: &str) {
        let path = self.control.path().join(marker);
        while !path.exists() {
            assert!(
                self.child.try_wait().unwrap().is_none(),
                "reader exited before {marker}"
            );
            pause(self.start);
        }
    }

    /// Until released the attached reader stays parked, including under pressure.
    pub fn drain(&mut self) {
        fs::write(self.control.path().join("release"), []).unwrap();
        self.wait("drained");
    }

    pub fn finish(mut self, expected_rejections: u64) -> Vec<CertificateObserved> {
        if !self.control.path().join("drained").exists() {
            self.drain();
        }
        fs::write(self.control.path().join("finish"), []).unwrap();
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            pause(self.start);
        }
        let bytes = fs::read(self.control.path().join("evidence")).unwrap();
        let (reader, before, at_drain, after, events): (
            u32,
            u64,
            u64,
            u64,
            Vec<CertificateObserved>,
        ) = wincode::deserialize(&bytes).unwrap();
        assert_eq!(reader, self.child.id());
        assert_eq!(before, 0);
        assert_eq!(at_drain, after);
        assert_eq!(after.checked_sub(before), Some(expected_rejections));
        let (tid, pid) = cached_thread_and_process_id();
        assert_eq!(pid as u32, process::id());
        assert!(tid > 0);
        let mut last = 0;
        for event in &events {
            assert_eq!((event.pid, event.tid), (pid, tid));
            assert!(event.timestamp_ns > 0 && event.timestamp_ns >= last);
            last = event.timestamp_ns;
        }
        println!(
            "window producer={pid} tid={tid} reader={reader} before={before} drained={at_drain} \
             after={after} reads={}",
            events.len()
        );
        events
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn pause(start: Instant) {
    assert!(start.elapsed() < TIMEOUT, "subscriber deadline exceeded");
    thread::sleep(Duration::from_millis(2));
}

/// Entry point of the ignored child test in each test binary.
pub fn read_window() {
    let dir = PathBuf::from(env::var_os("CERTIFICATE_READER_DIR").expect("child mode only"));
    let start = Instant::now();
    let explorer = StreamExplorer::new(dir.parent().unwrap().join("events"));
    let stream = explorer
        .available_streams()
        .find(|s| s.stream_name() == &CERTIFICATE_OBSERVED_STREAM)
        .expect("missing certificate stream");
    let mut subscriber = stream.try_connect_typed::<CertificateObserved>().unwrap();
    let lanes = subscriber.lanes_metadata();
    assert_eq!(lanes.iter().count(), 1);
    let rejected = || lanes.iter().next().unwrap().rejected_items();
    let before = rejected();
    assert!(matches!(subscriber.try_recv(), Err(TryRecvError::Empty)));
    println!(
        "ready pid={} arch={} stream={} lane=0 rejected={before} empty=true",
        process::id(),
        env::consts::ARCH,
        CERTIFICATE_OBSERVED_STREAM.as_str()
    );
    fs::write(dir.join("ready"), []).unwrap();
    let mut events = Vec::new();
    let mut at_drain = None;
    for (signal, ack) in [("release", Some("drained")), ("finish", None)] {
        while !dir.join(signal).exists() {
            pause(start);
        }
        while let Ok(guard) = subscriber.recv_timeout(Duration::from_millis(20)) {
            let event = guard.decode().unwrap();
            drop(guard);
            assert!(start.elapsed() < TIMEOUT);
            events.push(event);
        }
        assert!(matches!(subscriber.try_recv(), Err(TryRecvError::Empty)));
        if let Some(ack) = ack {
            at_drain = Some(rejected());
            fs::write(dir.join(ack), []).unwrap();
        }
    }
    for e in &events {
        let bytes = e.bitmap.get(..e.bitmap_len as usize).unwrap_or_default();
        println!(
            "record\t{}\t{}\t{}\t{}\t{:?}\t{:?}\t{}\t{}\t{:?}\t{bytes:?}",
            e.pid,
            process::id(),
            e.tid,
            e.slot,
            e.kind().unwrap(),
            e.origin().unwrap(),
            e.timestamp_ns,
            e.bitmap_len,
            e.bitmap_status()
        );
    }
    let evidence =
        wincode::serialize(&(process::id(), before, at_drain.unwrap(), rejected(), events))
            .unwrap();
    fs::write(dir.join("evidence"), evidence).unwrap();
}

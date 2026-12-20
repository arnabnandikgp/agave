#![cfg(all(target_os = "linux", feature = "agave-unstable-api"))]

use agave_event_types::votor::{
    CertificateKind, CertificateObserved, CertificateOrigin, MAX_INLINE_BITMAP_BYTES,
    test_utils::{TestStream, read_window},
};

#[test]
#[ignore = "spawned by the typed transport test"]
fn test_certificate_reader() {
    read_window();
}

#[test]
fn test_certificate_observation_linux_transport() {
    let stream = TestStream::new(1024);
    let mut publisher = stream.factory.try_create_publisher().unwrap();
    for slot in [10, 11] {
        assert!(!publisher.is_enabled());
        stream.assert_off();
        stream.enable();
        assert!(publisher.is_enabled());
        let reader = stream.attach("test_certificate_reader");
        let mut expected = Vec::new();
        for (kind, origin, bytes) in [
            (
                CertificateKind::Notarize([1; 32]),
                CertificateOrigin::BuiltHere,
                &[0x55; MAX_INLINE_BITMAP_BYTES][..],
            ),
            (
                CertificateKind::Finalize,
                CertificateOrigin::Received,
                &[0, 1, 0, 1],
            ),
            (
                CertificateKind::FinalizeFast([1; 32]),
                CertificateOrigin::Footer,
                &[1; MAX_INLINE_BITMAP_BYTES + 1],
            ),
        ] {
            let event = CertificateObserved::new(slot, kind, origin, bytes);
            publisher.publish(&event).unwrap();
            expected.push(event);
        }
        assert_eq!(reader.finish(0), expected);
        stream.system.set_stream_policy("off".parse().unwrap());
        assert!(!publisher.is_enabled());
        stream.assert_off();
    }
}

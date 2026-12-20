use {
    agave_event_system::{
        event,
        event_metadata::{cached_thread_and_process_id, monotonic_timestamp_ns},
        stream_name::StreamName,
    },
    solana_clock::Slot,
};

pub const CERTIFICATE_OBSERVED_STREAM: StreamName =
    agave_event_system::stream_name!("votor.certificate_observed");

/// Inline budget for encoded signer-store bytes, independent of protocol limits.
pub const MAX_INLINE_BITMAP_BYTES: usize = 1024;

/// Only block-specific certificates carry a block ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertificateKind {
    Notarize([u8; 32]),
    NotarizeFallback([u8; 32]),
    Skip,
    Finalize,
    FinalizeFast([u8; 32]),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CertificateOrigin {
    /// Assembled locally, including from other validators' votes.
    BuiltHere = 0,
    /// A complete certificate from a verified consensus batch.
    Received = 1,
    /// Recovered during replay. This does not imply live network receipt.
    Footer = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BitmapStatus {
    Inline,
    Oversize,
}

/// First insertion into this node's Votor pool. Best effort, excluding Genesis.
/// The monotonic timestamp records local acceptance, not network or cluster time.
#[event]
#[derive(Debug, PartialEq, Eq)]
pub struct CertificateObserved {
    pub pid: i32,
    pub tid: i32,
    pub timestamp_ns: u64,
    pub slot: Slot,
    // The SDK's dynamic schema accepts primitive fields and arrays, not nested enums.
    kind: u8,
    has_block_id: bool,
    block_id: [u8; 32],
    origin: u8,
    /// Original encoded length even when the bytes were omitted.
    pub bitmap_len: u64,
    bitmap_oversize: bool,
    /// Opaque signer-store encoding, zero-padded or entirely zero if oversized.
    pub bitmap: [u8; MAX_INLINE_BITMAP_BYTES],
}

const NOTARIZE: u8 = 0;
const NOTARIZE_FALLBACK: u8 = 1;
const SKIP: u8 = 2;
const FINALIZE: u8 = 3;
const FINALIZE_FAST: u8 = 4;

impl CertificateObserved {
    /// Unknown tags and inconsistent ID presence are not valid observations.
    pub fn kind(&self) -> Option<CertificateKind> {
        match (self.kind, self.has_block_id) {
            (NOTARIZE, true) => Some(CertificateKind::Notarize(self.block_id)),
            (NOTARIZE_FALLBACK, true) => Some(CertificateKind::NotarizeFallback(self.block_id)),
            (SKIP, false) => Some(CertificateKind::Skip),
            (FINALIZE, false) => Some(CertificateKind::Finalize),
            (FINALIZE_FAST, true) => Some(CertificateKind::FinalizeFast(self.block_id)),
            _ => None,
        }
    }

    pub fn origin(&self) -> Option<CertificateOrigin> {
        match self.origin {
            0 => Some(CertificateOrigin::BuiltHere),
            1 => Some(CertificateOrigin::Received),
            2 => Some(CertificateOrigin::Footer),
            _ => None,
        }
    }

    pub fn bitmap_status(&self) -> BitmapStatus {
        if self.bitmap_oversize {
            BitmapStatus::Oversize
        } else {
            BitmapStatus::Inline
        }
    }

    pub fn new(
        slot: Slot,
        kind: CertificateKind,
        origin: CertificateOrigin,
        encoded: &[u8],
    ) -> Self {
        let timestamp_ns = monotonic_timestamp_ns();
        let (tid, pid) = cached_thread_and_process_id();
        let (kind, id) = match kind {
            CertificateKind::Notarize(id) => (NOTARIZE, Some(id)),
            CertificateKind::NotarizeFallback(id) => (NOTARIZE_FALLBACK, Some(id)),
            CertificateKind::Skip => (SKIP, None),
            CertificateKind::Finalize => (FINALIZE, None),
            CertificateKind::FinalizeFast(id) => (FINALIZE_FAST, Some(id)),
        };
        let mut bitmap = [0; MAX_INLINE_BITMAP_BYTES];
        let bitmap_oversize = if let Some(dest) = bitmap.get_mut(..encoded.len()) {
            dest.copy_from_slice(encoded);
            false
        } else {
            true
        };
        Self {
            pid,
            tid,
            timestamp_ns,
            slot,
            kind,
            has_block_id: id.is_some(),
            block_id: id.unwrap_or_default(),
            origin: origin as u8,
            bitmap_len: u64::try_from(encoded.len()).unwrap_or(u64::MAX),
            bitmap_oversize,
            bitmap,
        }
    }
}

#[cfg(all(target_os = "linux", feature = "dev-context-only-utils"))]
pub mod test_utils;

#[cfg(test)]
mod tests {
    use {
        super::*,
        agave_event_system::{Event, wincode},
    };

    #[test]
    fn test_certificate_observation_schema() {
        let mut id = [0; 32];
        id[0] = 1;
        id[31] = 255;
        let cell_size = size_of::<<CertificateObserved as Event>::QueueCell>();
        let mut max_size = 0;
        for kind in [
            CertificateKind::Notarize(id),
            CertificateKind::NotarizeFallback(id),
            CertificateKind::Skip,
            CertificateKind::Finalize,
            CertificateKind::FinalizeFast(id),
        ] {
            for origin in [
                CertificateOrigin::BuiltHere,
                CertificateOrigin::Received,
                CertificateOrigin::Footer,
            ] {
                // Byte-boundary tests, independent of signer-store validity.
                for len in [MAX_INLINE_BITMAP_BYTES, MAX_INLINE_BITMAP_BYTES + 1, 3, 0] {
                    let bytes = vec![0xab; len];
                    let event = CertificateObserved::new(27, kind, origin, &bytes);
                    let encoded = wincode::serialize(&event).unwrap();
                    max_size = max_size.max(encoded.len());
                    let decoded: CertificateObserved = wincode::deserialize(&encoded).unwrap();
                    assert_eq!(decoded, event);
                    assert_eq!(
                        (decoded.slot, decoded.kind(), decoded.origin()),
                        (27, Some(kind), Some(origin))
                    );
                    if !decoded.has_block_id {
                        assert_eq!(decoded.block_id, [0; 32]);
                    }
                    assert_eq!(decoded.bitmap_len, len as u64);
                    let used = if len <= MAX_INLINE_BITMAP_BYTES {
                        assert_eq!(decoded.bitmap_status(), BitmapStatus::Inline);
                        assert_eq!(&decoded.bitmap[..len], bytes);
                        len
                    } else {
                        assert_eq!(decoded.bitmap_status(), BitmapStatus::Oversize);
                        0
                    };
                    assert!(decoded.bitmap[used..].iter().all(|&b| b == 0));
                }
            }
        }
        println!("queue cell bytes={cell_size}, maximum encoded bytes={max_size}");
        assert_eq!(max_size, cell_size);
    }
}

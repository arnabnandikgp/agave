use {
    super::stats::ConsensusPoolStats,
    agave_event_system::publisher::{PublishError, Publisher},
    agave_event_types::votor::{
        BitmapStatus, CertificateKind, CertificateObserved, CertificateOrigin,
    },
    agave_votor_messages::certificate::{Certificate, CertificateType},
};

pub(super) enum CertificatePublisher {
    Stream(Publisher<CertificateObserved>),
    #[cfg(test)]
    Recorder {
        events: Vec<CertificateObserved>,
        result: fn() -> Result<(), PublishError>,
    },
}

impl CertificatePublisher {
    /// Best effort only. Backpressure and encoding failures must never change pool decisions.
    pub(super) fn observe(
        &mut self,
        cert: &Certificate,
        origin: CertificateOrigin,
        stats: &mut ConsensusPoolStats,
    ) {
        let enabled = match self {
            Self::Stream(publisher) => publisher.is_enabled(),
            #[cfg(test)]
            Self::Recorder { .. } => true,
        };
        if !enabled {
            return;
        }
        let kind = match cert.cert_type {
            CertificateType::Notarize(block) => {
                CertificateKind::Notarize(*block.block_id.as_bytes())
            }
            CertificateType::NotarizeFallback(block) => {
                CertificateKind::NotarizeFallback(*block.block_id.as_bytes())
            }
            CertificateType::Skip(_) => CertificateKind::Skip,
            CertificateType::Finalize(_) => CertificateKind::Finalize,
            CertificateType::FinalizeFast(block) => {
                CertificateKind::FinalizeFast(*block.block_id.as_bytes())
            }
            CertificateType::Genesis(_) => return,
        };
        let event = CertificateObserved::new(cert.cert_type.slot(), kind, origin, &cert.bitmap);
        stats.observation_attempts = stats.observation_attempts.saturating_add(1);
        if event.bitmap_status() == BitmapStatus::Oversize {
            stats.observation_oversize = stats.observation_oversize.saturating_add(1);
        }
        let result = match self {
            Self::Stream(publisher) => publisher.publish(&event),
            #[cfg(test)]
            Self::Recorder { events, result } => {
                events.push(event);
                result()
            }
        };
        match result {
            Ok(()) => (),
            Err(PublishError::FailedToSend) => {
                stats.observation_failed_sends = stats.observation_failed_sends.saturating_add(1);
            }
            Err(PublishError::Serialization(_)) => {
                stats.observation_serialization_failures =
                    stats.observation_serialization_failures.saturating_add(1);
            }
        }
    }
}

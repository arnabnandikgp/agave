use {
    super::*,
    agave_event_system::{publisher::PublishError, wincode},
    agave_event_types::votor::{BitmapStatus, CertificateKind, MAX_INLINE_BITMAP_BYTES},
    solana_signer_store::{Decoded, decode, encode_base3},
};

fn certificate(cert_type: CertificateType) -> Certificate {
    // Already verified at this boundary. Only the signer encoding is interpreted here.
    Certificate {
        cert_type,
        signature: BLSSignature([0; BLS_SIGNATURE_AFFINE_SIZE]),
        bitmap: dummy_bitmap(),
    }
}

fn recorder(result: fn() -> Result<(), PublishError>) -> CertificatePublisher {
    CertificatePublisher::Recorder {
        events: vec![],
        result,
    }
}

fn recorded(pool: &ConsensusPool) -> &[CertificateObserved] {
    let CertificatePublisher::Recorder { events, .. } = &pool.certificate_publisher else {
        panic!("missing recorder");
    };
    events
}

fn check_record(event: &CertificateObserved, cert: &Certificate, origin: CertificateOrigin) {
    assert_eq!(event.origin(), Some(origin));
    assert_eq!(event.slot, cert.cert_type.slot());
    match (event.kind().unwrap(), cert.cert_type) {
        (CertificateKind::Notarize(id), CertificateType::Notarize(block))
        | (CertificateKind::NotarizeFallback(id), CertificateType::NotarizeFallback(block))
        | (CertificateKind::FinalizeFast(id), CertificateType::FinalizeFast(block)) => {
            assert_eq!(&id, block.block_id.as_bytes());
        }
        (CertificateKind::Finalize, CertificateType::Finalize(_))
        | (CertificateKind::Skip, CertificateType::Skip(_)) => (),
        pair => panic!("unexpected certificate mapping {pair:?}"),
    }
    assert_eq!(event.bitmap_len, cert.bitmap.len() as u64);
    assert_eq!(event.bitmap_status(), BitmapStatus::Inline);
    assert_eq!(&event.bitmap[..cert.bitmap.len()], cert.bitmap);
    assert!(
        event.bitmap[cert.bitmap.len()..]
            .iter()
            .all(|&byte| byte == 0)
    );
}

#[test]
fn test_construction_and_pruning() {
    let mut ctx = TestContext::new();
    ctx.pool.certificate_publisher = recorder(|| Ok(()));
    let root = ctx.bank_forks.read().unwrap().root_bank();
    let vote = Vote::new_skip_vote(1);
    let mut certificates = vec![];
    for rank in 0..7 {
        let batch = new_vote_aggregate_batch(
            &root,
            &ctx.validators,
            ctx.pool.cluster_info.my_shred_version(),
            &vote,
            rank,
        );
        certificates.extend(ctx.add_batch(batch).1);
        if rank == 0 {
            assert!(recorded(&ctx.pool).is_empty());
        }
    }
    assert_eq!(certificates.len(), 1);
    assert_eq!(ctx.pool.get_certs_for_standstill(), certificates);
    let cert = certificates[0].as_ref();
    assert!(matches!(decode(&cert.bitmap, 10), Ok(Decoded::Base2(_))));
    check_record(&recorded(&ctx.pool)[0], cert, CertificateOrigin::BuiltHere);
    let new_root = create_bank(2, root, SlotLeader::new_unique());
    ctx.pool.maybe_prune(new_root.slot());
    assert!(
        ctx.pool
            .add_certs(
                &new_root,
                [cert.clone()],
                CertificateOrigin::Received,
                &mut vec![]
            )
            .is_empty()
    );
    assert_eq!(ctx.pool.stats.out_of_range_certs, 1);
    assert_eq!(recorded(&ctx.pool).len(), 1);
}

#[test]
fn test_identity_and_bitmap() {
    let mut ctx = TestContext::new();
    ctx.pool.certificate_publisher = recorder(|| Ok(()));
    let root = ctx.bank_forks.read().unwrap().root_bank();
    let mut primary = BitVec::<u8>::repeat(false, 10);
    let mut fallback = primary.clone();
    primary.set(0, true);
    fallback.set(9, true);
    let a = Block::new_unique(6);
    let b = Block::new_unique(6);
    let mut first = certificate(CertificateType::NotarizeFallback(a));
    first.bitmap = encode_base3(&primary, &fallback).unwrap();
    let second = certificate(CertificateType::NotarizeFallback(b));
    let genesis = certificate(CertificateType::Genesis(a));
    let batch = vec![first.clone(), second.clone(), genesis];
    let sent = ctx.pool.add_certs(
        &root,
        batch.clone(),
        CertificateOrigin::Received,
        &mut vec![],
    );
    assert_eq!(sent.len(), 3);
    assert!(
        ctx.pool
            .add_certs(&root, batch, CertificateOrigin::Footer, &mut vec![])
            .is_empty()
    );
    let records = recorded(&ctx.pool);
    assert_eq!(records.len(), 2);
    check_record(&records[0], &first, CertificateOrigin::Received);
    check_record(&records[1], &second, CertificateOrigin::Received);
    assert_eq!(
        decode(&records[0].bitmap[..first.bitmap.len()], 10),
        Ok(Decoded::Base3(primary, fallback))
    );

    let mut large = certificate(CertificateType::Skip(9));
    large.bitmap = vec![1; MAX_INLINE_BITMAP_BYTES + 1];
    ctx.pool
        .add_certs(&root, [large], CertificateOrigin::Footer, &mut vec![]);
    let event = &recorded(&ctx.pool)[2];
    assert_eq!(event.bitmap_status(), BitmapStatus::Oversize);
    assert_eq!(event.bitmap_len, (MAX_INLINE_BITMAP_BYTES + 1) as u64);
    assert!(event.bitmap.iter().all(|&b| b == 0));
    assert_eq!(ctx.pool.stats.observation_oversize, 1);
}

#[derive(Debug, PartialEq)]
struct Outcome {
    events: String,
    new_highest: Option<Slot>,
    highest: Option<FinalizedSlot>,
    broadcast: Vec<Arc<Certificate>>,
    refresh: Vec<Arc<Certificate>>,
}

fn accept(ctx: &mut TestContext, cert: &Certificate, origin: CertificateOrigin) -> Outcome {
    let bank = ctx.bank_forks.read().unwrap().root_bank();
    let mut events = vec![];
    let (new_highest, broadcast) = ctx.pool.add_pool_msg(
        &bank,
        PoolMessage::Certificates {
            certs: vec![cert.clone()],
            origin,
        },
        &mut events,
    );
    // Pool events here contain only deterministic slot, block and path fields.
    Outcome {
        events: format!("{events:?}"),
        new_highest,
        highest: ctx.pool.highest_finalized_slot(),
        broadcast,
        refresh: ctx.pool.get_certs_for_standstill(),
    }
}

#[test]
fn test_observer_does_not_change_consensus() {
    use CertificateType::*;
    let slow = Block::new_unique(6);
    let fast = Block::new_unique(10);
    let reverse = Block::new_unique(14);
    let inputs = [
        Finalize(6),
        Notarize(slow),
        FinalizeFast(slow),
        Skip(8),
        FinalizeFast(fast),
        Notarize(fast),
        Finalize(10),
        Notarize(reverse),
        Finalize(14),
        FinalizeFast(reverse),
        Finalize(18),
        NotarizeFallback(Block::new_unique(22)),
    ];
    let count = inputs.len() as u64;
    let run = |publisher| {
        let mut ctx = TestContext::new();
        ctx.pool.certificate_publisher = publisher;
        let outcomes =
            inputs.map(|kind| accept(&mut ctx, &certificate(kind), CertificateOrigin::Received));
        assert_eq!(ctx.pool.completed_certificates.len(), inputs.len());
        assert_eq!(ctx.pool.stats.incoming_certs as u64, count);
        (ctx, outcomes)
    };
    let (off, baseline) = run(CertificatePublisher::Stream(Publisher::stub()));
    assert_eq!(off.pool.stats.observation_attempts, 0);
    assert_eq!(baseline[0].highest, None);
    assert_eq!(baseline[1].highest, Some(FinalizedSlot::Slow(6)));
    assert_eq!(baseline[2].highest, Some(FinalizedSlot::Fast(6)));
    assert_eq!(baseline[4].highest, Some(FinalizedSlot::Fast(10)));
    assert_eq!(baseline[6].highest, Some(FinalizedSlot::Fast(10)));
    assert_eq!(baseline[8].highest, Some(FinalizedSlot::Slow(14)));
    assert_eq!(baseline[11].highest, Some(FinalizedSlot::Fast(14)));
    for (publisher, sends, errors) in [
        (recorder(|| Ok(())), 0, 0),
        (recorder(|| Err(PublishError::FailedToSend)), count, 0),
        (
            recorder(|| {
                Err(PublishError::Serialization(wincode::WriteError::Custom(
                    "fixture",
                )))
            }),
            0,
            count,
        ),
    ] {
        let (ctx, outcomes) = run(publisher);
        assert_eq!(outcomes, baseline);
        assert_eq!(
            ctx.pool.completed_certificates,
            off.pool.completed_certificates
        );
        let stats = &ctx.pool.stats;
        assert_eq!(stats.observation_attempts, count);
        assert_eq!(stats.observation_failed_sends, sends);
        assert_eq!(stats.observation_serialization_failures, errors);
        assert_eq!(recorded(&ctx.pool).len(), inputs.len());
    }
}

#[cfg(target_os = "linux")]
#[test]
fn test_certificate_observation_linux_pressure() {
    use agave_event_types::votor::test_utils::TestStream;

    let stream = TestStream::new(4);
    let mut ctx = TestContext::new();
    let mut off = TestContext::new();
    let publisher = stream.factory.try_create_publisher().unwrap();
    ctx.pool.certificate_publisher = CertificatePublisher::Stream(publisher);
    stream.enable();
    let mut reader = stream.attach(
        "consensus_pool_service::tests::certificate_observation_linux::test_certificate_reader",
    );
    let mut expected = vec![];
    let origin = CertificateOrigin::Received;
    // The attached reader stays parked until an actual failed offer.
    for slot in 6..30 {
        let cert = certificate(CertificateType::FinalizeFast(Block::new_unique(slot)));
        assert_eq!(
            accept(&mut ctx, &cert, origin),
            accept(&mut off, &cert, origin)
        );
        if ctx.pool.stats.observation_failed_sends != 0 {
            break;
        }
        expected.push(cert);
    }
    assert!(!expected.is_empty());
    assert_eq!(ctx.pool.stats.observation_failed_sends, 1);
    reader.drain();
    let recovery = certificate(CertificateType::FinalizeFast(Block::new_unique(31)));
    assert_eq!(
        accept(&mut ctx, &recovery, origin),
        accept(&mut off, &recovery, origin)
    );
    expected.push(recovery);
    let stats = &ctx.pool.stats;
    assert_eq!(stats.observation_failed_sends, 1);
    assert_eq!(stats.observation_serialization_failures, 0);
    assert_eq!(
        stats.observation_attempts,
        (expected.len() as u64).saturating_add(1)
    );
    assert_eq!(
        ctx.pool.completed_certificates,
        off.pool.completed_certificates
    );
    assert_eq!(off.pool.stats.observation_attempts, 0);
    let records = reader.finish(1);
    assert_eq!(records.len(), expected.len());
    for (event, cert) in records.iter().zip(expected) {
        check_record(event, &cert, origin);
    }
    println!(
        "pressure attempts={} failed={} incomplete=true recovered=true",
        stats.observation_attempts, stats.observation_failed_sends
    );
}

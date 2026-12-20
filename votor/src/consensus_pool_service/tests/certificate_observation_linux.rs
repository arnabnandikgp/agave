use {
    super::*,
    agave_event_types::votor::{
        CertificateKind, CertificateOrigin,
        test_utils::{TestStream, read_window},
    },
    agave_votor_messages::finalized_slot::FinalizedSlot,
    solana_hash::Hash,
};

#[test]
#[ignore = "reader child process"]
fn test_certificate_reader() {
    read_window();
}

#[test]
fn test_pool_delivery() {
    use CertificateOrigin::{BuiltHere, Footer, Received};
    let stream = TestStream::new(1024);
    let mut ctx = TestContext::default();
    ctx.ctx.certificate_publisher_factory = stream.factory.clone();
    ctx.consensus_pool = ctx.ctx.new_consensus_pool();
    let mut events = vec![];
    let mut timer = Instant::now();
    let mut stats = ConsensusPoolServiceStats::new();
    let mut expected = Vec::new();
    let mut receive = |ctx: &mut TestContext, batch, events: &mut Vec<_>| {
        ConsensusPoolService::receive_consensus_msgs(
            &mut ctx.ctx,
            &mut ctx.consensus_pool,
            events,
            &mut timer,
            &mut stats,
            Ok(batch),
        )
        .unwrap();
    };

    // The same publisher starts disabled. A subsequent duplicate must not be replayed.
    let off = Certificate {
        cert_type: CertificateType::Skip(3),
        signature: BLSSignature([0; BLS_SIGNATURE_AFFINE_SIZE]),
        bitmap: vec![0, 1, 0, 1],
    };
    receive(
        &mut ctx,
        SigVerifiedBatch::Certificates(vec![off.clone()]),
        &mut events,
    );
    assert!(matches!(
        ctx.bls_receiver.try_recv(),
        Ok(BLSOp::PushCertificates { .. })
    ));
    stream.assert_off();
    stream.enable();
    let reader = stream.attach(
        "consensus_pool_service::tests::certificate_observation_linux::test_certificate_reader",
    );
    receive(
        &mut ctx,
        SigVerifiedBatch::Certificates(vec![off]),
        &mut events,
    );

    // Real aggregation from externally supplied votes, using the fixture's stake order.
    let vote = Vote::new_skip_vote(5);
    let root = ctx.ctx.sharable_banks.root();
    let ranks = root.get_rank_map(vote.slot()).unwrap();
    let payload = get_vote_payload_to_sign(vote, ctx.ctx.cluster_info.my_shred_version());
    let votes = (0..7)
        .map(|rank| {
            let signer = BLSKeypair::derive_from_signer(
                &ctx.validator_keypairs[rank].vote_keypair,
                BLS_KEYPAIR_DERIVE_SEED,
            )
            .unwrap();
            new_vote_aggregate(
                &root,
                VoteMessage {
                    vote,
                    signature: signer.sign(&payload).into(),
                    rank: rank as u16,
                    stake: ranks.get_pubkey_stake_entry(rank).unwrap().stake,
                },
            )
        })
        .collect();
    receive(&mut ctx, SigVerifiedBatch::Votes(votes), &mut events);
    let BLSOp::PushCertificates { certificates } = ctx.bls_receiver.try_recv().unwrap() else {
        panic!("expected newly built certificate");
    };
    assert_eq!(certificates.len(), 1);
    assert_eq!(certificates[0].cert_type, CertificateType::Skip(5));
    expected.push((
        5,
        CertificateKind::Skip,
        BuiltHere,
        certificates[0].bitmap.clone(),
    ));

    use CertificateType::{Finalize, FinalizeFast, Notarize, NotarizeFallback};
    let block_at = |slot| Block {
        slot,
        block_id: Hash::new_from_array([slot as u8; 32]).into(),
    };
    let slow = block_at(6);
    let fast = block_at(10);
    let reverse = block_at(14);
    let fallback = block_at(22);
    for (block, inputs, decisions, highest_slot) in [
        (
            slow,
            vec![Finalize(6), Notarize(slow), FinalizeFast(slow)],
            vec![false, true],
            6,
        ),
        (
            fast,
            vec![FinalizeFast(fast), Notarize(fast), Finalize(10)],
            vec![true, false],
            10,
        ),
        (
            reverse,
            vec![Notarize(reverse), Finalize(14), FinalizeFast(reverse)],
            vec![false, true],
            14,
        ),
        (block_at(18), vec![Finalize(18)], vec![], 14),
        (
            fallback,
            vec![NotarizeFallback(fallback), Finalize(22)],
            vec![],
            14,
        ),
    ] {
        let slot = block.slot;
        let id = [slot as u8; 32];
        let mut batch = vec![];
        for cert_type in inputs {
            let kind = match cert_type {
                Notarize(_) => CertificateKind::Notarize(id),
                NotarizeFallback(_) => CertificateKind::NotarizeFallback(id),
                Finalize(_) => CertificateKind::Finalize,
                FinalizeFast(_) => CertificateKind::FinalizeFast(id),
                _ => unreachable!(),
            };
            // Inject already-verified certificates, as in the existing pool tests.
            let bitmap = vec![0, 10, 0, 255, 3];
            expected.push((slot, kind, Received, bitmap.clone()));
            batch.push(Certificate {
                cert_type,
                bitmap,
                signature: BLSSignature([0; BLS_SIGNATURE_AFFINE_SIZE]),
            });
        }
        events.clear();
        receive(
            &mut ctx,
            SigVerifiedBatch::Certificates(batch.clone()),
            &mut events,
        );
        let BLSOp::PushCertificates { certificates } = ctx.bls_receiver.try_recv().unwrap() else {
            panic!("expected broadcast");
        };
        assert!(certificates.iter().map(AsRef::as_ref).eq(&batch));
        let actual: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                VotorEvent::Finalized {
                    block: finalized,
                    finalization_type,
                } => {
                    assert_eq!(finalized, &block);
                    Some(finalization_type.as_bool())
                }
                _ => None,
            })
            .collect();
        let highest = ctx.consensus_pool.highest_finalized_slot();
        assert_eq!(actual, decisions);
        assert_eq!(highest, Some(FinalizedSlot::Fast(highest_slot)));
        println!("decisions slot={slot} fast={actual:?} highest={highest:?}");
    }

    let footer = Certificate {
        cert_type: CertificateType::Finalize(26),
        signature: BLSSignature([0; BLS_SIGNATURE_AFFINE_SIZE]),
        bitmap: vec![0, 9, 0, 255, 1],
    };
    let duplicate = Certificate {
        cert_type: CertificateType::Finalize(6),
        ..footer.clone()
    };
    expected.push((26, CertificateKind::Finalize, Footer, footer.bitmap.clone()));
    ConsensusPoolService::receive_footer_certs(
        &mut ctx.ctx,
        &mut ctx.consensus_pool,
        &mut events,
        &mut timer,
        &mut stats,
        Ok(smallvec![duplicate, footer.clone()]),
    )
    .unwrap();
    let BLSOp::PushCertificates { certificates } = ctx.bls_receiver.try_recv().unwrap() else {
        panic!("expected footer certificate");
    };
    assert_eq!(certificates, [Arc::new(footer)]);
    let refresh = ctx.consensus_pool.get_certs_for_standstill();
    assert!(!refresh.is_empty());
    ConsensusPoolService::refresh_certs(&mut ctx.ctx, refresh, &mut stats).unwrap();
    assert!(matches!(
        ctx.bls_receiver.try_recv(),
        Ok(BLSOp::RefreshCertificates { .. })
    ));
    assert_eq!(expected.len(), 14);
    println!(
        "supported insertions while enabled={} disabled=1 duplicates=2",
        expected.len()
    );
    let records = reader.finish(0);
    assert_eq!(records.len(), expected.len());
    for (event, (slot, kind, origin, bytes)) in records.iter().zip(expected) {
        let mut wanted = CertificateObserved::new(slot, kind, origin, &bytes);
        wanted.timestamp_ns = event.timestamp_ns;
        assert_eq!(event, &wanted);
    }
}

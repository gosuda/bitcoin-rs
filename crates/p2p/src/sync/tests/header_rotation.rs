use super::*;

#[test]
fn invalid_nbits_headers_disconnect_source_and_rotate_getheaders() -> TestResult {
    let HeaderSyncFixture {
        genesis,
        sync,
        inbound_headers_tx,
        peers,
    } = header_sync_with_genesis()?;
    let invalid_peer = PeerRemote::Endpoint(crate::PeerEndpoint::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        8333,
    ));
    let other_peer = PeerRemote::Endpoint(crate::PeerEndpoint::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        8334,
    ));
    let (invalid_tx, invalid_rx) = crate::test_support::message_channel();
    let (other_tx, other_rx) = crate::test_support::message_channel();

    let invalid_lease = crate::PeerLease::new(invalid_tx);
    peers.register(crate::PeerEndpoint::Ip(invalid_peer), invalid_lease.clone());
    peers.publish_info(
        crate::PeerEndpoint::Ip(invalid_peer),
        &invalid_lease,
        synthetic_peer(invalid_peer, 9),
    );

    sync.tick();
    assert!(
        matches!(invalid_rx.try_recv()?, Message::GetHeaders(_)),
        "the first getheaders must target the invalid peer"
    );
    assert!(
        sync.scheduler.lock().header_request().is_some_and(
            |request| request.source.endpoint == Some(crate::PeerEndpoint::Ip(invalid_peer))
        ),
        "a pending getheaders must name the invalid peer before its batch arrives"
    );

    // Deliver the attributed invalid batch while the gate is still armed
    // against the invalid peer. No other selectable peer remains, so this
    // tick cannot re-arm the gate against a different address — and the
    // batch is marked a non-response so the wire-response consume cannot
    // clear it either: the only way the header request ends up clear is
    // the peer-fault cleanup.
    inbound_headers_tx.send(InboundHeaders {
        headers: vec![nbits_mismatch_header(genesis.compute_hash(), 1)],
        source: Some(current_source(&peers, invalid_peer)),

        wire_response: false,
    })?;
    sync.tick();

    assert!(
        sync.scheduler.lock().header_request().is_none(),
        "an attributed invalid-header fault must release the pending header request"
    );
    assert!(
        !peers.is_connected(crate::PeerEndpoint::Ip(invalid_peer)),
        "invalid header source must be removed from peer selection"
    );
    assert!(
        !peers.is_connected(crate::PeerEndpoint::Ip(invalid_peer)),
        "invalid header source must lose its outbound lease"
    );

    // Re-introduce a healthy peer; the next getheaders must rotate to it.
    let other_lease = crate::PeerLease::new(other_tx);
    peers.register(crate::PeerEndpoint::Ip(other_peer), other_lease.clone());
    peers.publish_info(
        crate::PeerEndpoint::Ip(other_peer),
        &other_lease,
        synthetic_peer(other_peer, 8),
    );
    sync.tick();
    assert!(
        peers.is_connected(crate::PeerEndpoint::Ip(other_peer)),
        "healthy peer must remain eligible for rotation"
    );
    assert!(
        peers.is_connected(crate::PeerEndpoint::Ip(other_peer)),
        "healthy peer must retain its outbound lease"
    );
    assert!(
        invalid_rx.try_recv().is_err(),
        "the invalid peer must not receive another getheaders"
    );
    assert!(
        matches!(other_rx.try_recv()?, Message::GetHeaders(_)),
        "the next getheaders must rotate to the remaining peer"
    );
    Ok(())
}

#[test]
fn unattributed_invalid_headers_do_not_disconnect_any_peer() -> TestResult {
    let HeaderSyncFixture {
        genesis,
        sync,
        inbound_headers_tx,
        peers,
    } = header_sync_with_genesis()?;
    let peer_addr = PeerRemote::Endpoint(crate::PeerEndpoint::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        8333,
    ));
    let _rx = connect_peer(&peers, synthetic_peer(peer_addr, 8));
    inbound_headers_tx.send(InboundHeaders {
        headers: vec![nbits_mismatch_header(genesis.compute_hash(), 1)],
        source: None,

        wire_response: true,
    })?;

    sync.tick();

    assert!(
        peers.is_connected(crate::PeerEndpoint::Ip(peer_addr)),
        "local injection must not identify an arbitrary peer as faulty"
    );
    assert!(
        peers.is_connected(crate::PeerEndpoint::Ip(peer_addr)),
        "local injection must preserve peer outbound leases"
    );
    Ok(())
}

#[test]
fn disconnected_outbound_channel_does_not_mark_blocks_pending() -> TestResult {
    let (sync, peers, block_tree, applied_tip, _expected) = sync_with_header_chain(3)?;
    let addr = PeerRemote::Endpoint(crate::PeerEndpoint::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        8333,
    ));
    register_info(&peers, synthetic_peer(addr, 100));
    let (tx, rx) = crate::test_support::message_channel();
    drop(rx);
    peers.register(crate::PeerEndpoint::Ip(addr), crate::PeerLease::new(tx));

    sync.tick();

    assert_applied_genesis(&applied_tip, &block_tree)?;
    assert_eq!(sync.scheduler.lock().window.pending_len(), 0);
    Ok(())
}

#[test]
fn tick_fanout_distributes_window_front_first_across_eligible_peers() -> TestResult {
    let (sync, peers, block_tree, applied_tip, expected) =
        sync_with_header_chain(u32::try_from(super::super::PENDING_BUDGET)?)?;
    let mut rxs = Vec::new();
    for idx in 0..super::super::MIN_PEERS_FOR_FANOUT {
        let addr = test_addr(9001, idx)?;
        rxs.push(connect_peer(
            &peers,
            synthetic_peer(addr, 300 - i32::try_from(idx)?),
        ));
    }

    sync.tick();

    assert_applied_genesis(&applied_tip, &block_tree)?;
    let cap = super::super::PENDING_BUDGET
        .div_ceil(super::super::MIN_PEERS_FOR_FANOUT)
        .clamp(
            super::super::MAX_BLOCKS_IN_TRANSIT_PER_PEER,
            super::super::PEER_INFLIGHT_BUDGET,
        );
    for (idx, rx) in rxs.iter().enumerate() {
        let Message::GetData(inventory) = rx.try_recv()? else {
            return Err(std::io::Error::other("expected getdata for every eligible peer").into());
        };
        assert_eq!(
            witness_block_inventory(inventory)?,
            expected[idx * cap..(idx + 1) * cap]
        );
        if idx == 0 {
            if !matches!(rx.try_recv()?, Message::GetHeaders(_)) {
                return Err(std::io::Error::other("expected getheaders for header peer").into());
            }
        }
        assert!(rx.try_recv().is_err(), "no peer may exceed the fan-out cap");
    }
    assert_eq!(
        sync.scheduler.lock().window.pending_len(),
        super::super::PENDING_BUDGET,
        "fan-out must fill the deep window"
    );
    Ok(())
}

#[test]
fn wedged_window_expires_stalled_front_and_rerequests_through_count_clamp() -> TestResult {
    let (sync, _peers, expected, rxs, _blocks_tx) =
        staged_count_wedge(wedge_budget(Duration::from_millis(250)))?;

    sync.tick();
    assert_eq!(sync.scheduler.lock().window.pending_len(), 2);

    std::thread::sleep(Duration::from_millis(300));
    sync.tick();

    assert_no_getdata(&rxs[0])?;
    let mut rerequested = Vec::new();
    for rx in &rxs[1..] {
        while let Ok(message) = rx.try_recv() {
            if let Message::GetData(inventory) = message {
                rerequested.extend(witness_block_inventory(inventory)?);
            }
        }
    }
    assert_eq!(
        rerequested,
        expected[..2],
        "the stalled front stripe must be re-requested from a healthy peer"
    );
    assert_eq!(
        sync.scheduler.lock().stager.received_len(),
        14,
        "staged progress must survive the wedge"
    );
    {
        let scheduler = sync.scheduler.lock();
        let window = &scheduler.window;
        assert_eq!(window.pending_len(), 2);
        for front in &expected[..2] {
            assert!(window.contains_pending(&Hash256::from_le_bytes(front.as_bytes())));
        }
    }
    Ok(())
}

#[test]
fn common_prefix_winner_takes_over_deep_window() -> TestResult {
    let (sync, peers, _applied_tip, blocks, blocks_tx) = sync_with_mined_chain(16)?;
    let owner = test_addr(9321, 0)?;
    let alternate = test_addr(9321, 1)?;
    let owner_rx = connect_peer(&peers, synthetic_peer(owner, 200));
    let alternate_rx = connect_peer(&peers, synthetic_peer(alternate, 100));

    sync.tick();
    assert_eq!(
        witness_block_inventory(next_getdata(&owner_rx)?)?,
        blocks.iter().map(Block::block_hash).collect::<Vec<_>>()
    );
    assert_eq!(
        witness_block_inventory(next_getdata(&alternate_rx)?)?,
        blocks[..8]
            .iter()
            .map(Block::block_hash)
            .collect::<Vec<_>>()
    );

    for block in &blocks[..4] {
        let mut inbound = crate::InboundBlock::from_local(block.clone());
        inbound.source = Some(current_source(&peers, alternate));
        blocks_tx.send(inbound)?;
    }
    sync.tick();

    assert_eq!(
        sync.scheduler.lock().window.preferred_peer(),
        Some(current_source(&peers, alternate))
    );
    assert!(
        sync.scheduler
            .lock()
            .window
            .peer_in_staller_cooldown(crate::PeerSource::for_test(owner), Instant::now())
    );
    assert_eq!(
        witness_block_inventory(next_getdata(&alternate_rx)?)?,
        blocks[4..]
            .iter()
            .map(Block::block_hash)
            .collect::<Vec<_>>()
    );
    assert!(peers.is_connected(crate::PeerEndpoint::Ip(owner)));
    sync.scheduler
        .lock()
        .window
        .mark_peer_unresponsive(crate::PeerSource::for_test(alternate), Instant::now());
    sync.tick();
    assert_eq!(
        sync.scheduler.lock().window.preferred_peer(),
        Some(current_source(&peers, alternate)),
        "a temporary soft block skips the winner without erasing its election"
    );
    Ok(())
}

#[test]
fn same_address_reconnect_does_not_inherit_stalled_inflight() -> TestResult {
    let (sync, peers, _applied_tip, blocks, blocks_tx) = sync_with_mined_chain(16)?;
    let owner = test_addr(9322, 0)?;
    let winner = test_addr(9322, 1)?;
    let owner_rx = connect_peer(&peers, synthetic_peer(owner, 200));
    let winner_rx = connect_peer(&peers, synthetic_peer(winner, 100));
    sync.tick();
    let _ = next_getdata(&owner_rx)?;
    let _ = next_getdata(&winner_rx)?;
    let predecessor = current_source(&peers, winner);
    for block in &blocks[..4] {
        let mut inbound = crate::InboundBlock::from_local(block.clone());
        inbound.source = Some(predecessor);
        blocks_tx.send(inbound)?;
    }
    sync.tick();
    let _ = next_getdata(&winner_rx)?;
    let pending_owner = |hash: &BlockHash| {
        sync.scheduler
            .lock()
            .window
            .pending_owner(&Hash256::from_le_bytes(hash.as_bytes()))
    };
    assert!(sync.scheduler.lock().window.preferred_peer().is_some());
    assert!(
        blocks[4..]
            .iter()
            .any(|block| pending_owner(&block.block_hash()) == Some(predecessor)),
        "the elected winner must hold the deep window in flight"
    );

    let (replacement_tx, replacement_rx) = crate::test_support::message_channel();
    let lease = PeerLease::new(replacement_tx);
    peers.register(crate::PeerEndpoint::Ip(winner), lease.clone());
    peers.publish_info(
        crate::PeerEndpoint::Ip(winner),
        &lease,
        synthetic_peer(winner, 100),
    );
    let replacement = lease.source_ip(winner);
    sync.on_peer_ready(replacement);
    assert!(
        sync.scheduler.lock().window.preferred_peer().is_none(),
        "the dead connection's election must not pass to its replacement"
    );
    sync.tick();

    let rerequested = witness_block_inventory(next_getdata(&replacement_rx)?)?;
    assert_ne!(rerequested, []);
    for hash in &rerequested {
        assert_eq!(pending_owner(hash), Some(replacement));
    }

    sync.on_peer_ready(replacement);
    for hash in &rerequested {
        assert_eq!(
            pending_owner(hash),
            Some(replacement),
            "readiness must not release the replacement's own in-flight work"
        );
    }
    sync.tick();
    for hash in &rerequested {
        assert_eq!(pending_owner(hash), Some(replacement));
    }
    Ok(())
}

#[test]
fn stall_eviction_does_not_disconnect_replacement_connection() -> TestResult {
    let budget = super::super::SyncBudget {
        stall_timeout_initial: Duration::from_millis(100),
        ..wedge_budget(Duration::from_mins(1))
    };
    let (sync, peers, _expected, _rxs, _blocks_tx) = staged_count_wedge(budget)?;
    let staller = test_addr(9320, 0)?;
    sync.scheduler
        .lock()
        .window
        .seed_front_cadence_for_test(50, Instant::now());

    sync.tick();
    let frontier = sync.observe_chain_frontier();
    let next_apply_height = frontier
        .next_required
        .as_ref()
        .map(|required| required.height);
    let frontier_hash = frontier
        .next_required
        .as_ref()
        .map(|required| required.hash);
    let selected = {
        let tree = sync.chain.block_tree();
        let mut scheduler = sync.scheduler.lock();
        let state = &mut *scheduler;
        match state.window.observe_blocked(
            crate::download_window::BlockedContext {
                next_apply_height,
                frontier_hash,
                apply_side_busy: frontier_hash.is_some_and(|hash| state.stager.contains(&hash)),
            },
            &state.stager,
            &tree,
            Instant::now() + Duration::from_millis(150),
        ) {
            crate::download_window::BlockedDecision::Blame {
                owner,
                reason: crate::download_window::BlameReason::Staller,
            } => Some(owner),
            _ => None,
        }
    };
    let (replacement_tx, _replacement_rx) = crate::test_support::message_channel();
    let replacement = PeerLease::new(replacement_tx);
    peers.register(crate::PeerEndpoint::Ip(staller), replacement.clone());
    peers.publish_info(
        crate::PeerEndpoint::Ip(staller),
        &replacement,
        synthetic_peer(staller, 200),
    );
    let evicted = selected.is_some_and(|owner| sync.peer_table.disconnect_source(owner));

    assert!(selected.is_some());
    assert!(!evicted);
    assert!(peers.is_connected(crate::PeerEndpoint::Ip(staller)));
    assert!(!replacement.is_cancelled());
    Ok(())
}

#[test]
fn byte_wedged_window_recovers_via_staller_disconnect_before_received_timeout() -> TestResult {
    let (sync, peers, applied_tip, blocks, blocks_tx) = sync_with_mined_chain(2)?;
    install_budget(
        &sync,
        super::super::SyncBudget {
            max_received_bytes: 256 * 1024 + consensus_bytes(&blocks[1]).len(),
            max_received_blocks: 2,
            getdata_batch_limit: 2,
            stall_timeout_initial: Duration::from_millis(100),
            ..super::super::default_sync_budget(Network::Regtest)
        },
    );
    let staller = test_addr(9430, 0)?;
    let honest = test_addr(9430, 1)?;
    let staller_rx = connect_peer(&peers, synthetic_peer(staller, 200));
    let honest_rx = connect_peer(&peers, synthetic_peer(honest, 100));

    sync.scheduler
        .lock()
        .window
        .seed_front_cadence_for_test(50, Instant::now());

    sync.tick();
    let Message::GetData(inventory) = staller_rx.try_recv()? else {
        return Err(std::io::Error::other("expected staller getdata").into());
    };
    assert_eq!(
        witness_block_inventory(inventory)?,
        std::vec![blocks[0].block_hash(), blocks[1].block_hash()]
    );

    blocks_tx.send(crate::InboundBlock::from_local(blocks[1].clone()))?;
    sync.tick();
    {
        let scheduler = sync.scheduler.lock();
        assert!(!scheduler.window.has_request_capacity(&scheduler.stager));
        assert_eq!(
            scheduler.window.stalling_peer().map(|(addr, _)| addr),
            Some(Some(crate::PeerEndpoint::Ip(staller)))
        );
    }
    assert!(honest_rx.try_recv().is_err());

    std::thread::sleep(Duration::from_millis(150));
    sync.tick();
    assert!(!peers.is_connected(crate::PeerEndpoint::Ip(staller)));
    assert_eq!(
        sync.scheduler.lock().stager.received_len(),
        1,
        "recovery must not discard staged progress (prune-free)"
    );
    let Message::GetData(retry) = honest_rx.try_recv()? else {
        return Err(std::io::Error::other("expected honest peer front retry").into());
    };
    assert_eq!(
        witness_block_inventory(retry)?,
        std::vec![blocks[0].block_hash()]
    );

    blocks_tx.send(crate::InboundBlock::from_local(blocks[0].clone()))?;
    sync.tick();
    sync.tick();
    let applied_height = applied_tip
        .load_full()
        .ok_or_else(|| std::io::Error::other("apply did not publish tip"))?
        .height;
    assert_eq!(applied_height, 2, "the byte wedge must fully recover");
    Ok(())
}

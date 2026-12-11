use bitcoin_rs_storage::commit::DisconnectMode;

use super::{
    ApplyError, ChainTransition, Chainstate, Hash256, InvalidationOutcome, LoadedPlanProgress,
    PreparedBranches, ReorgError, ReorgObserver, attach_reconsideration, branch_nodes,
    current_reorg_plan, embed_cleanup, execute_disconnect_stream, execute_streamed_plan,
    finish_reorg_attempt, load_available_branch_prefix, load_branch_body,
    preflight_disconnect_bodies, retention_lease_for, revisit_disconnected_blocks,
    settle_reorg_transition, settle_reorg_without_transition,
};

pub fn invalidate_block<O, S>(
    handles: &Chainstate,
    observer: &mut O,
    hash: Hash256,
    mut settle: S,
) -> Result<InvalidationOutcome, ReorgError>
where
    O: ReorgObserver + ?Sized,
    S: FnMut(&mut O, Result<(), ReorgError>) -> Result<(), ReorgError>,
{
    let mut invalidated = InvalidationOutcome::default();
    let result = operator_transition(handles, observer, &mut settle, |transition, observer| {
        let disconnect = applied_invalidation_suffix(handles, hash)?;
        let applied_tip = handles.applied_tip_snapshot().map(|tip| tip.tip_id);
        let (header, archive) = {
            let tree = handles.block_tree.read();
            let node = tree
                .node_by_hash(hash)
                .ok_or(ReorgError::UnknownBlock(hash))?;
            let archive = tree
                .operator_header_archive(hash, applied_tip)
                .map_err(ReorgError::Plan)?;
            (node.header.to_bytes(), archive)
        };
        let _retention = retention_lease_for(handles, &disconnect, &[])?;
        let mut no_staged = |_| None;
        preflight_disconnect_bodies(handles, &disconnect, &mut no_staged)?;
        let mut progress = LoadedPlanProgress {
            disconnected: 0,
            connected: 0,
        };
        let outcome = if disconnect.is_empty() {
            handles
                .commit_authority
                .invalidate_side_branch(hash, &header, &archive)
                .map_err(ReorgError::OperatorInvalidation)
        } else {
            execute_disconnect_stream(
                transition,
                observer,
                &disconnect,
                &mut no_staged,
                DisconnectMode::Invalidate {
                    root_header: &header,
                    headers: &archive,
                },
                &mut progress,
            )
        };
        let outcome = outcome.and_then(|()| {
            let mut tree = handles.block_tree.write();
            invalidated = tree
                .operator_invalidate(hash)
                .map_err(ReorgError::OperatorPublication)?;
            handles.publish_chain_tip(tree.tip(), &tree);
            drop(tree);
            handles.record_block_rejection(
                hash,
                None,
                crate::quarantine::RejectionCategory::OperatorInvalidated,
                "invalidateblock".to_owned(),
            );
            activate_available_branch(transition, observer)
        });
        if outcome.as_ref().is_err_and(ReorgError::requires_recovery) {
            return outcome;
        }
        attach_reconsideration(
            outcome,
            revisit_disconnected_blocks(
                handles,
                observer,
                &disconnect,
                progress.disconnected,
                &mut no_staged,
            ),
        )
    });
    finish_operator_outcome(result, invalidated)
}

pub fn reconsider_block<O, S>(
    handles: &Chainstate,
    observer: &mut O,
    hash: Hash256,
    mut settle: S,
) -> Result<InvalidationOutcome, ReorgError>
where
    O: ReorgObserver + ?Sized,
    S: FnMut(&mut O, Result<(), ReorgError>) -> Result<(), ReorgError>,
{
    let mut outcome = InvalidationOutcome::default();
    let result = operator_transition(handles, observer, &mut settle, |transition, observer| {
        let plan = handles
            .block_tree
            .read()
            .operator_reconsideration(hash)
            .map_err(ReorgError::Plan)?
            .ok_or(ReorgError::UnknownBlock(hash))?;
        if !plan.cleared.is_empty() {
            handles
                .commit_authority
                .reconsider_blocks(&plan.cleared, &plan.retained)
                .map_err(ReorgError::OperatorInvalidation)?;
            let mut tree = handles.block_tree.write();
            outcome = tree
                .reconsider_operator_roots(&plan)
                .map_err(ReorgError::OperatorPublication)?;
            handles.publish_chain_tip(tree.tip(), &tree);
        }
        activate_available_branch(transition, observer)
    });
    finish_operator_outcome(result, outcome)
}

pub fn restore_operator_invalidations(handles: &Chainstate) -> Result<(), ApplyError> {
    use bitcoin_rs_consensus::primitives::Header;

    let roots = handles
        .commit_authority
        .operator_invalid_roots()
        .map_err(ApplyError::DurableHeadCommit)?;
    let archive = handles
        .commit_authority
        .operator_headers()
        .map_err(ApplyError::DurableHeadCommit)?;
    if roots.is_empty() && archive.is_empty() {
        return Ok(());
    }
    let mut tree = handles.block_tree.write();
    let headers = archive
        .iter()
        .chain(&roots)
        .map(|(hash, bytes)| {
            let header: Header =
                bitcoin_rs_consensus::primitives::deserialize(bytes).map_err(|_| {
                    ApplyError::DurableHeadCommit(
                        bitcoin_rs_storage::StorageError::InvalidOperation(
                            "invalid operator header record",
                        ),
                    )
                })?;
            if Hash256::from(header.compute_hash()) != *hash
                || *hash == handles.network.genesis_block_hash()
            {
                return Err(ApplyError::DurableHeadCommit(
                    bitcoin_rs_storage::StorageError::InvalidOperation(
                        "operator header hash mismatch",
                    ),
                ));
            }
            Ok((*hash, header))
        })
        .collect::<Result<Vec<_>, ApplyError>>()?;
    tree.restore_operator_invalidations(roots.into_iter().map(|(hash, _)| hash).collect())?;
    let mut waiting = std::collections::HashMap::<Hash256, Vec<(Hash256, Header)>>::new();
    let mut ready = Vec::new();
    for (hash, header) in headers {
        if tree.lookup(hash).is_some() {
            continue;
        }
        if let Some(parent) = tree.lookup(header.prev_blockhash.0) {
            ready.push((parent, hash, header));
        } else {
            waiting
                .entry(header.prev_blockhash.0)
                .or_default()
                .push((hash, header));
        }
    }
    while let Some((parent, hash, header)) = ready.pop() {
        if tree.lookup(hash).is_some() {
            continue;
        }
        let id = tree.insert_node(Some(parent), header, crate::chain::NodeStatus::HeaderValid)?;
        if let Some(children) = waiting.remove(&hash) {
            ready.extend(
                children
                    .into_iter()
                    .map(|(child_hash, child_header)| (id, child_hash, child_header)),
            );
        }
    }
    if handles
        .applied_tip_snapshot()
        .is_some_and(|tip| tree.is_invalid_header(tip.hash))
    {
        return Err(ApplyError::DurableHeadCommit(
            bitcoin_rs_storage::StorageError::InvalidOperation(
                "operator invalidation intersects the durable applied chain",
            ),
        ));
    }
    handles.publish_chain_tip(tree.tip(), &tree);
    Ok(())
}

fn finish_operator_outcome(
    result: Result<(), ReorgError>,
    mut outcome: InvalidationOutcome,
) -> Result<InvalidationOutcome, ReorgError> {
    match result {
        Ok(()) => Ok(outcome),
        Err(error) if outcome.invalid.is_empty() && outcome.demoted_tip.is_none() => Err(error),
        Err(error) => {
            let (also_invalid, demoted) = error.invalidated_cleanup();
            for hash in also_invalid {
                if !outcome.invalid.contains(&hash) {
                    outcome.invalid.push(hash);
                }
            }
            Err(embed_cleanup(
                error,
                outcome.invalid,
                outcome.demoted_tip.or(demoted),
            ))
        }
    }
}

fn operator_transition<O, S>(
    handles: &Chainstate,
    observer: &mut O,
    settle: &mut S,
    run: impl FnOnce(&ChainTransition<'_>, &mut O) -> Result<(), ReorgError>,
) -> Result<(), ReorgError>
where
    O: ReorgObserver + ?Sized,
    S: FnMut(&mut O, Result<(), ReorgError>) -> Result<(), ReorgError>,
{
    let transition = match handles.begin_transition() {
        Ok(transition) => transition,
        Err(source) => {
            return settle_reorg_without_transition(
                handles,
                observer,
                Err(ReorgError::Unavailable(Box::new(source))),
                settle,
            );
        }
    };
    let outcome = observer
        .begin()
        .map_err(|source| ReorgError::Unavailable(Box::new(source)))
        .and_then(|()| run(&transition, observer));
    settle_reorg_transition(transition, observer, outcome, settle)
}

fn applied_invalidation_suffix(
    handles: &Chainstate,
    hash: Hash256,
) -> Result<Vec<(Hash256, u32)>, ReorgError> {
    let tree = handles.block_tree.read();
    let root = tree.lookup(hash).ok_or(ReorgError::UnknownBlock(hash))?;
    let root_node = tree.node(root).map_err(ReorgError::Plan)?;
    if root_node.height == 0 {
        return Err(ReorgError::CannotInvalidateGenesis);
    }
    let Some(applied) = handles.applied_tip_snapshot() else {
        return Ok(Vec::new());
    };
    if tree.node_at_height_from(applied.tip_id, root_node.height) != Some(root) {
        return Ok(Vec::new());
    }
    let mut suffix = Vec::new();
    let mut cursor = applied.tip_id;
    loop {
        let node = tree.node(cursor).map_err(ReorgError::Plan)?;
        suffix.push((node.hash, node.height));
        if cursor == root {
            return Ok(suffix);
        }
        cursor = node.parent.ok_or(ReorgError::NoValidTip)?;
    }
}

fn activate_available_branch<O: ReorgObserver + ?Sized>(
    transition: &ChainTransition<'_>,
    observer: &mut O,
) -> Result<(), ReorgError> {
    let handles = transition.chainstate();
    let Some(applied) = handles.applied_tip_snapshot() else {
        return Ok(());
    };
    let leaves = handles
        .block_tree
        .read()
        .higher_work_leaves(applied.chainwork)
        .map_err(ReorgError::Plan)?;
    let mut best_work = applied.chainwork;
    let mut best = None;
    let mut no_staged = |_| None;
    for (tip_work, target) in leaves {
        if tip_work <= best_work {
            break;
        }
        let plan = current_reorg_plan(handles, target)?;
        let disconnect_nodes = branch_nodes(handles, &plan.disconnect)?;
        let mut connect_nodes = branch_nodes(handles, &plan.connect)?;
        let retention = match retention_lease_for(handles, &disconnect_nodes, &connect_nodes) {
            Ok(lease) => lease,
            Err(ReorgError::RetentionUnavailable { .. }) => continue,
            Err(error) => return Err(error),
        };
        let (connect, missing) =
            load_available_branch_prefix(handles, &connect_nodes, &mut no_staged)?;
        let mut count = connect.len();
        if missing.is_none() {
            for &(hash, height) in &connect_nodes[count..] {
                match load_branch_body(handles, hash, height, &mut no_staged) {
                    Ok(_) => count += 1,
                    Err(ReorgError::MissingBody { .. }) => break,
                    Err(error) => return Err(error),
                }
            }
        }
        let Some(last) = plan.connect[..count].last() else {
            continue;
        };
        let work = handles
            .block_tree
            .read()
            .node(*last)
            .map_err(ReorgError::Plan)?
            .chainwork;
        if work <= best_work {
            continue;
        }
        match preflight_disconnect_bodies(handles, &disconnect_nodes, &mut no_staged) {
            Ok(()) => (),
            Err(ReorgError::MissingBody { .. }) => continue,
            Err(error) => return Err(error),
        }
        connect_nodes.truncate(count);
        best_work = work;
        best = Some(PreparedBranches {
            disconnect_nodes,
            connect_nodes,
            connect,
            retention,
        });
    }
    let Some(prepared) = best else {
        return Ok(());
    };
    let _retention = &prepared.retention;
    let (progress, outcome) = execute_streamed_plan(
        transition,
        observer,
        &prepared.disconnect_nodes,
        &prepared.connect_nodes,
        &prepared.connect,
        &mut no_staged,
    );
    finish_reorg_attempt(
        transition,
        observer,
        &prepared,
        progress,
        outcome,
        &mut no_staged,
    )
}

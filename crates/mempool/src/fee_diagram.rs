use core::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, VecDeque};

use thiserror::Error;

mod bounded;

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum FeeDiagramError {
    #[error("fee diagram arithmetic overflow")]
    Arithmetic,
    #[error("invalid fee diagram weight")]
    Weight,
    #[error("inconsistent fee diagram dependencies")]
    Dependencies,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct FeeWeight {
    pub fee: i128,
    pub weight: u32,
}

impl FeeWeight {
    pub(crate) fn checked_add(self, other: Self) -> Result<Self, FeeDiagramError> {
        let weight = self
            .weight
            .checked_add(other.weight)
            .ok_or(FeeDiagramError::Arithmetic)?;
        if i32::try_from(weight).is_err() {
            return Err(FeeDiagramError::Weight);
        }
        let fee = self
            .fee
            .checked_add(other.fee)
            .ok_or(FeeDiagramError::Arithmetic)?;
        fee.checked_mul(i128::from(i32::MAX))
            .ok_or(FeeDiagramError::Arithmetic)?;
        Ok(Self { fee, weight })
    }

    pub(crate) fn rate_cmp(self, other: Self) -> Ordering {
        (self.fee * i128::from(other.weight)).cmp(&(other.fee * i128::from(self.weight)))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Chunk {
    pub members: Vec<usize>,
    pub total: FeeWeight,
}

pub(crate) fn components(parents: &[Vec<usize>]) -> Result<Vec<Vec<usize>>, FeeDiagramError> {
    let mut neighbours = vec![Vec::new(); parents.len()];
    for (child, entries) in parents.iter().enumerate() {
        for &parent in entries {
            if parent >= parents.len() || child == parent {
                return Err(FeeDiagramError::Dependencies);
            }
            neighbours[child].push(parent);
            neighbours[parent].push(child);
        }
    }
    let mut seen = vec![false; parents.len()];
    let mut groups = Vec::new();
    for seed in 0..parents.len() {
        if seen[seed] {
            continue;
        }
        seen[seed] = true;
        let mut members = Vec::new();
        let mut todo = vec![seed];
        while let Some(node) = todo.pop() {
            members.push(node);
            for &next in &neighbours[node] {
                if !seen[next] {
                    seen[next] = true;
                    todo.push(next);
                }
            }
        }
        members.sort_unstable();
        groups.push(members);
    }
    Ok(groups)
}

fn sum_members(fees: &[FeeWeight], members: &[usize]) -> Result<FeeWeight, FeeDiagramError> {
    members
        .iter()
        .try_fold(FeeWeight::default(), |total, &index| {
            total.checked_add(fees[index])
        })
}

fn validate(fees: &[FeeWeight], parents: &[Vec<usize>]) -> Result<Vec<usize>, FeeDiagramError> {
    if fees.len() != parents.len() {
        return Err(FeeDiagramError::Dependencies);
    }
    let mut ordered = true;
    for (index, (fee, ancestors)) in fees.iter().zip(parents).enumerate() {
        if fee.weight == 0 || i32::try_from(fee.weight).is_err() {
            return Err(FeeDiagramError::Weight);
        }
        FeeWeight::default().checked_add(*fee)?;
        for &parent in ancestors {
            if parent >= fees.len() || parent == index {
                return Err(FeeDiagramError::Dependencies);
            }
            ordered &= parent < index;
        }
    }
    let members: Vec<_> = (0..fees.len()).collect();
    let _ = sum_members(fees, &members)?;
    if ordered {
        return Ok(members);
    }
    if fees.len() <= bounded::LIMIT {
        return bounded::initial_order(parents, members);
    }
    topological(parents, &members)
}

pub(crate) fn topological(
    parents: &[Vec<usize>],
    members: &[usize],
) -> Result<Vec<usize>, FeeDiagramError> {
    let mut rank = vec![usize::MAX; parents.len()];
    for (index, &member) in members.iter().enumerate() {
        let slot = rank.get_mut(member).ok_or(FeeDiagramError::Dependencies)?;
        if *slot != usize::MAX {
            return Err(FeeDiagramError::Dependencies);
        }
        *slot = index;
    }
    let mut children = vec![Vec::new(); parents.len()];
    let mut incoming = vec![0_usize; parents.len()];
    let mut ready = BinaryHeap::new();
    for &member in members {
        for &parent in &parents[member] {
            let parent_rank = *rank.get(parent).ok_or(FeeDiagramError::Dependencies)?;
            if parent_rank != usize::MAX {
                incoming[member] += 1;
                children[parent].push(member);
            }
        }
        if incoming[member] == 0 {
            ready.push(Reverse(rank[member]));
        }
    }
    let mut ordered = Vec::with_capacity(members.len());
    while let Some(Reverse(index)) = ready.pop() {
        let member = members[index];
        ordered.push(member);
        for &child in &children[member] {
            incoming[child] -= 1;
            if incoming[child] == 0 {
                ready.push(Reverse(rank[child]));
            }
        }
    }
    if ordered.len() != members.len() {
        return Err(FeeDiagramError::Dependencies);
    }
    Ok(ordered)
}

/// In a chain, each closed set is a prefix. If the chain ends in
/// independent children, every non-prefix choice must include the stem.
/// The shortest maximum-rate choice then includes exactly the children
/// above that rate: adding a missing one improves it, and dropping one
/// at or below it improves the rate or shortens a tie. Sorting the
/// children by decreasing rate makes this choice a prefix too.
///
/// A strict increase between adjacent groups rules out their boundary.
/// Keep equal rates separate so the shortest optimal prefix wins.
///
/// Positive weights bound the member count by i32::MAX. Limiting fee
/// magnitudes to u64 keeps every partial sum below 2^95 and its weighted
/// products below 2^126. Wider inputs retain the original overflow checks.
fn prefix_chunks(
    mut order: Vec<usize>,
    fees: &[FeeWeight],
    parents: &[Vec<usize>],
) -> Result<Option<Vec<Chunk>>, FeeDiagramError> {
    let stem = order
        .windows(2)
        .position(|pair| !parents[pair[1]].contains(&pair[0]))
        .unwrap_or(order.len());
    if stem < order.len()
        && (stem == 0
            || order[stem..]
                .iter()
                .any(|&i| parents[i].as_slice() != [order[stem - 1]]))
    {
        return Ok(None);
    }
    if fees
        .iter()
        .any(|fee| fee.fee.unsigned_abs() > u128::from(u64::MAX))
    {
        return Ok(None);
    }
    order[stem..].sort_unstable_by(|&a, &b| fees[b].rate_cmp(fees[a]).then(a.cmp(&b)));

    let mut ends: Vec<(usize, FeeWeight)> = Vec::with_capacity(order.len());
    for (position, &member) in order.iter().enumerate() {
        let mut total = fees[member];
        while let Some(&(_, left)) = ends.last() {
            if left.rate_cmp(total) != Ordering::Less {
                break;
            }
            ends.pop();
            total = left.checked_add(total)?;
        }
        ends.push((position + 1, total));
    }

    let mut chunks = Vec::with_capacity(ends.len());
    let mut start = 0;
    for (end, total) in ends {
        if start < stem && stem < end {
            order[stem..end].sort_unstable();
        }
        chunks.push(Chunk {
            members: order[start..end].to_vec(),
            total,
        });
        start = end;
    }
    Ok(Some(chunks))
}

pub(crate) fn linearize(
    fees: &[FeeWeight],
    parents: &[Vec<usize>],
) -> Result<Vec<Chunk>, FeeDiagramError> {
    let order = validate(fees, parents)?;
    if fees.is_empty()
        || fees
            .iter()
            .all(|&fee| fee.rate_cmp(fees[0]) == Ordering::Equal)
    {
        return Ok(order
            .into_iter()
            .map(|i| Chunk {
                members: vec![i],
                total: fees[i],
            })
            .collect());
    }
    if let Some(chunks) = prefix_chunks(order, fees, parents)? {
        return Ok(chunks);
    }
    if let Some(chunks) = bounded::linearize(fees, parents)? {
        return Ok(chunks);
    }
    let mut groups = vec![(0..fees.len()).collect::<Vec<_>>()];
    let mut flow = Flow::new(fees.len() + 2);
    let mut chunks = Vec::new();
    while let Some(members) = groups.pop() {
        if members.len() == 1 {
            chunks.push(Chunk {
                total: fees[members[0]],
                members,
            });
            continue;
        }
        let total = sum_members(fees, &members)?;
        if members
            .iter()
            .all(|&i| fees[i].rate_cmp(total) == Ordering::Equal)
        {
            for i in topological(parents, &members)? {
                chunks.push(Chunk {
                    members: vec![i],
                    total: fees[i],
                });
            }
            continue;
        }
        let gain = flow.closure(fees, parents, &members, total)?;
        if gain != 0 {
            let high = flow.reachable(fees.len());
            let (first, last): (Vec<_>, Vec<_>) = members.into_iter().partition(|&i| high[i]);
            if first.is_empty() || last.is_empty() {
                return Err(FeeDiagramError::Dependencies);
            }
            groups.push(last);
            groups.push(first);
            continue;
        }
        let first = flow.minimal_closure(&members);
        let value = sum_members(fees, &first)?;
        if value.rate_cmp(total) != Ordering::Equal {
            return Err(FeeDiagramError::Dependencies);
        }
        if first.len() != members.len() {
            groups.push(
                members
                    .into_iter()
                    .filter(|i| first.binary_search(i).is_err())
                    .collect(),
            );
        }
        chunks.push(Chunk {
            members: topological(parents, &first)?,
            total: value,
        });
    }
    Ok(chunks)
}

#[derive(Clone, Copy)]
struct Edge {
    to: usize,
    reverse: usize,
    capacity: u128,
}

struct Flow {
    edges: Vec<Vec<Edge>>,
    active: Vec<bool>,
    pending: Vec<usize>,
}

impl Flow {
    fn new(nodes: usize) -> Self {
        Self {
            edges: vec![Vec::new(); nodes],
            active: vec![false; nodes],
            pending: Vec::new(),
        }
    }

    fn add(&mut self, from: usize, to: usize, capacity: u128) {
        let forward = self.edges[from].len();
        let reverse = self.edges[to].len();
        self.edges[from].push(Edge {
            to,
            reverse,
            capacity,
        });
        self.edges[to].push(Edge {
            to: from,
            reverse: forward,
            capacity: 0,
        });
    }

    fn reachable(&mut self, start: usize) -> &[bool] {
        self.active.fill(false);
        self.active[start] = true;
        self.pending.push(start);
        while let Some(node) = self.pending.pop() {
            for edge in &self.edges[node] {
                if edge.capacity > 0 && !self.active[edge.to] {
                    self.active[edge.to] = true;
                    self.pending.push(edge.to);
                }
            }
        }
        &self.active
    }

    fn minimal_closure(&mut self, members: &[usize]) -> Vec<usize> {
        let mut best = members.to_vec();
        for &member in members {
            let reached = self.reachable(member);
            let selected = members.iter().copied().filter(|&i| reached[i]);
            let count = selected.clone().count();
            if count < best.len()
                || (count == best.len() && selected.clone().lt(best.iter().copied()))
            {
                best.clear();
                best.extend(selected);
                if count == 1 {
                    break;
                }
            }
        }
        best
    }

    fn send(
        &mut self,
        node: usize,
        sink: usize,
        amount: u128,
        levels: &[usize],
        next: &mut [usize],
    ) -> u128 {
        if node == sink {
            return amount;
        }
        while next[node] < self.edges[node].len() {
            let index = next[node];
            let edge = self.edges[node][index];
            if edge.capacity > 0 && levels[edge.to] == levels[node] + 1 {
                let sent = self.send(edge.to, sink, amount.min(edge.capacity), levels, next);
                if sent > 0 {
                    self.edges[node][index].capacity -= sent;
                    self.edges[edge.to][edge.reverse].capacity += sent;
                    return sent;
                }
            }
            next[node] += 1;
        }
        0
    }

    fn maximum(&mut self, source: usize, sink: usize, bound: u128) -> u128 {
        let mut total = 0;
        let mut levels = vec![usize::MAX; self.edges.len()];
        let mut queue = VecDeque::with_capacity(self.edges.len());
        let mut next = vec![0; self.edges.len()];
        while total < bound {
            levels.fill(usize::MAX);
            queue.push_back(source);
            levels[source] = 0;
            while let Some(node) = queue.pop_front() {
                for edge in &self.edges[node] {
                    if edge.capacity > 0 && levels[edge.to] == usize::MAX {
                        levels[edge.to] = levels[node] + 1;
                        queue.push_back(edge.to);
                    }
                }
            }
            if levels[sink] == usize::MAX {
                break;
            }
            next.fill(0);
            loop {
                let sent = self.send(source, sink, bound - total, &levels, &mut next);
                if sent == 0 {
                    break;
                }
                total += sent;
            }
        }
        total
    }

    fn closure(
        &mut self,
        fees: &[FeeWeight],
        parents: &[Vec<usize>],
        members: &[usize],
        rate: FeeWeight,
    ) -> Result<u128, FeeDiagramError> {
        let source = fees.len();
        let sink = source + 1;
        for edges in &mut self.edges {
            edges.clear();
        }
        self.active.fill(false);
        let mut positive = 0_u128;
        for &index in members {
            self.active[index] = true;
            let fee = fees[index];
            let candidate_value = fee
                .fee
                .checked_mul(i128::from(rate.weight))
                .ok_or(FeeDiagramError::Arithmetic)?;
            let threshold = rate
                .fee
                .checked_mul(i128::from(fee.weight))
                .ok_or(FeeDiagramError::Arithmetic)?;
            let gain = candidate_value
                .checked_sub(threshold)
                .ok_or(FeeDiagramError::Arithmetic)?;
            if gain > 0 {
                let gain = gain.unsigned_abs();
                positive = positive
                    .checked_add(gain)
                    .ok_or(FeeDiagramError::Arithmetic)?;
                self.add(source, index, gain);
            } else if gain < 0 {
                self.add(index, sink, gain.unsigned_abs());
            }
        }
        let infinite = positive.checked_add(1).ok_or(FeeDiagramError::Arithmetic)?;
        for &child in members {
            for &parent in &parents[child] {
                if self.active[parent] {
                    self.add(child, parent, infinite);
                }
            }
        }
        let sent = self.maximum(source, sink, positive);
        Ok(positive - sent)
    }
}

fn points(chunks: &[FeeWeight]) -> Result<Vec<FeeWeight>, FeeDiagramError> {
    let mut result = vec![FeeWeight::default()];
    for &chunk in chunks {
        if chunk.weight == 0 {
            return Err(FeeDiagramError::Weight);
        }
        let last = *result.last().ok_or(FeeDiagramError::Weight)?;
        result.push(last.checked_add(chunk)?);
    }
    Ok(result)
}

fn value_at(points: &[FeeWeight], at: u32) -> Result<(i128, i128), FeeDiagramError> {
    let end = points.partition_point(|point| point.weight <= at);
    if end == points.len() {
        return Ok((points[end - 1].fee, 1));
    }
    let start = points[end - 1];
    let stop = points[end];
    let span = i128::from(stop.weight - start.weight);
    let base = start
        .fee
        .checked_mul(span)
        .ok_or(FeeDiagramError::Arithmetic)?;
    let rise = stop
        .fee
        .checked_sub(start.fee)
        .and_then(|delta| delta.checked_mul(i128::from(at - start.weight)))
        .ok_or(FeeDiagramError::Arithmetic)?;
    let fee = base.checked_add(rise).ok_or(FeeDiagramError::Arithmetic)?;
    Ok((fee, span))
}

pub(crate) fn compare(
    left: &[FeeWeight],
    right: &[FeeWeight],
) -> Result<Option<Ordering>, FeeDiagramError> {
    let left = points(left)?;
    let right = points(right)?;
    let mut higher = false;
    let mut lower = false;
    for point in left.iter().chain(&right).skip(1) {
        let (left_fee, left_span) = value_at(&left, point.weight)?;
        let (right_fee, right_span) = value_at(&right, point.weight)?;
        let left_scaled = left_fee
            .checked_mul(right_span)
            .ok_or(FeeDiagramError::Arithmetic)?;
        let right_scaled = right_fee
            .checked_mul(left_span)
            .ok_or(FeeDiagramError::Arithmetic)?;
        match left_scaled.cmp(&right_scaled) {
            Ordering::Greater => higher = true,
            Ordering::Less => lower = true,
            Ordering::Equal => {}
        }
        if higher && lower {
            return Ok(None);
        }
    }
    Ok(Some(higher.cmp(&lower)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(rows: &[(i128, u32)]) -> Vec<FeeWeight> {
        rows.iter()
            .map(|&(fee, weight)| FeeWeight { fee, weight })
            .collect()
    }

    // POL-05
    #[test]
    fn core_311_diagram_vectors() -> Result<(), FeeDiagramError> {
        let old = values(&[(950, 300), (100, 100)]);
        for (new, expected) in [
            (values(&[(1000, 300), (50, 100)]), Some(Ordering::Greater)),
            (values(&[(1000, 300), (0, 100)]), None),
            (values(&[(1100, 300)]), Some(Ordering::Greater)),
            (values(&[(1100, 100), (0, 100)]), Some(Ordering::Greater)),
            (values(&[(750, 100), (249, 250), (151, 650)]), None),
            (
                values(&[(750, 100), (250, 250), (150, 150)]),
                Some(Ordering::Greater),
            ),
            (old.clone(), Some(Ordering::Equal)),
        ] {
            assert_eq!(compare(&new, &old)?, expected, "{new:?}");
            assert_eq!(compare(&old, &new)?, expected.map(Ordering::reverse));
        }
        let smaller = values(&[(950, 300), (100, 99)]);
        assert_eq!(compare(&smaller, &old)?, Some(Ordering::Greater));
        assert_eq!(
            compare(&smaller, &values(&[(950, 300), (100, 100), (0, 1), (0, 1)]))?,
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare(
                &smaller,
                &values(&[(950, 300), (100, 100), (0, 1), (0, 1), (1, 1)])
            )?,
            None
        );
        Ok(())
    }

    #[test]
    fn exact_weights_negative_fees_and_horizontal_tails() -> Result<(), FeeDiagramError> {
        assert_eq!(
            compare(&values(&[(1000, 401)]), &values(&[(1000, 404)]))?,
            Some(Ordering::Greater)
        );
        assert_eq!(compare(&[], &values(&[(-1, 10)]))?, Some(Ordering::Greater));
        assert_eq!(compare(&values(&[(0, 10)]), &[])?, Some(Ordering::Equal));
        assert_eq!(
            compare(&values(&[(100, 10)]), &values(&[(200, 100)]))?,
            None
        );
        Ok(())
    }

    // POL-05
    #[test]
    fn forced_order_keeps_the_shortest_tied_prefix() -> Result<(), FeeDiagramError> {
        let fees = values(&[(-4, 2), (-7, 1), (1, 1), (15, 3), (4, 2)]);
        let parents = [vec![2], vec![3], vec![4], vec![0, 4], vec![]];
        let expected = vec![
            Chunk {
                members: vec![4],
                total: FeeWeight { fee: 4, weight: 2 },
            },
            Chunk {
                members: vec![2, 0, 3],
                total: FeeWeight { fee: 12, weight: 6 },
            },
            Chunk {
                members: vec![1],
                total: FeeWeight { fee: -7, weight: 1 },
            },
        ];
        assert_eq!(linearize(&fees, &parents)?, expected);
        Ok(())
    }

    // POL-05
    #[test]
    fn terminal_children_keep_dependency_order_and_break_ties_by_index()
    -> Result<(), FeeDiagramError> {
        let fees = values(&[(6, 1), (9, 1), (0, 1), (10, 2), (5, 1), (-1, 1), (8, 1)]);
        let parents = [vec![2], vec![2], vec![6], vec![2], vec![2], vec![2], vec![]];
        let chunks = linearize(&fees, &parents)?;
        assert_eq!(
            chunks
                .iter()
                .map(|c| c.members.as_slice())
                .collect::<Vec<_>>(),
            [&[6][..], &[2, 0, 1], &[3], &[4], &[5]]
        );
        assert_eq!(chunks[1].total, FeeWeight { fee: 15, weight: 3 });
        Ok(())
    }

    // POL-05
    #[test]
    fn a_second_branch_can_pay_for_its_own_parent() -> Result<(), FeeDiagramError> {
        let fees = values(&[(0, 1), (1, 1), (0, 1), (20, 1)]);
        let parents = [vec![], vec![0], vec![0], vec![2]];
        let chunks = linearize(&fees, &parents)?;
        assert_eq!(chunks[0].members, [0, 2, 3]);
        assert_eq!(chunks[1].members, [1]);
        Ok(())
    }

    // POL-05
    #[test]
    fn forced_order_preserves_overflow_after_removing_the_first_chunk() {
        let max = i128::MAX / i128::from(i32::MAX);
        let fees = values(&[(max, 1), (-max, 1), (-max, 1), (max, 1)]);
        let parents = [vec![], vec![0], vec![1], vec![2]];
        assert_eq!(linearize(&fees, &parents), Err(FeeDiagramError::Arithmetic));
    }

    // POL-05
    #[test]
    fn shared_parent_requires_rerouting_the_first_child() -> Result<(), FeeDiagramError> {
        let fees = values(&[(3, 1), (1, 1), (-3, 1), (-1, 1)]);
        let parents = [vec![2, 3], vec![2], vec![], vec![]];
        assert_eq!(
            linearize(&fees, &parents)?,
            [Chunk {
                members: vec![2, 1, 3, 0],
                total: FeeWeight { fee: 0, weight: 4 },
            }]
        );
        Ok(())
    }

    // POL-05
    #[test]
    fn tied_closures_prefer_size_then_sorted_members_before_dependency_order()
    -> Result<(), FeeDiagramError> {
        let high = i128::from(u64::MAX) + i128::from(i64::MAX);
        let mut fees = vec![
            FeeWeight {
                fee: high,
                weight: 1
            };
            64
        ];
        let mut parents = vec![Vec::new(); 64];
        for (i, row) in parents.iter_mut().take(31).enumerate() {
            *row = vec![63 - i, 63 - i];
            fees[63 - i].fee = -high;
        }
        fees[31].fee = 0;
        fees[32].fee = 0;
        let chunks = linearize(&fees, &parents)?;
        let mut expected = vec![vec![31], vec![32]];
        expected.extend((0..31).map(|i| vec![63 - i, i]));
        assert!(chunks.iter().all(|x| x.total.fee == 0));
        assert_eq!(
            chunks.into_iter().map(|x| x.members).collect::<Vec<_>>(),
            expected
        );
        Ok(())
    }

    #[test]
    fn shared_parent_requires_a_joint_chunk() -> Result<(), FeeDiagramError> {
        let fees = values(&[(0, 100), (90, 100), (90, 100)]);
        let chunks = linearize(&fees, &[vec![], vec![0], vec![0]])?;
        assert_eq!(
            chunks,
            vec![Chunk {
                members: vec![0, 1, 2],
                total: FeeWeight {
                    fee: 180,
                    weight: 300
                }
            }]
        );
        Ok(())
    }

    #[test]
    fn equal_rates_have_minimal_topological_chunks() -> Result<(), FeeDiagramError> {
        let fees = values(&[(100, 100), (100, 100), (100, 100)]);
        let chunks = linearize(&fees, &[vec![], vec![0], vec![0]])?;
        assert_eq!(
            chunks
                .iter()
                .map(|chunk| chunk.members.clone())
                .collect::<Vec<_>>(),
            vec![vec![0], vec![1], vec![2]]
        );
        Ok(())
    }

    #[test]
    fn negative_parent_and_independent_competitor() -> Result<(), FeeDiagramError> {
        let fees = values(&[(-100, 100), (300, 100), (110, 100)]);
        let chunks = linearize(&fees, &[vec![], vec![0], vec![]])?;
        assert_eq!(
            chunks
                .iter()
                .map(|chunk| chunk.members.clone())
                .collect::<Vec<_>>(),
            vec![vec![2], vec![0, 1]]
        );
        assert_eq!(
            chunks[1].total,
            FeeWeight {
                fee: 200,
                weight: 200
            }
        );
        Ok(())
    }

    #[test]
    fn signed_priority_extremes_preserve_one_satoshi_and_parent_cancellation()
    -> Result<(), FeeDiagramError> {
        let maximum = i128::from(i64::MAX);
        let before = values(&[(maximum + 1_000, 400)]);
        let after = values(&[(maximum + 1_001, 400)]);
        assert_eq!(compare(&after, &before)?, Some(Ordering::Greater));
        let fees = values(&[(i128::from(i64::MIN) + 1_000, 400), (maximum + 2_000, 400)]);
        let chunks = linearize(&fees, &[vec![], vec![0]])?;
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].members, vec![0, 1]);
        assert_eq!(chunks[0].total.fee, 2_999);
        Ok(())
    }

    #[test]
    fn invalid_graphs_and_arithmetic_fail_explicitly() {
        assert_eq!(
            linearize(&values(&[(1, 0)]), &[vec![]]),
            Err(FeeDiagramError::Weight)
        );
        assert_eq!(
            linearize(&values(&[(1, 1)]), &[vec![1]]),
            Err(FeeDiagramError::Dependencies)
        );
        assert_eq!(
            linearize(&values(&[(1, 1), (1, 1)]), &[vec![1], vec![0]]),
            Err(FeeDiagramError::Dependencies)
        );
        assert_eq!(
            linearize(&values(&[(i128::MAX, 1), (1, 1)]), &[vec![], vec![]]),
            Err(FeeDiagramError::Arithmetic)
        );
        assert_eq!(
            compare(&values(&[(1, 0)]), &[]),
            Err(FeeDiagramError::Weight)
        );
        assert_eq!(
            compare(&values(&[(i128::MAX, 1), (1, 1)]), &[]),
            Err(FeeDiagramError::Arithmetic)
        );
    }

    // POL-05
    #[test]
    fn equal_rate_closures_split_in_minimal_dependency_order() -> Result<(), FeeDiagramError> {
        let fees = values(&[(0, 1), (2, 1), (0, 1), (2, 1), (1, 1), (3, 1), (-1, 1)]);
        let parents = [vec![], vec![0], vec![], vec![2, 1], vec![], vec![], vec![3]];
        let chunks = linearize(&fees, &parents)?;
        assert!(chunks.into_iter().map(|chunk| chunk.members).eq([
            vec![5],
            vec![4],
            vec![0, 1],
            vec![2, 3],
            vec![6]
        ]));
        Ok(())
    }

    #[test]
    fn maximum_default_cluster_shared_parent() -> Result<(), FeeDiagramError> {
        let mut fees = vec![
            FeeWeight {
                fee: 100,
                weight: 100
            };
            64
        ];
        fees[0].fee = 0;
        let mut parents = vec![vec![0]; 64];
        parents[0].clear();
        let chunks = linearize(&fees, &parents)?;
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].members, (0..64).collect::<Vec<_>>());
        assert_eq!(
            chunks[0].total,
            FeeWeight {
                fee: 6300,
                weight: 6400
            }
        );
        Ok(())
    }

    fn next(seed: &mut u64) -> u64 {
        *seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        *seed >> 32
    }

    #[test]
    fn chunks_match_exhaustive_closed_subsets() -> Result<(), FeeDiagramError> {
        let mut seed = 639_u64;
        for nodes in 1..=8 {
            for _ in 0..80 {
                let fees: Vec<_> = (0..nodes)
                    .map(|_| FeeWeight {
                        fee: i128::from(next(&mut seed) % 301) - 100,
                        weight: u32::try_from(next(&mut seed) % 31 + 1).unwrap_or(1),
                    })
                    .collect();
                let parents: Vec<Vec<usize>> = (0..nodes)
                    .map(|child| {
                        (0..child)
                            .filter(|_| next(&mut seed).is_multiple_of(3))
                            .collect()
                    })
                    .collect();
                let chunks = linearize(&fees, &parents)?;
                let mut done = 0_usize;
                for chunk in chunks {
                    let mut selected = 0_usize;
                    for &member in &chunk.members {
                        assert_eq!((done | selected) & (1 << member), 0);
                        assert!(
                            parents[member]
                                .iter()
                                .all(|&parent| (done | selected) & (1 << parent) != 0)
                        );
                        selected |= 1 << member;
                    }
                    assert_eq!(sum_members(&fees, &chunk.members)?, chunk.total);
                    for subset in 1..(1 << nodes) {
                        if subset & done != 0 {
                            continue;
                        }
                        let members: Vec<_> =
                            (0..nodes).filter(|&i| subset & (1 << i) != 0).collect();
                        if members
                            .iter()
                            .any(|&i| parents[i].iter().any(|&p| (subset | done) & (1 << p) == 0))
                        {
                            continue;
                        }
                        let fee: i128 = members.iter().map(|&i| fees[i].fee).sum();
                        let weight: i128 =
                            members.iter().map(|&i| i128::from(fees[i].weight)).sum();
                        assert!(
                            fee * i128::from(chunk.total.weight) <= chunk.total.fee * weight,
                            "nonoptimal chunk {chunk:?}; subset {subset:b}; fees {fees:?}; parents {parents:?}"
                        );
                        if fee * i128::from(chunk.total.weight) == chunk.total.fee * weight {
                            let mut chosen = chunk.members.clone();
                            chosen.sort_unstable();
                            assert!((chosen.len(), chosen) <= (members.len(), members));
                        }
                    }
                    done |= selected;
                }
                assert_eq!(done, (1 << nodes) - 1);
            }
        }
        Ok(())
    }
}

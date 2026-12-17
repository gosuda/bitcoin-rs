use super::{Chunk, FeeDiagramError, FeeWeight};
use core::cmp::Reverse;

pub(super) const LIMIT: usize = 64;
type Links = [u64; LIMIT];

fn size(set: u64) -> usize {
    usize::try_from(set.count_ones()).unwrap_or(LIMIT)
}

fn indices(mut set: u64) -> impl Iterator<Item = usize> {
    std::iter::from_fn(move || {
        if set == 0 {
            return None;
        }
        let member = usize::try_from(set.trailing_zeros()).ok()?;
        set &= set - 1;
        Some(member)
    })
}

fn sum(fees: &[FeeWeight], set: u64) -> FeeWeight {
    let mut total = FeeWeight::default();
    for i in indices(set) {
        total.fee += fees[i].fee;
        total.weight += fees[i].weight;
    }
    total
}

pub(super) fn initial_order(
    parents: &[Vec<usize>],
    mut members: Vec<usize>,
) -> Result<Vec<usize>, FeeDiagramError> {
    let mut needed = [0; LIMIT];
    let mut children = [0; LIMIT];
    let mut ready = 0;
    for (i, row) in parents.iter().enumerate() {
        for &p in row {
            needed[i] |= 1_u64 << p;
            children[p] |= 1_u64 << i;
        }
        if needed[i] == 0 {
            ready |= 1_u64 << i;
        }
    }
    members.clear();
    while let Some(v) = indices(ready).next() {
        ready &= ready - 1;
        members.push(v);
        for i in indices(children[v]) {
            needed[i] &= !(1_u64 << v);
            if needed[i] == 0 {
                ready |= 1_u64 << i;
            }
        }
    }
    if members.len() != parents.len() {
        return Err(FeeDiagramError::Dependencies);
    }
    Ok(members)
}

struct Flow {
    parents: Links,
    offsets: [usize; LIMIT],
    sent: Vec<u128>,
}

enum Search {
    Path(usize),
    Cut(u64),
}

fn search(links: &Links, mut wave: u64, sinks: u64, from: &mut [usize; LIMIT]) -> Search {
    let mut seen = wave;
    while wave != 0 {
        let mut next = 0;
        for v in indices(wave) {
            let fresh = links[v] & !seen;
            if let Some(end) = indices(fresh & sinks).next() {
                from[end] = v;
                return Search::Path(end);
            }
            for i in indices(fresh) {
                from[i] = v;
            }
            seen |= fresh;
            next |= fresh;
        }
        wave = next;
    }
    Search::Cut(seen)
}

impl Flow {
    fn new(parents: &[Vec<usize>]) -> Self {
        let mut masks = [0; LIMIT];
        let mut offsets = [0; LIMIT];
        let mut len = 0;
        for (i, list) in parents.iter().enumerate() {
            offsets[i] = len;
            for &parent in list {
                masks[i] |= 1_u64 << parent;
            }
            len += size(masks[i]);
        }
        Self {
            parents: masks,
            offsets,
            sent: vec![0; len],
        }
    }

    fn edge(&self, child: usize, parent: usize) -> usize {
        self.offsets[child] + size(self.parents[child] & ((1_u64 << parent) - 1))
    }

    /// Parent arcs have unlimited capacity. A reverse arc exists exactly
    /// when its forward arc carries flow in this cut. Only then is the
    /// amount in the reused edge array live.
    fn send(&mut self, links: &mut Links, u: usize, v: usize, amount: u128) {
        if self.parents[u] & (1_u64 << v) != 0 {
            let edge = self.edge(u, v);
            if links[v] & (1_u64 << u) == 0 {
                self.sent[edge] = amount;
                links[v] |= 1_u64 << u;
            } else {
                self.sent[edge] += amount;
            }
        } else {
            let edge = self.edge(v, u);
            self.sent[edge] -= amount;
            if self.sent[edge] == 0 {
                links[u] &= !(1_u64 << v);
            }
        }
    }

    /// At the group's own rate the gains sum to zero. At maximum flow,
    /// the reachable side is the smallest closed set of maximum gain. An empty side means the optimum is zero.
    fn cut(&mut self, fees: &[FeeWeight], set: u64, links: &mut Links) -> u64 {
        let total = sum(fees, set);
        let mut balance = [0_u128; LIMIT];
        let mut sources = 0;
        let mut sinks = 0;
        for i in indices(set) {
            links[i] = self.parents[i] & set;
            let gain =
                fees[i].fee * i128::from(total.weight) - total.fee * i128::from(fees[i].weight);
            balance[i] = gain.unsigned_abs();
            if gain > 0 {
                sources |= 1_u64 << i;
            }
            if gain < 0 {
                sinks |= 1_u64 << i;
            }
        }
        let mut from = [0; LIMIT];
        while sources != 0 {
            let end = match search(links, sources, sinks, &mut from) {
                Search::Path(end) => end,
                Search::Cut(high) => return high,
            };
            let mut amount = balance[end];
            let mut start = end;
            while sources & (1_u64 << start) == 0 {
                let u = from[start];
                if self.parents[start] & (1_u64 << u) != 0 {
                    amount = amount.min(self.sent[self.edge(start, u)]);
                }
                start = u;
            }
            amount = amount.min(balance[start]);
            balance[start] -= amount;
            balance[end] -= amount;
            if balance[start] == 0 {
                sources &= !(1_u64 << start);
            }
            if balance[end] == 0 {
                sinks &= !(1_u64 << end);
            }
            let mut v = end;
            while v != start {
                self.send(links, from[v], v, amount);
                v = from[v];
            }
        }
        debug_assert_eq!(sinks, 0);
        0
    }

    fn order(&self, mut set: u64) -> Result<Vec<usize>, FeeDiagramError> {
        let mut members = Vec::with_capacity(size(set));
        while set != 0 {
            let i = indices(set)
                .find(|&i| self.parents[i] & set == 0)
                .ok_or(FeeDiagramError::Dependencies)?;
            members.push(i);
            set &= !(1_u64 << i);
        }
        Ok(members)
    }

    /// With every balance settled, optimal subsets are exactly the sets
    /// closed under residual reachability. Every nonempty one contains a
    /// member's closure. Removing a closure cannot cut any path between
    /// remaining members, so the same reachability table serves every tie.
    fn tied(
        &self,
        fees: &[FeeWeight],
        mut set: u64,
        reach: &mut Links,
        chunks: &mut Vec<Chunk>,
    ) -> Result<(), FeeDiagramError> {
        for i in indices(set) {
            reach[i] |= 1_u64 << i;
        }
        for k in indices(set) {
            for i in indices(set) {
                if reach[i] & (1_u64 << k) != 0 {
                    reach[i] |= reach[k];
                }
            }
        }
        while set != 0 {
            let key = |mask: u64| (mask.count_ones(), Reverse(mask.reverse_bits()));
            let mut best = set;
            for i in indices(set) {
                let current = reach[i] & set;
                if key(current) < key(best) {
                    best = current;
                    if best.is_power_of_two() {
                        break;
                    }
                }
            }
            chunks.push(Chunk {
                members: self.order(best)?,
                total: sum(fees, best),
            });
            set &= !best;
        }
        Ok(())
    }
}

/// After validation the total weight is below 2^31. With at most 64
/// fees of magnitude below 2^65, a subset fee is below 2^71 in magnitude.
/// Each gain is below 2^103 and the sum of capacities is below 2^109.
///
/// Each nonempty cut contains exactly the chunks above the group's rate.
/// Each such split gives two smaller disjoint sets.
/// Singletons need no flow, so n members need at most n - 1 flow solves.
pub(super) fn linearize(
    fees: &[FeeWeight],
    parents: &[Vec<usize>],
) -> Result<Option<Vec<Chunk>>, FeeDiagramError> {
    if fees.is_empty()
        || fees.len() > LIMIT
        || fees.iter().any(|x| x.fee.unsigned_abs() >= 1_u128 << 65)
    {
        return Ok(None);
    }
    let mut graph = Flow::new(parents);
    let mut groups = [0; LIMIT];
    let mut count = 1;
    groups[0] = u64::MAX >> (LIMIT - fees.len());
    let mut chunks = Vec::with_capacity(fees.len());
    let mut links = [0; LIMIT];
    while count != 0 {
        count -= 1;
        let set = groups[count];
        if set.is_power_of_two() {
            let i = indices(set).next().ok_or(FeeDiagramError::Dependencies)?;
            chunks.push(Chunk {
                members: vec![i],
                total: fees[i],
            });
            continue;
        }
        let high = graph.cut(fees, set, &mut links);
        if high == 0 {
            graph.tied(fees, set, &mut links, &mut chunks)?;
        } else {
            debug_assert_ne!(high, set);
            groups[count] = set ^ high;
            groups[count + 1] = high;
            count += 2;
        }
    }
    Ok(Some(chunks))
}

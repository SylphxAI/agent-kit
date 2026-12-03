//! Bitemporal assumption log, world-local truth maintenance, and masked CSR ranking.
use crate::{Rng, distribution, ns, rss};
use std::{cmp::Reverse, collections::BinaryHeap, mem::size_of, time::Instant};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Edit {
    world: usize,
    fact: usize,
    from: u32,
    until: u32,
    recorded: u32,
    present: bool,
}

/// Worlds and derived IDs are both topologically ordered. Each rule is a disjunction
/// of nonempty premise sets; a false assumption acts as a nogood, not a deletion.
struct Truth {
    base: usize,
    parents: Vec<Option<usize>>,
    owners: Vec<usize>,
    rules: Vec<Vec<Vec<usize>>>,
    users: Vec<Vec<usize>>,
    edits: Vec<Edit>,
    by_fact: Vec<Vec<Edit>>,
    state: Vec<Vec<bool>>,
    visible: Vec<Vec<bool>>,
    valid_at: u32,
}

impl Truth {
    fn new(
        base: usize,
        parents: Vec<Option<usize>>,
        rules: Vec<Vec<Vec<usize>>>,
        owners: Vec<usize>,
        valid_at: u32,
    ) -> Self {
        assert_eq!(owners.len(), rules.len());
        let count = base + rules.len();
        let mut users = vec![vec![]; count];
        for (i, rule) in rules.iter().enumerate() {
            for premises in rule {
                assert!(!premises.is_empty());
                for &p in premises {
                    assert!(p < base + i);
                    users[p].push(i);
                }
            }
        }
        let mut visible = vec![vec![false; parents.len()]; parents.len()];
        for w in 0..parents.len() {
            if let Some(p) = parents[w] {
                assert!(p < w);
                visible[w] = visible[p].clone();
            }
            visible[w][w] = true;
        }
        let mut t = Self {
            base,
            state: Vec::new(),
            parents,
            owners,
            rules,
            users,
            edits: vec![],
            by_fact: vec![vec![]; base],
            visible,
            valid_at,
        };
        for w in 0..t.parents.len() {
            t.state.push(t.snapshot(w, valid_at, 0));
        }
        t
    }

    fn fact(&self, mut world: usize, fact: usize, valid: u32, known: u32) -> bool {
        // Closest world has precedence. Transaction order breaks ties inside a world.
        loop {
            if let Some(e) = self.by_fact[fact].iter().rev().find(|e| {
                e.world == world && e.recorded <= known && e.from <= valid && valid < e.until
            }) {
                return e.present;
            }
            match self.parents[world] {
                Some(p) => world = p,
                None => return true,
            }
        }
    }

    fn snapshot(&self, w: usize, valid: u32, known: u32) -> Vec<bool> {
        let mut state = vec![true; self.base];
        let mut ancestry = vec![w];
        while let Some(p) = self.parents[*ancestry.last().unwrap()] {
            ancestry.push(p);
        }
        for ancestor in ancestry.into_iter().rev() {
            for e in &self.edits {
                if e.world == ancestor && e.recorded <= known && e.from <= valid && valid < e.until
                {
                    state[e.fact] = e.present;
                }
            }
        }
        for (i, justifications) in self.rules.iter().enumerate() {
            state.push(
                self.visible[w][self.owners[i]]
                    && justifications.iter().any(|j| j.iter().all(|&p| state[p])),
            );
        }
        state
    }

    fn apply(&mut self, e: Edit) -> Vec<(usize, usize, i8)> {
        assert!(e.fact < self.base && e.world < self.parents.len() && e.from < e.until);
        if let Some(prev) = self.edits.last()
            && e.recorded <= prev.recorded
        {
            let idx = self
                .edits
                .binary_search_by_key(&e.recorded, |edit| edit.recorded)
                .expect("out-of-order transaction with unknown timestamp");
            assert_eq!(self.edits[idx], e, "conflicting transaction replay");
            return vec![];
        }
        self.edits.push(e);
        self.by_fact[e.fact].push(e);
        let mut deltas = vec![];
        let mut queue = BinaryHeap::new();
        for w in 0..self.parents.len() {
            if !self.visible[w][e.world] {
                continue;
            }
            let present = self.fact(w, e.fact, self.valid_at, e.recorded);
            let state = &mut self.state[w];
            if state[e.fact] == present {
                continue;
            }
            state[e.fact] = present;
            deltas.push((w, e.fact, if present { 1 } else { -1 }));
            queue.extend(self.users[e.fact].iter().copied().map(Reverse));
            while let Some(Reverse(id)) = queue.pop() {
                while queue.peek() == Some(&Reverse(id)) {
                    queue.pop();
                }
                if !self.visible[w][self.owners[id]] {
                    continue;
                }
                let next = self.rules[id].iter().any(|j| j.iter().all(|&p| state[p]));
                let node = self.base + id;
                if state[node] != next {
                    state[node] = next;
                    deltas.push((w, node, if next { 1 } else { -1 }));
                    queue.extend(self.users[node].iter().copied().map(Reverse));
                }
            }
        }
        deltas
    }
}

struct Csr {
    offsets: Vec<u32>,
    targets: Vec<u32>,
    activation: Vec<f32>,
    audience: Vec<u16>,
}

fn history_activation(ages: &[f32]) -> f32 {
    ages.iter().map(|age| age.sqrt().recip()).sum::<f32>().ln()
}

impl Csr {
    fn new(mut arcs: Vec<(usize, usize)>, activation: Vec<f32>, audience: Vec<u16>) -> Self {
        arcs.sort_unstable();
        let mut offsets = vec![0; audience.len() + 1];
        for &(from, _) in &arcs {
            offsets[from + 1] += 1;
        }
        for i in 1..offsets.len() {
            offsets[i] += offsets[i - 1];
        }
        Self {
            offsets,
            targets: arcs.into_iter().map(|(_, to)| to as u32).collect(),
            activation,
            audience,
        }
    }

    fn bytes(&self) -> usize {
        size_of::<Self>()
            + 4 * (self.offsets.capacity() + self.targets.capacity() + self.activation.capacity())
            + 2 * self.audience.capacity()
    }

    fn rank(&self, state: &[bool], mask: u16, seeds: &[usize]) -> Vec<usize> {
        assert_eq!(state.len(), self.audience.len());
        let allowed: Vec<_> = state
            .iter()
            .zip(&self.audience)
            .map(|(&live, &acl)| live && acl & mask != 0)
            .collect();
        let seeds: Vec<_> = seeds.iter().copied().filter(|&s| allowed[s]).collect();
        if seeds.is_empty() {
            return vec![];
        }
        let n = allowed.len();
        let mut degree = vec![0; n];
        for i in 0..n {
            if allowed[i] {
                degree[i] = self
                    .edges(i)
                    .iter()
                    .filter(|&&d| allowed[d as usize])
                    .count();
            }
        }
        let mut rank = vec![0.; n];
        let mut next = vec![0.; n];
        for &seed in &seeds {
            rank[seed] += 1. / seeds.len() as f32;
        }
        for _ in 0..15 {
            next.fill(0.);
            let mut restart = 0.15;
            for (i, &mass) in rank.iter().enumerate() {
                if mass == 0. {
                    continue;
                }
                let moving = mass * 0.85;
                if degree[i] == 0 {
                    restart += moving;
                } else {
                    let share = moving / degree[i] as f32;
                    for &d in self.edges(i) {
                        if allowed[d as usize] {
                            next[d as usize] += share;
                        }
                    }
                }
            }
            for &seed in &seeds {
                next[seed] += restart / seeds.len() as f32;
            }
            std::mem::swap(&mut rank, &mut next);
        }
        top20(
            rank.into_iter()
                .enumerate()
                .filter(|&(_, r)| r > 0.)
                .map(|(i, r)| (i, r * self.activation[i].exp())),
        )
    }

    fn edges(&self, node: usize) -> &[u32] {
        &self.targets[self.offsets[node] as usize..self.offsets[node + 1] as usize]
    }
}

fn reachable(graph: &Csr, live: &[bool], mask: u16, seeds: &[usize]) -> Vec<bool> {
    let permitted = |id: usize| live[id] && graph.audience[id] & mask != 0;
    let mut reached = vec![false; live.len()];
    let mut queue = std::collections::VecDeque::new();
    for &seed in seeds {
        if permitted(seed) && !reached[seed] {
            reached[seed] = true;
            queue.push_back((seed, 0));
        }
    }
    while let Some((id, depth)) = queue.pop_front() {
        if depth == 15 {
            continue;
        }
        for &dst in graph.edges(id) {
            let dst = dst as usize;
            if !reached[dst] && permitted(dst) {
                reached[dst] = true;
                queue.push_back((dst, depth + 1));
            }
        }
    }
    reached
}

fn top20(scored: impl Iterator<Item = (usize, f32)>) -> Vec<usize> {
    let mut scored: Vec<_> = scored.collect();
    let best = |a: &(usize, f32), b: &(usize, f32)| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0));
    if scored.len() > 20 {
        scored.select_nth_unstable_by(20, best);
        scored.truncate(20);
    }
    scored.sort_unstable_by(best);
    scored.into_iter().map(|(i, _)| i).collect()
}

fn flat(graph: &Csr, present: &[bool], seeds: &[usize]) -> Vec<usize> {
    // Deliberately unscoped LWW baseline: exact seed match + recency, no dependency graph.
    top20(
        present
            .iter()
            .enumerate()
            .filter(|&(_, &live)| live)
            .map(|(i, _)| (i, 10. * f32::from(seeds.contains(&i)) + graph.activation[i])),
    )
}

pub(crate) fn bench(rng: &mut Rng) {
    const BASE: usize = 30_000;
    const DERIVED: usize = 2_000;
    const N: usize = BASE + DERIVED;
    const WORLDS: usize = 200;
    const HOT: usize = 256;
    const QUERIES: usize = 500;
    const PROBES: usize = 120;
    const STRIDE: usize = 32;
    let parents = (0..WORLDS)
        .map(|w| (w > 0).then(|| (w - 1) / 3))
        .collect::<Vec<_>>();
    let owners = (0..DERIVED).map(|i| i / 10).collect::<Vec<_>>();
    // Three isolated tenant subtrees and shared synthetic root assumptions.
    let mut tenants = vec![0; WORLDS];
    for w in 1..WORLDS {
        let p = parents[w].unwrap();
        tenants[w] = if p == 0 { w - 1 } else { tenants[p] };
    }
    let mut audience: Vec<u16> = (0..N)
        .map(|id| {
            let tenant = if id >= BASE {
                tenants[owners[id - BASE]]
            } else {
                id % 3
            };
            ((rng.pick(7) + 1) << (3 * tenant)) as u16
        })
        .collect();
    // Shared fixtures: a root assertion can feed independent tenant-derived nodes.
    // Restricted-by-role assumptions still exist in every tenant.
    for bits in &mut audience[..HOT] {
        let grant = 1 + rng.pick(7) as u16;
        *bits = grant | (grant << 3) | (grant << 6);
    }
    for bits in &mut audience[BASE..BASE + 10] {
        let grant = 1 + rng.pick(7) as u16;
        *bits = grant | (grant << 3) | (grant << 6);
    }
    let mut arcs = vec![];
    // Held-out two-hop objectives: each query has 8 targets. Restricted transit is
    // tested separately; this fixture asks how much a flat ranker loses without links.
    for i in 0..PROBES {
        let seed = HOT + i * STRIDE;
        let mask = 1 << (i % 9);
        audience[seed..seed + STRIDE].fill(mask);
        for k in 0..8 {
            arcs.extend([(seed, seed + 1 + k), (seed + 1 + k, seed + 9 + k)]);
        }
        // lures: an unauthorized bridge to otherwise authorized targets.
        audience[seed + 17] = 1 << ((i + 3) % 9);
        arcs.push((seed, seed + 17));
        for k in 18..32 {
            arcs.push((seed + 17, seed + k));
        }
    }
    let mut rules = vec![];
    for i in 0..DERIVED {
        let w = owners[i];
        let mut primary = vec![(w + i % 10) % HOT];
        if i % 10 > 0 {
            primary.push(BASE + i - 1);
        } else if let Some(p) = parents[w] {
            primary.push(BASE + p * 10 + 9);
        }
        let mut support = vec![primary];
        if i % 10 == 4 {
            support.push(vec![(w + 57) % HOT]);
        }
        // Conservative noninterference: permission to read the derived node implies
        // permission to read *all* potential premises (not just one chosen witness).
        for &p in support.iter().flatten() {
            audience[BASE + i] &= audience[p];
            arcs.push((p, BASE + i));
        }
        rules.push(support);
    }
    // Background edges cross tenant boundaries as well as within a tenant. The
    // two-hop recall probes are separate from this arbitrary background.
    let background = HOT + STRIDE * PROBES;
    let mut unique = std::collections::HashSet::with_capacity(100_000);
    while arcs.len() < 100_000 {
        let n = BASE - background;
        let src = background + rng.pick(n);
        let mut dst = background + rng.pick(n);
        if rng.pick(5) != 0 {
            dst = background + (dst - background) / 3 * 3 + (src - background) % 3;
        }
        if dst < BASE && src != dst && unique.insert((src, dst)) {
            arcs.push((src, dst));
        }
    }
    drop(unique);
    let activation = (0..N)
        .map(|_| history_activation(&[1. + rng.pick(80) as f32, 90. + rng.pick(700) as f32]))
        .collect();
    let graph = Csr::new(arcs, activation, audience);
    let mut truth = Truth::new(BASE, parents, rules, owners, 100);
    let mut b0 = vec![true; N];
    let mut replay = truth.state.clone();
    let mut cascade = vec![];
    let mut changed_cascade = vec![];
    let mut ppr = vec![];
    let mut scans = vec![];
    let (mut leakage, mut baseline_leakage, mut acl, mut baseline_acl) = (0, 0, 0, 0);
    let (mut returned, mut additions, mut removals) = (0, 0, 0);
    rss("at-scale");
    for step in 0..QUERIES {
        // Exercise both global retractions and branch-local corrections; query a
        // descendant visible to the affected assumption, sometimes independent of it.
        let w = rng.pick(WORLDS);
        let world = if step % 3 == 0 { w } else { 0 };
        let fact = (w + rng.pick(10)) % HOT;
        let edit = Edit {
            world,
            fact,
            from: 50 + rng.pick(48) as u32,
            until: 150 + rng.pick(50) as u32,
            recorded: (step + 1) as u32,
            present: step % 5 == 4,
        };
        let start = Instant::now();
        let diff = truth.apply(edit);
        let elapsed = ns(start.elapsed());
        cascade.push(elapsed);
        if diff.iter().any(|&(_, id, _)| id >= BASE) {
            changed_cascade.push(elapsed);
        }
        additions += diff.iter().filter(|&&(_, _, weight)| weight == 1).count();
        removals += diff.iter().filter(|&&(_, _, weight)| weight == -1).count();
        // A consumer applies only the signed ledger; check every world against
        // a fresh historical reconstruction after every transaction.
        for &(dw, id, weight) in &diff {
            assert_eq!(weight, if replay[dw][id] { -1 } else { 1 });
            replay[dw][id] = weight == 1;
        }
        let oracle = truth.snapshot(w, 100, edit.recorded);
        for (v, replayed) in replay.iter().enumerate() {
            let snapshot = truth.snapshot(v, 100, edit.recorded);
            assert_eq!(*replayed, snapshot);
            assert_eq!(truth.state[v], snapshot);
        }
        b0[fact] = edit.present;
        let role = 1 << (3 * tenants[w] + step % 3);
        let mut seeds = vec![BASE + 10 * w + rng.pick(10), HOT + STRIDE * (step % PROBES)];
        while seeds.len() < 5 {
            let id = background + rng.pick(BASE - background);
            if graph.audience[id] & role != 0 {
                seeds.push(id);
            }
        }
        let start = Instant::now();
        let ranked = graph.rank(&truth.state[w], role, &seeds);
        ppr.push(ns(start.elapsed()));
        let start = Instant::now();
        let baseline = flat(&graph, &b0, &seeds);
        scans.push(ns(start.elapsed()));
        let reached = reachable(&graph, &oracle, role, &seeds);
        assert!(ranked.iter().all(|&id| reached[id]));
        let stale =
            |id: usize| id >= BASE && truth.visible[w][truth.owners[id - BASE]] && !oracle[id];
        leakage += usize::from(ranked.iter().copied().any(stale));
        baseline_leakage += usize::from(baseline.iter().copied().any(stale));
        let denied = |id: usize| {
            graph.audience[id] & role == 0
                || (id >= BASE && !truth.visible[w][truth.owners[id - BASE]])
        };
        acl += ranked.iter().copied().filter(|&id| denied(id)).count();
        baseline_acl += baseline.iter().copied().filter(|&id| denied(id)).count();
        returned += ranked.len();
    }
    let mut recall = [0; 2];
    let mut lure_hits = 0;
    for i in 0..PROBES {
        let seed = HOT + i * STRIDE;
        let got = graph.rank(&truth.state[0], 1 << (i % 9), &[seed]);
        let scan = flat(&graph, &b0, &[seed]);
        let target = |id: usize| (seed + 9..seed + 17).contains(&id);
        recall[0] += got.iter().copied().filter(|&id| target(id)).count();
        recall[1] += scan.iter().copied().filter(|&id| target(id)).count();
        lure_hits += got
            .iter()
            .copied()
            .filter(|&id| (seed + 17..seed + STRIDE).contains(&id))
            .count();
    }
    let live_bytes = truth
        .state
        .iter()
        .map(|s| s.capacity() * size_of::<bool>())
        .sum::<usize>();
    println!(
        "base={BASE} derived={DERIVED} worlds={WORLDS} edges={} edits={QUERIES} candidates_returned={returned}",
        graph.targets.len()
    );
    println!(
        "stale_queries candidate={leakage}/{QUERIES} baseline={baseline_leakage}/{QUERIES}; acl_denied_nodes candidate={acl} baseline={baseline_acl}; forbidden_transit_results={lure_hits}/{PROBES}"
    );
    println!(
        "recall@20 candidate={}/{} baseline={}/{}; Z-set +1={additions} -1={removals}",
        recall[0],
        PROBES * 8,
        recall[1],
        PROBES * 8
    );
    distribution("cascade_all_ns", &mut cascade);
    distribution("cascade_derived_change_ns", &mut changed_cascade);
    let ppr = distribution("ppr_with_actr_ns", &mut ppr);
    distribution("flat_scan_ns", &mut scans);
    println!(
        "csr_bytes={} world_snapshot_buffer_bytes={live_bytes}",
        graph.bytes()
    );
    println!(
        "F1 gates: stale={} ACL={} multi_hop_improves={} ppr_p95_lt_10ms={} csr_lt_50MB={}",
        leakage == 0,
        acl == 0 && lure_hits == 0,
        recall[0] > recall[1],
        ppr[1] < 10_000_000,
        graph.bytes() < 50_000_000
    );
    assert_eq!((leakage, acl, lure_hits), (0, 0, 0));
    assert!(baseline_leakage > 0 && recall[0] > recall[1] && additions > 0 && removals > 0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retroactive_correction_branch_override_and_two_supports() {
        let mut t = Truth::new(
            2,
            vec![None, Some(0), Some(0)],
            vec![vec![vec![0], vec![1]], vec![vec![2]]],
            vec![0, 1],
            42,
        );
        let edit = |world, fact, recorded, present| Edit {
            world,
            fact,
            from: 30,
            until: 50,
            recorded,
            present,
        };
        assert_eq!(
            t.apply(edit(0, 0, 1, false)),
            vec![(0, 0, -1), (1, 0, -1), (2, 0, -1)]
        );
        t.apply(edit(1, 0, 2, true));
        assert_eq!(
            t.apply(edit(0, 1, 3, false)),
            vec![(0, 1, -1), (0, 2, -1), (1, 1, -1), (2, 1, -1), (2, 2, -1)]
        );
        assert!(t.snapshot(2, 29, 3)[2]);
        assert!(t.snapshot(2, 50, 3)[2]);
        assert!(t.snapshot(2, 42, 2)[2]);
        assert!(!t.snapshot(2, 42, 3)[2]);
        assert!(t.apply(edit(0, 0, 1, false)).is_empty());
        assert!(t.state[1][3]);
        assert!(!t.state[2][3]);
        let mut amendment = edit(0, 0, 4, true);
        amendment.from = 40;
        assert!(t.apply(amendment).contains(&(2, 2, 1)));
        assert!(!t.snapshot(2, 39, 4)[2]);
    }

    #[test]
    fn cannot_transit_denied_or_inactive_nodes_even_to_readable_targets() {
        let graph = Csr::new(
            vec![(0, 1), (1, 3), (0, 2), (2, 4)],
            vec![0.; 5],
            vec![3, 2, 3, 3, 3],
        );
        assert_eq!(
            graph.rank(&[true, true, false, true, true], 1, &[0, 1]),
            vec![0]
        );
        assert!(graph.rank(&[true; 5], 1, &[1]).is_empty());
        assert!(graph.rank(&[true; 5], 2, &[0]).contains(&3));
    }
}

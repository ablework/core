//! Pure-Rust Cooper–Harvey–Kennedy (2001) iterative dominator tree and
//! Tarjan natural-loop analyzer for state-machine CFG structuring.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Compact indexed dominator tree over an arbitrary ordered node key `K`.
pub(crate) struct DomTree<K: Ord + Clone> {
    keys: Vec<K>,
    index: BTreeMap<K, usize>,
    preds: Vec<Vec<usize>>,
    succs: Vec<Vec<usize>>,
    /// Reverse-postorder position per node (`usize::MAX` if unreachable).
    rpo_pos: Vec<usize>,
    /// Immediate dominator per node (root dominates itself).
    idom: Vec<usize>,
}

impl<K: Ord + Clone> DomTree<K> {
    /// Builds a dominator tree rooted at `entry` from an adjacency callback.
    pub(crate) fn build<F>(entry: &K, mut get_succs: F) -> Self
    where
        F: FnMut(&K) -> Vec<K>,
    {
        // 1. Discover reachable nodes and compute postorder via iterative DFS.
        let mut keys: Vec<K> = Vec::new();
        let mut index: BTreeMap<K, usize> = BTreeMap::new();
        let mut succs: Vec<Vec<usize>> = Vec::new();

        let intern = |k: &K,
                      keys: &mut Vec<K>,
                      index: &mut BTreeMap<K, usize>,
                      succs: &mut Vec<Vec<usize>>|
         -> usize {
            if let Some(&id) = index.get(k) {
                id
            } else {
                let id = keys.len();
                keys.push(k.clone());
                index.insert(k.clone(), id);
                succs.push(Vec::new());
                id
            }
        };

        let root = intern(entry, &mut keys, &mut index, &mut succs);
        let mut visited: BTreeSet<usize> = BTreeSet::new();
        let mut postorder: Vec<usize> = Vec::new();
        let mut dfs: Vec<(usize, usize)> = vec![(root, 0)];
        visited.insert(root);

        // Lazily populate successors on first visit.
        let mut expanded: BTreeSet<usize> = BTreeSet::new();
        while let Some((u, next_idx)) = dfs.last_mut() {
            let u_id = *u;
            if expanded.insert(u_id) {
                let k = keys[u_id].clone();
                let mut edges = Vec::new();
                for s in get_succs(&k) {
                    let sid = intern(&s, &mut keys, &mut index, &mut succs);
                    if !edges.contains(&sid) {
                        edges.push(sid);
                    }
                }
                succs[u_id] = edges;
            }
            if *next_idx < succs[u_id].len() {
                let v = succs[u_id][*next_idx];
                *next_idx += 1;
                if visited.insert(v) {
                    dfs.push((v, 0));
                }
            } else {
                dfs.pop();
                postorder.push(u_id);
            }
        }

        let n = keys.len();
        let mut preds = vec![Vec::new(); n];
        for (u, edges) in succs.iter().enumerate() {
            for &v in edges {
                preds[v].push(u);
            }
        }

        // 2. Reverse postorder numbering.
        let mut rpo = postorder;
        rpo.reverse();
        let mut rpo_pos = vec![usize::MAX; n];
        for (pos, &node) in rpo.iter().enumerate() {
            rpo_pos[node] = pos;
        }

        // 3. Cooper–Harvey–Kennedy iterative dominator algorithm.
        const UNDEF: usize = usize::MAX;
        let mut idom = vec![UNDEF; n];
        idom[root] = root;

        let intersect =
            |mut b1: usize, mut b2: usize, idom: &[usize], rpo_pos: &[usize]| -> usize {
                while b1 != b2 {
                    while rpo_pos[b1] > rpo_pos[b2] {
                        b1 = idom[b1];
                    }
                    while rpo_pos[b2] > rpo_pos[b1] {
                        b2 = idom[b2];
                    }
                }
                b1
            };

        let mut changed = true;
        while changed {
            changed = false;
            for &b in rpo.iter().skip(1) {
                let mut new_idom = UNDEF;
                for &p in &preds[b] {
                    if idom[p] != UNDEF {
                        new_idom = if new_idom == UNDEF {
                            p
                        } else {
                            intersect(p, new_idom, &idom, &rpo_pos)
                        };
                    }
                }
                if new_idom != UNDEF && idom[b] != new_idom {
                    idom[b] = new_idom;
                    changed = true;
                }
            }
        }

        Self {
            keys,
            index,
            preds,
            succs,
            rpo_pos,
            idom,
        }
    }

    /// True if node `a` dominates node `b` (`a dom b`).
    pub(crate) fn dominates(&self, a: &K, b: &K) -> bool {
        let (Some(&ia), Some(&ib)) = (self.index.get(a), self.index.get(b)) else {
            return false;
        };
        if self.rpo_pos[ia] == usize::MAX || self.rpo_pos[ib] == usize::MAX {
            return false;
        }
        let mut cur = ib;
        while cur != ia {
            let parent = self.idom[cur];
            if parent == cur || parent == usize::MAX {
                return false;
            }
            cur = parent;
        }
        true
    }

    /// If `header` is the target of one or more dominator back-edges `t -> header`
    /// (`header dom t`), returns the natural loop body (all nodes reaching any
    /// back-edge tail `t` without crossing `header`) and all exit targets leaving
    /// that body.
    pub(crate) fn natural_loop(&self, header: &K) -> Option<(BTreeSet<K>, BTreeSet<K>)> {
        let &h = self.index.get(header)?;
        let tails: Vec<usize> = self.preds[h]
            .iter()
            .copied()
            .filter(|&p| self.dominates(header, &self.keys[p]))
            .collect();
        if tails.is_empty() {
            return None;
        }
        let mut body_ids: BTreeSet<usize> = BTreeSet::new();
        body_ids.insert(h);
        let mut work = VecDeque::new();
        for t in tails {
            if body_ids.insert(t) {
                work.push_back(t);
            }
        }
        while let Some(cur) = work.pop_front() {
            for &p in &self.preds[cur] {
                if body_ids.insert(p) {
                    work.push_back(p);
                }
            }
        }
        let mut exits = BTreeSet::new();
        for &u in &body_ids {
            for &v in &self.succs[u] {
                if !body_ids.contains(&v) {
                    exits.insert(self.keys[v].clone());
                }
            }
        }
        let body_keys = body_ids
            .into_iter()
            .map(|id| self.keys[id].clone())
            .collect();
        Some((body_keys, exits))
    }

    /// Immediate dominator of `node` (returns `None` for the root or unreachable nodes).
    pub(crate) fn immediate_dominator(&self, node: &K) -> Option<K> {
        let &id = self.index.get(node)?;
        let parent = self.idom[id];
        if parent == usize::MAX || parent == id {
            None
        } else {
            Some(self.keys[parent].clone())
        }
    }

    /// Reachable nodes ordered by reverse postorder (RPO).
    pub(crate) fn rpo_order(&self) -> Vec<K> {
        let mut items: Vec<(usize, K)> = self
            .keys
            .iter()
            .enumerate()
            .filter_map(|(id, k)| {
                let pos = self.rpo_pos[id];
                (pos != usize::MAX).then_some((pos, k.clone()))
            })
            .collect();
        items.sort_unstable_by_key(|(pos, _)| *pos);
        items.into_iter().map(|(_, k)| k).collect()
    }

    /// Returns immediate dominator-tree children of `node`, sorted by RPO.
    pub(crate) fn dom_children(&self, node: &K) -> Vec<K> {
        let Some(&pid) = self.index.get(node) else {
            return Vec::new();
        };
        let mut children: Vec<(usize, K)> = (0..self.keys.len())
            .filter(|&id| id != pid && self.idom[id] == pid && self.rpo_pos[id] != usize::MAX)
            .map(|id| (self.rpo_pos[id], self.keys[id].clone()))
            .collect();
        children.sort_unstable_by_key(|(pos, _)| *pos);
        children.into_iter().map(|(_, k)| k).collect()
    }

    /// Returns predecessor keys of `node`.
    pub(crate) fn preds(&self, node: &K) -> Vec<K> {
        let Some(&id) = self.index.get(node) else {
            return Vec::new();
        };
        self.preds[id]
            .iter()
            .map(|&p| self.keys[p].clone())
            .collect()
    }

    /// True if `node` is the header of a natural loop (`node dom p` for some predecessor `p`).
    pub(crate) fn is_loop_header(&self, node: &K) -> bool {
        let Some(&h) = self.index.get(node) else {
            return false;
        };
        self.preds[h]
            .iter()
            .any(|&p| self.dominates(node, &self.keys[p]))
    }

    /// True if `node` has >= 2 forward (non-back-edge) predecessors.
    pub(crate) fn is_merge_node(&self, node: &K) -> bool {
        let Some(&n) = self.index.get(node) else {
            return false;
        };
        let fwd_count = self.preds[n]
            .iter()
            .filter(|&&p| !self.dominates(node, &self.keys[p]))
            .count();
        fwd_count >= 2
    }
}

/// Computes strongly connected components using Tarjan's algorithm.
/// Components are returned in reverse topological order.
pub(crate) fn tarjan_sccs<K: Ord + Clone, F: FnMut(&K) -> Vec<K>>(
    nodes: &[K],
    mut get_succs: F,
) -> Vec<Vec<K>> {
    struct State<'a, K: Ord + Clone> {
        adj: Vec<Vec<usize>>,
        idx_counter: usize,
        indices: Vec<usize>,
        lowlink: Vec<usize>,
        on_stack: Vec<bool>,
        stack: Vec<usize>,
        keys: &'a [K],
        sccs: Vec<Vec<K>>,
    }

    fn strongconnect<K: Ord + Clone>(v: usize, st: &mut State<'_, K>) {
        st.indices[v] = st.idx_counter;
        st.lowlink[v] = st.idx_counter;
        st.idx_counter += 1;
        st.stack.push(v);
        st.on_stack[v] = true;

        let neighbors = st.adj[v].clone();
        for w in neighbors {
            if st.indices[w] == usize::MAX {
                strongconnect(w, st);
                st.lowlink[v] = st.lowlink[v].min(st.lowlink[w]);
            } else if st.on_stack[w] {
                st.lowlink[v] = st.lowlink[v].min(st.indices[w]);
            }
        }

        if st.lowlink[v] == st.indices[v] {
            let mut comp = Vec::new();
            while let Some(w) = st.stack.pop() {
                st.on_stack[w] = false;
                comp.push(st.keys[w].clone());
                if w == v {
                    break;
                }
            }
            st.sccs.push(comp);
        }
    }

    let n = nodes.len();
    let mut index = BTreeMap::new();
    for (i, k) in nodes.iter().enumerate() {
        index.insert(k.clone(), i);
    }
    let mut adj = vec![Vec::new(); n];
    for (i, k) in nodes.iter().enumerate() {
        for s in get_succs(k) {
            if let Some(&sid) = index.get(&s) {
                adj[i].push(sid);
            }
        }
    }

    let mut st = State {
        adj,
        idx_counter: 0,
        indices: vec![usize::MAX; n],
        lowlink: vec![usize::MAX; n],
        on_stack: vec![false; n],
        stack: Vec::new(),
        keys: nodes,
        sccs: Vec::new(),
    };
    for v in 0..n {
        if st.indices[v] == usize::MAX {
            strongconnect(v, &mut st);
        }
    }
    st.sccs
}

/// Post-dominator tree built by running Cooper–Harvey–Kennedy on the reversed CFG
/// rooted at a synthetic virtual exit node (`None`), giving exact `O(1)`
/// immediate post-dominator (`ipdom`) merge points for `if`/`else` structuring.
pub(crate) struct PostDomTree<K: Ord + Clone> {
    dom: DomTree<Option<K>>,
}

impl<K: Ord + Clone> PostDomTree<K> {
    pub(crate) fn build<F>(nodes: &[K], mut get_succs: F) -> Self
    where
        F: FnMut(&K) -> Vec<K>,
    {
        let mut rev: BTreeMap<Option<K>, Vec<Option<K>>> = BTreeMap::new();
        rev.insert(None, Vec::new());
        for u in nodes {
            let succs = get_succs(u);
            if succs.is_empty() {
                rev.entry(None).or_default().push(Some(u.clone()));
            } else {
                for v in succs {
                    rev.entry(Some(v)).or_default().push(Some(u.clone()));
                }
            }
        }
        let dom = DomTree::build(&None, |k| rev.get(k).cloned().unwrap_or_default());
        Self { dom }
    }

    /// Returns the immediate post-dominator (`ipdom`) of `node`, or `None` if
    /// `node` is immediately post-dominated by the virtual exit.
    pub(crate) fn immediate_post_dominator(&self, node: &K) -> Option<K> {
        self.dom.immediate_dominator(&Some(node.clone())).flatten()
    }
}

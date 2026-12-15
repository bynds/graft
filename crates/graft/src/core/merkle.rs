//! The binary Merkle tree behind commit hashes and inclusion proofs.
//!
//! The tree has exactly the shape `rs_merkle` 1.5 gives it, so every root and
//! proof is bit-identical to the ones existing commits were made with:
//!
//! - an internal node is `blake3(left || right)`;
//! - the unpaired last node of a layer with an odd width is promoted to the
//!   next layer unchanged;
//! - a tree of one leaf has that leaf as its root, and an empty tree has no
//!   root (callers bind a sentinel in its place).
//!
//! A multiproof lists its helper hashes layer by layer from the leaves up, and
//! within a layer in increasing node index. A known node needs a helper when
//! its sibling exists and is not known itself.
//!
//! The root is reduced in place over the leaf vector: linear time, 32 bytes
//! per leaf and no allocation per hash. Proof generation and verification
//! walk only the known nodes of each layer, so they cost `O(k log n)` for `k`
//! proven leaves of `n`.

/// A node of the tree.
pub type Node = [u8; 32];

/// The size in bytes of one node, and of one helper hash in a proof.
pub const NODE_SIZE: usize = 32;

/// Hashes two sibling nodes into their parent.
#[inline]
fn parent(left: &Node, right: &Node) -> Node {
    let mut preimage = [0u8; 2 * NODE_SIZE];
    preimage[..NODE_SIZE].copy_from_slice(left);
    preimage[NODE_SIZE..].copy_from_slice(right);
    blake3::hash(&preimage).into()
}

/// Replaces the first `width.div_ceil(2)` entries of `layer` with the parents
/// of its first `width` entries and returns the new width.
#[inline]
fn reduce_layer(layer: &mut [Node], width: usize) -> usize {
    let pairs = width / 2;
    for i in 0..pairs {
        // Writes at `i` never overtake the reads at `2i` and `2i + 1`.
        layer[i] = parent(&layer[2 * i], &layer[2 * i + 1]);
    }
    if !width.is_multiple_of(2) {
        layer[pairs] = layer[width - 1];
    }
    width.div_ceil(2)
}

/// Computes the root over `leaves`, reusing the vector as scratch space.
/// Returns `None` for an empty tree.
pub fn root_in_place(mut leaves: Vec<Node>) -> Option<Node> {
    let mut width = leaves.len();
    if width == 0 {
        return None;
    }
    while width > 1 {
        width = reduce_layer(&mut leaves, width);
    }
    Some(leaves[0])
}

/// Computes the root over `leaves`. Returns `None` for an empty tree.
pub fn root(leaves: &[Node]) -> Option<Node> {
    root_in_place(leaves.to_vec())
}

/// Every layer of a tree, from the leaves up to the root, for proof generation.
pub struct Tree {
    /// `layers[0]` are the leaves and the last layer holds only the root.
    /// Empty for an empty tree.
    layers: Vec<Vec<Node>>,
}

impl Tree {
    /// Builds the tree. Keeps about twice the leaves' size.
    pub fn new(leaves: Vec<Node>) -> Self {
        let mut layers = Vec::new();
        if !leaves.is_empty() {
            layers.push(leaves);
            while let Some(last) = layers.last()
                && last.len() > 1
            {
                let mut next = last.clone();
                let width = reduce_layer(&mut next, last.len());
                next.truncate(width);
                next.shrink_to_fit();
                layers.push(next);
            }
        }
        Self { layers }
    }

    /// The number of leaves.
    pub fn len(&self) -> usize {
        self.layers.first().map_or(0, Vec::len)
    }

    /// True if the tree has no leaves.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The root, or `None` for an empty tree.
    pub fn root(&self) -> Option<Node> {
        self.layers.last().map(|layer| layer[0])
    }

    /// The helper hashes of a multiproof for `positions`, concatenated.
    ///
    /// `positions` must be strictly increasing and below `len()`.
    pub fn proof(&self, positions: &[usize]) -> Vec<u8> {
        debug_assert!(positions.is_sorted_by(|a, b| a < b));
        debug_assert!(positions.last().is_none_or(|&p| p < self.len()));
        let mut helpers = Vec::new();
        let mut known = positions.to_vec();
        for layer in &self.layers {
            let width = layer.len();
            if width <= 1 {
                break;
            }
            let (mut read, mut write) = (0, 0);
            while read < known.len() {
                let node = known[read];
                let sibling = node ^ 1;
                if node.is_multiple_of(2) && known.get(read + 1) == Some(&sibling) {
                    read += 2;
                } else {
                    if sibling < width {
                        helpers.extend_from_slice(&layer[sibling]);
                    }
                    read += 1;
                }
                known[write] = node / 2;
                write += 1;
            }
            known.truncate(write);
        }
        helpers
    }
}

/// Reconstructs the root of a tree of `total_leaves` leaves from a multiproof.
///
/// `proven` pairs each proven leaf position with its node, in strictly
/// increasing position order, every position below `total_leaves`. `helpers`
/// are the concatenated helper hashes. Returns `None` if the helpers are too
/// few, too many, or not a whole number of hashes.
pub fn proof_root(
    total_leaves: usize,
    mut proven: Vec<(usize, Node)>,
    helpers: &[u8],
) -> Option<Node> {
    if proven.is_empty()
        || !proven.is_sorted_by(|a, b| a.0 < b.0)
        || proven.last().is_some_and(|(p, _)| *p >= total_leaves)
    {
        return None;
    }
    let (helpers, rest) = helpers.as_chunks::<NODE_SIZE>();
    if !rest.is_empty() {
        return None;
    }
    let mut helpers = helpers.iter();
    let mut width = total_leaves;
    while width > 1 {
        let (mut read, mut write) = (0, 0);
        while read < proven.len() {
            let (node, hash) = proven[read];
            let sibling = node ^ 1;
            let up = if node.is_multiple_of(2)
                && let Some((_, right)) = proven.get(read + 1).filter(|(p, _)| *p == sibling)
            {
                read += 2;
                parent(&hash, right)
            } else {
                read += 1;
                if sibling >= width {
                    hash
                } else if node.is_multiple_of(2) {
                    parent(&hash, helpers.next()?)
                } else {
                    parent(helpers.next()?, &hash)
                }
            };
            proven[write] = (node / 2, up);
            write += 1;
        }
        proven.truncate(write);
        width = width.div_ceil(2);
    }
    if helpers.next().is_some() {
        return None;
    }
    Some(proven[0].1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::commit_hash::rs_merkle_reference as reference;

    /// Raw-node check against `rs_merkle`, including the empty tree, which
    /// the commit-level differential test cannot build a proof for.
    #[test]
    fn raw_nodes_match_rs_merkle() {
        let mut state = 0x00DD_BA11_u64;
        let mut next = move || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            state >> 33
        };
        for n in 0..=300usize {
            let leaves: Vec<Node> = (0..n)
                .map(|i| blake3::hash(&(i as u64 ^ next()).to_le_bytes()).into())
                .collect();
            let expected = reference::root(&leaves);
            assert_eq!(root(&leaves), expected, "n={n}");
            assert_eq!(root_in_place(leaves.clone()), expected, "n={n}");
            let tree = Tree::new(leaves.clone());
            assert_eq!(tree.root(), expected, "n={n}");
            assert_eq!(tree.len(), n);
            if n == 0 {
                continue;
            }
            for round in 0..6 {
                let density = 1 + round as u64;
                let mut positions: Vec<usize> = (0..n).filter(|_| next() % 8 < density).collect();
                if positions.is_empty() {
                    positions.push(next() as usize % n);
                }
                let helpers = tree.proof(&positions);
                assert_eq!(helpers, reference::proof(&leaves, &positions), "n={n}");
                let proven: Vec<(usize, Node)> =
                    positions.iter().map(|&p| (p, leaves[p])).collect();
                let nodes: Vec<Node> = proven.iter().map(|(_, h)| *h).collect();
                assert_eq!(
                    proof_root(n, proven.clone(), &helpers),
                    reference::verify_root(&helpers, &positions, &nodes, n),
                    "n={n} positions={positions:?}"
                );
                assert_eq!(proof_root(n, proven.clone(), &helpers), expected);

                // Helpers that are short, long or ragged never give a root.
                if !helpers.is_empty() {
                    let short = &helpers[..helpers.len() - NODE_SIZE];
                    assert_eq!(proof_root(n, proven.clone(), short), None);
                    assert_eq!(proof_root(n, proven.clone(), &helpers[1..]), None);
                }
                let mut long = helpers.clone();
                long.extend_from_slice(&[0; NODE_SIZE]);
                assert_eq!(proof_root(n, proven, &long), None);
            }
        }
        // Malformed proven sets are refused rather than misread.
        let leaf = [7; 32];
        assert_eq!(proof_root(2, vec![], &[]), None);
        assert_eq!(proof_root(2, vec![(2, leaf)], &[]), None);
        assert_eq!(proof_root(2, vec![(1, leaf), (0, leaf)], &[]), None);
        assert_eq!(proof_root(2, vec![(0, leaf), (0, leaf)], &[]), None);
        assert_eq!(proof_root(1, vec![(0, leaf)], &[]), Some(leaf));
    }
}

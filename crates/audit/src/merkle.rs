//! Merkle tree for audit log inclusion proofs.
//!
//! This module provides a Merkle tree implementation for generating and
//! verifying inclusion proofs of events in the audit log. The tree is built
//! incrementally as events are appended, allowing efficient generation of
//! inclusion proofs without reading the entire log.
//!
//! The tree uses a binary Merkle tree with SHA-256 hashes. Leaf nodes are
//! event hashes, and internal nodes are hashes of their children. Inclusion
//! proofs consist of the sibling hashes along the path from the leaf to the
//! root.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;

/// Compute an RFC 6962 domain-separated leaf hash: `SHA256(0x00 || data)`.
fn hash_leaf(data: &str) -> MerkleHash {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(data.as_bytes());
    MerkleHash(hex::encode(h.finalize()))
}

/// Compute an RFC 6962 domain-separated internal node hash:
/// `SHA256(0x01 || left_bytes || right_bytes)`.
/// Returns `None` if either child is not a valid 32-byte (64-hex-char) hash.
fn hash_internal(left: &MerkleHash, right: &MerkleHash) -> Option<MerkleHash> {
    let left_bytes = hex::decode(&left.0).ok()?;
    let right_bytes = hex::decode(&right.0).ok()?;
    if left_bytes.len() != 32 || right_bytes.len() != 32 {
        return None;
    }
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(&left_bytes);
    h.update(&right_bytes);
    Some(MerkleHash(hex::encode(h.finalize())))
}

/// A Merkle tree node hash (SHA-256).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleHash(pub String);

impl MerkleHash {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self(hex::encode(bytes))
    }

    pub fn as_bytes(&self) -> Result<Vec<u8>, anyhow::Error> {
        hex::decode(&self.0).map_err(|e| anyhow::anyhow!("invalid hex: {}", e))
    }
}

impl fmt::Display for MerkleHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// A Merkle tree for audit log events.
///
/// The tree is built incrementally as events are appended. Each event's hash
/// becomes a leaf node, and internal nodes are computed as SHA-256 hashes of
/// their children's concatenated hashes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MerkleTree {
    /// Leaf hashes (event hashes) in order.
    leaves: Vec<MerkleHash>,
    /// Internal nodes, level by level (bottom-up).
    /// levels[0] = leaf hashes, levels[1] = parent hashes, etc.
    levels: Vec<Vec<MerkleHash>>,
    /// Root hash.
    root: Option<MerkleHash>,
}

impl Default for MerkleTree {
    fn default() -> Self {
        Self::new()
    }
}

impl MerkleTree {
    /// Create a new empty Merkle tree.
    pub fn new() -> Self {
        Self {
            leaves: Vec::new(),
            levels: Vec::new(),
            root: None,
        }
    }

    /// Get the current root hash, if any.
    pub fn root(&self) -> Option<&MerkleHash> {
        self.root.as_ref()
    }

    /// Get the number of leaves in the tree.
    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    /// Check if the tree is empty.
    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// Build a Merkle tree from an iterator of event hashes in O(N) time.
    pub fn from_leaves(event_hashes: impl IntoIterator<Item = String>) -> Self {
        let mut tree = Self::new();
        tree.leaves
            .extend(event_hashes.into_iter().map(|h| hash_leaf(&h)));
        tree.rebuild();
        tree
    }

    /// Append an event hash to the tree and update the Merkle root.
    ///
    /// Returns the index of the new leaf (0-based).
    pub fn append(&mut self, event_hash: &str) -> usize {
        let leaf_hash = hash_leaf(event_hash);
        let index = self.leaves.len();
        self.leaves.push(leaf_hash);

        // Rebuild the tree from the leaves up
        self.rebuild();

        index
    }

    /// Rebuild the entire Merkle tree from the leaves.
    fn rebuild(&mut self) {
        if self.leaves.is_empty() {
            self.levels.clear();
            self.root = None;
            return;
        }

        // Level 0: leaf hashes
        let mut current_level: Vec<MerkleHash> = self.leaves.clone();
        self.levels.clear();
        self.levels.push(current_level.clone());

        // Build upper levels
        while current_level.len() > 1 {
            let mut next_level = Vec::with_capacity(current_level.len().div_ceil(2));
            for chunk in current_level.chunks(2) {
                let combined = if chunk.len() == 2 {
                    hash_internal(&chunk[0], &chunk[1])
                        .expect("merkle tree nodes are always 32-byte SHA-256 digests")
                } else {
                    // Odd number of nodes: promote the last one up
                    chunk[0].clone()
                };
                next_level.push(combined);
            }
            self.levels.push(next_level.clone());
            current_level = next_level;
        }

        // The root is the single hash at the top level
        self.root = current_level.first().cloned();
    }

    /// Get the leaf hash at the given index.
    pub fn get_leaf(&self, index: usize) -> Option<&MerkleHash> {
        self.leaves.get(index)
    }

    /// Generate an inclusion proof for the leaf at the given index.
    ///
    /// Returns the sibling hashes along the path from the leaf to the root.
    /// The proof can be verified by anyone who knows the root hash.
    pub fn inclusion_proof(&self, index: usize) -> Option<InclusionProof> {
        if index >= self.leaves.len() {
            return None;
        }

        let mut proof = InclusionProof {
            leaf_index: index,
            leaf_hash: self.leaves[index].clone(),
            siblings: Vec::new(),
            tree_height: self.levels.len(),
            has_sibling: Vec::new(),
            tree_size: self.leaves.len(),
        };

        let mut index = index;
        for level in &self.levels[..self.levels.len() - 1] {
            let sibling_index = if index.is_multiple_of(2) {
                // Left child, sibling is right
                if index + 1 < level.len() {
                    Some(index + 1)
                } else {
                    // No sibling (odd number of nodes at this level)
                    None
                }
            } else {
                // Right child, sibling is left
                Some(index - 1)
            };

            // Record whether there was a sibling at this level
            proof.has_sibling.push(sibling_index.is_some());

            // Add sibling to proof only if it exists
            if let Some(sibling) = sibling_index.and_then(|si| level.get(si)) {
                proof.siblings.push(sibling.clone());
            }

            // Move up to parent level
            index /= 2;
        }

        Some(proof)
    }

    /// Verify an inclusion proof against this tree's root.
    pub fn verify_proof(&self, proof: &InclusionProof) -> bool {
        self.root
            .as_ref()
            .is_some_and(|r| proof.verify_for_size(r, self.leaves.len()))
    }

    /// Get the number of levels in the tree (including leaves).
    pub fn height(&self) -> usize {
        self.levels.len()
    }

    /// Get all leaves.
    pub fn leaves(&self) -> &[MerkleHash] {
        &self.leaves
    }
}

/// An inclusion proof for a Merkle tree leaf.
///
/// Contains the leaf index, its hash, and the sibling hashes along the
/// path to the root. The proof can be verified against a known root hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InclusionProof {
    /// Index of the leaf in the tree (0-based).
    pub leaf_index: usize,
    /// Hash of the leaf itself.
    pub leaf_hash: MerkleHash,
    /// Sibling hashes from leaf to root (bottom-up).
    pub siblings: Vec<MerkleHash>,
    /// Height of the tree (number of levels from leaf to root).
    pub tree_height: usize,
    /// For each level from leaf to root (excluding root), whether the node had a sibling.
    /// True = had sibling (hash with sibling), False = promoted (no hash).
    pub has_sibling: Vec<bool>,
    /// Total number of leaves in the tree when this proof was constructed.
    #[serde(default)]
    pub tree_size: usize,
}

/// Compute and verify the root hash from this inclusion proof.
impl InclusionProof {
    /// Compute the root hash for a tree of `tree_size` leaves.
    ///
    /// Returns `None` if `tree_size == 0`, `leaf_index >= tree_size`, any hash
    /// is not a valid 32-byte hex digest, `has_sibling` (when non-empty)
    /// disagrees with the structural sibling schedule, or `siblings` is short
    /// or has trailing entries. Never panics.
    pub fn try_root_for_size(&self, tree_size: usize) -> Option<MerkleHash> {
        if tree_size == 0 || self.leaf_index >= tree_size {
            return None;
        }
        let leaf_bytes = self.leaf_hash.as_bytes().ok()?;
        if leaf_bytes.len() != 32 {
            return None;
        }

        let mut schedule = Vec::new();
        let mut idx = self.leaf_index;
        let mut level_size = tree_size;
        while level_size > 1 {
            let has_sib = !idx.is_multiple_of(2) || idx + 1 < level_size;
            schedule.push(has_sib);
            idx /= 2;
            level_size = level_size.div_ceil(2);
        }

        if !self.has_sibling.is_empty() && self.has_sibling != schedule {
            return None;
        }

        let mut current = self.leaf_hash.clone();
        let mut index = self.leaf_index;
        let mut sibling_idx = 0usize;
        for has_sib in schedule {
            if has_sib {
                let sibling = self.siblings.get(sibling_idx)?;
                current = if index.is_multiple_of(2) {
                    hash_internal(&current, sibling)?
                } else {
                    hash_internal(sibling, &current)?
                };
                sibling_idx += 1;
            }
            index /= 2;
        }

        if sibling_idx != self.siblings.len() {
            return None;
        }

        Some(current)
    }

    pub fn root(&self) -> MerkleHash {
        self.try_root_for_size(self.tree_size)
            .unwrap_or_else(|| MerkleHash(String::new()))
    }

    /// Verify this inclusion proof against a known root hash and explicit tree size.
    pub fn verify_for_size(&self, expected_root: &MerkleHash, tree_size: usize) -> bool {
        self.try_root_for_size(tree_size).as_ref() == Some(expected_root)
    }

    /// Verify this inclusion proof against a known root hash.
    pub fn verify(&self, expected_root: &MerkleHash) -> bool {
        self.verify_for_size(expected_root, self.tree_size)
    }

    /// Get the leaf index.
    pub fn leaf_index(&self) -> usize {
        self.leaf_index
    }

    /// Get the leaf hash.
    pub fn leaf_hash(&self) -> &MerkleHash {
        &self.leaf_hash
    }

    /// Get the sibling hashes.
    pub fn siblings(&self) -> &[MerkleHash] {
        &self.siblings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_empty_tree() {
        let tree = MerkleTree::new();
        assert!(tree.is_empty());
        assert_eq!(tree.len(), 0);
        assert!(tree.root().is_none());
    }

    #[test]
    fn test_single_leaf() {
        let mut tree = MerkleTree::new();
        tree.append("hash1");
        assert_eq!(tree.len(), 1);
        assert_eq!(tree.root(), tree.get_leaf(0));
    }

    #[test]
    fn test_two_leaves() {
        let mut tree = MerkleTree::new();
        tree.append("hash1");
        tree.append("hash2");

        assert_eq!(tree.len(), 2);
        assert!(tree.root().is_some());

        // Root must be RFC 6962 domain-separated hash:
        // SHA256(0x01 || SHA256(0x00 || "hash1") || SHA256(0x00 || "hash2"))
        let l1 = hash_leaf("hash1");
        let l2 = hash_leaf("hash2");
        let expected_hash = hash_internal(&l1, &l2).unwrap();
        assert_eq!(tree.root().unwrap(), &expected_hash);
    }

    #[test]
    fn test_four_leaves() {
        let mut tree = MerkleTree::new();
        tree.append("h1");
        tree.append("h2");
        tree.append("h3");
        tree.append("hash4");

        assert_eq!(tree.len(), 4);
        assert!(tree.root().is_some());

        // Verify inclusion proofs for all leaves
        for i in 0..4 {
            let proof = tree.inclusion_proof(i).unwrap();
            assert!(proof.verify(tree.root().unwrap()));
            assert_eq!(proof.leaf_index(), i);
        }
    }

    #[test]
    fn test_odd_number_of_leaves() {
        let mut tree = MerkleTree::new();
        tree.append("h1");
        tree.append("h2");
        tree.append("h3");

        assert_eq!(tree.len(), 3);
        assert!(tree.root().is_some());

        // Verify inclusion proofs
        for i in 0..3 {
            let proof = tree.inclusion_proof(i).unwrap();
            assert!(proof.verify(tree.root().unwrap()));
        }
    }

    #[test]
    fn test_inclusion_proof_verification() {
        let mut tree = MerkleTree::new();
        tree.append("h1");
        tree.append("h2");
        tree.append("h3");
        tree.append("h4");

        let root = tree.root().unwrap().clone();

        // Verify all inclusion proofs
        for i in 0..4 {
            let proof = tree.inclusion_proof(i).unwrap();
            assert!(proof.verify(&root), "Proof {} failed verification", i);
        }

        // Tamper with proof should fail
        let mut proof = tree.inclusion_proof(0).unwrap();
        proof.leaf_hash = MerkleHash("tampered".to_string());
        assert!(!proof.verify(&root));
    }

    #[test]
    fn test_empty_tree_proof() {
        let tree = MerkleTree::new();
        assert!(tree.inclusion_proof(0).is_none());
    }

    #[test]
    fn test_out_of_bounds_proof() {
        let mut tree = MerkleTree::new();
        tree.append("h1");
        assert!(tree.inclusion_proof(1).is_none());
    }

    #[test]
    fn test_from_leaves_matches_incremental_append() {
        let items = ["h1", "h2", "h3", "h4", "h5"];
        let mut inc = MerkleTree::new();
        for item in items {
            inc.append(item);
        }
        let batch = MerkleTree::from_leaves(items.iter().map(|s| (*s).to_string()));
        assert_eq!(inc.root(), batch.root());
        assert_eq!(inc.len(), batch.len());
        for i in 0..items.len() {
            let p = batch.inclusion_proof(i).unwrap();
            assert!(batch.verify_proof(&p));
            assert!(inc.verify_proof(&p));
        }
    }

    #[test]
    fn test_rejects_root_as_leaf_forgery() {
        let tree = MerkleTree::from_leaves(["h1", "h2", "h3", "h4"].map(String::from));
        let root = tree.root().unwrap().clone();

        // Empty tree_size (default / deserialized without tree_size) must fail.
        let forged_zero = InclusionProof {
            leaf_index: 0,
            leaf_hash: root.clone(),
            siblings: Vec::new(),
            tree_height: 1,
            has_sibling: Vec::new(),
            tree_size: 0,
        };
        assert!(!forged_zero.verify(&root));
        assert!(!tree.verify_proof(&forged_zero));

        // Claiming root is the lone leaf of a 1-leaf tree fails against the real tree size.
        let forged_one = InclusionProof {
            leaf_index: 0,
            leaf_hash: root.clone(),
            siblings: Vec::new(),
            tree_height: 1,
            has_sibling: Vec::new(),
            tree_size: 1,
        };
        assert!(!tree.verify_proof(&forged_one));
        assert!(!forged_one.verify_for_size(&root, tree.len()));
    }

    #[test]
    fn test_rejects_internal_node_as_leaf_second_preimage() {
        let tree = MerkleTree::from_leaves(["h1", "h2", "h3", "h4"].map(String::from));
        let root = tree.root().unwrap().clone();

        // Level-1 internal nodes of the 4-leaf tree.
        let n01 = hash_internal(&hash_leaf("h1"), &hash_leaf("h2")).unwrap();
        let n23 = hash_internal(&hash_leaf("h3"), &hash_leaf("h4")).unwrap();

        // Domain separation (0x00 vs 0x01) ensures building a 2-leaf tree from
        // internal node hashes does not reproduce the 4-leaf root.
        let forged_tree = MerkleTree::from_leaves([n01.0.clone(), n23.0.clone()]);
        assert_ne!(forged_tree.root().unwrap(), &root);

        // And a raw forged proof referencing internal nodes fails verify_proof / verify_for_size.
        let forged_proof = InclusionProof {
            leaf_index: 0,
            leaf_hash: n01,
            siblings: vec![n23],
            tree_height: 2,
            has_sibling: vec![true],
            tree_size: 2,
        };
        assert!(!tree.verify_proof(&forged_proof));
        assert!(!forged_proof.verify_for_size(&root, 4));
    }

    #[test]
    fn test_rejects_concat_split_collision() {
        let t1 = MerkleTree::from_leaves(["ab".to_string(), "cd".to_string()]);
        let t2 = MerkleTree::from_leaves(["a".to_string(), "bcd".to_string()]);
        assert_ne!(t1.root(), t2.root());
    }

    #[test]
    fn test_rejects_oob_has_sibling_without_panicking() {
        let tree = MerkleTree::from_leaves(["h1".to_string(), "h2".to_string()]);
        let root = tree.root().unwrap().clone();

        let forged = InclusionProof {
            leaf_index: 0,
            leaf_hash: hash_leaf("h1"),
            siblings: Vec::new(),
            tree_height: 2,
            has_sibling: vec![true],
            tree_size: 2,
        };
        assert!(forged.try_root_for_size(2).is_none());
        assert_eq!(forged.root().0, "");
        assert!(!forged.verify(&root));
        assert!(!tree.verify_proof(&forged));
    }

    #[test]
    fn test_rejects_trailing_sibling_and_schedule_mismatch() {
        let tree = MerkleTree::from_leaves(["h1".to_string(), "h2".to_string(), "h3".to_string()]);
        let root = tree.root().unwrap().clone();

        let mut trailing = tree.inclusion_proof(2).unwrap();
        trailing.siblings.push(hash_leaf("extra"));
        assert!(!trailing.verify(&root));
        assert!(!tree.verify_proof(&trailing));

        let mut bad_sched = tree.inclusion_proof(2).unwrap();
        bad_sched.has_sibling = vec![true, true];
        assert!(!bad_sched.verify(&root));
        assert!(!tree.verify_proof(&bad_sched));
    }
}

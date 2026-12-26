//! What a disk space scan keeps (protocol 11.4): one node per folder with the sums of everything below it, and the
//! largest files. Files themselves are not kept: a folder is read anew when someone looks at it, so a scan of a drive
//! with a million files stays small, and what is shown is what is there now.
//!
//! The sums are always complete for what has been read so far. Adding a folder's own numbers adds them to every folder
//! above it, so a scan can be looked at while it runs.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};

use serde_json::{json, Value};

/// No node.
const NONE: u32 = u32::MAX;
/// The folder the scan started in.
pub const ROOT: u32 = 0;

/// Space and items, summed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Usage {
    /// Bytes on the disk.
    pub allocated: u64,
    /// Length of the files.
    pub size: u64,
    pub files: u64,
    pub folders: u64,
    pub links: u64,
}

impl Usage {
    pub fn json(&self) -> Value {
        json!({
            "allocated": self.allocated,
            "size": self.size,
            "files": self.files,
            "folders": self.folders,
            "links": self.links,
        })
    }

    pub fn items(&self) -> u64 {
        self.files + self.folders + self.links
    }

    pub fn add(&mut self, o: &Usage) {
        self.allocated += o.allocated;
        self.size += o.size;
        self.files += o.files;
        self.folders += o.folders;
        self.links += o.links;
    }

    fn sub(&mut self, o: &Usage) {
        self.allocated = self.allocated.saturating_sub(o.allocated);
        self.size = self.size.saturating_sub(o.size);
        self.files = self.files.saturating_sub(o.files);
        self.folders = self.folders.saturating_sub(o.folders);
        self.links = self.links.saturating_sub(o.links);
    }
}

struct Node {
    name: Box<str>,
    parent: u32,
    first_child: u32,
    next: u32,
    /// The folder's own files and links, and its subfolders (counted, not their content).
    own: Usage,
    /// `own`, the totals of the subfolders with a node, and the content of those without one.
    total: Usage,
    /// Whether the folder itself was read. Until then there is nothing to say about it.
    read: bool,
    gone: bool,
}

/// The folders of a scan.
pub struct Tree {
    nodes: Vec<Node>,
    /// Nodes of folders that are gone, for the next ones. Whatever refers to a node by its number ([`Largest`],
    /// [`Shared`], [`Aside`]) has to forget it between [`Tree::remove`] and the next [`Tree::add_child`].
    free: Vec<u32>,
    /// What subfolders without a node hold, by the folder above them that has one: the scan had too many folders.
    merged: HashMap<u32, Usage>,
    max: usize,
}

impl Tree {
    /// A tree with its root, keeping at most `max` folders apart.
    pub fn new(max: usize) -> Tree {
        let mut t = Tree {
            nodes: Vec::new(),
            free: Vec::new(),
            merged: HashMap::new(),
            max,
        };
        t.push("", NONE);
        t
    }

    fn push(&mut self, name: &str, parent: u32) -> u32 {
        let next = if parent == NONE {
            NONE
        } else {
            self.nodes[parent as usize].first_child
        };
        let node = Node {
            name: name.into(),
            parent,
            first_child: NONE,
            next,
            own: Usage::default(),
            total: Usage::default(),
            read: false,
            gone: false,
        };
        let id = match self.free.pop() {
            Some(id) => {
                self.nodes[id as usize] = node;
                id
            }
            None => {
                self.nodes.push(node);
                (self.nodes.len() - 1) as u32
            }
        };
        if parent != NONE {
            self.nodes[parent as usize].first_child = id;
        }
        id
    }

    /// `node` and the folders above it, up to the root.
    fn up(&self, node: u32) -> impl Iterator<Item = u32> + '_ {
        std::iter::successors(Some(node), |&n| {
            let p = self.nodes[n as usize].parent;
            (p != NONE).then_some(p)
        })
    }

    fn change(&mut self, node: u32, less: &Usage, more: &Usage) {
        let mut at = node;
        while at != NONE {
            let n = &mut self.nodes[at as usize];
            n.total.add(more);
            n.total.sub(less);
            at = n.parent;
        }
    }

    /// A node for a subfolder, or `None` when the tree is full: its content is then added with [`Tree::add_merged`].
    pub fn add_child(&mut self, parent: u32, name: &str) -> Option<u32> {
        (self.nodes.len() - self.free.len() < self.max).then(|| self.push(name, parent))
    }

    /// Sets what a folder holds itself (its files, its links, and how many subfolders it has).
    pub fn set_own(&mut self, node: u32, own: Usage) {
        let n = &mut self.nodes[node as usize];
        n.read = true;
        let before = std::mem::replace(&mut n.own, own);
        self.change(node, &before, &own);
    }

    /// Adds what a subfolder without a node holds to the folder above it that has one.
    pub fn add_merged(&mut self, node: u32, more: &Usage) {
        self.merged.entry(node).or_default().add(more);
        self.change(node, &Usage::default(), more);
    }

    /// Takes a folder and everything below it out of the tree. The folder it was in keeps counting it as a subfolder
    /// until its own numbers are set again.
    pub fn remove(&mut self, node: u32) {
        let n = &self.nodes[node as usize];
        if n.parent != NONE && !n.gone {
            self.keep_children(n.parent, |id| id != node);
        }
    }

    /// Takes the subfolders `keep` does not want out of the tree, with everything below them.
    pub fn keep_children(&mut self, parent: u32, keep: impl Fn(u32) -> bool) {
        let mut out = Vec::new();
        let mut less = Usage::default();
        let mut last = NONE; // the last one that stays
        let mut at = std::mem::replace(&mut self.nodes[parent as usize].first_child, NONE);
        while at != NONE {
            let next = self.nodes[at as usize].next;
            if keep(at) {
                match last {
                    NONE => self.nodes[parent as usize].first_child = at,
                    _ => self.nodes[last as usize].next = at,
                }
                self.nodes[at as usize].next = NONE;
                last = at;
            } else {
                less.add(&self.nodes[at as usize].total);
                out.push(at);
            }
            at = next;
        }
        self.change(parent, &less, &Usage::default());
        while let Some(at) = out.pop() {
            let below: Vec<u32> = self.children(at).map(|(id, _)| id).collect();
            out.extend(below);
            let n = &mut self.nodes[at as usize];
            n.gone = true;
            n.name = "".into();
            self.merged.remove(&at);
            self.free.push(at);
        }
    }

    pub fn children(&self, node: u32) -> impl Iterator<Item = (u32, &str)> {
        let first = self.nodes[node as usize].first_child;
        std::iter::successors((first != NONE).then_some(first), |&n| {
            let next = self.nodes[n as usize].next;
            (next != NONE).then_some(next)
        })
        .map(|id| (id, &*self.nodes[id as usize].name))
    }

    /// The subfolder with this name: as written, or else without regard to case.
    pub fn child(&self, node: u32, name: &str) -> Option<u32> {
        self.children(node)
            .find(|(_, n)| *n == name)
            .or_else(|| {
                let lower = name.to_lowercase();
                self.children(node).find(|(_, n)| n.to_lowercase() == lower)
            })
            .map(|(id, _)| id)
    }

    /// The folder `parts` below the root.
    pub fn find(&self, parts: &[String]) -> Option<u32> {
        parts.iter().try_fold(ROOT, |at, name| self.child(at, name))
    }

    /// The names from the root down to `node`.
    pub fn parts(&self, node: u32) -> Vec<String> {
        let mut parts: Vec<String> = self
            .up(node)
            .filter(|&n| n != ROOT)
            .map(|n| self.nodes[n as usize].name.to_string())
            .collect();
        parts.reverse();
        parts
    }

    pub fn total(&self, node: u32) -> Usage {
        self.nodes[node as usize].total
    }

    /// What a folder holds, or `None` when the folder itself was not read (yet).
    pub fn known(&self, node: u32) -> Option<Usage> {
        let n = &self.nodes[node as usize];
        n.read.then_some(n.total)
    }

    /// Whether a folder counts subfolders without a node.
    pub fn merged(&self, node: u32) -> bool {
        self.merged.contains_key(&node)
    }

    /// Takes the content of the subfolders without a node out of a folder's numbers, before they are read again.
    pub fn clear_merged(&mut self, node: u32) {
        if let Some(m) = self.merged.remove(&node) {
            self.change(node, &m, &Usage::default());
        }
    }

    /// Whether a recycle bin holds anything that was deleted. It has a folder for every user (`S-1-...`), each with a
    /// `desktop.ini`, also when it is empty; on a drive without permissions (FAT) the items are in the bin itself.
    pub fn bin_holds_something(&self, bin: u32) -> bool {
        let mut files = self.total(bin).files;
        for (id, name) in self.children(bin) {
            let u = self.total(id);
            if !is_user_id(name) || u.folders + u.links > 0 || u.files > 1 || self.merged(id) {
                return true;
            }
            files -= u.files;
        }
        files > 1 || self.merged(bin)
    }

    pub fn gone(&self, node: u32) -> bool {
        self.nodes[node as usize].gone
    }

    /// Whether `node` is `folder` or below it.
    pub fn below(&self, node: u32, folder: u32) -> bool {
        self.up(node).any(|n| n == folder)
    }
}

/// Whether a folder's name is a user's ID (`S-1-5-21-...`), as in the recycle bin.
pub fn is_user_id(name: &str) -> bool {
    name.get(..4).is_some_and(|s| s.eq_ignore_ascii_case("S-1-"))
}

/// One of the largest files: ordered by its space on the disk.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LargeFile {
    pub allocated: u64,
    /// The node it counts in.
    pub folder: u32,
    /// Its path below that node's folder: only the name, unless it is in a subfolder without a node.
    pub name: Box<str>,
}

/// The largest files of a scan.
pub struct Largest {
    heap: BinaryHeap<Reverse<LargeFile>>,
    max: usize,
}

impl Largest {
    pub fn new(max: usize) -> Largest {
        Largest {
            heap: BinaryHeap::new(),
            max,
        }
    }

    /// Files up to this size are not among the largest, so they need not be offered.
    pub fn floor(&self) -> u64 {
        if self.heap.len() < self.max {
            0
        } else {
            self.heap.peek().map_or(0, |f| f.0.allocated)
        }
    }

    pub fn offer(&mut self, f: LargeFile) {
        if f.allocated == 0 {
            return;
        }
        self.heap.push(Reverse(f));
        if self.heap.len() > self.max {
            self.heap.pop();
        }
    }

    pub fn retain(&mut self, keep: impl Fn(&LargeFile) -> bool) {
        self.heap.retain(|f| keep(&f.0));
    }

    /// The files `keep` picks, largest first.
    pub fn sorted(&self, keep: impl Fn(&LargeFile) -> bool) -> Vec<LargeFile> {
        let mut v: Vec<LargeFile> = self.heap.iter().map(|f| &f.0).filter(|f| keep(f)).cloned().collect();
        v.sort_by(|a, b| b.allocated.cmp(&a.allocated).then_with(|| a.name.cmp(&b.name)));
        v
    }
}

/// Files with several names (hard links): the name that counts, and where the others are. The name that was met first
/// counts; when it goes, another one takes over, because the file is still there.
#[derive(Default)]
pub struct Shared {
    /// By the file's number: the node it counts in, and the name that counts.
    counted: HashMap<i64, (u32, u64)>,
    /// By the file's number: the nodes that hold further names. Few files have any.
    others: HashMap<i64, Vec<u32>>,
}

impl Shared {
    /// Whether the name `name` (a number made of its path) in `folder` is the one that counts the file `id`, which it
    /// becomes when no other does.
    pub fn counts(&mut self, id: i64, folder: u32, name: u64) -> bool {
        if *self.counted.entry(id).or_insert((folder, name)) == (folder, name) {
            return true;
        }
        let others = self.others.entry(id).or_default();
        if !others.contains(&folder) {
            others.push(folder);
        }
        false
    }

    /// Whether the file counts under another name than this one.
    pub fn elsewhere(&self, id: i64, name: u64) -> bool {
        self.counted.get(&id).is_some_and(|c| c.1 != name)
    }

    /// Forgets the names in the folders `gone` picks: they are read again, or are gone. The files that counted there
    /// and have a name elsewhere are returned; [`Shared::heir`] says where, unless they were counted again meanwhile.
    pub fn release(&mut self, gone: impl Fn(u32) -> bool) -> Vec<i64> {
        self.others.retain(|_, folders| {
            folders.retain(|f| !gone(*f));
            !folders.is_empty()
        });
        let mut loose = Vec::new();
        let others = &self.others;
        self.counted.retain(|id, (folder, _)| {
            let out = gone(*folder);
            if out && others.contains_key(id) {
                loose.push(*id);
            }
            !out
        });
        loose
    }

    /// A folder with another name of a file that counts nowhere now. Reading it again makes the file count there.
    pub fn heir(&self, id: i64) -> Option<u32> {
        if self.counted.contains_key(&id) {
            return None;
        }
        self.others.get(&id).and_then(|f| f.first().copied())
    }
}

/// A sum beside the tree, for what only some folders have.
#[derive(Default)]
pub struct Aside {
    by: HashMap<u32, Usage>,
    total: Usage,
}

impl Aside {
    pub fn add(&mut self, folder: u32, more: &Usage) {
        if more.items() > 0 {
            self.by.entry(folder).or_default().add(more);
            self.total.add(more);
        }
    }

    pub fn release(&mut self, gone: impl Fn(u32) -> bool) {
        let total = &mut self.total;
        self.by.retain(|folder, u| {
            let out = gone(*folder);
            if out {
                total.sub(u);
            }
            !out
        });
    }

    pub fn total(&self) -> Usage {
        self.total
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn own(allocated: u64, files: u64, folders: u64) -> Usage {
        Usage {
            allocated,
            size: allocated,
            files,
            folders,
            links: 0,
        }
    }

    fn sum(t: &Tree, node: u32) -> (u64, u64, u64) {
        let u = t.total(node);
        (u.allocated, u.files, u.folders)
    }

    /// Root (10, one file) with `a` (100, two files) holding `b` (1000, three files), and `c` (5, one file).
    fn sample() -> (Tree, u32, u32, u32) {
        let mut t = Tree::new(100);
        t.set_own(ROOT, own(10, 1, 2));
        let a = t.add_child(ROOT, "a").unwrap();
        let c = t.add_child(ROOT, "C").unwrap();
        t.set_own(a, own(100, 2, 1));
        let b = t.add_child(a, "b").unwrap();
        t.set_own(b, own(1000, 3, 0));
        t.set_own(c, own(5, 1, 0));
        (t, a, b, c)
    }

    #[test]
    fn sums_reach_every_folder_above() {
        let (t, a, b, c) = sample();
        assert_eq!(sum(&t, ROOT), (1115, 7, 3));
        assert_eq!(sum(&t, a), (1100, 5, 1));
        assert_eq!(sum(&t, b), (1000, 3, 0));
        assert_eq!(sum(&t, c), (5, 1, 0));
        assert_eq!(t.parts(b), ["a", "b"]);
        assert!(t.parts(ROOT).is_empty());
        assert!(t.below(b, a) && t.below(b, ROOT) && t.below(b, b) && !t.below(b, c));
    }

    #[test]
    fn folders_are_found_as_written_or_without_case() {
        let (mut t, a, b, c) = sample();
        let path = |p: &[&str]| p.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(t.find(&path(&["a", "b"])), Some(b));
        assert_eq!(t.find(&path(&["A", "B"])), Some(b));
        assert_eq!(t.find(&path(&["c"])), Some(c));
        assert_eq!(t.find(&path(&["a", "x"])), None);
        assert_eq!(t.find(&[]), Some(ROOT));
        // Two names that differ only in case (a folder that tells them apart): the exact one wins.
        let upper = t.add_child(ROOT, "A").unwrap();
        assert_eq!(t.child(ROOT, "a"), Some(a));
        assert_eq!(t.child(ROOT, "A"), Some(upper));
    }

    #[test]
    fn setting_a_folder_again_replaces_its_numbers() {
        let (mut t, a, b, _) = sample();
        // A file of 60 was deleted from `a`.
        t.set_own(a, own(40, 1, 1));
        assert_eq!(sum(&t, a), (1040, 4, 1));
        assert_eq!(sum(&t, ROOT), (1055, 6, 3));
        assert_eq!(sum(&t, b), (1000, 3, 0));
    }

    #[test]
    fn a_removed_folder_takes_its_numbers_along() {
        let (mut t, a, b, c) = sample();
        t.remove(a);
        t.set_own(ROOT, own(10, 1, 1));
        assert_eq!(sum(&t, ROOT), (15, 2, 1));
        assert!(t.gone(a) && t.gone(b) && !t.gone(c));
        assert_eq!(t.children(ROOT).map(|(id, _)| id).collect::<Vec<_>>(), [c]);
        assert_eq!(t.find(&["a".to_string()]), None);
        t.remove(a); // once is enough
        t.remove(ROOT); // the scan's own folder stays
        assert_eq!(sum(&t, ROOT), (15, 2, 1));
        // The one behind another in the list goes just as well.
        let d = t.add_child(ROOT, "d").unwrap();
        t.remove(c);
        assert_eq!(t.children(ROOT).map(|(id, _)| id).collect::<Vec<_>>(), [d]);
    }

    #[test]
    fn a_full_tree_counts_deeper_folders_in_the_one_above() {
        let mut t = Tree::new(2);
        t.set_own(ROOT, own(1, 1, 2));
        let a = t.add_child(ROOT, "a").unwrap();
        t.set_own(a, own(7, 1, 0));
        assert_eq!(t.add_child(ROOT, "b"), None);
        t.add_merged(ROOT, &own(50, 4, 0));
        t.add_merged(ROOT, &own(5, 1, 0));
        assert!(t.merged(ROOT) && !t.merged(a));
        assert_eq!(sum(&t, ROOT), (63, 7, 2));
        // The folder's own numbers change without them, and they change without the folder's own.
        t.set_own(ROOT, own(2, 1, 2));
        assert_eq!(sum(&t, ROOT), (64, 7, 2));
        t.clear_merged(ROOT);
        assert!(!t.merged(ROOT));
        assert_eq!(sum(&t, ROOT), (9, 2, 2), "the folders with a node stay as they are");
        t.clear_merged(ROOT); // once is enough
        assert_eq!(sum(&t, ROOT), (9, 2, 2));
    }

    #[test]
    fn a_removed_folder_makes_room_for_another() {
        let mut t = Tree::new(3);
        t.set_own(ROOT, own(1, 1, 1));
        let a = t.add_child(ROOT, "a").unwrap();
        t.set_own(a, own(10, 1, 1));
        let b = t.add_child(a, "b").unwrap();
        t.set_own(b, own(100, 1, 0));
        assert_eq!(t.add_child(b, "c"), None);
        t.remove(a);
        assert!(t.gone(a) && t.gone(b));
        let c = t.add_child(ROOT, "c").unwrap();
        let d = t.add_child(c, "d").unwrap();
        assert_eq!(t.add_child(d, "e"), None, "as many as before, and no more");
        // Nothing of the folders that were there before is left in them.
        assert!(!t.gone(c) && !t.gone(d) && t.known(c).is_none() && t.known(d).is_none());
        assert_eq!(
            (t.parts(d), t.children(d).count()),
            (vec!["c".to_string(), "d".to_string()], 0)
        );
        t.set_own(d, own(5, 1, 0));
        assert_eq!(sum(&t, ROOT), (6, 2, 1));
    }

    #[test]
    fn some_subfolders_go_and_the_others_stay() {
        let mut t = Tree::new(100);
        t.set_own(ROOT, own(0, 0, 5));
        let ids: Vec<u32> = (0..5u64)
            .map(|i| {
                let id = t.add_child(ROOT, &format!("f{i}")).unwrap();
                t.set_own(id, own(1 << i, 1, 0));
                id
            })
            .collect();
        let left = |t: &Tree| {
            let mut v: Vec<String> = t.children(ROOT).map(|(_, n)| n.to_string()).collect();
            v.sort();
            v
        };
        t.keep_children(ROOT, |id| id == ids[1] || id == ids[4]);
        assert_eq!(left(&t), ["f1", "f4"]);
        assert_eq!(sum(&t, ROOT).0, 2 + 16);
        t.keep_children(ROOT, |_| true);
        assert_eq!(left(&t), ["f1", "f4"]);
        t.keep_children(ROOT, |_| false);
        assert!(left(&t).is_empty());
        assert_eq!(sum(&t, ROOT), (0, 0, 5));
    }

    #[test]
    fn a_recycle_bin_is_empty_with_only_its_own_files() {
        let bin = |users: &[(&str, Usage)], own_files: u64| {
            let mut t = Tree::new(100);
            t.set_own(ROOT, own(0, own_files, users.len() as u64));
            for (name, u) in users {
                let id = t.add_child(ROOT, name).unwrap();
                t.set_own(id, *u);
            }
            t.bin_holds_something(ROOT)
        };
        let ini = own(1, 1, 0);
        assert!(!bin(&[("S-1-5-18", ini), ("S-1-5-21-1-2-3-1001", ini)], 0));
        assert!(!bin(&[], 0) && !bin(&[], 1));
        // One deleted folder with one file in a subfolder: as many folders as files.
        let mut t = Tree::new(100);
        t.set_own(ROOT, own(0, 0, 1));
        let user = t.add_child(ROOT, "S-1-5-21-1-2-3-1001").unwrap();
        t.set_own(user, own(1, 2, 1));
        let deleted = t.add_child(user, "$RABC123").unwrap();
        t.set_own(deleted, own(0, 0, 1));
        let year = t.add_child(deleted, "2025").unwrap();
        t.set_own(year, own(40 << 30, 1, 0));
        assert!(t.bin_holds_something(ROOT));
        // A deleted file, a deleted empty folder, and the layout of a drive without permissions.
        assert!(bin(&[("S-1-5-18", ini), ("s-1-5-21-1-2-3-1001", own(9, 3, 0))], 0));
        assert!(bin(&[("S-1-5-18", own(9, 2, 1))], 0));
        assert!(bin(&[], 3) && bin(&[("$RABC123", own(0, 0, 0))], 2));
    }

    #[test]
    fn a_folder_has_no_numbers_before_it_is_read() {
        let mut t = Tree::new(10);
        assert_eq!(t.known(ROOT), None);
        t.set_own(ROOT, own(0, 0, 0));
        assert_eq!(t.known(ROOT), Some(Usage::default()));
    }

    #[test]
    fn the_largest_files_are_kept() {
        let mut l = Largest::new(3);
        let f = |allocated: u64, folder: u32, name: &str| LargeFile {
            allocated,
            folder,
            name: name.into(),
        };
        assert_eq!(l.floor(), 0);
        for (i, n) in [5u64, 1, 9, 0, 7, 3].iter().enumerate() {
            l.offer(f(*n, i as u32, "x"));
        }
        assert_eq!(l.floor(), 5);
        assert_eq!(
            l.sorted(|_| true).iter().map(|f| f.allocated).collect::<Vec<_>>(),
            [9, 7, 5]
        );
        assert_eq!(
            l.sorted(|f| f.folder != 2)
                .iter()
                .map(|f| f.allocated)
                .collect::<Vec<_>>(),
            [7, 5]
        );
        l.retain(|f| f.allocated != 9);
        assert_eq!(l.floor(), 0, "there is room again");
        assert_eq!(l.sorted(|_| true).len(), 2);
    }

    #[test]
    fn a_file_with_two_names_counts_under_the_first() {
        let mut s = Shared::default();
        // Folder 1 has the names 11 and 12 of file 77, folder 2 the name 21.
        assert!(s.counts(77, 1, 11));
        assert!(!s.counts(77, 1, 12), "a second name in the same folder");
        assert!(!s.counts(77, 2, 21));
        assert!(s.counts(77, 1, 11), "the same name again");
        assert!(!s.elsewhere(77, 11) && s.elsewhere(77, 12) && s.elsewhere(77, 21) && !s.elsewhere(78, 11));
        assert_eq!(s.heir(77), None, "it counts");
    }

    #[test]
    fn another_name_takes_over_when_the_one_that_counted_goes() {
        let mut s = Shared::default();
        assert!(s.counts(77, 1, 11) && !s.counts(77, 2, 21) && !s.counts(77, 3, 31));
        assert!(s.counts(88, 1, 13), "a file with one name");
        // Folder 1 is read again, and file 77 is not in it anymore.
        assert_eq!(s.release(|f| f == 1), [77]);
        assert!(s.counts(88, 1, 13));
        assert_eq!(s.heir(77), Some(2));
        // Folder 2 is read again and has it; then folder 2 goes, and folder 3 is what is left.
        assert!(s.release(|f| f == 2).is_empty());
        assert!(s.counts(77, 2, 21) && s.elsewhere(77, 31));
        assert_eq!(s.release(|f| f == 2), [77]);
        assert_eq!(s.heir(77), Some(3));
        assert!(s.release(|f| f == 3).is_empty());
        assert_eq!(s.heir(77), None, "nobody has it");
        assert!(!s.elsewhere(77, 31));
        // A file that moved from one folder to another counts there, whichever is read first afterwards.
        assert!(s.release(|f| f == 1).is_empty());
        assert!(s.counts(88, 5, 51));
    }

    #[test]
    fn sums_beside_the_tree_go_with_their_folders() {
        let mut a = Aside::default();
        a.add(1, &own(10, 1, 0));
        a.add(1, &own(5, 1, 0));
        a.add(2, &own(100, 3, 0));
        a.add(3, &own(0, 0, 0));
        assert_eq!((a.total().allocated, a.total().files), (115, 5));
        a.release(|f| f == 1);
        a.release(|f| f == 1);
        assert_eq!((a.total().allocated, a.total().files), (100, 3));
        a.release(|_| true);
        assert_eq!(a.total(), Usage::default());
    }
}

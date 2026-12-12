//! An in-memory registry for tests: keys as Windows names them (`\REGISTRY\MACHINE\...`), names compared without
//! regard to case, keys the agent may not open, links, and the 32-bit view's redirection under `SOFTWARE`.

use std::collections::BTreeMap;
use std::sync::Mutex;

use super::{Access, Hive, KeyInfo, RawValue, RegError, Root, View};

#[derive(Debug, Default, Clone)]
pub struct Node {
    pub name: String,
    pub values: Vec<RawValue>,
    pub children: BTreeMap<String, Node>,
    pub denied: bool,
    /// A symbolic link to this real path.
    pub link: Option<String>,
    pub stamp: u64,
}

pub struct Memory {
    pub top: Mutex<Node>,
    pub users: Vec<(String, String)>,
    pub signed_in: Vec<String>,
    /// Writes to these real paths (upper case) fail as Windows would refuse them.
    pub read_only: Vec<String>,
}

/// A key: its real path, as components.
#[derive(Debug, Clone)]
pub struct MemKey {
    path: Vec<String>,
}

fn lower(s: &str) -> String {
    s.to_lowercase()
}

fn root_path(root: Root) -> Vec<String> {
    let s: &[&str] = match root {
        Root::Hklm => &["REGISTRY", "MACHINE"],
        Root::Hku => &["REGISTRY", "USER"],
        Root::Hkcr => &["REGISTRY", "MACHINE", "SOFTWARE", "Classes"],
        Root::Hkcc => &["REGISTRY", "MACHINE", "SYSTEM", "CurrentConfig"],
    };
    s.iter().map(|x| x.to_string()).collect()
}

impl Memory {
    pub fn new() -> Memory {
        let mut top = Node::default();
        for p in [r"REGISTRY\MACHINE\SOFTWARE\Classes", r"REGISTRY\MACHINE\SYSTEM\CurrentConfig", r"REGISTRY\USER"] {
            Self::ensure(&mut top, p);
        }
        Memory {
            top: Mutex::new(top),
            users: Vec::new(),
            signed_in: Vec::new(),
            read_only: Vec::new(),
        }
    }

    fn ensure<'a>(top: &'a mut Node, path: &str) -> &'a mut Node {
        let mut n = top;
        for part in path.split('\\').filter(|p| !p.is_empty()) {
            n = n.children.entry(lower(part)).or_insert_with(|| Node {
                name: part.to_string(),
                stamp: 1,
                ..Node::default()
            });
        }
        n
    }

    /// Adds a key (and the keys above it) by real path without the leading backslash, `REGISTRY\MACHINE\...`.
    pub fn key(&self, path: &str) {
        Self::ensure(&mut self.top.lock().unwrap(), path);
    }

    pub fn set(&self, path: &str, name: &str, ty: u32, data: &[u8]) {
        let mut top = self.top.lock().unwrap();
        let n = Self::ensure(&mut top, path);
        n.values.retain(|v| !v.name.eq_ignore_ascii_case(name));
        n.values.push(RawValue {
            name: name.to_string(),
            ty,
            data: data.to_vec(),
        });
    }

    pub fn deny(&self, path: &str) {
        Self::ensure(&mut self.top.lock().unwrap(), path).denied = true;
    }

    pub fn link(&self, path: &str, target: &str) {
        Self::ensure(&mut self.top.lock().unwrap(), path).link = Some(target.to_string());
    }

    pub fn exists(&self, path: &str) -> bool {
        let top = self.top.lock().unwrap();
        Self::find(&top, &path.split('\\').map(str::to_string).collect::<Vec<_>>()).is_some()
    }

    pub fn get(&self, path: &str, name: &str) -> Option<RawValue> {
        let top = self.top.lock().unwrap();
        let n = Self::find(&top, &path.split('\\').map(str::to_string).collect::<Vec<_>>())?;
        n.values.iter().find(|v| v.name.eq_ignore_ascii_case(name)).cloned()
    }

    fn find<'a>(top: &'a Node, path: &[String]) -> Option<&'a Node> {
        let mut n = top;
        for part in path {
            n = n.children.get(&lower(part))?;
        }
        Some(n)
    }

    fn find_mut<'a>(top: &'a mut Node, path: &[String]) -> Option<&'a mut Node> {
        let mut n = top;
        for part in path {
            n = n.children.get_mut(&lower(part))?;
        }
        Some(n)
    }

    /// Walks names below a key, following links unless `open_link` and it is the last name.
    fn resolve(&self, start: &[String], names: &[String], open_link: bool) -> Result<Vec<String>, RegError> {
        let top = self.top.lock().unwrap();
        let mut path: Vec<String> = start.to_vec();
        for (i, name) in names.iter().enumerate() {
            let here = Self::find(&top, &path).ok_or(RegError::NotFound)?;
            let child = here.children.get(&lower(name)).ok_or(RegError::NotFound)?;
            path.push(child.name.clone());
            let last = i + 1 == names.len();
            if let Some(target) = &child.link {
                if !(last && open_link) {
                    path = target.split('\\').filter(|p| !p.is_empty()).map(str::to_string).collect();
                }
            }
        }
        let n = Self::find(&top, &path).ok_or(RegError::NotFound)?;
        if n.denied {
            return Err(RegError::Denied);
        }
        Ok(path)
    }

    fn check_write(&self, key: &MemKey) -> Result<(), RegError> {
        let up = key.path.join("\\").to_ascii_uppercase();
        if self.read_only.iter().any(|r| up == *r || up.starts_with(&format!("{r}\\"))) {
            return Err(RegError::Denied);
        }
        Ok(())
    }

    fn with_node<R>(&self, key: &MemKey, f: impl FnOnce(&mut Node) -> R) -> Result<R, RegError> {
        let mut top = self.top.lock().unwrap();
        let n = Self::find_mut(&mut top, &key.path).ok_or(RegError::NotFound)?;
        Ok(f(n))
    }
}

fn split(path: &str) -> Vec<String> {
    path.split('\\').filter(|p| !p.is_empty()).map(str::to_string).collect()
}

impl Hive for Memory {
    type Key = MemKey;

    fn open(&self, root: Root, view: View, path: &str, _access: Access) -> Result<MemKey, RegError> {
        let mut names = split(path);
        if view == View::Wow32 && root == Root::Hklm && names.first().is_some_and(|n| n.eq_ignore_ascii_case("SOFTWARE")) {
            names.insert(1, "WOW6432Node".to_string());
        }
        let path = self.resolve(&root_path(root), &names, false)?;
        Ok(MemKey { path })
    }

    fn open_child(&self, parent: &MemKey, name: &str, _access: Access) -> Result<MemKey, RegError> {
        let path = self.resolve(&parent.path, &split(name), true)?;
        Ok(MemKey { path })
    }

    fn real_path(&self, key: &MemKey) -> Result<String, RegError> {
        Ok(format!("\\{}", key.path.join("\\")))
    }

    fn info(&self, key: &MemKey) -> Result<KeyInfo, RegError> {
        self.with_node(key, |n| KeyInfo {
            subkeys: n.children.len() as u32,
            values: n.values.len() as u32,
            stamp: n.stamp,
        })
    }

    fn subkey_names(&self, key: &MemKey) -> Result<Vec<String>, RegError> {
        self.with_node(key, |n| n.children.values().map(|c| c.name.clone()).collect())
    }

    fn values(&self, key: &MemKey) -> Result<Vec<RawValue>, RegError> {
        self.with_node(key, |n| n.values.clone())
    }

    fn value(&self, key: &MemKey, name: &str) -> Result<Option<RawValue>, RegError> {
        self.with_node(key, |n| n.values.iter().find(|v| v.name.eq_ignore_ascii_case(name)).cloned())
    }

    fn is_link(&self, key: &MemKey) -> bool {
        self.with_node(key, |n| n.link.is_some()).unwrap_or(false)
    }

    fn set_value(&self, key: &MemKey, name: &str, ty: u32, data: &[u8]) -> Result<(), RegError> {
        self.check_write(key)?;
        self.with_node(key, |n| {
            n.stamp += 1;
            match n.values.iter_mut().find(|v| v.name.eq_ignore_ascii_case(name)) {
                Some(v) => {
                    v.ty = ty;
                    v.data = data.to_vec();
                }
                None => n.values.push(RawValue {
                    name: name.to_string(),
                    ty,
                    data: data.to_vec(),
                }),
            }
        })
    }

    fn delete_value(&self, key: &MemKey, name: &str) -> Result<(), RegError> {
        self.check_write(key)?;
        self.with_node(key, |n| {
            let before = n.values.len();
            n.values.retain(|v| !v.name.eq_ignore_ascii_case(name));
            n.stamp += 1;
            n.values.len() < before
        })?
        .then_some(())
        .ok_or(RegError::NotFound)
    }

    fn create_child(&self, parent: &MemKey, name: &str) -> Result<bool, RegError> {
        self.check_write(parent)?;
        let mut top = self.top.lock().unwrap();
        let mut n = Self::find_mut(&mut top, &parent.path).ok_or(RegError::NotFound)?;
        let mut created = false;
        for part in split(name) {
            let next = lower(&part);
            if !n.children.contains_key(&next) {
                created = true;
                n.stamp += 1;
                n.children.insert(
                    next.clone(),
                    Node {
                        name: part.clone(),
                        stamp: 1,
                        ..Node::default()
                    },
                );
            }
            n = n.children.get_mut(&next).ok_or(RegError::NotFound)?;
        }
        Ok(created)
    }

    fn delete_tree(&self, parent: &MemKey, name: &str) -> Result<(), RegError> {
        self.check_write(parent)?;
        self.with_node(parent, |n| {
            n.stamp += 1;
            n.children.remove(&lower(name)).is_some()
        })?
        .then_some(())
        .ok_or(RegError::NotFound)
    }

    fn account_name(&self, sid: &str) -> Option<String> {
        self.users.iter().find(|(s, _)| s == sid).map(|(_, n)| n.clone())
    }

    fn signed_in_sids(&self) -> Vec<String> {
        self.signed_in.clone()
    }
}

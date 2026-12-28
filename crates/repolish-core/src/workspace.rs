use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use thiserror::Error;

/// An error raised while validating or resolving a relative path.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PathError {
    #[error("path is empty")]
    Empty,
    #[error("absolute paths are not allowed")]
    Absolute,
    #[error("parent directory components are not allowed")]
    ParentComponent,
    #[error("invalid path component: {0}")]
    InvalidComponent(String),
    #[error("path is too long")]
    TooLong,
    #[error("path resolves outside the workspace root")]
    OutsideRoot,
    #[error("path traverses a symbolic link")]
    Symlink,
    #[error("could not inspect path: {0}")]
    Io(String),
}

/// A validated, slash-separated path relative to a workspace root.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SafePath(String);

impl SafePath {
    /// Parse and normalize a path without touching the filesystem.
    ///
    /// Backslashes are treated as separators. Absolute paths, drive/UNC
    /// prefixes, `..`, empty paths, control characters and names that are not
    /// portable to Windows are rejected.
    pub fn parse(raw: &str) -> Result<Self, PathError> {
        if raw.is_empty() {
            return Err(PathError::Empty);
        }
        if raw.chars().any(char::is_control) {
            return Err(PathError::InvalidComponent(
                "control character in path".to_owned(),
            ));
        }

        let normalized_separators = raw.replace('\\', "/");
        if normalized_separators.starts_with('/') {
            return Err(PathError::Absolute);
        }

        let mut components = Vec::new();
        for component in normalized_separators.split('/') {
            if component.is_empty() || component == "." {
                continue;
            }
            if component == ".." {
                return Err(PathError::ParentComponent);
            }
            validate_component(component)?;
            components.push(component);
        }

        if components.is_empty() {
            return Err(PathError::Empty);
        }

        let normalized = components.join("/");
        if normalized.len() > 4096 {
            return Err(PathError::TooLong);
        }
        Ok(Self(normalized))
    }

    /// Path as slash-separated UTF-8.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Path as a platform path.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        Path::new(&self.0)
    }

    /// Number of components in the path.
    #[must_use]
    pub fn depth(&self) -> usize {
        self.0.split('/').count()
    }

    /// Whether any component is exactly `.git`.
    #[must_use]
    pub fn has_git_component(&self) -> bool {
        self.0
            .split('/')
            .any(|part| part.eq_ignore_ascii_case(".git"))
    }

    /// Ancestor directories, from shallowest to deepest.
    pub fn ancestors(&self) -> impl Iterator<Item = &str> {
        let mut end = 0;
        self.0.match_indices('/').map(move |(index, _)| {
            let start = end;
            end = index + 1;
            &self.0[start..index]
        })
    }
}

impl fmt::Display for SafePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn validate_component(component: &str) -> Result<(), PathError> {
    if component.len() > 255 {
        return Err(PathError::InvalidComponent(
            "component exceeds 255 bytes".to_owned(),
        ));
    }
    if component.ends_with('.') || component.ends_with(' ') {
        return Err(PathError::InvalidComponent(format!(
            "component {component:?} ends with a dot or space"
        )));
    }
    if component.contains(':') {
        return Err(PathError::InvalidComponent(format!(
            "component {component:?} contains a colon"
        )));
    }

    let base = component.split('.').next().unwrap_or(component);
    let upper = base.to_ascii_uppercase();
    let reserved = matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if reserved {
        return Err(PathError::InvalidComponent(format!(
            "component {component:?} is reserved on Windows"
        )));
    }
    Ok(())
}

/// A root directory that only resolves validated relative paths beneath it.
#[derive(Debug, Clone)]
pub struct Workspace {
    root: PathBuf,
}

impl Workspace {
    /// Open or create a workspace root and canonicalize it.
    pub fn new(root: impl AsRef<Path>) -> io::Result<Self> {
        let root = root.as_ref();
        fs::create_dir_all(root)?;
        let root = fs::canonicalize(root)?;
        Ok(Self { root })
    }

    /// Canonical workspace root.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Resolve a validated relative path beneath the root.
    ///
    /// Existing components are inspected without following symlinks; a
    /// symlink or any path that resolves outside the root is refused.
    pub fn resolve(&self, relative: &SafePath) -> Result<PathBuf, PathError> {
        let candidate = self.root.join(relative.as_path());
        debug_assert!(candidate.starts_with(&self.root));

        let mut current = self.root.clone();
        for component in relative.as_str().split('/') {
            current.push(component);
            match fs::symlink_metadata(&current) {
                Ok(metadata) => {
                    if metadata.file_type().is_symlink() {
                        return Err(PathError::Symlink);
                    }
                    let canonical = fs::canonicalize(&current).map_err(path_io)?;
                    if !canonical.starts_with(&self.root) {
                        return Err(PathError::OutsideRoot);
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => break,
                Err(error) => return Err(path_io(error)),
            }
        }

        if candidate.starts_with(&self.root) {
            Ok(candidate)
        } else {
            Err(PathError::OutsideRoot)
        }
    }
}

fn path_io(error: io::Error) -> PathError {
    PathError::Io(error.to_string())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn segment_strategy() -> impl Strategy<Value = String> {
        "[A-Za-z0-9_][A-Za-z0-9._-]{0,15}".prop_filter("reserved or trailing dot/space", |s| {
            !s.ends_with('.')
                && !s.ends_with(' ')
                && !matches!(
                    s.split('.')
                        .next()
                        .unwrap_or(s)
                        .to_ascii_uppercase()
                        .as_str(),
                    "CON"
                        | "PRN"
                        | "AUX"
                        | "NUL"
                        | "COM1"
                        | "COM2"
                        | "COM3"
                        | "COM4"
                        | "COM5"
                        | "COM6"
                        | "COM7"
                        | "COM8"
                        | "COM9"
                        | "LPT1"
                        | "LPT2"
                        | "LPT3"
                        | "LPT4"
                        | "LPT5"
                        | "LPT6"
                        | "LPT7"
                        | "LPT8"
                        | "LPT9"
                )
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        #[test]
        fn safe_paths_always_stay_under_the_workspace(parts in prop::collection::vec(segment_strategy(), 1..8)) {
            let temp = tempfile::tempdir().map_err(|e| TestCaseError::fail(e.to_string()))?;
            let workspace = Workspace::new(temp.path()).map_err(|e| TestCaseError::fail(e.to_string()))?;
            let joined = parts.join("/");

            let safe = SafePath::parse(&joined).map_err(|e| TestCaseError::fail(e.to_string()))?;
            prop_assert_eq!(safe.as_str(), joined.as_str());
            prop_assert_eq!(safe.depth(), parts.len());

            let resolved = workspace.resolve(&safe).map_err(|e| TestCaseError::fail(e.to_string()))?;
            prop_assert!(resolved.starts_with(workspace.root()));
            prop_assert_eq!(&resolved, &workspace.root().join(&joined));
        }

        #[test]
        fn traversal_or_absolute_paths_are_rejected(
            parts in prop::collection::vec(prop_oneof![Just(".."), Just("."), Just(""), Just("a"), Just("b"), Just("C:"), Just("\\\\server")], 1..8),
            leading in prop_oneof![Just(""), Just("/"), Just("\\\\"), Just("a/")],
        ) {
            let joined = format!("{leading}{}", parts.join("/"));
            if let Ok(safe) = SafePath::parse(&joined) {
                prop_assert!(!safe.as_str().split('/').any(|part| part == ".."));
                prop_assert!(!safe.as_str().starts_with('/'));
                prop_assert!(!safe.as_str().contains('\\'));
                prop_assert!(!safe.as_str().contains(':'));
            }
        }
    }

    #[test]
    fn rejects_unsafe_forms() {
        for raw in [
            "",
            "/etc/passwd",
            "../escape",
            "a/../../escape",
            "a\\..\\escape",
            "C:\\Windows\\win.ini",
            "\\\\server\\share\\file",
            "folder/file:stream",
            "CON",
            "folder/NUL.txt",
            "trailing./file",
            "trailing /file",
            "nul\0byte",
        ] {
            assert!(SafePath::parse(raw).is_err(), "{raw:?} should be rejected");
        }
    }

    #[test]
    fn normalizes_dots_and_separators() {
        let path = SafePath::parse("./folder\\sub//file.txt").expect("safe path");
        assert_eq!(path.as_str(), "folder/sub/file.txt");
        assert_eq!(path.depth(), 3);
        assert!(!path.has_git_component());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinks_inside_the_workspace() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().expect("tempdir");
        let outside = tempfile::tempdir().expect("outside");
        let workspace = Workspace::new(temp.path()).expect("workspace");
        symlink(outside.path(), temp.path().join("escape")).expect("symlink");

        let path = SafePath::parse("escape/file.txt").expect("safe path");
        assert_eq!(workspace.resolve(&path), Err(PathError::Symlink));
    }
}

//! # Path
//!
//! Path related utilities

use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use typed_path::{TypedPath, TypedPathBuf};

/// Absolutize target path if relative.
/// For example:
///
/// ```rust
/// assert_eq!(absolutize(&Path::new("/home/omar"), &Path::new("readme.txt")).as_path(), Path::new("/home/omar/readme.txt"));
/// assert_eq!(absolutize(&Path::new("/home/omar"), &Path::new("/tmp/readme.txt")).as_path(), Path::new("/tmp/readme.txt"));
/// ```
pub fn absolutize(wrkdir: &Path, target: &Path) -> PathBuf {
    let raw = match target.is_absolute() {
        true => target.to_path_buf(),
        false => {
            let mut p: PathBuf = wrkdir.to_path_buf();
            p.push(target);
            p
        }
    };
    normalize(&raw)
}

/// Interprets remote roots using the same syntax as the protocol backends.
fn remote_path(path: &Path) -> TypedPath<'_> {
    let bytes = path.as_os_str().as_encoded_bytes();
    if !bytes.starts_with(b"/") && remotefs::path::ensure_absolute(path).is_ok() {
        TypedPath::windows(bytes)
    } else {
        TypedPath::unix(bytes)
    }
}

fn into_os_path(path: TypedPathBuf) -> PathBuf {
    // SAFETY: All components come from OsStr::as_encoded_bytes on this platform.
    // Joining and normalizing only remove components or insert ASCII separators.
    unsafe { OsString::from_encoded_bytes_unchecked(path.into_vec()) }.into()
}

/// Absolutizes a remote path and resolves dot components within its root.
pub fn absolutize_remote(wrkdir: &Path, target: &Path) -> PathBuf {
    let joined = join_remote(wrkdir, target);
    into_os_path(remote_path(&joined).normalize())
}

/// Joins remote paths using the base's syntax. An absolute target replaces the base.
pub fn join_remote(base: &Path, name: impl AsRef<Path>) -> PathBuf {
    let name = name.as_ref();
    if remotefs::path::ensure_absolute(name).is_ok() {
        return name.to_path_buf();
    }
    into_os_path(remote_path(base).join(name.as_os_str().as_encoded_bytes()))
}

/// Join `name` to `base`, which lives on a remote filesystem when `remote` is true.
///
/// Remote paths are joined with [`join_remote`], local ones with [`Path::join`].
///
/// `name` is used as-is, so it may contain separators or be absolute. Use it only for
/// names typed by the user; for the name of an entry listed by the other side of a
/// transfer use [`join_entry_path`].
pub fn join_path(base: &Path, name: impl AsRef<Path>, remote: bool) -> PathBuf {
    if remote {
        join_remote(base, name)
    } else {
        base.join(name)
    }
}

/// Why a file name received from a server can't be used on the local filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InvalidName {
    #[error("the name is empty")]
    Empty,
    #[error("\".\" and \"..\" are not file names")]
    DotName,
    #[error("the name contains a path separator")]
    Separator,
    #[error("the name contains ':'")]
    Colon,
    #[error("the name contains control characters")]
    ControlChar,
    #[error("the name contains characters not allowed on Windows")]
    WindowsInvalidChar,
    #[error("the name is reserved on Windows")]
    WindowsReserved,
    #[error("the name ends with a dot or a space")]
    TrailingDotOrSpace,
    #[error("the path leaves the destination directory")]
    OutsideDestination,
}

/// Checks that `name`, the name of an entry listed by a remote server, is a single
/// path component that can be created on the local filesystem.
///
/// On every platform it rejects an empty name, `.`, `..`, and names containing `/` or
/// control characters (NUL included). On Windows it also applies [`check_windows_name`]
/// (`\`, `:`, device names…). On Unix `\` and `:` are ordinary characters that can't
/// leave the directory, so names like `12:30.log` stay valid there.
pub fn sanitize_remote_entry_name(name: &str) -> Result<&str, InvalidName> {
    if name.is_empty() {
        return Err(InvalidName::Empty);
    }
    if name == "." || name == ".." {
        return Err(InvalidName::DotName);
    }
    if name.contains('/') {
        return Err(InvalidName::Separator);
    }
    if name.chars().any(char::is_control) {
        return Err(InvalidName::ControlChar);
    }
    #[cfg(windows)]
    check_windows_name(name)?;
    Ok(name)
}

/// Windows-only rules for a file name: `\` (path separator), `:` (drive prefix or NTFS
/// alternate data stream), device names (`CON`, `NUL`, `COM1`, `CONIN$`…, with or without
/// an extension), names ending with a dot or a space, and `<>"|?*`.
///
/// Kept separate from [`sanitize_remote_entry_name`] so that it can be tested on every
/// platform, but it is only enforced on Windows: on other systems these names are
/// ordinary files (`a:b`, `aux.c`, `con.h`) and rejecting them would break legitimate
/// downloads.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn check_windows_name(name: &str) -> Result<(), InvalidName> {
    const RESERVED: [&str; 7] = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$"];
    if name.contains('\\') {
        return Err(InvalidName::Separator);
    }
    if name.contains(':') {
        return Err(InvalidName::Colon);
    }
    if name.contains(['<', '>', '"', '|', '?', '*']) {
        return Err(InvalidName::WindowsInvalidChar);
    }
    if name.ends_with(['.', ' ']) {
        return Err(InvalidName::TrailingDotOrSpace);
    }
    // The device name is matched on the part before the first dot, ignoring case and
    // trailing spaces (`con.txt`, `NUL .tar.gz`).
    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    let stem = stem.to_ascii_uppercase();
    let is_numbered_device = ["COM", "LPT"].iter().any(|prefix| {
        stem.strip_prefix(prefix).is_some_and(|n| {
            matches!(n, "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9")
                || matches!(n, "\u{b9}" | "\u{b2}" | "\u{b3}")
        })
    });
    if RESERVED.contains(&stem.as_str()) || is_numbered_device {
        return Err(InvalidName::WindowsReserved);
    }
    Ok(())
}

/// Returns whether `path` lies strictly inside `base`, comparing the paths lexically
/// after [`normalize`].
pub fn is_within(base: &Path, path: &Path) -> bool {
    let base = normalize(base);
    let path = normalize(path);
    path != base && path.starts_with(&base)
}

/// Joins the name of an entry received from a server to the local directory `base`.
///
/// The name must pass [`sanitize_remote_entry_name`], and the result must stay inside
/// `base` (see [`is_within`]).
pub fn join_local_entry(base: &Path, name: &str) -> Result<PathBuf, InvalidName> {
    let path = base.join(sanitize_remote_entry_name(name)?);
    if is_within(base, &path) {
        Ok(path)
    } else {
        Err(InvalidName::OutsideDestination)
    }
}

/// Joins the name of an entry listed by the source side of a transfer to the destination
/// directory `base`, which lives on a remote filesystem when `remote` is true.
///
/// Remote destinations get the name unchanged through [`join_remote`]; local ones go
/// through [`join_local_entry`].
pub fn join_entry_path(base: &Path, name: &str, remote: bool) -> Result<PathBuf, InvalidName> {
    if remote {
        Ok(join_remote(base, name))
    } else {
        join_local_entry(base, name)
    }
}

/// Normalize a path by resolving `.` and `..` components lexically
/// (without touching the filesystem).
pub fn normalize(path: &Path) -> PathBuf {
    let mut parts: Vec<Component> = Vec::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                // Pop the last normal component; never pop past root
                if let Some(Component::Normal(_)) = parts.last() {
                    parts.pop();
                }
            }
            Component::CurDir => {} // skip `.`
            other => parts.push(other),
        }
    }
    parts.iter().collect()
}

/// This function will get the difference from path `path` to `base`. Basically will remove `base` from `path`
///
/// For example:
///
/// ```rust
/// assert_eq!(diff_paths(&Path::new("/foo/bar"), &Path::new("/")).as_path(), Path::new("foo/bar"));
/// assert_eq!(diff_paths(&Path::new("/foo/bar"), &Path::new("/foo")).as_path(), Path::new("bar"));
/// ```
///
/// This function has been written by <https://github.com/Manishearth>
/// and is licensed under the APACHE-2/MIT license <https://github.com/Manishearth/pathdiff>
pub fn diff_paths<P>(path: P, base: P) -> Option<PathBuf>
where
    P: AsRef<Path>,
{
    let path = path.as_ref();
    let base = base.as_ref();

    if path.is_absolute() != base.is_absolute() {
        if path.is_absolute() {
            Some(PathBuf::from(path))
        } else {
            None
        }
    } else {
        let mut ita = path.components();
        let mut itb = base.components();
        let mut comps: Vec<Component> = vec![];
        loop {
            match (ita.next(), itb.next()) {
                (None, None) => break,
                (Some(a), None) => {
                    comps.push(a);
                    comps.extend(ita.by_ref());
                    break;
                }
                (None, _) => comps.push(Component::ParentDir),
                (Some(a), Some(b)) if comps.is_empty() && a == b => (),
                (Some(a), Some(Component::CurDir)) => comps.push(a),
                (Some(_), Some(Component::ParentDir)) => return None,
                (Some(a), Some(_)) => {
                    comps.push(Component::ParentDir);
                    for _ in itb {
                        comps.push(Component::ParentDir);
                    }
                    comps.push(a);
                    comps.extend(ita.by_ref());
                    break;
                }
            }
        }
        Some(comps.iter().map(|c| c.as_os_str()).collect())
    }
}

/// Returns whether `p` is child (direct/indirect) of ancestor `ancestor`
pub fn is_child_of<P: AsRef<Path>>(p: P, ancestor: P) -> bool {
    p.as_ref().ancestors().any(|x| x == ancestor.as_ref())
}

#[cfg(test)]
mod test {

    use super::*;

    #[test]
    fn absolutize_path() {
        assert_eq!(
            absolutize(Path::new("/home/omar"), Path::new("readme.txt")).as_path(),
            Path::new("/home/omar/readme.txt")
        );
        assert_eq!(
            absolutize(Path::new("/home/omar"), Path::new("/tmp/readme.txt")).as_path(),
            Path::new("/tmp/readme.txt")
        );
    }

    #[test]
    fn absolutize_resolves_parent_dir() {
        assert_eq!(
            absolutize(Path::new("/home/omar"), Path::new("..")).as_path(),
            Path::new("/home")
        );
        assert_eq!(
            absolutize(Path::new("/home/omar"), Path::new("../docs")).as_path(),
            Path::new("/home/docs")
        );
        assert_eq!(
            absolutize(Path::new("/home"), Path::new("..")).as_path(),
            Path::new("/")
        );
    }

    #[test]
    fn absolutize_resolves_current_dir() {
        assert_eq!(
            absolutize(Path::new("/home/omar"), Path::new(".")).as_path(),
            Path::new("/home/omar")
        );
        assert_eq!(
            absolutize(Path::new("/home/omar"), Path::new("./docs")).as_path(),
            Path::new("/home/omar/docs")
        );
    }

    #[test]
    fn normalize_path() {
        assert_eq!(normalize(Path::new("/a/b/../c")), Path::new("/a/c"));
        assert_eq!(normalize(Path::new("/a/b/./c")), Path::new("/a/b/c"));
        assert_eq!(normalize(Path::new("/a/b/c/../..")), Path::new("/a"));
        assert_eq!(normalize(Path::new("/")), Path::new("/"));
        // Parent beyond root stays at root
        assert_eq!(normalize(Path::new("/..")), Path::new("/"));
    }

    #[test]
    fn calc_diff_paths() {
        assert_eq!(
            diff_paths(&Path::new("/foo/bar"), &Path::new("/"))
                .unwrap()
                .as_path(),
            Path::new("foo/bar")
        );
        assert_eq!(
            diff_paths(&Path::new("/foo/bar"), &Path::new("/foo"))
                .unwrap()
                .as_path(),
            Path::new("bar")
        );
        assert_eq!(
            diff_paths(&Path::new("/foo/bar/chiedo.gif"), &Path::new("/"))
                .unwrap()
                .as_path(),
            Path::new("foo/bar/chiedo.gif")
        );
    }

    #[test]
    fn join_remote_uses_forward_slash() {
        // compared as strings: `Path` equality ignores the separator on Windows
        let join = |base: &str, name: &str| -> String {
            join_remote(Path::new(base), name)
                .to_str()
                .unwrap()
                .to_string()
        };
        assert_eq!(
            join("/home/user/tmp", "file.txt"),
            "/home/user/tmp/file.txt"
        );
        assert_eq!(
            join("/home/user/tmp/", "file.txt"),
            "/home/user/tmp/file.txt"
        );
        assert_eq!(join("/", "file.txt"), "/file.txt");
        assert_eq!(join("", "file.txt"), "file.txt");
        assert_eq!(join("/home", "dir/file.txt"), "/home/dir/file.txt");
        // like `Path::join`, an absolute name replaces the base
        assert_eq!(join("/home", "/etc/hosts"), "/etc/hosts");
    }

    #[test]
    fn absolutize_remote_uses_forward_slash() {
        // compared as strings: `Path` equality ignores the separator on Windows
        let abs = |wrkdir: &str, target: &str| -> String {
            absolutize_remote(Path::new(wrkdir), Path::new(target))
                .to_str()
                .unwrap()
                .to_string()
        };
        assert_eq!(abs("/home/omar", "readme.txt"), "/home/omar/readme.txt");
        assert_eq!(abs("/home/omar", "/tmp/readme.txt"), "/tmp/readme.txt");
        assert_eq!(abs("/home/omar", "docs/a/b"), "/home/omar/docs/a/b");
        assert_eq!(abs("/home/omar", ".."), "/home");
        assert_eq!(abs("/home/omar", "../docs"), "/home/docs");
        assert_eq!(abs("/home/omar", "./docs/../src"), "/home/omar/src");
        assert_eq!(abs("/home/omar/", "docs"), "/home/omar/docs");
        assert_eq!(abs("/home/omar", "/tmp//a/./b/"), "/tmp/a/b");
        assert_eq!(abs("/", "docs"), "/docs");
        assert_eq!(abs("/home", "../../.."), "/");
        assert_eq!(abs("/home/omar", "."), "/home/omar");
    }

    #[test]
    fn remote_windows_roots() {
        for (root, file) in [
            (r"C:\", r"C:\logs"),
            (r"\\host\share", r"\\host\share\logs"),
        ] {
            assert_eq!(join_remote(Path::new("/cwd"), file).as_os_str(), file);
            assert_eq!(
                absolutize_remote(Path::new("/cwd"), Path::new(file)).as_os_str(),
                file
            );
            assert_eq!(
                absolutize_remote(Path::new(root), Path::new(r"..\..\logs")).as_os_str(),
                file
            );
        }
        assert_eq!(
            absolutize_remote(Path::new("/cwd"), Path::new(r"a\b")).as_os_str(),
            r"/cwd/a\b"
        );
    }

    #[cfg(unix)]
    #[test]
    fn remote_paths_preserve_non_utf8() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let base = Path::new(OsStr::from_bytes(b"/home/\xff"));
        let name = Path::new(OsStr::from_bytes(b"a\xfe"));
        let expected = OsStr::from_bytes(b"/home/\xff/a\xfe");
        assert_eq!(join_remote(base, name).as_os_str(), expected);
        assert_eq!(
            absolutize_remote(base, Path::new(OsStr::from_bytes(b"old/../a\xfe"))).as_os_str(),
            expected
        );
    }

    #[test]
    fn sanitize_accepts_ordinary_names() {
        for name in [
            "file.txt",
            "my file (1).tar.gz",
            ".bashrc",
            "...",
            "zażółć gęślą jaźń.txt",
            "日本語ファイル.md",
            "emoji 🦀.rs",
        ] {
            assert_eq!(sanitize_remote_entry_name(name), Ok(name), "{name}");
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn sanitize_does_not_apply_windows_rules_elsewhere() {
        for name in [
            "aux.c",
            "con.txt",
            "CONIN$",
            "trailing dot.",
            "trailing space ",
            "12:30.log",
            "1700000000.M1P2.host:2,S",
            r"a\b",
            r"..\..\x.bat",
            r"C:\x",
        ] {
            assert_eq!(sanitize_remote_entry_name(name), Ok(name), "{name}");
        }
    }

    #[test]
    fn sanitize_rejects_unsafe_names() {
        for (name, reason) in [
            ("", InvalidName::Empty),
            (".", InvalidName::DotName),
            ("..", InvalidName::DotName),
            ("a/b", InvalidName::Separator),
            ("/etc/passwd", InvalidName::Separator),
            ("x\u{0}y", InvalidName::ControlChar),
            ("x\ny", InvalidName::ControlChar),
            ("x\u{7f}", InvalidName::ControlChar),
            ("x\u{9b}y", InvalidName::ControlChar),
        ] {
            assert_eq!(sanitize_remote_entry_name(name), Err(reason), "{name:?}");
        }
    }

    #[test]
    fn windows_rules() {
        for (name, reason) in [
            (r"..\..\x.bat", InvalidName::Separator),
            (r"C:\x", InvalidName::Separator),
            (r"a\b", InvalidName::Separator),
            ("C:", InvalidName::Colon),
            ("12:30.log", InvalidName::Colon),
            ("file.txt:stream", InvalidName::Colon),
        ] {
            assert_eq!(check_windows_name(name), Err(reason), "{name:?}");
        }
        for name in [
            "con.txt",
            "CON",
            "nul",
            "Aux.tar.gz",
            "COM1",
            "lpt9.log",
            "com\u{b9}",
            "CONIN$",
            "conout$.txt",
            "Clock$",
        ] {
            assert_eq!(
                check_windows_name(name),
                Err(InvalidName::WindowsReserved),
                "{name}"
            );
        }
        assert_eq!(
            check_windows_name("NUL .txt"),
            Err(InvalidName::WindowsReserved)
        );
        assert_eq!(
            check_windows_name("x."),
            Err(InvalidName::TrailingDotOrSpace)
        );
        assert_eq!(
            check_windows_name("x "),
            Err(InvalidName::TrailingDotOrSpace)
        );
        assert_eq!(
            check_windows_name("a?b"),
            Err(InvalidName::WindowsInvalidChar)
        );
        for name in [
            "console.txt",
            "COM10",
            "lpt",
            "nul_file",
            "CONIN",
            "clock",
            "my file.txt",
            "zażółć.txt",
        ] {
            assert_eq!(check_windows_name(name), Ok(()), "{name}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn sanitize_applies_windows_rules_on_windows() {
        assert_eq!(
            sanitize_remote_entry_name(r"..\..\x.bat"),
            Err(InvalidName::Separator)
        );
        assert_eq!(sanitize_remote_entry_name("a:b"), Err(InvalidName::Colon));
        assert_eq!(
            sanitize_remote_entry_name("con.txt"),
            Err(InvalidName::WindowsReserved)
        );
        assert_eq!(
            sanitize_remote_entry_name("x."),
            Err(InvalidName::TrailingDotOrSpace)
        );
    }

    #[test]
    fn join_local_entry_stays_in_base() {
        let base = Path::new("downloads").join("tmp");
        assert_eq!(
            join_local_entry(&base, "zażółć 1.txt"),
            Ok(base.join("zażółć 1.txt"))
        );
        for name in ["a/b", "..", "/etc/passwd", "x\u{0}y"] {
            assert!(join_local_entry(&base, name).is_err(), "{name:?}");
        }
        // `\` and `:` are separators/prefixes only on Windows
        for name in [r"..\..\x.bat", r"C:\x", "12:30.log"] {
            let joined = join_local_entry(&base, name);
            if cfg!(windows) {
                assert!(joined.is_err(), "{name:?}");
            } else {
                // a single, ordinary file name inside `base` on Unix
                assert_eq!(joined, Ok(base.join(name)), "{name:?}");
                assert!(is_within(&base, &base.join(name)));
            }
        }
    }

    #[test]
    fn join_entry_path_keeps_remote_names_unchanged() {
        // remote destinations get the name as the server sent it, with forward slashes
        assert_eq!(
            join_entry_path(Path::new("/home/user"), "a:b", true)
                .unwrap()
                .as_os_str(),
            "/home/user/a:b"
        );
        assert_eq!(
            join_entry_path(Path::new("/home/user"), "a/b", false),
            Err(InvalidName::Separator)
        );
    }

    #[test]
    fn is_within_checks_lexically() {
        let base = Path::new("/home/user/dl");
        assert!(is_within(base, Path::new("/home/user/dl/a")));
        assert!(is_within(base, Path::new("/home/user/dl/a/./b")));
        assert!(!is_within(base, Path::new("/home/user/dl")));
        assert!(!is_within(base, Path::new("/home/user/dl/..")));
        assert!(!is_within(base, Path::new("/home/user/dl/../x")));
        assert!(!is_within(base, Path::new("/home/user/dl2")));
        assert!(!is_within(base, Path::new("/etc/passwd")));
    }

    #[test]
    fn should_tell_whether_path_is_child_of() {
        assert!(is_child_of(
            Path::new("/home/foo/foo.txt"),
            Path::new("/home"),
        ));
        assert!(is_child_of(
            Path::new("/home/foo/foo.txt"),
            Path::new("/home/foo/"),
        ));
        assert!(is_child_of(
            Path::new("/home/foo/foo.txt"),
            Path::new("/home/foo/foo.txt"),
        ));
        assert!(!is_child_of(
            Path::new("/home/foo/foo.txt"),
            Path::new("/tmp"),
        ));
    }
}

//! ## Editor
//!
//! Runs the text editor configured by the user.
//!
//! The editor is started directly with [`Command`] instead of exporting it through `$EDITOR`,
//! because modifying the environment of a multi-threaded process is unsound.

use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Opens `file` with the configured `editor` and waits for it to exit.
///
/// `editor` is a command line: the program, optionally followed by arguments
/// (e.g. `code --wait`). The program can be a name looked up in `PATH` or a path;
/// a path containing spaces must be quoted, unless it is the whole command line.
///
/// When `editor` is empty or its program cannot be found, the editor is chosen like
/// the `edit` crate does: `$VISUAL`, `$EDITOR`, then a list of well-known editors.
///
/// The caller must restore the terminal (leave raw mode / alternate screen) before calling
/// this function, and set it up again afterwards.
pub fn edit_file(editor: &Path, file: &Path) -> io::Result<()> {
    let Some(mut command) = editor_command(editor, file) else {
        if !editor.as_os_str().is_empty() {
            warn!(
                "Text editor {} not found; falling back to $VISUAL/$EDITOR",
                editor.display()
            );
        }
        return edit::edit_file(file);
    };
    debug!("Running text editor: {command:?}");
    let status = command
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "editor '{}' exited with error: {status}",
            editor.display()
        )))
    }
}

/// Writes `text` to a temporary file, opens it with [`edit_file`] and returns the edited text.
///
/// The temporary file is created with owner-only permissions and removed afterwards.
pub fn edit_text(editor: &Path, text: &str) -> io::Result<String> {
    let mut file = tempfile::Builder::new().tempfile()?;
    file.write_all(text.as_bytes())?;
    file.flush()?;
    let path = file.into_temp_path();
    edit_file(editor, &path)?;
    let edited = fs::read_to_string(&path)?;
    path.close()?;
    Ok(edited)
}

/// Builds the command which opens `file` with `editor`.
///
/// Returns `None` when `editor` is empty or its program cannot be found.
fn editor_command(editor: &Path, file: &Path) -> Option<Command> {
    let (program, args) = parse_editor(editor)?;
    let mut command = Command::new(program);
    command.args(args).arg(file);
    Some(command)
}

/// Splits the configured editor into the program to run and its arguments.
fn parse_editor(editor: &Path) -> Option<(PathBuf, Vec<String>)> {
    // A path to an existing file is used as is, even if it contains spaces
    // (e.g. `C:\Program Files\Notepad++\notepad++.exe`).
    if editor.is_file() {
        return Some((editor.to_path_buf(), Vec::new()));
    }
    let mut parts = split_command_line(editor.to_str()?).into_iter();
    let program = resolve_program(parts.next()?.as_ref())?;
    Some((program, parts.collect()))
}

/// Resolves `program` in `PATH` (with `PATHEXT` on Windows, so `code` finds `code.cmd`),
/// or as a path to an existing file.
fn resolve_program(program: &OsStr) -> Option<PathBuf> {
    which::which(program).ok().or_else(|| {
        let path = PathBuf::from(program);
        path.is_file().then_some(path)
    })
}

/// Splits a command line into words.
///
/// Words are separated by whitespace, as the `edit` crate does. Single or double quotes group
/// a word containing spaces; there are no escape sequences, so Windows paths can be written
/// as they are. If a quote is not closed, the line is split on whitespace only.
fn split_command_line(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut quote: Option<char> = None;
    for c in line.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => word.push(c),
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                in_word = true;
            }
            None if c.is_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut word));
                    in_word = false;
                }
            }
            None => {
                word.push(c);
                in_word = true;
            }
        }
    }
    if quote.is_some() {
        return line.split_whitespace().map(String::from).collect();
    }
    if in_word {
        words.push(word);
    }
    words
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use pretty_assertions::assert_eq;
    use tempfile::TempDir;

    use super::*;

    /// Creates an executable file named `name` in a new temporary directory.
    fn fake_editor(name: &str) -> (TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(name);
        fs::write(&path, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        (dir, path)
    }

    fn args_of(command: &Command) -> Vec<OsString> {
        command.get_args().map(OsStr::to_os_string).collect()
    }

    #[test]
    fn should_split_on_whitespace() {
        assert_eq!(split_command_line("vim"), vec!["vim"]);
        assert_eq!(split_command_line("code --wait"), vec!["code", "--wait"]);
        assert_eq!(
            split_command_line("  code.cmd   -n\t-w "),
            vec!["code.cmd", "-n", "-w"]
        );
        assert!(split_command_line("").is_empty());
        assert!(split_command_line("   ").is_empty());
    }

    #[test]
    fn should_group_quoted_words() {
        assert_eq!(
            split_command_line(r#""C:\Program Files\Editor\editor.exe" -w"#),
            vec![r"C:\Program Files\Editor\editor.exe", "-w"]
        );
        assert_eq!(
            split_command_line("'/opt/my editor/bin/ed' --wait"),
            vec!["/opt/my editor/bin/ed", "--wait"]
        );
        assert_eq!(
            split_command_line(r#"ed --title="a b""#),
            vec!["ed", "--title=a b"]
        );
        assert_eq!(split_command_line(r#"ed """#), vec!["ed", ""]);
    }

    #[test]
    fn should_split_on_whitespace_when_quote_is_not_closed() {
        assert_eq!(
            split_command_line("/home/o'brien/vim -n"),
            vec!["/home/o'brien/vim", "-n"]
        );
    }

    #[test]
    fn should_build_command_for_editor_path() {
        let (_dir, editor) = fake_editor("editor");
        let file = Path::new("/tmp/file.txt");

        let command = editor_command(&editor, file).unwrap();

        assert_eq!(command.get_program(), editor.as_os_str());
        assert_eq!(args_of(&command), vec![file.as_os_str().to_os_string()]);
    }

    #[test]
    fn should_build_command_for_unquoted_path_with_spaces() {
        let (_dir, editor) = fake_editor("my editor");
        let file = Path::new("file.txt");

        let command = editor_command(&editor, file).unwrap();

        assert_eq!(command.get_program(), editor.as_os_str());
        assert_eq!(args_of(&command), vec![OsString::from("file.txt")]);
    }

    #[test]
    fn should_build_command_with_arguments() {
        let (_dir, editor) = fake_editor("my editor");
        let line = format!("\"{}\" --wait -n", editor.display());
        let file = Path::new("file.txt");

        let command = editor_command(Path::new(&line), file).unwrap();

        assert_eq!(command.get_program(), editor.as_os_str());
        assert_eq!(
            args_of(&command),
            vec![
                OsString::from("--wait"),
                OsString::from("-n"),
                OsString::from("file.txt")
            ]
        );
    }

    #[test]
    fn should_not_build_command_for_empty_or_missing_editor() {
        let file = Path::new("file.txt");
        assert!(editor_command(Path::new(""), file).is_none());
        assert!(editor_command(Path::new("   "), file).is_none());
        assert!(
            editor_command(Path::new("termscp-editor-that-does-not-exist --wait"), file).is_none()
        );
    }

    #[cfg(unix)]
    #[test]
    fn should_run_editor_and_return_edited_text() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("append editor.sh");
        fs::write(&script, "printf 'edited\\n' >> \"$1\"\n").unwrap();
        // Run the script through `sh`, which also exercises argument parsing
        let editor = format!("sh '{}'", script.display());

        let edited = edit_text(Path::new(&editor), "# placeholder\n").unwrap();

        assert_eq!(edited, "# placeholder\nedited\n");
    }

    #[cfg(unix)]
    #[test]
    fn should_report_editor_failure() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("failing-editor.sh");
        fs::write(&script, "exit 3\n").unwrap();
        let editor = format!("sh '{}'", script.display());
        let file = dir.path().join("file.txt");
        fs::write(&file, "").unwrap();

        assert!(edit_file(Path::new(&editor), &file).is_err());
    }
}

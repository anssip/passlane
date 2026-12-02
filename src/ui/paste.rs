//! Reading one long pasted line at the terminal without echoing it
//! (passlane#100).
//!
//! The approval ceremonies paste opaque blobs of several hundred
//! characters — an approval response, a pairing response, an enrollment
//! blob. A line editor that redraws its prompt per keystroke cannot keep
//! up with input that wraps over several terminal rows: `inquire::Text`
//! left one partial copy of the paste behind per character. Nobody edits
//! such a blob by hand, and nobody reads it, so it is read here the way a
//! password is: the terminal's echo is off, nothing of the paste is ever
//! written to the screen — at any width, whatever its length — and one
//! line confirms what arrived. That also keeps the blob out of the
//! terminal's scrollback.
//!
//! The terminal is taken out of canonical mode for the read: the kernel's
//! canonical line buffer is bounded (1024 bytes on macOS), and a longer
//! paste would be cut short there.

use zeroize::Zeroizing;

/// What one input byte did to the line being read.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    Continue,
    Done,
    Cancelled,
}

/// Where the reader is inside a terminal escape sequence. Sequences are
/// dropped whole: arrow keys, and the bracketed-paste markers
/// (`ESC [ 200 ~` … `ESC [ 201 ~`) of a terminal that has the mode on.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum Escape {
    None,
    /// Just saw ESC.
    Started,
    /// Inside `ESC [ …`, until its final byte.
    Csi,
    /// After `ESC O`: one more byte follows.
    Ss3,
}

/// The line as it accumulates, byte by byte — the whole input handling,
/// separate from the terminal so it is testable without one.
struct PastedLine {
    bytes: Zeroizing<Vec<u8>>,
    escape: Escape,
}

impl PastedLine {
    fn new() -> Self {
        Self {
            bytes: Zeroizing::new(Vec::new()),
            escape: Escape::None,
        }
    }

    fn feed(&mut self, byte: u8) -> Step {
        // Enter and Ctrl+C always mean what they say: neither is ever
        // part of an escape sequence, so one that follows a lone Escape
        // keypress or a cut-off sequence ends that sequence instead of
        // being swallowed by it — the prompt must never be left waiting
        // on a line the person has ended, or refuse to cancel.
        if matches!(byte, b'\n' | b'\r' | 0x03) {
            self.escape = Escape::None;
        }
        match self.escape {
            Escape::Started => {
                self.escape = match byte {
                    b'[' => Escape::Csi,
                    b'O' => Escape::Ss3,
                    _ => Escape::None,
                };
                return Step::Continue;
            }
            Escape::Csi => {
                if (0x40..=0x7e).contains(&byte) {
                    self.escape = Escape::None;
                }
                return Step::Continue;
            }
            Escape::Ss3 => {
                self.escape = Escape::None;
                return Step::Continue;
            }
            Escape::None => {}
        }
        match byte {
            b'\n' | b'\r' => Step::Done,
            // Ctrl+C: echo and signals are off, so it arrives as a byte.
            0x03 => Step::Cancelled,
            // Ctrl+D: end of input — a cancel on an empty line.
            0x04 if self.bytes.is_empty() => Step::Cancelled,
            0x04 => Step::Done,
            0x1b => {
                self.escape = Escape::Started;
                Step::Continue
            }
            // Backspace: one whole character, not one byte of it.
            0x7f | 0x08 => {
                while let Some(removed) = self.bytes.pop() {
                    if removed & 0xc0 != 0x80 {
                        break;
                    }
                }
                Step::Continue
            }
            // Ctrl+U: start over.
            0x15 => {
                self.clear();
                Step::Continue
            }
            // Any other control character is not part of a blob.
            byte if byte < 0x20 => Step::Continue,
            byte => {
                self.bytes.push(byte);
                Step::Continue
            }
        }
    }

    /// Drop what was read so far, scrubbing it: a paste is secret
    /// material until recognized otherwise.
    fn clear(&mut self) {
        use zeroize::Zeroize;
        // `Vec::zeroize` scrubs and empties; the explicit clear states
        // the part the next paste depends on.
        self.bytes.zeroize();
        self.bytes.clear();
    }

    /// The line read: trimmed, `None` when nothing but whitespace came.
    fn finish(self) -> Option<String> {
        let text = Zeroizing::new(String::from_utf8_lossy(&self.bytes).into_owned());
        let trimmed = text.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    }
}

/// Read one line from `input`, a byte at a time so nothing past the
/// line's end is consumed (what follows belongs to the next prompt).
/// `None` when it was cancelled — Ctrl+C, end of input, a read error —
/// or empty.
fn read_line_from(input: &mut impl std::io::Read) -> Option<String> {
    let mut line = PastedLine::new();
    let mut byte = [0u8; 1];
    loop {
        match input.read(&mut byte) {
            // End of input ends the line like Ctrl+D does.
            Ok(0) => return line.finish(),
            Ok(_) => match line.feed(byte[0]) {
                Step::Continue => {}
                Step::Done => return line.finish(),
                Step::Cancelled => return None,
            },
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
}

/// The confirmation shown in place of the paste: the count lets a
/// truncated paste be noticed. It does not name what was pasted — the
/// caller has not looked yet, and a prompt for a response is also where
/// request links and sheet secrets land (passlane#88, #92).
fn confirmation(line: &str) -> String {
    format!("Received {} characters.", line.chars().count())
}

/// The prompt line: says that the input stays invisible, so a paste that
/// shows nothing is not taken for one that did not land.
fn prompt_line(prompt: &str) -> String {
    format!("> {prompt} [input is not shown]: ")
}

#[cfg(unix)]
mod terminal {
    use std::io::Read;
    use std::os::fd::AsRawFd;

    /// Stdin with echo, canonical line assembly and signal keys off;
    /// the previous settings are restored when this is dropped.
    pub(super) struct SilentStdin {
        fd: i32,
        saved: libc::termios,
    }

    impl SilentStdin {
        /// `None` when stdin is not a terminal (or cannot be switched).
        pub(super) fn enter() -> Option<Self> {
            let fd = std::io::stdin().as_raw_fd();
            // SAFETY: `termios` is plain data that tcgetattr fills in;
            // fd is the process's own stdin.
            let mut saved: libc::termios = unsafe { std::mem::zeroed() };
            if unsafe { libc::tcgetattr(fd, &mut saved) } != 0 {
                return None;
            }
            let mut silent = saved;
            // ECHO off: nothing of the paste reaches the screen. ICANON
            // off: no kernel line buffer to overflow. ISIG off: Ctrl+C
            // is read as a byte and cancels the prompt, instead of
            // killing the process with the terminal left silent.
            silent.c_lflag &= !(libc::ECHO | libc::ECHONL | libc::ICANON | libc::ISIG);
            // Enter arrives as a line feed whatever the terminal sends
            // — and it does arrive: an inherited IGNCR (`stty igncr`)
            // would discard the carriage return before ICRNL sees it and
            // leave the prompt waiting forever, and INLCR would turn a
            // pasted line feed into a carriage return.
            silent.c_iflag &= !(libc::IGNCR | libc::INLCR);
            silent.c_iflag |= libc::ICRNL;
            silent.c_cc[libc::VMIN] = 1;
            silent.c_cc[libc::VTIME] = 0;
            // TCSANOW: input already typed ahead is kept, not flushed.
            // SAFETY: a valid termios for the same fd.
            if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &silent) } != 0 {
                return None;
            }
            Some(Self { fd, saved })
        }
    }

    impl Drop for SilentStdin {
        fn drop(&mut self) {
            // SAFETY: restores the settings read from this fd.
            unsafe {
                libc::tcsetattr(self.fd, libc::TCSANOW, &self.saved);
            }
        }
    }

    impl Read for SilentStdin {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            // Straight from the descriptor: std's stdin is buffered and
            // would swallow input meant for the prompt after this one.
            // SAFETY: the buffer is valid for `buffer.len()` bytes.
            let read = unsafe { libc::read(self.fd, buffer.as_mut_ptr().cast(), buffer.len()) };
            if read < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(read as usize)
            }
        }
    }
}

/// Ask for one long pasted line — an approval response, a pairing
/// response, an enrollment blob — without echoing it, and confirm it
/// with "Received N characters." on stderr. Returns the line
/// trimmed; `None` when stdin is not a terminal, the prompt was
/// cancelled (Ctrl+C, Ctrl+D) or the line was empty.
#[cfg(unix)]
pub fn read_pasted_line(prompt: &str) -> Option<String> {
    use std::io::Write;

    let mut stdin = terminal::SilentStdin::enter()?;
    let mut stderr = std::io::stderr();
    let _ = write!(stderr, "{}", prompt_line(prompt));
    let _ = stderr.flush();
    let line = read_line_from(&mut stdin);
    drop(stdin);
    // The Enter that ended the line was not echoed: end the prompt's
    // line here, so whatever is printed next starts on its own.
    match &line {
        Some(line) => eprintln!("\n{}", confirmation(line)),
        None => eprintln!(),
    }
    line
}

/// Without termios the line editor is all there is.
#[cfg(not(unix))]
pub fn read_pasted_line(prompt: &str) -> Option<String> {
    match inquire::Text::new(prompt).prompt() {
        Ok(text) if !text.trim().is_empty() => Some(text.trim().to_string()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(input: &[u8]) -> Option<String> {
        read_line_from(&mut &input[..])
    }

    #[test]
    fn a_long_paste_is_read_whole_up_to_the_line_end() {
        // Longer than the kernel's canonical line buffer (1024 on macOS)
        // and than any terminal is wide.
        let blob = "Ab9-_".repeat(600);
        let mut input = blob.clone().into_bytes();
        input.push(b'\n');
        assert_eq!(read(&input), Some(blob));
    }

    #[test]
    fn only_the_line_is_consumed() {
        // What follows the line's end belongs to the next prompt.
        let mut input: &[u8] = b"first\rsecond\n";
        assert_eq!(read_line_from(&mut input).as_deref(), Some("first"));
        assert_eq!(input, b"second\n");
    }

    #[test]
    fn surrounding_whitespace_is_trimmed_and_an_empty_line_cancels() {
        assert_eq!(read(b"  blob \n").as_deref(), Some("blob"));
        assert_eq!(read(b"\n"), None);
        assert_eq!(read(b"   \n"), None);
    }

    #[test]
    fn ctrl_c_cancels_even_after_input() {
        assert_eq!(read(b"half a blo\x03b\n"), None);
    }

    #[test]
    fn ctrl_d_and_end_of_input_end_the_line() {
        assert_eq!(read(b"\x04rest\n"), None);
        assert_eq!(read(b"blob\x04").as_deref(), Some("blob"));
        assert_eq!(read(b"blob").as_deref(), Some("blob"));
        assert_eq!(read(b""), None);
    }

    #[test]
    fn backspace_removes_one_character_and_ctrl_u_the_line() {
        assert_eq!(read(b"abcx\x7f\n").as_deref(), Some("abc"));
        assert_eq!(read("abé\x7f\x08\n".as_bytes()).as_deref(), Some("a"));
        assert_eq!(read(b"\x7f\x7fa\n").as_deref(), Some("a"));
        assert_eq!(read(b"wrong paste\x15right\n").as_deref(), Some("right"));
    }

    #[test]
    fn after_ctrl_u_the_line_starts_empty() {
        let mut line = PastedLine::new();
        for byte in *b"wrong paste" {
            line.feed(byte);
        }
        assert_eq!(line.feed(0x15), Step::Continue);
        assert!(line.bytes.is_empty(), "nothing of the old line is left");
        for byte in *b"right" {
            line.feed(byte);
        }
        assert_eq!(line.finish().as_deref(), Some("right"));
    }

    #[test]
    fn escape_sequences_and_control_characters_are_dropped() {
        // Bracketed-paste markers around the paste, an arrow key, an
        // application-mode arrow key, a stray tab and bell.
        assert_eq!(
            read(b"\x1b[200~blob\x1b[201~\x1b[A\x1bOB\t\x07-tail\n").as_deref(),
            Some("blob-tail")
        );
    }

    #[test]
    fn enter_and_ctrl_c_are_never_swallowed_by_an_escape_sequence() {
        // A lone Escape keypress, a cut-off CSI and a cut-off SS3, each
        // followed by Enter: the line ends there, with what was typed.
        for cut_off in [&b"\x1b"[..], b"\x1b[", b"\x1b[20", b"\x1bO"] {
            for enter in [b'\n', b'\r'] {
                let mut input = b"blob".to_vec();
                input.extend_from_slice(cut_off);
                input.push(enter);
                let mut rest: &[u8] = &input;
                assert_eq!(read_line_from(&mut rest).as_deref(), Some("blob"));
                assert!(rest.is_empty(), "the Enter ended the line");
            }
            // And Ctrl+C still cancels.
            let mut input = b"blob".to_vec();
            input.extend_from_slice(cut_off);
            input.extend_from_slice(b"\x03more\n");
            assert_eq!(read(&input), None);
        }
        // The sequence is over: what follows the next line is not eaten.
        let mut line = PastedLine::new();
        assert_eq!(line.feed(0x1b), Step::Continue);
        assert_eq!(line.feed(b'\r'), Step::Done);
        assert_eq!(line.escape, Escape::None);
    }

    #[test]
    fn the_confirmation_counts_characters_and_never_shows_the_paste() {
        let line = "sécret-blob";
        let shown = confirmation(line);
        assert_eq!(shown, "Received 11 characters.");
        assert!(!shown.contains(line));
    }

    #[test]
    fn the_prompt_says_the_input_stays_invisible() {
        assert_eq!(
            prompt_line("Paste the response"),
            "> Paste the response [input is not shown]: "
        );
    }
}

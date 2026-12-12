//! Bounded, login-owned SSH terminals. No caller-controlled executable or target.
use crate::web_security::{hex, Security};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::process::Stdio;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::io::unix::AsyncFd;
use tokio::process::{Child, Command};
use tokio::sync::Notify;

pub const MAX_SESSIONS: usize = 2;
pub const IDLE_SECONDS: u64 = 600;
pub const MAX_AGE_SECONDS: u64 = 3600;
const OUTPUT_CAP: usize = 256 * 1024;
const RESPONSE_CAP: usize = 32 * 1024;
const INPUT_CAP: usize = 4096;
const GUARD_LINE_CAP: usize = 16 * 1024;
const GUARD_PASTE_CAP: usize = 64 * 1024;
const BASE: &str = "/Plugin/sr7410-ssh/web-ssh";
const PASTE_START: &[u8] = b"\x1b[200~";
const PASTE_END: &[u8] = b"\x1b[201~";
type ApiResult<T> = Result<T, (u16, &'static str)>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenRequest {
    pub password: String,
    pub captcha: Option<crate::web_security::CaptchaProof>,
    pub cols: u16,
    pub rows: u16,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IoRequest {
    pub id: String,
    pub cursor: u64,
    #[serde(default)]
    pub input: String,
    pub cols: Option<u16>,
    pub rows: Option<u16>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloseRequest {
    pub id: String,
}
#[derive(Serialize)]
pub struct Reply {
    pub id: String,
    pub cursor: u64,
    pub output: String,
    pub closed: bool,
    pub truncated: bool,
    pub input_blocked: bool,
    pub input_notice: Option<String>,
}
struct Output {
    bytes: VecDeque<u8>,
    first: u64,
    closed: bool,
    last_input: Instant,
    last_contact: Instant,
    requests: VecDeque<Instant>,
}
impl Output {
    fn append(&mut self, bytes: &[u8]) {
        self.bytes.extend(bytes);
        if self.bytes.len() > OUTPUT_CAP {
            let remove = self.bytes.len() - OUTPUT_CAP;
            self.bytes.drain(..remove);
            self.first += remove as u64;
        }
    }
    fn reply(&self, id: &str, cursor: u64) -> ApiResult<Reply> {
        let end = self.first + self.bytes.len() as u64;
        if cursor > end {
            return Err((400, "终端输出游标无效"));
        }
        let start = cursor.max(self.first);
        let bytes: Vec<u8> = self
            .bytes
            .iter()
            .skip((start - self.first) as usize)
            .take(RESPONSE_CAP)
            .copied()
            .collect();
        Ok(Reply {
            id: id.into(),
            cursor: start + bytes.len() as u64,
            output: STANDARD.encode(&bytes),
            closed: self.closed && start + bytes.len() as u64 == end,
            truncated: cursor < self.first,
            input_blocked: false,
            input_notice: None,
        })
    }
}
struct Terminal {
    id: String,
    owner: String,
    created: Instant,
    output: Mutex<Output>,
    guard: Option<Mutex<InputGuard>>,
    pty: Mutex<Option<Arc<AsyncFd<File>>>>,
    operation: tokio::sync::Mutex<()>,
    stop: Notify,
    done: Notify,
}

/// A conservative shadow of the current terminal input line. Bytes are still
/// sent as typed so shell echo and interactive use stay responsive. At submit,
/// recognizable destructive lines are cleared with Ctrl-U instead of Enter.
/// This is a best-effort convenience filter, not a shell sandbox.
#[derive(Default, Clone)]
struct InputGuard {
    line: Vec<u8>,
    cursor: usize,
    unknown: bool,
    escape: Vec<u8>,
    paste: Option<Vec<u8>>,
    discard_paste: bool,
    paste_tail: Vec<u8>,
    after_cr: bool,
}
#[derive(Default)]
struct FilteredInput {
    bytes: Vec<u8>,
    notice: Vec<u8>,
    blocked: usize,
}
impl InputGuard {
    fn feed(&mut self, input: &[u8]) -> FilteredInput {
        let mut result = FilteredInput::default();
        for &byte in input {
            if self.paste.is_some() || self.discard_paste {
                self.feed_paste(byte, &mut result);
            } else if !self.escape.is_empty() || byte == 0x1b {
                self.feed_escape(byte, &mut result);
            } else {
                self.feed_plain(byte, &mut result);
            }
        }
        result
    }

    fn feed_escape(&mut self, byte: u8, result: &mut FilteredInput) {
        self.escape.push(byte);
        if PASTE_START.starts_with(&self.escape) {
            if self.escape.as_slice() == PASTE_START {
                self.escape.clear();
                self.paste = Some(Vec::new());
                self.paste_tail.clear();
            }
            return;
        }
        if self.escape.first() == Some(&0x1b) && self.escape.len() == 1 {
            return;
        }
        if self.escape.starts_with(b"\x1b[") {
            if self.escape.len() == 2 {
                return;
            }
            if self.escape.len() > 24 {
                self.unknown = true;
                result.bytes.extend_from_slice(&self.escape);
                self.escape.clear();
                return;
            }
            let final_byte = *self.escape.last().unwrap();
            if !(0x40..=0x7e).contains(&final_byte) {
                return;
            }
            let sequence = self.escape[2..].to_vec();
            self.apply_csi(&sequence);
            result.bytes.extend_from_slice(&self.escape);
            self.escape.clear();
            return;
        }
        // Application cursor keys are common in interactive shells. We can
        // track horizontal movement; history navigation is intentionally
        // fail-closed because it replaces the editor line from shell history.
        if self.escape.starts_with(b"\x1bO") && self.escape.len() == 2 {
            return;
        }
        if self.escape.starts_with(b"\x1bO") && self.escape.len() == 3 {
            match self.escape[2] {
                b'C' => self.move_right(),
                b'D' => self.move_left(),
                b'H' => self.cursor = 0,
                b'F' => self.cursor = self.line.len(),
                b'A' | b'B' => self.unknown = true,
                _ => self.unknown = true,
            }
            result.bytes.extend_from_slice(&self.escape);
            self.escape.clear();
            return;
        }
        self.unknown = true;
        result.bytes.extend_from_slice(&self.escape);
        self.escape.clear();
    }

    fn apply_csi(&mut self, sequence: &[u8]) {
        match sequence {
            b"D" => self.move_left(),
            b"C" => self.move_right(),
            b"H" | b"1~" | b"7~" => self.cursor = 0,
            b"F" | b"4~" | b"8~" => self.cursor = self.line.len(),
            b"3~" => self.delete_at_cursor(),
            b"A" | b"B" => self.unknown = true,
            _ => self.unknown = true,
        }
    }

    fn feed_paste(&mut self, byte: u8, result: &mut FilteredInput) {
        if self.discard_paste {
            self.paste_tail.push(byte);
            if self.paste_tail.len() > PASTE_END.len() {
                self.paste_tail.remove(0);
            }
            if self.paste_tail.ends_with(PASTE_END) {
                self.discard_paste = false;
                self.paste_tail.clear();
                self.report_block(result, "粘贴内容过长，已丢弃");
            }
            return;
        }
        let paste = self.paste.as_mut().unwrap();
        paste.push(byte);
        if paste.ends_with(PASTE_END) {
            let paste = self.paste.take().unwrap();
            let body_len = paste.len() - PASTE_END.len();
            let body = &paste[..body_len];
            let mut candidate = self.clone();
            candidate.paste = None;
            candidate.escape.clear();
            let mut checked = FilteredInput::default();
            for &b in body {
                if b == 0x1b {
                    candidate.unknown = true;
                    continue;
                }
                candidate.feed_plain(b, &mut checked);
            }
            if checked.blocked > 0 || candidate.unknown || high_risk_shell_line(&candidate.line) {
                self.report_block(result, "检测到高风险或无法安全识别的命令，已阻止粘贴");
                self.paste_tail.clear();
                return;
            }
            *self = candidate;
            result.bytes.extend_from_slice(PASTE_START);
            result.bytes.extend_from_slice(body);
            result.bytes.extend_from_slice(PASTE_END);
            self.paste_tail.clear();
            return;
        }
        if paste.len() > GUARD_PASTE_CAP {
            self.paste = None;
            self.discard_paste = true;
            self.paste_tail.clear();
            self.paste_tail.push(byte);
        }
    }

    fn feed_plain(&mut self, byte: u8, result: &mut FilteredInput) {
        if byte == b'\n' && self.after_cr {
            self.after_cr = false;
            return;
        }
        let was_cr = byte == b'\r';
        match byte {
            b'\r' | b'\n' => {
                if self.unknown || high_risk_shell_line(&self.line) {
                    let reason = if self.unknown {
                        "当前行包含无法安全识别的编辑键，请重新输入"
                    } else {
                        "检测到高风险命令，已阻止执行"
                    };
                    self.block_line(result, reason);
                } else {
                    result.bytes.push(byte);
                    self.reset_line();
                }
            }
            0x7f | 0x08 => {
                self.backspace();
                result.bytes.push(byte);
            }
            0x15 => {
                // Ctrl-U: readline / tty kill-line
                self.line.drain(..self.cursor);
                self.cursor = 0;
                result.bytes.push(byte);
            }
            0x17 => {
                // Ctrl-W: erase the preceding whitespace-delimited word
                while self.cursor > 0 && self.line[self.cursor - 1].is_ascii_whitespace() {
                    self.backspace();
                }
                while self.cursor > 0 && !self.line[self.cursor - 1].is_ascii_whitespace() {
                    self.backspace();
                }
                result.bytes.push(byte);
            }
            0x01 => {
                self.cursor = 0;
                result.bytes.push(byte);
            } // Ctrl-A
            0x05 => {
                self.cursor = self.line.len();
                result.bytes.push(byte);
            } // Ctrl-E
            0x02 => {
                self.move_left();
                result.bytes.push(byte);
            } // Ctrl-B
            0x06 => {
                self.move_right();
                result.bytes.push(byte);
            } // Ctrl-F
            0x0b => {
                self.line.truncate(self.cursor);
                result.bytes.push(byte);
            } // Ctrl-K
            0x04 => {
                self.delete_at_cursor();
                result.bytes.push(byte);
            } // Ctrl-D
            0x03 => {
                self.reset_line();
                result.bytes.push(byte);
            } // Ctrl-C
            0x0c => result.bytes.push(byte), // Ctrl-L only redraws the screen.
            0x00 => result.bytes.push(byte), // The tty discards NUL; keep scanning visible text.
            0x20..=0x7e | 0x80..=0xff => {
                if self.line.len() < GUARD_LINE_CAP {
                    self.line.insert(self.cursor, byte);
                    self.cursor += 1;
                } else {
                    self.unknown = true;
                }
                result.bytes.push(byte);
            }
            _ => {
                self.unknown = true;
                result.bytes.push(byte);
            }
        }
        self.after_cr = was_cr;
    }

    fn block_line(&mut self, result: &mut FilteredInput, reason: &'static str) {
        // Clear both sides of the cursor. This also resynchronizes after an
        // editor key changed the remote line in a way we could not track.
        result.bytes.extend_from_slice(&[0x01, 0x0b]);
        self.report_block(result, reason);
        self.reset_line();
    }

    fn report_block(&mut self, result: &mut FilteredInput, reason: &'static str) {
        result.blocked += 1;
        result
            .notice
            .extend_from_slice("\r\n[Web SSH 保护] ".as_bytes());
        result.notice.extend_from_slice(reason.as_bytes());
        result.notice.extend_from_slice("；未执行。\r\n".as_bytes());
    }

    fn reset_line(&mut self) {
        self.line.clear();
        self.cursor = 0;
        self.unknown = false;
        self.after_cr = false;
    }

    fn move_left(&mut self) {
        if self.cursor > 0 {
            self.cursor -= 1;
            while self.cursor > 0 && self.line[self.cursor] & 0xc0 == 0x80 {
                self.cursor -= 1;
            }
        }
    }
    fn move_right(&mut self) {
        if self.cursor < self.line.len() {
            self.cursor += 1;
            while self.cursor < self.line.len() && self.line[self.cursor] & 0xc0 == 0x80 {
                self.cursor += 1;
            }
        }
    }
    fn backspace(&mut self) {
        if self.cursor == 0 {
            return;
        }
        let end = self.cursor;
        self.move_left();
        self.line.drain(self.cursor..end);
    }
    fn delete_at_cursor(&mut self) {
        if self.cursor >= self.line.len() {
            return;
        }
        let start = self.cursor;
        self.move_right();
        self.line.drain(start..self.cursor);
        self.cursor = start;
    }
}

fn high_risk_shell_line(raw: &[u8]) -> bool {
    high_risk_shell_line_depth(raw, 0)
}

fn high_risk_shell_line_depth(raw: &[u8], depth: usize) -> bool {
    if depth >= 8 {
        return true;
    }
    let line = String::from_utf8_lossy(raw);
    if has_risky_substitution(&line, depth) || has_risky_group(&line, depth) {
        return true;
    }
    let Some(segments) = shell_segments(&line) else {
        return true;
    };
    segments.iter().any(|segment| risky_segment(segment, depth))
}

fn has_risky_substitution(line: &str, depth: usize) -> bool {
    if depth >= 8 {
        return true;
    }
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut quote = 0u8;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if b == b'\\' && quote != b'\'' {
            escaped = true;
            i += 1;
            continue;
        }
        if quote == b'\'' {
            if b == b'\'' {
                quote = 0;
            }
            i += 1;
            continue;
        }
        if quote != 0 && b == quote {
            quote = 0;
            i += 1;
            continue;
        }
        if quote == 0 && (b == b'\'' || b == b'"') {
            quote = b;
            i += 1;
            continue;
        }
        if b == b'`' {
            if let Some(end) = bytes[i + 1..].iter().position(|b| *b == b'`') {
                if high_risk_shell_line_depth(&bytes[i + 1..i + 1 + end], depth + 1) {
                    return true;
                }
                i += end + 2;
                continue;
            }
            return true;
        }
        if b == b'$' && bytes.get(i + 1) == Some(&b'(') {
            let mut nesting = 1usize;
            let mut quote = 0u8;
            let mut escaped = false;
            let start = i + 2;
            let mut end = start;
            while end < bytes.len() {
                let b = bytes[end];
                if escaped {
                    escaped = false;
                    end += 1;
                    continue;
                }
                if b == b'\\' && quote != b'\'' {
                    escaped = true;
                    end += 1;
                    continue;
                }
                if quote == b'\'' {
                    if b == b'\'' {
                        quote = 0;
                    }
                    end += 1;
                    continue;
                }
                if quote != 0 {
                    if b == quote {
                        quote = 0;
                    }
                    end += 1;
                    continue;
                }
                if b == b'\'' || b == b'"' {
                    quote = b;
                    end += 1;
                    continue;
                }
                if b == b'(' {
                    nesting += 1;
                }
                if b == b')' {
                    nesting -= 1;
                    if nesting == 0 {
                        break;
                    }
                }
                end += 1;
            }
            if nesting != 0 || high_risk_shell_line_depth(&bytes[start..end], depth + 1) {
                return true;
            }
            i = end + 1;
            continue;
        }
        i += 1;
    }
    false
}

fn has_risky_group(line: &str, depth: usize) -> bool {
    if depth >= 8 {
        return true;
    }
    let bytes = line.as_bytes();
    let mut quote = 0u8;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if b == b'\\' && quote != b'\'' {
            escaped = true;
            i += 1;
            continue;
        }
        if quote == b'\'' {
            if b == b'\'' {
                quote = 0;
            }
            i += 1;
            continue;
        }
        if quote != 0 {
            if b == quote {
                quote = 0;
            }
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' {
            quote = b;
            i += 1;
            continue;
        }
        let open = if b == b'{' && bytes.get(i.wrapping_sub(1)) != Some(&b'$') {
            Some(b'}')
        } else if b == b'(' {
            Some(b')')
        } else {
            None
        };
        if let Some(close) = open {
            let start = i + 1;
            let mut nesting = 1usize;
            let mut q = 0u8;
            let mut esc = false;
            let mut end = start;
            while end < bytes.len() {
                let c = bytes[end];
                if esc {
                    esc = false;
                    end += 1;
                    continue;
                }
                if c == b'\\' && q != b'\'' {
                    esc = true;
                    end += 1;
                    continue;
                }
                if q == b'\'' {
                    if c == b'\'' {
                        q = 0;
                    }
                    end += 1;
                    continue;
                }
                if q != 0 {
                    if c == q {
                        q = 0;
                    }
                    end += 1;
                    continue;
                }
                if c == b'\'' || c == b'"' {
                    q = c;
                    end += 1;
                    continue;
                }
                if c == b {
                    nesting += 1;
                }
                if c == close {
                    nesting -= 1;
                    if nesting == 0 {
                        break;
                    }
                }
                end += 1;
            }
            if nesting != 0 {
                return true;
            }
            let body = &bytes[start..end];
            let expansion = if b == b'{' && body.contains(&b',') {
                body.iter()
                    .map(|c| if *c == b',' { b' ' } else { *c })
                    .collect::<Vec<_>>()
            } else {
                body.to_vec()
            };
            if high_risk_shell_line_depth(&expansion, depth + 1) {
                return true;
            }
            i = end + 1;
            continue;
        }
        i += 1;
    }
    false
}

fn shell_segments(line: &str) -> Option<Vec<Vec<String>>> {
    let mut segments = Vec::new();
    let mut segment = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut chars = line.chars().peekable();
    let mut escaped = false;
    while let Some(ch) = chars.next() {
        if escaped {
            // A trailing backslash or continuation changes shell parsing across
            // input lines. The caller rejects incomplete lines conservatively.
            if ch != '\n' {
                word.push(ch);
            }
            escaped = false;
            continue;
        }
        if quote == Some('\'') {
            if ch == '\'' {
                quote = None;
            } else {
                word.push(ch);
            }
            continue;
        }
        if ch == '\\' && quote != Some('\'') {
            escaped = true;
            continue;
        }
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else {
                word.push(ch);
            }
            continue;
        }
        if ch == '\'' || ch == '"' {
            quote = Some(ch);
            continue;
        }
        if ch == '#' && word.is_empty() {
            break;
        }
        if ch.is_whitespace() || matches!(ch, '<' | '>') {
            if !word.is_empty() {
                segment.push(std::mem::take(&mut word));
            }
            continue;
        }
        if matches!(ch, ';' | '|' | '&') {
            if !word.is_empty() {
                segment.push(std::mem::take(&mut word));
            }
            if !segment.is_empty() {
                segments.push(std::mem::take(&mut segment));
            }
            while chars.peek().is_some_and(|next| *next == ch) {
                chars.next();
            }
            continue;
        }
        word.push(ch);
    }
    if !word.is_empty() {
        segment.push(word);
    }
    if escaped || quote.is_some() {
        return None;
    }
    if !segment.is_empty() {
        segments.push(segment);
    }
    Some(segments)
}

fn risky_segment(words: &[String], depth: usize) -> bool {
    if words.is_empty() {
        return false;
    }
    if depth >= 8 {
        return true;
    }
    let mut i = 0;
    while i < words.len() && is_assignment(&words[i]) {
        i += 1;
    }
    if i < words.len() && (words[i].contains('$') || words[i].contains('`')) {
        return true;
    }
    while i < words.len() {
        let command = command_name(&words[i]);
        match command {
            "sudo" | "doas" => {
                i += 1;
                while i < words.len() && words[i].starts_with('-') {
                    let option = words[i].as_str();
                    i += 1;
                    if matches!(
                        option,
                        "-u" | "--user"
                            | "-g"
                            | "--group"
                            | "-h"
                            | "--host"
                            | "-p"
                            | "--prompt"
                            | "-C"
                            | "--close-from"
                            | "-R"
                            | "--chroot"
                            | "--role"
                            | "--type"
                    ) && i < words.len()
                    {
                        i += 1;
                    }
                }
            }
            "nohup" | "time" | "exec" => {
                i += 1;
                while i < words.len() && words[i].starts_with('-') {
                    i += 1;
                }
            }
            "command" => {
                i += 1;
                while i < words.len() && words[i].starts_with('-') {
                    i += 1;
                }
            }
            "env" => {
                i += 1;
                while i < words.len() && (words[i].starts_with('-') || is_assignment(&words[i])) {
                    i += 1;
                }
            }
            "busybox" => {
                i += 1;
                if i < words.len() && words[i] == "rm" {
                    continue;
                }
            }
            _ => break,
        }
    }
    if i >= words.len() {
        return false;
    }
    let command = command_name(&words[i]);
    if matches!(command, "sh" | "ash" | "bash" | "dash") {
        if let Some(c) = words[i + 1..]
            .iter()
            .position(|w| w == "-c" || w == "-lc" || w == "-ic")
        {
            return words
                .get(i + 2 + c)
                .is_some_and(|script| high_risk_shell_line_depth(script.as_bytes(), depth + 1));
        }
    }
    if command == "eval" {
        return true;
    }
    if command == "alias" {
        return words[i + 1..]
            .iter()
            .filter_map(|word| word.split_once('=').map(|(_, value)| value))
            .any(|value| high_risk_shell_line_depth(value.as_bytes(), depth + 1));
    }
    if command == "rm" {
        let mut recursive = false;
        let mut targets = Vec::new();
        let mut options = true;
        for word in &words[i + 1..] {
            if options && word == "--" {
                options = false;
                continue;
            }
            if options && word.starts_with('-') && word != "-" {
                recursive |=
                    word == "--recursive" || word.bytes().skip(1).any(|b| b == b'r' || b == b'R');
                continue;
            }
            options = false;
            targets.push(word.as_str());
        }
        return recursive && targets.iter().any(|target| risky_delete_target(target));
    }
    if command == "dd" {
        return words[i + 1..].iter().any(|word| {
            word.strip_prefix("of=")
                .is_some_and(|path| path.starts_with("/dev/"))
        });
    }
    if command == "find"
        && words[i + 1..]
            .iter()
            .any(|word| word == "-delete" || word == "-exec" || word == "-execdir")
    {
        return true;
    }
    if command.starts_with("mkfs")
        || matches!(
            command,
            "wipefs" | "fdisk" | "sfdisk" | "parted" | "mkswap" | "blkdiscard"
        )
    {
        return true;
    }
    false
}

fn command_name(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}
fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty()
            && name.bytes().enumerate().all(|(i, b)| {
                if i == 0 {
                    b.is_ascii_alphabetic() || b == b'_'
                } else {
                    b.is_ascii_alphanumeric() || b == b'_'
                }
            })
    })
}
fn risky_delete_target(target: &str) -> bool {
    if target.contains('$') || target.contains('`') || target.starts_with('~') {
        return true;
    }
    if target.starts_with('{') && target.contains('/') {
        return true;
    }
    if target == "." || target == ".." || target.split('/').any(|part| part == "..") {
        return true;
    }
    let normalized = if target.starts_with('/') {
        let mut parts = Vec::new();
        for part in target.split('/') {
            match part {
                "" | "." => {}
                ".." => {
                    parts.pop();
                }
                _ => parts.push(part),
            }
        }
        format!("/{}", parts.join("/"))
    } else {
        target.to_string()
    };
    let critical = [
        "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/mnt", "/opt", "/Plugin",
        "/proc", "/root", "/run", "/sbin", "/sys", "/usr", "/var",
    ];
    if critical
        .iter()
        .any(|base| normalized == *base || normalized.starts_with(&format!("{base}/")))
    {
        return true;
    }
    if target.starts_with('/')
        && target[1..]
            .split('/')
            .next()
            .is_some_and(|first| first.chars().any(|c| matches!(c, '*' | '?' | '[' | '{')))
    {
        return true;
    }
    false
}
pub struct Terminals {
    sessions: Mutex<HashMap<String, Arc<Terminal>>>,
    #[cfg(test)]
    test_shell: bool,
}
impl Default for Terminals {
    fn default() -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            #[cfg(test)]
            test_shell: false,
        }
    }
}
impl Terminals {
    #[cfg(test)]
    pub fn for_test_shell() -> Arc<Self> {
        Arc::new(Self {
            sessions: Mutex::new(HashMap::new()),
            test_shell: true,
        })
    }
    pub fn available(&self) -> bool {
        #[cfg(test)]
        if self.test_shell {
            return true;
        }
        use std::os::unix::fs::MetadataExt;
        let uid = unsafe { libc::geteuid() };
        let safe = |path: &str, directory: bool, private: bool| {
            std::fs::symlink_metadata(path).is_ok_and(|m| {
                m.uid() == uid
                    && !m.file_type().is_symlink()
                    && (if directory { m.is_dir() } else { m.is_file() })
                    && m.mode() & (if private { 0o077 } else { 0o022 }) == 0
            })
        };
        [
            "/Plugin",
            "/Plugin/sr7410-ssh",
            BASE,
            &format!("{BASE}/home"),
            &format!("{BASE}/home/.ssh"),
        ]
        .iter()
        .all(|p| safe(p, true, false))
            && safe(&format!("{BASE}/dbclient"), false, false)
            && safe(&format!("{BASE}/login-shell"), false, false)
            && safe(&format!("{BASE}/id_ed25519"), false, true)
            && safe(&format!("{BASE}/home/.ssh/known_hosts"), false, false)
    }
    pub fn open(
        self: &Arc<Self>,
        owner: &str,
        security: &Arc<Security>,
        cols: u16,
        rows: u16,
    ) -> ApiResult<Reply> {
        dimensions(cols, rows)?;
        if !security.session_valid(owner, true) {
            return Err((401, "登录已过期，请重新登录"));
        }
        if !self.available() {
            return Err((503, "SSH 终端运行组件尚未就绪"));
        }
        let mut sessions = self.sessions.lock().unwrap();
        sessions.retain(|_, t| !t.output.lock().unwrap().closed);
        if sessions.values().any(|t| t.owner == owner) {
            return Err((409, "当前登录已有终端，请先断开原终端"));
        }
        if sessions.len() >= MAX_SESSIONS {
            return Err((429, "终端连接数已达上限"));
        }
        let (pty, slave) = open_pty(cols, rows).map_err(|_| (503, "无法分配终端"))?;
        let mut command = self.command().map_err(|_| (503, "无法准备 SSH 客户端"))?;
        command
            .stdin(Stdio::from(
                slave.try_clone().map_err(|_| (503, "无法准备终端"))?,
            ))
            .stdout(Stdio::from(
                slave.try_clone().map_err(|_| (503, "无法准备终端"))?,
            ))
            .stderr(Stdio::from(slave))
            .kill_on_drop(true);
        let parent_pid = unsafe { libc::getpid() };
        unsafe {
            command.pre_exec(move || {
                let mut mask: libc::sigset_t = std::mem::zeroed();
                if libc::sigemptyset(&mut mask) < 0
                    || libc::sigprocmask(libc::SIG_SETMASK, &mask, std::ptr::null_mut()) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) < 0
                    || libc::getppid() != parent_pid
                {
                    return Err(io::Error::other("terminal parent exited"));
                }
                if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                let limit = libc::rlimit {
                    rlim_cur: 256,
                    rlim_max: 256,
                };
                if libc::setrlimit(libc::RLIMIT_NOFILE, &limit) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut random = [0; 32];
        getrandom::getrandom(&mut random).map_err(|_| (503, "无法生成终端会话"))?;
        let child = command.spawn().map_err(|_| (503, "SSH 客户端启动失败"))?;
        let id = hex(&random);
        let now = Instant::now();
        let term = Arc::new(Terminal {
            id: id.clone(),
            owner: owner.into(),
            created: now,
            guard: security
                .settings
                .read()
                .unwrap()
                .high_risk_command_guard
                .then(|| Mutex::new(InputGuard::default())),
            output: Mutex::new(Output {
                bytes: VecDeque::new(),
                first: 0,
                closed: false,
                last_input: now,
                last_contact: now,
                requests: VecDeque::new(),
            }),
            pty: Mutex::new(Some(Arc::new(pty))),
            operation: tokio::sync::Mutex::new(()),
            stop: Notify::new(),
            done: Notify::new(),
        });
        let reply = term.output.lock().unwrap().reply(&id, 0)?;
        sessions.insert(id, term.clone());
        eprintln!("[terminal] local SSH connection opened");
        tokio::spawn(run_terminal(
            term,
            child,
            Arc::downgrade(security),
            Arc::downgrade(self),
        ));
        Ok(reply)
    }
    fn command(&self) -> io::Result<Command> {
        #[cfg(test)]
        if self.test_shell {
            let mut command = Command::new("/bin/sh");
            command
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("TERM", "xterm-256color");
            return Ok(command);
        }
        let user = local_user()?;
        let mut command = Command::new(format!("{BASE}/dbclient"));
        command.args([
            "-t",
            "-p",
            "22",
            "-l",
            &user,
            "-i",
            &format!("{BASE}/id_ed25519"),
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "127.0.0.1",
        ]);
        command
            .env_clear()
            .env("HOME", format!("{BASE}/home"))
            .env("PATH", "/bin:/sbin:/usr/bin:/usr/sbin")
            .env("TERM", "xterm-256color")
            .env("LANG", "C.UTF-8")
            .current_dir(BASE);
        Ok(command)
    }
    fn owned(&self, owner: &str, id: &str) -> ApiResult<Arc<Terminal>> {
        if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err((404, "终端不存在或已失效"));
        }
        self.sessions
            .lock()
            .unwrap()
            .get(id)
            .filter(|t| t.owner == owner)
            .cloned()
            .ok_or((404, "终端不存在或已失效"))
    }
    pub async fn io(&self, owner: &str, request: IoRequest) -> ApiResult<Reply> {
        let term = self.owned(owner, &request.id)?;
        let _operation = term
            .operation
            .try_lock()
            .map_err(|_| (429, "终端请求过于频繁"))?;
        if request.input.len() > 4 * INPUT_CAP.div_ceil(3) {
            return Err((413, "单次终端输入过大"));
        }
        let mut input = STANDARD
            .decode(&request.input)
            .map_err(|_| (400, "终端输入格式无效"))?;
        if input.len() > INPUT_CAP {
            return Err((413, "单次终端输入过大"));
        }
        let size = match (request.cols, request.rows) {
            (None, None) => None,
            (Some(cols), Some(rows)) => {
                dimensions(cols, rows)?;
                Some((cols, rows))
            }
            _ => return Err((400, "终端尺寸无效")),
        };
        {
            let mut output = term.output.lock().unwrap();
            let now = Instant::now();
            output
                .requests
                .retain(|t| now.duration_since(*t) < Duration::from_secs(1));
            if output.requests.len() >= 20 {
                return Err((429, "终端请求过于频繁"));
            }
            output.requests.push_back(now);
            output.reply(&term.id, request.cursor)?;
            output.last_contact = now;
            if !input.is_empty() {
                if output.closed {
                    return Err((409, "终端已断开"));
                }
                output.last_input = now;
            }
        }
        let mut input_blocked = false;
        let mut input_notice = None;
        let mut pending_guard = None;
        if !input.is_empty() {
            if let Some(guard) = term.guard.as_ref() {
                let mut candidate = guard.lock().unwrap().clone();
                let filtered = candidate.feed(&input);
                input = filtered.bytes;
                input_blocked = filtered.blocked > 0;
                if !filtered.notice.is_empty() {
                    input_notice = Some(String::from_utf8_lossy(&filtered.notice).into_owned());
                }
                pending_guard = Some(candidate);
            }
        }
        let pty = term.pty.lock().unwrap().clone();
        if let Some((cols, rows)) = size {
            if let Some(pty) = pty.as_ref() {
                resize(pty, cols, rows).map_err(|_| (503, "终端尺寸更新失败"))?;
            }
        }
        if !input.is_empty() {
            let pty = pty.as_ref().ok_or((409, "终端已断开"))?;
            tokio::time::timeout(Duration::from_secs(1), write_pty(pty, &input))
                .await
                .map_err(|_| (503, "终端暂时无法接收输入，请重新连接"))?
                .map_err(|_| (409, "终端已断开"))?;
        }
        if let (Some(candidate), Some(guard)) = (pending_guard, term.guard.as_ref()) {
            *guard.lock().unwrap() = candidate;
        }
        let mut result = term
            .output
            .lock()
            .unwrap()
            .reply(&term.id, request.cursor)?;
        result.input_blocked = input_blocked;
        result.input_notice = input_notice;
        Ok(result)
    }
    pub async fn close(&self, owner: &str, id: &str) -> ApiResult<()> {
        let term = self.owned(owner, id)?;
        let done = term.done.notified();
        term.stop.notify_one();
        let closed = term.output.lock().unwrap().closed;
        if !closed {
            let _ = tokio::time::timeout(Duration::from_secs(2), done).await;
        }
        self.sessions.lock().unwrap().remove(id);
        Ok(())
    }
}
fn dimensions(cols: u16, rows: u16) -> ApiResult<()> {
    if !(20..=500).contains(&cols) || !(5..=200).contains(&rows) {
        return Err((400, "终端尺寸应为 20–500 列、5–200 行"));
    }
    Ok(())
}
fn local_user() -> io::Result<String> {
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result = std::ptr::null_mut();
    let mut buffer = vec![0; 16384];
    let code = unsafe {
        libc::getpwuid_r(
            libc::geteuid(),
            &mut entry,
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut result,
        )
    };
    if code != 0 || result.is_null() {
        return Err(io::Error::other("local account unavailable"));
    }
    let name = unsafe { std::ffi::CStr::from_ptr(entry.pw_name) }
        .to_str()
        .map_err(io::Error::other)?;
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(io::Error::other("invalid local account"));
    }
    Ok(name.into())
}
fn open_pty(cols: u16, rows: u16) -> io::Result<(AsyncFd<File>, File)> {
    let base = if std::path::Path::new("/var/pts/ptmx").exists() {
        "/var"
    } else {
        "/dev"
    };
    let master = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(format!("{base}/ptmx"))?;
    let mut unlock: libc::c_int = 0;
    let mut number: libc::c_uint = 0;
    if unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSPTLCK, &mut unlock) } < 0
        || unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCGPTN, &mut number) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    let slave = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY | libc::O_CLOEXEC)
        .open(format!("{base}/pts/{number}"))?;
    // The owned File stays open with the same descriptor until AsyncFd drops.
    let master = unsafe { AsyncFd::register(master) }.map_err(io::Error::other)?;
    resize(&master, cols, rows)?;
    Ok((master, slave))
}
fn resize(pty: &AsyncFd<File>, cols: u16, rows: u16) -> io::Result<()> {
    let size = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    if unsafe { libc::ioctl(pty.get_ref().as_raw_fd(), libc::TIOCSWINSZ, &size) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
async fn read_pty(pty: &AsyncFd<File>, buffer: &mut [u8]) -> io::Result<usize> {
    loop {
        let mut ready = pty.readable().await?;
        match ready.try_io(|fd| {
            let n = unsafe {
                libc::read(
                    fd.get_ref().as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                )
            };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }) {
            Ok(result) => return result,
            Err(_) => continue,
        }
    }
}
async fn write_pty(pty: &AsyncFd<File>, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        let mut ready = pty.writable().await?;
        match ready.try_io(|fd| {
            let n = unsafe {
                libc::write(fd.get_ref().as_raw_fd(), bytes.as_ptr().cast(), bytes.len())
            };
            if n < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(n as usize)
            }
        }) {
            Ok(Ok(0)) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Ok(Ok(n)) => bytes = &bytes[n..],
            Ok(Err(error)) => return Err(error),
            Err(_) => continue,
        }
    }
    Ok(())
}
async fn run_terminal(
    term: Arc<Terminal>,
    mut child: Child,
    security: Weak<Security>,
    manager: Weak<Terminals>,
) {
    let pty = term.pty.lock().unwrap().as_ref().unwrap().clone();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut buffer = [0; 8192];
    let mut burst_start = Instant::now();
    let mut burst_bytes = 0;
    loop {
        tokio::select! {
            _ = term.stop.notified() => break,
            _ = tick.tick() => {
                let authorized = security.upgrade().is_some_and(|s| s.session_valid(&term.owner, true));
                let expired = {
                    let output = term.output.lock().unwrap();
                    output.last_input.elapsed() > Duration::from_secs(IDLE_SECONDS)
                        || output.last_contact.elapsed() > Duration::from_secs(30)
                        || term.created.elapsed() > Duration::from_secs(MAX_AGE_SECONDS)
                };
                if !authorized || expired { break; }
            }
            result = read_pty(&pty, &mut buffer) => {
                match result {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if burst_start.elapsed() >= Duration::from_secs(1) { burst_bytes = 0; burst_start = Instant::now(); }
                        burst_bytes += n;
                        if burst_bytes > 2 * 1024 * 1024 { break; }
                        term.output.lock().unwrap().append(&buffer[..n]);
                    }
                }
            }
            _ = child.wait() => {
                // Preserve final command output when the SSH client exits before the last read.
                for _ in 0..32 {
                    match tokio::time::timeout(Duration::from_millis(10), read_pty(&pty, &mut buffer)).await {
                        Ok(Ok(n)) if n > 0 => term.output.lock().unwrap().append(&buffer[..n]),
                        _ => break,
                    }
                }
                break;
            }
        }
    }
    if let Some(pid) = child.id() {
        unsafe {
            libc::kill(-(pid as libc::pid_t), libc::SIGTERM);
        }
        if tokio::time::timeout(Duration::from_millis(500), child.wait())
            .await
            .is_err()
        {
            unsafe {
                libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
            }
            let _ = child.kill().await;
        }
        let _ = child.wait().await;
    }
    term.pty.lock().unwrap().take();
    drop(pty);
    term.output.lock().unwrap().closed = true;
    eprintln!("[terminal] local SSH connection closed");
    term.done.notify_waiters();
    // Retain the final output briefly; a stopped browser cannot retain a PTY indefinitely.
    tokio::time::sleep(Duration::from_secs(30)).await;
    if let Some(manager) = manager.upgrade() {
        manager.sessions.lock().unwrap().remove(&term.id);
    }
}

#[cfg(test)]
#[path = "terminal_tests.rs"]
mod integration_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_is_bounded_and_cursor_detects_loss() {
        let now = Instant::now();
        let mut output = Output {
            bytes: VecDeque::new(),
            first: 0,
            closed: false,
            last_input: now,
            last_contact: now,
            requests: VecDeque::new(),
        };
        output.append(&vec![b'x'; OUTPUT_CAP + 11]);
        assert_eq!(output.bytes.len(), OUTPUT_CAP);
        let reply = output.reply("id", 0).unwrap();
        assert!(reply.truncated);
        assert_eq!(reply.cursor, 11 + RESPONSE_CAP as u64);
        assert!(output.reply("id", OUTPUT_CAP as u64 + 12).is_err());
        assert!(dimensions(0, 65535).is_err());
    }

    #[test]
    fn command_guard_recognizes_common_destructive_lines_and_wrappers() {
        for command in [
            "rm -rf /",
            "rm -fr '/'",
            "rm -r\\f /",
            "rm --recursive /",
            "/bin/rm -rf /",
            "sudo -u root rm -rf /",
            "doas --user root rm -rf /",
            "env HOME=/root rm -rf /",
            "busybox rm -rf /",
            "rm -rf /*",
            "rm -rf {/etc,/var}",
            "rm -rf /tmp/../../etc",
            "rm -rf /etc",
            "rm -rf /Plugin/meridian/meridian",
            "rm -rf /Plugin/meridian/data",
            "mkfs.ext4 /dev/sda",
            "dd if=/dev/zero of=/dev/sda",
            "sh -c 'rm -rf /'",
            "echo $(rm -rf /)",
            "echo \x60rm -rf /\x60",
            "(rm -rf /)",
            "{rm,-rf,/}",
            "echo ok && rm -rf /",
            "printf safe | rm -rf /",
        ] {
            assert!(
                high_risk_shell_line(command.as_bytes()),
                "missed: {command}"
            );
        }
    }

    #[test]
    fn command_guard_allows_quoted_text_and_ordinary_commands() {
        for command in [
            "echo 'rm -rf /'",
            "printf '%s\\n' '$(rm -rf /)'",
            "echo rm -rf /",
            "printf 'hello\\n'",
            "ls -la",
            "rm -rf ./build",
            "/Plugin/meridian/meridian.sh restart",
            "service meridian restart",
        ] {
            assert!(
                !high_risk_shell_line(command.as_bytes()),
                "blocked: {command}"
            );
        }
    }

    #[test]
    fn input_guard_tracks_editing_crlf_and_split_paste() {
        let mut guard = InputGuard::default();
        assert_eq!(guard.feed(b"rm -rf /").bytes, b"rm -rf /");
        assert_eq!(guard.feed(&[0x7f]).bytes, [0x7f]);
        assert_eq!(guard.feed(b"x\r\n").bytes, b"x\r");
        assert!(guard.line.is_empty());
        assert_eq!(guard.feed(b"echo ").bytes, b"echo ");
        assert_eq!(guard.feed(&[0x15]).bytes, [0x15]);
        assert!(guard.line.is_empty());
        assert_eq!(guard.feed(b"echo safe\x00").bytes, b"echo safe\x00");

        let mut paste_guard = InputGuard::default();
        assert!(paste_guard.feed(b"\x1b[200~echo safe").bytes.is_empty());
        let pasted = paste_guard.feed(b"\x1b[201~");
        assert_eq!(pasted.blocked, 0);
        assert_eq!(pasted.bytes, b"\x1b[200~echo safe\x1b[201~");

        let mut risky_paste = InputGuard::default();
        assert!(risky_paste.feed(b"\x1b[200~rm -rf /").bytes.is_empty());
        let blocked = risky_paste.feed(b"\x1b[201~");
        assert_eq!(blocked.blocked, 1);
        assert!(blocked.bytes.is_empty());
        assert!(String::from_utf8_lossy(&blocked.notice).contains("阻止粘贴"));
    }

    #[test]
    fn command_guard_clears_the_whole_remote_line_and_rejects_unknown_keys() {
        let mut guard = InputGuard::default();
        let blocked = guard.feed(b"rm -rf /\x1b[A\r");
        assert_eq!(blocked.blocked, 1);
        assert!(blocked.bytes.ends_with(&[0x01, 0x0b]));
        assert!(guard.line.is_empty());

        let unknown = guard.feed(b"echo safe\x1b[Z\r");
        assert_eq!(unknown.blocked, 1);
        assert!(unknown.bytes.ends_with(&[0x01, 0x0b]));
        assert!(guard.line.is_empty());
    }

    #[test]
    fn cursor_edits_are_reflected_before_command_classification() {
        let mut guard = InputGuard::default();
        guard.feed(b"echo safe");
        guard.feed(b"\x1b[H");
        guard.feed(b"rm -rf /; ");
        assert_eq!(guard.line, b"rm -rf /; echo safe");
        let result = guard.feed(b"\r");
        assert_eq!(result.blocked, 1);
        assert!(guard.line.is_empty());
    }
}

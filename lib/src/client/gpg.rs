//! Optional GPG support through the `gpg` binary.
//!
//! Only read-only and stream-based commands are used: listing keys, encrypting, signing and decrypting, all through
//! stdin/stdout. Nothing here imports, exports, edits, deletes or generates keys, changes the home directory, talks to
//! a keyserver or reads and writes files of the keyring. (gpg and its agent may still keep their own housekeeping
//! files, like the trust database.)

use std::{
    io::Write,
    process::{Command, Stdio},
};

pub const ARMOR_START: &str = "-----BEGIN PGP MESSAGE-----";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    pub fingerprint: String,
    pub uid: String,
}
impl Key {
    pub fn short(&self) -> String {
        let f = &self.fingerprint;
        f[f.len().saturating_sub(16)..].to_string()
    }
}

/// The keys a connection encrypts with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    /// Signs what is sent, and decrypts what arrives.
    pub my: Key,
    /// Everything sent is encrypted to this key.
    pub to: Key,
}

fn gpg() -> Command {
    let mut command = Command::new("gpg");
    command
        .args([
            "--batch",
            "--no-tty",
            "--no-options",
            "--trust-model",
            "always",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

struct Output {
    stdout: Vec<u8>,
    stderr: String,
}

/// runs gpg to the end. blocks (gpg may be waiting for a passphrase), so call it from another thread
fn run(mut command: Command, input: &[u8]) -> Result<Output, String> {
    let mut child = command.spawn().map_err(|e| format!("can't run gpg: {e}"))?;
    let mut stdin = child.stdin.take().ok_or("gpg has no input")?;
    let input = input.to_vec();
    // written from a thread so a full pipe can't deadlock with the output being read
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let output = child
        .wait_with_output()
        .map_err(|e| format!("gpg failed: {e}"))?;
    let _ = writer.join();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if !output.status.success() {
        let reason = stderr
            .lines()
            .rev()
            .find(|l| !l.starts_with("[GNUPG:]") && !l.trim().is_empty())
            .unwrap_or("gpg refused");
        return Err(reason.trim_start_matches("gpg: ").to_string());
    }
    Ok(Output {
        stdout: output.stdout,
        stderr,
    })
}

pub fn available() -> bool {
    let mut command = gpg();
    command.arg("--version");
    run(command, b"").is_ok()
}

pub fn secret_keys() -> Result<Vec<Key>, String> {
    list("--list-secret-keys", "sec")
}

pub fn public_keys() -> Result<Vec<Key>, String> {
    list("--list-keys", "pub")
}

fn list(flag: &str, primary: &str) -> Result<Vec<Key>, String> {
    let mut command = gpg();
    command.args([flag, "--with-colons", "--fixed-list-mode"]);
    let output = run(command, b"")?;
    Ok(parse_keys(
        &String::from_utf8_lossy(&output.stdout),
        primary,
    ))
}

/// Reads `--with-colons` output. Expired, revoked, disabled and invalid keys are skipped, and so are keys that can't
/// encrypt.
pub fn parse_keys(listing: &str, primary: &str) -> Vec<Key> {
    let mut keys = Vec::new();
    let mut current: Option<(Key, bool, bool)> = None;
    let mut want_fpr = false;

    let finish = |current: &mut Option<(Key, bool, bool)>, keys: &mut Vec<Key>| {
        if let Some((key, usable, encrypts)) = current.take()
            && usable
            && encrypts
            && !key.fingerprint.is_empty()
        {
            keys.push(key);
        }
    };

    for line in listing.lines() {
        let f: Vec<&str> = line.split(':').collect();
        match f[0] {
            kind if kind == primary => {
                finish(&mut current, &mut keys);
                let validity = f.get(1).copied().unwrap_or("");
                let caps = f.get(11).copied().unwrap_or("");
                let usable = !validity.contains(['e', 'r', 'd', 'i']);
                current = Some((
                    Key {
                        fingerprint: String::new(),
                        uid: String::new(),
                    },
                    usable,
                    caps.contains(['e', 'E']),
                ));
                want_fpr = true;
            }
            "sub" | "ssb" => {
                let validity = f.get(1).copied().unwrap_or("");
                let caps = f.get(11).copied().unwrap_or("");
                if let Some((_, _, encrypts)) = current.as_mut()
                    && caps.contains(['e', 'E'])
                    && !validity.contains(['e', 'r', 'd', 'i'])
                {
                    *encrypts = true;
                }
                want_fpr = false;
            }
            "fpr" if want_fpr => {
                if let Some((key, _, _)) = current.as_mut() {
                    key.fingerprint = f.get(9).copied().unwrap_or("").to_string();
                }
                want_fpr = false;
            }
            "uid" => {
                let validity = f.get(1).copied().unwrap_or("");
                if let Some((key, _, _)) = current.as_mut()
                    && key.uid.is_empty()
                    && !validity.contains(['r', 'e'])
                {
                    key.uid = unescape(f.get(9).copied().unwrap_or(""));
                }
            }
            _ => {}
        }
    }
    finish(&mut current, &mut keys);
    keys
}

/// gpg writes odd characters in colon listings as `\xNN`.
pub fn unescape(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && bytes.get(i + 1) == Some(&b'x')
            && let Some(hex) = text.get(i + 2..i + 4)
            && let Ok(byte) = u8::from_str_radix(hex, 16)
        {
            out.push(byte);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// encrypts to `choice.to` and signs with `choice.my`, as ASCII armor.
pub fn encrypt(choice: &Choice, text: &str) -> Result<String, String> {
    let mut command = gpg();
    command.args([
        "--armor",
        "--encrypt",
        "--sign",
        "--local-user",
        &choice.my.fingerprint,
        "--recipient",
        &choice.to.fingerprint,
    ]);
    let output = run(command, text.as_bytes())?;
    String::from_utf8(output.stdout).map_err(|_| "gpg gave back something that isn't text".into())
}

/// the plaintext, and who signed it (if anybody did and gpg could check it)
pub fn decrypt(armored: &str) -> Result<(String, Option<String>), String> {
    let mut command = gpg();
    command.args(["--decrypt", "--status-fd", "2"]);
    let output = run(command, armored.as_bytes())?;
    let text =
        String::from_utf8(output.stdout).map_err(|_| "the message isn't text".to_string())?;
    Ok((text, signer(&output.stderr)))
}

/// Reads the `[GNUPG:]` status lines of a decryption.
pub fn signer(status: &str) -> Option<String> {
    let mut who = None;
    for line in status.lines() {
        let Some(line) = line.strip_prefix("[GNUPG:] ") else {
            continue;
        };
        if let Some(rest) = line.strip_prefix("GOODSIG ") {
            let name = rest.split_once(' ').map_or("", |(_, name)| name);
            who = Some(name.to_string());
        } else if line.starts_with("BADSIG ") {
            return Some("BAD signature".into());
        } else if line.starts_with("ERRSIG ") || line.starts_with("NO_PUBKEY ") {
            who.get_or_insert_with(|| "unknown signer".to_string());
        }
    }
    who
}

//! Naming a host key for display on the device: from `known_hosts`, or
//! from the command line of the process that asked for the signature.
//! Shared by the agent and Clavix desktop. Every name found here is the
//! requesting machine's word: the device shows it as unverified.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hmac::{Hmac, Mac};
use sha1::Sha1;

/// The name to suggest for `key_blob`, or `None`. `known_hosts` is the
/// content of the user's file(s), `args` the command line of the calling
/// process (empty when unknown), `sole_hop` whether the request names a
/// single host.
///
/// A plain `known_hosts` entry names the key. A hashed one is named from
/// what the caller was asked to reach, when that hashes to the entry.
/// Failing that (an alias from `~/.ssh/config`, a `HostKeyAlias`, another
/// `known_hosts` file…), the destination typed on an `ssh` command line,
/// when it can only be this host.
pub fn suggested_name(
    known_hosts: &str,
    key_blob: &[u8],
    args: &[String],
    sole_hop: bool,
) -> Option<String> {
    known_host_name(known_hosts, key_blob, &host_candidates(args)).or_else(|| {
        if sole_hop {
            ssh_destination(args)
        } else {
            None
        }
    })
}

/// Look a host key up in an OpenSSH `known_hosts` file and return the
/// first name it is listed under. A hashed entry (`HashKnownHosts yes`,
/// the default on Debian) cannot be read back: it is named only when one
/// of `candidates` hashes to it. Revoked and CA lines are ignored.
pub fn known_host_name(
    known_hosts: &str,
    key_blob: &[u8],
    candidates: &[String],
) -> Option<String> {
    let wanted = STANDARD.encode(key_blob);
    known_hosts.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        let names = fields.next()?;
        let _key_type = fields.next()?;
        if names.starts_with(['#', '@']) || fields.next()? != wanted {
            return None;
        }
        if let Some(hashed) = names.strip_prefix("|1|") {
            // "|1|salt|HMAC-SHA1(salt, name)", both in base64.
            let (salt, hash) = hashed.split_once('|')?;
            let salt = STANDARD.decode(salt).ok()?;
            let hash = STANDARD.decode(hash).ok()?;
            return candidates
                .iter()
                .find(|name| {
                    Hmac::<Sha1>::new_from_slice(&salt).is_ok_and(|mut mac| {
                        mac.update(name.as_bytes());
                        mac.verify_slice(&hash).is_ok()
                    })
                })
                .cloned();
        }
        if names.starts_with('|') {
            return None;
        }
        let name = names.split(',').next()?;
        // "[host]:port" for non-default ports.
        Some(name.to_string())
    })
}

/// Most arguments of a command line looked at, and most names tried.
const MAX_CANDIDATE_ARGS: usize = 64;
pub const MAX_CANDIDATE_HOSTS: usize = 32;
const MAX_CANDIDATE_PORTS: usize = 4;

/// Every host name a command line (of `ssh`, `scp`, `git`…) may be
/// naming, in the forms `known_hosts` uses. Deliberately generous, with
/// no knowledge of any program's options: a candidate is only ever used
/// if it hashes to a `known_hosts` entry, so a wrong guess costs nothing.
pub fn host_candidates(args: &[String]) -> Vec<String> {
    fn push(list: &mut Vec<String>, max: usize, value: &str) {
        let usable = !value.is_empty()
            && !value.starts_with('-')
            && !value.chars().any(|c| c.is_control() || c.is_whitespace());
        if usable && list.len() < max && !list.iter().any(|v| v == value) {
            list.push(value.to_string());
        }
    }
    let is_port = |s: &str| !s.is_empty() && s.len() <= 5 && s.bytes().all(|b| b.is_ascii_digit());

    let mut hosts = Vec::new();
    let mut ports = Vec::new();
    for arg in args.iter().take(MAX_CANDIDATE_ARGS) {
        if arg.is_empty() || arg.len() > 255 {
            continue;
        }
        // "2222" after -p, "-p2222", "-P2222", "-oPort=2222", "Port=2222".
        let port = ["-p", "-P"]
            .iter()
            .find_map(|flag| arg.strip_prefix(flag))
            .or_else(|| arg.rsplit_once('=').map(|(_, value)| value))
            .unwrap_or(arg);
        if is_port(port) {
            push(&mut ports, MAX_CANDIDATE_PORTS, port);
            continue;
        }
        // "host", "user@host", "host:path", "ssh://user@host:port/".
        let lower = arg.to_lowercase();
        let rest = lower.strip_prefix("ssh://").unwrap_or(&lower);
        let rest = rest.split('/').next().unwrap_or(rest);
        let rest = rest.rsplit_once('@').map_or(rest, |(_, host)| host);
        push(&mut hosts, MAX_CANDIDATE_HOSTS, rest);
        if let Some((host, tail)) = rest.split_once(':') {
            push(&mut hosts, MAX_CANDIDATE_HOSTS, host);
            if is_port(tail) {
                push(&mut ports, MAX_CANDIDATE_PORTS, tail);
            }
        }
        if let Some(inner) = rest.strip_prefix('[').and_then(|r| r.split(']').next()) {
            push(&mut hosts, MAX_CANDIDATE_HOSTS, inner);
        }
    }

    let mut candidates = Vec::new();
    for host in &hosts {
        for port in ports.iter().filter(|p| p.as_str() != "22") {
            candidates.push(format!("[{host}]:{port}"));
        }
    }
    candidates.extend(hosts);
    candidates
}

/// The destination named on an `ssh` command line, as typed: an alias
/// stays an alias, which is what the user knows the host by. `None` when
/// the command is not `ssh` or names no usable host. The port is added
/// when one other than 22 is given with `-p`.
///
/// Only meaningful when the request has a single host: through a
/// forwarded agent, the local `ssh` names the first host, not the one
/// that asks.
pub fn ssh_destination(args: &[String]) -> Option<String> {
    // OpenSSH options that take a value (ssh(1)).
    const WITH_VALUE: &str = "BbcDEeFIiJLlmOoPpQRSWw";
    let (program, rest) = args.split_first()?;
    if program.rsplit('/').next() != Some("ssh") {
        return None;
    }
    let mut port: Option<&str> = None;
    let mut dest: Option<&str> = None;
    let mut it = rest.iter().take(MAX_CANDIDATE_ARGS);
    while let Some(arg) = it.next() {
        if arg == "--" {
            dest = it.next().map(String::as_str);
            break;
        }
        let Some(flags) = arg.strip_prefix('-').filter(|f| !f.is_empty()) else {
            dest = Some(arg);
            break;
        };
        // "-4At", "-p2222", "-p 2222", "-oFoo=bar"…
        for (i, c) in flags.char_indices() {
            if WITH_VALUE.contains(c) {
                let inline = &flags[i + c.len_utf8()..];
                let value = if inline.is_empty() {
                    it.next().map(String::as_str)
                } else {
                    Some(inline)
                };
                if c == 'p' {
                    port = value;
                }
                break;
            }
        }
    }

    let dest = dest?.to_lowercase();
    let (host, url_port) = match dest.strip_prefix("ssh://") {
        Some(url) => {
            let authority = url.split('/').next().unwrap_or(url);
            let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
            match host_port.strip_prefix('[') {
                Some(v6) => {
                    let (host, tail) = v6.split_once(']')?;
                    (host.to_string(), tail.strip_prefix(':').map(str::to_string))
                }
                None => match host_port.split_once(':') {
                    Some((h, p)) => (h.to_string(), Some(p.to_string())),
                    None => (host_port.to_string(), None),
                },
            }
        }
        None => (
            dest.rsplit_once('@')
                .map_or(dest.as_str(), |(_, h)| h)
                .to_string(),
            None,
        ),
    };
    let usable = !host.is_empty()
        && host.len() <= 253
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'));
    if !usable {
        return None;
    }
    let port = url_port.as_deref().or(port).filter(|p| {
        *p != "22" && !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit())
    });
    Some(match port {
        Some(p) if host.contains(':') => format!("[{host}]:{p}"),
        Some(p) => format!("{host}:{p}"),
        None => host,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn a_name_is_suggested_from_known_hosts_then_from_the_ssh_command() {
        let blob = b"host key blob";
        let file = format!("build.example ssh-ed25519 {}\n", STANDARD.encode(blob));
        // Listed in known_hosts: that name, whatever was typed.
        assert_eq!(
            suggested_name(&file, blob, &args("ssh alias"), true),
            Some("build.example".into())
        );
        // Not listed: what `ssh` was asked to reach, for a single host only.
        assert_eq!(
            suggested_name("", blob, &args("ssh me@alias"), true),
            Some("alias".into())
        );
        assert_eq!(suggested_name("", blob, &args("ssh me@alias"), false), None);
        assert_eq!(suggested_name("", blob, &args("git fetch"), true), None);
        assert_eq!(suggested_name("", blob, &[], true), None);
    }
}

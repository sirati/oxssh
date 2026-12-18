use super::*;
use crate::cli::{CliArgs, format_usage};
use std::collections::BTreeSet;

fn extract_parse_long_option_arms() -> BTreeSet<String> {
    let body = include_str!("../cli/cli_args_parse_long_option.rs");
    let match_start = body
        .find("match name {")
        .expect("match name in parse_long_option");
    let mut arms = BTreeSet::new();
    for line in body[match_start..].lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix('"')
            && let Some((opt, after)) = rest.split_once('"')
            && after.trim_start().starts_with("=>")
        {
            arms.insert(opt.to_owned());
        }
    }
    arms
}

fn extract_parse_short_cluster_arms() -> BTreeSet<char> {
    let src = include_str!("../cli/cli_args_parse_short_cluster.rs");
    let start = src
        .find("fn parse_short_cluster(")
        .expect("parse_short_cluster in cli.rs");
    let end = src[start..]
        .find("pub fn effective_cli_user(")
        .expect("effective_cli_user after parse_short_cluster");
    let body = &src[start..start + end];
    let match_start = body
        .find("match ch {")
        .expect("match ch in parse_short_cluster");
    let mut chars = BTreeSet::new();
    for line in body[match_start..].lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('\'') || !trimmed.contains("=>") {
            continue;
        }
        let lhs = trimmed.split("=>").next().unwrap_or("");
        for part in lhs.split('|') {
            let p = part.trim();
            let bytes = p.as_bytes();
            if bytes.len() == 3 && bytes[0] == b'\'' && bytes[2] == b'\'' {
                chars.insert(bytes[1] as char);
            }
        }
    }
    chars
}

mod completions_include_all_public_flags_tests;
mod live_bash_completion_syntax_and_tests;

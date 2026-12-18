use super::*;

impl SshdConfigParser {
    pub(super) fn parse_file(
        &mut self,
        path: &Path,
        include_stack: &mut Vec<PathBuf>,
        depth: usize,
    ) -> Result<()> {
        if depth > MAX_INCLUDE_DEPTH {
            return Err(OxError::Config(format!(
                "sshd_config Include depth limit ({MAX_INCLUDE_DEPTH}) exceeded at '{}'",
                path.display()
            )));
        }
        let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if include_stack.contains(&canonical) {
            return Err(OxError::Config(format!(
                "sshd_config Include cycle detected involving '{}'",
                path.display()
            )));
        }
        let content = std::fs::read_to_string(path).map_err(|e| {
            OxError::Config(format!(
                "failed to read sshd_config '{}': {e}",
                path.display()
            ))
        })?;
        include_stack.push(canonical);
        let res = self
            .parse_text(&content, path.parent(), include_stack, depth)
            .map_err(|e| OxError::Config(format!("{}: {e}", path.display())));
        include_stack.pop();
        res
    }

    pub(super) fn parse_text(
        &mut self,
        content: &str,
        base_dir: Option<&Path>,
        include_stack: &mut Vec<PathBuf>,
        depth: usize,
    ) -> Result<()> {
        for raw_line in content.lines() {
            let Some((keyword, rest)) = split_keyword_and_rest(openssh::without_comment(raw_line))
            else {
                continue;
            };
            let lower = keyword.to_ascii_lowercase();
            // An empty AllowUsers or ForceCommand must not remove a restriction.
            if rest.is_empty() && !openssh::is_algorithm(&lower) {
                return Err(OxError::Config(format!("missing argument for '{keyword}'")));
            }

            if lower == "include" {
                let patterns = split_config_tokens(&rest)?;
                if patterns.is_empty() || patterns.iter().any(String::is_empty) {
                    return Err(OxError::Config("Include requires a path".into()));
                }
                for pat in patterns {
                    let p = Path::new(&pat);
                    let resolved = if p.is_absolute() {
                        p.to_path_buf()
                    } else if let Some(dir) = base_dir {
                        dir.join(p)
                    } else {
                        PathBuf::from("/etc/ssh").join(p)
                    };
                    let pat_str = resolved.to_string_lossy().into_owned();
                    let has_glob =
                        pat_str.contains('*') || pat_str.contains('?') || pat_str.contains('[');
                    if has_glob {
                        let mut matches: Vec<PathBuf> = match glob::glob(&pat_str) {
                            Ok(it) => it.collect::<std::result::Result<_, _>>().map_err(|err| {
                                OxError::Config(format!("cannot expand Include '{pat}': {err}"))
                            })?,
                            Err(e) => {
                                return Err(OxError::Config(format!(
                                    "invalid sshd_config Include glob '{pat}': {e}"
                                )));
                            }
                        };
                        matches.sort();
                        for file in matches {
                            if file.is_file() {
                                self.parse_file(&file, include_stack, depth + 1)?;
                            }
                        }
                    } else if resolved.is_file() {
                        self.parse_file(&resolved, include_stack, depth + 1)?;
                    }
                }
                continue;
            }

            if lower == "match" {
                if let Some(prev) = self.current_match.take() {
                    self.cfg.match_blocks.push(prev);
                }
                self.current_match = Some(parse_sshd_match_header(&rest)?);
                continue;
            }

            if self.parse_auth_policy(&lower, &rest)? {
                continue;
            }
            if openssh::is_algorithm(&lower) {
                if self.current_match.is_some() {
                    return Err(OxError::Config(format!(
                        "{keyword} is not permitted in a Match block"
                    )));
                }
                let values = split_config_tokens(&rest)?;
                if values.len() > 1 {
                    return Err(OxError::Config(format!(
                        "{keyword} requires one algorithm list"
                    )));
                }
                // Preserve an empty list for the transport preflight to diagnose.
                self.algorithms
                    .entry(lower)
                    .or_insert_with(|| values.into_iter().next().unwrap_or_default());
                continue;
            }

            if self.current_match.is_some() {
                self.apply_match_directive(&lower, &rest)?;
            } else {
                self.apply_global_directive(&lower, &rest)?;
            }
        }
        Ok(())
    }

    pub(super) fn apply_global_directive(&mut self, lower: &str, rest: &str) -> Result<()> {
        global::apply(self, lower, rest)
    }
}

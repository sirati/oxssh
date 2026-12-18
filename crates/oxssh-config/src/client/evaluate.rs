use super::*;

pub(super) fn finalize_forward_spec(
    spec: ForwardSpec,
    promote_gateway: bool,
    ctx: &TokenContext,
) -> Result<ForwardSpec> {
    let expand_ep = |ep: ForwardEndpoint, is_bind: bool| -> Result<ForwardEndpoint> {
        match ep {
            ForwardEndpoint::Tcp { mut host, port } => {
                if is_bind && promote_gateway {
                    host = "*".into();
                }
                Ok(ForwardEndpoint::Tcp { host, port })
            }
            ForwardEndpoint::Udp { mut host, port } => {
                if is_bind && promote_gateway {
                    host = "*".into();
                }
                Ok(ForwardEndpoint::Udp { host, port })
            }
            ForwardEndpoint::Unix(p) => {
                let expanded = expand_path_tokens(&p.to_string_lossy(), ctx)?;
                Ok(ForwardEndpoint::Unix(expanded))
            }
        }
    };

    match spec {
        ForwardSpec::Local { bind, target } => Ok(ForwardSpec::Local {
            bind: expand_ep(bind, true)?,
            target: expand_ep(target, false)?,
        }),
        ForwardSpec::Remote { bind, target } => Ok(ForwardSpec::Remote {
            bind: expand_ep(bind, true)?,
            target: expand_ep(target, false)?,
        }),
        ForwardSpec::DynamicSocks {
            mut bind_host,
            bind_port,
        } => {
            if promote_gateway {
                bind_host = "*".into();
            }
            Ok(ForwardSpec::DynamicSocks {
                bind_host,
                bind_port,
            })
        }
        ForwardSpec::ReverseDynamicSocks {
            mut bind_host,
            bind_port,
        } => {
            if promote_gateway {
                bind_host = "*".into();
            }
            Ok(ForwardSpec::ReverseDynamicSocks {
                bind_host,
                bind_port,
            })
        }
        ForwardSpec::Stdio {
            target_host,
            target_port,
        } => Ok(ForwardSpec::Stdio {
            target_host,
            target_port,
        }),
    }
}

pub(super) fn evaluate_sources(
    base: &PartialClientConfig,
    sources: &[ConfigSource],
    ctx: &PassContext<'_>,
    flags: &mut PassFlags,
) -> Result<PartialClientConfig> {
    let mut state = base.clone();
    let mut include_stack = Vec::new();

    for source in sources {
        match source {
            ConfigSource::File(path) => {
                evaluate_file(
                    path,
                    &mut state,
                    ctx,
                    flags,
                    &mut include_stack,
                    0,
                    path.parent(),
                )?;
            }
            ConfigSource::Inline { base_dir, content } => {
                evaluate_text(
                    content,
                    Some(base_dir.as_path()),
                    &mut state,
                    ctx,
                    flags,
                    &mut include_stack,
                    0,
                )?;
            }
        }
    }

    Ok(state)
}

pub(super) fn evaluate_file(
    path: &Path,
    state: &mut PartialClientConfig,
    ctx: &PassContext<'_>,
    flags: &mut PassFlags,
    include_stack: &mut Vec<PathBuf>,
    depth: usize,
    base_dir: Option<&Path>,
) -> Result<()> {
    if depth > MAX_INCLUDE_DEPTH {
        return Err(OxError::Config(format!(
            "Include depth limit ({MAX_INCLUDE_DEPTH}) exceeded at '{}'",
            path.display()
        )));
    }
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if include_stack.contains(&canonical) {
        return Err(OxError::Config(format!(
            "Include cycle detected involving '{}'",
            path.display()
        )));
    }

    let content = std::fs::read_to_string(path).map_err(|e| {
        OxError::Config(format!(
            "failed to read ssh config '{}': {e}",
            path.display()
        ))
    })?;

    include_stack.push(canonical);
    let res = evaluate_text(&content, base_dir, state, ctx, flags, include_stack, depth);
    include_stack.pop();
    res
}

#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate_text(
    content: &str,
    base_dir: Option<&Path>,
    state: &mut PartialClientConfig,
    ctx: &PassContext<'_>,
    flags: &mut PassFlags,
    include_stack: &mut Vec<PathBuf>,
    depth: usize,
) -> Result<()> {
    let mut active = true;

    for (index, raw_line) in content.lines().enumerate() {
        let Some((keyword, rest)) = split_keyword_and_rest(raw_line) else {
            continue;
        };
        let result = match keyword.to_ascii_lowercase().as_str() {
            "host" => split_config_tokens(&rest).and_then(|patterns| {
                if patterns.is_empty() {
                    return Err(OxError::Config(
                        "Host directive requires at least one pattern".into(),
                    ));
                }
                active = match_pattern_list(ctx.match_host, &patterns, true);
                Ok(())
            }),
            "match" => evaluate_match_clause(&rest, state, ctx, flags).map(|m| active = m),
            _ => apply_directive_line(
                raw_line,
                state,
                active,
                ctx,
                flags,
                base_dir,
                include_stack,
                depth,
            ),
        };
        result.map_err(|err| {
            let path = include_stack
                .last()
                .map_or_else(|| "<inline>".to_string(), |path| path.display().to_string());
            OxError::Config(format!("{path}:{}: {err}", index + 1))
        })?;
    }

    Ok(())
}

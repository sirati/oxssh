use super::*;
pub(super) fn apply(state: &mut PartialClientConfig, option: &Directive<'_>) -> Result<bool> {
    match option.key {
        "screendiff" => {
            let v = option.single()?;
            let parsed = parse_screen_diff_mode(&v)?;
            state.screen_diff.get_or_insert(parsed);
        }
        "predictiveecho" => {
            let v = option.single()?;
            let parsed = parse_predictive_echo_mode(&v)?;
            state.predictive_echo.get_or_insert(parsed);
        }
        "predictunderline" => {
            let b = parse_bool_option(&option.single()?)?;
            state.predict_underline.get_or_insert(b);
        }
        "predictthresholdms" => {
            let v = option.single()?;
            let ms: u32 = v
                .parse()
                .map_err(|_| OxError::Config(format!("invalid PredictThresholdMs '{v}'")))?;
            state.predict_threshold_ms.get_or_insert(ms);
        }
        "shellassist" => {
            let b = parse_bool_option(&option.single()?)?;
            state.shell_assist.get_or_insert(b);
        }
        "shellassistmaxhistory" => {
            let v = option.single()?;
            let n: usize = v
                .parse()
                .map_err(|_| OxError::Config(format!("invalid ShellAssistMaxHistory '{v}'")))?;
            state.shell_assist_max_history.get_or_insert(n);
        }
        "nestedterminalpassthrough" => {
            let b = parse_bool_option(&option.single()?)?;
            state.nested_terminal_passthrough.get_or_insert(b);
        }
        _ => return Ok(false),
    }
    Ok(true)
}

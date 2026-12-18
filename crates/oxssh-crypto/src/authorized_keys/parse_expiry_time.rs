use super::*;

/// Parse OpenSSH `expiry-time` timestamp (`YYYYMMDD[HHMM[SS]][Z]`) into UTC Unix seconds.
pub fn parse_expiry_time(raw: &str) -> Result<u64> {
    let s = raw
        .trim()
        .strip_suffix('Z')
        .or_else(|| raw.trim().strip_suffix('z'))
        .unwrap_or(raw.trim());

    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(OxError::Config(format!(
            "invalid expiry-time format: {raw:?}"
        )));
    }

    let (year, month, day, hour, minute, second) = match s.len() {
        8 => (
            s[0..4].parse::<i64>(),
            s[4..6].parse::<u32>(),
            s[6..8].parse::<u32>(),
            Ok(0u32),
            Ok(0u32),
            Ok(0u32),
        ),
        12 => (
            s[0..4].parse::<i64>(),
            s[4..6].parse::<u32>(),
            s[6..8].parse::<u32>(),
            s[8..10].parse::<u32>(),
            s[10..12].parse::<u32>(),
            Ok(0u32),
        ),
        14 => (
            s[0..4].parse::<i64>(),
            s[4..6].parse::<u32>(),
            s[6..8].parse::<u32>(),
            s[8..10].parse::<u32>(),
            s[10..12].parse::<u32>(),
            s[12..14].parse::<u32>(),
        ),
        _ => {
            return Err(OxError::Config(format!(
                "invalid expiry-time length (expected YYYYMMDD[HHMM[SS]]): {raw:?}"
            )));
        }
    };

    let year = year.map_err(|_| OxError::Config("invalid year in expiry-time".into()))?;
    let month = month.map_err(|_| OxError::Config("invalid month in expiry-time".into()))?;
    let day = day.map_err(|_| OxError::Config("invalid day in expiry-time".into()))?;
    let hour = hour.map_err(|_| OxError::Config("invalid hour in expiry-time".into()))?;
    let minute = minute.map_err(|_| OxError::Config("invalid minute in expiry-time".into()))?;
    let second = second.map_err(|_| OxError::Config("invalid second in expiry-time".into()))?;

    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(OxError::Config(format!(
            "out-of-range calendar date in expiry-time: {raw:?}"
        )));
    }

    let days = days_from_civil(year, month, day);
    if days < 0 {
        return Err(OxError::Config(format!(
            "expiry-time before Unix epoch: {raw:?}"
        )));
    }

    let secs = (days as u64)
        .checked_mul(86_400)
        .and_then(|d| {
            d.checked_add(u64::from(hour) * 3600 + u64::from(minute) * 60 + u64::from(second))
        })
        .ok_or_else(|| OxError::Config("expiry-time timestamp overflow".into()))?;

    Ok(secs)
}

pub(super) fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

pub(super) fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's exact days-since-1970-01-01 algorithm for proleptic Gregorian dates.
pub(super) fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

use super::*;

pub(in super::super) async fn run<
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
>(
    driver: &BulkSidecarDriver,
    remote: &mut Channel<S>,
    reader: &mut PacketReader,
    input: &mut R,
    output: &mut W,
    first: Packet,
) -> Result<Option<Packet>> {
    let lease = remote
        .lease
        .clone()
        .ok_or_else(|| invalid("missing lease"))?;
    let limit = batch_limit(driver);
    let depth = driver.pipeline_depth();
    let mut pipe = Pipeline::default();
    let mut next = Some(first);
    if lease.direction == SftpBulkDirection::Download {
        let mut reads = Reads::default();
        while let Some(packet) = next.as_ref() {
            let Some((handle, range, _)) = parse_request(packet) else {
                break;
            };
            if packet.0 != SSH_FXP_READ || handle != lease.handle || range.len > limit {
                break;
            }
            reads.read(range, driver, remote, &mut pipe, output).await?;
            next = reader.read_next(input).await?;
        }
        while !pipe.pending.is_empty() {
            pipe.progress(remote).await?;
        }
        return Ok(next);
    }
    // Match the request window of the invoking program. Allow a full lane
    // for clients using limits@openssh.com, but divide a 32 KiB client's
    // smaller default window across the same number of lanes.
    let first_len = parse_request(next.as_ref().unwrap()).unwrap().1.len;
    let target = limit.min(first_len.saturating_mul(64) / depth);
    loop {
        while pipe.pending.len() >= depth {
            if let Some((_, entry)) = pipe.progress(remote).await? {
                acknowledge(entry, output).await?;
            }
        }
        if next.is_none() {
            tokio::select! {
                result = pipe.progress(remote), if !pipe.pending.is_empty() => {
                    if let Some((_, entry)) = result? { acknowledge(entry, output).await?; }
                    continue;
                }
                packet = reader.read_next(input) => {
                    next = packet?;
                    if next.is_none() { break; }
                }
            }
        }
        let mut payload = lease.transfer_token.to_vec();
        let mut ranges = Vec::new();
        let mut eof = false;
        while let Some(packet) = &next {
            let Some((handle, range, data)) = parse_request(packet) else {
                break;
            };
            if packet.0 != SSH_FXP_WRITE
                || handle != lease.handle
                || payload.len() - SFTP_BULK_TOKEN_LEN + range.len > limit
            {
                break;
            }
            payload.extend_from_slice(data);
            ranges.push(range);
            next = None;
            if ranges.len() == MAX_RANGES || payload.len() - SFTP_BULK_TOKEN_LEN >= target {
                break;
            }
            match timeout(Duration::from_millis(2), reader.read_next(input)).await {
                Err(_) => break,
                Ok(Ok(None)) => {
                    eof = true;
                    break;
                }
                Ok(packet) => next = packet?,
            }
        }
        if ranges.is_empty() {
            break;
        }
        pipe.dispatch(remote, driver, &ranges, Some(payload))
            .await?;
        if eof {
            break;
        }
    }
    while !pipe.pending.is_empty() {
        if let Some((_, entry)) = pipe.progress(remote).await? {
            acknowledge(entry, output).await?;
        }
    }
    Ok(next)
}

use super::*;

/// Coalesce requests within an already pipelined READ/WRITE burst. Drain all
/// outstanding requests before issuing private extension commands so their IDs
/// never collide with application requests. Keep control and short I/O inline.
pub async fn pump<
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
>(
    mut input: R,
    mut output: W,
    stream: S,
    driver: BulkSidecarDriver,
) -> Result<()> {
    let mut remote = Channel {
        stream,
        cache: ReadAhead::default(),
        reader: PacketReader::new(),
        lease: None,
        sequence: 0,
    };
    let mut reader = PacketReader::new();
    let Some((ty, body)) = reader.read_next(&mut input).await? else {
        return Ok(());
    };
    write(&mut remote.stream, ty, &body).await?;
    let (ty, mut body) = remote.read().await?;
    let Negotiated {
        version,
        open_lease,
        mut cwd,
    } = if ty == SSH_FXP_VERSION {
        range_version(&body).unwrap_or_default()
    } else {
        Negotiated::default()
    };
    let depth = pipeline_depth(&driver);
    let driver = if version == 3 && depth > 1 {
        driver.pipeline(depth)
    } else {
        driver
    };
    let pipelined = driver.pipeline_depth() > 1;
    let limit = batch_limit(&driver);
    let enabled = limit >= MIN_BATCH && version >= 2;
    // OpenSSH chooses its request size from the standard limits extension.
    // Answer locally: this endpoint owns the staging window and is able to
    // split larger requests irrespective of the server's individual read cap.
    const LIMITS: &[u8] = b"limits@openssh.com";
    if pipelined {
        let mut extension = BytesMut::new();
        put_bytes(&mut extension, LIMITS);
        put_bytes(&mut extension, b"1");
        body.extend_from_slice(&extension);
    }
    write(&mut output, ty, &body).await?;
    let mut pending = 0usize;
    let mut carry = None;
    loop {
        let first = if let Some(pkt) = carry.take() {
            pkt
        } else {
            tokio::select! {
                reply=remote.read(), if pending!=0 => {
                    let (ty,body)=reply?;
                    write(&mut output,ty,&body).await?;
                    pending-=1;
                    continue;
                }
                next=reader.read_next(&mut input), if pending<MAX_RANGES => {
                    let Some(pkt)=next? else {break;};
                    pkt
                }
            }
        };
        if pipelined
            && first.0 == SSH_FXP_EXTENDED
            && first.1.len() >= 8
            && WireReader::new(&first.1[4..]).read_bytes().ok() == Some(LIMITS)
        {
            let mut answer = BytesMut::from(&first.1[..4]);
            let chunk = limit.min(128 * 1024) as u64;
            answer.put_u64(MAX_SFTP_PACKET_BYTES as u64);
            answer.put_u64(chunk);
            answer.put_u64(chunk);
            answer.put_u64(0); // No additional handle limit imposed by the bridge.
            write(&mut output, SSH_FXP_EXTENDED_REPLY, &answer).await?;
            continue;
        }
        // Consume the startup directory hint at most once, before any file
        // operation could have invalidated it. Later REALPATHs go to the server.
        if let Some(path) = cwd.take()
            && pipelined
            && first.0 == SSH_FXP_REALPATH
            && first.1.get(4..) == Some(&[0, 0, 0, 1, b'.'][..])
        {
            let mut answer = BytesMut::from(&first.1[..4]);
            answer.put_u32(1);
            put_bytes(&mut answer, &path);
            put_bytes(&mut answer, &path);
            FileAttrs::default().encode(&mut answer);
            write(&mut output, SSH_FXP_NAME, &answer).await?;
            continue;
        }
        if pipelined
            && open_lease
            && pending == 0
            && remote.lease.is_none()
            && first.0 == SSH_FXP_OPEN
            && first.1.len() >= 4
            && first.1.len() + OPEN_V3.len() + 5 <= MAX_SFTP_PACKET_BYTES
        {
            // Never replay OPEN: the plain handle is the server's fallback
            // when it could open the file but not grant an exclusive lease.
            let mut request = BytesMut::from(&first.1[..4]);
            put_bytes(&mut request, OPEN_V3.as_bytes());
            request.extend_from_slice(&first.1[4..]);
            write(&mut remote.stream, SSH_FXP_EXTENDED, &request).await?;
            let (ty, response) = remote.read().await?;
            if !response.starts_with(&first.1[..4]) {
                return Err(OxError::Protocol("SFTP OPEN reply id mismatch".into()));
            }
            if ty == SSH_FXP_EXTENDED_REPLY {
                let lease = SftpBulkLeaseReply::decode(&mut WireReader::new(&response[4..]))
                    .map_err(protocol)?;
                let mut handle = BytesMut::from(&response[..4]);
                put_bytes(&mut handle, lease.handle.as_bytes());
                remote.lease = Some(lease);
                write(&mut output, SSH_FXP_HANDLE, &handle).await?;
            } else if matches!(ty, SSH_FXP_HANDLE | SSH_FXP_STATUS) {
                write(&mut output, ty, &response).await?;
            } else {
                return Err(OxError::Protocol("unexpected SFTP OPEN reply".into()));
            }
            continue;
        }
        let mut batch = vec![first];
        if enabled
            && let Some((handle, range, _)) = parse_request(&batch[0])
            && range.len <= limit
        {
            let handle = handle.to_owned();
            let ty = batch[0].0;
            let direction = if ty == SSH_FXP_READ {
                SftpBulkDirection::Download
            } else {
                SftpBulkDirection::Upload
            };
            if ty == SSH_FXP_READ
                && remote.lease.as_ref().is_some_and(|l| l.handle == handle)
                && let Some(data) = remote.cache.lookup(range)
            {
                let mut body = BytesMut::new();
                body.put_u32(range.id);
                put_bytes(&mut body, data);
                write(&mut output, SSH_FXP_DATA, &body).await?;
                continue;
            }
            if pipelined {
                while pending != 0 {
                    let (ty, body) = remote.read().await?;
                    write(&mut output, ty, &body).await?;
                    pending -= 1;
                }
                if remote.acquire(&handle, direction).await? {
                    carry = client_pipeline::run(
                        &driver,
                        &mut remote,
                        &mut reader,
                        &mut input,
                        &mut output,
                        batch.pop().expect("initial request"),
                    )
                    .await?;
                    if carry.is_none() {
                        break;
                    }
                    continue;
                }
            }
            let mut size = range.len;
            let span =
                (driver.rtt() / 8).clamp(Duration::from_millis(3), Duration::from_millis(50));
            let end = Instant::now() + span;
            while !pipelined && batch.len() < MAX_RANGES && size < limit {
                let gap = end.min(Instant::now() + Duration::from_millis(4));
                let Ok(next) = timeout_at(gap, reader.read_next(&mut input)).await else {
                    break;
                };
                let Some(pkt) = next? else {
                    break;
                };
                if pkt.0 == ty
                    && let Some((h, range, _)) = parse_request(&pkt)
                    && h == handle
                    && size + range.len <= limit
                {
                    size += range.len;
                    batch.push(pkt);
                } else {
                    carry = Some(pkt);
                    break;
                }
            }
            if !pipelined
                && (size >= MIN_BATCH
                    || (ty == SSH_FXP_READ && batch.len() >= 2 && size >= 64 * 1024)
                    || remote
                        .lease
                        .as_ref()
                        .is_some_and(|l| l.handle == handle && l.direction == direction))
            {
                while pending != 0 {
                    let (ty, body) = remote.read().await?;
                    write(&mut output, ty, &body).await?;
                    pending -= 1;
                }
                if remote.acquire(&handle, direction).await? {
                    timeout(DEADLINE, remote.batch(&driver, &mut batch, &mut output))
                        .await
                        .map_err(|_| OxError::Protocol("SFTP sidecar batch timed out".into()))??;
                    continue;
                }
            }
        }
        if pipelined && batch[0].0 == SSH_FXP_FSTAT && remote.lease.is_some() {
            write(&mut remote.stream, SSH_FXP_FSTAT, &batch[0].1).await?;
            let (ty, answer) = remote.read().await?;
            write(&mut output, ty, &answer).await?;
            continue;
        }
        // SSH_FXP_CLOSE already revokes a matching active lease, without an
        // extra release round trip. Other operations need a separate barrier.
        if batch[0].0 == SSH_FXP_CLOSE
            && let Some(lease) = remote.lease.as_ref()
            && let Some(body) = batch[0].1.get(4..)
            && WireReader::new(body)
                .read_bytes()
                .is_ok_and(|handle| handle == lease.handle.as_bytes())
        {
            remote.lease = None;
            remote.cache.bytes.clear();
        } else {
            remote.release().await?;
        }
        for (ty, body) in batch {
            write(&mut remote.stream, ty, &body).await?;
            pending += 1;
        }
    }
    remote.stream.shutdown().await?;
    while pending != 0 {
        let (ty, body) = remote.read().await?;
        write(&mut output, ty, &body).await?;
        pending -= 1;
    }
    Ok(())
}

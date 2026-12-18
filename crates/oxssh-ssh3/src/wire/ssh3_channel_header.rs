use super::*;

impl Ssh3ChannelHeader {
    /// Encode the full SSH3 channel header (including leading `0xaf3627e6` signal value).
    pub fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        encode_varint(SSH3_CHANNEL_SIGNAL_VALUE, dst)?;
        encode_varint(self.conversation_control_stream_id, dst)?;
        encode_string(self.channel_type.as_str(), dst)?;
        encode_varint(self.max_packet_size, dst)?;

        match &self.channel_type {
            Ssh3ChannelType::DirectTcpIp {
                target_host,
                target_port,
                originator_host,
                originator_port,
            }
            | Ssh3ChannelType::DirectUdp {
                target_host,
                target_port,
                originator_host,
                originator_port,
            } => {
                encode_string(target_host, dst)?;
                encode_varint(u64::from(*target_port), dst)?;
                encode_string(originator_host, dst)?;
                encode_varint(u64::from(*originator_port), dst)?;
            }
            Ssh3ChannelType::ForwardedTcpIp {
                connected_host,
                connected_port,
                originator_host,
                originator_port,
            }
            | Ssh3ChannelType::ForwardedUdp {
                connected_host,
                connected_port,
                originator_host,
                originator_port,
            } => {
                encode_string(connected_host, dst)?;
                encode_varint(u64::from(*connected_port), dst)?;
                encode_string(originator_host, dst)?;
                encode_varint(u64::from(*originator_port), dst)?;
            }
            Ssh3ChannelType::Session | Ssh3ChannelType::AuthAgent | Ssh3ChannelType::Other(_) => {}
        }
        Ok(())
    }

    /// Encode this channel header into an owned [`Bytes`] buffer.
    pub fn encode_to_bytes(&self) -> Result<Bytes> {
        let mut buf = BytesMut::with_capacity(64);
        self.encode(&mut buf)?;
        Ok(buf.freeze())
    }

    /// Decode a full SSH3 channel header starting with the `0xaf3627e6` signal value.
    pub fn decode(src: &mut &[u8]) -> Result<Self> {
        let signal = decode_varint(src)?;
        if signal != SSH3_CHANNEL_SIGNAL_VALUE {
            return Err(OxError::Protocol(format!(
                "invalid SSH3 channel signal value: expected 0x{SSH3_CHANNEL_SIGNAL_VALUE:x}, got 0x{signal:x}"
            )));
        }
        Self::decode_after_signal(src)
    }

    /// Decode an SSH3 channel header after the leading `0xaf3627e6` signal value was already consumed.
    pub fn decode_after_signal(src: &mut &[u8]) -> Result<Self> {
        let conversation_control_stream_id = decode_varint(src)?;
        let type_name = decode_string(src)?;
        let max_packet_size = decode_varint(src)?;

        let channel_type = match type_name.as_str() {
            CHANNEL_TYPE_SESSION => Ssh3ChannelType::Session,
            CHANNEL_TYPE_AUTH_AGENT => Ssh3ChannelType::AuthAgent,
            CHANNEL_TYPE_DIRECT_TCPIP => {
                let target_host = decode_string(src)?;
                let target_port = decode_u16_varint(src, "direct-tcpip target_port")?;
                let originator_host = decode_string(src)?;
                let originator_port = decode_u16_varint(src, "direct-tcpip originator_port")?;
                Ssh3ChannelType::DirectTcpIp {
                    target_host,
                    target_port,
                    originator_host,
                    originator_port,
                }
            }
            CHANNEL_TYPE_DIRECT_UDP => {
                let target_host = decode_string(src)?;
                let target_port = decode_u16_varint(src, "direct-udp target_port")?;
                let originator_host = decode_string(src)?;
                let originator_port = decode_u16_varint(src, "direct-udp originator_port")?;
                Ssh3ChannelType::DirectUdp {
                    target_host,
                    target_port,
                    originator_host,
                    originator_port,
                }
            }
            CHANNEL_TYPE_FORWARDED_TCPIP => {
                let connected_host = decode_string(src)?;
                let connected_port = decode_u16_varint(src, "forwarded-tcpip connected_port")?;
                let originator_host = decode_string(src)?;
                let originator_port = decode_u16_varint(src, "forwarded-tcpip originator_port")?;
                Ssh3ChannelType::ForwardedTcpIp {
                    connected_host,
                    connected_port,
                    originator_host,
                    originator_port,
                }
            }
            CHANNEL_TYPE_FORWARDED_UDP => {
                let connected_host = decode_string(src)?;
                let connected_port = decode_u16_varint(src, "forwarded-udp connected_port")?;
                let originator_host = decode_string(src)?;
                let originator_port = decode_u16_varint(src, "forwarded-udp originator_port")?;
                Ssh3ChannelType::ForwardedUdp {
                    connected_host,
                    connected_port,
                    originator_host,
                    originator_port,
                }
            }
            _ => Ssh3ChannelType::Other(type_name),
        };

        Ok(Self {
            conversation_control_stream_id,
            channel_type,
            max_packet_size,
        })
    }

    /// Asynchronously read an SSH3 channel header including the leading `0xaf3627e6` signal value.
    pub async fn read_async<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let signal = read_varint_required(reader).await?;
        if signal != SSH3_CHANNEL_SIGNAL_VALUE {
            return Err(OxError::Protocol(format!(
                "invalid SSH3 channel signal value: expected 0x{SSH3_CHANNEL_SIGNAL_VALUE:x}, got 0x{signal:x}"
            )));
        }
        Self::read_after_signal_async(reader).await
    }

    /// Asynchronously read an SSH3 channel header after `0xaf3627e6` has already been consumed.
    pub async fn read_after_signal_async<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let conversation_control_stream_id = read_varint_required(reader).await?;
        let type_name = read_string_async(reader).await?;
        let max_packet_size = read_varint_required(reader).await?;

        let channel_type = match type_name.as_str() {
            CHANNEL_TYPE_SESSION => Ssh3ChannelType::Session,
            CHANNEL_TYPE_AUTH_AGENT => Ssh3ChannelType::AuthAgent,
            CHANNEL_TYPE_DIRECT_TCPIP => {
                let target_host = read_string_async(reader).await?;
                let target_port = read_u16_varint_async(reader, "direct-tcpip target_port").await?;
                let originator_host = read_string_async(reader).await?;
                let originator_port =
                    read_u16_varint_async(reader, "direct-tcpip originator_port").await?;
                Ssh3ChannelType::DirectTcpIp {
                    target_host,
                    target_port,
                    originator_host,
                    originator_port,
                }
            }
            CHANNEL_TYPE_DIRECT_UDP => {
                let target_host = read_string_async(reader).await?;
                let target_port = read_u16_varint_async(reader, "direct-udp target_port").await?;
                let originator_host = read_string_async(reader).await?;
                let originator_port =
                    read_u16_varint_async(reader, "direct-udp originator_port").await?;
                Ssh3ChannelType::DirectUdp {
                    target_host,
                    target_port,
                    originator_host,
                    originator_port,
                }
            }
            CHANNEL_TYPE_FORWARDED_TCPIP => {
                let connected_host = read_string_async(reader).await?;
                let connected_port =
                    read_u16_varint_async(reader, "forwarded-tcpip connected_port").await?;
                let originator_host = read_string_async(reader).await?;
                let originator_port =
                    read_u16_varint_async(reader, "forwarded-tcpip originator_port").await?;
                Ssh3ChannelType::ForwardedTcpIp {
                    connected_host,
                    connected_port,
                    originator_host,
                    originator_port,
                }
            }
            CHANNEL_TYPE_FORWARDED_UDP => {
                let connected_host = read_string_async(reader).await?;
                let connected_port =
                    read_u16_varint_async(reader, "forwarded-udp connected_port").await?;
                let originator_host = read_string_async(reader).await?;
                let originator_port =
                    read_u16_varint_async(reader, "forwarded-udp originator_port").await?;
                Ssh3ChannelType::ForwardedUdp {
                    connected_host,
                    connected_port,
                    originator_host,
                    originator_port,
                }
            }
            _ => Ssh3ChannelType::Other(type_name),
        };

        Ok(Self {
            conversation_control_stream_id,
            channel_type,
            max_packet_size,
        })
    }
}

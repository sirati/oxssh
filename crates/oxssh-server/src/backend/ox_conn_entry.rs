use super::*;

impl OxConnEntry {
    pub(super) fn permits_extension(&self, ext: &str) -> bool {
        let forced = effective_force_command(&self.effective, &self.conn.permissions);
        match ext {
            oxssh_core::EXT_BULK_TRANSPORT_V1 => true,
            oxssh_core::EXT_APP_TRANSPORT_V1 => {
                self.effective.permit_rich_transport && forced.is_none()
            }
            oxssh_core::EXT_SFTP_BULK_V1 | oxssh_core::EXT_SFTP_PIPELINE_V3 => {
                !self.effective.use_pam
                    && can_access_user_files(self.account.uid)
                    && forced
                        .or_else(|| self.effective.subsystems.get("sftp").map(String::as_str))
                        .is_some_and(is_internal_sftp_command)
            }
            oxssh_core::EXT_TRUSTED_PROXY_V1 => self.effective.permit_bulk_relay,
            _ => false,
        }
    }
}

pub(super) fn ssh3_key(conv: &AuthenticatedConversation) -> Ssh3ConversationKey {
    (conv.conversation_id, conv.conversation_control_stream_id)
}

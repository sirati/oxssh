use super::*;

impl MultipathGroupHandle {
    pub async fn admit_path(
        &self,
        packet: MultipathJoinPacket,
        group_secret: [u8; 32],
        identity: PathIdentity,
        now_ms: u64,
    ) -> Result<JoinOutcome> {
        ask(&self.tx, |reply| GroupCmd::Admit {
            packet,
            group_secret,
            identity,
            now_ms,
            reply,
        })
        .await
    }

    pub async fn admit_sibling(
        &self,
        packet: MultipathJoinPacket,
        identity: PathIdentity,
        now_ms: u64,
    ) -> Result<JoinOutcome> {
        ask(&self.tx, |reply| GroupCmd::AdmitSibling {
            packet,
            identity,
            now_ms,
            reply,
        })
        .await
    }

    pub async fn set_path_state(
        &self,
        group_id: MultipathGroupId,
        path_id: PathId,
        state: PathState,
    ) -> Result<bool> {
        ask(&self.tx, |reply| GroupCmd::SetPathState {
            group_id,
            path_id,
            state,
            reply,
        })
        .await
    }

    pub async fn remove_path(&self, group_id: MultipathGroupId, path_id: PathId) -> Result<bool> {
        ask(&self.tx, |reply| GroupCmd::RemovePath {
            group_id,
            path_id,
            reply,
        })
        .await
    }

    pub async fn close_group(&self, group_id: MultipathGroupId) -> Result<bool> {
        ask(&self.tx, |reply| GroupCmd::CloseGroup { group_id, reply }).await
    }

    pub async fn get_group(&self, group_id: MultipathGroupId) -> Result<Option<GroupSnapshot>> {
        ask(&self.tx, |reply| GroupCmd::GetGroup { group_id, reply }).await
    }

    pub async fn lookup_by_handshake(
        &self,
        handshake_id: HandshakeId,
    ) -> Result<Option<GroupSnapshot>> {
        ask(&self.tx, |reply| GroupCmd::LookupByHandshake {
            handshake_id,
            reply,
        })
        .await
    }

    pub async fn group_count(&self) -> Result<usize> {
        ask(&self.tx, |reply| GroupCmd::GroupCount { reply }).await
    }
}

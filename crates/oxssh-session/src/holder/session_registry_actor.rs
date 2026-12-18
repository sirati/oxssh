use super::*;

impl SessionRegistryActor {
    /// Spawn a new [`SessionRegistryActor`] task and return its cloneable
    /// lock-free [`SessionRegistryHandle`].
    pub fn spawn() -> SessionRegistryHandle {
        let (tx, mut rx) = mpsc::channel::<RegistryCmd>(256);
        let mut actor_state = Self {
            sessions: HashMap::new(),
        };

        tokio::spawn(async move {
            while let Some(cmd) = rx.recv().await {
                match cmd {
                    RegistryCmd::Register { entry, reply } => {
                        actor_state.sessions.insert(entry.session_id(), entry);
                        let _ = reply.send(());
                    }
                    RegistryCmd::RegisterMany { entries, reply } => {
                        let mut added = 0usize;
                        for entry in entries {
                            let id = entry.session_id();
                            if let std::collections::hash_map::Entry::Vacant(slot) =
                                actor_state.sessions.entry(id)
                            {
                                slot.insert(entry);
                                added += 1;
                            }
                        }
                        let _ = reply.send(added);
                    }
                    RegistryCmd::Lookup { session_id, reply } => {
                        let _ = reply.send(actor_state.sessions.get(&session_id).cloned());
                    }
                    RegistryCmd::LookupByName { name, reply } => {
                        let found = actor_state
                            .sessions
                            .values()
                            .find(|e| e.name() == Some(name.as_str()))
                            .cloned();
                        let _ = reply.send(found);
                    }
                    RegistryCmd::Snapshot { reply } => {
                        let _ = reply.send(actor_state.sessions.values().cloned().collect());
                    }
                    RegistryCmd::Remove {
                        session_id,
                        required_owner,
                        reply,
                    } => {
                        let entry = match actor_state.sessions.entry(session_id) {
                            std::collections::hash_map::Entry::Occupied(slot)
                                if slot.get().permits(required_owner.as_deref()) =>
                            {
                                Some(slot.remove())
                            }
                            _ => None,
                        };
                        let _ = reply.send(entry);
                    }
                    RegistryCmd::Prune { session_ids } => {
                        for id in session_ids {
                            actor_state.sessions.remove(&id);
                        }
                    }
                    RegistryCmd::Count { reply } => {
                        let _ = reply.send(actor_state.sessions.len());
                    }
                }
            }
        });

        SessionRegistryHandle { tx }
    }
}

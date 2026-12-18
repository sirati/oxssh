//! An exchange belongs to exactly one connection. No address-indexed user
//! registry: concurrent logins behind the same NAT cannot exchange answers.
use super::*;
use crate::pam::{Interactive, Step};
use zeroize::Zeroizing;

struct Request {
    user: String,
    peer: IpAddr,
    answers: Option<Zeroizing<Vec<String>>>,
    reply: oneshot::Sender<OxKbdStep>,
}

struct Conversation {
    user: String,
    peer: IpAddr,
    worker: Interactive,
}

fn step(previous: Option<Conversation>, req: &Request) -> Result<(Interactive, Step)> {
    match &req.answers {
        None => Interactive::start(&req.user, req.peer),
        Some(answers) => {
            let Some(mut pending) = previous.filter(|p| p.user == req.user && p.peer == req.peer)
            else {
                return Err(OxError::AuthFailed("invalid interactive response".into()));
            };
            let next = pending.worker.respond(answers)?;
            Ok((pending.worker, next))
        }
    }
}

#[derive(Clone)]
pub(crate) struct Exchange(mpsc::Sender<Request>);

impl Exchange {
    pub(crate) fn new() -> Self {
        let (tx, mut rx) = mpsc::channel::<Request>(1);
        tokio::spawn(async move {
            let mut active = None;
            while let Some(req) = rx.recv().await {
                let prior = active.take();
                // PAM modules and the helper's private socket may block.
                let Ok(next) = tokio::task::spawn_blocking(move || {
                    if req.reply.is_closed() {
                        return None;
                    }
                    match step(prior, &req) {
                        Ok((worker, Step::Prompts(prompts))) => {
                            req.reply
                                .send(OxKbdStep::Challenge {
                                    name: "PAM".into(),
                                    instruction: String::new(),
                                    prompts,
                                })
                                .ok()?;
                            Some(Conversation {
                                worker,
                                user: req.user,
                                peer: req.peer,
                            })
                        }
                        Ok((_, Step::Accepted)) => {
                            let _ = req
                                .reply
                                .send(OxKbdStep::Accept(default_authorized_permissions()));
                            None
                        }
                        Err(_) => {
                            let _ = req.reply.send(OxKbdStep::Reject);
                            None
                        }
                    }
                })
                .await
                else {
                    break;
                };
                active = next;
            }
        });
        Self(tx)
    }

    pub(crate) async fn answer(
        &self,
        user: String,
        peer: IpAddr,
        answers: Option<Vec<String>>,
    ) -> OxKbdStep {
        let (reply, result) = oneshot::channel();
        if self
            .0
            .try_send(Request {
                user,
                peer,
                answers: answers.map(Zeroizing::new),
                reply,
            })
            .is_err()
        {
            return OxKbdStep::Reject;
        }
        result.await.unwrap_or(OxKbdStep::Reject)
    }
}

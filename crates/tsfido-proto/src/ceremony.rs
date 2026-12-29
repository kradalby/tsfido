//! The approval state machine of the agent.
//!
//! One [`Ceremony`] serves all connections of the agent, because the key does
//! one thing at a time. It sees every request before the key does, and makes
//! sure that no touch and no PIN token is used for something that the popup
//! did not say.
//!
//! Contract with the driver:
//!
//! - Give each [`Event`] to [`handle`](Ceremony::handle) with the current time
//!   and carry out the returned [`Action`]s in order.
//! - Block for events, at most until [`deadline`](Ceremony::deadline), then
//!   call [`tick`](Ceremony::tick). No deadline means that nothing is going on
//!   and no timer may run.
//! - Popups and key operations have a [`Token`]. Give it back in the event.
//!   Events with an old token are ignored, so late clicks and late replies
//!   need no care.
//! - Pick a new [`Origin::connection`] number for each connection, also to the
//!   same host.
//!
//! The key: open it on [`Action::Send`] unless it is still open, and close it
//! on [`Action::CloseKey`]. Answer each `Send` with one [`Event::KeyReply`] or
//! [`Event::KeyFailed`], also after [`Action::CancelKey`]. A key that cannot be
//! opened is a `KeyFailed`. The ceremony gives up on an answer that does not
//! come within [`KEY_TIMEOUT`].
//!
//! The popup: [`Action::Ask`] opens it, [`Action::ShowTouch`] turns it into, or
//! opens it as, the request to touch the key, and [`Action::Dismiss`] closes
//! it. An approval that comes before the popup was open for [`POPUP_DWELL`]
//! denies, so a user interface should not offer it sooner.

use std::time::{Duration, Instant};

use crate::cbor::{self, Value};
use crate::classify::{Operation, Request, RpId, classify};
use crate::ctap2;
use crate::ctaphid::{HidError, KeyStatus};
use crate::getinfo;
use crate::wire::{REQUEST_TIMEOUT, STATUS_INTERVAL};

/// How long a popup waits for a click.
pub const POPUP_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a popup is open before it can be approved. The host picks the time
/// of each popup, so it could put one under a click that was meant for another.
pub const POPUP_DWELL: Duration = Duration::from_secs(1);
/// How long an approval lasts when its touch does not come.
pub const APPROVAL_LIFETIME: Duration = Duration::from_secs(60);
/// The longest pause before a `getNextAssertion`. The key has the same limit.
pub const CONTINUATION_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the key may take for a request, with the touch. The driver of the
/// key has shorter limits, but its system calls can hang. Do not hand a request
/// to the key after this.
pub const KEY_TIMEOUT: Duration = Duration::from_secs(70);
/// How long the key may take to end a request.
const CANCEL_TIMEOUT: Duration = Duration::from_secs(5);
const _: () = assert!(POPUP_TIMEOUT.as_secs() + KEY_TIMEOUT.as_secs() < REQUEST_TIMEOUT.as_secs());
/// How many requests that need no popup reach the key in any [`FREE_PERIOD`].
/// Browsers send a few for each ceremony. A host that sends them all the time
/// would watch the PIN counter, try credentials of an approved site and disturb
/// local programs that use the key.
const FREE_REQUESTS: usize = 60;
const FREE_PERIOD: Duration = Duration::from_secs(60);

/// Where a request comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Origin {
    pub connection: u64,
    /// The virtual HID channel.
    pub channel: u32,
}

/// Tells a popup or a key operation from earlier ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Token(u64);

/// What a popup asks. It names everything that its approval covers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Prompt {
    /// "sign in to `<rpId>`": its probes, one PIN token and one touch.
    SignIn(RpId),
    /// "register a passkey for `<rpId>`": its probes, one PIN token and one
    /// touch.
    Register(RpId),
    /// "use your key for `<rpId>`": probes only.
    Probe(RpId),
    /// "select this key": one touch, no site.
    Select,
    /// "unlock your key with its PIN, site unknown": one legacy token.
    LegacyToken,
}

impl Prompt {
    fn site(rp_id: RpId, operation: Operation) -> Self {
        match operation {
            Operation::SignIn => Prompt::SignIn(rp_id),
            Operation::Register => Prompt::Register(rp_id),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// [`wire::Message::Request`](crate::wire::Message::Request)
    Request {
        from: Origin,
        id: u32,
        cbor: Vec<u8>,
    },
    /// [`wire::Message::Cancel`](crate::wire::Message::Cancel)
    Cancel { from: Origin, id: Option<u32> },
    /// The connection is closed or replaced.
    Disconnected { connection: u64 },
    /// [`wire::Message::Reset`](crate::wire::Message::Reset)
    Reset { connection: u64 },
    /// A click on Approve.
    Approved { popup: Token },
    /// A click on Deny, or the popup was closed in another way.
    Denied { popup: Token },
    /// [`HostAction::Status`](crate::ctaphid::HostAction::Status)
    KeyStatus { operation: Token, status: KeyStatus },
    /// [`HostAction::Reply`](crate::ctaphid::HostAction::Reply)
    KeyReply { operation: Token, reply: Vec<u8> },
    /// [`HostAction::Failed`](crate::ctaphid::HostAction::Failed), or an I/O
    /// error.
    KeyFailed { operation: Token },
    /// The key was unplugged, or replaced by another one.
    KeyChanged,
    /// The machine goes to sleep, or was asleep. [`Instant`] does not count
    /// that time.
    Slept,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Send [`wire::Message::Response`](crate::wire::Message::Response).
    Respond { to: Origin, id: u32, cbor: Vec<u8> },
    /// Send [`wire::Message::Error`](crate::wire::Message::Error).
    Fail { to: Origin, id: u32, code: HidError },
    /// Send [`wire::Message::Status`](crate::wire::Message::Status).
    Status {
        to: Origin,
        id: u32,
        status: KeyStatus,
    },
    /// Open a popup. Name the host by its configured name for the connection.
    Ask {
        popup: Token,
        connection: u64,
        prompt: Prompt,
    },
    /// Show "Touch your security key" for what the key now does.
    ShowTouch { connection: u64, prompt: Prompt },
    /// Close the popup.
    Dismiss,
    /// Send these bytes to the key.
    Send { operation: Token, cbor: Vec<u8> },
    /// Ask the key to end the operation.
    CancelKey { operation: Token },
    /// Close the handle of the key.
    CloseKey,
}

/// See the [module documentation](self).
#[derive(Debug, Default)]
pub struct Ceremony {
    active: Option<Active>,
    approval: Option<Approval>,
    continuation: Option<Continuation>,
    /// A `Send` was not followed by a `CloseKey`.
    key_open: bool,
    last_token: u64,
    /// When the last [`FREE_REQUESTS`] that needed no popup went to the key.
    free: Vec<Instant>,
    /// The last `getInfo` of this key shows no built-in verification.
    only_touches: bool,
}

/// The request that is being worked on.
#[derive(Debug)]
struct Active {
    from: Origin,
    id: u32,
    cbor: Vec<u8>,
    request: Request,
    stage: Stage,
    status: KeyStatus,
    status_at: Instant,
}

#[derive(Debug)]
enum Stage {
    Asking {
        popup: Token,
        prompt: Prompt,
        /// See [`POPUP_DWELL`].
        approvable: Instant,
        deadline: Instant,
    },
    Running {
        operation: Token,
        touch: bool,
        end: End,
        /// When to give up on the key.
        deadline: Instant,
    },
}

/// What becomes of a request at the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Answer,
    Cancelled,
    /// Cancelled, and nobody waits for the answer.
    Abandoned,
}

#[derive(Debug)]
struct Approval {
    from: Origin,
    prompt: Prompt,
    token_used: bool,
    granted: Instant,
}

impl Approval {
    fn covers(&self, request: &Request) -> bool {
        match (request, &self.prompt) {
            (
                Request::Probe { rp_id },
                Prompt::SignIn(site) | Prompt::Register(site) | Prompt::Probe(site),
            ) => rp_id == site,
            (
                Request::Token {
                    rp_id, operation, ..
                },
                prompt,
            ) => !self.token_used && *prompt == Prompt::site(rp_id.clone(), *operation),
            (Request::Touch { rp_id, operation }, prompt) => {
                *prompt == Prompt::site(rp_id.clone(), *operation)
            }
            (Request::Select { .. }, Prompt::SignIn(_) | Prompt::Register(_)) => true,
            _ => false,
        }
    }
}

/// The remaining accounts of a `getAssertion`.
#[derive(Debug)]
struct Continuation {
    from: Origin,
    left: i64,
    deadline: Instant,
}

impl Ceremony {
    /// When to call [`tick`](Ceremony::tick).
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        let Some(active) = &self.active else {
            return self.continuation.as_ref().map(|c| c.deadline);
        };
        match active.stage {
            Stage::Running {
                end: End::Abandoned,
                deadline,
                ..
            } => Some(deadline),
            Stage::Asking { deadline, .. } | Stage::Running { deadline, .. } => {
                Some(deadline.min(active.status_at))
            }
        }
    }

    /// Handles the passing of [`deadline`](Ceremony::deadline). Harmless when
    /// called early.
    pub fn tick(&mut self, now: Instant) -> Vec<Action> {
        if self.deadline().is_none_or(|deadline| now < deadline) {
            return Vec::new();
        }
        let Some(active) = &mut self.active else {
            return self.end_continuation();
        };
        match active.stage {
            Stage::Asking { deadline, .. } if now >= deadline => {
                return self.finish(vec![ctap2::ERR_USER_ACTION_TIMEOUT]);
            }
            Stage::Running {
                operation,
                end,
                deadline,
                ..
            } if now >= deadline => {
                let (cancel, status) = match end {
                    End::Answer => (Some(Action::CancelKey { operation }), ctap2::ERR_OTHER),
                    _ => (None, ctap2::ERR_KEEPALIVE_CANCEL),
                };
                let mut actions: Vec<_> = cancel.into_iter().collect();
                actions.extend(self.finish(vec![status]));
                return actions;
            }
            _ => {}
        }
        active.status_at = now + STATUS_INTERVAL;
        vec![active.status_action()]
    }

    pub fn handle(&mut self, event: Event, now: Instant) -> Vec<Action> {
        // An event that comes after a deadline must not find the state from
        // before it, whether the driver was quick to call `tick` or not.
        let mut actions = self.tick(now);
        actions.extend(match event {
            Event::Request { from, id, cbor } => self.request(from, id, cbor, now),
            Event::Cancel { from, id } => self.cancel(from, id, now),
            Event::Disconnected { connection } | Event::Reset { connection } => {
                self.disconnect(connection, now)
            }
            Event::Approved { popup } => self.approve(popup, now),
            Event::Denied { popup } if self.asking(popup) => {
                self.finish(vec![ctap2::ERR_OPERATION_DENIED])
            }
            Event::KeyStatus { operation, status } => self.key_status(operation, status, now),
            Event::KeyReply { operation, reply } if self.running(operation).is_some() => {
                self.key_reply(reply, now)
            }
            Event::KeyFailed { operation } => match self.running(operation) {
                Some(End::Answer) => self.finish(vec![ctap2::ERR_OTHER]),
                Some(_) => self.finish(vec![ctap2::ERR_KEEPALIVE_CANCEL]),
                None => Vec::new(),
            },
            Event::KeyChanged => {
                self.only_touches = false;
                self.finish(vec![ctap2::ERR_OTHER])
            }
            Event::Slept => self.sleep(now),
            Event::Denied { .. } | Event::KeyReply { .. } => Vec::new(),
        });
        actions
    }

    fn request(&mut self, from: Origin, id: u32, cbor: Vec<u8>, now: Instant) -> Vec<Action> {
        if self
            .approval
            .as_ref()
            .is_some_and(|approval| now >= approval.granted + APPROVAL_LIFETIME)
        {
            self.approval = None;
        }
        let owners = [
            self.approval.as_ref().map(|approval| approval.from),
            self.continuation.as_ref().map(|c| c.from),
        ];
        if self.active.is_some() || owners.into_iter().flatten().any(|owner| owner != from) {
            return vec![Action::Fail {
                to: from,
                id,
                code: HidError::ChannelBusy,
            }];
        }

        let refuse = |status| Action::Respond {
            to: from,
            id,
            cbor: vec![status],
        };
        // The popup promises a touch, so a key that may also check who the
        // person is does not get such a request.
        let request = classify(&cbor).ok().filter(|request| {
            self.only_touches || *request != Request::Select { may_verify: true }
        });
        let covered = request
            .as_ref()
            .is_some_and(|request| self.approval.as_ref().is_some_and(|a| a.covers(request)));
        // One approval covers any number of probes, but one token and one
        // touch. The key limits the accounts.
        let free = matches!(request, Some(Request::GetInfo | Request::PinInfo))
            || covered && matches!(request, Some(Request::Probe { .. }));
        let Some(request) = request.filter(|_| !free || self.count_free(now)) else {
            self.approval = None;
            let mut actions = self.end_continuation();
            actions.push(refuse(ctap2::ERR_OPERATION_DENIED));
            return actions;
        };
        let mut actions = Vec::new();
        if request != Request::NextAssertion {
            actions = self.end_continuation();
        } else if self.continuation.is_none() {
            self.approval = None;
            return vec![refuse(ctap2::ERR_NOT_ALLOWED)];
        }

        let prompt = match &request {
            Request::GetInfo | Request::PinInfo | Request::NextAssertion => None,
            _ if covered => None,
            Request::Probe { rp_id } => Some(Prompt::Probe(rp_id.clone())),
            Request::Token {
                rp_id, operation, ..
            }
            | Request::Touch { rp_id, operation } => Some(Prompt::site(rp_id.clone(), *operation)),
            Request::Select { .. } => Some(Prompt::Select),
            Request::LegacyToken => Some(Prompt::LegacyToken),
        };
        let token = self.token();
        let stage = match &prompt {
            Some(prompt) => Stage::Asking {
                popup: token,
                prompt: prompt.clone(),
                approvable: now + POPUP_DWELL,
                deadline: now + POPUP_TIMEOUT,
            },
            None => Stage::running(token, &request, now),
        };
        self.active = Some(Active {
            from,
            id,
            cbor,
            request,
            stage,
            status: KeyStatus::Processing,
            status_at: now + STATUS_INTERVAL,
        });
        if let Some(prompt) = prompt {
            // The request is not covered, so the old approval ends here.
            self.approval = None;
            actions.push(Action::Ask {
                popup: token,
                connection: from.connection,
                prompt,
            });
        } else {
            actions.extend(self.send());
        }
        actions
    }

    /// Counts a request that needs no popup. False when there were too many.
    fn count_free(&mut self, now: Instant) -> bool {
        self.free.retain(|sent| now < *sent + FREE_PERIOD);
        let accepted = self.free.len() < FREE_REQUESTS;
        if accepted {
            self.free.push(now);
        }
        accepted
    }

    fn approve(&mut self, popup: Token, now: Instant) -> Vec<Action> {
        if !self.asking(popup) {
            return Vec::new();
        }
        if matches!(&self.active, Some(Active { stage: Stage::Asking { approvable, .. }, .. }) if now < *approvable)
        {
            return self.finish(vec![ctap2::ERR_OPERATION_DENIED]);
        }
        let operation = self.token();
        let Some(active) = &mut self.active else {
            return Vec::new();
        };
        let running = Stage::running(operation, &active.request, now);
        if let Stage::Asking { prompt, .. } = std::mem::replace(&mut active.stage, running) {
            self.approval = Some(Approval {
                from: active.from,
                prompt,
                token_used: false,
                granted: now,
            });
        }
        let mut actions = Vec::new();
        if !active.popup_is_open() {
            actions.push(Action::Dismiss);
        }
        actions.extend(self.send());
        actions
    }

    /// Hands the active request, which is in the stage `Running`, to the key.
    fn send(&mut self) -> Vec<Action> {
        let Some(active) = &self.active else {
            return Vec::new();
        };
        let Stage::Running { operation, .. } = active.stage else {
            return Vec::new();
        };
        let mut actions = Vec::new();
        if let Some(approval) = &mut self.approval {
            if matches!(active.request, Request::Token { .. }) {
                approval.token_used = true;
            }
            if active.popup_is_open() {
                // Browsers also select a key under the approval for a site.
                let prompt = match active.request {
                    Request::Select { .. } => Prompt::Select,
                    _ => approval.prompt.clone(),
                };
                actions.push(Action::ShowTouch {
                    connection: active.from.connection,
                    prompt,
                });
            }
        }
        self.key_open = true;
        actions.push(Action::Send {
            operation,
            cbor: active.cbor.clone(),
        });
        actions
    }

    fn key_status(&mut self, operation: Token, status: KeyStatus, now: Instant) -> Vec<Action> {
        if matches!(self.running(operation), None | Some(End::Abandoned)) {
            return Vec::new();
        }
        match &mut self.active {
            Some(active) if active.status != status => {
                active.status = status;
                active.status_at = now + STATUS_INTERVAL;
                vec![active.status_action()]
            }
            _ => Vec::new(),
        }
    }

    fn key_reply(&mut self, reply: Vec<u8>, now: Instant) -> Vec<Action> {
        let Some(active) = &self.active else {
            return Vec::new();
        };
        let reply = match active.request {
            Request::GetInfo => {
                self.only_touches = !getinfo::may_verify(&reply);
                getinfo::filter(&reply)
            }
            _ => Some(reply).filter(|reply| !reply.is_empty()),
        };
        let reply = reply.unwrap_or_else(|| vec![ctap2::ERR_OTHER]);
        let cancelled = !matches!(
            active.stage,
            Stage::Running {
                end: End::Answer,
                ..
            }
        );
        let success = reply[0] == ctap2::OK && !cancelled;
        let from = active.from;

        let (approval_lives, left) = match active.request {
            Request::GetInfo | Request::PinInfo | Request::Token { .. } => (success, 0),
            // Browsers take both errors as "not on this key" and carry on. A
            // probe names its credentials, so there are no accounts to pick.
            Request::Probe { .. } => (
                success
                    || (matches!(
                        reply[0],
                        ctap2::ERR_NO_CREDENTIALS | ctap2::ERR_INVALID_CREDENTIAL
                    ) && !cancelled),
                0,
            ),
            Request::Touch {
                operation: Operation::SignIn,
                ..
            } => (false, further_accounts(&reply)),
            Request::Touch { .. } | Request::Select { .. } | Request::LegacyToken => (false, 0),
            Request::NextAssertion => (
                success,
                self.continuation.as_ref().map_or(0, |c| c.left - 1),
            ),
        };
        let approval = self.approval.take().filter(|_| approval_lives);
        let continuation = (success && left > 0).then(|| Continuation {
            from,
            left,
            deadline: now + CONTINUATION_TIMEOUT,
        });
        if continuation.is_some() {
            // Keeps `finish` from closing the key.
            self.key_open = false;
        }
        let actions = self.finish(reply);
        self.key_open = continuation.is_some();
        self.approval = approval;
        self.continuation = continuation;
        actions
    }

    /// Ends the active request with an answer, and with it the approval, the
    /// continuation and the use of the key.
    fn finish(&mut self, cbor: Vec<u8>) -> Vec<Action> {
        self.approval = None;
        let mut actions = Vec::new();
        if let Some(active) = self.active.take() {
            if active.popup_is_open() {
                actions.push(Action::Dismiss);
            }
            if !active.is_abandoned() {
                actions.push(Action::Respond {
                    to: active.from,
                    id: active.id,
                    cbor,
                });
            }
        }
        actions.extend(self.end_continuation());
        actions
    }

    fn end_continuation(&mut self) -> Vec<Action> {
        self.continuation = None;
        std::mem::take(&mut self.key_open)
            .then_some(Action::CloseKey)
            .into_iter()
            .collect()
    }

    fn cancel(&mut self, from: Origin, id: Option<u32>, now: Instant) -> Vec<Action> {
        match &self.active {
            Some(active) if active.from == from => {
                if id.is_some_and(|id| id != active.id) {
                    return Vec::new();
                }
                self.stop(End::Cancelled, now)
            }
            _ => self.forget(|owner| owner == from),
        }
    }

    fn disconnect(&mut self, connection: u64, now: Instant) -> Vec<Action> {
        match &self.active {
            Some(active) if active.from.connection == connection => self.stop(End::Abandoned, now),
            _ => self.forget(|owner| owner.connection == connection),
        }
    }

    /// Whoever wakes the machine may be somebody else, so nothing from before
    /// counts: no popup, no touch, and no reply that is still under way.
    fn sleep(&mut self, now: Instant) -> Vec<Action> {
        let Some(active) = &self.active else {
            return self.forget(|_| true);
        };
        let answer = (!active.is_abandoned()).then(|| Action::Respond {
            to: active.from,
            id: active.id,
            cbor: vec![ctap2::ERR_USER_ACTION_TIMEOUT],
        });
        let mut actions = self.stop(End::Abandoned, now);
        actions.extend(answer);
        actions
    }

    /// Cancels the active request. The key still has to answer it.
    fn stop(&mut self, reason: End, now: Instant) -> Vec<Action> {
        self.approval = None;
        let Some(active) = &mut self.active else {
            return Vec::new();
        };
        let popup_was_open = active.popup_is_open();
        match &mut active.stage {
            Stage::Asking { .. } if reason == End::Abandoned => {
                self.active = None;
                vec![Action::Dismiss]
            }
            Stage::Asking { .. } => self.finish(vec![ctap2::ERR_KEEPALIVE_CANCEL]),
            Stage::Running {
                operation,
                touch,
                end,
                deadline,
            } => {
                *touch = false;
                *deadline = (*deadline).min(now + CANCEL_TIMEOUT);
                let mut actions = Vec::new();
                if popup_was_open {
                    actions.push(Action::Dismiss);
                }
                if *end == End::Answer {
                    actions.push(Action::CancelKey {
                        operation: *operation,
                    });
                }
                if *end != End::Abandoned {
                    *end = reason;
                }
                actions
            }
        }
    }

    /// Ends the approval and the continuation of an owner without a request.
    fn forget(&mut self, is_owner: impl Fn(Origin) -> bool) -> Vec<Action> {
        if self.approval.as_ref().is_some_and(|a| is_owner(a.from)) {
            self.approval = None;
        }
        if self.active.is_none() && self.continuation.as_ref().is_some_and(|c| is_owner(c.from)) {
            return self.end_continuation();
        }
        Vec::new()
    }

    fn token(&mut self) -> Token {
        self.last_token += 1;
        Token(self.last_token)
    }

    fn asking(&self, token: Token) -> bool {
        matches!(&self.active, Some(Active { stage: Stage::Asking { popup, .. }, .. }) if *popup == token)
    }

    fn running(&self, token: Token) -> Option<End> {
        match &self.active.as_ref()?.stage {
            Stage::Running { operation, end, .. } if *operation == token => Some(*end),
            _ => None,
        }
    }
}

impl Stage {
    fn running(operation: Token, request: &Request, now: Instant) -> Self {
        let touch = matches!(
            request,
            Request::Touch { .. }
                | Request::Select { .. }
                | Request::Token {
                    built_in_uv: true,
                    ..
                }
        );
        Stage::Running {
            operation,
            touch,
            end: End::Answer,
            deadline: now + KEY_TIMEOUT,
        }
    }
}

impl Active {
    fn popup_is_open(&self) -> bool {
        matches!(
            self.stage,
            Stage::Asking { .. } | Stage::Running { touch: true, .. }
        )
    }

    fn is_abandoned(&self) -> bool {
        matches!(
            self.stage,
            Stage::Running {
                end: End::Abandoned,
                ..
            }
        )
    }

    fn status_action(&self) -> Action {
        Action::Status {
            to: self.from,
            id: self.id,
            status: self.status,
        }
    }
}

/// How many accounts a `getAssertion` reply leaves for `getNextAssertion`.
fn further_accounts(reply: &[u8]) -> i64 {
    // numberOfCredentials
    match cbor::decode_reply(&reply[1..])
        .ok()
        .as_ref()
        .and_then(|reply| reply.get(5))
    {
        Some(Value::Int(count)) => (*count).max(1) - 1,
        _ => 0,
    }
}

#[cfg(test)]
#[path = "ceremony_tests.rs"]
mod tests;

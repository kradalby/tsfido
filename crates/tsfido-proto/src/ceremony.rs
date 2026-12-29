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
//! denies, so a user interface should not offer it sooner. The agent starts
//! [`POPUP_REST`] when it ends a question without approval.

use std::time::{Duration, Instant};

use crate::cbor::{self, Value};
use crate::classify::{Operation, Refusal, Request, RpId, classify_for_key};
use crate::ctap2;
use crate::ctaphid::{HidError, KeyStatus};
use crate::getinfo;
use crate::wire::{REQUEST_TIMEOUT, STATUS_INTERVAL};

/// How long a popup waits for a click.
pub const POPUP_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a popup is open before it can be approved. The host picks the time
/// of each popup, so it could put one under a click that was meant for another.
pub const POPUP_DWELL: Duration = Duration::from_secs(1);
/// Minimum time from issuing [`Action::Dismiss`] for an unapproved question
/// to issuing the next [`Action::Ask`].
pub const POPUP_REST: Duration = Duration::from_secs(1);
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
const _: () = assert!(
    POPUP_REST.as_secs() + POPUP_TIMEOUT.as_secs() + KEY_TIMEOUT.as_secs()
        < REQUEST_TIMEOUT.as_secs()
);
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

/// What a popup asks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Prompt {
    /// "sign in to `<rpId>`": its probes, one PIN token and one touch.
    /// Warn if the host may also get a lasting secret.
    SignIn { site: RpId, secret: bool },
    /// "register a passkey for `<rpId>`": its probes, one PIN token and one
    /// touch.
    Register(RpId),
    /// "use your key for `<rpId>`": probes only.
    Probe(RpId),
    /// "select this key": one touch, no site.
    Select,
    /// "unlock your key with its PIN": one legacy token valid for any site.
    LegacyToken,
}

impl Prompt {
    fn for_request(request: &Request) -> Option<Self> {
        match request {
            Request::GetInfo | Request::PinInfo | Request::NextAssertion => None,
            Request::Probe { rp_id } => Some(Self::Probe(rp_id.clone())),
            Request::Token {
                rp_id, operation, ..
            } => Some(match operation {
                Operation::SignIn => Self::SignIn {
                    site: rp_id.clone(),
                    secret: false,
                },
                Operation::Register => Self::Register(rp_id.clone()),
            }),
            Request::SignIn { rp_id, secret } => Some(Self::SignIn {
                site: rp_id.clone(),
                secret: *secret,
            }),
            Request::Register { rp_id } => Some(Self::Register(rp_id.clone())),
            Request::Select { .. } => Some(Self::Select),
            Request::LegacyToken => Some(Self::LegacyToken),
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
    rest_until: Option<Instant>,
    approval: Option<Approval>,
    continuation: Option<Continuation>,
    /// A `Send` was not followed by a `CloseKey`.
    key_open: bool,
    last_token: u64,
    /// When the last [`FREE_REQUESTS`] that needed no popup went to the key.
    free: Vec<Instant>,
    key: getinfo::Capabilities,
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
    Waiting {
        popup: Token,
        prompt: Prompt,
        deadline: Instant,
    },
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
                Prompt::SignIn { site, .. } | Prompt::Register(site) | Prompt::Probe(site),
            )
            | (Request::Register { rp_id }, Prompt::Register(site)) => rp_id == site,
            (
                Request::Token {
                    rp_id, operation, ..
                },
                prompt,
            ) => {
                !self.token_used
                    && match (operation, prompt) {
                        (Operation::SignIn, Prompt::SignIn { site, .. })
                        | (Operation::Register, Prompt::Register(site)) => rp_id == site,
                        _ => false,
                    }
            }
            // A fingerprint may have satisfied the key already, so the warning
            // at the touch can come too late.
            (
                Request::SignIn { rp_id, secret },
                Prompt::SignIn {
                    site,
                    secret: warned,
                },
            ) => rp_id == site && (!secret || *warned),
            (Request::Select { .. }, Prompt::SignIn { .. } | Prompt::Register(_)) => true,
            _ => false,
        }
    }
}

/// The remaining accounts of a `getAssertion`.
#[derive(Debug)]
struct Continuation {
    from: Origin,
    rp_id_hash: [u8; 32],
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
            Stage::Waiting { deadline, .. }
            | Stage::Asking { deadline, .. }
            | Stage::Running { deadline, .. } => Some(deadline.min(active.status_at)),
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
        let mut actions = Vec::new();
        match active.stage {
            Stage::Waiting {
                popup,
                ref prompt,
                deadline,
            } if now >= deadline => {
                actions.push(Action::Ask {
                    popup,
                    connection: active.from.connection,
                    prompt: prompt.clone(),
                });
                active.stage = Stage::Asking {
                    popup,
                    prompt: prompt.clone(),
                    approvable: now + POPUP_DWELL,
                    deadline: now + POPUP_TIMEOUT,
                };
            }
            Stage::Asking { deadline, .. } if now >= deadline => {
                return self.finish(vec![ctap2::ERR_USER_ACTION_TIMEOUT], now);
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
                actions.extend(cancel);
                actions.extend(self.finish(vec![status], now));
                return actions;
            }
            _ => {}
        }
        if now >= active.status_at {
            active.status_at = now + STATUS_INTERVAL;
            actions.push(active.status_action());
        }
        actions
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
                self.finish(vec![ctap2::ERR_OPERATION_DENIED], now)
            }
            Event::KeyStatus { operation, status } => self.key_status(operation, status, now),
            Event::KeyReply { operation, reply } => match self.running(operation) {
                Some(End::Answer) => self.key_reply(reply, now),
                Some(_) => self.finish(vec![ctap2::ERR_KEEPALIVE_CANCEL], now),
                None => Vec::new(),
            },
            Event::KeyFailed { operation } => match self.running(operation) {
                Some(End::Answer) => self.finish(vec![ctap2::ERR_OTHER], now),
                Some(_) => self.finish(vec![ctap2::ERR_KEEPALIVE_CANCEL], now),
                None => Vec::new(),
            },
            Event::KeyChanged => {
                self.key = getinfo::Capabilities::default();
                self.finish(vec![ctap2::ERR_OTHER], now)
            }
            Event::Slept => self.sleep(now),
            Event::Denied { .. } => Vec::new(),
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
        let (request, status) = match classify_for_key(&cbor, self.key.empty_pin_selects) {
            Err(Refusal::AppIdProbe) => (None, ctap2::ERR_NO_CREDENTIALS),
            result => (result.ok(), ctap2::ERR_OPERATION_DENIED),
        };
        // The popup promises a touch, so a key that may also check who the
        // person is does not get such a request.
        let request = request.filter(|request| {
            self.key.only_touches || *request != Request::Select { may_verify: true }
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
            actions.push(refuse(status));
            return actions;
        };
        let mut actions = Vec::new();
        if request != Request::NextAssertion {
            actions = self.end_continuation();
        } else if self.continuation.is_none() {
            self.approval = None;
            return vec![refuse(ctap2::ERR_NOT_ALLOWED)];
        }

        let prompt = if covered {
            None
        } else {
            Prompt::for_request(&request)
        };
        let token = self.token();
        let ask = prompt.is_some();
        let stage = match prompt {
            Some(prompt) => Stage::Waiting {
                popup: token,
                prompt,
                deadline: self.rest_until.unwrap_or(now),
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
        if ask {
            // The request is not covered, so the old approval ends here.
            self.approval = None;
            actions.extend(self.tick(now));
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
            return self.finish(vec![ctap2::ERR_OPERATION_DENIED], now);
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
            // Browsers also select a key under the approval for a site.
            // Only the request for the touch names its extensions.
            if active.popup_is_open()
                && let Some(prompt) = Prompt::for_request(&active.request)
            {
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
                let (filtered, key) = getinfo::filter_for_key(&reply).unzip();
                self.key = key.unwrap_or_default();
                filtered
            }
            // The person approved a touch only. Never return a credential for it.
            Request::Select { may_verify: false }
                if self.key.empty_pin_selects
                    && active.cbor.first() == Some(&ctap2::MAKE_CREDENTIAL)
                    && reply.first() == Some(&ctap2::OK) =>
            {
                None
            }
            Request::Probe { .. } if reply.first() == Some(&ctap2::OK) => probe_reply(&reply[1..]),
            _ => Some(reply).filter(|reply| !reply.is_empty()),
        };
        let reply = reply.unwrap_or_else(|| vec![ctap2::ERR_OTHER]);
        let success = reply[0] == ctap2::OK;
        let from = active.from;

        let (approval_lives, accounts) = match active.request {
            Request::GetInfo | Request::PinInfo | Request::Token { .. } => (success, None),
            // Browsers take both errors as "not on this key" and carry on. A
            // probe names its credentials, so there are no accounts to pick.
            Request::Probe { .. } => (
                success
                    || matches!(
                        reply[0],
                        ctap2::ERR_NO_CREDENTIALS | ctap2::ERR_INVALID_CREDENTIAL
                    ),
                None,
            ),
            Request::SignIn { .. } if success => (false, assertion_accounts(&reply)),
            Request::NextAssertion if success => {
                // A local program may have replaced the key's list of accounts.
                let site = assertion_accounts(&reply).map(|(hash, _)| hash);
                let Some(c) = self
                    .continuation
                    .as_ref()
                    .filter(|c| Some(c.rp_id_hash) == site)
                else {
                    return self.finish(vec![ctap2::ERR_NOT_ALLOWED], now);
                };
                (false, Some((c.rp_id_hash, c.left - 1)))
            }
            Request::SignIn { .. }
            | Request::Register { .. }
            | Request::Select { .. }
            | Request::LegacyToken
            | Request::NextAssertion => (false, None),
        };
        let approval = self.approval.take().filter(|_| approval_lives);
        let continuation = accounts
            .filter(|(_, left)| *left > 0)
            .map(|(rp_id_hash, left)| Continuation {
                from,
                rp_id_hash,
                left,
                deadline: now + CONTINUATION_TIMEOUT,
            });
        if continuation.is_some() {
            // Keeps `finish` from closing the key.
            self.key_open = false;
        }
        let actions = self.finish(reply, now);
        self.key_open = continuation.is_some();
        self.approval = approval;
        self.continuation = continuation;
        actions
    }

    /// Ends the active request with an answer, and with it the approval, the
    /// continuation and the use of the key.
    fn finish(&mut self, cbor: Vec<u8>, now: Instant) -> Vec<Action> {
        self.approval = None;
        let mut actions = Vec::new();
        if let Some(active) = self.active.take() {
            if matches!(active.stage, Stage::Asking { .. }) {
                self.rest_until = Some(now + POPUP_REST);
            }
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
            Stage::Asking { .. } | Stage::Waiting { .. } => {
                let mut actions = self.finish(vec![ctap2::ERR_KEEPALIVE_CANCEL], now);
                if reason == End::Abandoned {
                    actions.retain(|a| !matches!(a, Action::Respond { .. }));
                }
                actions
            }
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
            Request::SignIn { .. }
                | Request::Register { .. }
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

/// Chromium needs a parseable assertion to recognise the credential. A probe
/// must neither sign the person in nor name them.
fn probe_reply(body: &[u8]) -> Option<Vec<u8>> {
    let Value::Map(mut members) = cbor::decode_reply(body).ok()? else {
        return None;
    };
    members.retain(|(key, _)| matches!(key, Value::Int(1..=3)));
    let (_, Value::Bytes(auth_data)) = members.iter_mut().find(|(key, _)| *key == Value::Int(2))?
    else {
        return None;
    };
    // Some keys share the signature counter across sites.
    auth_data.get_mut(33..37)?.fill(0);
    let (_, Value::Bytes(signature)) = members.iter_mut().find(|(key, _)| *key == Value::Int(3))?
    else {
        return None;
    };
    signature.fill(0);
    let mut reply = vec![ctap2::OK];
    reply.extend(cbor::encode(&Value::Map(members)));
    Some(reply)
}

/// The site hash and how many accounts the assertion leaves for `getNextAssertion`.
fn assertion_accounts(reply: &[u8]) -> Option<([u8; 32], i64)> {
    let assertion = cbor::decode_reply(&reply[1..]).ok()?;
    let Value::Bytes(auth_data) = assertion.get(2)? else {
        return None;
    };
    // authData needs the site hash, flags and signature counter.
    let (rp_id_hash, rest) = auth_data.split_first_chunk()?;
    if rest.len() < 5 {
        return None;
    }
    let left = match assertion.get(5) {
        Some(Value::Int(count)) => (*count).max(1) - 1,
        _ => 0,
    };
    Some((*rp_id_hash, left))
}

#[cfg(test)]
#[path = "ceremony_tests.rs"]
mod tests;

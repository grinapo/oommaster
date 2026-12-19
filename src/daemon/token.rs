//! Epoll token encoding: which container and which of its fds (hard/soft
//! PSI trigger, pending-kill pidfd) an `epoll` wakeup belongs to, plus the
//! two reserved tokens for the loop's own timerfd and signalfd. A leaf:
//! depends on nothing else in `daemon`.

use crate::config::VmId;

/// What kind of fd an epoll token refers to: one of a container's two PSI
/// triggers, or the pidfd of a victim it has signalled and is waiting to
/// see exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TokenKind {
    Hard,
    Soft,
    PendingKill,
}

/// Epoll `EventData` is a single opaque `u64` per registered fd; this
/// packs a container's vmid and token kind into one so the event loop can
/// tell which container/fd woke it without a second lookup table.
/// `TIMER_TOKEN`/`SIGNAL_TOKEN` are reserved (no real vmid will ever equal
/// either's shifted value, since `VmId` is `u32` and the token's low two
/// bits are the kind, not part of the vmid).
pub(super) const TIMER_TOKEN: u64 = u64::MAX;
pub(super) const SIGNAL_TOKEN: u64 = u64::MAX - 1;

pub(super) fn encode_token(vmid: VmId, kind: TokenKind) -> u64 {
    let bits = match kind {
        TokenKind::Hard => 0,
        TokenKind::Soft => 1,
        TokenKind::PendingKill => 2,
    };
    ((vmid as u64) << 2) | bits
}

pub(super) fn decode_token(token: u64) -> (VmId, TokenKind) {
    let vmid = (token >> 2) as VmId;
    let kind = match token & 0b11 {
        0 => TokenKind::Hard,
        1 => TokenKind::Soft,
        _ => TokenKind::PendingKill,
    };
    (vmid, kind)
}

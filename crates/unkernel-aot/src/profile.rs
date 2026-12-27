use std::collections::HashSet;
use std::fmt;
use std::sync::{Arc, PoisonError, RwLock};

use unkernel_kernel::jit::Fingerprint;

/// Which code of the guest ran often in earlier machines, so that others compile it almost at
/// once.
///
/// With [`Command::jit`](crate::Command::jit), each machine first interprets a program, to find
/// out what is worth compiling. Machines that run the same programs find the same. Give all of
/// them one profile, and only the first has to:
///
/// ```no_run
/// use unkernel_aot::{Command, JitProfile};
///
/// let profile = JitProfile::new();
/// let script = "i=0; while [ $i -lt 20000 ]; do i=$((i + 1)); done";
/// let command = Command::new("sh").args(["-c", script]);
/// let command = command.jit(true).fixed_addresses(true).jit_profile(&profile);
/// for _ in 0..10 {
///     command.output()?;
/// }
/// # Ok::<(), unkernel_aot::Error>(())
/// ```
///
/// Code is only known again at the same address. So it takes
/// [`Command::fixed_addresses`](crate::Command::fixed_addresses), or machines that are restored
/// from the same [`Snapshot`](crate::Snapshot).
///
/// A clone is the same profile. Machines can use it at the same time, and then learn from each
/// other as they go.
///
/// It holds no code, but only hashes of what ran often: at most 131,072 of them, or a few MB, and
/// it forgets what was not used for the longest time. So a guest can make others compile sooner
/// or later, but not run anything else. By how long things take, it may find out what ran in
/// others: do not share a profile between guests where that matters.
#[derive(Clone, Default)]
pub struct JitProfile(Arc<RwLock<Generations>>);

/// How many blocks a generation has.
const GENERATION: usize = 1 << 16;

/// Blocks that are used go to the new one. When that is full, it becomes the old one, and what
/// was only there is forgotten.
#[derive(Default)]
struct Generations {
    new: HashSet<Fingerprint>,
    old: HashSet<Fingerprint>,
}

impl Generations {
    fn insert(&mut self, block: Fingerprint) {
        if self.new.len() >= GENERATION && !self.new.contains(&block) {
            self.old = std::mem::take(&mut self.new);
        }
        self.new.insert(block);
    }
}

impl JitProfile {
    /// An empty one.
    pub fn new() -> Self {
        Self::default()
    }

    fn insert(&self, block: Fingerprint) {
        self.0.write().unwrap_or_else(PoisonError::into_inner).insert(block);
    }

    fn contains(&self, block: Fingerprint) -> bool {
        let generations = self.0.read().unwrap_or_else(PoisonError::into_inner);
        if generations.new.contains(&block) {
            return true;
        }
        let is_old = generations.old.contains(&block);
        drop(generations);
        if is_old {
            self.insert(block);
        }
        is_old
    }
}

impl fmt::Debug for JitProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JitProfile").finish_non_exhaustive()
    }
}

/// One processor's use of a profile.
pub struct Profiler {
    profile: JitProfile,
    /// How many instructions run in a block of the profile before it is compiled.
    countdown: u32,
    /// The blocks that ran often here, or that were expected to. kwemu may drop a block and
    /// decode it again, many times. It has to earn its next compilation like any other then.
    seen: HashSet<Fingerprint>,
}

impl Profiler {
    pub fn new(profile: JitProfile, countdown: u32) -> Self {
        Self { profile, countdown, seen: HashSet::new() }
    }

    /// Whether this is the first time. The guest decides how many there are, so it forgets
    /// them at some point.
    fn see(&mut self, block: Fingerprint) -> bool {
        if self.seen.len() >= GENERATION {
            self.seen.clear();
        }
        self.seen.insert(block)
    }

    pub fn is_hot(&mut self, block: Fingerprint) {
        if self.see(block) {
            self.profile.insert(block);
        }
    }

    pub fn countdown(&mut self, block: Fingerprint, usual: u32) -> u32 {
        if self.profile.contains(block) && self.see(block) { self.countdown.min(usual) } else { usual }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USUAL: u32 = 1 << 14;
    const SOON: u32 = 1 << 10;

    #[test]
    fn others_compile_sooner_once() {
        let profile = JitProfile::new();
        let [block, other] = [Fingerprint(1), Fingerprint(2)];
        let mut first = Profiler::new(profile.clone(), SOON);
        assert_eq!(first.countdown(block, USUAL), USUAL);
        first.is_hot(block);
        // It has compiled that already.
        assert_eq!(first.countdown(block, USUAL), USUAL);

        let mut second = Profiler::new(profile, SOON);
        assert_eq!(second.countdown(other, USUAL), USUAL);
        assert_eq!(second.countdown(block, USUAL), SOON);
        assert_eq!(second.countdown(block, USUAL), USUAL);
        // Never later than usual.
        assert_eq!(Profiler::new(second.profile, SOON).countdown(block, 5), 5);
    }

    #[test]
    fn forgets_what_is_not_used() {
        let profile = JitProfile::new();
        let [used, unused] = [Fingerprint(u64::MAX), Fingerprint(u64::MAX - 1)];
        profile.insert(used);
        profile.insert(unused);
        let mut guest = Profiler::new(profile.clone(), SOON);
        for i in 0..4 * GENERATION as u64 {
            guest.is_hot(Fingerprint(i));
            if i % 1000 == 0 {
                assert!(profile.contains(used));
            }
        }
        assert!(!profile.contains(unused));
        let generations = profile.0.read().unwrap();
        assert!(generations.new.len() <= GENERATION && generations.old.len() <= GENERATION);
        assert!(guest.seen.len() <= GENERATION);
    }
}

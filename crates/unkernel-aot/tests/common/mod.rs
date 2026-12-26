use unkernel_aot::Command;

/// With the feature `jit`, the tests also use it.
pub trait MaybeJit {
    fn maybe_jit(self) -> Self;
}

impl MaybeJit for Command {
    #[cfg(feature = "jit")]
    fn maybe_jit(self) -> Self {
        self.jit(true)
    }

    #[cfg(not(feature = "jit"))]
    fn maybe_jit(self) -> Self {
        self
    }
}

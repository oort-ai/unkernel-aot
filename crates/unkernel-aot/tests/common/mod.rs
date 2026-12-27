use unkernel_aot::Command;

/// With the features `jit` and `smp`, the tests also use them.
pub trait WithFeatures {
    fn with_features(self) -> Self;
}

impl WithFeatures for Command {
    fn with_features(self) -> Self {
        #[cfg(feature = "jit")]
        let this = self.jit(true);
        #[cfg(not(feature = "jit"))]
        let this = self;
        #[cfg(feature = "smp")]
        let this = this.cpus(2);
        this
    }
}

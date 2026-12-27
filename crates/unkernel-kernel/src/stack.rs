//! How much of the native stack the kernel uses.
//!
//! The kernel's functions are functions here, so a guest that makes them call each other
//! without an end would reach the guard page of its stack. That is a signal, which ends the
//! process. A panic ends the machine only.

use std::arch::asm;

/// Where the stack of the function that this is inlined into ends.
#[inline(always)]
pub fn pointer() -> usize {
    let pointer: usize;
    #[cfg(target_arch = "x86_64")]
    // SAFETY: it only reads a register.
    unsafe {
        asm!("mov {}, rsp", out(reg) pointer, options(nomem, nostack, preserves_flags));
    }
    #[cfg(target_arch = "aarch64")]
    // SAFETY: like above.
    unsafe {
        asm!("mov {}, sp", out(reg) pointer, options(nomem, nostack, preserves_flags));
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    compile_error!("how to read the stack pointer of this processor?");
    pointer
}

/// The payload is the message, like that of other panics: `Trap` is generated, and only has
/// what wasm2rs uses.
#[cold]
#[inline(never)]
pub fn exhausted() -> ! {
    std::panic::resume_unwind(Box::new("call stack exhausted"))
}

//! Small helpers shared by several modules.

/// A random `u32` from the OS RNG (`red_randui32`).
pub fn rand_u32() -> u32 {
    let mut b = [0u8; 4];
    getrandom::fill(&mut b).expect("OS random number generator failed");
    u32::from_ne_bytes(b)
}

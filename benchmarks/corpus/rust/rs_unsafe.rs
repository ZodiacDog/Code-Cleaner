// Code Cleaner v2.0 benchmark corpus (ML Innovations Research Lab; co-author Korg). Intentionally
// vulnerable / tricky code. A trailing BUG marker gives the ground truth; SAFE marks a safe look-alike.
fn first_byte(data: &[u8]) -> u8 {
    unsafe { *data.as_ptr() } // BUG: RS-UNSAFE-NO-SAFETY
}

fn safe_first_byte(data: &[u8]) -> u8 {
    assert!(!data.is_empty());
    // SAFETY: data is non-empty (asserted above), so as_ptr() points at a valid u8.
    unsafe { *data.as_ptr() } // SAFE
}

fn read_ptr(p: *const u32) -> u32 {
    // SAFETY: callers pass pointers from Box::into_raw; documented in the module docs.
    unsafe { *p } // BUG: RS-RAW-PTR-DEREF
}

fn read_checked(p: *const u32) -> u32 {
    if p.is_null() {
        return 0;
    }
    // SAFETY: checked for null above; callers pass pointers from Box::into_raw.
    unsafe { *p } // SAFE
}

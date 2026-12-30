// NUC-009 One-directional bound: a hint result tied to its inputs only by
// comparisons that all point the same way.

unconstrained fn sqrt_hint(y: u64) -> u64 {
    let mut r: u64 = 0;
    for i in 0..32 {
        if (i as u64) * (i as u64) <= y {
            r = i as u64;
        }
    }
    r
}

unconstrained fn max_hint(a: u32, b: u32) -> u32 {
    if a > b { a } else { b }
}

unconstrained fn min_hint(a: u32, b: u32) -> u32 {
    if a < b { a } else { b }
}

unconstrained fn third_hint(x: u64) -> u64 {
    x / 3
}

unconstrained fn half_hint(x: u32) -> u32 {
    x / 2
}

// expect: NUC-009
pub fn vuln_1(y: u64) -> u64 {
    // Safety: the root does not overshoot
    let r = unsafe { sqrt_hint(y) };
    assert(r < 4294967296);
    assert(r * r <= y);
    r
}

// expect: NUC-009
pub fn vuln_2(y: u64) -> u64 {
    // Safety: the root does not undershoot
    let r = unsafe { sqrt_hint(y) };
    assert(r < 4294967296);
    assert(y < (r + 1) * (r + 1));
    r
}

// expect: NUC-009
pub fn vuln_3(a: u32, b: u32) -> u32 {
    // Safety: the maximum is not below either input
    let m = unsafe { max_hint(a, b) };
    assert(m >= a);
    assert(m >= b);
    m
}

// expect: NUC-009
pub fn vuln_4(a: u32, b: u32) -> u32 {
    // Safety: the minimum is not above either input
    let m = unsafe { min_hint(a, b) };
    assert(m <= a);
    assert(b >= m);
    m
}

// expect: NUC-009
pub fn vuln_5(x: u64) -> u64 {
    // Safety: 3q does not exceed x
    let q = unsafe { third_hint(x) };
    assert(q < 4294967296);
    assert(3 * q <= x);
    q
}

// expect: NUC-009
pub fn vuln_6(a: u32, b: u32) -> u32 {
    // Safety: the maximum is one of the inputs and not below b
    let m = unsafe { max_hint(a, b) };
    assert((m == a) | (m == b));
    assert(m >= b);
    m
}

// expect: NUC-009
pub fn vuln_7(a: u32, b: u32) -> u32 {
    // Safety: the minimum equals one input and is not above a
    let m = unsafe { min_hint(a, b) };
    assert(m <= a);
    assert(((m as Field) - (a as Field)) * ((m as Field) - (b as Field)) == 0);
    m
}

// expect: NUC-009
pub fn vuln_8(x: u32) -> u32 {
    // Safety: only the checked subtraction underflow bounds h (2h <= x),
    // missing the upper check on the remainder so h = 0 passes for every x
    let h = unsafe { half_hint(x) };
    let _rest = x - 2 * h;
    h
}

// expect: NUC-009
pub fn vuln_9(x: u32) -> u32 {
    // Safety: like vuln_8, subtracting h twice
    let h = unsafe { half_hint(x) };
    let once = x - h;
    let _twice = once - h;
    h
}

pub fn safe_1(y: u64) -> u64 {
    // Safety: r * r <= y < (r + 1) * (r + 1) pins the root
    let r = unsafe { sqrt_hint(y) };
    assert(r < 4294967296);
    assert(r * r <= y);
    assert(y < (r + 1) * (r + 1));
    r
}

pub fn safe_2(a: u32, b: u32) -> u32 {
    // Safety: the maximum is one of the inputs and not below either
    let m = unsafe { max_hint(a, b) };
    assert((m == a) | (m == b));
    assert(m >= a);
    assert(m >= b);
    m
}

pub fn safe_3(a: u32, b: u32) -> u32 {
    // Safety: the minimum equals one input and is not above either
    let m = unsafe { min_hint(a, b) };
    assert(m <= a);
    assert(m <= b);
    assert(((m as Field) - (a as Field)) * ((m as Field) - (b as Field)) == 0);
    m
}

pub fn safe_4(x: u32) -> u32 {
    // Safety: 2h <= x < 2h + 2 pins h
    let h = unsafe { half_hint(x) };
    assert(2 * (h as u64) <= x as u64);
    assert((x as u64) < 2 * (h as u64) + 2);
    h
}

pub fn safe_5(x: u32) -> u32 {
    // Safety: x - 2h is 0 or 1, which pins h
    let h = unsafe { half_hint(x) };
    let rest = x - 2 * h;
    assert(rest < 2);
    h
}

pub fn safe_6(x: u32) -> (u32, u32) {
    // Safety: the remainder x - 2h is returned for the caller to bound
    let h = unsafe { half_hint(x) };
    let rest = x - 2 * h;
    (h, rest)
}

pub fn safe_7(x: u32) {
    // Safety: rest = x - 2h and 1 - rest may not underflow, so h is x / 2
    let h = unsafe { half_hint(x) };
    let rest = x - 2 * h;
    let _even = 1 - rest;
}

pub fn safe_8(y: u64) {
    // Safety: r * r <= y and y - r * r <= 2r, both by checked subtraction
    let r = unsafe { sqrt_hint(y) };
    let rest = y - r * r;
    let _slack = 2 * r - rest;
}

// The look-alikes accept honest witnesses (run with `nargo test`).
#[test]
fn honest_inputs_pass() {
    let _ = safe_1(10);
    let _ = safe_1(16);
    let _ = safe_2(3, 7);
    let _ = safe_2(7, 3);
    let _ = safe_3(3, 7);
    let _ = safe_3(7, 3);
    let _ = safe_4(9);
    let _ = safe_4(8);
    let _ = safe_5(9);
    let _ = safe_5(8);
    let _ = safe_6(9);
    safe_7(9);
    safe_7(8);
    safe_8(15);
    safe_8(16);
}

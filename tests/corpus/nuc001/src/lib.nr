// NUC-001 Constant-only check: a hint result only ever compared to constants.

unconstrained fn verify_hint(sig: Field, msg: Field) -> bool {
    sig == msg * 7
}

unconstrained fn score_hint(x: Field) -> Field {
    if x == 3 { 1 } else { 0 }
}

unconstrained fn sqrt_hint(y: u64) -> u64 {
    let mut r: u64 = 0;
    for i in 0..32 {
        if (i as u64) * (i as u64) <= y { r = i as u64; }
    }
    r
}

unconstrained fn inv_hint(x: Field) -> Field {
    1 / x
}

unconstrained fn secret_hint() -> u32 {
    42
}

unconstrained fn third_hint(x: u64) -> u64 {
    x / 3
}

unconstrained fn max_hint(a: u32, b: u32) -> u32 {
    if a > b { a } else { b }
}

global TWO_POW_128: Field = 340282366920938463463374607431768211456;
global PLO: Field = 53438638232309528389504892708671455233;
global PHI: Field = 64323764613183177041862057485226039389;

unconstrained fn split_hint(x: Field) -> (Field, Field) {
    let lo = (x as u128) as Field;
    (lo, (x - lo) / TWO_POW_128)
}

unconstrained fn lte_hint(a: Field, b: Field) -> bool {
    (a as u128) <= (b as u128)
}

unconstrained fn half_hint(x: u32) -> u32 {
    x / 2
}

unconstrained fn other_half_hint(x: u32) -> u32 {
    x - x / 2
}

// expect: NUC-001
pub fn vuln_1(sig: Field, msg: Field) {
    // Safety: the hint verifies the signature
    let ok = unsafe { verify_hint(sig, msg) };
    assert(ok);
}

// expect: NUC-001
pub fn vuln_2(x: Field) {
    // Safety: the hint scores the input
    let score = unsafe { score_hint(x) };
    assert(score == 1);
}

// expect: NUC-001
pub fn vuln_3(y: u64) {
    // Safety: the root is range checked
    let r = unsafe { sqrt_hint(y) };
    assert(r < 1000);
}

// expect: NUC-001
pub fn vuln_4(sig: Field, msg: Field) {
    // Safety: the hint reports whether the signature is bad
    let bad = unsafe { verify_hint(sig, msg) };
    assert(!bad);
}

// expect: NUC-001
pub fn vuln_5(x: Field) {
    // Safety: the inverse is non-zero
    let inv = unsafe { inv_hint(x) };
    assert(inv != 0);
}

// expect: NUC-001
pub fn vuln_6(x: Field) {
    // Safety: limbs are range checked and compared to the modulus, but recombination with x is missing
    let (lo, hi) = unsafe { split_hint(x) };
    lo.assert_max_bit_size::<128>();
    hi.assert_max_bit_size::<128>();
    // Safety: borrow is boolean by type; range checks enforce (hi, lo) < p
    let borrow = unsafe { lte_hint(PLO, lo) };
    let rlo = PLO - lo - 1 + (borrow as Field) * TWO_POW_128;
    let rhi = PHI - hi - (borrow as Field);
    rlo.assert_max_bit_size::<128>();
    rhi.assert_max_bit_size::<128>();
}

// expect: NUC-001
pub fn vuln_7(x: u32) {
    // Safety: the halves are compared to each other, but never to x
    let a = unsafe { half_hint(x) };
    // Safety: see above
    let b = unsafe { other_half_hint(x) };
    assert(a <= b);
    assert(b <= a + 1);
}

pub fn safe_1(y: u64) {
    // Safety: r * r <= y < (r + 1) * (r + 1) pins the root
    let r = unsafe { sqrt_hint(y) };
    assert(r < 4294967296);
    assert(r * r <= y);
    assert(y < (r + 1) * (r + 1));
}

pub fn safe_2() -> u32 {
    // Safety: a free private witness by design, only bounded
    let w = unsafe { secret_hint() };
    assert(w < 1000);
    w
}

pub fn safe_3(x: Field) {
    // Safety: inv * x == 1 pins the inverse
    let inv = unsafe { inv_hint(x) };
    assert(inv * x == 1);
}

pub fn safe_4(x: Field) {
    // Safety: the claim is recomputed in constrained code
    let score = unsafe { score_hint(x) };
    assert(score == (x == 3) as Field);
}

pub fn safe_5(a: u32, b: u32) -> u32 {
    // Safety: m is one of the inputs and not below either
    let m = unsafe { max_hint(a, b) };
    assert((m == a) | (m == b));
    assert(m >= a);
    assert(m >= b);
    m
}

pub fn safe_6(x: u64) -> u64 {
    // Safety: q is only range checked here; it is returned, and the caller
    // checks 3 * q <= x < 3 * q + 3
    let q = unsafe { third_hint(x) };
    assert(q < 4294967296);
    q
}

pub fn safe_7(x: Field) {
    // Safety: limbs are range checked, recombined into x, and bounded below p
    let (lo, hi) = unsafe { split_hint(x) };
    lo.assert_max_bit_size::<128>();
    hi.assert_max_bit_size::<128>();
    assert(lo + hi * TWO_POW_128 == x);
    // Safety: borrow is boolean by type; range checks enforce (hi, lo) < p
    let borrow = unsafe { lte_hint(PLO, lo) };
    let rlo = PLO - lo - 1 + (borrow as Field) * TWO_POW_128;
    let rhi = PHI - hi - (borrow as Field);
    rlo.assert_max_bit_size::<128>();
    rhi.assert_max_bit_size::<128>();
}

pub fn safe_8(x: u32) {
    // Safety: neither subtraction may underflow, so a + b == x
    let a = unsafe { half_hint(x) };
    // Safety: see above
    let b = unsafe { other_half_hint(x) };
    let _over = x - (a + b);
    let _under = (a + b) - x;
    assert(a <= b);
    assert(b <= a + 1);
}

// The look-alikes accept honest witnesses (run with `nargo test`).
#[test]
fn honest_inputs_pass() {
    safe_1(10);
    safe_1(0);
    let _ = safe_2();
    safe_3(5);
    safe_4(3);
    safe_4(4);
    let _ = safe_5(3, 7);
    let _ = safe_5(7, 3);
    let _ = safe_6(10);
    safe_7(5);
    safe_8(9);
    safe_8(8);
}

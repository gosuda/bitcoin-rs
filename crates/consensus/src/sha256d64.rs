use core::sync::atomic::{AtomicU8, Ordering};

pub(crate) const AVX2_LANES: usize = 8;
pub(crate) const SHANI_LANES: usize = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kernel {
    ShaNi(ShaNiSha256d64),
    Avx2(Avx2Sha256d64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ShaNiSha256d64(());

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Avx2Sha256d64(());

const KERNEL_UNPROBED: u8 = 0;
const KERNEL_SCALAR: u8 = 1;
const KERNEL_AVX2: u8 = 2;
const KERNEL_SHANI: u8 = 3;

static DETECTED_KERNEL: AtomicU8 = AtomicU8::new(KERNEL_UNPROBED);

#[must_use]
pub(crate) fn detect_kernel() -> Option<Kernel> {
    match DETECTED_KERNEL.load(Ordering::Relaxed) {
        KERNEL_SHANI => return Some(Kernel::ShaNi(ShaNiSha256d64(()))),
        KERNEL_AVX2 => return Some(Kernel::Avx2(Avx2Sha256d64(()))),
        KERNEL_SCALAR => return None,
        _ => {}
    }
    if let Some(shani) = detect_shani() {
        DETECTED_KERNEL.store(KERNEL_SHANI, Ordering::Relaxed);
        return Some(Kernel::ShaNi(shani));
    }
    if let Some(avx2) = detect_avx2() {
        DETECTED_KERNEL.store(KERNEL_AVX2, Ordering::Relaxed);
        return Some(Kernel::Avx2(avx2));
    }
    DETECTED_KERNEL.store(KERNEL_SCALAR, Ordering::Relaxed);
    None
}

#[must_use]
pub(crate) fn detect_shani() -> Option<ShaNiSha256d64> {
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("sha")
            && std::is_x86_feature_detected!("sse4.1")
            && std::is_x86_feature_detected!("ssse3")
        {
            return Some(ShaNiSha256d64(()));
        }
    }
    None
}

#[must_use]
pub(crate) fn detect_avx2() -> Option<Avx2Sha256d64> {
    #[cfg(target_arch = "x86_64")]
    {
        if std::is_x86_feature_detected!("avx2") {
            return Some(Avx2Sha256d64(()));
        }
    }
    None
}

impl ShaNiSha256d64 {
    #[inline]
    #[must_use]
    pub(crate) fn transform_1way(self, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        let Self(()) = self;
        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: `ShaNiSha256d64` has no public constructor and `detect_shani`
            // verified `sha`, `sse4.1`, and `ssse3` support on this CPU.
            unsafe { shani::transform_1way(left, right) }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (left, right);
            unreachable!("a SHA-NI token cannot be constructed on this architecture");
        }
    }

    #[inline]
    #[must_use]
    pub(crate) fn transform_2way(
        self,
        left0: &[u8; 32],
        right0: &[u8; 32],
        left1: &[u8; 32],
        right1: &[u8; 32],
    ) -> ([u8; 32], [u8; 32]) {
        let Self(()) = self;
        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: `ShaNiSha256d64` has no public constructor and `detect_shani`
            // verified `sha`, `sse4.1`, and `ssse3` support on this CPU.
            unsafe { shani::transform_2way(left0, right0, left1, right1) }
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (left0, right0, left1, right1);
            unreachable!("a SHA-NI token cannot be constructed on this architecture");
        }
    }
}

impl Avx2Sha256d64 {
    pub(crate) fn transform_8way_pairs(
        self,
        pairs: [(&[u8; 32], &[u8; 32]); AVX2_LANES],
        output: &mut [[u8; 32]; AVX2_LANES],
    ) {
        let Self(()) = self;
        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: `Avx2Sha256d64` has no public constructor and `detect_avx2`
            // verified `avx2` support on this CPU.
            unsafe { avx2::transform_8way_pairs(pairs, output) };
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = (pairs, output);
            unreachable!("an AVX2 token cannot be constructed on this architecture");
        }
    }
}

#[cfg(target_arch = "x86_64")]
const ROUND_CONSTANTS: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

#[cfg(target_arch = "x86_64")]
const fn scalar_small_sigma0(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}

#[cfg(target_arch = "x86_64")]
const fn scalar_small_sigma1(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}

#[cfg(target_arch = "x86_64")]
const FIRST_PADDING_KW: [u32; 64] = {
    let mut w = [0_u32; 64];
    w[0] = 0x8000_0000;
    w[15] = 512;
    let mut i = 16;
    while i < 64 {
        w[i] = scalar_small_sigma1(w[i - 2])
            .wrapping_add(w[i - 7])
            .wrapping_add(scalar_small_sigma0(w[i - 15]))
            .wrapping_add(w[i - 16]);
        i += 1;
    }
    let mut kw = [0_u32; 64];
    let mut j = 0;
    while j < 64 {
        kw[j] = ROUND_CONSTANTS[j].wrapping_add(w[j]);
        j += 1;
    }
    kw
};

#[cfg(target_arch = "x86_64")]
mod shani {
    use std::arch::x86_64::{
        __m128i, _mm_add_epi32, _mm_alignr_epi8, _mm_blend_epi16, _mm_extract_epi64, _mm_set_epi32,
        _mm_set_epi64x, _mm_setr_epi8, _mm_sha256msg1_epu32, _mm_sha256msg2_epu32,
        _mm_sha256rnds2_epu32, _mm_shuffle_epi8, _mm_shuffle_epi32,
    };

    use super::{FIRST_PADDING_KW, ROUND_CONSTANTS};

    #[inline]
    #[target_feature(enable = "sha,sse4.1,ssse3")]
    fn load_half_bswap(bytes: &[u8; 32], offset: usize, bswap: __m128i) -> __m128i {
        let lo = i64::from_ne_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
            bytes[offset + 4],
            bytes[offset + 5],
            bytes[offset + 6],
            bytes[offset + 7],
        ]);
        let hi = i64::from_ne_bytes([
            bytes[offset + 8],
            bytes[offset + 9],
            bytes[offset + 10],
            bytes[offset + 11],
            bytes[offset + 12],
            bytes[offset + 13],
            bytes[offset + 14],
            bytes[offset + 15],
        ]);
        _mm_shuffle_epi8(_mm_set_epi64x(hi, lo), bswap)
    }

    #[inline]
    #[target_feature(enable = "sha,sse4.1,ssse3")]
    fn initial_state() -> (__m128i, __m128i) {
        let abef = _mm_set_epi32(
            0x6a09_e667_u32.cast_signed(),
            0xbb67_ae85_u32.cast_signed(),
            0x510e_527f_u32.cast_signed(),
            0x9b05_688c_u32.cast_signed(),
        );
        let cdgh = _mm_set_epi32(
            0x3c6e_f372_u32.cast_signed(),
            0xa54f_f53a_u32.cast_signed(),
            0x1f83_d9ab_u32.cast_signed(),
            0x5be0_cd19_u32.cast_signed(),
        );
        (abef, cdgh)
    }

    #[inline]
    #[target_feature(enable = "sha,sse4.1,ssse3")]
    fn quad_k(offset: usize) -> __m128i {
        _mm_set_epi32(
            ROUND_CONSTANTS[offset + 3].cast_signed(),
            ROUND_CONSTANTS[offset + 2].cast_signed(),
            ROUND_CONSTANTS[offset + 1].cast_signed(),
            ROUND_CONSTANTS[offset].cast_signed(),
        )
    }

    #[inline]
    #[target_feature(enable = "sha,sse4.1,ssse3")]
    fn quad_padding_kw(offset: usize) -> __m128i {
        _mm_set_epi32(
            FIRST_PADDING_KW[offset + 3].cast_signed(),
            FIRST_PADDING_KW[offset + 2].cast_signed(),
            FIRST_PADDING_KW[offset + 1].cast_signed(),
            FIRST_PADDING_KW[offset].cast_signed(),
        )
    }

    #[inline]
    #[target_feature(enable = "sha,sse4.1,ssse3")]
    fn rounds4(abef: &mut __m128i, cdgh: &mut __m128i, wk: __m128i) {
        let next_cdgh = _mm_sha256rnds2_epu32(*cdgh, *abef, wk);
        let wk_hi = _mm_shuffle_epi32::<0x0E>(wk);
        *abef = _mm_sha256rnds2_epu32(*abef, next_cdgh, wk_hi);
        *cdgh = next_cdgh;
    }

    #[inline]
    #[target_feature(enable = "sha,sse4.1,ssse3")]
    fn schedule_step(m0: __m128i, m1: __m128i, m2: __m128i, m3: __m128i) -> __m128i {
        let t0 = _mm_sha256msg1_epu32(m0, m1);
        let t1 = _mm_alignr_epi8::<4>(m3, m2);
        let t2 = _mm_add_epi32(t0, t1);
        _mm_sha256msg2_epu32(t2, m3)
    }

    #[inline]
    #[target_feature(enable = "sha,sse4.1,ssse3")]
    fn state_to_msg01(abef: __m128i, cdgh: __m128i) -> (__m128i, __m128i) {
        let fe_ba = _mm_shuffle_epi32::<0x1B>(abef);
        let dc_hg = _mm_shuffle_epi32::<0xB1>(cdgh);
        let msg0 = _mm_blend_epi16::<0xF0>(fe_ba, dc_hg);
        let msg1 = _mm_alignr_epi8::<8>(dc_hg, fe_ba);
        (msg0, msg1)
    }

    #[inline]
    #[target_feature(enable = "sha,sse4.1,ssse3")]
    fn store_digest(abef: __m128i, cdgh: __m128i, bswap: __m128i) -> [u8; 32] {
        let (w0123, w4567) = state_to_msg01(abef, cdgh);
        let b0 = _mm_shuffle_epi8(w0123, bswap);
        let b1 = _mm_shuffle_epi8(w4567, bswap);
        let mut out = [0_u8; 32];
        out[0..8].copy_from_slice(&_mm_extract_epi64::<0>(b0).to_ne_bytes());
        out[8..16].copy_from_slice(&_mm_extract_epi64::<1>(b0).to_ne_bytes());
        out[16..24].copy_from_slice(&_mm_extract_epi64::<0>(b1).to_ne_bytes());
        out[24..32].copy_from_slice(&_mm_extract_epi64::<1>(b1).to_ne_bytes());
        out
    }

    #[target_feature(enable = "sha,sse4.1,ssse3")]
    pub(super) fn transform_1way(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        let bswap = _mm_setr_epi8(3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12);
        let (init_abef, init_cdgh) = initial_state();
        let mut abef = init_abef;
        let mut cdgh = init_cdgh;

        let mut m0 = load_half_bswap(left, 0, bswap);
        let mut m1 = load_half_bswap(left, 16, bswap);
        let mut m2 = load_half_bswap(right, 0, bswap);
        let mut m3 = load_half_bswap(right, 16, bswap);

        rounds4(&mut abef, &mut cdgh, _mm_add_epi32(m0, quad_k(0)));
        rounds4(&mut abef, &mut cdgh, _mm_add_epi32(m1, quad_k(4)));
        rounds4(&mut abef, &mut cdgh, _mm_add_epi32(m2, quad_k(8)));
        rounds4(&mut abef, &mut cdgh, _mm_add_epi32(m3, quad_k(12)));

        for quad in (16..64).step_by(16) {
            m0 = schedule_step(m0, m1, m2, m3);
            rounds4(&mut abef, &mut cdgh, _mm_add_epi32(m0, quad_k(quad)));
            m1 = schedule_step(m1, m2, m3, m0);
            rounds4(&mut abef, &mut cdgh, _mm_add_epi32(m1, quad_k(quad + 4)));
            m2 = schedule_step(m2, m3, m0, m1);
            rounds4(&mut abef, &mut cdgh, _mm_add_epi32(m2, quad_k(quad + 8)));
            m3 = schedule_step(m3, m0, m1, m2);
            rounds4(&mut abef, &mut cdgh, _mm_add_epi32(m3, quad_k(quad + 12)));
        }
        abef = _mm_add_epi32(abef, init_abef);
        cdgh = _mm_add_epi32(cdgh, init_cdgh);

        let save_abef = abef;
        let save_cdgh = cdgh;
        for quad in (0..64).step_by(4) {
            rounds4(&mut abef, &mut cdgh, quad_padding_kw(quad));
        }
        abef = _mm_add_epi32(abef, save_abef);
        cdgh = _mm_add_epi32(cdgh, save_cdgh);

        let (mut s0, mut s1) = state_to_msg01(abef, cdgh);
        let mut s2 = _mm_set_epi64x(0, 0x0000_0000_8000_0000_u64.cast_signed());
        let mut s3 = _mm_set_epi32(256, 0, 0, 0);
        abef = init_abef;
        cdgh = init_cdgh;

        rounds4(&mut abef, &mut cdgh, _mm_add_epi32(s0, quad_k(0)));
        rounds4(&mut abef, &mut cdgh, _mm_add_epi32(s1, quad_k(4)));
        rounds4(&mut abef, &mut cdgh, _mm_add_epi32(s2, quad_k(8)));
        rounds4(&mut abef, &mut cdgh, _mm_add_epi32(s3, quad_k(12)));

        for quad in (16..64).step_by(16) {
            s0 = schedule_step(s0, s1, s2, s3);
            rounds4(&mut abef, &mut cdgh, _mm_add_epi32(s0, quad_k(quad)));
            s1 = schedule_step(s1, s2, s3, s0);
            rounds4(&mut abef, &mut cdgh, _mm_add_epi32(s1, quad_k(quad + 4)));
            s2 = schedule_step(s2, s3, s0, s1);
            rounds4(&mut abef, &mut cdgh, _mm_add_epi32(s2, quad_k(quad + 8)));
            s3 = schedule_step(s3, s0, s1, s2);
            rounds4(&mut abef, &mut cdgh, _mm_add_epi32(s3, quad_k(quad + 12)));
        }
        abef = _mm_add_epi32(abef, init_abef);
        cdgh = _mm_add_epi32(cdgh, init_cdgh);

        store_digest(abef, cdgh, bswap)
    }

    #[target_feature(enable = "sha,sse4.1,ssse3")]
    pub(super) fn transform_2way(
        left0: &[u8; 32],
        right0: &[u8; 32],
        left1: &[u8; 32],
        right1: &[u8; 32],
    ) -> ([u8; 32], [u8; 32]) {
        let bswap = _mm_setr_epi8(3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12);
        let (init_abef, init_cdgh) = initial_state();
        let (mut abef0, mut cdgh0) = (init_abef, init_cdgh);
        let (mut abef1, mut cdgh1) = (init_abef, init_cdgh);

        let mut a0 = load_half_bswap(left0, 0, bswap);
        let mut a1 = load_half_bswap(left0, 16, bswap);
        let mut a2 = load_half_bswap(right0, 0, bswap);
        let mut a3 = load_half_bswap(right0, 16, bswap);

        let mut b0 = load_half_bswap(left1, 0, bswap);
        let mut b1 = load_half_bswap(left1, 16, bswap);
        let mut b2 = load_half_bswap(right1, 0, bswap);
        let mut b3 = load_half_bswap(right1, 16, bswap);

        let k0 = quad_k(0);
        rounds4(&mut abef0, &mut cdgh0, _mm_add_epi32(a0, k0));
        rounds4(&mut abef1, &mut cdgh1, _mm_add_epi32(b0, k0));
        let k4 = quad_k(4);
        rounds4(&mut abef0, &mut cdgh0, _mm_add_epi32(a1, k4));
        rounds4(&mut abef1, &mut cdgh1, _mm_add_epi32(b1, k4));
        let k8 = quad_k(8);
        rounds4(&mut abef0, &mut cdgh0, _mm_add_epi32(a2, k8));
        rounds4(&mut abef1, &mut cdgh1, _mm_add_epi32(b2, k8));
        let k12 = quad_k(12);
        rounds4(&mut abef0, &mut cdgh0, _mm_add_epi32(a3, k12));
        rounds4(&mut abef1, &mut cdgh1, _mm_add_epi32(b3, k12));

        for quad in (16..64).step_by(16) {
            let kq0 = quad_k(quad);
            a0 = schedule_step(a0, a1, a2, a3);
            b0 = schedule_step(b0, b1, b2, b3);
            rounds4(&mut abef0, &mut cdgh0, _mm_add_epi32(a0, kq0));
            rounds4(&mut abef1, &mut cdgh1, _mm_add_epi32(b0, kq0));

            let kq4 = quad_k(quad + 4);
            a1 = schedule_step(a1, a2, a3, a0);
            b1 = schedule_step(b1, b2, b3, b0);
            rounds4(&mut abef0, &mut cdgh0, _mm_add_epi32(a1, kq4));
            rounds4(&mut abef1, &mut cdgh1, _mm_add_epi32(b1, kq4));

            let kq8 = quad_k(quad + 8);
            a2 = schedule_step(a2, a3, a0, a1);
            b2 = schedule_step(b2, b3, b0, b1);
            rounds4(&mut abef0, &mut cdgh0, _mm_add_epi32(a2, kq8));
            rounds4(&mut abef1, &mut cdgh1, _mm_add_epi32(b2, kq8));

            let kq12 = quad_k(quad + 12);
            a3 = schedule_step(a3, a0, a1, a2);
            b3 = schedule_step(b3, b0, b1, b2);
            rounds4(&mut abef0, &mut cdgh0, _mm_add_epi32(a3, kq12));
            rounds4(&mut abef1, &mut cdgh1, _mm_add_epi32(b3, kq12));
        }
        abef0 = _mm_add_epi32(abef0, init_abef);
        cdgh0 = _mm_add_epi32(cdgh0, init_cdgh);
        abef1 = _mm_add_epi32(abef1, init_abef);
        cdgh1 = _mm_add_epi32(cdgh1, init_cdgh);

        let (save_abef0, save_cdgh0) = (abef0, cdgh0);
        let (save_abef1, save_cdgh1) = (abef1, cdgh1);
        for quad in (0..64).step_by(4) {
            let pkw = quad_padding_kw(quad);
            rounds4(&mut abef0, &mut cdgh0, pkw);
            rounds4(&mut abef1, &mut cdgh1, pkw);
        }
        abef0 = _mm_add_epi32(abef0, save_abef0);
        cdgh0 = _mm_add_epi32(cdgh0, save_cdgh0);
        abef1 = _mm_add_epi32(abef1, save_abef1);
        cdgh1 = _mm_add_epi32(cdgh1, save_cdgh1);

        let (mut s0, mut s1) = state_to_msg01(abef0, cdgh0);
        let (mut t0, mut t1) = state_to_msg01(abef1, cdgh1);
        let pad2 = _mm_set_epi64x(0, 0x0000_0000_8000_0000_u64.cast_signed());
        let pad3 = _mm_set_epi32(256, 0, 0, 0);
        let (mut s2, mut s3) = (pad2, pad3);
        let (mut t2, mut t3) = (pad2, pad3);
        (abef0, cdgh0) = (init_abef, init_cdgh);
        (abef1, cdgh1) = (init_abef, init_cdgh);

        rounds4(&mut abef0, &mut cdgh0, _mm_add_epi32(s0, k0));
        rounds4(&mut abef1, &mut cdgh1, _mm_add_epi32(t0, k0));
        rounds4(&mut abef0, &mut cdgh0, _mm_add_epi32(s1, k4));
        rounds4(&mut abef1, &mut cdgh1, _mm_add_epi32(t1, k4));
        rounds4(&mut abef0, &mut cdgh0, _mm_add_epi32(s2, k8));
        rounds4(&mut abef1, &mut cdgh1, _mm_add_epi32(t2, k8));
        rounds4(&mut abef0, &mut cdgh0, _mm_add_epi32(s3, k12));
        rounds4(&mut abef1, &mut cdgh1, _mm_add_epi32(t3, k12));

        for quad in (16..64).step_by(16) {
            let kq0 = quad_k(quad);
            s0 = schedule_step(s0, s1, s2, s3);
            t0 = schedule_step(t0, t1, t2, t3);
            rounds4(&mut abef0, &mut cdgh0, _mm_add_epi32(s0, kq0));
            rounds4(&mut abef1, &mut cdgh1, _mm_add_epi32(t0, kq0));

            let kq4 = quad_k(quad + 4);
            s1 = schedule_step(s1, s2, s3, s0);
            t1 = schedule_step(t1, t2, t3, t0);
            rounds4(&mut abef0, &mut cdgh0, _mm_add_epi32(s1, kq4));
            rounds4(&mut abef1, &mut cdgh1, _mm_add_epi32(t1, kq4));

            let kq8 = quad_k(quad + 8);
            s2 = schedule_step(s2, s3, s0, s1);
            t2 = schedule_step(t2, t3, t0, t1);
            rounds4(&mut abef0, &mut cdgh0, _mm_add_epi32(s2, kq8));
            rounds4(&mut abef1, &mut cdgh1, _mm_add_epi32(t2, kq8));

            let kq12 = quad_k(quad + 12);
            s3 = schedule_step(s3, s0, s1, s2);
            t3 = schedule_step(t3, t0, t1, t2);
            rounds4(&mut abef0, &mut cdgh0, _mm_add_epi32(s3, kq12));
            rounds4(&mut abef1, &mut cdgh1, _mm_add_epi32(t3, kq12));
        }
        abef0 = _mm_add_epi32(abef0, init_abef);
        cdgh0 = _mm_add_epi32(cdgh0, init_cdgh);
        abef1 = _mm_add_epi32(abef1, init_abef);
        cdgh1 = _mm_add_epi32(cdgh1, init_cdgh);

        (
            store_digest(abef0, cdgh0, bswap),
            store_digest(abef1, cdgh1, bswap),
        )
    }
}

#[cfg(target_arch = "x86_64")]
mod avx2 {
    use std::arch::x86_64::{
        __m256i, _mm256_add_epi32, _mm256_and_si256, _mm256_extract_epi64, _mm256_or_si256,
        _mm256_permute2x128_si256, _mm256_set_epi64x, _mm256_set1_epi32, _mm256_setr_epi8,
        _mm256_setzero_si256, _mm256_shuffle_epi8, _mm256_slli_epi32, _mm256_srli_epi32,
        _mm256_unpackhi_epi32, _mm256_unpackhi_epi64, _mm256_unpacklo_epi32, _mm256_unpacklo_epi64,
        _mm256_xor_si256,
    };

    use super::{AVX2_LANES, FIRST_PADDING_KW, ROUND_CONSTANTS};

    const INITIAL_STATE: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    #[inline]
    #[target_feature(enable = "avx2")]
    fn load_u256_bswap(bytes: &[u8; 32], bswap: __m256i) -> __m256i {
        let q0 = i64::from_ne_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let q1 = i64::from_ne_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let q2 = i64::from_ne_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]);
        let q3 = i64::from_ne_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]);
        _mm256_shuffle_epi8(_mm256_set_epi64x(q3, q2, q1, q0), bswap)
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    fn store_u256(slot: &mut [u8; 32], vec_words: __m256i, bswap: __m256i) {
        let bytes = _mm256_shuffle_epi8(vec_words, bswap);
        slot[0..8].copy_from_slice(&_mm256_extract_epi64::<0>(bytes).to_ne_bytes());
        slot[8..16].copy_from_slice(&_mm256_extract_epi64::<1>(bytes).to_ne_bytes());
        slot[16..24].copy_from_slice(&_mm256_extract_epi64::<2>(bytes).to_ne_bytes());
        slot[24..32].copy_from_slice(&_mm256_extract_epi64::<3>(bytes).to_ne_bytes());
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    fn transpose_8x8(rows: [__m256i; 8]) -> [__m256i; 8] {
        let t0 = _mm256_unpacklo_epi32(rows[0], rows[1]);
        let t1 = _mm256_unpackhi_epi32(rows[0], rows[1]);
        let t2 = _mm256_unpacklo_epi32(rows[2], rows[3]);
        let t3 = _mm256_unpackhi_epi32(rows[2], rows[3]);
        let t4 = _mm256_unpacklo_epi32(rows[4], rows[5]);
        let t5 = _mm256_unpackhi_epi32(rows[4], rows[5]);
        let t6 = _mm256_unpacklo_epi32(rows[6], rows[7]);
        let t7 = _mm256_unpackhi_epi32(rows[6], rows[7]);

        let u0 = _mm256_unpacklo_epi64(t0, t2);
        let u1 = _mm256_unpackhi_epi64(t0, t2);
        let u2 = _mm256_unpacklo_epi64(t1, t3);
        let u3 = _mm256_unpackhi_epi64(t1, t3);
        let u4 = _mm256_unpacklo_epi64(t4, t6);
        let u5 = _mm256_unpackhi_epi64(t4, t6);
        let u6 = _mm256_unpacklo_epi64(t5, t7);
        let u7 = _mm256_unpackhi_epi64(t5, t7);

        [
            _mm256_permute2x128_si256::<0x20>(u0, u4),
            _mm256_permute2x128_si256::<0x20>(u1, u5),
            _mm256_permute2x128_si256::<0x20>(u2, u6),
            _mm256_permute2x128_si256::<0x20>(u3, u7),
            _mm256_permute2x128_si256::<0x31>(u0, u4),
            _mm256_permute2x128_si256::<0x31>(u1, u5),
            _mm256_permute2x128_si256::<0x31>(u2, u6),
            _mm256_permute2x128_si256::<0x31>(u3, u7),
        ]
    }

    #[target_feature(enable = "avx2")]
    pub(super) fn transform_8way_pairs(
        pairs: [(&[u8; 32], &[u8; 32]); AVX2_LANES],
        output: &mut [[u8; 32]; AVX2_LANES],
    ) {
        let bswap = _mm256_setr_epi8(
            3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12, 3, 2, 1, 0, 7, 6, 5, 4, 11, 10,
            9, 8, 15, 14, 13, 12,
        );
        let left_rows: [__m256i; 8] =
            core::array::from_fn(|lane| load_u256_bswap(pairs[lane].0, bswap));
        let right_rows: [__m256i; 8] =
            core::array::from_fn(|lane| load_u256_bswap(pairs[lane].1, bswap));
        let lo_words = transpose_8x8(left_rows);
        let hi_words = transpose_8x8(right_rows);
        let mut first_block = [_mm256_setzero_si256(); 16];
        first_block[..8].copy_from_slice(&lo_words);
        first_block[8..].copy_from_slice(&hi_words);

        let mut state = initial_state();
        compress(&mut state, &first_block);
        compress_first_padding(&mut state);

        let zero = _mm256_setzero_si256();
        let mut second_block = [zero; 16];
        second_block[..8].copy_from_slice(&state);
        second_block[8] = _mm256_set1_epi32(0x8000_0000_u32.cast_signed());
        second_block[15] = _mm256_set1_epi32(256);
        state = initial_state();
        compress(&mut state, &second_block);

        let lanes = transpose_8x8(state);
        for (lane, vec_words) in lanes.into_iter().enumerate() {
            store_u256(&mut output[lane], vec_words, bswap);
        }
    }

    #[target_feature(enable = "avx2")]
    fn initial_state() -> [__m256i; 8] {
        INITIAL_STATE.map(|word| _mm256_set1_epi32(word.cast_signed()))
    }

    #[target_feature(enable = "avx2")]
    fn compress_first_padding(state: &mut [__m256i; 8]) {
        let [
            mut state_a,
            mut state_b,
            mut state_c,
            mut state_d,
            mut state_e,
            mut state_f,
            mut state_g,
            mut state_h,
        ] = *state;
        for &kw in &FIRST_PADDING_KW {
            let round_1 = add4(
                state_h,
                big_sigma1(state_e),
                choose(state_e, state_f, state_g),
                _mm256_set1_epi32(kw.cast_signed()),
            );
            let round_2 = add2(big_sigma0(state_a), majority(state_a, state_b, state_c));
            state_h = state_g;
            state_g = state_f;
            state_f = state_e;
            state_e = add2(state_d, round_1);
            state_d = state_c;
            state_c = state_b;
            state_b = state_a;
            state_a = add2(round_1, round_2);
        }
        state[0] = add2(state[0], state_a);
        state[1] = add2(state[1], state_b);
        state[2] = add2(state[2], state_c);
        state[3] = add2(state[3], state_d);
        state[4] = add2(state[4], state_e);
        state[5] = add2(state[5], state_f);
        state[6] = add2(state[6], state_g);
        state[7] = add2(state[7], state_h);
    }

    #[target_feature(enable = "avx2")]
    fn compress(state: &mut [__m256i; 8], block: &[__m256i; 16]) {
        let zero = _mm256_setzero_si256();
        let mut schedule = [zero; 64];
        schedule[..16].copy_from_slice(block);
        for index in 16..64 {
            schedule[index] = add4(
                small_sigma1(schedule[index - 2]),
                schedule[index - 7],
                small_sigma0(schedule[index - 15]),
                schedule[index - 16],
            );
        }

        let [
            mut state_a,
            mut state_b,
            mut state_c,
            mut state_d,
            mut state_e,
            mut state_f,
            mut state_g,
            mut state_h,
        ] = *state;
        for index in 0..64 {
            let round_1 = add5(
                state_h,
                big_sigma1(state_e),
                choose(state_e, state_f, state_g),
                _mm256_set1_epi32(ROUND_CONSTANTS[index].cast_signed()),
                schedule[index],
            );
            let round_2 = add2(big_sigma0(state_a), majority(state_a, state_b, state_c));
            state_h = state_g;
            state_g = state_f;
            state_f = state_e;
            state_e = add2(state_d, round_1);
            state_d = state_c;
            state_c = state_b;
            state_b = state_a;
            state_a = add2(round_1, round_2);
        }

        state[0] = add2(state[0], state_a);
        state[1] = add2(state[1], state_b);
        state[2] = add2(state[2], state_c);
        state[3] = add2(state[3], state_d);
        state[4] = add2(state[4], state_e);
        state[5] = add2(state[5], state_f);
        state[6] = add2(state[6], state_g);
        state[7] = add2(state[7], state_h);
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    fn add2(a: __m256i, b: __m256i) -> __m256i {
        _mm256_add_epi32(a, b)
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    fn add4(a: __m256i, b: __m256i, c: __m256i, d: __m256i) -> __m256i {
        add2(add2(a, b), add2(c, d))
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    fn add5(
        first: __m256i,
        second: __m256i,
        third: __m256i,
        fourth: __m256i,
        fifth: __m256i,
    ) -> __m256i {
        add2(add4(first, second, third, fourth), fifth)
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    fn choose(x: __m256i, y: __m256i, z: __m256i) -> __m256i {
        _mm256_xor_si256(z, _mm256_and_si256(x, _mm256_xor_si256(y, z)))
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    fn majority(x: __m256i, y: __m256i, z: __m256i) -> __m256i {
        _mm256_or_si256(
            _mm256_and_si256(x, y),
            _mm256_and_si256(z, _mm256_or_si256(x, y)),
        )
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    fn big_sigma0(x: __m256i) -> __m256i {
        _mm256_xor_si256(
            _mm256_xor_si256(
                _mm256_or_si256(_mm256_srli_epi32::<2>(x), _mm256_slli_epi32::<30>(x)),
                _mm256_or_si256(_mm256_srli_epi32::<13>(x), _mm256_slli_epi32::<19>(x)),
            ),
            _mm256_or_si256(_mm256_srli_epi32::<22>(x), _mm256_slli_epi32::<10>(x)),
        )
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    fn big_sigma1(x: __m256i) -> __m256i {
        _mm256_xor_si256(
            _mm256_xor_si256(
                _mm256_or_si256(_mm256_srli_epi32::<6>(x), _mm256_slli_epi32::<26>(x)),
                _mm256_or_si256(_mm256_srli_epi32::<11>(x), _mm256_slli_epi32::<21>(x)),
            ),
            _mm256_or_si256(_mm256_srli_epi32::<25>(x), _mm256_slli_epi32::<7>(x)),
        )
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    fn small_sigma0(x: __m256i) -> __m256i {
        _mm256_xor_si256(
            _mm256_xor_si256(
                _mm256_or_si256(_mm256_srli_epi32::<7>(x), _mm256_slli_epi32::<25>(x)),
                _mm256_or_si256(_mm256_srli_epi32::<18>(x), _mm256_slli_epi32::<14>(x)),
            ),
            _mm256_srli_epi32::<3>(x),
        )
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    fn small_sigma1(x: __m256i) -> __m256i {
        _mm256_xor_si256(
            _mm256_xor_si256(
                _mm256_or_si256(_mm256_srli_epi32::<17>(x), _mm256_slli_epi32::<15>(x)),
                _mm256_or_si256(_mm256_srli_epi32::<19>(x), _mm256_slli_epi32::<13>(x)),
            ),
            _mm256_srli_epi32::<10>(x),
        )
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::hashes::{Hash as _, sha256d};

    use super::{AVX2_LANES, Kernel, detect_avx2, detect_kernel, detect_shani};

    fn sample_messages() -> [[u8; 64]; AVX2_LANES] {
        let mut input = [[0_u8; 64]; AVX2_LANES];
        for (lane, message) in input.iter_mut().enumerate() {
            let lane = match u8::try_from(lane) {
                Ok(lane) => lane,
                Err(error) => panic!("eight lanes fit u8: {error}"),
            };
            for (offset, byte) in message.iter_mut().enumerate() {
                let offset = match u8::try_from(offset) {
                    Ok(offset) => offset,
                    Err(error) => panic!("64-byte offsets fit u8: {error}"),
                };
                *byte = lane
                    .wrapping_mul(37)
                    .wrapping_add(offset)
                    .rotate_left(u32::from(lane % 7));
            }
        }
        input
    }

    fn split_halves(message: &[u8; 64]) -> ([u8; 32], [u8; 32]) {
        let mut left = [0_u8; 32];
        let mut right = [0_u8; 32];
        left.copy_from_slice(&message[..32]);
        right.copy_from_slice(&message[32..]);
        (left, right)
    }

    #[test]
    fn avx2_matches_independent_sha256d_vectors() {
        let Some(avx2) = detect_avx2() else {
            return;
        };
        let input = sample_messages();
        let halves = input.map(|msg| split_halves(&msg));
        let pairs = core::array::from_fn(|lane| (&halves[lane].0, &halves[lane].1));
        let mut output = [[0_u8; 32]; AVX2_LANES];
        avx2.transform_8way_pairs(pairs, &mut output);
        for (message, digest) in input.iter().zip(output) {
            assert_eq!(digest, sha256d::Hash::hash(message).to_byte_array());
        }
    }

    #[test]
    fn avx2_matches_literal_zero_message_digest() {
        let Some(avx2) = detect_avx2() else {
            return;
        };
        let zero = [0_u8; 32];
        let pairs = [(&zero, &zero); AVX2_LANES];
        let mut output = [[0_u8; 32]; AVX2_LANES];
        avx2.transform_8way_pairs(pairs, &mut output);

        let expected = [
            226, 246, 28, 63, 113, 209, 222, 253, 63, 169, 153, 223, 163, 105, 83, 117, 92, 105, 6,
            137, 121, 153, 98, 180, 139, 235, 216, 54, 151, 78, 140, 249,
        ];
        assert!(output.into_iter().all(|digest| digest == expected));
    }

    #[test]
    fn shani_1way_and_2way_match_independent_sha256d_vectors() {
        let Some(shani) = detect_shani() else {
            return;
        };
        let zero = [0_u8; 32];
        let expected_zero = [
            226, 246, 28, 63, 113, 209, 222, 253, 63, 169, 153, 223, 163, 105, 83, 117, 92, 105, 6,
            137, 121, 153, 98, 180, 139, 235, 216, 54, 151, 78, 140, 249,
        ];
        assert_eq!(shani.transform_1way(&zero, &zero), expected_zero);
        assert_eq!(
            shani.transform_2way(&zero, &zero, &zero, &zero),
            (expected_zero, expected_zero)
        );

        let input = sample_messages();
        let halves = input.map(|msg| split_halves(&msg));
        for (message, (left, right)) in input.iter().zip(halves.iter()) {
            assert_eq!(
                shani.transform_1way(left, right),
                sha256d::Hash::hash(message).to_byte_array()
            );
        }
        for pair_idx in (0..AVX2_LANES).step_by(2) {
            let (d0, d1) = shani.transform_2way(
                &halves[pair_idx].0,
                &halves[pair_idx].1,
                &halves[pair_idx + 1].0,
                &halves[pair_idx + 1].1,
            );
            assert_eq!(d0, sha256d::Hash::hash(&input[pair_idx]).to_byte_array());
            assert_eq!(
                d1,
                sha256d::Hash::hash(&input[pair_idx + 1]).to_byte_array()
            );
        }
        assert_eq!(detect_kernel(), Some(Kernel::ShaNi(shani)));
    }
}

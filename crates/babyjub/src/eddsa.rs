//! EdDSA over Baby Jubjub with Poseidon, in the circomlib convention.
//!
//! `circomlib`'s `EdDSAPoseidonVerifier` multiplies through by the cofactor and
//! checks `S·Base8 == R8 + (8·hm)·A`, so the signer sets `S = r + 8·hm·sk` for
//! `A = sk·Base8` and `R8 = r·Base8`.
//!
//! Keys are sampled directly as subgroup scalars. `circomlibjs` instead derives
//! the scalar from a BLAKE-512 hash of a 32-byte private key; both give
//! signatures that satisfy the same verification relation.

use ark_ec::CurveGroup;
use rand::Rng;

use crate::curve::{base8, fq_to_fr, rand_scalar, Fq, Fr, Point, PointAffine};
use crate::poseidon::Poseidon;

/// A Baby Jubjub EdDSA signing key with its cached affine public key.
#[derive(Clone, Copy, Debug)]
pub struct SecretKey {
    sk: Fr,
    pk: PointAffine,
}

/// `(R8, S)` as `circomlibjs` reports it.
#[derive(Clone, Copy, Debug)]
pub struct Signature {
    pub r8: PointAffine,
    pub s: Fr,
}

impl SecretKey {
    pub fn rand<R: Rng + ?Sized>(rng: &mut R) -> Self {
        let sk = rand_scalar(rng);
        let pk = (base8() * sk).into_affine();
        Self { sk, pk }
    }

    pub fn public_key(&self) -> Point {
        Point::from(self.pk)
    }

    pub const fn public_key_affine(&self) -> PointAffine {
        self.pk
    }

    /// Signs a field element under the circomlib cofactor convention.
    pub fn sign_poseidon<R: Rng + ?Sized>(
        &self,
        poseidon: &Poseidon,
        msg: Fq,
        rng: &mut R,
    ) -> Signature {
        let r = rand_scalar(rng);
        let r8 = (base8() * r).into_affine();
        let hm = challenge(poseidon, r8, self.pk, msg);
        Signature {
            r8,
            s: r + hm * Fr::from(8u64) * self.sk,
        }
    }
}

/// `hm = poseidon(R8x, R8y, Ax, Ay, msg)`, reduced into the scalar field.
fn challenge(poseidon: &Poseidon, r8: PointAffine, a: PointAffine, msg: Fq) -> Fr {
    fq_to_fr(poseidon.hash(&[r8.x, r8.y, a.x, a.y, msg]))
}

/// Checks `S·Base8 == R8 + (8·hm)·A`.
///
/// The JS verifier also rejected `S >= BABYJUB_ORDER`; here that is structural,
/// because [`Fr`] cannot hold an out-of-range scalar.
pub fn verify_poseidon(
    poseidon: &Poseidon,
    public_key: PointAffine,
    msg: Fq,
    sig: &Signature,
) -> bool {
    let hm = challenge(poseidon, sig.r8, public_key, msg);
    let lhs = base8() * sig.s;
    let rhs = Point::from(sig.r8) + Point::from(public_key) * (hm * Fr::from(8u64));
    lhs == rhs
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    #[test]
    fn sign_verify_roundtrip() {
        let mut rng = StdRng::seed_from_u64(7);
        let poseidon = Poseidon::new();
        let sk = SecretKey::rand(&mut rng);
        let pk = sk.public_key().into_affine();
        let msg = Fq::from(1234567890u64);

        let sig = sk.sign_poseidon(&poseidon, msg, &mut rng);
        assert!(verify_poseidon(&poseidon, pk, msg, &sig));
        assert!(!verify_poseidon(&poseidon, pk, msg + Fq::from(1u64), &sig));

        let other = SecretKey::rand(&mut rng).public_key().into_affine();
        assert!(!verify_poseidon(&poseidon, other, msg, &sig));
    }
}

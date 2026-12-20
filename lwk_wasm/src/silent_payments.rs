//! Elliptic-curve helpers for Silent Payment scanning (BIP-352, ELIP-352).

use crate::Error;

use lwk_wollet::elements::bitcoin::secp256k1::{self, Scalar, Secp256k1};

use wasm_bindgen::prelude::*;

const POINT_LEN: usize = 33;
const SCALAR_LEN: usize = 32;

/// Multiply each compressed point by a scalar, the elliptic-curve step of Silent Payment scanning
/// (BIP-352): `S = b_scan · tweak` with a tweak server's `tweak = input_hash · A`, or
/// `S = (input_hash · b_scan) · A` from a transaction's own inputs.
///
/// `points` holds `n` concatenated 33-byte compressed points. `scalars` holds either one 32-byte
/// big-endian scalar, used for every point, or `n` of them, one per point; each must be in
/// `[1, n - 1]`. Returns the `n` products as concatenated 33-byte compressed points.
///
/// The scalars are secret: `scalars` is overwritten with zeros before returning, also on error.
#[wasm_bindgen(js_name = silentPaymentSharedSecrets)]
pub fn silent_payment_shared_secrets(points: &[u8], scalars: &mut [u8]) -> Result<Vec<u8>, Error> {
    let result = shared_secrets(points, scalars);
    scalars.fill(0);
    result
}

fn shared_secrets(points: &[u8], scalars: &[u8]) -> Result<Vec<u8>, Error> {
    if !points.len().is_multiple_of(POINT_LEN) {
        return Err(Error::Generic(format!(
            "points must be a multiple of {POINT_LEN} bytes, got {}",
            points.len()
        )));
    }
    let count = points.len() / POINT_LEN;
    let shared_scalar = scalars.len() == SCALAR_LEN;
    if !shared_scalar && scalars.len() != count * SCALAR_LEN {
        return Err(Error::Generic(format!(
            "scalars must be {SCALAR_LEN} bytes or {SCALAR_LEN} per point, got {} for {count} points",
            scalars.len()
        )));
    }

    let secp = Secp256k1::verification_only();
    let mut out = Vec::with_capacity(count * POINT_LEN);
    let mut scalar = if shared_scalar {
        Some(parse_scalar(scalars)?)
    } else {
        None
    };
    let result = (|| {
        for (i, point) in points.chunks_exact(POINT_LEN).enumerate() {
            if point[0] != 0x02 && point[0] != 0x03 {
                return Err(Error::Generic(format!("point {i} is not compressed")));
            }
            let point = secp256k1::PublicKey::from_slice(point)?;
            let product = match &scalar {
                Some(s) => point.mul_tweak(&secp, s)?,
                None => {
                    let s = parse_scalar(&scalars[i * SCALAR_LEN..(i + 1) * SCALAR_LEN])?;
                    point.mul_tweak(&secp, &s)?
                }
            };
            out.extend_from_slice(&product.serialize());
        }
        Ok(())
    })();
    if let Some(s) = scalar.as_mut() {
        *s = Scalar::ZERO;
    }
    result.map(|()| out)
}

/// A scalar in `[1, n - 1]`.
fn parse_scalar(bytes: &[u8]) -> Result<Scalar, Error> {
    let mut key = secp256k1::SecretKey::from_slice(bytes)?;
    let scalar = Scalar::from(key);
    key.non_secure_erase();
    Ok(scalar)
}

#[cfg(test)]
mod tests {
    use super::*;

    use lwk_wollet::hashes::hex::FromHex;

    fn hex(s: &str) -> Vec<u8> {
        Vec::<u8>::from_hex(s).unwrap()
    }

    const G: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    // 2·G and 3·G
    const G2: &str = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
    const G3: &str = "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
    // 6·G
    const G6: &str = "03fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556";

    fn scalar(v: u8) -> Vec<u8> {
        let mut s = vec![0u8; 32];
        s[31] = v;
        s
    }

    #[test]
    fn multiplies_every_point_by_one_scalar() {
        let points = [hex(G), hex(G2)].concat();
        let mut s = scalar(3);
        let out = silent_payment_shared_secrets(&points, &mut s).unwrap();
        assert_eq!(out, [hex(G3), hex(G6)].concat());
        assert_eq!(s, vec![0u8; 32]);
    }

    #[test]
    fn multiplies_each_point_by_its_scalar() {
        let points = [hex(G), hex(G3)].concat();
        let mut s = [scalar(6), scalar(2)].concat();
        let out = silent_payment_shared_secrets(&points, &mut s).unwrap();
        assert_eq!(out, [hex(G6), hex(G6)].concat());
        assert_eq!(s, vec![0u8; 64]);
    }

    #[test]
    fn empty_input_gives_empty_output() {
        let mut s = scalar(1);
        assert!(silent_payment_shared_secrets(&[], &mut s)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn rejects_bad_input_and_still_wipes_the_scalars() {
        let order = hex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
        for bad in [scalar(0), order] {
            let mut s = bad;
            assert!(silent_payment_shared_secrets(&hex(G), &mut s).is_err());
            assert_eq!(s, vec![0u8; 32]);
        }

        let mut s = scalar(2);
        assert!(silent_payment_shared_secrets(&hex(G)[..32], &mut s).is_err());
        assert_eq!(s, vec![0u8; 32]);

        let mut s = [scalar(2), scalar(3)].concat();
        assert!(silent_payment_shared_secrets(&hex(G), &mut s).is_err());
        assert_eq!(s, vec![0u8; 64]);

        // No point of secp256k1 has x = 0.
        let mut not_on_curve = vec![0u8; 33];
        not_on_curve[0] = 0x02;
        let mut s = scalar(2);
        assert!(silent_payment_shared_secrets(&not_on_curve, &mut s).is_err());

        let uncompressed_prefix = [&[0x04u8][..], &hex(G)[1..]].concat();
        let mut s = scalar(2);
        assert!(silent_payment_shared_secrets(&uncompressed_prefix, &mut s).is_err());
    }
}

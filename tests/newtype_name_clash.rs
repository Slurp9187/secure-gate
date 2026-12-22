//! The newtype macros expand at the caller's declaration, so a name they use can meet an item
//! of the caller's. A type named `C` once did: `::<C>` in the bech32 `*_sized` forwards
//! resolved to it instead of to the const parameter (E0747).
//!
//! The clash needs an item at module scope next to the declaration, hence a file of its own.
#![cfg(feature = "encoding-bech32")]
#![allow(dead_code)]

use secure_gate::fixed_newtype;

struct C;

fixed_newtype!(pub Key, 32);
#[cfg(feature = "alloc")]
secure_gate::dynamic_newtype!(pub Token, Vec<u8>);

/// Building this file is most of the test. This also checks that the braced argument still
/// reaches the wrapper: the string is longer than the default 1023 characters, so only a larger code
/// length accepts it.
#[cfg(feature = "alloc")]
#[test]
fn bech32_sized_forwards_the_callers_code_length() {
    use secure_gate::{Case, RevealSecret, ToBech32, ToBech32m};

    let token = Token::new(vec![7u8; 800]);
    assert!(token.try_to_bech32("k", Case::Lower).is_err());

    let enc = token.try_to_bech32_sized::<2048>("k", Case::Lower).unwrap();
    let dec = Token::try_from_bech32_sized::<2048>(&enc, "k").unwrap();
    assert_eq!(dec.expose_secret(), token.expose_secret());

    let enc = token
        .try_to_bech32m_sized::<2048>("k", Case::Lower)
        .unwrap();
    let dec = Token::try_from_bech32m_sized::<2048>(&enc, "k").unwrap();
    assert_eq!(dec.expose_secret(), token.expose_secret());
}

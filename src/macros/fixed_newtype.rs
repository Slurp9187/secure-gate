//! `fixed_newtype!` — nominal newtype over `Fixed<[u8; N]>`.
//!
//! Ships in 0.9.0. Design record:
//! [`docs/nominal_newtypes.md`](https://github.com/Slurp9187/secure-gate/blob/main/docs/design/nominal_newtypes.md) — a repository file, not part of the
//! published crate, so this is a link and not a path.

/// Creates a distinct nominal type wrapping [`Fixed<[u8; N]>`](crate::Fixed).
///
/// Generates a `struct` rather than a `type` alias: two `fixed_newtype!` types
/// of the same `N` are **not** interchangeable, where two `type` aliases of
/// that `N` are one and the same type. Use it when distinct cryptographic
/// roles share a shape — an encryption key and a MAC key are both
/// `Fixed<[u8; 32]>`, and under a plain alias the compiler cannot tell them
/// apart.
///
/// # Syntax
///
/// ```text
/// fixed_newtype!(pub Name, N);                          // public, auto-generated doc
/// fixed_newtype!(pub(crate) Name, N);                   // crate-visible
/// fixed_newtype!(Name, N);                              // private
/// fixed_newtype!(pub Name, N, "doc string");            // with custom doc
/// fixed_newtype!(pub Name, N, derive: [FromWrapper]);   // with opt-in impls
/// fixed_newtype!(pub Name, N, "doc", derive: [FromWrapper]);
/// fixed_newtype!(pub Name, generic [T; N]);             // array: adds SecretLen
/// fixed_newtype!(pub Name, generic T);                  // reduced API, opted into
/// fixed_newtype!(pub Name, generic T, "doc string");
/// fixed_newtype!(pub Name, generic T, derive: [WrapperAccess]);
/// fixed_newtype!(pub Name, generic T, "doc", derive: [WrapperAccess]);
/// ```
///
/// Supported `derive:` options are `Deserialize`, `FromWrapper`, `IntoWrapper`, and `WrapperAccess` (= both directions), plus `ConstantTimeEq` **on the `generic` arms only**. `Deserialize` and `ConstantTimeEq` constrain the inner type — it must implement them, which rules them out for most `generic` inner types (`[i16; 256]` has neither) — while the three wrapper-access tokens apply to any. See
/// *Cloning and serialization* below for the two that are deliberately absent.
///
/// **`ConstantTimeEq` is not an option on the size-literal arm, and naming it is an
/// error.** A `[u8; N]` payload gets [`ct_eq`](crate::ConstantTimeEq::ct_eq)
/// automatically whenever the `ct-eq` feature is on, because the wrapper it forwards
/// to always has it, as a plain `type Name = Fixed<[u8; N]>;` does. Requiring the
/// token here would put the extra word on the spelling this crate recommends as the
/// safer of the two, for the one comparison whose alternative is a timing leak.
/// Since the arm emits the impl itself, a second one from the `derive:`
/// list is `E0119: conflicting implementations` — delete the token. It remains a
/// real opt-in on the `generic` arms, where the inner type may or may not implement
/// the trait.
///
/// # Examples
///
/// All three visibility forms:
///
/// ```rust
/// use secure_gate::{fixed_newtype, SecretLen};
///
/// fixed_newtype!(pub EncKey, 32);          // public
/// fixed_newtype!(pub(crate) HmacKey, 32);  // crate-visible
/// fixed_newtype!(local_nonce, 12);         // private
///
/// let key = EncKey::new([42u8; 32]);
/// assert_eq!(key.len(), 32);
/// ```
///
/// Distinct roles do not mix — this is the point:
///
/// ```rust,compile_fail
/// use secure_gate::fixed_newtype;
///
/// fixed_newtype!(pub EncKey, 32);
/// fixed_newtype!(pub MacKey, 32);
///
/// fn seal(_enc: &EncKey, _mac: &MacKey) {}
///
/// let enc = EncKey::new([1u8; 32]);
/// let mac = MacKey::new([2u8; 32]);
/// seal(&mac, &enc); // E0308: roles swapped
/// ```
///
/// Zero-size is a **compile error**, raised where the type is declared rather
/// than where one is first built:
///
/// ```rust,compile_fail
/// use secure_gate::fixed_newtype;
/// fixed_newtype!(pub Bad, 0); // compile-time error: index out of bounds
/// ```
///
/// # Inner types other than bytes
///
/// The size-literal forms cover `Fixed<[u8; N]>`, the shape nearly every
/// secret takes. [`Fixed<T>`](crate::Fixed) holds more than that, and the
/// `generic` marker opts a newtype into it. The requirement is
/// `Zeroize + `[`SentinelValue`](crate::SentinelValue)` + `[`FixedStorage`](crate::FixedStorage), checked at the
/// declaration. That is one bound more than [`Fixed::new`](crate::Fixed::new) asks for
/// (`Zeroize + FixedStorage`): `SentinelValue` is there because the generated
/// [`into_inner`](crate::RevealSecret::into_inner) has to leave an inert value behind.
/// Arrays of a `Default`, `FixedStorage` element already satisfy all three; a custom
/// inner type writes its own `impl SentinelValue` and `impl FixedStorage`, which is why
/// those traits are public:
///
/// ```rust
/// use secure_gate::{fixed_newtype, RevealSecret};
///
/// fixed_newtype!(pub Poly, generic [i16; 256]);
///
/// let poly = Poly::new([0i16; 256]);
/// assert_eq!(poly.with_secret(|coeffs| coeffs.len()), 256);
/// ```
///
/// The case this exists for is `no_std`. With no allocator there is no
/// [`Dynamic`](crate::Dynamic), so `Fixed` is the only wrapper, and a secret on
/// such a target is frequently not bytes: an ML-KEM secret polynomial
/// `[i16; 256]`, Ed25519 scalar limbs `[u64; 4]`, AES-256 expanded round keys
/// `[u32; 60]`. An inner type missing any of the three bounds is a compile error
/// reported from the expansion: `Zeroize` fails against `Fixed<T>`'s own bound,
/// `FixedStorage` against the constructors', and `SentinelValue` against the one the
/// generated `RevealSecret` restates.
/// [`dynamic_newtype!`](crate::dynamic_newtype)'s `generic` arm carries the
/// same pair, for the same reason.
///
/// Every `generic` form emits [`RevealSecret`](crate::RevealSecret),
/// [`RevealSecretMut`](crate::RevealSecretMut), redacted `Debug`, `Zeroize`,
/// `ZeroizeOnDrop`, `new`, and [`new_with`](crate::Fixed::new_with). What sits on top
/// of that depends on how much shape the macro can read off the tokens you wrote, and
/// there are two answers.
///
/// **A literal array — `generic [i16; 256]` — takes the array arm.** The element type
/// and the length are both still tokens there, so the expansion can see the shape and
/// emits two more things: [`SecretLen`](crate::SecretLen), and the declaration-site
/// `N = 0` guard the size-literal arm has always carried. `len()` counts elements and
/// `byte_len()` multiplies by `size_of::<T>()`, because that is what
/// `Fixed<[T; N]>`'s own impl computes — 256 and 512 for a polynomial. The arm needs a
/// *literal* length: `generic [i16; KEY_LEN]` is a different token sequence and falls
/// through to the opaque arm, the same remainder a path-qualified spelling has.
///
/// **A true opaque inner type — `generic Poly`, a struct, an alias — takes the reduced
/// arm.** `SecretLen` is absent there, and so is the declaration-site guard; a
/// zero-sized inner value is refused by [`Fixed`](crate::Fixed) at construction
/// instead. That is a limit on the macro's field of view rather than a verdict on the
/// type: the base wrapper still implements `SecretLen` for every `Fixed<[T; N]>`, so
/// the capability is one layer down and `derive: [IntoWrapper]` reaches it in one call.
/// What the arm withholds is the newtype's *own* `len()`, not the answer.
///
/// **`From`, `TryFrom`, the encoders and the RNG constructors are absent from both.**
/// The encoders have no defined byte order over `[i16]`, and byte order is not the
/// whole of it: the canonical encoding of these secrets is domain-specific — ML-KEM
/// serializes as bit-packed 12-bit coefficients, not a 16-bit dump — so an encoder here
/// would round-trip inside this crate and disagree with every implementation outside
/// it. RNG is a separate question with a separate answer: the byte-level fill is well
/// defined, but uniform bits are not a valid ML-KEM coefficient, a reduced scalar, or a
/// derived round key. So no `from_random` is generated for this arm; where uniform bits
/// are a valid value for your type, write the constructor on the newtype yourself with the
/// generated `new_with`.
///
/// **`generic [u8; N]` is a compile error**, not a reduced byte array. It is the
/// same payload as `fixed_newtype!(pub K, N)` with strictly less API, and
/// [`dynamic_newtype!`](crate::dynamic_newtype) already refuses the analogous
/// spellings (`generic Vec<u8>`, `generic String`). Write the size literal.
///
/// **The inner type must not be able to reallocate.** `generic Vec<u8>` and
/// `generic String` would put a growable buffer inside the wrapper the documentation
/// calls free of any realloc surface; measured, each abandons an unwiped buffer holding
/// the whole secret on any capacity change, and with no `io::Write` escape of the sort
/// [`Dynamic<Vec<u8>>`](crate::Dynamic) has. [`Fixed::new`](crate::Fixed::new) requires
/// [`FixedStorage`](crate::FixedStorage), so those forms are a compile error reported
/// at this declaration. Arrays, the primitives, tuples and `Option` are covered for you,
/// which is every shape this arm exists for; a custom inner type adds
/// `impl FixedStorage for MyType {}`, which asserts that it owns no heap
/// allocation. For a growable payload reach for
/// [`dynamic_newtype!`](crate::dynamic_newtype) instead, where the residue is
/// documented and one safe growth path exists.
///
/// **`new_with` is forwarded.** [`Fixed::new_with`](crate::Fixed::new_with) is an
/// inherent on every `T: `[`FixedStorage`](crate::FixedStorage)` + `[`SentinelValue`](crate::SentinelValue),
/// not only `[u8; N]`: the slot starts as `T::sentinel_value()` and the closure
/// writes into the wrapper's own storage. The generic arm emits it, so a
/// polynomial does not have to take the secret by value the way `new` does.
/// Prefer a size-literal newtype when the secret *is* a byte array — that arm
/// is the full API, and `generic [u8; N]` is refused rather than quietly
/// reduced.
///
/// # Cloning and serialization are not generated
///
/// There is no `derive: [Clone]` or `derive: [Serialize]`, by design. Neither
/// can be forwarded from the wrapper — `Fixed<[u8; N]>: Clone` requires
/// `[u8; N]: `[`CloneableSecret`](crate::CloneableSecret), which the orphan
/// rule makes permanently unimplementable downstream (deliberately so). A
/// generated impl would therefore have to route through `with_secret` and
/// rebuild, opting the secret into cloning with no marker impl anywhere — a
/// second door around the opt-in system, spelled in one word inside a macro
/// expansion. Asking for either is a compile error that says so.
///
/// The generated type is local to **your** crate, so write the impl by hand
/// when you mean it. The decision then lives in your code, where it is
/// visible, greppable, and reviewable:
///
/// ```rust
/// use secure_gate::{fixed_newtype, Fixed, RevealSecret};
///
/// fixed_newtype!(pub SessionKey, 32);
///
/// // Deliberate: each clone is an independent copy, zeroized on its own drop.
/// // Cloning widens the window for memory-extraction attacks — audit each use.
/// impl Clone for SessionKey {
///     fn clone(&self) -> Self {
///         Self::new(self.with_secret(|bytes| *bytes))
///     }
/// }
///
/// let key = SessionKey::new([7u8; 32]);
/// let copy = key.clone();
/// assert_eq!(copy.expose_secret()[0], 7);
/// ```
///
/// The same applies to `Serialize`, with a higher bar: serialization exposes
/// the full secret, so treat a hand-written impl as a security decision and
/// see [`SerializableSecret`](crate::SerializableSecret) for the risk notes.
///
/// # Implementation Notes
///
/// The generated type is `#[repr(transparent)]` over the wrapper, so
/// `size_of::<EncKey>() == N` and delegation is `#[inline]` throughout — the
/// newtype costs nothing at runtime.
///
/// The size-literal and array expansions both emit
/// `const _: () = { let _ = [(); N][0]; };`, a declaration-site courtesy: `N = 0`
/// fails on the line that declares the type, which is the line worth pointing at.
/// Whether the length arrives as the size argument or inside a literal array, it is
/// a literal the macro can count at expansion.
///
/// It is not the only guard, and the two are not redundant.
/// [`Fixed::new`](crate::Fixed::new) and
/// [`Fixed::new_with`](crate::Fixed::new_with) carry a `const` assertion rejecting a
/// zero-sized inner value at construction, which is what covers a plain `type` alias
/// and the opaque `generic` arm; there the error falls at the first concrete
/// construction instead. The macro guard checks a *length*, the wrapper's checks a
/// *size* — so `generic [(); 4]` passes the first and is caught by the second, which
/// is exactly the case `tests/compile-fail/fixed_zero_size.rs` pins.
///
/// **Do not add your own `Drop` impl.** None is needed: the wrapped
/// [`Fixed`](crate::Fixed) still runs its own, so zeroization is unaffected.
/// Adding one makes the inner field unmovable (**E0509**) and silently costs
/// you [`into_inner`](crate::RevealSecret::into_inner).
///
/// # Security
///
/// Generated types inherit every [`Fixed`](crate::Fixed) guarantee: zeroize on
/// drop, `Debug` that always prints `[REDACTED]`, and access only through
/// [`RevealSecret`](crate::RevealSecret) /
/// [`RevealSecretMut`](crate::RevealSecretMut). There is no `Deref` — a
/// generated newtype is not coercible to its wrapper, which is what keeps the
/// nominal separation total rather than by-value-only.
///
/// **Nominal separation guards against mistakes, not intent** — but nothing is
/// generated that would undo it by accident. There is no `From<Wrapper>` and
/// no `Deref`, so a base-typed value cannot flow into a newtype through
/// `.into()`, and `&Newtype` never coerces to `&Wrapper` at a call site. By
/// default, outside the declaring module (below), the only way material enters or
/// leaves is the 3-tier access API —
/// a `with_secret` round trip — which is explicit and shows up in the audit
/// sweep. Base-wrapper access is opt-in, per newtype, and **split by
/// direction**: `derive: [FromWrapper]` adds `from_wrapper` (a base value
/// *enters* this role), `derive: [IntoWrapper]` adds `as_wrapper`,
/// `as_wrapper_mut`, and `into_wrapper` (material *leaves* this role toward
/// the base type), and `derive: [WrapperAccess]` is shorthand for both.
///
/// **Where the wall stops: the declaring module.** The macro emits
/// `struct Name(Wrapper)` with a private field, and Rust makes a private field visible in
/// the module that invokes the macro and in every module nested inside it, at any depth.
/// There, `Name(wrapper)` and `name.0` compile with no derive. Modules outside that
/// subtree, and every other crate, are held to the derives. Declare roles in a small
/// module of their own so that set stays small. The
/// same holds for `dynamic_newtype!`.
///
/// A grandchild of the declaring module builds the role and takes the wrapper back out:
///
/// ```rust
/// mod roles {
///     secure_gate::fixed_newtype!(pub AppKey, 32);
///     pub mod child {
///         pub mod grand {
///             use super::super::AppKey;
///             use secure_gate::Fixed;
///             pub fn inn(f: Fixed<[u8; 32]>) -> AppKey { AppKey(f) }
///             pub fn out(r: AppKey) -> Fixed<[u8; 32]> { r.0 }
///         }
///     }
/// }
/// let _ = roles::child::grand::out(roles::child::grand::inn(secure_gate::Fixed::new([7; 32])));
/// ```
///
/// A sibling of the declaring module cannot build it (E0423):
///
/// ```rust,compile_fail
/// // The constructor is private: E0423 on stable, E0603 on nightly, so no code is pinned.
/// mod roles { secure_gate::fixed_newtype!(pub AppKey, 32); }
/// mod sibling {
///     pub fn inn(f: secure_gate::Fixed<[u8; 32]>) -> super::roles::AppKey {
///         super::roles::AppKey(f)
///     }
/// }
/// fn main() {}
/// ```
///
/// nor take the wrapper out (E0616):
///
/// ```rust,compile_fail,E0616
/// mod roles { secure_gate::fixed_newtype!(pub AppKey, 32); }
/// mod sibling {
///     pub fn out(r: super::roles::AppKey) -> secure_gate::Fixed<[u8; 32]> { r.0 }
/// }
/// fn main() {}
/// ```
///
/// These cross a different wall from `into_inner`. A newtype has two:
///
/// | Wall | Going in | Going out |
/// |---|---|---|
/// | Contents (the wrapper's protection) | `new`, `From<[u8; N]>` | `with_secret`, `expose_secret`, `into_inner` |
/// | Role (the nominal label) | `from_wrapper` | `as_wrapper`, `as_wrapper_mut`, `into_wrapper` |
///
/// `into_inner` leaves the protection: it hands back the plain value, so the
/// contents are in the caller's hands (tier 3 of the access model, audited).
/// `into_wrapper` is a **label** drop; `into_inner` is a **protection** drop.
/// Confusing those two names is the main way this model gets misread. `into_wrapper` only removes the label: the
/// result is still a `Fixed`, still unreadable without `with_secret`. The
/// role row exists so that dropping a label never forces opening the
/// contents — without it, reaching base-typed code costs an `into_inner` plus
/// a rebuild, a reveal the job never needed.
///
/// **Which direction is safe depends on the pool.** In a mixed tree the base
/// type is not raw material: every plain `type` alias sharing it *is* that
/// type, so a directional token connects this role to all of them at once.
/// `FromWrapper` lets anything in the pool become this role — the source never
/// opts in, because the source is just the base type — so a type that guards
/// a boundary must never take it. `IntoWrapper` lets this role become anything
/// in the pool, which is safe only when the role is no more sensitive than
/// the least-sensitive alias sharing its base; on a secret role it is an
/// explicit, greppable downgrade, not a neutral operation. The default,
/// neither token, is sufficient more often than it looks. `IntoWrapper` also
/// reopens whatever the base wrapper implements for that inner type, which on a
/// `generic` newtype includes the surface the arm withheld: `as_wrapper().len()`
/// and `.byte_len()` answer for any `Fixed<[T; N]>`. The reduced surface is a
/// property of the label, not a barrier. It is rarely worth granting just to measure a
/// secret: a literal array gets its own `len()` from the array arm. Where it is the
/// only route is the opaque arm. The exposure is
/// largest during a partial migration — the regime real consumers live in —
/// because while most aliases stay plain the base type is a universal donor.
/// Audit these methods the way you audit `expose_secret()`.
///
/// # See also
///
/// - [`dynamic_newtype!`](crate::dynamic_newtype) — heap-allocated counterpart
/// - a plain `type` alias — `pub type Aes256Key = Fixed<[u8; 32]>;` — when a
///   readable name rather than role separation is the goal, and the name should
///   stay interchangeable with its base. Two aliases over one shape are the
///   same type, so the compiler will not keep two roles apart; that is the
///   whole of the choice, and the crate's README argues it at length
#[macro_export]
macro_rules! fixed_newtype {
    // ---- `generic` applied to a byte array: rejected ----
    //
    // `generic [u8; N]` is strictly dominated by the size-literal arm. It takes
    // the payload this crate already specializes and then withholds `SecretLen`,
    // `From`, `TryFrom`, the encoders and `from_random`. Same bytes, strictly
    // less API, and no reason to write it. These must precede every
    // `generic $inner:ty` arm: once a `:ty` fragment is parsed there is no
    // backtracking. They match literal tokens only, so `generic [u8; KEY_LEN]`
    // with an ident in the length slot is a different sequence and is NOT
    // caught — the same remainder `dynamic_newtype!` documents for paths.
    ($(#[$attr:meta])* $vis:vis $name:ident, generic [u8; $n:literal], $doc:literal, derive: [$($opt:ident),* $(,)?]) => {
        $crate::__sg_fixed_generic_is_bytes!($n);
    };
    ($(#[$attr:meta])* $vis:vis $name:ident, generic [u8; $n:literal], $doc:literal) => {
        $crate::__sg_fixed_generic_is_bytes!($n);
    };
    ($(#[$attr:meta])* $vis:vis $name:ident, generic [u8; $n:literal], derive: [$($opt:ident),* $(,)?]) => {
        $crate::__sg_fixed_generic_is_bytes!($n);
    };
    ($(#[$attr:meta])* $vis:vis $name:ident, generic [u8; $n:literal]) => {
        $crate::__sg_fixed_generic_is_bytes!($n);
    };

    // ---- `generic` applied to a non-byte array: the shaped array arm ----
    //
    // `[i16; 256]` is an array and the macro can see that it is, so it should not
    // have to pretend it is an opaque struct. The no_std case the `generic` marker
    // exists for is exactly this shape. This arm emits what is meaningful for any
    // `[T; N]` and nothing that is not: the declaration-site `N = 0` guard the
    // size-literal arm already carries, and `SecretLen`, whose answers
    // `Fixed<[T; N]>` already computes correctly — `len` in elements, `byte_len`
    // multiplied by `size_of::<T>()`.
    //
    // Still withheld: `From`/`TryFrom`, the encoders and the RNG constructors. Hex
    // over `[i16]` has no defined byte order, and for the structured secrets this
    // arm exists for the canonical encoding is bit-packed rather than a raw element
    // dump, so an encoder here would round-trip inside this crate and disagree with
    // every implementation outside it. RNG is a different question — the byte-level
    // fill is well defined, but uniform bits are not a valid ML-KEM coefficient, a
    // reduced scalar, or a derived round key — and is tracked separately in #219.
    //
    // One arm, not four. The pattern consumes a `:ty` fragment for the element
    // type, so two arms both opening `generic [$t:ty; ...` cannot coexist: the
    // same no-backtracking rule that forces the opaque arm below into the
    // optional-group form. The `[u8; N]` rejects above still win, because they
    // precede this arm and match `u8` as a literal token.
    ($(#[$attr:meta])* $vis:vis $name:ident, generic [$t:ty; $n:literal]
     $(, $doc:literal)? $(, derive: [$($opt:ident),* $(,)?])?) => {
        const _: () = { let _ = [(); $n][0]; };

        $crate::__sg_newtype_base!(
            $(#[$attr])* $(#[doc = $doc])* $vis $name($crate::Fixed<[$t; $n]>),
            derive: [$($($opt),*)?]
        );
        $crate::__sg_newtype_len!($name);

        impl $name {
            /// Wraps an array in place. `const fn`, like `Fixed::new`.
            #[inline(always)]
            pub const fn new(value: [$t; $n]) -> Self {
                Self($crate::Fixed::new(value))
            }
            /// Scoped construction — writes directly into the wrapper's storage.
            #[inline(always)]
            pub fn new_with<F>(f: F) -> Self
            where F: ::core::ops::FnOnce(&mut [$t; $n]) {
                Self($crate::Fixed::new_with(f))
            }

            /// Scoped construction from a fill that can fail. On `Err` the partial
            /// write is zeroized before the error is returned.
            #[inline(always)]
            pub fn try_new_with<F, E>(f: F) -> ::core::result::Result<Self, E>
            where F: ::core::ops::FnOnce(&mut [$t; $n]) -> ::core::result::Result<(), E> {
                ::core::result::Result::Ok(Self($crate::Fixed::try_new_with(f)?))
            }
        }
    };

    // ---- explicit generic arms: caller opts in to the reduced API ----
    //
    // Placed after the array arm. They match the literal token `generic` in the
    // inner-type position, so they cannot shadow a size literal, and matching the
    // marker before any `:literal` or `:ty` fragment is parsed keeps the ordering
    // safe: `macro_rules!` does not backtrack once a fragment has been
    // consumed. The doc-literal forms get their own arms, exactly as
    // `dynamic_newtype!`'s generic form does, so that the third positional
    // argument means the same thing on both macros and on every arm of each.
    ($(#[$attr:meta])* $vis:vis $name:ident, generic $inner:ty
     $(, $doc:literal)? $(, derive: [$($opt:ident),* $(,)?])?) => {
        $crate::__sg_newtype_base!(
            $(#[$attr])* $(#[doc = $doc])* $vis $name($crate::Fixed<$inner>),
            derive: [$($($opt),*)?]
        );

        impl $name {
            /// Wraps a value in place. `const fn`, like `Fixed::new`.
            #[inline(always)]
            pub const fn new(value: $inner) -> Self {
                Self($crate::Fixed::new(value))
            }
            /// Scoped construction — writes directly into the wrapper's storage.
            #[inline(always)]
            pub fn new_with<F>(f: F) -> Self
            where F: ::core::ops::FnOnce(&mut $inner) {
                Self($crate::Fixed::new_with(f))
            }

            /// Scoped construction from a fill that can fail. On `Err` the partial
            /// write is zeroized before the error is returned.
            #[inline(always)]
            pub fn try_new_with<F, E>(f: F) -> ::core::result::Result<Self, E>
            where F: ::core::ops::FnOnce(&mut $inner) -> ::core::result::Result<(), E> {
                ::core::result::Result::Ok(Self($crate::Fixed::try_new_with(f)?))
            }
        }
    };

    ($(#[$attr:meta])* $vis:vis $name:ident, $size:literal, $doc:literal, derive: [$($opt:ident),* $(,)?]) => {
        $crate::fixed_newtype!($(#[$attr])* #[doc = $doc] $vis $name, $size, derive: [$($opt),*]);
    };
    ($(#[$attr:meta])* $vis:vis $name:ident, $size:literal, $doc:literal) => {
        $crate::fixed_newtype!($(#[$attr])* #[doc = $doc] $vis $name, $size, derive: []);
    };
    ($(#[$attr:meta])* $vis:vis $name:ident, $size:literal) => {
        $crate::fixed_newtype!($(#[$attr])* $vis $name, $size, derive: []);
    };
    ($(#[$attr:meta])* $vis:vis $name:ident, $size:literal, derive: [$($opt:ident),* $(,)?]) => {
        const _: () = { let _ = [(); $size][0]; };

        $crate::__sg_newtype_base!(
            $(#[$attr])* $vis $name($crate::Fixed<[u8; $size]>), derive: [$($opt),*]
        );
        $crate::__sg_newtype_ct_eq!($name);
        $crate::__sg_newtype_len!($name);

        impl $name {
            /// Wraps a fixed-size byte array. `const fn`, like `Fixed::new`.
            #[inline(always)]
            pub const fn new(value: [u8; $size]) -> Self {
                Self($crate::Fixed::new(value))
            }
            /// Scoped construction — writes directly into the wrapper's storage.
            #[inline(always)]
            pub fn new_with<F>(f: F) -> Self
            where F: ::core::ops::FnOnce(&mut [u8; $size]) {
                Self($crate::Fixed::new_with(f))
            }

            /// Scoped construction from a fill that can fail. On `Err` the partial
            /// write is zeroized before the error is returned.
            #[inline(always)]
            pub fn try_new_with<F, E>(f: F) -> ::core::result::Result<Self, E>
            where F: ::core::ops::FnOnce(&mut [u8; $size]) -> ::core::result::Result<(), E> {
                ::core::result::Result::Ok(Self($crate::Fixed::try_new_with(f)?))
            }
        }

        impl ::core::convert::From<[u8; $size]> for $name {
            #[inline(always)]
            fn from(value: [u8; $size]) -> Self { Self($crate::Fixed::new(value)) }
        }

        impl ::core::convert::TryFrom<&[u8]> for $name {
            type Error = $crate::FromSliceError;
            #[inline]
            fn try_from(slice: &[u8]) -> ::core::result::Result<Self, Self::Error> {
                ::core::result::Result::Ok(Self(
                    <$crate::Fixed<[u8; $size]> as ::core::convert::TryFrom<&[u8]>>::try_from(slice)?
                ))
            }
        }

        // Lets `sealed_fixed_newtype!` seal this role, and unseal back to it, by moving the
        // `Fixed` across instead of copying the bytes out by hand.
        $crate::__sg_if_sealed! {
            impl $crate::__private::FixedRole for $name {
                type Fixed = $crate::Fixed<[u8; $size]>;
                #[inline(always)]
                fn into_fixed(self, _: $crate::__private::RoleToken<Self>) -> Self::Fixed {
                    self.0
                }
                #[inline(always)]
                fn from_fixed(fixed: Self::Fixed, _: $crate::__private::RoleToken<Self>) -> Self {
                    Self(fixed)
                }
                #[inline(always)]
                fn as_fixed(&self, _: $crate::__private::RoleToken<Self>) -> &Self::Fixed {
                    &self.0
                }
            }
        }

        $crate::__sg_if_rand! {
            impl $name {
                /// Generates the secret from the system RNG.
                #[inline]
                pub fn from_random() -> Self { Self($crate::Fixed::from_random()) }
            }
        }

        $crate::__sg_if_hex! {
            impl $name {
                /// Constant-time hex decode into this secret type.
                #[inline]
                pub fn try_from_hex(hex: &str) -> ::core::result::Result<Self, $crate::HexError> {
                    ::core::result::Result::Ok(Self($crate::Fixed::try_from_hex(hex)?))
                }
            }
            $crate::__sg_if_alloc! {
                impl $crate::ToHex for $name {
                    #[inline]
                    fn to_hex(&self) -> $crate::EncodedSecret {
                        $crate::ToHex::to_hex(&self.0)
                    }
                    #[inline]
                    fn to_hex_upper(&self) -> $crate::EncodedSecret {
                        $crate::ToHex::to_hex_upper(&self.0)
                    }
                }
            }
        }

        $crate::__sg_if_base32! {
            impl $name {
                /// Constant-time Base32 decode into this secret type.
                #[inline]
                pub fn try_from_base32(s: &str) -> ::core::result::Result<Self, $crate::Base32Error> {
                    ::core::result::Result::Ok(Self($crate::Fixed::try_from_base32(s)?))
                }
            }
            $crate::__sg_if_alloc! {
                impl $crate::ToBase32 for $name {
                    #[inline]
                    fn to_base32(&self) -> $crate::EncodedSecret {
                        $crate::ToBase32::to_base32(&self.0)
                    }
                }
            }
        }

        $crate::__sg_if_base64! {
            impl $name {
                /// Constant-time Base64url decode into this secret type.
                #[inline]
                pub fn try_from_base64url(s: &str) -> ::core::result::Result<Self, $crate::Base64Error> {
                    ::core::result::Result::Ok(Self($crate::Fixed::try_from_base64url(s)?))
                }
            }
            $crate::__sg_if_alloc! {
                impl $crate::ToBase64Url for $name {
                    #[inline]
                    fn to_base64url(&self) -> $crate::EncodedSecret {
                        $crate::ToBase64Url::to_base64url(&self.0)
                    }
                }
            }
        }

        $crate::__sg_if_bech32m! {
            impl $name {
                /// HRP-validated Bech32m decode into this secret type.
                #[inline]
                pub fn try_from_bech32m(s: &str, expected_hrp: &str)
                    -> ::core::result::Result<Self, $crate::Bech32Error> {
                    ::core::result::Result::Ok(Self($crate::Fixed::try_from_bech32m(s, expected_hrp)?))
                }
                /// Bech32m decode without HRP validation.
                #[inline]
                pub fn try_from_bech32m_unchecked(s: &str)
                    -> ::core::result::Result<Self, $crate::Bech32Error> {
                    ::core::result::Result::Ok(Self($crate::Fixed::try_from_bech32m_unchecked(s)?))
                }
                /// HRP-validated Bech32m decode accepting strings up to `C` characters.
                #[inline]
                pub fn try_from_bech32m_sized<const C: usize>(s: &str, expected_hrp: &str)
                    -> ::core::result::Result<Self, $crate::Bech32Error> {
                    ::core::result::Result::Ok(Self(
                        $crate::Fixed::try_from_bech32m_sized::<{ C }>(s, expected_hrp)?,
                    ))
                }
                /// Bech32m decode without HRP validation, accepting strings up to `C` characters.
                #[inline]
                pub fn try_from_bech32m_unchecked_sized<const C: usize>(s: &str)
                    -> ::core::result::Result<Self, $crate::Bech32Error> {
                    ::core::result::Result::Ok(Self(
                        $crate::Fixed::try_from_bech32m_unchecked_sized::<{ C }>(s)?,
                    ))
                }
            }
            $crate::__sg_if_alloc! {
                impl $crate::ToBech32m for $name {
                    #[inline]
                    fn try_to_bech32m(
                        &self,
                        hrp: &str,
                        case: $crate::Case,
                    ) -> ::core::result::Result<$crate::EncodedSecret, $crate::Bech32Error> {
                        $crate::ToBech32m::try_to_bech32m(&self.0, hrp, case)
                    }
                    #[inline]
                    fn try_to_bech32m_sized<const C: usize>(
                        &self,
                        hrp: &str,
                        case: $crate::Case,
                    ) -> ::core::result::Result<$crate::EncodedSecret, $crate::Bech32Error> {
                        $crate::ToBech32m::try_to_bech32m_sized::<{ C }>(&self.0, hrp, case)
                    }
                }
            }
        }

        $crate::__sg_if_bech32! {
            $crate::__sg_if_alloc! {
                impl $crate::ToBech32 for $name {
                    #[inline]
                    fn try_to_bech32(
                        &self,
                        hrp: &str,
                        case: $crate::Case,
                    ) -> ::core::result::Result<$crate::EncodedSecret, $crate::Bech32Error> {
                        $crate::ToBech32::try_to_bech32(&self.0, hrp, case)
                    }
                    #[inline]
                    fn try_to_bech32_sized<const C: usize>(
                        &self,
                        hrp: &str,
                        case: $crate::Case,
                    ) -> ::core::result::Result<$crate::EncodedSecret, $crate::Bech32Error> {
                        $crate::ToBech32::try_to_bech32_sized::<{ C }>(&self.0, hrp, case)
                    }
                }
            }
            impl $name {
                /// HRP-validated Bech32 decode into this secret type.
                #[inline]
                pub fn try_from_bech32(s: &str, expected_hrp: &str)
                    -> ::core::result::Result<Self, $crate::Bech32Error> {
                    ::core::result::Result::Ok(Self($crate::Fixed::try_from_bech32(s, expected_hrp)?))
                }
                /// Bech32 decode without HRP validation.
                #[inline]
                pub fn try_from_bech32_unchecked(s: &str)
                    -> ::core::result::Result<Self, $crate::Bech32Error> {
                    ::core::result::Result::Ok(Self($crate::Fixed::try_from_bech32_unchecked(s)?))
                }
                /// HRP-validated Bech32 decode accepting strings up to `C` characters.
                #[inline]
                pub fn try_from_bech32_sized<const C: usize>(s: &str, expected_hrp: &str)
                    -> ::core::result::Result<Self, $crate::Bech32Error> {
                    ::core::result::Result::Ok(Self(
                        $crate::Fixed::try_from_bech32_sized::<{ C }>(s, expected_hrp)?,
                    ))
                }
                /// Bech32 decode without HRP validation, accepting strings up to `C` characters.
                #[inline]
                pub fn try_from_bech32_unchecked_sized<const C: usize>(s: &str)
                    -> ::core::result::Result<Self, $crate::Bech32Error> {
                    ::core::result::Result::Ok(Self(
                        $crate::Fixed::try_from_bech32_unchecked_sized::<{ C }>(s)?,
                    ))
                }
            }
        }
    };

    // ---- catch-all: neither a byte size nor the `generic` marker ----
    //
    // Uses `$($rest:tt)+` rather than `$inner:ty` so it can never itself
    // hard-error on a malformed tail; the message names what was written.
    ($(#[$attr:meta])* $vis:vis $name:ident, $($rest:tt)+) => {
        ::core::compile_error!(::core::concat!(
            "fixed_newtype!: no form matches `",
            ::core::stringify!($($rest)+),
            "`. The accepted forms are `N`, `N, \"doc\"`, `N, derive: [..]` and \
             `N, \"doc\", derive: [..]`, where N is the length of the `[u8; N]` \
             array being wrapped; and the same four with `generic <type>` in place \
             of N, for an inner type that is not a byte array \
             (`fixed_newtype!(pub K, generic [i16; 256])`). A literal array there \
             also gets `SecretLen` and the declaration-site `N = 0` guard; any other \
             inner type takes the reduced API (RevealSecret, RevealSecretMut, Debug, \
             Zeroize, `new`, `new_with`, `try_new_with`) on purpose. `generic [u8; N]` is not one of \
             those: write the size literal. \
             If the length or the marker looks right, the problem is in what follows \
             it: a `derive:` list needs brackets, and accepts only Deserialize, \
             FromWrapper, IntoWrapper and WrapperAccess — plus ConstantTimeEq on the \
             `generic` arms, where it is not automatic."
        ));
    };
}

/// Rejects `generic [u8; N]`, which is strictly dominated by the size-literal arm.
#[doc(hidden)]
#[macro_export]
macro_rules! __sg_fixed_generic_is_bytes {
    ($n:literal) => {
        ::core::compile_error!(::core::concat!(
            "fixed_newtype!: write `",
            ::core::stringify!($n),
            "`, not `generic [u8; ",
            ::core::stringify!($n),
            "]`. The size-literal arm is the full API for a byte array (`new_with`, \
             `SecretLen`, `From`, `TryFrom`, the encoders, `from_random`). The \
             `generic` arm emits only the shape-independent surface, so this \
             spelling is the same payload with strictly less API. `generic` is \
             for an inner type that is not `[u8; N]`."
        ));
    };
}

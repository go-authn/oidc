# Changelog

## v0.13.1

Follow-up to the v0.13.0 security review; no accepted token becomes refused
except one with `"b64":false` and no `crit`.

- Refusals that repeat text from the token (a header name, a `crit` entry,
  `alg`, `typ`, `kid`, the issuer, the audiences; at most four crit names or
  audiences are listed, the rest counted) cut it to 64 bytes and say how long it was: a 53 KB token gave
  a 160 KB error.
- `"b64":false` is refused even without `crit` (RFC 7797 6 requires it there;
  the unencoded payload is not implemented).
- The claim-name comment cites RFC 7519 10.1.1 for case sensitivity.
- `FuzzHeader` also rejects C1 controls, U+2028/2029 and bidi controls in a
  refusal, and bounds its size.

## v0.13.0

More refusals (found by the security reviews of v0.12.0 and authnd v0.26.1).
Tokens that were accepted before are refused, hence a MINOR.

- A JOSE header with a `crit` member is refused (RFC 7515 4.1.11: a recipient
  that does not understand a listed extension MUST treat the JWS as invalid;
  this package implements none, RFC 7797 `b64` included). The message says
  which way it is wrong: an empty list, not an array, an entry that is not a
  non-empty string, a repeated name, a name the specification itself defines,
  or an extension this verifier does not understand.
- A payload with a duplicate claim name is refused by `Verify`, and
  `PeekIssuer` reports false (RFC 7519 4: names MUST be unique; a parser
  rejects or keeps the last, `encoding/json` kept the last, so a gateway that
  kept the first read a different `aud`). Names are compared after unescaping;
  case is significant for claims, so `iss` and `ISS` stay two claims. A payload
  that is not one JSON object, or has data after it, is refused too.
- `Verify` no longer trims whitespace around the token (RFC 7515 5.2: the
  parts are base64url, whose alphabet has none). A caller that reads the token
  from a header trims it itself. This is a behaviour change.
- New fuzz target `FuzzClaimNames` (in the CI smoke matrix); `FuzzHeader` now
  also asserts no `crit` member passes; corpus entries for each case.

## v0.12.1

Documentation and tests only; no behaviour change.

- Corrects the v0.11.0 note below on RFC 6761. Section 6.3 of RFC 6761 only
  says an application MAY recognize `localhost` names as loopback; it does not
  say a resolver returns a non-loopback address for them. Refusing the name is
  a stricter choice that follows RFC 8252 section 8.3, which asks for the IP
  literal (`127.0.0.1`, `[::1]`) instead of `localhost`.
- README, `doc.go` and the `Config.Client` comment now state the rule as it is:
  only an IP literal is loopback (`localhost` and `.localhost` names are
  refused), and a redirect from https to http is refused even to loopback.
- New tests of the two v0.11.0 refusals in this module: a `localhost` or
  `*.localhost` http URL as issuer or `JWKSURL`, and an https to http redirect
  to `127.0.0.1` on the key-set client.

## v0.12.0

Stricter JWT parsing (found by the security review of authnd). Tokens that were
accepted before are refused, hence a MINOR.

- A JOSE header with a duplicate member name, or one that spells a registered
  Header Parameter name (`alg`, `kid`, `typ`, `jku`, `jwk`, `x5u`, `x5c`,
  `x5t`, `x5t#S256`, `cty`, `crit`, `enc`, `zip`, `b64`, `epk`, `apu`, `apv`,
  `iv`, `tag`, `p2s`, `p2c`) in another case (`TYP`, `Kid`), is refused before
  the signature is checked (RFC 7515 4: names MUST be unique). `encoding/json`
  kept the last duplicate and folded case, so `{"typ":"JWT","TYP":"at+jwt"}`
  satisfied `Config.Type`. Names are compared after unescaping; nested objects
  (a `jwk`) are not examined; an unregistered name is held to uniqueness only.
  Trailing data after the header object is refused as well.
- A `null` NumericDate is refused. `{"nbf":null}` was read as epoch 0 and so
  ACCEPTED (a token valid since 1970); `iat: null` read as 1970; `exp: null`
  was refused only because 1970 is past. `Token.Expiry`, `NotBefore` and
  `IssuedAt` now report false for it.
- A NumericDate outside years 1 to 9999 (-62135596800 to 253402300799
  seconds, inclusive: what `time.Time` holds) is refused instead of clamped.
  `exp: 1e308` used to read as year 9999, a token that never expires.
- `Verify` refuses a token whose `exp` or `iat` is present but not a valid
  NumericDate (message: "is not a date"), as it already did for `nbf`; an
  absent `iat` or `nbf` is still fine.
- New fuzz target `FuzzHeader` (in the CI smoke matrix) and corpus entries for
  the cases above.

## v0.11.0

- Requires `go-authn/harden` v0.4.0 (was v0.1.0). The redirect rule that
  guards discovery and key-set fetches is now stricter: the name `localhost`
  (and `.localhost` names) is no longer treated as loopback, because RFC 8252
  section 8.3 advises against it and RFC 6761 section 6.3 lets a resolver
  return a non-loopback address for it; only an IP literal (`127.0.0.1`,
  `[::1]`) is loopback. A redirect from https to http is refused, even to a
  loopback address. An issuer or key-set URL that relied on a `localhost`
  name over http must now use `127.0.0.1` or `[::1]`.

## v0.10.1

- A caller's `Config.Client` is now held to the same redirect rule as the
  default client, at every hop: a redirect to anything but https or loopback
  (and a chain of more than ten) is refused before the request is made. Until
  now only the LAST url was checked, after the fetch, so an https -> http ->
  https chain passed it while the cleartext hop chose the key set or the
  discovery document (found by the security review of go-authn/rp#27). The
  client is copied, not modified, and its own `CheckRedirect` still runs after
  ours. A client whose policy allowed more than ten hops is now stopped at ten. The Verifier keeps the copy made in `New`, so a later
  change to the caller's client no longer reaches key refreshes.

## v0.10.0

Follow-ups of the security audit 2026-12-04 (v0.9.0).

- `Verify` refuses a token longer than `MaxTokenBytes` (64 KiB) before decoding
  it (also for a token that arrives with an already-ended context: it is
  refused before the first key). Breaking for a token above 64 KiB, which
  common servers' header limits (8 to 16 KiB) never let through. A multi-issuer
  `Set` still reads at most `MaxTokenSize` (16 KiB).
- `Verify` checks the caller's context between candidate keys, so a caller that
  gave up does not pay for the rest of a token tried against every key.
- The shared key-set fetch has its own 30 s deadline. It is detached from the
  caller's context on purpose (one caller giving up must not fail the others),
  so a `Config.Client` with no `Timeout` and a JWKS endpoint that never answers
  held the shared slot for ever and every later refresh waited on it: after a
  key rotation, tokens signed with the new key were refused until restart. This
  was already so in every earlier release for a caller's own `Client`; the
  default client (30 s) was not affected. Set a `Timeout` on your own `Client`
  or rely on the new deadline. A `Client.Timeout` above 30 s is now cut at 30 s
  for refreshes (not for the first fetch in `New`), and the error then matches
  `context.DeadlineExceeded` though the caller's context is alive. A custom
  `RoundTripper` that ignores the request context is not helped.

## v0.9.0

Security audit 2026-12-04.

- An RSA key whose modulus exceeds `MaxRSAModulusBits` (8192) is refused when
  the key set is loaded. There was no ceiling: the 1 MiB key-set cap holds
  several Mbit of modulus, and one `Verify` against a 1,048,576-bit key took
  18.9 s in `crypto/rsa` (the caller's context cannot interrupt it). Same class
  as GHSA-mgcc-cww5-fp2q (go-jose, ceiling 4096). Breaking for an issuer
  publishing an RSA key above 8192 bits.
- A key set of more than `MaxKeys` (64) keys is refused at load. A token with no
  `kid` is tried against every key, and ~750 RSA-8192 or ~4800 P-521 keys fit in
  1 MiB (1 to 5 s per forged token). Breaking for an issuer publishing more.
- Not fixed here, filed for follow-up in this PR's description: `Verify`
  ignores its context while checking signatures, and a one-verifier set applies
  no token-size bound.

## v0.8.1

- The https-or-loopback rule and the redirect policy now come from
  `github.com/go-authn/harden/redirect` (closes #26), shared with rp, awscred,
  saml and wireguard. Stricter than before: an `https:///x` URL with no host is
  refused; `LOCALHOST` and `localhost.` are loopback; an IPv6 zone is not; the
  error names the scheme and host, no longer the whole URL (it may carry a
  secret). `.localhost` with an empty label is no longer loopback.

## v0.8.0

Security audit 2026-11-21.

- ES256, ES384 and ES512 verify only with a key on P-256, P-384 and P-521
  respectively (RFC 7518 §3.4). Before, ES256 verified with a P-384 or P-521
  key if the signature had that curve's length. Breaking for a deployment
  whose issuer signs with a key on the wrong curve for its `alg`.
- A JWK's `alg` is honoured (RFC 7517 §4.4): a key published for RS256 no
  longer verifies an RS512 or PS256 token. A key with no `alg` is unchanged.
  Breaking for an issuer that publishes a wrong `alg`.
- `PeekIssuer` reads the claim `iss` exactly. `encoding/json` folds case, so a
  payload `{"ISS": ...}` used to route the token to another issuer's verifier
  (still refused there, but routed).

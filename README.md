# oidc

[![Go Reference](https://pkg.go.dev/badge/github.com/go-authn/oidc.svg)](https://pkg.go.dev/github.com/go-authn/oidc)
[![License](https://img.shields.io/badge/license-BSD--3--Clause-0A6E96?style=flat-square)](LICENSE)
[![CI](https://github.com/go-authn/oidc/actions/workflows/ci.yml/badge.svg)](https://github.com/go-authn/oidc/actions/workflows/ci.yml)

**Verify an OpenID Connect token into an identity.** Discovery, JWKS, and the
refusals that matter. Pure Go, `CGO_ENABLED=0`, **no dependencies**.

```go
v, err := oidc.New(ctx, oidc.Config{
    Issuer:   "https://login.example.org",
    Audience: "fileshare",
})

tok, err := v.Verify(ctx, raw)          // from an Authorization: Bearer header
fmt.Println(tok.Subject(), tok.Username(), tok.Groups())
```

A token is a signed statement by somebody else about who is asking. Almost all
of the work is refusing the ones that are not, so the refusals **are** the
package.

The rest of `Config` is optional: `JWKSURL` skips discovery, for a provider that
does not publish `/.well-known/openid-configuration`; `UsernameClaim` and
`GroupsClaim` (default `groups`) say which claims name the person and their
groups; `ClockSkew` (default one minute) and `MinRefresh` (default one minute)
bound clock drift and key-set refetches; `Client` is the HTTP client for
discovery and the key set, for a proxy, a private CA or a timeout of its own.

A `Token` reads `Subject`, `Issuer`, `Audience`, `Email`, `EmailVerified`,
`Username`, `Groups`, `Expiry`, `NotBefore` and `IssuedAt`; `Claim(name, &v)`
decodes any other claim and `Has(name)` says whether it is there.

## What it accepts

Ten signature algorithms, as an **allowlist** — a token whose `alg` is not one
of these is refused before any key is fetched:

| family | algorithms |
|---|---|
| RSASSA-PKCS1-v1_5 | `RS256` `RS384` `RS512` |
| RSASSA-PSS | `PS256` `PS384` `PS512` |
| ECDSA | `ES256` `ES384` `ES512` |
| EdDSA (Ed25519) | `EdDSA` |

An allowlist rather than a list of things to reject, because the two fail
differently: a denylist is only as complete as the taxonomy it was written
from, and the algorithm it has never heard of is the one it lets through.
`alg: none` and the HMAC family are refused by *not being here*, which is a
stronger statement than a rule naming them — and the table below says why each
would be wrong.

## What it refuses

| | why |
|---|---|
| `alg: none` | a token that says it is unsigned is not a token; it is a JSON object somebody typed |
| **HMAC** against a public key | `HS256` takes a shared *secret*, and a verifier that uses the issuer's **public** key as that secret accepts a token anybody can mint. The oldest JWT attack there is |
| an issuer that merely **starts with** the right one | `https://login.example.org.evil.test` starts with the right string |
| a missing or wrong **audience** | a token minted for another service is a valid token; it is simply not addressed to this one |
| a token with **no expiry** | that is not a token, it is a password somebody can copy once |
| an **issuer** or a **key set over cleartext HTTP** | the JWKS decides every signature, and discovery at the issuer says where the JWKS is; over a link somebody can rewrite, so does everything else. Refused by `New`, at every redirect too (since v0.2.4: a redirect from https to http was followed). A loopback IP literal (`127.0.0.1`, `[::1]`) is exempt — there is no link; the name `localhost` and `*.localhost` names are refused, and so is a redirect from https to http, even to loopback |
| an RSA key **under 2048 bits**, an EC point **not on the curve** | a short key is not a small inconvenience: it is a signature somebody else can produce. The size is counted in BITS, and `n` and `e` must be in their shortest form (RFC 7518 §2): before v0.2.2 a 1024-bit modulus padded with zero octets passed as 2048 bits |
| an RSA key **above 8192 bits** (`MaxRSAModulusBits`) | the key-set cap (1 MiB) holds a ~6 Mbit modulus and `crypto/rsa` needs seconds to minutes to prepare one, uninterruptibly (18.9 s for 1 Mbit, audit 2026-12-04); refused at load, so every caller is bounded. RFC 7518 §3.3 sets a floor only; go-jose's ceiling is 4096 |
| a key set of **more than 64 keys** (`MaxKeys`) | a token without a `kid` is tried against every key, so the count multiplies the cost of one forged token; providers publish a handful. The whole set is refused at load |
| a token **above 64 KiB** (`MaxTokenBytes`) | decoding and one signature check per candidate key cost in proportion to its size; refused before it is decoded. Servers cap a header near 8 to 16 KiB; a multi-issuer `Set` reads at most 16 KiB |
| a **key-set fetch that never ends** | the fetch is shared and detached from the caller's context, so it has its own 30 s deadline, whatever the `Client`'s timeout (a caller's `Client` with none used to hold the refresh for ever) |
| an RSA key whose **exponent** is 0, 1, even, or past 2³¹−1 | `e = 1` makes every message its own signature; RFC 8017 §3.1 wants an odd `e ≥ 3`. Before v0.4.2 `e = 0` was read as a key (found by `FuzzJWK`) |
| an **`nbf` in the far future** or one that is not a date | before v0.4.2 an `nbf` past the int64 range (`1e19`) wrapped to a date in the far past and a token not valid yet was accepted, and an `nbf` that was not a number was ignored (found by `FuzzClaims`). Dates were then held to years 1–9999 by clamping; since v0.12.0 a NumericDate (`exp`, `nbf`, `iat`) that is `null`, not a number, or outside years 1–9999 (-62135596800 to 253402300799 seconds, inclusive) is **refused**, not clamped (`exp: 1e308` used to read as year 9999, `nbf: null` as 1970) |
| a **header with a duplicate name or a case variant** | since v0.12.0 a JOSE header whose top-level names are not unique (RFC 7515 4), or that spells a registered name (`alg`, `kid`, `typ`, `jku`, `jwk`, `x5u`, `x5c`, `x5t`, `x5t#S256`, `cty`, `crit`, `enc`, `zip`, `b64`, ...) in another case (`TYP`), is refused before the signature is looked at. `encoding/json` kept the last duplicate and folded case, so `{"typ":"JWT","TYP":"at+jwt"}` read as `at+jwt` |
| a header with a **`crit`** member | since v0.13.0, whatever it holds (RFC 7515 §4.1.11: a recipient that does not understand a listed extension MUST treat the JWS as invalid; this package implements none, RFC 7797 `b64` included). The message says whether the list is empty, not an array, holds a bad or repeated entry, or names an extension |
| a payload with a **duplicate claim name** | since v0.13.0, `Verify` refuses it and `PeekIssuer` reports false (RFC 7519 §4: names MUST be unique; `encoding/json` kept the last, so a gateway that kept the first read another `aud`). Compared after unescaping; `iss` and `ISS` are two claims. A payload that is not one JSON object, or has data after it, is refused too |
| a token **wrapped in whitespace** | since v0.13.0, `Verify` does not trim (RFC 7515 §5.2: the parts are base64url, which has no whitespace). Trim what you read from a header yourself, and allow RFC 6750 §2.1's several spaces after `Bearer` |
| a key published for **encryption** (`use: enc`) | a key set legitimately holds both, and only one of them checks signatures |
| with `Config.Type` set, a token of **another type** | an ID token is not an access token, even when its audience matches the one a resource server is configured with: RFC 9068 §4 requires a resource server to check `typ: at+jwt`. `Type` compares the header's `typ` without case, with `application/` optional (RFC 7515 §4.1.9), and also serves for anything else an issuer signs as a JWT. Unset, it takes no `typ`, `JWT` or `at+jwt` (since v0.4.0) |

A token verifies as one string: each part must be base64url in its canonical
spelling, with nothing else inside (since v0.2.4; a newline or flipped trailing
bits used to give other strings that verified). ECDSA's `s` and `n − s` both
verify, as the algorithm allows, and refusing the second would refuse half of
all honest tokens. So a denylist or a replay cache keys on `jti` or `sub`,
**never on the token as sent**.

`Verify`'s error says **which** check refused the token. That detail is for the
server's own log, and this package logs nothing itself: the server answers the
client with **one** refusal, whatever the check — a client that sent a token it
should not have is not owed an explanation of which check caught it.

## Keys rotate, and an unknown key is not a way to hammer the issuer

A signature that nothing held can verify is worth **one** refetch per
`MinRefresh` (a minute by default). That covers both a new `kid` and — the
inadvisable thing several providers do — the **same `kid` with a new key**. A
verifier that only refetched on an unknown `kid` would refuse every token from
the moment of the roll until it was restarted.

The bound is on **attempts**, not successes, and it holds for requests that
arrive together:

- tokens that need the key set while a fetch is under way **wait for that
  fetch** instead of starting their own — two hundred at once are one request
  to the issuer;
- a fetch that **fails** still counts. While the issuer's key set is down, it
  is asked once per `MinRefresh`, not once per forged token.

Before v0.2.0 neither held: concurrent tokens each fetched, and a failing key
set was asked again for every token.

## Which name `Username()` gives

By default `preferred_username`, then `email` **only when `email_verified` is
`true`**, then `sub`. An email the issuer did not verify is a string the person
typed (OIDC Core §5.1); taking it as a name would admit a correctly signed
token under somebody else's address. `sub` with `iss` is the only identifier
the issuer promises is stable (OIDC Core §5.7), and the fallback ends there.

A configured `UsernameClaim` is read as named, with no fallback and no
`email_verified` check.

**Changed in v0.2.0**: earlier versions fell back to `email` whether or not it
was verified. A deployment that relied on that, with an issuer that does not
send `email_verified`, now gets `sub` instead — and should name the claim it
means.

## Several issuers, and only some institutions (v0.5.0)

`oidc.NewSet(v1, v2, ...)` verifies tokens from several issuers, each with its
own audience and key set. A token is routed by its **unverified** `iss` to the one
verifier configured for exactly that issuer, and verified there (signature,
exact `iss`, audience, times). The peek only chooses a key set; a forged token
fails the verification that follows. An unknown `iss` is `ErrUnknownIssuer` and
costs **no network access**; no other issuer's key set is ever tried; two
verifiers for one issuer are refused; a token over `MaxTokenSize` (16 KiB) is
refused before decoding. With one verifier the token goes straight to it: no peek,
no extra allocation.

Behind a federation proxy (eduGAIN through MyAccessID, eduTEAMS, Renater, a
Keycloak broker), `oidc.Accept{Claim, Values}` and `oidc.Check(accepts, tok)`
refuse a token unless its claim holds one of the institutions you serve. All
accepts must hold; any value of a multi-valued claim matches; a claim that is
absent or not a string (or a list of strings) holds nothing. The case rule comes
from the claim's schema: `schac_home_organization` (SCHAC 1.6.0, a domain name,
`caseIgnoreMatch`), `eduperson_scoped_affiliation` (eduPerson schema,
`caseIgnoreMatch`) and `voperson_external_affiliation` (a scoped affiliation,
AARC-G025) are compared without case; every other claim exactly. Only ASCII
letters are folded: Unicode lower-casing maps the Kelvin sign U+212A to `k`.
The claim has to be in the token that is verified: MyAccessID, for instance,
releases `schac_home_organization` in userinfo, not in the ID token.

## Scoped names, and whose scope it is (v0.6.0)

An account is relative to an institution: behind a federation proxy one issuer
vouches for people of many. `oidc.ScopedName(name, allowed, defaultScope)` turns a
name into `local@scope`, ASCII-lower-cased (eduPersonPrincipalName is
`caseIgnoreMatch` in the eduPerson schema, and single-valued), and **checks the
scope** against what this issuer may assert (its own domains, or the institutions
of the federation it serves), as Shibboleth checks a scope: another scope is
`ErrScopeNotAllowed`, a name with none and no default is `ErrNoScope`. A name
without `@` takes `defaultScope` (an institution whose accounts predate scoped
names), which must be allowed too. `Token.ScopedUsername` does it on the token's
username: set `UsernameClaim` to `eduperson_principal_name` (AARC-G056 name) or
`voperson_id`. The name is exactly one `local@scope`: a name with more than one `@` is
`ErrBadName` (a consumer that splits at the first `@` would read another scope
than one that splits at the last). Only ASCII letters are folded, and a service
that compares or stores these names must fold the same way:
`oidc.ASCIILower(name)` and `oidc.EqualASCIIFold(a, b)` are that one fold.
`strings.ToLower` and `strings.EqualFold` fold Unicode, which equates the Kelvin
sign U+212A with "k": `Kate` (Kelvin) and `kate` are two accounts at an issuer
and one to a consumer that folds Unicode.

## What it is not

There is no login flow here: no redirect, no code exchange, no client secret,
no cookies. This is the **resource-server** half — something arrives with a
token, and this says who that is. The half that gets people a token belongs to
whatever is talking to them, and putting both in one package makes the security
question twice as large for everybody who needed one of them.

## Verified against tokens this repository did not sign

- **pyjwt** signs every token in the test suite. A token this repository both
  minted and verified would prove only that its two halves agree with each
  other — and one person wrote both.
- The **HMAC-confusion** token is forged by hand in the test, because pyjwt
  *refuses to produce it*: "the specified key is an asymmetric key … and should
  not be used as an HMAC secret". An independent implementation agreeing that
  the shape is an attack rather than a use is worth writing down.
- **Committed vectors** — `testdata/fixed.json`, signed once by pyjwt with a
  fixed key — mean the architecture lanes verify real signatures too, including
  **s390x**, where a byte-order mistake in the JWKS arithmetic would show. The
  clock is fixed there, because a committed token expires.
- The three refusals that would be catastrophic if they quietly stopped working
  were **sabotage-checked**: accepting HMAC, comparing the issuer by prefix, and
  skipping the audience check each make a test say *the token was ACCEPTED*.
- **Fuzzed** where the parsing lives: `FuzzDecode` (base64url has one
  spelling), `FuzzSplit` (the signing input is the parts as sent),
  `FuzzClaims` (dates never wrap), `FuzzJWK` and `FuzzKeySet` (a key that
  parses is a safe one). Seeds are the committed vectors and the refusals
  above; CI runs each for a minute on every pull request.

## Licence

BSD-3-Clause.

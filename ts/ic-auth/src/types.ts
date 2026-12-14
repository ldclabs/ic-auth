import { Principal } from '@icp-sdk/core/principal'

/**
 * The kinds of requests a {@link Delegation} permits.
 *
 * - `queries`: Only query calls and `read_state` requests are permitted.
 * - `all`: All request types are permitted.
 */
export type DelegationPermissions = 'queries' | 'all'

/** Full-name delegation record. */
export interface Delegation {
  /** Delegated-to DER public key. */
  pubkey: Uint8Array
  /** Expiration timestamp in nanoseconds since the Unix epoch. */
  expiration: bigint
  /** Optional canister targets for this delegation. */
  targets?: Principal[]
  /** Optional kinds of requests this delegation permits. */
  permissions?: DelegationPermissions
}

/** Compact delegation form used by IC-Auth CBOR/JSON payloads. */
export interface DelegationCompact {
  p: Uint8Array // pubkey
  e: bigint | number // expiration; CBOR decodes safe integers as numbers
  t?: Uint8Array[] // targets, encoded as CBOR byte strings
  perm?: DelegationPermissions // permissions
}

/** Full-name signed delegation record. */
export interface SignedDelegation {
  /** Delegation payload that was signed. */
  delegation: Delegation
  /** Signature over the delegation message. */
  signature: Uint8Array
}

/** Compact signed delegation form used by IC-Auth CBOR/JSON payloads. */
export interface SignedDelegationCompact {
  d: DelegationCompact // delegation
  s: Uint8Array // signature
}

/** Full-name deep-link sign-in request payload. */
export interface DeepLinkSignInRequest {
  /** Session public key that should receive the returned delegation. */
  session_pubkey: Uint8Array
  /** Maximum session lifetime in milliseconds. */
  max_time_to_live: bigint
}

/** Compact deep-link sign-in request payload. */
export interface DeepLinkSignInRequestCompact {
  s: Uint8Array // session_pubkey
  m: bigint | number // max_time_to_live; CBOR decodes safe integers as numbers
}

/** Full-name deep-link sign-in response payload. */
export interface DeepLinkSignInResponse {
  /** User public key at the head of the delegation chain. */
  user_pubkey: Uint8Array
  /** Delegations that authorize the requested session key. */
  delegations: SignedDelegation[]
  /** Authentication method reported by the signer, such as `passkey`. */
  authn_method: string
  /** Origin associated with the authentication request. */
  origin: string
}

/** Compact deep-link sign-in response payload. */
export interface DeepLinkSignInResponseCompact {
  u: Uint8Array // user_pubkey
  d: SignedDelegationCompact[] // delegations
  a: string // authn_method
  o: string // origin
}

/**
 * Full-name signed envelope.
 *
 * This is the TypeScript counterpart of Rust `SignedEnvelopeFull`. Compact
 * payloads use `SignedEnvelopeCompact`.
 */
export interface SignedEnvelope {
  /** DER public key for the identity at the head of the envelope. */
  pubkey: Uint8Array
  /** Signature over `digest` or over the externally supplied digest. */
  signature: Uint8Array
  /** Optional signed digest. */
  digest?: Uint8Array
  /** Optional full-name delegation chain. */
  delegation?: SignedDelegation[]
}

/** Legacy full-name envelope using `public_key` instead of `pubkey`. */
export interface LegacySignedEnvelope {
  public_key: Uint8Array
  signature: Uint8Array
  digest?: Uint8Array
  delegation?: Array<SignedDelegation | SignedDelegationCompact>
}

/** Compact signed envelope form used by deterministic CBOR signing. */
export interface SignedEnvelopeCompact {
  p: Uint8Array // pubkey | public_key
  s: Uint8Array // signature
  h?: Uint8Array // digest
  d?: SignedDelegationCompact[] // delegation
}

function mapIfChanged<T, U>(items: readonly T[], fn: (item: T) => U): U[] {
  let out: U[] | undefined
  for (let i = 0; i < items.length; i++) {
    const next = fn(items[i])
    if (out) {
      out[i] = next
    } else if ((next as unknown) !== (items[i] as unknown)) {
      out = items.slice(0, i) as unknown as U[]
      out[i] = next
    }
  }
  return out ?? (items as unknown as U[])
}

function isUint8Array(value: unknown): value is Uint8Array {
  return (
    value instanceof Uint8Array ||
    (ArrayBuffer.isView(value) &&
      Object.prototype.toString.call(value) === '[object Uint8Array]')
  )
}

function toPrincipal(target: Principal | Uint8Array): Principal {
  return isUint8Array(target) ? Principal.fromUint8Array(target) : target
}

function toTargetBytes(target: Principal | Uint8Array): Uint8Array {
  return isUint8Array(target) ? target : target.toUint8Array()
}

/** Converts either full or compact delegation data into full-name form. */
export function toDelegation(obj: Delegation | DelegationCompact): Delegation {
  if ('pubkey' in obj && 'expiration' in obj) {
    const expiration = BigInt(obj.expiration)
    const targets = obj.targets && mapIfChanged(obj.targets, toPrincipal)
    if (expiration === obj.expiration && targets === obj.targets) {
      return obj
    }
    return {
      pubkey: obj.pubkey,
      expiration,
      ...(targets && { targets }),
      ...(obj.permissions && { permissions: obj.permissions })
    }
  }

  return {
    pubkey: obj.p,
    expiration: BigInt(obj.e),
    ...(obj.t && { targets: obj.t.map(toPrincipal) }),
    ...(obj.perm && { permissions: obj.perm })
  }
}

/** Converts either full or compact delegation data into compact form. */
export function toDelegationCompact(
  obj: Delegation | DelegationCompact
): DelegationCompact {
  if ('p' in obj && 'e' in obj) {
    const t = obj.t && mapIfChanged(obj.t, toTargetBytes)
    if (t === obj.t) {
      return obj
    }
    return {
      p: obj.p,
      e: obj.e,
      ...(t && { t }),
      ...(obj.perm && { perm: obj.perm })
    }
  }

  return {
    p: obj.pubkey,
    e: obj.expiration,
    ...(obj.targets && { t: obj.targets.map(toTargetBytes) }),
    ...(obj.permissions && { perm: obj.permissions })
  }
}

/** Converts either full or compact signed delegation data into full-name form. */
export function toSignedDelegation(
  obj: SignedDelegation | SignedDelegationCompact
): SignedDelegation {
  if ('delegation' in obj && 'signature' in obj) {
    const delegation = toDelegation(obj.delegation)
    return delegation === obj.delegation
      ? obj
      : { delegation, signature: obj.signature }
  }

  return { delegation: toDelegation(obj.d), signature: obj.s }
}

/** Converts either full or compact signed delegation data into compact form. */
export function toSignedDelegationCompact(
  obj: SignedDelegation | SignedDelegationCompact
): SignedDelegationCompact {
  if ('d' in obj && 's' in obj) {
    const d = toDelegationCompact(obj.d)
    return d === obj.d ? obj : { d, s: obj.s }
  }

  return { d: toDelegationCompact(obj.delegation), s: obj.signature }
}

/** Converts either full or compact sign-in request data into full-name form. */
export function toDeepLinkSignInRequest(
  obj: DeepLinkSignInRequest | DeepLinkSignInRequestCompact
): DeepLinkSignInRequest {
  if ('session_pubkey' in obj && 'max_time_to_live' in obj) {
    const ttl = BigInt(obj.max_time_to_live)
    return ttl === obj.max_time_to_live
      ? obj
      : { session_pubkey: obj.session_pubkey, max_time_to_live: ttl }
  }

  return { session_pubkey: obj.s, max_time_to_live: BigInt(obj.m) }
}

/** Converts either full or compact sign-in request data into compact form. */
export function toDeepLinkSignInRequestCompact(
  obj: DeepLinkSignInRequest | DeepLinkSignInRequestCompact
): DeepLinkSignInRequestCompact {
  if ('s' in obj && 'm' in obj) {
    return obj
  }

  return { s: obj.session_pubkey, m: obj.max_time_to_live }
}

/** Converts either full or compact sign-in response data into full-name form. */
export function toDeepLinkSignInResponse(
  obj: DeepLinkSignInResponse | DeepLinkSignInResponseCompact
): DeepLinkSignInResponse {
  if ('user_pubkey' in obj && 'delegations' in obj) {
    const delegations = mapIfChanged(obj.delegations, toSignedDelegation)
    return delegations === obj.delegations ? obj : { ...obj, delegations }
  }

  return {
    user_pubkey: obj.u,
    delegations: obj.d.map(toSignedDelegation),
    authn_method: obj.a,
    origin: obj.o
  }
}

/** Converts either full or compact sign-in response data into compact form. */
export function toDeepLinkSignInResponseCompact(
  obj: DeepLinkSignInResponse | DeepLinkSignInResponseCompact
): DeepLinkSignInResponseCompact {
  if ('u' in obj && 'd' in obj) {
    const d = mapIfChanged(obj.d, toSignedDelegationCompact)
    return d === obj.d ? obj : { ...obj, d }
  }

  return {
    u: obj.user_pubkey,
    d: obj.delegations.map(toSignedDelegationCompact),
    a: obj.authn_method,
    o: obj.origin
  }
}

/**
 * Converts compact, full-name, or legacy `public_key` envelope data into
 * full-name form.
 */
export function toSignedEnvelope(
  obj: SignedEnvelope | SignedEnvelopeCompact | LegacySignedEnvelope
): SignedEnvelope {
  if ('pubkey' in obj && 'signature' in obj) {
    const delegation =
      obj.delegation && mapIfChanged(obj.delegation, toSignedDelegation)
    return delegation === obj.delegation ? obj : { ...obj, delegation }
  }

  if ('public_key' in obj && 'signature' in obj) {
    return {
      pubkey: obj.public_key,
      signature: obj.signature,
      ...(obj.digest && { digest: obj.digest }),
      ...(obj.delegation && {
        delegation: obj.delegation.map(toSignedDelegation)
      })
    }
  }

  return {
    pubkey: obj.p,
    signature: obj.s,
    ...(obj.h && { digest: obj.h }),
    ...(obj.d && { delegation: obj.d.map(toSignedDelegation) })
  }
}

/** Converts full-name or compact envelope data into compact form. */
export function toSignedEnvelopeCompact(
  obj: SignedEnvelope | SignedEnvelopeCompact | LegacySignedEnvelope
): SignedEnvelopeCompact {
  if ('p' in obj && 's' in obj) {
    const d = obj.d && mapIfChanged(obj.d, toSignedDelegationCompact)
    return d === obj.d ? obj : { ...obj, d }
  }

  return {
    p: 'pubkey' in obj ? obj.pubkey : obj.public_key,
    s: obj.signature,
    ...(obj.digest && { h: obj.digest }),
    ...(obj.delegation && {
      d: obj.delegation.map(toSignedDelegationCompact)
    })
  }
}

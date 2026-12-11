# Signing as a registered organization controller

Choose the signing path when you configure the BFF for an existing controller.
Both paths preserve the controller identity and the registered signing key.

| Key custody | What the BFF uses |
| --- | --- |
| Managed server wallet | Reopen the account's existing protected profile using its PIN or authorized unlock flow. Use the wallet's registered key for the requested signing purpose. |
| External KMS or HSM | Reference the existing key version and use its signing operation. The private key stays with the signing service. |

## Use the controller identity from registration

Prefer the exact actor DID from the controller's registered profile. If the
profile stores the inputs instead, derive it using the registered tenant DID,
contact kind, verified contact from registration and registered role. For a
registration with the `RESPRSN` controller role and a verified email:

```ts
import { buildOrganizationEmployeeDidWeb } from 'antifraud-data-utils-ts/organization-identity';

const registeredControllerDid = buildOrganizationEmployeeDidWeb({
  organizationDidWeb: registeredTenantDid,
  contactKind: 'email',
  contact: verifiedControllerEmail,
  role: 'RESPRSN',
});
```

Use the DID for the tenant in the target environment and sector. The controller
actor DID has the employee and role components. Include a device component
only when an operation explicitly requires a device identity. Successful
derivation gives you an identifier. The receiving service verifies that the
registered identity and key are authorized for the operation.

## Sign a controller presentation with external custody

For a route that accepts a signed controller presentation as a Bearer, set the
JWT `iss` to the registered controller DID and use the registered public key's
`kid` and algorithm in the protected header. Use the route's presentation codec
to prepare the JWS signing input. Include any credentials, audience or
challenge required by that route.

1. Send the exact signing input to the configured KMS key version, or send its
   digest if that signing API expects a digest.
2. Convert the result to the signature encoding required by the JWS algorithm.
   For ES256K, the JWS signature uses the 64-byte `r || s` encoding. A signer that
   returns an ASN.1 DER ECDSA signature needs conversion before compaction.
3. Assemble the compact JWS using the original encoded header and payload and
   the base64url-encoded signature. Use the result as Bearer on that route.

The route must authorize the registered controller and verify the signature
against the registered public key. An OpenID Connect login token uses its
identity provider's issuer and audience. If the operation also uses encrypted
DIDComm, keep its registered sender and verified transport configuration.

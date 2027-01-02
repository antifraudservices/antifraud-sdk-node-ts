# Antifraud SDK Node

Node.js adapters for backend-for-frontend applications and services that use the neutral antifraud contracts.

## Status

Public implementation foundation. Version `0.2.4` provides controller
administration and evidence clients plus the Node HTTP adapter for the shared
credential-issuance controller. No production readiness is claimed yet.

## Responsibility

This package will implement Node.js transport and server-side adapters over [antifraud-sdk-core-ts](https://github.com/antifraudservices/antifraud-sdk-core-ts), including:

- trusted-verifier HTTP clients;
- index-provider HTTP clients;
- opaque transaction continuity;
- timeout, retry, cancellation, and error mapping;
- server-side credential retrieval;
- optional OpenID for Verifiable Credential Issuance client support when the provider exposes that protocol.
- authenticated identity-evidence and education-qualification gateway writes.
- authenticated organization-controller workspace reads and mutations.

It will not contain React components, product screens, ledger deployment code, provider signing keys, or tenant-specific configuration.

`readQuickBooksBillReview` reuses the enrolled accounting connector's
verified PDF and UBL disclosure reads, then maps the approved organization,
vendor, currency, payable account and item identifiers into a proposed
QuickBooks bill. It retains the exact invoice reference and manifest
version separately from QuickBooks numbering. Taxed invoices require a
destination tax mapping. The output is for accounting review before any
QuickBooks write.

## Browser, backend, and provider boundary

A browser starts a presentation through its application backend. The backend may protect transaction continuity and call a trusted verifier, but it does not turn presentation verification into credential issuance.

After verification, an authorized index provider performs authoritative readback and signs the requested credential. The backend receives a signed credential or reference according to the provider contract. It never receives the signing authority.

OpenID for Verifiable Presentations and the High Assurance Interoperability Profile cover wallet presentation. OpenID for Verifiable Credential Issuance, when used, covers issuance. Adapters must keep their endpoints, states, errors, and audit events separate.

### External authorization-code discovery

`validateCredentialAuthorizationCodeDiscovery(policy, metadata)` checks the
authorization-server and protected-resource metadata already retrieved by a
trusted backend. Configure the exact HTTPS authorization server issuer and
credential resource audience, the trusted JWKS URL, and the single scope
assigned to that credential. Use metadata from the configured authority and
resource. The adapter requires authorization code, S256 PKCE, a PAR endpoint, and
compatible ES256 DPoP with sender-constrained access tokens required by the
resource. This profile expects the authorization, token, and PAR
endpoints on the configured authorization-server origin and inside its
issuer path. The advertised JWKS URL must match the configured value.
[RFC 8414](https://www.rfc-editor.org/rfc/rfc8414) · [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449) · [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728)

SD-JWT VC configurations can opt in to holder proof algorithms through the
`holderProofAlgorithms` setting. It supports `ES256`, `ES384`, `Ed25519`,
`ML-DSA-44`, and `ML-DSA-65`. The issuer advertises and verifies the same
allowlist. The default and the ISO mdoc profile use `ES256`. The holder proof
settings are independent of the issuer signing key, DPoP policy, and the
algorithms supported by external wallets and verifiers.

`createCredentialAuthorizationCodeVerifier` validates RFC 9068 access tokens
against the pinned authorization server and its JWKS. It also checks the
requested issuance endpoint, scope, DPoP signature and sender binding. Supply
the public issuance URL from trusted routing configuration and a shared store
that atomically reserves proof references across issuer processes. The returned
access context contains only the identifiers and expiry needed to resolve the
current issuance grant. The issuer must resolve that grant before checking the
credential proof nonce and signing.

A hosted issuer integrating authorization code must still use the configured
authorization server for code exchange and client attestation. Its credential
resource server must verify the access token's exact issuer and resource
audience, the approved scope, the DPoP request and key binding, and
durable replay protection before authorizing issuance. The current
pre-authorized issuer runs independently with its existing grant and proof
validation.

`createOpenId4VciIssuer` accepts an optional `authorizationCode` profile.
Supply the trusted authorization server verifier settings, credential
configuration IDs with the same configured scope, and a `resolveCommand`
callback that reads current approval for the verified subject, client and
configuration. Configure the authorization server to reserve that credential
scope for the approved authorization-code flow. Use
`createTransactionalWalletOfferStore` or implement its
atomic external grant and nonce operation in the same issuer-wide nonce index.
The issuer verifies the holder's signed proof and its own `c_nonce`, then
consumes the external token and issuer nonce atomically before issuing.
Supply `authorizationCode.discovery` with the trusted metadata snapshots
to advertise the validated external server in credential issuer discovery.
Call `createAuthorizationCodeOffer(configurationId, issuerState?)` to obtain
a standard offer object for a configuration enabled on that server. A host
may publish the object by reference or launch it by value. An optional
issuer state is opaque and must be generated and tracked by the host. The
existing pre-authorized offer identifies the local server when both servers
are advertised. The hosted authorization server remains responsible for
processing authorization requests and issuing the code and access token.
[OpenID4VCI 1.0 credential offers](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html#name-credential-offer)


## Security boundary

This public repository contains reusable code only. Secrets, trust anchors, live endpoints, tenant identifiers, personal data, and environment manifests remain outside the package.

Opaque transaction identifiers may be retained only for the documented lifetime of the flow. Verifiable presentations and disclosed claims must not be written to logs or generic session storage.

## Workforce adapter boundary

Backend adapters load the employee assignment, current group membership, and
controller-managed group authorization from trusted server sources. A browser
must not submit those facts as authority. A separate subject or lawful
representative authorization is loaded only when the use case requires it.
There is no employee-specific Consent created for group membership.

Invitation acceptance and later department, group, suspension, or reactivation
changes are notified as Communication records. Adapters may transport those
notices, but a notification never grants a capability. Product backends remain
responsible for choosing the relevant group purpose and for enforcing any
domain-specific subject authorization.

For qualification evidence, a backend adapter resolves an awarding
organization through a trusted directory using legal identifier and
jurisdiction. It must preserve whether a proof was issued by the source or is
an employer's own attestation and must never promote browser-entered display
text into issuer authority.

## Neutral gateway client

`AntifraudGatewayClient` is the backend-for-frontend adapter for the current
identity-evidence and education-qualification routes. The application supplies
an opaque bearer credential through a server callback. The client never accepts
the authenticated employee, organization, group authorization, zone, channel,
or smart-contract name from browser input. The gateway derives those facts from
trusted server context.

`recordIdentityEvidence(...)` records subject identity, relationship, or
age-over evidence. `recordQualificationEvidence(...)` records an employer's
attestation about a qualification document and its content identifier. Neither
method turns an employer statement into an issuer credential.

`listClearingHouseInbox(...)` returns privacy-minimized addressed references.
`readClearingHouseEvidence(...)` then opens the confidential employer evidence
only through the authenticated issuer BFF, so the issuer can inspect the
canonical classification before deciding without putting it in the index or
ledger anchor.

Use `readControllerResource('employees', { email })` to search employees
or `readControllerResource('licences')` to read licence totals independently.
The gateway derives the organization from the bearer credential. Department,
group, invitation, membership, lifecycle and purge methods use the same
authority boundary. `readControllerWorkspace()` is retained for compatibility
with older gateways.

`createControllerPlace(...)` and `createControllerClientService(...)` preserve
the Schema.org-first organization structure. Separate publication methods mark
each record for the public catalog; they never publish merely because a record
exists. `readControllerServiceCatalog(...)` uses authenticated controller
authority, while `readPublicOrganizationServiceCatalog(...)` retrieves the
public graph. Sector, jurisdiction, publisher and access URL stay owned by the
gateway configuration. Scheduling and FHIR conversion are outside this SDK
surface.

`AuthoritativeCredentialProviderClient` implements only provider HTTP
transport. `createAuthoritativeCredentialIssuanceController(...)` composes it
with the runtime-neutral state and polling rules from `antifraud-sdk-core-ts`.
Canonical request validation and wire conversion remain owned by
`antifraud-data-utils-ts`; this package does not maintain a second copy.

## Credential and compliance verification clients

`verifyCredentialPresentation({request, presentation})` submits a signed holder
presentation to the gateway Clearing House. The request binds the exact resource,
jurisdiction, verification capability and fresh nonce. The gateway loads current
actor, holder keys, issuer trust, credential status and permissions from its
configured authority. The SDK returns only the request-bound verification receipt
and its explicit state provider (`memory` or `fabric`).

`verifyGaiaXPresentation({presentation})` submits the tenant presentation through
the gateway to its configured Gaia-X compliance engine. The gateway verifies the
engine signature, current trust, rules version, validity and exact credential
coverage. The SDK checks the returned Standard Compliance credential profile and
returns its original signed JWT plus a narrow metadata summary. It never returns
the submitted presentation or arbitrary engine fields in that summary. The SDK
uses the authenticated gateway as its verifier; decoding the response profile is
not a second signature verification or a compliance-engine implementation.

Both operations use HTTPS, reject redirects and discard remote error bodies.
An explicit `allowLocalTestEndpoint` option accepts loopback HTTP only with
`NODE_ENV=test`. This option does not disable signature or authorization checks.

`npm run test:gateway:local` requires `ANTIFRAUD_GATEWAY_TEST_MODULE` to identify a
compiled local gateway module using a `file:` URL. This separate gate runs the
high-level SDK through real local HTTP and cryptographic verification, including
replay, revoked-credential and policy denials. Its memory-state proof does not
represent a Fabric or production deployment.

## Service booking decisions

A BFF calls `decideServiceBooking({bookingReference, slotReference,
expectedRevision, action})` with the identifiers and revision last read from
the provider. The Gateway resolves the organization and the participant's
authorization from the authenticated session. A successful receipt contains
the committed booking reference, slot reference, revision and status. The
client rejects a receipt for a different booking, slot, revision or outcome.

An exact retry can return the same receipt. A
`GatewayProtectedRequestError` with status `409` means the BFF must refresh the
provider's booking before submitting a new decision. A revoked grant returns
`403`. The client uses the same protected HTTPS transport and explicit
loopback test profile as the other authenticated operations.

The local Gateway test exercises the signed request, receipt, retry,
revocation and committed slot state through real HTTP. It injects the synthetic
session authority and a memory repository.

## Node signing keys for synthetic examples

The explicit `antifraud-sdk-node-ts/examples/deterministic-signing-key` subpath
exports `deriveDeterministicEcJwkPair` for governed synthetic examples. It
preserves the established ES384/ES256K derivation bytes for an exact seed and
purpose. Deterministic seeds are not production entropy. This helper is not
exported from the package root and does not belong in browser Data contracts.

## DIDComm binary attachment transport

`createTrustedDocumentDeliveryController` transports governed files through
DIDComm `attachments[]`: bounded files use `data.base64`; protected files use
`data.links + data.hash`. The trusted server supplies sender, recipient and
service bindings plus the media allowlist and inline byte limit. Inline bytes
are hashed with SHA3-384 and checked against the canonical Schema.org
`MediaObject`; the released Core controller keeps replay idempotent and stores
only opaque continuity. PDF, spreadsheet, Word, image, video and other allowed
media types share this contract. No FHIR resource or `DocumentReference`
belongs in Antifraud.

Pass `checkoutReceiptContentId` with matching `checkoutReceipt` bytes from
the authenticated original source to deliver the separate sandbox payment
evidence. The two invoice originals are delivered first; all three content
identifiers are checked before sending. The issuer's invoice proof continues
to bind its declared invoice originals and manifest.
An accounting installation can use `readDisclosedCheckoutReceipt(pdfGrant,
ublGrant)` to retrieve the separate original with its own credential. The
Gateway checks both grants and the SDK checks the content identifier.

A trusted healthcare portal can use `readVerifiedIndexedInvoiceOriginal`
after resolving the authorized invoice version for the current subject.
Use `readVerifiedIndexedInvoiceRepresentations` on the selected index entry
to resolve the PDF and UBL identifiers under that same scoped credential.
Pass the index owner's scoped credential and the selected issuer,
invoice reference, signed manifest version and original identifier. The
reader checks the original's media type and bytes and rechecks the current
Gateway proof after fetching the file. The healthcare portal still
rechecks its own subject binding before responding. A downstream FHIR Invoice
projection can link to that evidence without repurposing its signature.
For a professional who has received an exact disclosure, use
`readVerifiedDisclosedInvoiceOriginal` with the professional's own scoped
credential, the expected grant, signed manifest version and file role.
It rechecks the same disclosure and proof before returning the original.

Both portals can compose `createVerifiedInvoicePdfRoute` for the download.
The browser sends a same-origin GET with one opaque `invoice` reference.
The host resolves the portal session and selected subject, then returns an
`indexed` or `disclosed` selection from its trusted records with a scoped
Gateway token. Resolve the same binding again before sending the private
attachment. This preserves the independent authority of the portal session
and the Antifraud index or disclosure throughout the download.
For a link from the FHIR projection, also include `version` with the exact
signed manifest content identifier. The host receives that pin on both
authorization checks and the route requires the selected version to match.
An old link can open only the original version under current authorization.

`deliverSignedInvoicePair` combines exact PDF and UBL delivery with the seller's
authorized Gateway issuance workflow. Configure the same approved invoice and
recipient in the delivery binding and the Gateway issuance resolver. The
worker waits for both delivery receipts before requesting the signing review
and checks the review against the expected issuer and both content identifiers.
Keep the exact detached proof in durable seller custody, keyed by the review
request, manifest version and enrolled key. Its retrieval and signing must
be atomic for concurrent workers. Use the same proof when registration
committed but its response was lost. The result contains delivery and proof
receipts. A payment provider receipt has its own reference and lifecycle.

## Encrypted invoice verification

Supply an `invoiceCommunication` adapter on `AntifraudGatewayClient` to use
the registered encrypted Gateway profile. The trusted adapter seals the
SDK's Communication batch and authenticates and decrypts the reply for the
current enrollment. It owns device and Gateway key selection. The SDK
binds the result to the exact thread, message, Communication and signed
manifest version.

The Antifraud portals use `serveRegisteredIndexedInvoiceRead` after their
same-origin and session checks. It exchanges the proof and pinned download
requests over registered Communications, rechecks the session before
replying and returns only a minimal public summary or the exact file.

The configured clinic invoice list requires `resolveInvoiceIndexSession(cookie)`
and `resolveInvoiceIndexCommunication(cookie)` on its server-owned authority.
The BFF uses that holder's registered custody to fetch the page and verify
each PDF by encrypted POST. The existing `resolveDocument` decision selects
which exact versions the portal may show. A candidate with unavailable proof
is omitted, and a withdrawn session or custody withholds the page.

For a registered index reader, omit the manifest version from
`readVerifiedIndexedInvoiceRepresentations(artifactId)` to discover the
current verified version over encrypted POST. Supply the returned version
when requesting original bytes.

Call `prepareIndexedInvoiceVerification(artifactId, manifestVersion)` to
retain a prepared request. Call `submit()` for acknowledgment and
`readReply()` for the protected result. Retrying either method on the same
prepared request preserves the exact submitted ciphertext.
`readVerifiedIndexedInvoiceRepresentations(artifactId, manifestVersion)`
offers the combined call.

The reusable PDF BFF can resolve this adapter through
`resolveInvoiceCommunication(cookie, selection)` for an authorized indexed
invoice. This profile uses encrypted POSTs to verify the proof before and
after the current protected PDF download. If the configured authority
cannot provide a transport for the session, the BFF withholds the PDF.

## Invoice settlement

`AntifraudGatewayClient.readInvoiceSettlement` reads the current balances and
settled receipt references for the exact invoice version selected by the host.
A server worker with the separate recording capability can call
`recordInvoiceSettlementReceipt` with an opaque provider receipt reference.
The Gateway reads the amount, currency, participants and status from the
authorized provider. Both operations send the signed manifest content
identifier as the `version` query parameter. Use a Gateway that supports
versioned settlement requests. The SDK checks the returned invoice version
and exact receipt before confirming the result to the caller.

CH and document portals can compose `createInvoiceSettlementRoute` with a
server-owned session and invoice resolver. The browser sends the invoice
reference and receives the private balance and receipt projection.
The host derives the exact authorized version and Gateway token and
rechecks them before releasing the response. The route serves GET only.

The configured document BFF requires `resolveSectionCommunication(cookie)`
for the current session and uses encrypted POST for section reads and
filing. It seals each section upload as an encrypted Communication.
It places the original in the top-level DIDComm attachments and checks
that the correlated filing receipt matches the exact uploaded version.
The original remains limited to 700 KiB. Enable registered section uploads
in the Gateway and configure its enrolled writer and custody before using
this BFF path.

The configured education booklet BFF requires
`resolveInvoiceCommunication(cookie)` on its mounted authority for lists,
packages and printable annexes. When constructing the route directly, supply
`resolveBookletCommunication` to `createEducationBookletRoute`. Resolve
custody from the authenticated holder session. The BFF submits and retrieves
the list through encrypted POST and returns only the correlated education
metadata. A configured resolver that cannot open custody causes the list
to fail closed. Enable `registeredAnnex` when the Gateway supports
`read-education-booklet-annex`. The BFF uses the same session resolver
for the printable selection and publishes the PDF only after checking the
complete file digest. Enable `registeredPackage` for a Gateway that
prepares the JSON package in its Vault. The SDK checks the same export
handle, ordered credential versions, expiry and full digest across its
bounded replies.

Personal and Professional portals can mount `createConfiguredEducationBookletHandler()`
for both GET and POST. Set `ANTIFRAUD_DOCUMENT_REGISTERED_EDUCATION_BOOKLETS=true`
when the Gateway supports registered listing, printable annexes and JSON
packages. The server-only session module must supply
`resolveDocumentSession` and `resolveInvoiceCommunication`. The browser
continues to call the same-origin document route without holding Gateway
credentials.

For delivery and service acceptance, both portals mount
`serveConfiguredFulfillmentApproval`. The same trusted session module must
export `resolveDocumentSession(cookie)` and
`resolveInvoiceCommunication(cookie, gatewayAccessToken)`. The BFF stops
before contacting the Gateway if the session has no registered custody.
The session provides `signReviewedFulfillment` when its holder can sign the
exact reviewed original. Gateway submission and result reads both use
encrypted POST.

For registered settlement reads, use
`AntifraudGatewayClient.readRegisteredInvoiceSettlement` with registered
custody and the exact signed invoice version. The client sends the
`read-invoice-settlement` Communication over encrypted POST and verifies the
Gateway reply's request, thread, operation and invoice version. The result
requires a complete allocation and excludes provider receipt identities.

For registered receipt recording, call
`prepareRegisteredInvoiceSettlementReceipt(selection, receiptReference)`
with the current recorder credential and its registered custody. Reuse the
returned `submit()` and `readReply()` for the same in-flight request. The
receipt operation uses only encrypted POST. The result must match the
original request, thread, operation and signed invoice version and report
that the receipt was recorded. It yields the authorized settlement amounts
without the provider receipt details. Reusing a provider receipt across fresh
jobs relies on the Gateway's idempotent exact receipt check and durable
readback.

A deployment-owned authority must supply
`resolveSettlementCommunication(cookie, selection)` to
`openConfiguredVersionedInvoiceBalanceRoute`. The selection comes from the
separately authorized `resolveSettlementSelection`. Configure both using
the current settlement assignment and its registered Gateway custody.
The same-origin browser route serves GET. From the BFF to the Gateway,
the configured route uses encrypted POST. Opening the route requires the
registered custody resolver. If the resolver declines custody for the selected
invoice version, the BFF returns an unavailable balance before contacting the
Gateway.

When the Gateway supplies an adjudicated allocation, both reads and receipt
recording return the total, owner and insurer responsibilities, and each
party's outstanding payment to the clinic in currency minor units. For
reimbursement the owner can owe the full amount to the clinic upfront, and
the insurer's reimbursement balance is separate. Balance-only responses
from earlier Gateways omit the allocation. Show zero only when an explicitly
returned amount is zero. Partial or inconsistent allocations fail closed.

## Standing invoice access

The shared standing invoice BFF resolves `resolveDocumentSession` and
`resolveInvoiceCommunication(cookie, gatewayAccessToken)` from the
configured session authority. Both must authorize the same browser session.
The SDK sends the exact seed invoice and rule action through the enrolled
DIDComm client. It uses encrypted POST for submission and result lookup.
The BFF exposes only the rule, issuer, expiration and authorized recipient
labels needed by the portal.

## Managed wallet and local user presence

[Signing as a registered organization controller](docs/CONTROLLER_SIGNING_CUSTODY.md)
covers existing wallet access and externally held signing keys.

`NodeManagedWallet` provisions separate ML-DSA-65 actor-signing and ML-KEM-768
document-at-rest keys. Only public descriptors, managed-signature proofs and
receipts cross the wallet boundary. `createManagedSigningBff(...)` composes the
runtime-neutral one-use session with a trusted local user-presence adapter;
the browser never submits authority or receives private material.

Raw attachment bytes are sealed as JWE through `protectArtifactBytes(...)`
and recovered only through `unprotectArtifactBytes(...)` after authorization.
The binary remains a DIDComm attachment referenced by a Schema.org document;
it is not a FHIR `DocumentReference`.

## Dependency direction

```text
antifraud-data-utils-ts
          ↓
antifraud-sdk-core-ts
          ↓
antifraud-sdk-node-ts
          ↓
backend-for-frontend applications and services
```

## Implementation gate

The first implementation increment requires contract tests against a local verifier/provider fixture, then integration proof against an explicitly named environment. Fixtures never count as real identity verification or credential issuance.

## License

Apache-2.0.

`examples/client-assertion` builds disposable signed SMART/OpenID client JWTs
and exposes their generated public keys for local examples. These assertions
establish no registered-device authority. A production wallet signs with its
own enrolled key; verifiers independently check registration, audience,
validity and replay. This Node-only subpath is not part of the runtime root.

## Optional Pontus-X catalogue publication

Enable `PONTUS_X_PUBLICATION_ENABLED=true` in the BFF server configuration.
`createPontusXPublication` returns undefined by default. Register its action
only when the module is enabled. The SDK is independent of the portal,
Nautilus version and the application's catalogue package.

In the host controller settings, store whether each tenant can publish with
its own enrolled wallet. Default to host-only. Require host-controller
authorization to change that setting. Apply it to the tenant wallet setup
action and reload it from storage on every publication request. For host-owned
publication, require an authenticated host controller with access to that
tenant, and use the operator's enrolled wallet. Keep the source tenant ID with
the publication receipt and display the external owner's address separately.

For each request:

1. Pass the authenticated server-side session and local dataset ID to
   `publish`. The authorization callback must load the tenant and authoritative
   policy for the selected dataset. Resolve the network, controller authority
   and enrolled wallet addresses on the server.
2. In `connect`, open the authorized organization's signing provider from
   server configuration. For Nautilus 1.x, initialize Nautilus with that signer
   and return `createNautilusV1PublicationClient(nautilus, signer)`.
3. In `prepareAsset`, load the approved Schema.org Dataset and linked services
   from the tenant, and call `buildOceanDatasetPublication` from the portal's
   catalogue utilities with the selected SDK builders. The service factory
   supplies the provider-side file source, permissions and pricing.
4. Use a durable journal with a unique key over chain, tenant and dataset.
   Implement `start` as an atomic insert-if-absent. Retry with the same key
   to resume readback. A pending record without a transaction receipt requires
   reconciliation against the chain before any retry can create a new asset.
   Treat a publisher change for an existing DID as a separate ownership
   decision. The create action preserves the existing record.
5. In `projectDataset`, call `projectOceanDatasetEntries` with the indexed DDO.
   Present success only after the SDK confirms the indexed DID, chain and
   owner. The returned receipt contains the DID, metadata transaction hash,
   owner, publisher and the projected catalogue. Keep any retained original
   DDO private.

The publisher accepts the application's catalogue conversion functions
through these callbacks. A first live check should use an onboarded
organizational wallet and a synthetic dataset in
[Pontus-X Testnet](https://docs.pontus-x.eu/docs/getting-started/Publication-guide).

## Poll the EUDI Wallet Verifier Endpoint

Use `EudiVerifierClient` on the server with the trusted reference verifier's
HTTPS API base URL. Set the optional `requestUriOrigin` to the exact public
HTTPS origin when the wallet retrieves request objects through a different
host. The application supplies the DCQL query and nonce from its server-owned
authorization transaction. The verifier handles the HAIP request and validates
the wallet response before returning the DCQL `vp_token` dictionary.

The client returns only presentation status. `verified` describes a completed
presentation reported by that verifier. The application still checks local
holder identity, current workforce authority and the permitted resource use
before it grants access. Configure and maintain the verifier's issuer trust and
relying-party credentials for the EUDI deployment.

To match a single SD-JWT presentation to an enrolled P-256 wallet, call
`getBoundSdJwtResult(transactionId, expectation)` on the backend. Keep the
transaction ID, nonce, client ID and DCQL query ID in the authenticated
application transaction. Resolve the expected issuer, credential type (`vct`)
and wallet key thumbprint from the application's approved credential profile and
enrollment record. The SDK checks the expected issuer and type and verifies
the key-binding signature, nonce, audience and SD-JWT hash. The configured
reference verifier remains responsible for credential signature, trust,
disclosures and credential validity. Use this method as part of the same
application authorization check and consume the successful transaction once.

[EUDI Verifier Endpoint API](https://github.com/eu-digital-identity-wallet/eudi-srv-verifier-endpoint/blob/main/README.md#get-wallet-response) ·
[OpenID4VP response parameters](https://openid.net/specs/openid-4-verifiable-presentations-1_0-final.html#name-response-parameters) ·
[EUDI Wallet trust framework](https://github.com/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework/blob/v3.0.0/docs/main/06-trust-model.md)

## Prepare an authorized wallet offer

Use `AuthoritativeCredentialProviderClient.requestWalletCredentialOffer` from
a backend configured with the exact HTTPS issuer URL and backend authentication.
Include the tenant path when the issuer URL has one.
Pass the opaque authorization reference from the verified professional journey.
The issuer resolves the subject and returns the offer URL and a separate
transaction code for the authenticated holder.

## Mobile document wallet offers

Use the same tenant issuer with a credential configuration containing
`format: 'mso_mdoc'` and the configured `doctype`. Keep the existing
SD-JWT VC configurations for other credential types. On redemption, the
issuer adapter supplies an `issue` callback that checks current authority
and returns the base64url representation of the signed CBOR `IssuerSigned`
structure. Bind the document to the verified wallet key passed to the
callback. Keep issuer signing and certificate custody on the trusted server.

Import `createMdocCredentialSigner` from
`antifraud-sdk-node-ts/mdoc-credential-signer` to compose that callback with
a managed P-256 signer and its leaf-first, DER certificate chain. The signing
callback receives the COSE Signature1 input and returns a 64-byte IEEE P1363
signature. The adapter binds the wallet public key in the mdoc and checks the
signature against the configured certificate before returning the credential.

For Proof of Age, the evidence-recording client submits the review through
its existing authorized workflow. The holder client requests an offer for
its own identity. Resolve the issuer, holder and allowed thresholds on the
server and read the current evidence when preparing and redeeming the offer.
Use `projectProofOfAgeMdoc` from the shared identity-assurance contracts,
then pass only the resulting age attributes to the signer. The wallet
invocation and the verifier request use
`buildOpenId4VciOfferReference(..., 'age-verification')` and
`buildMdocCredentialQuery` from the runtime-neutral SDK.

The shared transport verifies the wallet's JWT proof. EU Age Verification
interoperability also needs the applicable wallet-attestation checks, issuer
certificate trust and a verifier that checks the requested result.
[EU Age Verification Profile](https://docs.ageverification.dev/av-doc-technical-specification/docs/annexes/annex-A/annex-A-av-profile/)


## Discover invoices for accounting

Call `discoverDisclosedInvoicePairs(client)` with the enrolled accounting
installation's Gateway client. It pairs the authorized PDF and UBL XML
by source and signed manifest version. It requires a verified receiving
policy. That policy can explicitly require zero recipient acceptances.

Call `readDisclosedInvoiceForDraft(client, pair)` for a selected pair. It
checks the current disclosure list and both proof receipts, retrieves
and verifies both exact originals, parses the supported UBL projection,
and rechecks both proofs before returning the files and accounting data.
The ERP adapter remains responsible for company and supplier mapping,
idempotent draft creation, authoritative readback and posting policy.


The CAD, USD and EUR draft projection can preserve declared additive tax
subtotals when each has a unique scheme and category. The parser checks the
declared tax totals and the line sum against the payable amount. It carries
the signed amounts to the destination. Rate selection, tax-inclusive
pricing, withholding, line taxes and currency conversion are separate from
this draft profile. [OASIS UBL Invoice specification](https://docs.oasis-open.org/ubl/os-UBL-2.3/mod/summary/reports/UBL-Invoice-2.3.html)

The projection keeps `issueDate` and `dueDate` separate from the optional
`invoicePeriods` and `actualDeliveryDates` on the invoice and its lines.
Periods keep each declared date bound and retain source order. An open
period can have only one bound. Actual delivery dates come from
`Delivery/ActualDeliveryDate`. Requested delivery and dates absent from
the document supply no actual delivery date. Reversed periods, invalid
calendar dates and repeated date fields inside a single period or
delivery fail the draft projection. The projection does not decide
whether a contract or policy permits the charge.

For an issued ERPNext Sales Invoice, the trusted source binding can supply
`taxAccounts` with an exact ERP account name, scheme ID and category ID.
The source verifies the invoice totals, delivery chain and approved tax
rows before returning the original private PDF. The tax classification
comes from the server's installation mapping.

## ERPNext sales invoice evidence

The server-side ERPNext evidence reader can use `readSalesInvoice` to
resolve a submitted Sales Invoice, its Sales Order and Delivery Note,
and the exact private PDF attached to the invoice. A trusted installation
supplies the approved company, buyer, record references and PDF content
identifier. The reader uses its read-only credential and verifies the
invoice lines against the delivered order lines before reading the PDF.

The invoice projection currently supports simple CAD or USD invoices
without taxes, discounts or rounding adjustments. ERP unit labels and
counterparty references require explicit mapping at the accounting
boundary. The reader does not issue invoices or produce a tax-compliant
electronic invoice. Issuer signing, independent delivery acceptance and
the accountant's authority to create a draft remain separate.

### Deliver an issued ERPNext invoice

Use `deliverIssuedErpNextInvoice` in the supplier's server-side worker. Load
`binding`, the ERPNext installation and the destination from an approved
assignment. The buyer's organization reference must be the approved recipient
for the bound ERPNext customer. Keep both credentials in the worker's
credential store.

```js
import {createErpNextDeliveryEvidenceReader, deliverIssuedErpNextInvoice} from 'antifraud-sdk-node-ts'

const reader = createErpNextDeliveryEvidenceReader({
  endpoint: assignment.erpnextOrigin,
  resolveToken: () => credentials.read(assignment.erpnextCredentialReference),
})
const receipt = await deliverIssuedErpNextInvoice({
  reader,
  binding: assignment.invoiceBinding,
  destination: assignment.gatewayDestination,
  bearerCredential: () => credentials.read(assignment.gatewayCredentialReference),
})
```

`invoiceBinding` selects the ERPNext company, customer, sales order, delivery
note, submitted sales invoice, private File record and exact PDF content ID.
`gatewayDestination` supplies the sender reference, recipient reference and
HTTPS service URL ending in `/v1/didcomm/invoice-intake`. For linked delivery,
also supply `protectedLocator`, the exact HTTPS reference independently
approved in the recipient's Gateway. Keep access credentials out of the
locator and resolve them in the approved provider adapter. The Gateway service
URL is the fixed route with no query string. If the locator is omitted, the same original PDF is attached inline up to 2 MiB.

The supplier worker checks the source on each attempt. The destination Gateway
checks the current sender, recipient and service authorization and owns the
durable delivery receipt. Retrying the same source and destination recovers
that receipt without keeping an additional PDF or receipt store in the worker.
The receipt confirms delivery. The supplier signature, fulfillment proofs and
UBL representation follow the existing separate invoice issuance process.

## Portal support transport

Use `antifraud-sdk-node-ts/portal-support-browser` for the same-origin support API in a user-facing application. Use `antifraud-sdk-node-ts/portal-support-route` on the server and supply the existing portal identity verifier. The server binds writes and reads to a verified issuer and account. Configure separate backend credentials per environment. Guest submission is opt-in per environment and must be protected by the host's intake controls.


### Export reviewed employment evidence

The Personal BFF can mount `createConfiguredEmploymentEvidenceHandler()` as
a POST handler. The browser submits `{version, paper}` from a same-origin
session. Use an exact issued employment version. Paper can be `a4` or
`letter` and defaults to A4. The trusted document session module supplies
the access token and registered device Communication for the same session.
The Gateway resolves the current employer, relationship and holder key.

The SDK prepares the short-lived export over encrypted Communication POST
and retrieves the bounded chunks over the same exchange. It verifies
the handle, version, paper, expiry and the complete byte digest before
returning a private JSON attachment. The package preserves the signed
attestation, two QR parts, signed status snapshot and printable annex.
Verifiers still apply the employment signature and status verification
policy when using the exported evidence.

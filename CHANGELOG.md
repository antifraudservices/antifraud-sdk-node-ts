# Changelog

## Unreleased

## 0.17.0 - 2027-01-02

- Bind employment evidence requests to the device custody resolved for the same portal session and Gateway credential.

- Read an issued employment evidence package over registered encrypted Gateway
  POSTs. The Personal BFF returns the complete verified archive for the
  selected version only after validating the session and device custody.

## 0.16.1 - 2027-01-02

- Require registered custody in the standing invoice access BFF. List, create and withdraw rules through encrypted Gateway POST and verify the correlated receipt.

- Require enrolled Communications for configured document sections and education booklets. A mounted portal without current custody fails closed.

- Require registered holder custody for clinic invoice discovery. List and check exact invoice versions through encrypted Gateway POSTs and omit candidates with unavailable proof.

- Require registered settlement custody in configured invoice balance BFFs so Gateway reads use encrypted POST.

## 0.16.0 - 2027-01-02

- Require the shared registered custody resolver in configured fulfillment portals. The BFF refuses unregistered sessions before making a Gateway call.

- Route fulfillment requests, exact original retrieval and receiver acceptance through registered encrypted Communications.

- Download verified agreement packages and printable annexes through encrypted Communications and release only the complete digest-checked export.

- Carry authorized agreement invitation listing and publication through the registered encrypted portal transport.

- Use registered Communication custody for agreement review, exact original retrieval and approval when the trusted portal session supplies it.

- Provide a shared configured education booklet handler for host-mounted sessions and registered Communication custody.

- Download registered JSON education booklet packages through encrypted POST and release only the complete file after checking its exact digest and expiry.

- Recover printable education booklet annexes through registered encrypted Communications. Verify the selected versions, paper size and complete digest before returning a PDF.

- List education booklets through registered encrypted Communications when the portal supplies the holder's registered custody. Refuse missing custody and unrelated replies.

## 0.15.0 - 2026-12-31

- Add shared browser and backend transport for portal support tickets, with same-origin submission and verified account binding for private history and replies.

## 0.14.0 - 2026-12-30

- Send issued invoice originals and linked payment evidence through registered encrypted delivery and verify the separate correlated receipt.

- Expose registered invoice issuance support for server-side checkout preflight.

- Use registered encrypted Communications for invoice issuance staging, listing, review and detached proof submission when registered custody is supplied. Verify the manifest and exact originals from bounded chunks before releasing the review.

## 0.13.0 - 2026-12-30

- Assemble larger registered offline invoice chunks with the advertised slice size and the same complete-file digest check.

- Recover a complete registered offline invoice package and verify every encrypted chunk against one prepared export.

- Recover a printable invoice annex through registered encrypted Communications, checking the selected version, paper and complete PDF digest.

## 0.12.0 - 2026-12-29

- Create, list and revoke exact invoice disclosures from portal sessions using registered encrypted Communications.

- Preview and pin provider invoice references through registered encrypted Communications before returning an exact linked index receipt.

- Download an exact indexed invoice with registered custody and validate the complete file before releasing it to the portal.

- File manual invoice originals over registered encrypted Communications and confirm a correlated exact receipt while the portal session is current.

- List indexed PDF and XML invoices through registered encrypted Communications when the SDK has registered custody.

- Confirm invoice upload from the exact Gateway POST readback without a second request when the Gateway supplies it.

- File exact browser uploads through the registered section BFF and verify the correlated Gateway receipt without a direct route fallback.

- Register governed document links over the encrypted section exchange and bind the filed entry to the previewed content identifier.

- Prepare a QuickBooks Online bill review from the registered connector's verified UBL with explicit source, vendor, currency and item mappings.

- Recover exact section originals from correlated registered DIDComm attachments and verify the complete content digest before releasing a download.

- Read the document section catalog and pages through the shared BFF and the registered encrypted Communication exchange, with no Gateway GET fallback for those reads.

## 0.11.0 - 2026-12-29

- Prepare registered settlement receipt recording and verify the correlated durable acknowledgment through encrypted Communications.

## 0.10.0 - 2026-12-29

- Read exact invoice settlement amounts through registered encrypted Communications and reuse that transport in the versioned balance BFF.

## 0.9.1 - 2026-12-29

- Accept EUR in the verified UBL draft projection, including the zero-payable sandbox licence invoice. Require consistent currency and exact line and payable amounts.

## 0.9.0 - 2026-12-29

- Serve registered, version-pinned invoice proof and original downloads through the shared portal handler.

- Discover the current signed manifest for an exact indexed invoice original over registered encrypted Communications. Keep original downloads bound to an explicit signed version.

## 0.8.0 - 2026-12-29

- Use registered Communications for installation-scoped disclosure discovery, signed invoice proof and exact original or paired checkout receipt retrieval. Reuse the delegated PDF route for configured professional access.

- Download indexed PDF, UBL and checkout receipt bytes through registered encrypted Communications. Require correlated ordered attachments and verify the complete file digest before returning data to the BFF.

## 0.7.0 - 2026-12-29

- Pin the published Antifraud Data Utils 0.9.0 contracts.

- Verify exact indexed invoice versions over registered encrypted Communications. Reuse the prepared ciphertext on retry and let the shared PDF BFF resolve a session-bound transport.

- Read the buyer checkout receipt for an exact signed indexed invoice. Check its content identifier and recheck the invoice association before returning bytes.

- Send the exact signed invoice version on protected settlement reads and receipt writes so the Gateway can deny stale versions before consulting the provider.

- Discover verified PDF selections from a currently authorized recipient invoice index, retaining pagination and filtering each item by the portal document authority.

- Serve a version-bound invoice balance view with settled amounts and no internal payer, adjudication or receipt references.

- Allow a portal to pin the exact signed invoice version in a PDF attachment URL. Check the pin against the authorized original at both session checks.
  A local HTTPS adapter followed the attachment from unsigned FHIR R4 and R5 collections to identical PDF bytes for the index holder and the admitted professional. The old link could not select a replacement manifest, and the relevant recipient lost access after disclosure or token revocation.

- Preserve the adjudicated owner and insurer responsibilities and outstanding clinic payments in protected settlement reads and the shared portal route. Retain compatibility with Gateway responses that only provide balances.
  The packed SDK returned the exact allocation through a local HTTP portal adapter, Gateway `60ac9a9` and the Firestore emulator. A revoked Gateway token withheld the same settlement from the portal.

- Serve the exact verified invoice PDF through a same-origin portal route for a current index owner or an explicit professional disclosure. Recheck authorization before sending the private attachment.

- Resolve the exact verified PDF and UBL references for one authorized private index entry.

- Read a signed invoice original through an explicit current professional disclosure and recheck the exact proof and file role after fetching the bytes.

- Read an exact indexed invoice PDF or UBL under current index authority and recheck its issuer, invoice reference and signed manifest after download.

- Retrieve the separate checkout receipt through two scoped invoice disclosures and verify its returned content identifier.

- Send an explicitly bound sandbox checkout receipt as a distinct exact JSON attachment after both issued invoice originals. Retain deterministic delivery references across retries.

- Read protected invoice settlements through the exact-version Node client and a same-origin portal route. Record a provider receipt by its opaque reference through the separately authorized worker path.

- Register an organization proof after both addressed invoice originals arrive. Bind the signing intent to the seller and delivered versions, and reuse the retained proof after a lost receipt.

- Deliver the exact issued PDF and UBL from a trusted source to an addressed invoice index using the existing DIDComm transport and retry-safe receipt identities.

## 0.6.0 - 2026-12-28

- Forward A4 or US Letter through the authenticated agreement and education proof annex routes. Validate paper choices independently from source authorization.
- Deliver an exact submitted ERPNext Sales Invoice PDF from the enrolled supplier to its approved recipient through DIDComm, inline or by a protected link, with deterministic Gateway receipt recovery.

- Keep authenticated DIDComm document delivery on the approved HTTPS endpoint and accept only a bounded JSON receipt before saving delivery continuity.
- Preserve declared invoice periods and actual delivery dates from the UBL header and lines independently of issue and due dates.

- Forward selected education credential versions to the private printable annex endpoint and validate its PDF response.

- Publish approved agreement invitations through the authenticated same-origin portal route.

- Preserve the authorized printable annex capability in agreement inbox entries.

- Forward the printable agreement signature annex through the authenticated agreement download handler.

- Preserve reconciled CAD and USD invoice header taxes from UBL and approved ERPNext sales tax accounts.

- Discover complete accounting invoice pairs and confirm draft access across bounded Gateway disclosure pages.

- Reuse invoice upload admission feedback for governed document sections, including the browser client.

- Share exact invoice upload confirmation and user-safe quota and file scan feedback across the portals.

- Validate and preserve approved document catalog labels through the portal route.

- Provide a shared same-origin portal route for creating, recovering and withdrawing exact-invoice standing authorizations.

- Create, list and revoke a future invoice authorization by its exact reference invoice through the authenticated Gateway client.

- Discover authorized PDF and UBL invoice pairs and recheck both grants around draft preparation.

- Preserve the Gateway export permission only for completed agreement invitations.

- Stream a scoped, size-checked offline agreement download through the
  existing same-origin agreement backend route.

- Read a submitted ERPNext sales invoice through its approved order and
  delivery bindings. Return the matching private PDF and bounded invoice
  data for a simple CAD or USD accounting draft.

- Request invoice signing by an approved source reference and list bounded,
  addressed signing requests through the shared Gateway and portal adapters.

- Serve the supplier's invoice review through an authenticated, same-origin
  portal route. Bind original downloads and organization wallet approval to
  the reviewed version and reject stale reviews or withdrawn sessions.

- Review the exact canonical invoice manifest and its originals before asking
  the supplier's wallet to sign, and submit the detached proof for the
  reviewed version through the protected Gateway client.

- Read exact private delivery evidence from a submitted ERPNext sales
  order and its linked delivery note through a read-only connector.

- Request recipient acceptance using a governed order reference and
  list addressed requests through the same-origin document portal route.

- Bind recipient wallet approval to an exact fulfillment signing request
  through the same-origin document portal adapter.

- Read the verified fulfillment acceptance count in an exact accounting
  disclosure receipt when the Gateway applied acceptance policy.

- File, list and download exact section documents through the governed Gateway
  client and same-origin portal route. Check the downloaded file digest.

- List a holder’s education credentials and stream a private booklet for the
  selected versions through a same-origin portal request.

- List authorized agreement invitations with a bounded cursor and safe status
  summaries in the Gateway client and agreement portal handler.

- Review an agreement through the protected Gateway adapter, verify the
  original bytes and bind wallet approval to the exact reviewed payload.

- Read a scoped invoice proof receipt for an authorized disclosure. Verify
  that the receipt names the exact disclosed artifact.

- Register a provider-hosted original using the exact content identifier
  and approved opaque provider and document references through the Gateway.

- Add exact document disclosure operations for authenticated source and
  recipient connections. Verify original bytes against the disclosed content
  ID before returning them.
- Read bounded UBL Invoice 2 XML originals into a simple CAD and USD draft
  projection with line, amount, date, supplier and fulfillment references.
  Reject ambiguous fields, unsafe XML and unsupported monetary adjustments.

- Validate the canonical artifact content identifier before retrieval and
  verify the SHA3-384 digest of downloaded bytes before returning the file.

- Submit an authenticated service booking decision and return the exact booking, slot, revision and status committed by the Gateway.

- Document how registered organization controllers sign from managed wallets or externally held keys.

## 0.5.0 - 2026-12-05

- Allow explicit ES384, Ed25519, ML-DSA-44 and ML-DSA-65 holder proofs for SD-JWT VC configurations, and verify key-binding presentations using the enrolled public key.

## 0.4.3 - 2026-12-02

- Bind a trusted EUDI verifier's SD-JWT response to the expected credential
  type, issuer, registered wallet key and transaction challenge without
  exposing the presentation.

- Load a common OpenID4VCI authorization-code provider from an
  operator-owned module and validate its discovery and reviewed profiles.

- Publish validated external authorization-server discovery and build
  authorization-code credential offers for configured credential types.
  Preserve local pre-authorized exchange when both servers are advertised.

- Allow an explicitly configured credential endpoint to redeem a DPoP-bound
  authorization-code grant after authoritative server readback and wallet proof
  validation. Both grant paths share the issuer-wide nonce and consume replay
  state atomically.

- Validate external authorization-code discovery against an exact configured
  credential resource, issuer realm, scope, and DPoP capability.
- Verify signed, DPoP-bound authorization-server access tokens for the configured
  issuance endpoint and reserve each valid proof atomically before approval.

## 0.4.2 - 2026-12-02

- Require a configured HTTPS origin for EUDI Wallet presentation requests and
  reject redirects and malformed DCQL results. Distinguish the reference
  verifier's pending, unknown, denied and invalid response-code states without
  forwarding wallet data or error descriptions.

## 0.4.1 - 2026-11-23

- Bind a reviewed mdoc offer to the exact approved revision and recheck it
  before signing and before returning the credential.

- Persist wallet offers in a shared transactional store. Redeem each offer and
  issuer nonce atomically, including concurrent submissions.

- Build holder-bound ISO mdocs with the managed ES256 signing key and its
  document signer certificate chain. Verify the signature before returning it.

- Advertise ISO mdoc configurations alongside SD-JWT VC and transport the
  issuer-provided, holder-bound IssuerSigned credential through OpenID4VCI.
- Exercise OpenID4VCI redemption with a signed Proof of Age mdoc and verify
  that the credential binds the wallet key proven in the request.

## 0.4.0 - 2026-11-22

- Provide a shared OpenID4VCI issuer with by-reference offers, one-use grants,
  wallet proof verification and a caller-supplied authoritative signer.

- Support wallet offer issuers at tenant paths. Reject offers from sibling
  issuer paths, including on the same HTTPS origin.

- Request a wallet offer using a backend-authenticated opaque authorization
  reference and validate the returned offer against the trusted issuer.

## 0.3.2

- Add typed independent controller-resource reads with optional employee filters.

## 0.3.1 - 2026-11-20

- Add an opt-in Pontus-X publisher for server applications with tenant and
  host-owned publication policies, transaction journaling and indexed readback.

## 0.3.0

- Pin Antifraud Data 0.4.0 to its verified registry artifact while preserving
  the existing SDK Core 0.1.5 dependency and its separate Data 0.1.9 contract.

- Preserve ephemeral signed SMART/OpenID client examples under an explicit
  Node-only subpath, separate from registered-wallet authority.

- Add authenticated presentation and Gaia-X compliance gateway clients, with
  request-bound receipts and narrow signed compliance-credential summaries.
- Reject caller-selected verification authority and prevent wallet presentations
  or arbitrary remote error bodies from entering SDK result objects.
- Add an explicit Node synthetic-example signing-key subpath preserving the
  established deterministic EC derivation contract.
- Add focused transport contracts and a separate SDK-to-gateway local HTTP gate
  with real signatures, current-state checks and negative authorization cases.

## 0.2.6 - 2026-10-21

- Add high-level controller adapters for separate Schema.org Place and client
  Service creation, explicit catalog publication, authenticated controller
  catalog readback and public organization-catalog retrieval.

## 0.2.5 - 2026-10-19

- Add high-level addressed-issuer evidence readback and support server-sealed
  confidential qualification claims without exposing organization, channel,
  storage or decryption authority to browser callers.

## 0.2.4 - 2026-10-18

- Add authenticated high-level Gateway operations for recording and
  authoritatively reloading the canonical proof-bound social Demo publication.
- Authenticate both authoritative issuance submission and receipt reload with
  the BFF-owned bearer credential; browsers still cannot inject provider
  authority.
- Add the high-level confidential-artifact upload builder and Gateway client
  operations. Node BFFs now prepare one Schema.org document graph plus its
  DIDComm inline attachment, then store and retrieve exact binary bytes without
  implementing CID or attachment cryptography in portals.

- Pin the exact current Data Utils and SDK Core releases.
- Add the Node managed wallet with ML-DSA-65 actor-signing and ML-KEM-768
  document-at-rest keys; private key material never leaves wallet custody.
- Compose the trusted BFF user-presence ceremony with the one-use Core session
  and expose verified managed-signature proofs.
- Seal and unseal raw attachment bytes through the shared JWE cryptography so
  gateway persistence never stores readable PDF, Word or spreadsheet bytes.

## 0.2.3 - 2026-10-18

- Pin `antifraud-data-utils-ts@0.1.4` and `antifraud-sdk-core-ts@0.1.3`.
- Add the trusted Node/BFF document-delivery controller for canonical
  Schema.org graphs and inline or protected-link DIDComm attachments.
- Verify inline SHA3-384 bytes against the canonical MediaObject, enforce
  server-owned routing, media allowlists, byte limits, HTTPS endpoints and
  opaque idempotent receipts without logging or persisting raw bytes.

## 0.2.2 - 2026-10-18

- Pin `antifraud-sdk-core-ts@0.1.2` so backend applications can use the
  explicit participant-resolved, identity-resolved and not-resolved
  qualification issuer contract.
- Pin `antifraud-data-utils-ts@0.1.3` for the canonical confidential-document
  graph, governed CID validator and shared synthetic fixture.

## 0.2.1 - 2026-10-17

- Reuse the canonical credential-issuance request and receipt contract from
  `antifraud-data-utils-ts` instead of maintaining Node-specific duplicates.
- Compose the Node HTTP provider adapter with the runtime-neutral polling and
  terminal-state controller from `antifraud-sdk-core-ts`.

## 0.2.0 - 2026-10-17

- Add authenticated controller workspace readback and organization-scoped
  department, group, invitation, acceptance, employee membership, lifecycle
  and purge methods.
- Reject caller-owned organization authority in every controller mutation.
- Add addressed Clearing House inbox and decision methods for controller
  administration.

## 0.1.0 - 2026-10-17

- Add trusted-verifier and authoritative credential-provider HTTP adapters.
- Document trusted-server loading of workforce membership and shared group
  authorization, plus separate Communication notifications for assignment
  changes.
- Define trusted awarding-organization lookup by legal identifier and
  jurisdiction while preserving employer and source proof provenance.
- Add the authenticated neutral gateway client for identity evidence and
  education qualification evidence. The client rejects browser-supplied
  actor, zone, channel and smart-contract authority.

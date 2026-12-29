# DIDComm attachment transport task

The Antifraud business record is a Schema.org `DigitalDocument` with one or
more `MediaObject` encodings. The Node adapter transports the corresponding
binary in DIDComm `attachments[]`; it never creates a FHIR
`DocumentReference`.

The released implementation:

1. consumes the released data-utils inline and linked attachment contract;
2. composes the released SDK Core orchestration;
3. enforces media allowlists, byte limits and exact CID/digest checks;
4. supports bounded `data.base64` and authorized `data.links + data.hash`;
5. proves a minimal PDF, protected-link transport, tampering rejection,
   idempotent replay and server-owned routing without logging bytes or secrets.

Additional media types, timeout handling and a real environment delivery remain
separate acceptance gates; local HTTP fixtures are not deployment evidence.

## Registered section catalog and page reads

The Personal and Professional section BFFs share the same Node handler.
Set `ANTIFRAUD_DOCUMENT_REGISTERED_SECTION_READS=true` to select this
profile with a Gateway configured for registered section reads. The trusted
session module supplies `resolveSectionCommunication(cookie)` alongside
`resolveDocumentSession(cookie)`. Resolve both against the same current
session and enrolled Gateway. The custody adapter signs and encrypts the
request and authenticates the Gateway's encrypted reply.

The SDK authors the ordered JSON:API Communication and its operation
document attachment. Both submit and result retrieval use HTTPS POST.
The SDK validates message, thread and Communication correlation before
projecting the catalog or page. Missing custody and a refused result
terminate the request. Catalog and page reads never retry a direct Gateway
GET under this profile. Original downloads reuse the same exchange with a
section, entry ID, content identifier and bounded offset. The SDK checks
correlation, stable file metadata and the complete content digest before
the BFF can release bytes. Withdrawal during a later fragment withholds
the entire download. To file a link, the SDK previews the authorized
provider version and pins its content identifier in a separate filing
Communication. It checks the returned entry against that preview.
The registered profile refuses uploads until their operation is
available. Keep the profile out of the general section deployment until
upload acceptance is complete.

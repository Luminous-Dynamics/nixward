# NIST IR 8536 reference implementation — source review status (2026-12-17)

**Source reviewed:** public GitHub repository `usnistgov/ir8536-reference-implementation`  
**Default branch:** `main`  
**Head commit observed:** `3473784a95161ecd9f79cd17dca9e080b860d038` (2026-08-14T14:13:09Z)  
**README blob:** `c95efc285d49ccebbead6e4a33da4bae6700b44d`  
**Purpose/maturity stated by authors:** reference implementation / minimum viable product for research, prototyping and experimentation; explicitly not production-grade.

## What the reference implementation actually demonstrates

The NIST/MITRE README defines three example ecosystems:

1. ME-001 — Microelectronics Manufacturer.
2. OT-001 — Operational Technology Integrator.
3. CI-001 — Critical Infrastructure Acquirer.

The demonstrated lifecycle is Make → Ship → Receive → Assemble → Employ. The ecosystem backend API is Python/FastAPI. The repository provides two interchangeable backend routers behind common HTTP endpoints:

- TextRouter: JSON records stored as files named from the record hash.
- CouchDB router: records stored in CouchDB.

The three example ecosystem configs use ports 8301, 8302 and 8303. The examples README launches three separate backend processes and uses a `populate_records.py` script to post linked records through REST calls. A lightweight Python dashboard visualizes records and links. The source README says the default trusted repository is text files; NoSQL is an option.

The implementation is useful as a direct functional reference for the NIST interaction model and multi-ecosystem link traversal. It is not a commercial product or a production-ready security reference.

## Source-level observations requiring care

The public `code/ecosystem/router_text_based.py` source has a function named `pretend_validate_record()`. Its own comment describes validation as a placeholder and the actual code shown performs only an event-type membership check before writing the record. The same module labels its `records/fetch-all` endpoint as probably unsuitable for production. Those are visible implementation limitations of an early research MVP, not a criticism of the NIST conceptual meta-framework.

The TextRouter creates pretty-printed JSON bytes, hashes those exact bytes with SHA-256, stores the bytes and later re-hashes the retrieved bytes. The governance documentation recommends deterministic serialization but does not mandate a particular canonicalization algorithm. Therefore, Luminous RFC 8785 JCS digests are not byte-compatible with the NIST reference's stored-byte hash by default. An adapter must preserve the original NIST record bytes and verify their original resource hash; any Luminous normalized envelope should be a separate object with an explicit mapping and separate digest. Never reserialize a NIST record and then claim the original resource hash still applies.

The reference's `accessHash` is described as a suggested retrieval authorization mechanism, distinct from `Resource_Hash`, which validates returned-data integrity. Luminous should keep authorization and integrity separate and must not treat a public content digest as an access credential.

## Luminous / Nixward comparison

| Dimension | NIST IR 8536 reference | Nixward / Luminous work |
|---|---|---|
| Primary domain | Manufacturing supply-chain traceability | Host authority, secure site networking, hardware lifecycle and manufacturing evidence integration |
| Ecosystem model | Three separately operated REST API examples | Nixward typed host/workload policy; future authenticated ecosystem adapter |
| Events | Make, Ship, Receive, Assemble, Employ | Existing supply-chain/fabrication work also explores repair/refurbish lifecycle; do not relabel these as NIST-standard events |
| Storage | Original-byte JSON files; optional CouchDB | JCS-based experimental records and signed repository descriptors in standalone Luminous prototype; separate profile/format, not interoperable by assertion |
| Security maturity | Early-stage lab MVP; author documentation says not production-grade | Nixward has typed authority and runtime-lab separation; home-site profile remains validation-only until renderers/runtime proofs exist |
| Performance comparison | No matched benchmark run in this work | No matched benchmark run yet |

## Required matched comparison experiment

The next benchmark should run the same three-ecosystem scenario against the official NIST reference and a Luminous adapter, preserving the semantics of the source data.

### Functional equivalence

- Identical ME-001 → OT-001 → CI-001 event graph.
- Same Make/Ship/Receive/Assemble/Employ records and predecessor relationships.
- Traceback from Employ to Make and exact expected path length.
- Missing predecessor, duplicate identifier, tampered record bytes and unavailable repository controls.
- Equivalent access checks, but authorization and hash integrity tested as separate dimensions.
- Explicit record mapping table between NIST class fields and Luminous fields; all unmapped fields retained, not discarded.

### Performance protocol

- 100 / 1,000 / 10,000 / 100,000 records, if both implementations accept these sizes without modifying their validation contract.
- 3 ecosystem services in separate processes.
- Same host, OS, runtime versions, filesystem/database backend, payload sizes and network path.
- At least 5 warm and 5 cold runs; median, p95, variance and peak RSS.
- Separately measure create/write, descriptor/discovery, fetch-by-hash, predecessor resolution, complete traceback and dashboard/query rendering.
- Correctness oracle checked before and after every timing run.
- Report NIST text backend and CouchDB backend separately; do not mix the two storage models.

### Security and assurance protocol

- Do not compare only successful happy paths. Inject missing validation fields, unsupported event types, cross-ecosystem ownership mismatch, malformed traceability links, hash changes and unauthorized reads.
- The NIST repository's placeholder validator should remain unchanged in a baseline run. A separately labelled hardened fork may add validation, but it must not be described as the upstream reference result.
- Record differences in serialization, identity, signatures, transport security, authorization, selective disclosure, retention and repository discovery.
- A passing NIST reference test is not a production authorization; a passing Luminous typed validation is not proof that a physical item exists or that the declared record is true.

## Source links

- [NIST/MITRE reference implementation](https://github.com/usnistgov/ir8536-reference-implementation)
- [NIST IR 8536 project overview](https://www.nccoe.nist.gov/projects/supply-chain-traceability-principles-manufacturing-meta-framework)
- [NIST IR 8536 publication](https://doi.org/10.6028/NIST.IR.8536)
- [Source TextRouter](https://github.com/usnistgov/ir8536-reference-implementation/blob/main/code/ecosystem/router_text_based.py)
- [Source CouchDB router](https://github.com/usnistgov/ir8536-reference-implementation/blob/main/code/ecosystem/router_couchdb_based.py)
- [Data model and class structure](https://github.com/usnistgov/ir8536-reference-implementation/blob/main/docs/data-model-and-class-structure.md)
- [Technical details and governance](https://github.com/usnistgov/ir8536-reference-implementation/blob/main/docs/technical-details-and-governance.md)

## Execution status

The repository metadata, README, data model/governance documentation, example ecosystem configurations, TextRouter, CouchDB router and local test plan were inspected through the authenticated GitHub connector. The source has not yet been cloned and executed in the same local benchmark harness as Nixward. Consequently, no matched performance or formal conformance result is claimed in this document.

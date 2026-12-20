# ExamVault - Integrity, Forensic Tracing & Verification
**Owner: Aoun Abbas** | Python 3.10+ | `pip install -r requirements.txt` | `python -m pytest tests/integrity -q` (70 tests) | `python scripts/integrity_demo.py`

## 1. What is delivered (checked against the proposal, section 7.3)
| Proposal item | File | Status |
|---|---|---|
| Hash-chained audit logs | `app/integrity/audit_log.py` | HMAC-chained + signed external checkpoints + fork prevention |
| SHA-256 integrity checks | `integrity.py` | file digests, payload digest, Merkle tree, keyed fingerprint |
| Centre-bound question transposition | `variants.py` | keyed Fisher-Yates + minimum-distance rule + option shuffling |
| Centre-specific variant identification | `variants.py`, `leak_tracer.py` | variant id, registry, statistical identification |
| Experimental integrity fingerprinting + ExamLock verification | `integrity.py`, `variants.py::verify_payload` | tells WHICH question changed |
| Dual-layer forensic watermark (source + integrity) | `watermark.py` | text (zero-width) and PDF carriers, generation + verification |
| Leak tracing | `leak_tracer.py` | watermark channel + question-order channel, cross-checked |
| Security alerts (incl. honeytoken) | `alerts.py` | rules, thresholds, throttling, escalation, audit link |
| Encrypted backups | `backup.py` | AES-256-GCM, manifest hashes, safe restore |
| Verify-Integrity dashboard | `dashboard.py` | one call -> PASS/FAIL list |

## 2. Quick integration (the whole life cycle)
```python
from app.integrity import *
db = connect_sqlite("ev.db")                       # or connect_mysql(host=..., user=..., password=..., database=...)
registry = VariantRegistry(db)                     # optional: protect=/unprotect= -> Adina's AES-GCM wrapper
gen   = VariantGenerator(MASTER_KEY, registry)     # keys come from env/secret store, NEVER from the DB
wm    = Watermarker(WM_KEY); audit = AuditLog(db, AUDIT_KEY)
alerts = AlertManager(db, audit); honey = HoneytokenRegistry(db, alerts)

# upload  ->  one variant per centre
v = gen.generate("MDCAT-2026", "C-14", bank)       # bank = [Question(qid, text, options, answer), ...]
payload = v.to_payload()                           # bytes  -> Adina: ExamLock chaining + AES-GCM
meta    = v.metadata()                             # order/option_orders (stored via registry, encrypted)
audit.append("admin1", "PAPER_UPLOADED", {...})

# after committee release + Adina decrypts the payload
assert gen.verify_payload("MDCAT-2026", "C-14", decrypted_payload).ok
wm.render_pdf("C-14.pdf", gen.rebuild("MDCAT-2026", "C-14", bank), "MDCAT 2026", "C-14")

# leak investigation
print(LeakTracer(registry, wm).trace_pdf("MDCAT-2026", "leaked.pdf", bank).report())
```
**Contract with Adina:** input to ExamLock = `Variant.to_payload()` (canonical JSON, contains qid/text/options in *displayed* order, **no answers, no order metadata**). After decryption she returns the same bytes; I verify them. Her keys and mine are separate (HKDF key separation, `derive_key`).
**Contract with Ahmed:** call `alerts.report_event(kind, actor=, ip=, details=)` for failed logins, unauthorized downloads, cross-centre requests, bad committee shares; call `honey.touch(resource, actor=, ip=, session_id=)` in every file-serving code path (returns True for a decoy -> serve a believable fake and say nothing). Ahmed decides where decoys live; `honey.register()` records them.
**Secrets (must live OUTSIDE MySQL):** `MASTER_KEY` (variants), `WM_KEY`, `AUDIT_KEY`, `BACKUP_KEY`. If they sit next to the data, whoever steals the DB can forge fingerprints, rebuild the audit chain and decrypt backups.

## 3. How each part works (viva notes)
**Audit log.** `entry_hash = HMAC(key, seq, ts, actor, action, details, prev_hash)`. Edit/delete/insert/reorder -> a link or an HMAC breaks and `verify()` names the first bad entry and how many entries before it are still trusted. A plain SHA-256 chain can be rebuilt by anyone with DB write access; HMAC needs the key. Deleting the *tail* cannot be seen by a chain alone, so `export_checkpoint()` saves a signed `(seq, head_hash)` outside the DB. `UNIQUE(prev_hash)` + a lock stop two writers forking the chain.
**Fingerprint / Merkle.** Each displayed question is a keyed leaf (HMAC), combined in an RFC-6962-style tree (leaf/inner domain separation, no duplicate-last-node). Root + exam + centre + variant -> HMAC fingerprint. If it differs, comparing leaves tells *which* positions changed. Keyed, so a stolen registry reveals no question text and nobody can forge a fingerprint to frame a centre.
**Variants.** Order = Fisher-Yates driven by our own EL-Core generator (section 10) with rejection sampling (uniform, deterministic from the key). A candidate is rejected unless it differs from the original order and every issued order in >= 75% of positions (relaxed gradually if the space is crowded). MCQ options are shuffled too, and the answer key follows the shuffle.
**Watermark.** Layer 1: visible page stamp + hidden `S1|variant|tag` at the start of *every* question. Layer 2: hidden `I1|variant|position|tag` per question, tag = HMAC(text), plus a footer tag over all questions. Edit a question -> that question's tag fails; strip marks from some questions only -> `PARTIAL_STRIP`; marks from two different variants in one paper -> `mixed_sources`.
**Leak tracer (why it is strong).** The watermark dies if the leaker photographs or re-types the paper. The question/option *order* does not. For each candidate centre we compute evidence in bits = -log2 P(a random unrelated variant matches this well), exactly: positions ~ Binomial(M, 1/n); relative order uses the exact inversion (Mahonian) distribution so renumbered fragments still work; options ~ 1/k! each. We subtract log2(#centres) (Bonferroni). >=30 bits decisive. Five questions already give ~40 bits.
**Alerts.** Events are stored; the rule counts events per actor in a window (`FAILED_LOGIN`: 3 -> LOW, 5 -> HIGH). Immediate rules for cross-centre access, bad committee auth, honeytoken (CRITICAL). Throttling stops alert floods; 3 serious alerts in 15 min escalate to `SUSPICIOUS_ACTIVITY`. Every alert is written into the audit chain and stores that entry's hash.
**Backups.** `EVB1 | v | salt | nonce | AES-256-GCM`, header is AAD, key = HKDF(master, salt). The archive carries a manifest of per-file SHA-256 + the audit head. Restore refuses unless tag, manifest and file names (no `..`, no absolute paths) are valid, and writes nothing before that.

## 4. Mapping (for the report table)
| Measure | CIA | OWASP Top 10 (2025 names) | STRIDE |
|---|---|---|---|
| HMAC hash-chained audit log + checkpoints | Integrity | Security Logging and Alerting Failures | Repudiation, Tampering |
| Keyed fingerprint + Merkle verification | Integrity | Software or Data Integrity Failures | Tampering |
| File SHA-256 digests | Integrity | Software or Data Integrity Failures | Tampering |
| Centre variants + leak tracer + watermark | Confidentiality (deterrence/accountability) | Broken Access Control, Security Logging and Alerting Failures | Information disclosure, Repudiation |
| Alerts + honeytoken hook | Confidentiality | Security Logging and Alerting Failures | Information disclosure, Elevation of privilege |
| Encrypted verified backups | Confidentiality, Integrity, Availability (recovery) | Cryptographic Failures, Software or Data Integrity Failures | Information disclosure, Tampering, DoS |
| Parameterised SQL everywhere (`?` placeholders) | Integrity | Injection | Tampering |

## 5. Tests (70 passing) - highlights for "testing evidence"
audit: modify / delete / reorder / SHA-256-only rebuild / tail truncation / forged checkpoint / 8 threads x 25 writes. variants: 30 centres all distinct, min Hamming distance, deterministic rebuild, restore original order, answer key, tamper localisation (positions 5 and 12), registry encryption hook. watermark: intact, edited question, edited option, whitespace reflow (no false alarm), stripped, partially stripped, reordered, cropped footer, forged mark, wrong key, stitched copy, multi-page PDF. tracer: full copy, marks removed, retyped lowercase + edits, 5-question fragment, renumbered fragment, all 10 centres identified, unrelated document inconclusive, wrong bank accuses nobody, collusion heuristic (+ no false positive). alerts/backup/dashboard: thresholds, windows, throttle, escalation, honeytoken, bit flips in every header field, wrong key, truncation, path traversal, nonce uniqueness.

## 6. Honest limitations (put these in the report)
* Zero-width/hidden-text marks disappear on photo, print-and-scan or re-typing; that is why order tracing exists. Order tracing needs the leaked text to be readable (OCR a photo first).
* PDF analysis reads text from PDFs generated by `render_pdf`; arbitrary PDFs/scans are out of scope.
* Watermark tags are 32-bit (compact invisible payload) - fine against casual tampering, not against an attacker who can try billions of guesses.
* Collusion detection is a **heuristic** (union coverage of positions); it is not a proven collusion-resistant code (e.g. Tardos). Stitched papers that were renumbered lose the absolute-position evidence.
* A hash chain only proves that history was not changed *after* the last checkpoint you kept; keep checkpoints off the server.
* The MySQL path uses standard DB-API + `schema_mysql.sql` but was **not run against a live MySQL server** here (SQLite path is fully tested). Test it once on your machine.
* Statistics assume the secret order is uniformly random; they say "unlikely by chance", not "proof of guilt" - combine with the audit log in an investigation.

## 7. Likely viva questions
1. *Why HMAC and not SHA-256 in the chain?* Anyone with DB access can recompute SHA-256 for every later row; HMAC needs the secret key.
2. *Can someone delete the last entries?* Not detectable by the chain alone; signed checkpoint kept elsewhere detects it.
3. *Why Merkle tree?* To say which question changed; leaf/inner domain separation prevents second-preimage tricks.
4. *Why is the fingerprint keyed?* Otherwise anyone could compute a "valid" fingerprint and frame another centre.
5. *Watermark removed - now what?* Question order + option order still identify the centre (bits of evidence).
6. *What does 40 bits mean?* Chance that a random unrelated variant matches this well is about 1 in 10^12 (after the Bonferroni correction).
7. *Why not just random permutations?* Two random orders can accidentally agree on many positions; the distance rule guarantees every pair differs a lot.
8. *Honeytoken false positives?* No legitimate workflow touches decoys; `touch()` is the only entry point and returns a fake response silently.
9. *Where are the keys?* Environment/secret store, separate keys per purpose derived with HKDF, never in the DB.
10. *Is ExamLock/this secure?* Standard primitives (HMAC-SHA256, AES-GCM, HKDF) are used for all security claims; the experimental parts are for traceability and are not claimed to replace reviewed algorithms.

## 8. Notes on the shared proposal document (suggested fixes)
* Section numbering jumps from 7.3 to 7.5.
* Fingerprint wording: "SHA-256" -> "HMAC-SHA256 fingerprint plus plain SHA-256 payload digest".
* "Unauthorized Resource Exploration" is not a STRIDE category; present it as an additional threat that maps to Information disclosure / Elevation of privilege.
* Say explicitly that audit hashes are HMAC-chained with an external checkpoint, and that all keys are kept outside MySQL.

## 9. Integration with app/crypto (workflow.py)
`ExamWorkflow` connects the variants to Adina's pipeline:
* `publish_exam(exam, bank, centres, aes_key, examlock_key)` -> one variant per centre -> `encrypt_exam(payload, aes_key, examlock_key, aad)` -> `storage/encrypted/<exam>/<centre>.evp` + `.nonce`, SHA-256 digest registered, audit entries written.
* `release(exam, centre, aes_key, examlock_key, out_pdf, title)` -> digest check -> `decrypt_exam(...)` -> fingerprint check -> watermarked PDF -> audit entry. Every failure gives the same vague `ReleaseError`, an audit entry and an `INTEGRITY_FAILURE` alert. If the audit entry cannot be written, no PDF is released (fail closed).
* AAD = exam id + centre id + variant id, so a package copied into another centre's slot fails AES-GCM.
* Keys come from the caller (`key_manager.restore_key_material` after two committee shares). `centre_id` must come from the session, not the request.
* The nonce returned by `encrypt_exam` is stored next to the package and is needed for `decrypt_exam`.
Demo: `python scripts/exam_workflow_demo.py`. Tests: `tests/integrity/test_workflow.py` (runs with a fake pipeline always, and with the real one when `app/crypto/pipeline.py` exists).

## 10. EL-Core: our own algorithm (elcore.py)
**Why:** the course asks for our own mechanism, not only existing primitives. The two algorithmic parts of this module, the centre-bound question ORDER generator and the variant FINGERPRINT (EL-FP), run on EL-Core. There is no SHA, HMAC or AES inside `elcore.py`.
**Built from:** add mod 2^64, rotate, XOR, and a key-dependent S-box we generate ourselves.
1. *Permutation P* on 4 x 64-bit words, 16 rounds. A round = two ARX column steps (rotations 19, 43, 7, 37), a round constant, a byte-wise S-box layer on two words (the pair alternates), and a cross-feed rotation of the words. Every step is a bijection.
2. *Key schedule*: stage 1 (ARX only, 24 rounds) drives a Fisher-Yates shuffle that builds the S-box, so every key gets a different S-box.
3. *Constants*: fractional bits of sqrt(prime), nothing up our sleeve.
4. *Mode*: sponge-like (rate 2 words, capacity 2 words). The permutation, S-box generation and constants are ours; the sponge structure itself is public knowledge.
5. *ELStream*: key + label -> unbiased random numbers -> centre-bound order of questions and options and the variant id.
6. *EL-FP*: one fingerprint per question (position included) and one root over all of them (exam, centre, variant, leaves). Order-sensitive, localises the changed question, checked in `verify_payload` next to the HMAC fingerprint.
**Evidence** (`python scripts/elcore_report.py`, `tests/integrity/test_elcore.py`): flipping one input bit changes 50.1% of output bits, one key bit 50.2%; full diffusion after 2 rounds (16 used as margin); 20000 inputs -> 20000 different outputs; chi-square uniformity tests pass (generator, all 24 orderings of 4 items, item at position 0), 60/60 runs with different keys; monobit 49.92%.
**Honest status (say this in the viva):** educational, experimental design; ARX + S-box and sponge-like designs exist in the literature, so we do not claim it is new to the world, only that we designed and tested it ourselves. It has had no professional cryptanalysis and the tests are not a security proof. The trusted layers stay: AES-256-GCM (Adina's pipeline, backups) and the HMAC audit chain. The 32-byte EL-Core keys come from a standard KDF (HKDF).
**Viva answers:** *Why not just HMAC?* Course requirement for our own mechanism; HMAC stays next to it for the audit chain. *How do you know it mixes well?* Avalanche, key sensitivity, collision and chi-square tests above. *Is it secure?* Not proven; experimental by design.

## 11. The whole system (app/distribution/service.py)
`ExamVaultService` connects Ahmed's `Auth` + `Approvals`, Adina's `app.crypto` and this module into ONE flow:
`publish_exam` (admin; 3 Shamir shares assigned one per committee member, never stored) -> `approve` (committee; the share must be the one assigned to that member) -> `release_exam` (admin; needs 2 different approvals, rebuilds the keys and checks that they decrypt a stored package) -> `download` (centre id from the SESSION; decrypt, verify the variant fingerprint, watermark, PDF) -> leak trace.
Refusals (no session, wrong role, duplicate or foreign share, release without approvals, download before release, other centre's paper, decoy file, failed logins) write an audit entry and raise an alert. Keys live in memory only and expire (`key_ttl`).
`app/distribution/access.py` (Ahmed) is the simpler flow that stores ciphertext in the `papers` table and returns plain bytes; it has no variants, watermark or leak tracing, so the integrated flow above is the one to demonstrate.
Run `python scripts/full_demo.py` for the complete before/after demonstration and `python -m pytest -q` for all tests (`tests/test_service.py` covers the whole system on SQLite).

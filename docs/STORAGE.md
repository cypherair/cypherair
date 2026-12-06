# Local Storage

## 1. Posture

**Protect every CypherAir-owned local data surface unless a documented technical or security reason keeps it outside a protected domain.** Default-protect, explicit exceptions (§3) — a new persisted surface either joins a protected domain or names its reason here.

## 2. Promises attached to persisted state

- **No Keychain row carries an access control, anywhere.** Every row is an inert sealed blob in the passcode-set, this-device-only class, and every gate is an enclave key. A row an attacker can read is never a row an attacker can open.
- **One sealed root.** The root secret persists only as ciphertext inside one Keychain row, sealed under two enclave keys whose blobs are folded into the same row. The row's public metadata is exactly: the Argon2id salt and parameters of the unlock profile, the root ML-KEM key's blob and public key and the ML-KEM ciphertext, the wrapping key's blob and public key and the ephemeral public key, the blobs and public keys of the identity wrapping key and the identity ML-KEM key, the HKDF salt, the nonce, and the tag. All of it is bound into the seal, so an edited field fails the open; the gates themselves live inside the enclave keys regardless. The root secret is random and never derived from the passphrase: a passphrase change reseals it under new root keys and changes nothing else on the device.
- **Nothing derived from the root is stored.** The wrapping root key, every per-domain key, the identity credential, and the identity envelope factor are HKDF outputs that exist in memory for one session. There are no domain-key rows and no staged domain-key rows.
- **Domain payloads are sealed snapshots, one file per domain.** One AES-256-GCM envelope under the domain's derived key, with the domain and schema bound as authenticated data, written to a temporary file and renamed into place. No generations, no registry, no watermark. Contacts is such a domain like every other: it has no database and no sidecar files.
- **Damage has one destination.** A sealed root without its domain files, or a domain file that is missing or fails to authenticate, is the integrity-failure state ([SECURITY.md](SECURITY.md) §5) — never a bootstrap into empty state and never a default value.
- **`keys` is the key-list source of truth.** It stores only the non-secret key identity projection plus public certificate bytes and the key-level revocation artifact — never handle locators, sealed boxes, or secret material — and is **never silently rebuilt from private-key envelope rows**; expected Secure Enclave handles are derived from stored public certificate bindings at load time and stay in memory only.
- **Every portable private key is one self-contained envelope row**, sealed against the identity wrapping key and the identity ML-KEM key with a fresh ML-KEM encapsulation and a fresh ephemeral P-256 key, or, until an unlock reseals it, against the identity wrapping key alone ([SECURITY.md](SECURITY.md) §3); the row holds no enclave key of its own. An expiry change replaces the row's value in place; there are no pending rows.
- **Custody rows are keyed by a random handle-set id, never a fingerprint** — a deliberate unlinkability property between Keychain rows and key identities. Handle-set ids are Security-layer-private locators: never written to `keys`, logs, UI, exports, or Rust.
- **Reset deletion must reach what a default-account sweep cannot see:** the sealed root and the custody handle store's random-account rows have their own deletion paths. Deleting the sealed root is the only root rotation: every identity key is unusable afterwards by construction, which is why the reset flow, not a rotation flow, is what exists.

## 3. Documented exceptions and prohibitions

- **UserDefaults holds nothing security-relevant.** Everything the unlock prompt needs is read from the sealed root's public metadata before any prompt; protected-after-unlock settings must never grow pre-unlock shadow copies.
- **Self-test reports** are held in process memory, export-only, never persisted; saving one transits the same erased `tmp/` staging every export uses.
- **Files exported to user-selected locations** are the custody boundary: past export, CypherAir makes no protection claim.
- **Contacts runtime-only state is a prohibition, not a location:** the search index, screen search/filter values, tag filters, recipient selection, and pending route state must never become persisted.
- **Temporary artifacts** live under verified-file-protection `tmp/` paths and are swept **once per launch, and never at termination**; the sweep erases only what the running session does not own.
- **No `tmp/` path CypherAir creates is named after what it holds** — every one is a UUID or a fixed component; the name a save is offered under is carried on the artifact in memory and never written to a path the app controls. What the system's export machinery stages between the app and the document picker is outside this guarantee.
- **Erasing a temporary artifact is one policy** for app-owned and engine-owned files alike: unlink the name, overwrite the bytes with zeros. The overwrite is best-effort hygiene; what actually makes a discarded plaintext file unreadable is the file protection class it was created under, and above that, not writing plaintext to disk at all.

---
"@germ-network/twomlspq-swift": patch
---

Roll back PQ bind doors on throw and normalize malformed peer EK errors. A failed bind or post-decrypt throw in `pqRatchetBind`, `pqBootstrapJoin`, or `pqRekeyApply` now leaves the session unchanged, so the same inbound frame can be retried once the failure condition clears. `pqRatchetRespond` maps any ML-KEM encapsulation rejection on a malformed peer EK to `.decryptionFailed` instead of leaking a backend-specific error.

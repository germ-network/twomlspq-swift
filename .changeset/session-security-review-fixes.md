---
"@germ-network/twomlspq-swift": minor
---

Security-review hardening of the session layer. `pqRatchetRespond` and `pqRekeyRespond` throw `.establishmentEnvelopeRequired` while a born-dedicated acceptor still owes its establishment envelope, before consuming the peer's frame. `pqRatchetRespond` writes its state back only once the round succeeds, so a throw after decrypt leaves the session unchanged and the same EK can be answered on retry. `CTSeal.open` reports an `enc` of the wrong length as `.decryptionFailed` instead of a backend-specific CryptoKit or BoringSSL error; the expected length is the new public `MLKEM768KEM.ciphertextByteCount`. Reported by Noah Weinberger ([@noahwlono](https://github.com/noahwlono), [@noahweinberger2003.bsky.social](https://bsky.app/profile/noahweinberger2003.bsky.social)).

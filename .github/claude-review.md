<!-- Guidance for .github/workflows/claude-code-review.yml, read from the base branch. -->

# Review guidance: ArkavoMediaKit

This Swift package packages and plays protected media (FairPlay HLS and TDF). Creator, arkavo-ios
and other apps use it, and their viewers and the license service read what it writes, so its public
API, package format and error cases are contracts. `docs/fairplay-key-envelope.md` and the README's
package profile section describe the format.

- Keys and IVs come from the system's random source, and protection fails rather than use an
  unfilled one. The envelope profile never falls back to an RSA or platform KAS key.
- Playback and packaging fail closed: a malformed manifest, component list or key identifier, or a
  failed verification, must never be accepted. A package the viewer would refuse is never written.
- A failed or cancelled protection leaves no file.
- SPC, CKC, content keys, wrapped keys, IVs, tokens and session ids must not reach the console,
  logs or errors. Errors carry the HTTP status or a fixed reason, never the server's response.
- Requests that carry the bearer token follow no redirect.
- A public API, package format or behavior change needs a matching version and a note for the apps
  that use it.
- This repository is public. In review comments, describe a security problem only as far as the fix
  needs; do not write out exploit steps.

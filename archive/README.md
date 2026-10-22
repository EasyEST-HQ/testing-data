# Archive

Files kept for later comparison. Nothing maintains them and nothing reads them.

## compiled

- The 39 files of `compiled/` in easyest-policy, the output of its Python policy compiler.
- The Python compiler is retired in easyest-policy#107, and the Rust compiler compiles to memory only.
- They come from easyest-policy commit `0339c18`, and their bytes are unchanged.
- Each file holds an `authored_sha256` digest, a hash of the policy text and not a secret, so the secret scan skips lines with that name.

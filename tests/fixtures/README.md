Throwaway RSA keys that sign the ID tokens in `tests/sign_in.rs`. They were generated for
these tests, sign nothing anywhere else, and are not secrets. `key-*.n` holds each key's
modulus, base64url, as the stand-in provider publishes it in its key set.

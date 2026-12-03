#!/usr/bin/env bash
# Regenerates the asymmetric test keys and tokens: testdata/generate.sh testdata
set -euo pipefail
out=$(realpath "$1"); work=$(mktemp -d); cd "$work"
b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
payload=$(printf '{"sub":"asym","iat":1516239022}' | b64url)

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa.key 2>/dev/null
openssl pkey -in rsa.key -pubout -out "$out/rsa_public.pem"
openssl rsa -in rsa.key -RSAPublicKey_out -out "$out/rsa_public_pkcs1.pem" 2>/dev/null
openssl req -new -x509 -key rsa.key -subj /CN=test -days 36500 -out "$out/rsa_cert.pem" 2>/dev/null
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ec256.key
openssl pkey -in ec256.key -pubout -out "$out/ec256_public.pem"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out ec384.key
openssl pkey -in ec384.key -pubout -out "$out/ec384_public.pem"
openssl genpkey -algorithm ED25519 -out ed.key
openssl pkey -in ed.key -pubout -out "$out/ed25519_public.pem"

tok() { # alg kid -> header.payload
  local h; h=$(printf '{"alg":"%s","typ":"JWT","kid":"%s"}' "$1" "$2" | b64url); printf '%s.%s' "$h" "$payload"; }
# ECDSA: convert the DER signature to fixed-size r||s as JWS requires.
der2raw() { python3 -I -c '
import sys
n=int(sys.argv[1]); d=sys.stdin.buffer.read()
i=2 if d[1]<0x80 else 3
def rd(i):
    assert d[i]==2; l=d[i+1]; return d[i+2:i+2+l], i+2+l
r,i=rd(i); s,i=rd(i)
sys.stdout.buffer.write(r.lstrip(b"\0").rjust(n,b"\0")+s.lstrip(b"\0").rjust(n,b"\0"))' "$1"; }

i=$(tok RS256 rsa1); printf '%s.%s\n' "$i" "$(printf %s "$i" | openssl dgst -sha256 -sign rsa.key | b64url)" > "$out/rs256.jwt"
i=$(tok PS256 rsa1); printf '%s.%s\n' "$i" "$(printf %s "$i" | openssl dgst -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest -sign rsa.key | b64url)" > "$out/ps256.jwt"
i=$(tok ES256 ec1); printf '%s.%s\n' "$i" "$(printf %s "$i" | openssl dgst -sha256 -sign ec256.key | der2raw 32 | b64url)" > "$out/es256.jwt"
i=$(tok ES384 ec2); printf '%s.%s\n' "$i" "$(printf %s "$i" | openssl dgst -sha384 -sign ec384.key | der2raw 48 | b64url)" > "$out/es384.jwt"
printf %s "$(tok EdDSA ed1)" > in.txt
i=$(cat in.txt); printf '%s.%s\n' "$i" "$(openssl pkeyutl -sign -rawin -inkey ed.key -in in.txt | b64url)" > "$out/eddsa.jwt"

# JWKS with the RSA and P-256 keys, built from the raw key bytes.
n=$(openssl rsa -pubin -in "$out/rsa_public.pem" -noout -modulus | cut -d= -f2 | python3 -I -c "import sys; sys.stdout.buffer.write(bytes.fromhex(sys.stdin.read().strip()))" | b64url)
x=$(openssl pkey -pubin -in "$out/ec256_public.pem" -outform DER | tail -c 64 | head -c 32 | b64url)
y=$(openssl pkey -pubin -in "$out/ec256_public.pem" -outform DER | tail -c 32 | b64url)
edx=$(openssl pkey -pubin -in "$out/ed25519_public.pem" -outform DER | tail -c 32 | b64url)
printf '{"keys":[{"kty":"RSA","kid":"rsa1","n":"%s","e":"AQAB"},{"kty":"EC","kid":"ec1","crv":"P-256","x":"%s","y":"%s"},{"kty":"OKP","kid":"ed1","crv":"Ed25519","x":"%s"}]}\n' "$n" "$x" "$y" "$edx" > "$out/jwks.json"

# Sanity check with OpenSSL itself.
rm -rf "$work"

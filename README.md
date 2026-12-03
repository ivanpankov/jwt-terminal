# jwt-terminal

A terminal UI for inspecting and editing JSON Web Tokens, modelled on [jwt.io](https://www.jwt.io/). Written in Rust with [Ratatui](https://ratatui.rs).

- Paste a token on the left and see the decoded header and payload on the right.
- Edit the header or payload and the signed token on the left is regenerated.
- Enter a secret to verify the signature (`✓ Signature verified` / `✗ Invalid signature`).
- Mouse support, clipboard copy, and undo/redo.

## Build and run

Requires a recent stable Rust toolchain.

```sh
cargo run --release
cargo run --release -- <TOKEN> --secret <SECRET>
```

With no arguments it starts with the jwt.io sample token and the secret `a-string-secret-at-least-256-bits-long`, unless `JWT_DEFAULT_TOKEN` is set (see below).

```
Usage: jwt-terminal [TOKEN] [OPTIONS]

Options:
  -s, --secret SECRET     HMAC secret, or public key (PEM/JWK) for RS/PS/ES/EdDSA
  -f, --secret-file FILE  Read the secret or public key from a file
  -b, --base64-secret     The HMAC secret is base64-encoded
  -t, --token-file FILE   Open the token from FILE; Ctrl+S saves it back there
                          (default: token.jwt, created on first save)
  -h, --help              Show this help
```

### Secret from the environment or `.env`

Without `-s` or `-f`, the secret is read from the `JWT_SECRET` environment variable, or from a `.env` file in the current directory:

```sh
cp .env.example .env   # then fill in JWT_SECRET
```

| Variable | Meaning |
|---|---|
| `JWT_SECRET` | HMAC secret, or a public key (PEM, JWK or JWKS). Double-quoted values may span several lines, so a PEM key fits. |
| `JWT_SECRET_BASE64` | `true` if the HMAC secret is base64-encoded (same as `-b`). |
| `JWT_TOKEN_FILE` | File the token is opened from and saved to (same as `-t`; default `token.jwt`). |
| `JWT_DEFAULT_TOKEN` | Token to open when none is given on the command line and the token file doesn't exist (instead of the jwt.io sample). |

Command-line options win over environment variables, which win over `.env`. Empty values are ignored. `.env` is git-ignored; only `.env.example` is committed.

## Usage

The window has four panes: the encoded token (left), the decoded header and payload (right), and the secret used for signing and verification (bottom right).

| Input | Action |
|---|---|
| `Tab` / `Shift+Tab` | Next / previous pane |
| Mouse click | Focus a pane and place the cursor |
| Mouse wheel | Scroll the pane under the pointer |
| Scrollbar (click or drag) | Shown on a pane's right border when its text doesn't fit |
| `Ctrl+Y` or **Copy** button | Copy the token to the clipboard |
| `Ctrl+S` or **Save** button | Save the token to the token file (see below) |
| `Ctrl+Z` | Undo |
| `Ctrl+R` / `Ctrl+Shift+Z` | Redo (`Ctrl+Shift+Z` needs a terminal that reports it) |
| Arrows, `Home`, `End`, `Ctrl+A`, `Ctrl+E` | Move the cursor |
| `PageUp` / `PageDown` | Move the cursor by one screen |
| `Backspace`, `Delete`, `Ctrl+U` | Delete (`Ctrl+U` clears to the start of the line) |
| `Ctrl+Q` / `Ctrl+C` | Quit |

Pasting works with the terminal's normal paste (bracketed paste is enabled).

### How editing behaves

- **Header/payload edits** are re-signed with the current secret and the token pane updates immediately. If the JSON is invalid, the pane is outlined in red and the token is left unchanged.
- **Without a secret** the token is not regenerated (except for `alg: none`).
- **Changing the secret** re-verifies a pasted token without modifying it. After you have edited the header or payload, changing the secret re-signs the token instead.
- **Algorithms:** HS256, HS384, HS512 and `none` can be signed and verified. RS256/384/512, PS256/384/512, ES256, ES384 and EdDSA are verified with a public key but cannot be re-signed.

### Clipboard

Copying uses the system clipboard (X11 or Wayland). If that is unavailable, for example over SSH, it falls back to the terminal's OSC 52 escape sequence, which requires terminal support (in tmux: `set -g set-clipboard on`).

Because the mouse is captured, use `Shift`+drag to select text with your terminal's native selection.

### Saving the token

`Ctrl+S` writes the current token to the token file: the path given with `-t` / `--token-file`, or `JWT_TOKEN_FILE`, or `token.jwt` in the current directory. The file is overwritten, and a new file is created readable only by you (mode `600`). When started without a `TOKEN` argument, the token file is opened if it exists, so you pick up where you left off. `token.jwt` is git-ignored.

### Undo/redo

Each pane has its own history. Consecutive typing or deleting is grouped into one step. Undoing in the header or payload pane also regenerates the token.

## Development

```sh
cargo test
```

| File | Purpose |
|---|---|
| `src/jwt.rs` | Decode, encode, sign and verify |
| `src/keys.rs` | Public key parsing (PEM, certificate, JWK, JWKS) |
| `src/claims.rs` | `iat` / `nbf` / `exp` parsing and formatting |
| `src/dotenv.rs` | Minimal `.env` reader |
| `src/app.rs` | State and the sync logic between panes |
| `src/editor.rs` | Small wrapping text editor with undo/redo |
| `src/clipboard.rs` | Clipboard with OSC 52 fallback |
| `src/ui.rs` | Ratatui layout and rendering |

## Security note

Tokens and secrets are processed locally and never sent anywhere. Avoid pasting production secrets into shared terminals or recorded sessions.

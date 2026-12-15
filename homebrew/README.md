# Ottto Homebrew Tap Contract

This directory documents the Homebrew tap publishing path for the Ottto local
platform. The tap formula is generated from a stable
`release-manifest.json`; do not hand-write URLs or checksums.

The public tap is `ottto-ai/tap` (GitHub repository `ottto-ai/homebrew-tap`):

```bash
brew install ottto-ai/tap/ottto
brew services start ottto
ottto --no-autostart status --json
```

Homebrew documents taps as Git repositories that can store formulae under a
`Formula/` directory, and formulae support pinned `url`/`sha256`, `service do`,
`test do`, and `caveats` blocks. Keep the generated formula in
`Formula/ottto.rb` in the tap repository.

## Generate Formula

After `macos_package.sh`, notarization, `macos_release_gate.sh`, and
`macos_stable_preflight.sh` pass for the exact stable manifest, generate the
tap formula:

```bash
./scripts/homebrew_formula.sh \
  --manifest dist/macos/release-manifest.json \
  --output /path/to/homebrew-tap/Formula/ottto.rb
```

The generator refuses a manifest unless it:

- uses schema version `1`, product `ottto-local-platform`, and channel
  `stable`
- advertises `homebrew` in `supported_install_owners`
- points rollback metadata at the immutable stable version prefix and stable
  `latest/release-manifest.json`
- includes exactly one macOS CLI artifact and exactly one macOS daemon artifact
  for Apple Silicon
- pins HTTPS zip artifact URLs under the rollback immutable prefix, not
  `latest/`
- carries 64-character lowercase SHA-256 values
- marks CLI and daemon artifacts as signed, notarized, and Gatekeeper-assessed

The formula installs the public CLI as `ottto` and the service executable as
`ottto-service`. Current release archives still carry the daemon helper inside
the daemon resource; the formula renames the installed executable and does not
install a public `ottto-service` alias.

## Service Lifecycle

The formula is Ottto's headless variant, for a Mac without `Ottto.app`. Its
service uses the per-user launchd label `net.ottto.service`, the same label
as the app, and runs:

```bash
ottto-service serve --socket "$HOME/Library/Application Support/Ottto/ottto-service.sock"
```

The job keeps these arguments across upgrades and rollbacks. If the legacy
address exceeds macOS's socket limit, the current service recognizes that
default and uses the same short per-user socket as the CLI. The previous
stable release can use the same registered job on homes where its legacy
socket fits. Oversized homes require a release that supports the short
socket. If you set `OTTTO_LOCAL_PLATFORM_SUPPORT_DIR` for a short-path install,
use the same support directory for the service and the CLI.

On a Mac without the app, use Homebrew to manage that service:

```bash
brew services start ottto
brew services restart ottto
brew services stop ottto
```

The CLI should be checked after the service starts:

```bash
ottto --no-autostart status --json
```

One Ottto per Mac, and the app wins. A Homebrew `serve` started while this
user's installed `Ottto.app` is running hands over: it waits, holding no
state, for the app to take its service back (up to 180 s), and serves if the
app quits or does not take over. The app then offers to remove the formula.
With the app quit, the Homebrew service keeps running. On a Mac with the app, don't run `brew services` for ottto; remove the
formula with `brew uninstall ottto`. See
[docs/install.md](../docs/install.md#two-variants-one-per-mac).

## Update And Uninstall

Homebrew-managed installs update only through Homebrew:

```bash
brew update
brew upgrade ottto
```

Stop the service before uninstalling:

```bash
brew services stop ottto
brew uninstall ottto
```

Do not make `ottto update` overwrite Homebrew-managed files. Runtime update
checks should keep reporting the owner-aware command:

```bash
brew update && brew upgrade ottto
```

## Tap QA

Run these checks from a clean Apple Silicon Mac before publishing a stable tap
change:

```bash
cd /path/to/homebrew-tap
ruby -c Formula/ottto.rb
brew update
brew install --build-from-source ./Formula/ottto.rb
brew services start ottto
ottto --no-autostart status --json
brew services restart ottto
ottto --no-autostart doctor --json
brew update && brew upgrade ottto
brew services stop ottto
brew uninstall ottto
```

Attach the formula diff, `ruby -c`, install, service start, status, update, and
uninstall output to the stable release record.

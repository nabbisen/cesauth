# Prerequisites

You can run cesauth completely on your own computer. A Cloudflare account is
only needed for [deploying](../deployment/production.md).

## Tools

| Tool | Version | For |
|---|---|---|
| Rust, installed with [`rustup`](https://rustup.rs/) | Chosen by `rust-toolchain.toml` | Everything |
| Trunk | 0.21.14 | Building the browser app |
| Node.js with `npm` | 22 or newer | Installing wrangler |
| wrangler | Chosen by `package.json` | Running the Worker |
| `make`, `curl`, `jq` | Any | Building, and the examples |
| `openssl` | 3 or newer | Generating keys. The one that comes with macOS does not support Ed25519; install `openssl@3`. |

The examples are written for `bash` or `zsh`.

## Get the code

```sh
git clone https://github.com/nabbisen/cesauth.git
cd cesauth
npm ci
cargo install trunk --version 0.21.14 --locked
```

Trunk 0.21.14 does not compile with GCC 16. If the installation ends with an
error in `libdeflate-sys`, download the finished program from
[its release page](https://github.com/trunk-rs/trunk/releases/tag/v0.21.14)
and put it in a directory of your `PATH`.

`rustup` downloads the right Rust version, with its WebAssembly target, when
you first use `cargo` here.

All commands in this book start in this directory. They call `wrangler`
directly, so run this once in **each new terminal**:

```sh
export PATH="$PWD/node_modules/.bin:$PATH"
wrangler --version        # must show the version from package.json
```

Do not install wrangler globally and do not use `npx wrangler`. Either can
run another version without telling you.

## Check that it builds

```sh
cargo test -p cesauth-core -p cesauth-adapter-test
```

This needs neither wrangler nor Cloudflare. If you only want to work on the
rules in `core`, you are ready.

Next: [First local run](./first-local-run.md).

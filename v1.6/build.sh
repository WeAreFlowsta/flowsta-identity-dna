#!/bin/bash

# Build script for Flowsta Identity DNA v1.6
#
# v1.6 (Holochain 0.7.1): the `devices` zome exactly as v1.6 has it,
# agent_linking from the flowsta-agent-linking crate (branch holochain-0.7,
# at the commit named below),
# and the new `names` zome: usernames as statements signed by a names key
# that the root key in this network's properties named. The unused `users`
# and `sites` zomes of v1.5 are not in it.
#
# Prerequisites:
#   - hc CLI 0.7.1 (cargo install holochain_cli --version 0.7.1), reachable
#     as `hc-0.7` or named in $HC
#   - Rust 1.94 or newer with the wasm32 target (rust-toolchain.toml pins it)
#   - flowsta-agent-linking on its holochain-0.7 line, cloned at
#     ../../flowsta-agent-linking/

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
AGENT_LINKING_DIR="$SCRIPT_DIR/../../flowsta-agent-linking"

echo "Building Flowsta Identity DNA v1.6"

if ! command -v ${HC:-hc-0.7} &> /dev/null; then
    echo "Error: Holochain CLI (hc) not found"
    echo "Install with: cargo install holochain_cli --version 0.7.1"
    exit 1
fi
if [ ! -d "$AGENT_LINKING_DIR" ]; then
    echo "Error: flowsta-agent-linking not found at $AGENT_LINKING_DIR"
    exit 1
fi

mkdir -p workdir

# The agent_linking zomes are part of this network's rules: the checkout
# they are built from must be exactly this commit, with nothing changed.
AGENT_LINKING_REV="c2f3b1343d43744d88e98427989e2f95c880051c"
if [ "$(git -C "$AGENT_LINKING_DIR" rev-parse HEAD)" != "$AGENT_LINKING_REV" ] || [ -n "$(git -C "$AGENT_LINKING_DIR" status --porcelain -- integrity coordinator Cargo.toml Cargo.lock)" ]; then
    echo "Error: $AGENT_LINKING_DIR is not a clean checkout of flowsta-agent-linking at $AGENT_LINKING_REV"
    exit 1
fi

echo "Building agent_linking zomes from flowsta-agent-linking..."
RUSTFLAGS='--cfg getrandom_backend="custom"' CARGO_TARGET_DIR="$AGENT_LINKING_DIR/target" \
    cargo build --release --target wasm32-unknown-unknown \
    --manifest-path "$AGENT_LINKING_DIR/Cargo.toml"

echo "Building devices and names zomes..."
RUSTFLAGS='--cfg getrandom_backend="custom"' CARGO_TARGET_DIR=target \
    cargo build --release --target wasm32-unknown-unknown

echo "Copying WASM files and manifests..."
cp "$AGENT_LINKING_DIR/target/wasm32-unknown-unknown/release/flowsta_agent_linking_integrity.wasm" workdir/agent_linking_integrity.wasm
cp "$AGENT_LINKING_DIR/target/wasm32-unknown-unknown/release/flowsta_agent_linking_coordinator.wasm" workdir/agent_linking_coordinator.wasm
for z in devices_integrity devices_coordinator names_integrity names_coordinator; do
    cp "target/wasm32-unknown-unknown/release/$z.wasm" workdir/
done
cp dna.yaml happ.yaml workdir/

echo "Packing DNA..."
${HC:-hc-0.7} dna pack workdir
echo "Packing hApp..."
${HC:-hc-0.7} app pack workdir

# The same zomes under another root key: a network of its own.
#   staging: Flowsta's staging servers and staging builds.
#   test:    the key of the seed SHA-256("flowsta-names-root-development"),
#            which anyone can work out; the tests sign with it.
PRODUCTION_ROOT="zfTi0I1e0yQg0kDEzjAmXXn0rYHAJCRg+orm2Kb57P8="
variant() {
    local dir="workdir-$1" root="$2"
    rm -rf "$dir" && mkdir -p "$dir"
    cp workdir/*.wasm happ.yaml "$dir/"
    grep -q "names_root: \"$PRODUCTION_ROOT\"" dna.yaml || { echo "Error: dna.yaml does not name the production root key"; exit 1; }
    sed "s|names_root: \"$PRODUCTION_ROOT\"|names_root: \"$root\"|" dna.yaml > "$dir/dna.yaml"
    ${HC:-hc-0.7} dna pack "$dir" > /dev/null
    ${HC:-hc-0.7} app pack "$dir" > /dev/null
}
variant staging "odOcJyqxQLvRjzb4C6pixYmGR3FZPinoCScHmINCE64="
variant test "fHZLvoWGtRSyT/s1t5zpt32jULpH1DzQrrFk+HNYyJM="

echo ""
echo "Build complete!"
echo "  - production: workdir/flowsta_identity_v1_6_happ.happ"
echo "  - staging:    workdir-staging/flowsta_identity_v1_6_happ.happ"
echo "  - test:       workdir-test/flowsta_identity_v1_6_happ.happ"
sha256sum workdir/flowsta_identity_v1_6_happ.happ workdir-staging/flowsta_identity_v1_6_happ.happ workdir-test/flowsta_identity_v1_6_happ.happ

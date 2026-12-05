#!/usr/bin/busybox sh
set -eu

finish() {
    status=$?
    trap - EXIT
    echo "PTLC_ABI_DONE $status"
    /usr/bin/busybox poweroff -f
    exit "$status"
}
trap finish EXIT

export PATH=/ptlc/toolchain/bin:/usr/bin:/usr/sbin:/bin:/sbin
export LC_ALL=C
/usr/bin/busybox --install -s /usr/bin
mkdir -p /ptlc/tmp
export TMPDIR=/ptlc/tmp
export CARGO_HOME=/ptlc/cargo-home CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0
export CARGO_PROFILE_RELEASE_STRIP=none CARGO_TERM_COLOR=never
export ZIG_GLOBAL_CACHE_DIR=/ptlc/zig-cache ZIG_LOCAL_CACHE_DIR=/ptlc/zig-local

cat > /ptlc/cc <<'SH'
#!/usr/bin/busybox sh
for argument do
    shift
    case "$argument" in
        --target=aarch64-unknown-linux-musl|-Wl,--fix-cortex-a53-843419) ;;
        *) set -- "$@" "$argument" ;;
    esac
done
exec /ptlc/zig/zig cc -target aarch64-linux-musl "$@"
SH
cat > /ptlc/ar <<'SH'
#!/usr/bin/busybox sh
exec /ptlc/zig/zig ar "$@"
SH
chmod 700 /ptlc/cc /ptlc/ar
ln -sf ld-musl-aarch64.so.1 /lib/libc.musl-aarch64.so.1
ln -sf ../../lib/ld-musl-aarch64.so.1 /usr/lib/libc.so
ln -sf libgcc_s.so.1 /usr/lib/libgcc_s.so
export CC=/ptlc/cc AR=/ptlc/ar
export RUSTFLAGS="-C linker=/ptlc/cc -C linker-flavor=gcc -C link-self-contained=no -C target-feature=-crt-static -C link-arg=-L/usr/lib"

echo PTLC_ABI_PLATFORM
uname -srm
cat /proc/net/dev
rustc -vV
cargo --version
/ptlc/zig/zig version

cd /ptlc/bundle/workspace
echo PTLC_ABI_LOCK
sha256sum Cargo.lock
echo PTLC_ABI_BUILD
cargo build --offline --locked --release --jobs 4 -p ptlc-crypto-core-ffi
echo PTLC_ABI_LIBRARY
sha256sum target/release/libptlc_crypto_core_ffi.so

cd ptlc-crypto-core
library_dir=../target/release
if [ "$#" -eq 0 ]; then
    set -- c11 c++20
fi
for dialect in "$@"; do
    case "$dialect" in
        c11) compiler=cc; language=c; set -- ;;
        c++20) compiler=c++; language=c++; set -- -fno-exceptions -fno-rtti ;;
        *) echo "Unsupported ABI caller dialect: $dialect" >&2; exit 1 ;;
    esac
    echo "PTLC_ABI_CALLER $dialect"
    for driver in conformance nom_original; do
        /ptlc/zig/zig "$compiler" -target aarch64-linux-musl -x "$language" "-std=$dialect" "$@" \
            -pedantic-errors -Wall -Wextra -Werror -I ffi/include "ffi/tests/$driver.c" \
            -c -o "$library_dir/$driver.o"
        /ptlc/zig/zig cc -target aarch64-linux-musl "$library_dir/$driver.o" \
            -L "$library_dir" -lptlc_crypto_core_ffi '-Wl,-rpath,$ORIGIN' \
            -o "$library_dir/$driver"
    done
    "$library_dir/conformance" /ptlc/abi-fixtures/legacy.bin
    "$library_dir/conformance" /ptlc/abi-fixtures/extended.bin
    "$library_dir/nom_original" /ptlc/abi-fixtures/nom-original.bin
done

#!/usr/bin/env bash
# Abridged from conda-forge eon-feedstock @9ed0d47 (recipe/build.sh).

set -o xtrace -o nounset -o pipefail -o errexit

export CARGO_HOME="${SRC_DIR}/.cargo-home"
mkdir -p "${CARGO_HOME}"

if [[ "${build_platform}" == "${target_platform}" ]]; then
    unset CARGO_BUILD_TARGET
fi

python3 "${RECIPE_DIR}/prepare_expanded_sources.py"

(
    cd subprojects/rginstanton
    cargo-bundle-licenses --format yaml --output "${SRC_DIR}/rginstanton-THIRDPARTY.yml"
)

# Remove wrap files so meson does not fetch subprojects that conda already
# provided, or that prepare_expanded_sources.py laid out on disk.
rm -f subprojects/xtb.wrap
rm -f subprojects/rginstanton.wrap

export PKG_CONFIG_PATH="${PREFIX}/lib/pkgconfig:${PKG_CONFIG_PATH:-}"

tee native.ini <<EOF2
[binaries]
python = '${PREFIX}/bin/python'
EOF2

meson setup -Dpython.install_env=prefix \
    --native-file native.ini \
    -Dwith_rginstanton=true \
    ${MESON_ARGS} build
meson compile -C build -v
meson install -C build

if [[ "$(uname)" == "Darwin" ]]; then
    rm -f "${PREFIX}/lib/libstale.dylib"
fi

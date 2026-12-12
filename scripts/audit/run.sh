#!/usr/bin/env bash
# bash run.sh [--fetch] OUTPUT [CACHE]
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
source "$here/g03.lock"
fetch=0
if [[ ${1:-} == --fetch ]]; then fetch=1; shift; fi
if [[ $# -lt 1 || $# -gt 2 ]]; then
    echo "usage: bash run.sh [--fetch] OUTPUT [CACHE]" >&2
    exit 2
fi
cache=${2:-"$HOME/.cache/threshold-mldsa-g03"}
get_archive() {
    local url=$1 archive=$2 expected=$3 part
    if ((fetch)) && [[ ! -f "$archive" ]]; then
        mkdir -p "$cache"
        part=$(mktemp "$cache/download.XXXXXXXX")
        curl --fail --silent --show-error --location --retry 3 --max-time 120 "$url" -o "$part"
        echo "$expected  $part" | sha256sum -c -
        mv -n "$part" "$archive"
    fi
    echo "$expected  $archive" | sha256sum -c -
}
get_archive "https://codeload.github.com/malb/lattice-estimator/tar.gz/$ESTIMATOR_SHA" \
    "$cache/estimator.tar.gz" "$ARCHIVE_SHA256"
get_archive "https://codeload.github.com/pq-crystals/security-estimates/tar.gz/$CRYSTALS_SHA" \
    "$cache/dilithium.tar.gz" "$CRYSTALS_ARCHIVE_SHA256"
if ((fetch)); then docker pull --platform linux/amd64 "$SAGE_IMAGE"; fi
image_id=$(docker image inspect --format '{{.Id}}' "$SAGE_IMAGE")
[[ $image_id == "$IMAGE_ID" ]] || { echo "unexpected image ID" >&2; exit 1; }
# A fresh directory prevents stale or partially overwritten evidence.
mkdir "$1"
out=$(cd "$1" && pwd)
mkdir "$out/raw"
src=$(mktemp -d)
trap 'rm -rf -- "$src"' EXIT
tar -xzf "$cache/dilithium.tar.gz" --no-same-owner --strip-components=1 -C "$src" \
    "security-estimates-$CRYSTALS_SHA/MLWE_security.py" "security-estimates-$CRYSTALS_SHA/model_BKZ.py"
tar -xzf "$cache/estimator.tar.gz" --no-same-owner --strip-components=1 -C "$src" \
    "lattice-estimator-$ESTIMATOR_SHA/estimator"
chmod -R a+rX "$src"
(
    cd "$here"
    sha256sum g03.lock reference.py models.py estimate.py screening.py report.py run.sh
) > "$out/scripts.sha256"
printf '%s\n' "$image_id" > "$out/image-id.txt"

execute() {
    local script=$1 name=$2
    echo "Running $name"
    docker run --rm --pull=never --platform linux/amd64 --network none --read-only \
        --cap-drop ALL --security-opt no-new-privileges --cpus=2 --memory=3g --pids-limit=160 \
        --tmpfs /tmp:rw,exec,nosuid,nodev,size=768m,mode=1777 \
        --mount "type=bind,src=$src,dst=/opt/g03,readonly" \
        --mount "type=bind,src=$here,dst=/audit,readonly" \
        -e HOME=/tmp -e DOT_SAGE=/tmp/sage -e PYTHONPATH=/opt/g03 -e PYTHONDONTWRITEBYTECODE=1 \
        -e OMP_NUM_THREADS=1 -e OPENBLAS_NUM_THREADS=1 -e PYTHONHASHSEED=0 \
        -e CRYSTALS_SHA="$CRYSTALS_SHA" -e SAGE_IMAGE="$SAGE_IMAGE" -e ESTIMATOR_SHA="$ESTIMATOR_SHA" -e SAGE_VERSION="$SAGE_VERSION" \
        --entrypoint /usr/bin/timeout "$SAGE_IMAGE" -k 10s 1200 sage -python -u "/audit/$script" "$name" \
        >"$out/raw/$name.log" 2>&1
}
# No threshold cases until both controls have been evaluated and compared.
execute estimate.py control_MLDSA44 & first=$!
execute estimate.py control_MLDSA65 & second=$!
wait "$first"
wait "$second"
python3 -B "$here/report.py" "$out" --controls
# Cross-check with the authors' classical optimizer independently of LWE.estimate.
execute reference.py reference_MLDSA44 & ref44=$!
execute reference.py reference_MLDSA65 & ref65=$!
execute screening.py screening
mapfile -t cases < <(cd "$here" && python3 -B -c 'from models import plan; print(*list(plan())[2:], sep="\n")')
for ((i=0; i<${#cases[@]}; i+=6)); do
    pids=()
    for name in "${cases[@]:i:6}"; do
        execute estimate.py "$name" &
        pids+=("$!")
    done
    failed=0
    for pid in "${pids[@]}"; do wait "$pid" || failed=1; done
    if ((failed)); then echo "See $out/raw" >&2; exit 1; fi
done
wait "$ref44"
wait "$ref65"
python3 -B "$here/report.py" "$out"
(cd "$out" && sha256sum scripts.sha256 image-id.txt raw/*.log summary.json > SHA256SUMS)

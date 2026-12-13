#!/usr/bin/env bash
set -euo pipefail

registry=machine/machines.json
firmware_tag='^[0-9]{8}-r[1-9][0-9]*-[0-9a-f]{7}$'
reference=KEEPLINK_KP_9000_6XHML_X2_V1_1
jobs=$(nproc)

build_image() {
    make -j"$jobs" CI=1 "$@"
}

validate() {
    local baseline=$1
    make -C test
    make CI=1 machine_check
    build_image MACHINE="$reference" BUILDDIR=output/ci-health HEALTH=1
    build_image MACHINE="$reference" BUILDDIR=output/ci-debug DEBUG=1

    # The release matrix builds every normal image for the default branch.
    if [[ -n $baseline ]]; then
        build_image MACHINE=KEEPLINK_KP_9000_9XHML_X_V3_1
        build_image MACHINE="$reference"
        ln -s "$PWD/toolchain" "$baseline/toolchain"
        (cd "$baseline" && build_image MACHINE="$reference")
        bash tools/bank_occupancy.sh "$reference" \
            "$baseline/output/$reference" "output/$reference" >> "$GITHUB_STEP_SUMMARY"
    fi
}

plan_release() {
    local matrix day tags last version short_hash
    # Probe-cache only flashes IK-S3009MT: build that one board so the
    # artifacts stay small and the pipeline fast. Tagging still follows the
    # same scheme so the image name embeds the exact commit.
    if [[ ${GITHUB_REF_NAME:-} == probe-cache ]]; then
        machine_filter='map(select(.machine == "IKUAI_IK_S3009MT"))'
    else
        machine_filter='.'
    fi
    # Probe-cache changes only the machine set it flashes: build that
    # one board so the artifacts stay small and the pipeline fast.
    # Tagging still follows the same scheme so the image name embeds
    # the exact commit.
    if [[ ${GITHUB_REF_NAME:-} == probe-cache ]]; then
        matrix=$(jq -ce (
            'map(select(.machine == "IKUAI_IK_S3009MT"))'
            ' | map(.machine) | sort | to_entries'
            ' | group_by(.key % 8)'
            ' | {include: map({batch: (.[0].key % 8), machines: (map(.value) | join(" "))})}'
        ) "$registry")
    else
        matrix=$(jq -ce '
        map(.machine) | sort
        | if length == 0 or length != (unique | length)
             or any(.[]; test("^[A-Za-z0-9_][A-Za-z0-9_-]*$") | not)
          then error("machine registry must contain unique, filename-safe machine names")
          else . end
        | to_entries | group_by(.key % 8)
        | {include: map({batch: (.[0].key % 8), machines: (map(.value) | join(" "))})}'
        "$registry")
    fi
    day=$(TZ=Asia/Shanghai date +%Y%m%d)
    short_hash=${GITHUB_SHA:0:7}
    tags=$(git ls-remote --tags --refs origin "refs/tags/$day-r*-$short_hash")
    last=$(sed -nE "s|^[0-9a-f]+[[:space:]]+refs/tags/$day-r([1-9][0-9]*)-$short_hash$|\\1|p" <<< "$tags" \
        | sort -n | tail -1)
    version="$day-r$((${last:-0} + 1))-$short_hash"

    # A reserved revision is consumed even if its build fails.
    git tag "$version" "$GITHUB_SHA"
    git push origin "refs/tags/$version"
    printf 'matrix=%s\nversion=%s\n' "$matrix" "$version" >> "$GITHUB_OUTPUT"
}

build_batch() {
    local version=$1 machine image
    local -a machines
    read -ra machines <<< "$2"
    for machine in "${machines[@]}"; do
        build_image MACHINE="$machine" FIRMWARE_RELEASE="${version%-*}" OUTPUT_DIR=dist
        image="dist/rtlplayground-$version-$machine.bin"
        test "$(stat -c %s "$image")" -eq 524288
        "tools/output/$machine/crc_calculator" -v "$image"
    done
}

publish_release() {
    local version=$1 expected built latest relation draft assets uploaded count tag published_tags asset
    local -a files=(dist/*.bin dist/SHA256SUMS)
    expected=$(jq -er --arg version "$version" \
        '.[].machine | "rtlplayground-\($version)-\(.).bin"' "$registry" | LC_ALL=C sort)
    built=$(cd dist && printf '%s\n' *.bin | LC_ALL=C sort)
    diff -u <(printf '%s\n' "$expected") <(printf '%s\n' "$built")
    (cd dist && sha256sum -- *.bin > SHA256SUMS)

    latest=$(gh release list --json tagName,isLatest --limit 100 --jq '.[] | select(.isLatest) | .tagName')
    if [[ $latest =~ $firmware_tag && $latest != "$version" ]]; then
        relation=$(gh api "repos/$GITHUB_REPOSITORY/compare/$latest...$GITHUB_SHA?per_page=1" --jq .status)
        if [[ $relation == behind ]] ||
           { [[ $relation == identical ]] &&
             [[ $(printf '%s\n' "$latest" "$version" | sort -V | tail -1) == "$latest" ]]; }; then
            printf 'A newer firmware release (%s) has already been published.\n' "$latest"
            return
        fi
    fi

    count=$(wc -l <<< "$expected")
    if draft=$(gh release view "$version" --json isDraft --jq .isDraft); then
        if [[ $draft == true ]]; then
            gh release upload "$version" --clobber "${files[@]}"
        fi
    else
        gh release create "$version" --draft --verify-tag --title "RTLPlayground $version" \
            --notes "Built $count firmware images from $GITHUB_SHA." "${files[@]}"
        draft=true
    fi

    assets=$(
        for asset in "${files[@]}"; do
            printf '%s\t%s\n' "${asset##*/}" "$(stat -c %s "$asset")"
        done | LC_ALL=C sort
    )
    uploaded=$(gh release view "$version" --json assets \
        --jq '.assets[] | [.name, .size] | @tsv' | LC_ALL=C sort)
    diff -u <(printf '%s\n' "$assets") <(printf '%s\n' "$uploaded")
    if [[ $draft == true ]]; then
        gh release edit "$version" --draft=false --latest
    fi
    test "$(gh api "repos/$GITHUB_REPOSITORY/releases/latest" --jq .tag_name)" = "$version"

    published_tags=$(gh api --paginate "repos/$GITHUB_REPOSITORY/releases?per_page=100" \
        --jq '.[] | select(.draft == false) | .tag_name')
    while IFS= read -r tag; do
        if [[ $tag =~ $firmware_tag && $tag != "$version" ]]; then
            gh release delete --yes -- "$tag"
        fi
    done <<< "$published_tags"
}

case ${1:-} in
    dependencies)
        sudo apt-get update
        sudo apt-get install -y build-essential pkg-config bison flex libboost-dev patch bzip2 curl \
            ca-certificates jq python3 xxd libjson-c-dev zlib1g-dev
        ;;
    validate) validate "${2:-}" ;;
    plan) plan_release ;;
    build) build_batch "$2" "$3" ;;
    publish) publish_release "$2" ;;
    *) printf 'Usage: %s dependencies|validate [baseline]|plan|build <version> <machines>|publish <version>\n' "$0" >&2
       exit 2 ;;
esac

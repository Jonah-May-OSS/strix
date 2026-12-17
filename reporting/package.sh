#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

host=$(rustc -vV | sed -n 's/^host: //p')
binary=strix-report
extension=tar.gz
case "$host" in
    x86_64-pc-windows-msvc)
        binary=strix-report.exe
        extension=zip
        windows_tar="$(cygpath -u "$SYSTEMROOT")/System32/tar.exe"
        ;;
    x86_64-unknown-linux-gnu|aarch64-unknown-linux-gnu|*-apple-darwin) ;;
    *) echo "Unsupported report package host $host" >&2; exit 1 ;;
esac

mkdir -p target/dist
tmp=$(mktemp -d "$PWD/target/package.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
stage="$tmp/stage"
mkdir -p "$stage/viewer" "$stage/strix_runs/example"
cp README.md ../LICENSE example.json "$stage/"
cp viewer/README.md "$stage/viewer/"
cp example.json "$stage/strix_runs/example/vulnerabilities.json"
echo '{"run_name":"Inventory review","status":"completed","start_time":"2026-12-16T13:00:00Z","end_time":"2026-12-16T13:01:00Z"}' > "$stage/strix_runs/example/run.json"

package() {
    local variant=$1
    shift
    local archive="strix-report-$host-$variant.$extension"
    cargo build --locked --release --target-dir target --target "$host" --bin strix-report "$@"
    cp "target/$host/release/$binary" "$stage/"
    mkdir "$tmp/$variant"
    if [[ $extension == zip ]]; then
        # Git Bash ships GNU tar. Windows ships bsdtar with ZIP support.
        "$windows_tar" -acf "$tmp/$archive" -C "$stage" .
        "$windows_tar" -xf "$tmp/$archive" -C "$tmp/$variant"
    else
        tar -czf "$tmp/$archive" -C "$stage" .
        tar -xzf "$tmp/$archive" -C "$tmp/$variant"
    fi
    (
        cd "$tmp/$variant"
        test -s LICENSE
        test -s viewer/README.md
        "./$binary" list strix_runs | grep -F '"findings": 2'
        "./$binary" search retention strix_runs | grep -F '"matching_findings": 1'
        "./$binary" summary example.json | grep -F '"medium":1'
        "./$binary" ticket github example.json demo-001 --repo org/demo > preview.json
        grep -q 'Archived records' preview.json
        echo 'fixture-password' | "./$binary" pdf example.json --password-stdin -o sample.pdf
        test "$(head -c 5 sample.pdf)" = '%PDF-'
    )
    (
        cd "$tmp"
        if command -v sha256sum >/dev/null; then
            sha256sum "$archive" > "$archive.sha256"
        else
            shasum -a 256 "$archive" > "$archive.sha256"
        fi
    )
    mv "$tmp/$archive" "$tmp/$archive.sha256" target/dist/
}

package compact --no-default-features
cp DEJAVU-LICENSE.txt "$stage/"
package unicode

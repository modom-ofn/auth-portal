#!/usr/bin/env bash
set -euo pipefail
work=$(mktemp -d)
cd "$work"
mkdir -p "$HOME/.local/bin"
version="v1.58.0"
checksum="8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8"
url="https://github.com/anchore/syft/releases/download/${version}/syft_${version#v}_linux_amd64.tar.gz"
curl --proto '=https' --proto-redir '=https' -sSfL "$url" -o ./syft.tgz
echo "$checksum  ./syft.tgz" | sha256sum -c -
tar -xzf ./syft.tgz -C . syft
install ./syft "$HOME/.local/bin/syft"

version="v0.124.0"
checksum="eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe"
url="https://github.com/anchore/grype/releases/download/${version}/grype_${version#v}_linux_amd64.tar.gz"
curl --proto '=https' --proto-redir '=https' -sSfL "$url" -o ./grype.tgz
echo "$checksum  ./grype.tgz" | sha256sum -c -
tar -xzf ./grype.tgz -C . grype
install ./grype "$HOME/.local/bin/grype"
echo "$HOME/.local/bin" >> "$GITHUB_PATH"

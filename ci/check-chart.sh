#!/bin/sh
# Lints, renders and schema-checks the Helm chart (tests/test_helm.py), for
# GitHub Actions, GitLab CI or a local shell. Needs helm, python3 and PyYAML;
# installs a pinned, checksum-verified kubeconform if none is on PATH.
#
# On a tag build (vX.Y.Z), also checks that the chart's version and appVersion
# both match the tag: the chart is released with the app, and its default image
# tag is "v" + appVersion.
set -eu

KUBECONFORM_VERSION=v0.8.0
KUBECONFORM_SHA256=9bc2bffbf71f261128533edaf912153948b7ff238f9a531ae6d34466ec287883
CHART=deploy/helm/testpassword

cd "$(dirname "$0")/.."

if ! command -v kubeconform >/dev/null 2>&1; then
    bin=$(mktemp -d)
    curl -fsSLo "$bin/kubeconform.tar.gz" \
        "https://github.com/yannh/kubeconform/releases/download/${KUBECONFORM_VERSION}/kubeconform-linux-amd64.tar.gz"
    echo "${KUBECONFORM_SHA256}  $bin/kubeconform.tar.gz" | sha256sum -c -
    tar -xzf "$bin/kubeconform.tar.gz" -C "$bin" kubeconform
    PATH="$bin:$PATH"
    export PATH
fi

helm version --short
kubeconform -v
python3 -m unittest -v tests.test_helm

tag="${CI_COMMIT_TAG:-}"
if [ -z "$tag" ] && [ "${GITHUB_REF_TYPE:-}" = "tag" ]; then
    tag="${GITHUB_REF_NAME:-}"
fi
if [ -n "$tag" ]; then
    app_version=$(sed -n 's/^appVersion: *"\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' "$CHART/Chart.yaml")
    chart_version=$(sed -n 's/^version: *"\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' "$CHART/Chart.yaml")
    if [ "v$app_version" != "$tag" ] || [ "v$chart_version" != "$tag" ]; then
        echo "Chart version $chart_version / appVersion $app_version do not match tag $tag: bump $CHART/Chart.yaml" >&2
        exit 1
    fi
    echo "Chart version and appVersion $app_version match tag $tag"
fi

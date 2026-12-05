#!/bin/sh
# Packages the Helm chart and publishes it, skipping a chart version that is
# already published (bump `version` in Chart.yaml to publish a change).
#
#   GitHub Actions: pushes to the OCI registry
#                   oci://ghcr.io/<owner>/<repo>/charts (lowercased), so
#                   `helm install oci://ghcr.io/<owner>/<repo>/charts/testpassword`.
#   GitLab CI:      uploads to this project's Package Registry, Helm channel
#                   "stable" ($PWNED_HELM_CHANNEL).
#
# PWNED_CHART_REPO overrides the OCI repository (oci://host/path) in either CI.
set -eu

CHART=deploy/helm/testpassword
cd "$(dirname "$0")/.."

version=$(helm show chart "$CHART" | sed -n 's/^version: *//p')
dist=$(mktemp -d)
trap 'rm -rf "$dist"' EXIT

publish_oci() {
    repo="$1"; user="$2"; password="$3"
    host=$(printf '%s' "${repo#oci://}" | cut -d/ -f1)
    printf '%s' "$password" | helm registry login "$host" --username "$user" --password-stdin
    if helm show chart "${repo}/testpassword" --version "$version" >/dev/null 2>&1; then
        echo "testpassword chart ${version} is already in ${repo}; bump Chart.yaml version to publish changes"
        return 0
    fi
    helm package "$CHART" --destination "$dist"
    helm push "${dist}/testpassword-${version}.tgz" "$repo"
    echo "Published testpassword chart ${version} to ${repo}/testpassword"
}

if [ "${GITHUB_ACTIONS:-}" = "true" ]; then
    : "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY unset}" "${GITHUB_TOKEN:?GITHUB_TOKEN unset}"
    # GHCR rejects uppercase path components; owner/repo may contain them.
    default_repo="oci://ghcr.io/$(printf '%s' "$GITHUB_REPOSITORY" | tr '[:upper:]' '[:lower:]')/charts"
    publish_oci "${PWNED_CHART_REPO:-$default_repo}" "${GITHUB_ACTOR:-github-actions}" "$GITHUB_TOKEN"
    exit 0
fi

: "${CI_API_V4_URL:?run in GitHub Actions or GitLab CI}" "${CI_PROJECT_ID:?run in GitLab CI}" "${CI_JOB_TOKEN:?run in GitLab CI}"

if [ -n "${PWNED_CHART_REPO:-}" ]; then
    publish_oci "$PWNED_CHART_REPO" "${CI_REGISTRY_USER:?}" "${CI_REGISTRY_PASSWORD:?}"
    exit 0
fi

CHANNEL="${PWNED_HELM_CHANNEL:-stable}"
repo="${CI_API_V4_URL}/projects/${CI_PROJECT_ID}/packages/helm/${CHANNEL}"

# An empty registry may answer 404 for the index: treat that as "not published".
index=$(curl -fsS --user "gitlab-ci-token:${CI_JOB_TOKEN}" "${repo}/index.yaml" 2>/dev/null || true)
if printf '%s\n' "$index" | grep -Eq "^[[:space:]]+version: \"?${version}\"?[[:space:]]*$"; then
    echo "testpassword chart ${version} is already in the ${CHANNEL} channel; bump Chart.yaml version to publish changes"
    exit 0
fi

helm package "$CHART" --destination "$dist"
curl -fsS --user "gitlab-ci-token:${CI_JOB_TOKEN}" \
    --form "chart=@${dist}/testpassword-${version}.tgz" \
    "${CI_API_V4_URL}/projects/${CI_PROJECT_ID}/packages/helm/api/${CHANNEL}/charts"
echo
echo "Published testpassword chart ${version} to ${repo}"

#!/usr/bin/env bash
# Rerun the real-repository check from VERIFY.md. Clones into ./.realrepos (git-ignored).
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p .realrepos
while read -r repo sha; do
  dir=".realrepos/${repo//\//__}"
  if [ ! -d "$dir" ]; then
    git clone -q --filter=blob:none "https://github.com/$repo" "$dir"
  fi
  git -C "$dir" checkout -q "$sha"
  printf '%-22s ' "$repo"
  python3 skills/outage-hunter/scripts/outagehunt.py "$dir" --json \
    | python3 -c 'import json,sys,collections; d=json.load(sys.stdin)["findings"]; print(len(d), dict(collections.Counter(f["pattern"] for f in d)))'
done <<'LIST'
saleor/saleor d2f08adcb5a3
documenso/documenso b5d70eefb197
mastodon/mastodon 56258cf6d278
nvm-sh/nvm 74544c12f4ba
psf/requests 3c7baaa05ab4
getredash/redash a49a68111e90
supabase/auth 0725a1d90cd9
chatwoot/chatwoot b0d70aa34548
pretix/pretix 79a81e5f45ac
maybe-finance/maybe 77b546983275
netbox-community/netbox 6f13d6c92694
zulip/zulip 7bfd26e3659e
apache/superset 2954eeb9fe4c
mozilla/addons-server 825172d4c0bc
fastapi/full-stack-fastapi-template f8c6c147b12b
healthchecks/healthchecks 9fc1695a25d2
polarsource/polar 62f1f31f8b70
LIST

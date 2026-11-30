#!/usr/bin/env bash
set -e

# URnetwork is a proxy-chain provider: tundler-tunnel dials through the
# vendor's hosted HTTPS proxy (pure Go), so there is no client to
# install. Only the CA bundle is needed, to verify the proxy.
apt-get update
apt-get install -y --no-install-recommends ca-certificates
echo "URnetwork: proxy-chain provider, no client, CA bundle ensured"

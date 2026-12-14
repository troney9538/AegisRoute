#!/bin/sh
set -eu
config=$1
shift
/usr/local/libexec/aegisroute/aegis-native-relay-runtime-check "$config" 1 0 0 no-listener
exec /usr/local/libexec/aegisroute/aegis-native-network-probe "$@"

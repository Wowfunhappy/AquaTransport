#!/bin/bash
set -eu
DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$DIR"
clang -Wall -Wextra -Wno-deprecated-declarations -arch x86_64 -arch i386 -mmacosx-version-min=10.7 \
    tools/safari-tabs-test.m src/mac/aquatransport_config.c -framework AppKit -o build/safari-tabs-test
arch -x86_64 build/safari-tabs-test
arch -i386 build/safari-tabs-test
clang -Wall -Wextra -Wno-deprecated-declarations -arch x86_64 -arch i386 -mmacosx-version-min=10.7 \
    tools/safari-tab-identity-test.m src/mac/aquatransport_config.c -framework AppKit -o build/safari-tab-identity-test
arch -x86_64 build/safari-tab-identity-test
arch -i386 build/safari-tab-identity-test
clang -Wall -Wextra -Wno-deprecated-declarations -arch x86_64 -arch i386 -mmacosx-version-min=10.7 \
    tools/safari-remote-close-test.m src/mac/aquatransport_config.c -framework AppKit -o build/safari-remote-close-test
arch -x86_64 build/safari-remote-close-test
arch -i386 build/safari-remote-close-test
clang -Wall -Wextra -Wno-deprecated-declarations -arch x86_64 -mmacosx-version-min=10.7 \
    tools/safari-native-tabs-test.m src/mac/aquatransport_config.c -framework AppKit -o build/safari-native-tabs-test
arch -x86_64 build/safari-native-tabs-test
clang -Wall -Wextra -Wno-deprecated-declarations -arch x86_64 -mmacosx-version-min=10.7 \
    tools/safari-history-title-test.m src/mac/aquatransport_config.c -framework AppKit -o build/safari-history-title-test
history_home=$(mktemp -d /private/tmp/aq-history-test.XXXXXX)
trap 'rm -rf "$history_home"' EXIT
CFFIXED_USER_HOME="$history_home" AQ_HISTORY_TEST_HOME="$history_home" arch -x86_64 build/safari-history-title-test
clang -Wall -Wextra -Wno-deprecated-declarations -fblocks -arch x86_64 -arch i386 -mmacosx-version-min=10.7 \
    tools/cloudtabs-snapshot-test.m -framework AppKit -o build/cloudtabs-snapshot-test
arch -x86_64 build/cloudtabs-snapshot-test
arch -i386 build/cloudtabs-snapshot-test
bash tools/build-cloudtabs-test-runtime.sh
PYTHONDONTWRITEBYTECODE=1 /usr/bin/python2.7 -E -S -B tools/cloudtabs-crypto-test.py
PYTHONDONTWRITEBYTECODE=1 /usr/bin/python2.7 -E -S -B tools/cloudtabs-recover-test.py
PYTHONDONTWRITEBYTECODE=1 /usr/bin/python2.7 -E -S -B tools/cloudtabs-sync-test.py
PYTHONDONTWRITEBYTECODE=1 /usr/bin/python2.7 -E -S -B tools/cloudtabs-publish-test.py
PYTHONDONTWRITEBYTECODE=1 /usr/bin/python2.7 -E -S -B tools/cloudtabs-close-test.py
PYTHONDONTWRITEBYTECODE=1 /usr/bin/python2.7 -E -S -B tools/bookmark-state-test.py
PYTHONDONTWRITEBYTECODE=1 /usr/bin/python2.7 -E -S -B tools/history-sync-test.py

#!/bin/sh
# moqt_chat server layering (examples/moqt_chat/server.md "Architecture"):
# includes point downward only (room/ at the bottom), a layer's _impl.h
# stays in that layer, argv/env parsing stays in main.c and cli/, and the
# hub and run options (wired_moqt_hub / wired_srvrun_opt) stay in srv/ and
# main.c. Prints each violation as file:line: <rule>; exits 1 on any.
set -eu
d=examples/moqt_chat/server
out=$(mktemp)
trap 'rm -f "$out"' EXIT

allowed() { # may layer $1 include layer $2?
    case "$1:$2" in
    main:cli | main:srv | gate:room | nip05:room | srv:*) return 0 ;;
    *) [ "$1" = "$2" ] ;;
    esac
}

check_includes() { # $1 = file, $2 = its layer
    grep -n '#include "moqt_chat/server/' "$1" |
        sed 's|#include "moqt_chat/server/||; s|".*||' |
        while IFS=: read -r n inc; do
            to=${inc%%/*}
            allowed "$2" "$to" ||
                echo "$1:$n: layer $2 may not include $to/" >> "$out"
            case "$inc" in */*_impl.h) [ "$2" = "$to" ] ||
                echo "$1:$n: $to/'s _impl.h is private to $to/" >> "$out" ;;
            esac
        done
}

for f in "$d"/main.c "$d"/*/*.c "$d"/*/*.h; do
    layer=${f#"$d"/}
    layer=${layer%%/*}
    [ "$layer" = main.c ] && layer=main
    check_includes "$f" "$layer"
done

only_in() { # whole-word identifiers $3.. appear only at paths matching $1; $2 = rule
    pat=$1
    rule=$2
    shift 2
    grep -rnw --include='*.c' --include='*.h' "$@" "$d" |
        grep -Ev "$pat" |
        sed "s|^\\([^:]*:[0-9]*\\):.*|\\1: $rule|" >> "$out" || true
}

only_in "^$d/(main\.c|cli/)" "argv/env is read only in main.c and cli/" \
    -e argc -e argv -e wired_cliargs -e wired_envp
only_in "^$d/(main\.c|srv/)" "the hub and run options live only in srv/ and main.c" \
    -e wired_moqt_hub -e wired_srvrun_opt

if [ -s "$out" ]; then
    cat "$out" >&2
    exit 1
fi
echo "chat-layers: ok"

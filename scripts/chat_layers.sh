#!/bin/sh
# moqt_chat server layering (examples/moqt_chat/server.md "Architecture"):
# includes point downward only (room/ at the bottom) and never through
# ../, a layer's _impl.h stays in that layer, argv/env parsing stays in
# main.c and cli/, the hub and run options (wired_moqt_hub /
# wired_srvrun_opt) stay in srv/ and main.c, room/'s code lines never
# name the layers above it, and the only .c/.h directly under server/ is
# main.c. Prints each violation as file:line: <rule>; exits 1 on any.
# $1 overrides the checked directory (the self-test uses a scratch copy).
set -eu
d=${1:-examples/moqt_chat/server}
out=$(mktemp)
trap 'rm -f "$out"' EXIT

allowed() { # may layer $1 include layer $2?
    case "$1:$2" in
    main:cli | main:srv | gate:room | nip05:room | srv:*) return 0 ;;
    *) [ "$1" = "$2" ] ;;
    esac
}

check_inc() { # $1 = file, $2 = its layer, $3 = line number, $4 = path
    case "$4" in
    *../*)
        echo "$1:$3: include paths may not contain ../" >> "$out"
        return
        ;;
    moqt_chat/server/*) ;;
    *) return ;;
    esac
    inc=${4#moqt_chat/server/}
    to=${inc%%/*}
    allowed "$2" "$to" ||
        echo "$1:$3: layer $2 may not include $to/" >> "$out"
    case "$inc" in */*_impl.h) [ "$2" = "$to" ] ||
        echo "$1:$3: $to/'s _impl.h is private to $to/" >> "$out" ;;
    esac
}

check_includes() { # $1 = file, $2 = its layer
    grep -n '^[[:space:]]*#[[:space:]]*include' "$1" |
        sed 's/^\([0-9]*\):[^"<]*["<]\([^">]*\)[">].*/\1 \2/' |
        while read -r n inc; do
            check_inc "$1" "$2" "$n" "$inc"
        done
}

find "$d" -name '*.[ch]' | while read -r f; do
    rel=${f#"$d"/}
    case "$rel" in
    main.c) layer=main ;;
    */*) layer=${rel%%/*} ;; # nested deeper: still the first component
    *)
        echo "$f:1: only main.c may sit directly under server/" >> "$out"
        continue
        ;;
    esac
    check_includes "$f" "$layer"
done

only_in() { # whole identifiers $3.. appear only at paths matching $1; $2 = rule
    pat=$1
    rule=$2
    shift 2
    grep -rnw --include='*.c' --include='*.h' "$@" "$d" |
        grep -Ev "$pat" |
        sed "s|^\\([^:]*:[0-9]*\\):.*|\\1: $rule|" >> "$out" || true
}

only_in "^$d/(main\.c|cli/)" "argv/env is read only in main.c and cli/" \
    -e argc -e argv \
    -e 'wired_cliargs_[a-z0-9_]*' -e 'wired_envp_[a-z0-9_]*'
only_in "^$d/(main\.c|srv/)" \
    "the hub and run options live only in srv/ and main.c" \
    -e wired_moqt_hub -e wired_srvrun_opt

# room/ is the bottom: its code must not name the SDK transport, control,
# auth, HTTPS or log layers above it. Comment lines are exempt (room's
# doc comment names wired_moqt_close as the close port's server half).
grep -rn --include='*.c' --include='*.h' \
    -e wired_moqt_ -e moqctl_ -e nip98 -e nostrev \
    -e wired_https -e wired_log_ "$d/room" |
    grep -Ev '^[^:]*:[0-9]+:[[:space:]]*(\*|/\*|//)' |
    sed "s|^\\([^:]*:[0-9]*\\):.*|\\1: room/ may not name the layers above it|" \
        >> "$out" || true

if [ -s "$out" ]; then
    cat "$out" >&2
    exit 1
fi
echo "chat-layers: ok"

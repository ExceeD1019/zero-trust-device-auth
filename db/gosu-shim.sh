#!/bin/sh
# gosu の代わり。公式イメージの起動スクリプトは「gosu <ユーザー> <コマンド>」で root から降格するが、
# 同梱の gosu は古い Go で作られていて脆弱性スキャンに毎回引っかかるので、OS 標準の setpriv で同じことをする
set -e
user="$1"; shift
exec setpriv --reuid="$user" --regid="$user" --init-groups -- "$@"

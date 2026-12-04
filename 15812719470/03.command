test "$(git rev-parse HEAD)" = "$EXPECTED_HEAD_SHA"
printf 'SOURCE_HEAD_SHA=%s\n' "$EXPECTED_HEAD_SHA"

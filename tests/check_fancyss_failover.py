"""Apply the optional patch to the supplied upstream ss_status_main.sh and exercise its real selector."""

import argparse
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path


def run(original):
    patch = Path(__file__).resolve().parents[1] / "deploy/fancyss/tag-failover.patch"
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        script = root / "fancyss/scripts/ss_status_main.sh"
        script.parent.mkdir(parents=True)
        shutil.copyfile(original, script)
        subprocess.run(["patch", "-p1", "-i", str(patch)], cwd=root, check=True)
        subprocess.run(["sh", "-n", str(script)], check=True)
        source = script.read_text().replace("/tmp/upload", "${FSS_TMP}")
        functions = []
        for name in ("get_node_name_by_id", "pick_jq_bin", "pick_fastest_webtest_node", "failover_action"):
            match = re.search(rf"^{name}\(\)\s*\{{.*?^\}}$", source, re.MULTILINE | re.DOTALL)
            functions.append(match[0])
        names = [
            "【home】 current", "unrelated", "【backup】【home】 west/slow", "【home】【容灾】 east/fast",
            "【home2】 other", "xx【home】 fake", "【home】x fake", "east/【home】unlabelled",
            "west/server 【home】 in name", "【other】 server/【home】", "【home】【】 empty tag",
            "【home】x【backup】 malformed", "【home】【a/b】 slash", "【home】【🚀】 symbol",
            "【home】", "【home】 ", "【home】【" + "a" * 49 + "】 long tag", "【HOME】 upper",
            "【lab.home-1_2】【香港２】 mixed", "【" + "港" * 48 + "】 boundary",
        ]
        for node_id, name in enumerate(names, start=1):
            (root / f"node-{node_id}").write_text(name, encoding="utf-8")
        harness = root / "test.sh"
        harness.write_text("\n".join(functions) + r'''
LOGM() { :; }
dbus() { if [ "$1" = get ]; then printf '%s' "$tag"; fi; }
run() { echo restart >> "$FSS_TMP/actions"; }
echo_date() { :; }
fss_get_current_node_id() { echo 1; }
fss_get_next_node_id_in_order() { echo 2; }
fss_get_node_count() { set -- "$FSS_TMP"/node-*; echo "$#"; }
fss_set_current_node_id() { echo "$1" >> "$FSS_TMP/selected"; }
fss_node_id_exists() { [ -f "$FSS_TMP/node-$1" ]; }
fss_get_node_field_plain() { cat "$FSS_TMP/node-$1"; }
attempt() {
    : > "$FSS_TMP/selected"
    : > "$FSS_TMP/actions"
    ss_failover_s4_1=2
    ss_failover_s4_2=3
    failover_action 1 > /dev/null
    selected=$(cat "$FSS_TMP/selected")
    action=$(cat "$FSS_TMP/actions")
    if [ "$selected" != "$1" ] || [ "$action" != "$2" ]; then
        printf 'pool "%s" expected [%s, %s], got [%s, %s]\n' "$tag" "$1" "$2" "$selected" "$action" >&2
        exit 1
    fi
}
file="$FSS_TMP/webtest_bakcup.txt"
# Every malformed or unrelated name is faster than either genuine home node.
printf '%s\n' '1>0' '2>1' '3>5' '3>90' '4>30' '99>0' > "$file"
for id in {5..20}; do printf '%s>2\n' "$id" >> "$file"; done
tag=home
attempt 4 restart
tag=容灾
attempt 4 restart
tag=香港２
attempt 19 restart
tag=lab.home-1_2
attempt 19 restart
tag=$(printf '港%.0s' {1..48})
attempt 20 restart
tag='home】【容灾'
attempt '' ''
tag='labXhome-1_2'
attempt '' ''
tag='*'
attempt '' ''
tag=
attempt 2 restart
tag=home
printf '%s\n' '3>failed' '4>-1' >> "$file"
attempt '' ''
: > "$file"
attempt '' ''
rm "$file"
attempt '' ''
tag=
attempt 2 restart
''')
        subprocess.run(["bash", str(harness)], env=dict(os.environ, FSS_TMP=tmp, LC_ALL="C"), check=True)
    print("FancySS 选择器通过。完整标签前缀、仿冒名称、空池和无测速回退均符合预期。")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("ss_status_main", type=Path)
    run(parser.parse_args().ss_status_main)

"""Writes THIRD-PARTY.txt: the licenses of the code that ends up in the program."""
import json
import pathlib
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent
info = json.loads(subprocess.run(
    ["cargo", "metadata", "--format-version", "1", "--offline", "--locked", "--filter-platform", "x86_64-pc-windows-gnu"],
    cwd=ROOT, check=True, capture_output=True).stdout)
packages = {p["id"]: p for p in info["packages"]}
nodes = {n["id"]: n for n in info["resolve"]["nodes"]}

# Macros and build scripts run while building and do not end up in the program.
wanted, todo = set(), [info["resolve"]["root"]]
while todo:
    for dep in nodes[todo.pop()]["deps"]:
        kinds = {kind["kind"] for kind in dep["dep_kinds"]}
        is_macro = any("proc-macro" in target["kind"] for target in packages[dep["pkg"]]["targets"])
        if None in kinds and not is_macro and dep["pkg"] not in wanted:
            wanted.add(dep["pkg"])
            todo.append(dep["pkg"])

texts = {}
for package in sorted((packages[i] for i in wanted), key=lambda p: p["name"]):
    folder = pathlib.Path(package["manifest_path"]).parent
    files = sorted(f for f in folder.iterdir() if f.is_file() and f.name.lower().startswith(("license", "copying", "unlicense")))
    mit = [f for f in files if "mit" in f.name.lower()]
    chosen = (mit or files)[:1]
    text = chosen[0].read_text("utf-8").replace("\r\n", "\n").strip() if chosen else f"License: {package['license']}"
    texts.setdefault(text, []).append(f"{package['name']} {package['version']} ({package['license']})")

parts = ["Vigil contains code of others under the licenses below. It also contains the standard library of\n"
         "Rust (MIT OR Apache-2.0, https://www.rust-lang.org) and the runtime of mingw-w64 and GCC."]
parts += ["\n".join(names) + "\n\n" + text for text, names in texts.items()]
(ROOT / "THIRD-PARTY.txt").write_text(("\n\n" + "=" * 80 + "\n\n").join(parts) + "\n", "utf-8", newline="\n")
print(sum(map(len, texts.values())), "packages,", len(texts), "texts")

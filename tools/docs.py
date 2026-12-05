"""Validate documentation links and stage the shared Wiki and Pages content."""

import argparse
from pathlib import Path
import re
import shutil
import sys
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
WIKI = ROOT / "wiki"
LINK = re.compile(r"(?P<start>\]\()(?P<target>[^\s()]+)(?P<end>\))")
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")


def map_links(markdown, replace):
    fence = None
    result = []
    for line in markdown.splitlines(keepends=True):
        marker = FENCE.match(line)
        if marker:
            run = marker.group(1)
            if fence is None:
                fence = run
            elif run[0] == fence[0] and len(run) >= len(fence) and not line[marker.end():].strip():
                fence = None
            result.append(line)
        elif fence:
            result.append(line)
        else:
            result.append(LINK.sub(lambda match: match["start"] + replace(match["target"]) + match["end"], line))
    return "".join(result)


def local_path(target):
    parts = urlsplit(target)
    if parts.scheme or parts.netloc or not parts.path or parts.path.startswith("/"):
        return None
    return Path(unquote(parts.path))


def check():
    wiki = sorted(WIKI.glob("*.md"))
    if not {"Home.md", "_Sidebar.md"}.issubset(page.name for page in wiki):
        raise ValueError("wiki/Home.md and wiki/_Sidebar.md are required")
    documents = [*ROOT.glob("*.md"), *ROOT.glob("docs/*.md"), *ROOT.glob("assets/brand/*.md"), *wiki]
    problems = []
    for source in documents:
        def inspect(target):
            dest = local_path(target)
            if dest is not None:
                resolved = (source.parent / dest).resolve()
                if not resolved.exists():
                    problems.append(f"{source.relative_to(ROOT)}: missing {target}")
                elif source.parent == WIKI and resolved not in wiki:
                    problems.append(f"{source.relative_to(ROOT)}: use a repository URL for {target}")
            return target

        map_links(source.read_text(encoding="utf-8"), inspect)
    if problems:
        raise ValueError("\n".join(problems))
    return wiki


def rewrite(target, names):
    path = local_path(target)
    if path is None or path.name not in names:
        return target
    url = urlsplit(target)
    return url._replace(path=names[path.name]).geturl()


def export(sources, out, pages):
    out = out.resolve()
    if out == WIKI or out == ROOT:
        raise ValueError("choose an output directory outside the project root and wiki source")
    out.mkdir(parents=True, exist_ok=True)
    names = {path.name: path.stem for path in sources}
    if pages:
        names = {"Home.md": "index.md"}
        sources = [path for path in sources if not path.name.startswith("_")]
        expected = {names.get(path.name, path.name) for path in sources}
        for stale in out.glob("*.md"):
            if stale.name not in expected:
                stale.unlink()
        assets = out / "assets"
        assets.mkdir(exist_ok=True)
        for source in (ROOT / "assets/brand/mark.svg", ROOT / "assets/brand/social-preview.png", ROOT / "docs/site.css"):
            shutil.copyfile(source, assets / source.name)
    for source in sources:
        dest = out / (names.get(source.name, source.name) if pages else source.name)
        if dest.resolve().parent != out:
            raise ValueError(f"output path escapes destination: {dest}")
        content = map_links(source.read_text(encoding="utf-8"), lambda target: rewrite(target, names))
        dest.write_text(content, encoding="utf-8", newline="\n")
    print(f"Staged {len(sources)} pages in {out}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check", help="validate project and wiki links")
    wiki = sub.add_parser("wiki", help="export Markdown for a GitHub Wiki checkout")
    wiki.add_argument("destination", type=Path)
    sub.add_parser("pages", help="stage Markdown and assets for MkDocs")
    args = parser.parse_args()
    try:
        sources = check()
        if args.command == "check":
            print(f"Documentation links passed ({len(sources)} wiki files)")
        elif args.command == "wiki":
            export(sources, args.destination, pages=False)
        else:
            export(sources, ROOT / "build/pages-source", pages=True)
    except (OSError, ValueError) as error:
        print(f"docs: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

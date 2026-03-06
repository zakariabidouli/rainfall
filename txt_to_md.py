from pathlib import Path


def make_title(txt_path: Path, content: str) -> str:
    """
    Derive a readable title for the Markdown file.
    Does NOT modify the original content; only affects the added heading.
    """
    first_line = content.splitlines()[0].strip() if content.splitlines() else ""
    if first_line.lower().startswith("readme:"):
        return first_line.removeprefix("README:").strip() or txt_path.stem
    return txt_path.stem


def txt_to_md(txt_path: Path) -> None:
    raw = txt_path.read_text(encoding="utf-8", errors="replace")
    title = make_title(txt_path, raw)

    md_lines = []
    md_lines.append(f"# {title}")
    md_lines.append("")
    md_lines.append("---")
    md_lines.append("")
    md_lines.append("```text")
    md_lines.append(raw.rstrip("\n"))
    md_lines.append("```")
    md_lines.append("")

    md_content = "\n".join(md_lines)
    out_path = txt_path.with_suffix(".md")
    out_path.write_text(md_content, encoding="utf-8")
    print(f"Created {out_path.name}")


def main() -> None:
    root = Path(__file__).resolve().parent
    for txt in sorted(root.glob("*.txt")):
        txt_to_md(txt)


if __name__ == "__main__":
    main()


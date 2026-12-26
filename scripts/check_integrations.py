"""Check the integration links against GitHub's rendered headings. Requires gh."""

import re
import subprocess
from pathlib import Path

GITHUB = "https://github.com/"


def main() -> None:
    readme = Path(__file__).resolve().parents[1].joinpath("README.md").read_text()
    section = readme.partition("## Built with signin-window\n")[2].partition("\n## ")[0]
    links = re.findall(r"^- \[[^\]]+\]\(([^)]+)\)", section, re.MULTILINE)
    if len(set(links)) < 3:
        raise SystemExit("Expected three distinct project links in Built with signin-window")
    failed = []
    for url in links:
        match = re.fullmatch(r"([\w-]+/[\w-]+)(?:/blob/main/([\w/-]+\.md))?#([\w-]+)", url.removeprefix(GITHUB))
        if not url.startswith(GITHUB) or not match:
            failed.append(f"Expected a GitHub link with a heading: {url}")
            continue
        repo, path, heading = match.groups()
        endpoint = f"repos/{repo}/contents/{path or 'README.md'}"
        html = subprocess.check_output(
            ["gh", "api", "--hostname", "github.com", "-H", "Accept: application/vnd.github.html+json", endpoint],
            text=True,
            timeout=30,
        )
        if f'id="user-content-{heading}"' not in html:
            failed.append(f"Missing heading in {url}")
        else:
            print(f"{repo}: found {heading}")
    if failed:
        raise SystemExit("\n".join(failed))


if __name__ == "__main__":
    main()

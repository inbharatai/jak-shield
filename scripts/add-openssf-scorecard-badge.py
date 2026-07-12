from pathlib import Path

readme = Path("README.md")
text = readme.read_text(encoding="utf-8")
badge = "[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/inbharatai/jak-shield/badge)](https://scorecard.dev/viewer/?uri=github.com/inbharatai/jak-shield)"
anchor = "[![CI](https://github.com/inbharatai/jak-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/inbharatai/jak-shield/actions/workflows/ci.yml)"

if badge in text:
    raise SystemExit(0)
if anchor not in text:
    raise SystemExit("README badge anchor not found")

text = text.replace(anchor, anchor + "\n" + badge, 1)
readme.write_text(text, encoding="utf-8")
